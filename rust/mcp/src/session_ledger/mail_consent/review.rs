// SPDX-License-Identifier: AGPL-3.0-only

//! Review and promote holder choices in the consent record.

use std::{collections::BTreeMap, fmt::Write};

use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use rusqlite::Transaction;
use serde::{Deserialize, Serialize};

use super::calendar::{ReviewedCalendar, StockOffer};
use super::{
    CalendarEvidence, CalendarGrant, CalendarOption, CalendarReview, LedgerUnavailable,
    MAX_RECORD_BYTES, MailFolder, NONCE_BYTES, Object, PendingDraft, SavedMail, Selection,
    TAG_BYTES, True, present,
};
use crate::{
    authorization::consent::MailChoice,
    inbox_grants::{InboxGrants, InboxReads, SearchField},
    session_ledger::{
        accounts::CalendarDeletionHistory, calendar_consent::CalendarPermissions, pending,
        sha256_hex,
    },
};

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(in crate::session_ledger) struct MailOffer {
    version: String,
    eligible: Vec<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(in crate::session_ledger) prepared_password: Option<String>,
    #[serde(rename = "readState", default)]
    can_mark_messages: bool,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    calendar_only: Option<True>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    calendars: Option<Vec<Object<CalendarOption>>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    calendar_categories: Option<True>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(in crate::session_ledger) calendar_creation: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(in crate::session_ledger) created_enrollment: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(in crate::session_ledger) reviewed_choice: Option<String>,
}

impl MailOffer {
    pub(in crate::session_ledger) fn matches_version(&self, version: &str) -> bool {
        self.version == version
    }

    pub(in crate::session_ledger) fn allows_marking(&self, grants: &InboxGrants) -> bool {
        self.can_mark_messages && grants.can_change_read_state()
    }

    pub(in crate::session_ledger) fn calendar(&self, id: &str) -> Option<&CalendarOption> {
        self.calendars
            .as_ref()?
            .iter()
            .find_map(|Object(option)| (option.id == id).then_some(option))
    }

    pub(in crate::session_ledger) fn has_calendar_choices(&self) -> bool {
        self.calendars
            .as_ref()
            .is_some_and(|options| !options.is_empty())
    }

    pub(in crate::session_ledger) fn eligible_keys(&self) -> &[String] {
        &self.eligible
    }

    pub(in crate::session_ledger) fn has_calendar_picker(&self) -> bool {
        self.calendars.is_some()
    }

    pub(in crate::session_ledger) fn has_calendar_categories(&self) -> bool {
        self.calendar_categories.is_some()
    }

    pub(in crate::session_ledger) fn review_selection(
        &mut self,
        evidence: &[(&CalendarEvidence, String)],
        selected: Option<&str>,
    ) {
        let combined_offered = evidence.iter().any(|(option, _)| option.combined);
        self.calendar_categories = evidence
            .iter()
            .any(|(option, id)| {
                option.stock.is_some() && selected.is_none_or(|selected| selected == id)
            })
            .then_some(True);
        self.reviewed_choice = selected.filter(|_| combined_offered).map(str::to_owned);
    }

    pub(in crate::session_ledger) fn needs_calendar_review(&self, id: &str) -> bool {
        self.reviewed_choice
            .as_ref()
            .is_some_and(|previous| previous != "off" && previous != id)
            && self.calendar(id).is_some()
    }

    pub(in crate::session_ledger) fn is_supported(&self) -> bool {
        let has_valid_calendar = match self.calendars.as_deref() {
            None => self.calendar_only.is_none() && self.calendar_categories.is_none(),
            Some([]) => self.calendar_only.is_some() && self.calendar_categories.is_none(),
            Some(options) => {
                self.calendar_only.is_some()
                    && options.len() <= 128
                    && options.iter().enumerate().all(|(index, Object(option))| {
                        option.is_supported()
                            && !options[..index]
                                .iter()
                                .any(|Object(previous)| previous.id == option.id)
                    })
            }
        };
        let valid_creation = self.calendar_creation.as_ref().is_none_or(|id| {
            self.calendars.as_ref().is_some_and(Vec::is_empty)
                && crate::authorization::browser::is_canonical_32_byte_base64url(id)
        });
        let valid_created = self
            .created_enrollment
            .as_ref()
            .is_none_or(|id| self.has_calendar_picker() && super::valid_calendar_enrollment(id));
        let valid_choice = self
            .reviewed_choice
            .as_ref()
            .is_none_or(|id| id == "off" || self.calendar(id).is_some());
        let valid_password = self
            .prepared_password
            .as_deref()
            .is_none_or(crate::session_ledger::accounts::valid_password);
        has_valid_calendar
            && valid_creation
            && valid_created
            && valid_choice
            && valid_password
            && self.version.len() == 64
            && self.eligible.len() <= 13
            && self
                .eligible
                .iter()
                .enumerate()
                .all(|(i, key)| super::valid_folder_key(key) && !self.eligible[..i].contains(key))
    }
}

#[derive(Clone, Default, Eq, PartialEq)]
pub(crate) struct MailProbe {
    pub(crate) review_version: String,
    pub(crate) folders: Vec<MailFolder>,
}

#[derive(Default)]
pub(crate) struct VerifiedMail {
    pub(crate) probe: MailProbe,
    pub(crate) keys: Vec<String>,
}

impl VerifiedMail {
    fn includes(&self, version: &str, folder: &MailFolder) -> bool {
        self.probe.review_version == version
            && self.probe.folders.contains(folder)
            && self.keys.contains(&folder.key)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(in crate::session_ledger) struct BrowserMail {
    #[serde(skip_serializing_if = "Option::is_none")]
    replacement_credential: Option<Object<super::ReplacementCredential>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    inbox_limits: Vec<Object<super::SessionReads>>,
    revision: String,
    folders: Vec<MailFolder>,
    epoch: String,
    review_id: String,
    selected: Vec<Selection>,
    #[serde(rename = "calendarOnly", skip_serializing_if = "Option::is_none")]
    is_calendar_only: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mail_blocked_sessions: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    calendar: Option<CalendarGrant>,
    #[serde(skip_serializing_if = "Option::is_none")]
    prior_calendar: Option<CalendarGrant>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session: Option<String>,
    #[serde(rename = "readState", skip_serializing_if = "Option::is_none")]
    has_mark_permission: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pending: Option<PendingMail>,
    #[serde(skip_serializing_if = "Option::is_none")]
    suggestions_withdrawn: Option<True>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::session_ledger) previous_connection: Option<PreviousConnection>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(in crate::session_ledger) struct PendingMail {
    #[serde(skip_serializing_if = "Option::is_none")]
    inbox: Option<InboxReads>,
    pub(in crate::session_ledger) code: String,
    pub(in crate::session_ledger) scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::session_ledger) draft: Option<PendingDraft>,
    selected: Vec<Selection>,
    #[serde(rename = "readState", skip_serializing_if = "Option::is_none")]
    requests_mark_permission: Option<bool>,
    #[serde(rename = "linked", skip_serializing_if = "Option::is_none")]
    requires_prior_link: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::session_ledger) calendar_only: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::session_ledger) calendar: Option<CalendarGrant>,
}

/// Display history travels with the authenticated holder record, even
/// after expiration removes the corresponding session from the ledger.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::session_ledger) struct PreviousConnection {
    pub(in crate::session_ledger) binding: String,
    pub(in crate::session_ledger) session: String,
    // Withdrawal removes the hint but never falls back to an older grant.
    pub(in crate::session_ledger) stored_scope: Option<String>,
}

pub(crate) struct MailReview {
    pub(crate) inbox: InboxReads,
    pub(in crate::session_ledger) offer: MailOffer,
    pub(crate) folders: Vec<MailFolder>,
    pub(crate) unavailable_folders: usize,
    selected: Vec<Selection>,
    pub(crate) has_mark_permission: bool,
    has_live_prior_link: bool,
    pub(crate) calendar: Option<CalendarReview>,
}

impl MailReview {
    pub(crate) fn choice(&self, key: &str) -> &str {
        self.selected
            .iter()
            .find(|choice| choice.key == key)
            .map_or("off", |choice| choice.choice.as_str())
    }
    pub(in crate::session_ledger) fn show_edits(
        &mut self,
        choices: &BTreeMap<String, MailChoice>,
        read_state: bool,
    ) {
        self.selected = choices
            .iter()
            .map(|(key, choice)| Selection {
                key: key.clone(),
                choice: choice.value().to_owned(),
            })
            .collect();
        self.has_mark_permission = read_state;
    }
}

impl SavedMail {
    pub(in crate::session_ledger) fn into_browser_mail(
        self,
        can_offer_private_folders: bool,
        supports_calendar_review: bool,
        combined: Option<(&str, &str)>,
    ) -> Option<BrowserMail> {
        let folders: Vec<_> = self
            .folders
            .into_iter()
            .map(|Object(folder)| folder)
            .collect();
        let supported_calendar = |calendar: &Option<Object<CalendarGrant>>| {
            calendar.as_ref().is_none_or(|Object(grant)| {
                (supports_calendar_review && grant.is_selected_event_only())
                    || combined.is_some_and(|(enrollment, collection)| {
                        grant.is_for(enrollment, collection, true)
                    })
            })
        };
        if (!can_offer_private_folders && !folders.is_empty())
            || !supported_calendar(&self.calendar)
            || (!supports_calendar_review && self.calendar_only == Some(true))
        {
            return None;
        }
        let selected = browser_selections(self.selected, &folders)?;
        let pending = match self.pending {
            Some(Object(pending)) => {
                if !supported_calendar(&pending.calendar)
                    || (!supports_calendar_review && pending.is_calendar_only.is_some())
                    || (pending.is_calendar_only == Some(true) && pending.draft.is_some())
                {
                    return None;
                }
                Some(PendingMail {
                    inbox: pending.inbox.map(|Object(reads)| reads),
                    code: pending.code,
                    scope: pending.scope,
                    draft: pending.draft.map(|Object(draft)| draft),
                    selected: browser_selections(pending.selected, &folders)?,
                    requests_mark_permission: pending.requests_mark_permission,
                    requires_prior_link: pending.requires_prior_link.map(|_| true),
                    calendar_only: pending.is_calendar_only,
                    calendar: pending.calendar.map(|Object(calendar)| calendar),
                })
            }
            None => None,
        };
        Some(BrowserMail {
            replacement_credential: self.replacement_credential,
            inbox_limits: self.inbox_limits,
            prior_calendar: self.prior_calendar.map(|Object(calendar)| calendar),
            revision: self.revision,
            folders,
            review_id: self.review_id.unwrap_or_else(|| self.epoch.clone()),
            epoch: self.epoch,
            selected,
            is_calendar_only: self.calendar_only,
            suggestions_withdrawn: self.suggestions_withdrawn,
            previous_connection: self.previous_connection.map(|Object(saved)| saved),
            mail_blocked_sessions: self.mail_blocked_sessions,
            calendar: self.calendar.map(|Object(calendar)| calendar),
            scope: self.scope,
            session: self.session,
            has_mark_permission: self.read_state,
            pending,
        })
    }
}

fn browser_selections(
    items: Vec<Object<Selection>>,
    folders: &[MailFolder],
) -> Option<Vec<Selection>> {
    let mut selections: Vec<Selection> = Vec::new();
    for Object(item) in items {
        if selections.iter().any(|prior| prior.key == item.key) {
            return None;
        }
        let is_allowed = if item.key == "INBOX" {
            matches!(item.choice.as_str(), "off" | "search" | "full")
        } else {
            folders.iter().any(|folder| {
                folder.key == item.key
                    && (item.choice == "off" || folder.permissions(&item.choice).is_some())
            })
        };
        if !is_allowed {
            return None;
        }
        if item.choice != "off" {
            selections.push(item);
        }
    }
    Some(selections)
}

pub(crate) fn inbox_search_choices(grants: &InboxGrants) -> [Option<MailChoice>; 2] {
    let has_field_search = [
        SearchField::From,
        SearchField::Subject,
        SearchField::ReceivedAt,
        SearchField::Preview,
    ]
    .into_iter()
    .any(|field| grants.searches(field));
    [
        has_field_search.then_some(MailChoice::Search),
        grants
            .searches(SearchField::Body)
            .then_some(MailChoice::Full),
    ]
}

impl BrowserMail {
    pub(in crate::session_ledger) fn pending(&self) -> Option<&PendingMail> {
        self.pending.as_ref()
    }

    pub(in crate::session_ledger) fn session_binding(&self) -> Option<(&str, &str)> {
        self.session.as_deref().zip(self.scope.as_deref())
    }

    pub(in crate::session_ledger) fn permits_baseline_sign_in(&self, grants: &InboxGrants) -> bool {
        !grants.can_search()
            && self.inbox_limits.is_empty()
            && self.folders.is_empty()
            && self.selected.is_empty()
            && self.pending.is_none()
            && self.has_mark_permission != Some(true)
            && self.is_calendar_only != Some(true)
            && self.calendar.is_none()
    }

    fn has_live_prior_link(
        &self,
        db: &Transaction<'_>,
        now: i64,
    ) -> Result<bool, LedgerUnavailable> {
        let Some(session) = &self.session else {
            return Ok(false);
        };
        Ok(db
            .prepare("SELECT 1 FROM session WHERE session_id = ? AND expires_at > ?")?
            .exists((session, now))?)
    }

    fn version(
        &self,
        revision: &str,
        has_live_prior_link: bool,
    ) -> Result<String, LedgerUnavailable> {
        let grant = serde_json::to_string(&(revision, has_live_prior_link))
            .map_err(|_| LedgerUnavailable)?;
        // Match the field order of the decoded folder policy.
        let fields = (&self.revision, &self.review_id, &grant, &self.folders);
        sha256_hex(&serde_json::to_vec(&fields).map_err(|_| LedgerUnavailable)?)
    }

    pub(in crate::session_ledger) fn probe(
        &self,
        db: &Transaction<'_>,
        now: i64,
        revision: &str,
        keys: impl Fn(&str) -> bool,
    ) -> Result<MailProbe, LedgerUnavailable> {
        Ok(MailProbe {
            review_version: self.version(revision, self.has_live_prior_link(db, now)?)?,
            folders: self
                .folders
                .iter()
                .filter(|folder| keys(&folder.key))
                .cloned()
                .collect(),
        })
    }

    pub(in crate::session_ledger) fn review(
        &self,
        db: &Transaction<'_>,
        now: i64,
        revision: &str,
        grants: &InboxGrants,
        verified: &VerifiedMail,
    ) -> Result<MailReview, LedgerUnavailable> {
        let has_live_prior_link = self.has_live_prior_link(db, now)?;
        let version = self.version(revision, has_live_prior_link)?;
        let is_session_blocked = self.mail_blocked_sessions.as_ref().is_some_and(|sessions| {
            self.session
                .as_ref()
                .is_some_and(|session| sessions.contains(session))
        });
        let has_current_rights = has_live_prior_link
            && !is_session_blocked
            && !self.epoch.is_empty()
            && self.scope.as_deref() == Some(revision);
        let folders: Vec<_> = self
            .folders
            .iter()
            .filter(|folder| verified.includes(&version, folder))
            .cloned()
            .collect();
        let mut eligible: Vec<_> = folders.iter().map(|folder| folder.key.clone()).collect();
        if grants.can_search() {
            eligible.push("INBOX".to_owned());
        }
        Ok(MailReview {
            inbox: InboxReads::default(),
            unavailable_folders: self.folders.len() - folders.len(),
            folders,
            selected: if has_current_rights {
                self.selected.clone()
            } else {
                Vec::new()
            },
            offer: MailOffer {
                version,
                eligible,
                prepared_password: None,
                can_mark_messages: grants.can_change_read_state(),
                calendar_only: None,
                calendars: None,
                calendar_categories: None,
                calendar_creation: None,
                created_enrollment: None,
                reviewed_choice: None,
            },
            has_mark_permission: has_current_rights
                && grants.can_change_read_state()
                && self.has_mark_permission == Some(true),
            has_live_prior_link,
            calendar: None,
        })
    }

    pub(in crate::session_ledger) fn suggestions_withdrawn(&self) -> bool {
        self.suggestions_withdrawn.is_some()
    }

    pub(in crate::session_ledger) fn suggestion_session(&self, revision: &str) -> Option<&str> {
        let (session, scope) = self.session_binding()?;
        (!self.suggestions_withdrawn() && !self.epoch.is_empty() && scope == revision)
            .then_some(session)
    }

    // Use the enrolled holder's authenticated record for the initial page
    // even after session expiry. The POST path calls review() afresh and
    // must only retain rights backed by a live link.
    pub(in crate::session_ledger) fn suggest_previous_choices(
        &self,
        review: &mut MailReview,
        revision: &str,
        grants: &InboxGrants,
    ) {
        // Revoking just one access token leaves its family live. Never
        // display the live rights copied by review() as defaults in that case.
        review.selected.clear();
        review.has_mark_permission = false;
        let Some(session) = self.suggestion_session(revision) else {
            return;
        };
        if self.blocks_mail(session) {
            return;
        }
        review.inbox = self
            .inbox_limits
            .iter()
            .find(|limit| limit.0.session == session)
            .map_or(InboxReads::offered(grants), |limit| {
                limit.0.reads.0.intersect(InboxReads::offered(grants))
            });
        review.selected = self
            .selected
            .iter()
            .filter(|item| {
                review.offer.eligible.contains(&item.key)
                    && (item.key != "INBOX"
                        || inbox_search_choices(grants)
                            .into_iter()
                            .flatten()
                            .any(|choice| choice.value() == item.choice))
            })
            .cloned()
            .collect();
        review.has_mark_permission =
            grants.can_change_read_state() && self.has_mark_permission == Some(true);
    }

    pub(in crate::session_ledger) fn add_calendar_review(
        &self,
        revision: &str,
        review: &mut MailReview,
        evidence: &[(&CalendarEvidence, String)],
    ) {
        let calendars = evidence
            .iter()
            .map(|(evidence, id)| {
                self.review_calendar(revision, id, &evidence.name, evidence.ceiling, |grant| {
                    grant.is_for(
                        &evidence.enrollment,
                        &evidence.collection,
                        evidence.combined,
                    )
                })
            })
            .collect();
        review.calendar = Some(CalendarReview { calendars });
        review.offer.calendar_only = Some(True);
        let selected = review
            .calendar
            .as_ref()
            .and_then(CalendarReview::selected)
            .map(|choice| choice.id.as_str());
        review.offer.review_selection(evidence, selected);
        review.offer.calendars = Some(
            evidence
                .iter()
                .map(|(evidence, id)| Object(evidence.offer(id.clone())))
                .collect(),
        );
    }

    pub(in crate::session_ledger) fn offered_calendars(
        &self,
        revision: &str,
        offer: &MailOffer,
        stock: Option<&StockOffer>,
    ) -> Option<CalendarReview> {
        let calendars = offer
            .calendars
            .as_ref()?
            .iter()
            .map(|Object(option)| {
                let mut calendar = self.review_calendar(
                    revision,
                    &option.id,
                    &option.name,
                    option.ceiling(stock),
                    |grant| option.matches_grant(grant),
                );
                if let Some(selected) = &offer.reviewed_choice {
                    calendar.selected = CalendarPermissions::default();
                    calendar.preselected = selected == &option.id;
                }
                calendar
            })
            .collect();
        Some(CalendarReview { calendars })
    }

    fn review_calendar(
        &self,
        revision: &str,
        id: &str,
        name: &str,
        ceiling: CalendarPermissions,
        matches_grant: impl Fn(&CalendarGrant) -> bool,
    ) -> ReviewedCalendar {
        let can_suggest = self.suggestion_session(revision).is_some();
        let retained = |candidate: Option<&CalendarGrant>| {
            candidate
                .filter(|grant| can_suggest && matches_grant(grant))
                .map_or_else(CalendarPermissions::default, |grant| {
                    grant.permissions().retained(ceiling)
                })
        };
        let (selected, _) =
            CalendarDeletionHistory::separate_from(retained(self.calendar.as_ref()));
        let (_, previously_approved_deletion) = CalendarDeletionHistory::separate_from(retained(
            self.prior_calendar.as_ref().or(self.calendar.as_ref()),
        ));
        ReviewedCalendar {
            id: id.to_owned(),
            name: name.to_owned(),
            ceiling,
            selected,
            previously_approved_deletion,
            preselected: false,
        }
    }

    pub(in crate::session_ledger) fn mail_starts_off(
        &self,
        db: &Transaction<'_>,
        now: i64,
    ) -> Result<bool, LedgerUnavailable> {
        if let Some(off) = self.is_calendar_only {
            return Ok(off);
        }
        Ok(self
            .live_sessions(db, now)?
            .iter()
            .all(|id| self.blocks_mail(id)))
    }

    fn live_sessions(
        &self,
        db: &Transaction<'_>,
        now: i64,
    ) -> Result<Vec<String>, LedgerUnavailable> {
        let sql = if crate::session_ledger::storage::has_mixed_schema(db)? {
            "SELECT session_id FROM session WHERE expires_at > ?
               AND session_id NOT IN (SELECT session_id FROM account_session) LIMIT 257"
        } else {
            "SELECT session_id FROM session WHERE expires_at > ? LIMIT 257"
        };
        let mut query = db.prepare(sql)?;
        let ids = query
            .query_map([now], |row| row.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        if ids.len() > 256 {
            return Err(LedgerUnavailable);
        }
        Ok(ids)
    }

    pub(in crate::session_ledger) fn blocks_mail(&self, id: &str) -> bool {
        self.is_calendar_only == Some(true)
            || self
                .mail_blocked_sessions
                .as_ref()
                .is_some_and(|blocked| blocked.iter().any(|session| session == id))
    }

    fn retire_unfinished(db: &Transaction<'_>, keep: &str) -> Result<(), LedgerUnavailable> {
        // Older requests must not finish a mail approval after withdrawal.
        let sql = if crate::session_ledger::storage::has_mixed_schema(db)? {
            "DELETE FROM authorization_code WHERE code_hash <> ? AND session_id IS NULL
               AND code_hash NOT IN (SELECT code_hash FROM account_authorization)"
        } else {
            "DELETE FROM authorization_code WHERE code_hash <> ? AND session_id IS NULL"
        };
        db.execute(sql, [keep])?;
        pending::retire_browser_transactions(db)
    }

    pub(in crate::session_ledger) fn replace_password(
        &mut self,
        db: &Transaction<'_>,
        password: &str,
    ) -> Result<(), LedgerUnavailable> {
        let pending = self.pending.as_mut().ok_or(LedgerUnavailable)?;
        Self::retire_unfinished(db, &pending.code)?;
        db.execute(
            "DELETE FROM session
             WHERE session_id NOT IN (SELECT session_id FROM account_session)",
            [],
        )?;
        // This approval was just verified against the replacement credential.
        pending.requires_prior_link = None;
        self.session = None;
        self.scope = None;
        self.previous_connection = None;
        self.inbox_limits.clear();
        self.mail_blocked_sessions = None;
        self.selected.clear();
        self.has_mark_permission = None;
        self.calendar = None;
        self.prior_calendar = None;
        self.epoch = nonce()?;
        self.replacement_credential = Some(Object(super::ReplacementCredential {
            password: password.to_owned(),
            reference_id: nonce()?,
        }));
        Ok(())
    }

    pub(in crate::session_ledger) fn confirm_calendar(
        &mut self,
        db: &Transaction<'_>,
        now: i64,
        grant: Option<CalendarGrant>,
        mail_is_off: bool,
    ) -> Result<(), LedgerUnavailable> {
        let code = &self.pending.as_ref().ok_or(LedgerUnavailable)?.code;
        if mail_is_off {
            Self::retire_unfinished(db, code)?;
        }
        let blocked: Vec<_> = self
            .live_sessions(db, now)?
            .into_iter()
            .filter(|id| mail_is_off || self.blocks_mail(id))
            .collect();
        self.mail_blocked_sessions = (!blocked.is_empty()).then_some(blocked);
        let retained = self
            .calendar
            .as_ref()
            .zip(grant.as_ref())
            .and_then(|(existing, requested)| existing.retained(requested));
        if self.calendar != retained || mail_is_off {
            self.epoch = nonce()?;
        }
        // Approval can withdraw a right immediately. Keep the last exchanged
        // deletion history separate until the replacement code is redeemed.
        if self.prior_calendar.is_none()
            && !self.suggestions_withdrawn()
            && self.calendar != retained
        {
            self.prior_calendar = self
                .calendar
                .as_ref()
                .filter(|grant| {
                    let rights = grant.permissions();
                    rights.delete || rights.task_delete
                })
                .cloned();
        }
        self.calendar = retained;
        if mail_is_off {
            self.is_calendar_only = Some(true);
        }
        let pending = self.pending.as_mut().ok_or(LedgerUnavailable)?;
        pending.calendar_only = Some(mail_is_off);
        pending.calendar = grant;
        Ok(())
    }

    fn accepts(
        &self,
        offer: &MailOffer,
        grants: &InboxGrants,
        key: &str,
        choice: MailChoice,
    ) -> bool {
        if !offer.eligible.iter().any(|offered| offered == key) {
            return false;
        }
        if key == "INBOX" {
            return grants.can_search()
                && (choice == MailChoice::Off
                    || inbox_search_choices(grants).contains(&Some(choice)));
        }
        self.folders
            .iter()
            .find(|folder| folder.key == key)
            .is_some_and(|folder| {
                choice == MailChoice::Off || folder.permissions(choice.value()).is_some()
            })
    }

    pub(in crate::session_ledger) fn choice_probe(
        &self,
        db: &Transaction<'_>,
        now: i64,
        revision: &str,
        grants: &InboxGrants,
        offer: &MailOffer,
        choices: &BTreeMap<String, MailChoice>,
    ) -> Result<Option<MailProbe>, LedgerUnavailable> {
        let probe = self.probe(db, now, revision, |key| {
            choices
                .get(key)
                .is_some_and(|choice| *choice != MailChoice::Off)
        })?;
        let are_choices_offered = choices
            .iter()
            .all(|(key, choice)| self.accepts(offer, grants, key, *choice));
        Ok((probe.review_version == offer.version && are_choices_offered).then_some(probe))
    }

    pub(in crate::session_ledger) fn approve(
        &self,
        offer: &MailOffer,
        current: &MailReview,
        grants: &InboxGrants,
        choices: &BTreeMap<String, MailChoice>,
        requests_mark_permission: bool,
    ) -> bool {
        let can_mark = offer.allows_marking(grants);
        offer.version == current.offer.version
            && (!requests_mark_permission || can_mark)
            && choices.iter().all(|(key, choice)| {
                self.accepts(offer, grants, key, *choice)
                    && (*choice == MailChoice::Off || current.offer.eligible.contains(key))
            })
    }

    pub(in crate::session_ledger) fn is_pending_current(
        &self,
        db: &Transaction<'_>,
        now: i64,
        revision: &str,
        grants: &InboxGrants,
    ) -> Result<bool, LedgerUnavailable> {
        let Some(pending) = &self.pending else {
            return Ok(false);
        };
        let are_inbox_choices_allowed = pending.selected.iter().all(|item| {
            item.key != "INBOX"
                || inbox_search_choices(grants)
                    .into_iter()
                    .flatten()
                    .any(|choice| choice.value() == item.choice)
        });
        Ok(pending.scope == revision
            && are_inbox_choices_allowed
            && (pending.requests_mark_permission != Some(true) || grants.can_change_read_state())
            && (pending.requires_prior_link != Some(true) || self.has_live_prior_link(db, now)?)
            && db
                .prepare(
                    "SELECT 1 FROM authorization_code
                     WHERE code_hash = ? AND session_id IS NULL AND expires_at > ?",
                )?
                .exists((&pending.code, now))?)
    }

    pub(in crate::session_ledger) fn pending_probe(
        &self,
        db: &Transaction<'_>,
        now: i64,
        revision: &str,
    ) -> Result<MailProbe, LedgerUnavailable> {
        self.probe(db, now, revision, |key| {
            self.pending
                .as_ref()
                .is_some_and(|pending| pending.selected.iter().any(|item| item.key == key))
        })
    }

    pub(in crate::session_ledger) fn has_verified_pending(
        &self,
        db: &Transaction<'_>,
        now: i64,
        revision: &str,
        verified: &VerifiedMail,
    ) -> Result<bool, LedgerUnavailable> {
        let probe = self.pending_probe(db, now, revision)?;
        Ok(probe
            .folders
            .iter()
            .all(|folder| verified.includes(&probe.review_version, folder)))
    }

    pub(in crate::session_ledger) fn retire_pending(
        &mut self,
        db: &Transaction<'_>,
    ) -> Result<(), LedgerUnavailable> {
        if let Some(pending) = self.pending.take() {
            db.execute(
                "DELETE FROM authorization_code WHERE code_hash = ? AND session_id IS NULL",
                [&pending.code],
            )?;
        }
        Ok(())
    }

    pub(in crate::session_ledger) fn confirm(
        &mut self,
        current: MailReview,
        choices: &BTreeMap<String, MailChoice>,
        requests_mark_permission: bool,
        revision: &str,
        code: String,
        draft: Option<PendingDraft>,
    ) -> Result<(), LedgerUnavailable> {
        let selected: Vec<_> = choices
            .iter()
            .filter(|(_, choice)| **choice != MailChoice::Off)
            .map(|(key, choice)| Selection {
                key: key.clone(),
                choice: choice.value().to_owned(),
            })
            .collect();
        // Withdrawals affect the old session now. Additions need the new token.
        let mut retained: Vec<_> = current
            .selected
            .iter()
            .filter_map(|item| {
                let proposed = selected.iter().find(|next| next.key == item.key)?;
                if proposed.choice == item.choice || proposed.choice == "full" {
                    Some(item.clone())
                } else if item.choice == "full" {
                    Some(proposed.clone())
                } else if item.key != "INBOX" {
                    Some(Selection {
                        key: item.key.clone(),
                        choice: "list".to_owned(),
                    })
                } else {
                    None
                }
            })
            .collect();
        // An unchanged INBOX choice can remain a suggestion after the old
        // session expires, even if the replacement code is never exchanged.
        if !current.has_live_prior_link
            && let Some(session) = self.suggestion_session(revision)
            && !self.blocks_mail(session)
            && let Some(inbox) = self
                .selected
                .iter()
                .find(|item| item.key == "INBOX" && selected.contains(item))
        {
            retained.push(inbox.clone());
        }
        if retained != self.selected {
            self.epoch = nonce()?;
        }
        self.selected = retained;
        self.has_mark_permission =
            (current.has_mark_permission && requests_mark_permission).then_some(true);
        self.pending = Some(PendingMail {
            inbox: None,
            code,
            draft,
            scope: revision.to_owned(),
            selected,
            requests_mark_permission: requests_mark_permission.then_some(true),
            requires_prior_link: current.has_live_prior_link.then_some(true),
            calendar_only: None,
            calendar: None,
        });
        Ok(())
    }

    // Older holder forms bundled the operator's reads. Preserve that bundle
    // only for a live, still eligible legacy approval. Otherwise the old
    // fields can request only the reads required for their selected actions.
    pub(in crate::session_ledger) fn legacy_inbox(
        &self,
        current: &MailReview,
        revision: &str,
        grants: &InboxGrants,
        choices: &BTreeMap<String, MailChoice>,
        mark: bool,
    ) -> InboxReads {
        if self.inbox_limits.is_empty()
            && current.has_live_prior_link
            && self
                .session_binding()
                .is_some_and(|(id, scope)| scope == revision && !self.blocks_mail(id))
        {
            return InboxReads::offered(grants);
        }
        let search = choices.get("INBOX").copied().unwrap_or(MailChoice::Off);
        InboxReads {
            list: mark || search != MailChoice::Off,
            body: search == MailChoice::Full,
        }
    }

    pub(in crate::session_ledger) fn accepts_inbox(
        &self,
        reads: Option<InboxReads>,
        grants: &InboxGrants,
        choices: &BTreeMap<String, MailChoice>,
        mark: bool,
    ) -> bool {
        // Older reviews bundled listing and body access. Never allow a
        // legacy submission to undo an explicit per-session restriction.
        let Some(reads) = reads else {
            return self.inbox_limits.is_empty();
        };
        let search = choices.get("INBOX").copied().unwrap_or(MailChoice::Off);
        reads == reads.intersect(InboxReads::offered(grants))
            && (reads.list || (!mark && search == MailChoice::Off))
            && (reads.body || search != MailChoice::Full)
    }

    pub(in crate::session_ledger) fn confirm_inbox(
        &mut self,
        db: &Transaction<'_>,
        now: i64,
        requested: InboxReads,
    ) -> Result<(), LedgerUnavailable> {
        // Apply withdrawals when the holder approves. Only the exchanged code
        // can give the new session more than any of its predecessors.
        let mut limits = Vec::new();
        let mut sessions = self.live_sessions(db, now)?;
        // An expired approval can still supply defaults until the next exchange.
        if let Some(prior) = &self.session
            && !sessions.contains(prior)
        {
            sessions.push(prior.clone());
        }
        for id in sessions {
            let reads = self
                .inbox_limits
                .iter()
                .find(|limit| limit.0.session == id)
                .map_or(requested, |limit| limit.0.reads.0.intersect(requested));
            limits.push(Object(super::SessionReads {
                session: id,
                reads: Object(reads),
            }));
        }
        self.inbox_limits = limits;
        self.pending.as_mut().ok_or(LedgerUnavailable)?.inbox = Some(requested);
        Ok(())
    }

    pub(in crate::session_ledger) fn activate(
        &mut self,
        db: &Transaction<'_>,
        now: i64,
        session: &str,
    ) -> Result<(), LedgerUnavailable> {
        let pending = self.pending.take().ok_or(LedgerUnavailable)?;
        if self.is_calendar_only == Some(true) && pending.calendar_only == Some(false) {
            Self::retire_unfinished(db, &pending.code)?;
            let blocked: Vec<_> = self
                .live_sessions(db, now)?
                .into_iter()
                .filter(|prior| prior != session)
                .collect();
            self.mail_blocked_sessions = (!blocked.is_empty()).then_some(blocked);
        }
        if let Some(reads) = pending.inbox {
            let live = self.live_sessions(db, now)?;
            self.inbox_limits
                .retain(|limit| live.contains(&limit.0.session));
            self.inbox_limits.push(Object(super::SessionReads {
                session: session.to_owned(),
                reads: Object(reads),
            }));
        }
        self.is_calendar_only = pending.calendar_only.or(self.is_calendar_only);
        self.prior_calendar = None;
        self.calendar = pending.calendar;
        self.session = Some(session.to_owned());
        self.previous_connection = None;
        self.suggestions_withdrawn = None;
        self.scope = Some(pending.scope);
        self.selected = pending.selected;
        self.has_mark_permission = pending.requests_mark_permission;
        self.epoch = nonce()?;
        Ok(())
    }

    pub(in crate::session_ledger) fn save(
        &mut self,
        db: &Transaction<'_>,
        mail_key: &[u8; 32],
    ) -> Result<(), LedgerUnavailable> {
        self.review_id = nonce()?;
        save_record(db, mail_key, self)
    }
}

fn save_record(
    db: &Transaction<'_>,
    mail_key: &[u8; 32],
    contents: &impl Serialize,
) -> Result<(), LedgerUnavailable> {
    let record = seal_record(mail_key, contents)?;
    let changed = db.execute(
        "UPDATE mail_consent SET record = ? WHERE singleton = 1",
        [record],
    )?;
    if changed != 1 {
        return Err(LedgerUnavailable);
    }
    Ok(())
}

pub(in crate::session_ledger) fn initial_record(
    mail_key: &[u8; 32],
) -> Result<Vec<u8>, LedgerUnavailable> {
    let empty = serde_json::json!({
        "revision": "none", "epoch": "none", "reviewId": nonce()?,
        "folders": [], "selected": [],
    });
    seal_record(mail_key, &empty)
}

fn seal_record(
    mail_key: &[u8; 32],
    contents: &impl Serialize,
) -> Result<Vec<u8>, LedgerUnavailable> {
    let mut iv = [0; NONCE_BYTES];
    SystemRandom::new()
        .fill(&mut iv)
        .map_err(|_| LedgerUnavailable)?;
    let mut record = vec![0; NONCE_BYTES + TAG_BYTES];
    serde_json::to_writer(&mut record, contents).map_err(|_| LedgerUnavailable)?;
    if record.len() as i64 > MAX_RECORD_BYTES {
        return Err(LedgerUnavailable);
    }
    let key = UnboundKey::new(&AES_256_GCM, mail_key).map_err(|_| LedgerUnavailable)?;
    let tag = LessSafeKey::new(key)
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(iv),
            Aad::empty(),
            &mut record[NONCE_BYTES + TAG_BYTES..],
        )
        .map_err(|_| LedgerUnavailable)?;
    record[..NONCE_BYTES].copy_from_slice(&iv);
    record[NONCE_BYTES..NONCE_BYTES + TAG_BYTES].copy_from_slice(tag.as_ref());
    Ok(record)
}

/// An explicit withdrawal is distinct from normal expiry. Preserve the
/// authorization record, including any other pending exchange and the rights
/// of any surviving tokens. Only a new exchange can reset this marker.
pub(in crate::session_ledger) fn withdraw_suggestions(
    db: &Transaction<'_>,
    mail_key: &[u8; 32],
    session: &str,
) -> Result<(), LedgerUnavailable> {
    // A missing or unreadable record cannot offer choices. Do not let it
    // prevent the caller from withdrawing the credential itself.
    let Ok(Some(mut saved)) = super::read(db, mail_key) else {
        return Ok(());
    };
    let withdraw_mail =
        saved.session.as_deref() == Some(session) && saved.suggestions_withdrawn.is_none();
    let withdraw_connection = saved
        .previous_connection
        .as_mut()
        .filter(|Object(previous)| previous.session == session)
        .and_then(|Object(previous)| previous.stored_scope.take())
        .is_some();
    if withdraw_mail {
        saved.suggestions_withdrawn = Some(True);
        saved.prior_calendar = None;
    }
    if withdraw_mail || withdraw_connection {
        saved.review_id = Some(nonce()?);
        save_record(db, mail_key, &saved)?;
    }
    Ok(())
}

pub(in crate::session_ledger) fn revoke(
    db: &Transaction<'_>,
    mail_key: &[u8; 32],
) -> Result<(), LedgerUnavailable> {
    let Some(saved) = super::read(db, mail_key)? else {
        return Ok(());
    };
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct RevokedMail {
        #[serde(skip_serializing_if = "Option::is_none")]
        replacement_credential: Option<Object<super::ReplacementCredential>>,
        revision: String,
        folders: Vec<MailFolder>,
        epoch: String,
        review_id: String,
        selected: [(); 0],
    }
    let revoked = RevokedMail {
        replacement_credential: saved.replacement_credential,
        revision: saved.revision,
        folders: saved
            .folders
            .into_iter()
            .map(|Object(folder)| folder)
            .collect(),
        epoch: nonce()?,
        review_id: nonce()?,
        selected: [],
    };
    save_record(db, mail_key, &revoked)
}

fn nonce() -> Result<String, LedgerUnavailable> {
    let mut bytes = [0; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| LedgerUnavailable)?;
    let mut id = String::with_capacity(32);
    for byte in bytes {
        write!(id, "{byte:02x}").map_err(|_| LedgerUnavailable)?;
    }
    Ok(id)
}
