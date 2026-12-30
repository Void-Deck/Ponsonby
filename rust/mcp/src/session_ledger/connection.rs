// SPDX-License-Identifier: AGPL-3.0-only

//! One mailbox holder, one client and one immutable deployment registration.
//! A login marker is spent before provider I/O. After identity verification,
//! the ledger binds the displayed INBOX grant to a different browser cookie.

mod calendar;
mod drafts;
mod exchange;
pub(crate) use calendar::{
    CalendarSetupReview, CalendarSubmission, CalendarTarget, CombinedCalendar,
};
pub(crate) use drafts::{
    DraftCandidate, DraftOffer, DraftReviewProbe, ReviewedDraft, VerifiedDraft,
};
pub(super) use exchange::ApprovedCode;
pub(crate) use exchange::{Issuance, Redemption};

use super::{
    LedgerUnavailable, NotificationChoices, SessionLedger, hash_fields,
    mail_consent::{
        self, BrowserMail, CalendarEvidence, MailOffer, MailProbe, MailReview, Object, StockOffer,
        VerifiedMail,
    },
    pending::{self, BrowserProof, ConsentPayload},
    renewal, sha256_hex,
    storage::require_active_request,
};
use crate::authorization::browser::{is_canonical_32_byte_base64url, login::valid_client_state};
use crate::{
    authorization::{
        AuthorizationRequest, BrowserClient, canonical_scope, consent::MailChoice, fresh_id,
    },
    grant_snapshot::DraftGrant,
    inbox_grants::InboxGrants,
    outbox::enrollment,
};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, Error as _, IgnoredAny, SeqAccess, Visitor},
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fmt};

/// All operations run under the current grant lock. No network calls here.
pub(crate) struct Connection<'a> {
    pub ledger: &'a SessionLedger,
    pub client: BrowserClient<'a>,
    pub revision: &'a str,
    pub grants: InboxGrants,
    pub can_offer_private_folders: bool,
    pub draft_exclusions: Option<(enrollment::Settings<'a>, Option<DraftGrant<'a>>)>,
    pub mail_key: &'a [u8; 32],
    pub now: fn() -> Option<i64>,
    pub combined: Option<CombinedCalendar<'a>>,
    pub existing: Option<crate::calendar_claim::setup::ExistingAuthority<'a>>,
    pub requires_calendar_review: bool,
    pub offers_notifications: bool,
}

pub(crate) struct Review {
    pub cookie: String,
    pub csrf: String,
    pub remaining: i64,
    pub scope: &'static str,
    pub offers_notifications: bool,
    pub connection: super::ConnectionChoices,
    pub mail: Option<MailReview>,
    pub draft: Option<DraftOffer>,
    pub draft_declined: bool,
    pub calendar_setup: CalendarSetupReview,
}

#[derive(Default)]
pub(crate) struct ConsentEvidence {
    pub(crate) mail: VerifiedMail,
    pub(crate) draft: Option<VerifiedDraft>,
    pub(crate) calendar: Vec<CalendarEvidence>,
}

// Ponsonby appends the draft, task and mail offers after these seven slots.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Offer {
    client: String,
    uri: String,
    pub(super) challenge: String,
    resource: String,
    pub(super) scope: String,
    pub(super) downstream: Option<String>,
    pub(super) revision: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) offers_notifications: bool,
    #[serde(skip)]
    restart: Option<OriginalReviewRestart>,
}

struct OriginalReviewRestart {
    browser_hash: String,
    mail_version: String,
}

impl Offer {
    pub(super) fn new(
        request: &AuthorizationRequest<'_>,
        revision: &str,
        offers_notifications: bool,
    ) -> Self {
        Self {
            client: request.client_id().to_owned(),
            uri: request.redirect_uri().to_owned(),
            challenge: request.code_challenge().to_owned(),
            resource: request.resource().to_owned(),
            scope: request.scope().to_owned(),
            downstream: request.client_state().map(str::to_owned),
            revision: revision.to_owned(),
            offers_notifications,
            restart: None,
        }
    }

    fn browser_fields(&self) -> Vec<Value> {
        vec![
            json!(self.client),
            json!(self.uri),
            json!(self.challenge),
            json!(self.resource),
            json!(self.scope),
            json!(self.downstream),
        ]
    }
}

struct RecordedReview {
    request: Offer,
    draft: Option<DraftOffer>,
    mail: Option<MailOffer>,
    stock: Option<StockOffer>,
}

impl RecordedReview {
    fn restore(clear: &[u8]) -> Option<Self> {
        struct OfferVisitor;

        impl<'de> Visitor<'de> for OfferVisitor {
            type Value = RecordedReview;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an INBOX consent offer")
            }

            fn visit_seq<S: SeqAccess<'de>>(self, mut fields: S) -> Result<Self::Value, S::Error> {
                fn required<'de, S: SeqAccess<'de>, T: Deserialize<'de>>(
                    fields: &mut S,
                ) -> Result<T, S::Error> {
                    fields
                        .next_element()?
                        .ok_or_else(|| de::Error::custom("incomplete INBOX consent offer"))
                }

                let mut offer = Offer {
                    client: required(&mut fields)?,
                    uri: required(&mut fields)?,
                    challenge: required(&mut fields)?,
                    resource: required(&mut fields)?,
                    scope: required(&mut fields)?,
                    downstream: required(&mut fields)?,
                    revision: required(&mut fields)?,
                    offers_notifications: false,
                    restart: None,
                };
                let Some(draft) = fields.next_element::<Option<Object<DraftOffer>>>()? else {
                    return Ok(RecordedReview {
                        request: offer,
                        draft: None,
                        mail: None,
                        stock: None,
                    });
                };
                let Some(stock) = fields.next_element::<Option<Object<StockOffer>>>()? else {
                    // Ponsonby ends a draft-only offer at the eighth slot.
                    let Some(Object(draft)) = draft else {
                        return Err(S::Error::custom("missing draft-only offer"));
                    };
                    return Ok(RecordedReview {
                        request: offer,
                        draft: Some(draft),
                        mail: None,
                        stock: None,
                    });
                };
                let mail: Option<Object<MailOffer>> = required(&mut fields)?;
                offer.offers_notifications = fields.next_element()?.unwrap_or_default();
                if fields.next_element::<IgnoredAny>()?.is_some() {
                    return Err(S::Error::custom("extra consent fields"));
                }
                if mail
                    .as_ref()
                    .is_some_and(|Object(mail)| !mail.is_supported())
                    || stock.is_some()
                        != mail
                            .as_ref()
                            .is_some_and(|Object(mail)| mail.has_calendar_categories())
                    || stock
                        .as_ref()
                        .is_some_and(|Object(stock)| !stock.is_supported())
                {
                    return Err(S::Error::custom("invalid consent offer"));
                }
                Ok(RecordedReview {
                    request: offer,
                    draft: draft.map(|Object(draft)| draft),
                    mail: mail.map(|Object(mail)| mail),
                    stock: stock.map(|Object(stock)| stock),
                })
            }
        }

        let mut decoder = serde_json::Deserializer::from_slice(clear);
        let offer = decoder.deserialize_seq(OfferVisitor).ok()?;
        decoder.end().ok()?;
        (clear.len() <= pending::review_limit(offer.mail.as_ref())).then_some(offer)
    }
}

pub(crate) enum Decision<'a> {
    Deny,
    Allow {
        renew: bool,
        notifications: NotificationChoices,
        replacement_password: Option<&'a str>,
        inbox: Option<crate::inbox_grants::InboxReads>,
        requests_mark_permission: bool,
        choices: &'a BTreeMap<String, MailChoice>,
        calendar: Option<CalendarSubmission<'a>>,
        draft: Option<&'a str>,
        has_draft_choice: bool,
    },
    Unavailable,
}

pub(crate) enum DecisionOutcome<T> {
    Redirect(T),
    ChooseDraftFolder,
    DraftFolderUnavailable,
}

pub(super) struct ReviewRecord {
    pub(super) sealed: Vec<u8>,
    pub(super) expires_at: i64,
    pub(super) account: bool,
}

enum MailLedger {
    Legacy,
    Supported(Box<BrowserMail>),
    Unsupported,
}

pub(crate) fn asks_for_mail(
    choices: &BTreeMap<String, MailChoice>,
    requests_mark_permission: bool,
) -> bool {
    requests_mark_permission || choices.values().any(|choice| *choice != MailChoice::Off)
}

pub(super) fn nonce() -> Result<String, LedgerUnavailable> {
    fresh_id().ok_or(LedgerUnavailable)
}

impl Connection<'_> {
    pub(super) fn accepts_notifications(
        &self,
        offer: &Offer,
        renew: bool,
        choices: NotificationChoices,
    ) -> bool {
        choices == NotificationChoices::NONE
            || (self.offers_notifications
                && offer.offers_notifications
                && (renew || offer.scope == super::OFFLINE))
    }

    fn permits_baseline_notifications(&self, choices: NotificationChoices) -> bool {
        !choices.requires_details()
            && !choices.tasks()
            && (!choices.inbox() || self.grants.can_list())
    }

    pub(super) fn clock(&self) -> Result<i64, LedgerUnavailable> {
        (self.now)().filter(|t| *t > 0).ok_or(LedgerUnavailable)
    }

    fn current_mail(
        &self,
        db: &Transaction<'_>,
        now: i64,
    ) -> Result<MailLedger, LedgerUnavailable> {
        self.mail_for_code(db, now, None)
    }

    fn mail_for_code(
        &self,
        db: &Transaction<'_>,
        now: i64,
        exchange_code: Option<&str>,
    ) -> Result<MailLedger, LedgerUnavailable> {
        let Some(saved) = mail_consent::read(db, self.mail_key)? else {
            return Ok(MailLedger::Legacy);
        };
        let Some(mail) = saved.into_browser_mail(
            self.can_offer_private_folders,
            self.requires_calendar_review,
            self.combined
                .as_ref()
                .map(|binding| (binding.enrollment, binding.collection)),
        ) else {
            return Ok(MailLedger::Unsupported);
        };
        // Some draft decisions bind the destination only in
        // the grant hash. Separate-list grants need the exact stock binding.
        let mut is_current_draft_exchange = false;
        let mut is_pending_inbox_exchange = false;
        if let Some(pending) = mail.pending() {
            let binding: Option<(String, Option<String>)> = db
                .query_row(
                    "SELECT grant_hash, (
                        SELECT grant_hash FROM task_authorization WHERE code_hash = ?1
                     ) FROM authorization_code WHERE code_hash = ?1",
                    [&pending.code],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            if let Some((grant, task_grant)) = binding {
                if !self.matches_list_binding(task_grant.as_deref())? {
                    return Ok(MailLedger::Unsupported);
                }
                let matches_exchange = exchange_code == Some(&pending.code);
                let is_inbox = self.is_inbox_grant(&grant, &pending.scope)?;
                is_pending_inbox_exchange = matches_exchange
                    && pending.scope == self.revision
                    && grant == self.declined(self.revision)?;
                if pending.scope == self.revision && !is_inbox {
                    let matches_draft = pending.calendar_only != Some(true)
                        && self.current_draft_grant(&pending.scope)?.as_deref() == Some(&grant);
                    if pending.draft.is_none()
                        && !matches_draft
                        && (exchange_code.is_some()
                            || !self.can_review_after_draft_replacement(&grant)?)
                    {
                        return Ok(MailLedger::Unsupported);
                    }
                    is_current_draft_exchange = matches_draft && matches_exchange;
                }
            }
        }
        if let Some((session, scope)) = mail.session_binding() {
            let binding: Option<(String, Option<String>)> = db
                .query_row(
                    "SELECT grant_hash, (
                        SELECT grant_hash FROM task_session WHERE session_id = ?1
                     ) FROM session WHERE session_id = ?1 AND expires_at > ?2",
                    params![session, now],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            // Ponsonby leaves the old grant hash on the prior link. Its
            // identity is the live session named by the authenticated mail
            // record. A fresh holder review can preserve that link and offer
            // new choices after a recorded switch. It confers no authority
            // on the retired hash. Token exchange still requires its own
            // matching current pending code and provider evidence for drafts.
            if let Some((grant, task_grant)) = binding
                && (!self.matches_list_binding(task_grant.as_deref())?
                    || (!is_current_draft_exchange
                        && !mail.blocks_mail(session)
                        && scope == self.revision
                        && !self.is_inbox_grant(&grant, scope)?
                        && self.current_draft_grant(scope)?.as_deref() != Some(&grant)
                        && ((exchange_code.is_some() && !is_pending_inbox_exchange)
                            || !self.can_review_after_draft_replacement(&grant)?)))
            {
                return Ok(MailLedger::Unsupported);
            }
        }
        Ok(MailLedger::Supported(Box::new(mail)))
    }

    fn retire_replaced_draft_pending(
        &self,
        db: &Transaction<'_>,
        mail: &mut BrowserMail,
    ) -> Result<(), LedgerUnavailable> {
        let Some(pending) = mail.pending() else {
            return Ok(());
        };
        let grant: Option<String> = db.query_row(
            "SELECT grant_hash FROM authorization_code WHERE code_hash = ? AND session_id IS NULL",
            [&pending.code],
            |row| row.get(0),
        ).optional()?;
        if let Some(grant) = grant
            && !self.is_inbox_grant(&grant, &pending.scope)?
            && self.current_draft_grant(&pending.scope)?.as_deref() != Some(&grant)
            && self.can_review_after_draft_replacement(&grant)?
        {
            mail.retire_pending(db)?;
            mail.save(db, self.mail_key)?;
        }
        Ok(())
    }

    /// A frozen draft-only code and review have no mail offer to compare.
    /// They can authorize the bound draft folder alongside baseline INBOX.
    fn permits_draft_only(&self, mail: &BrowserMail) -> bool {
        !self.requires_calendar_review
            && !self.grants.can_change_read_state()
            && mail.permits_baseline_sign_in(&self.grants)
    }

    fn retire_stale_pending(
        &self,
        db: &Transaction<'_>,
        now: i64,
        mail: &mut BrowserMail,
    ) -> Result<(), LedgerUnavailable> {
        if mail.pending().is_some()
            && !mail.is_pending_current(db, now, self.revision, &self.grants)?
        {
            mail.retire_pending(db)?;
            mail.save(db, self.mail_key)?;
        }
        Ok(())
    }

    pub(super) fn is_inbox_grant(
        &self,
        hash: &str,
        revision: &str,
    ) -> Result<bool, LedgerUnavailable> {
        Ok(hash == self.grant(revision)? || hash == self.declined(revision)?)
    }

    pub(super) fn grant(&self, revision: &str) -> Result<String, LedgerUnavailable> {
        let issuer = self.client.issuer;
        hash_fields(&[
            &self.ledger.holder,
            "grant",
            issuer.client_id,
            issuer.resource,
            revision,
        ])
    }

    fn holder_connection_choices(
        &self,
        db: &Transaction<'_>,
        mail: &BrowserMail,
    ) -> Result<super::ConnectionChoices, LedgerUnavailable> {
        let revision = self.revision;
        if let Some(previous) = &mail.previous_connection {
            let binding = self.suggestion_binding()?;
            return Ok(previous
                .stored_scope
                .as_deref()
                .filter(|_| previous.binding == binding)
                .map(super::ConnectionChoices::from_previous_scope)
                .unwrap_or_default());
        }
        let Some(session) = mail.suggestion_session(revision) else {
            return Ok(Default::default());
        };
        // Before display history was saved, only the exact session identified
        // by the enrolled mail record can supply the missing preferences.
        let prior: Option<(String, String)> = db
            .query_row(
                "SELECT grant_hash, scope FROM session WHERE session_id=?",
                [session],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((grant, scope)) = prior
            && (self.is_inbox_grant(&grant, revision)?
                || self.current_draft_grant(revision)?.as_deref() == Some(&grant))
        {
            return Ok(super::ConnectionChoices::from_previous_scope(&scope));
        }
        Ok(Default::default())
    }

    pub(super) fn suggestion_binding(&self) -> Result<String, LedgerUnavailable> {
        hash_fields(&[
            "ponsonby/account-suggestions/v1",
            &self.grant(self.revision)?,
            self.client.issuer.issuer,
            self.client.redirect_uri,
        ])
    }

    // Explicitly decline drafts even if a legacy global Outbox policy exists.
    fn declined(&self, revision: &str) -> Result<String, LedgerUnavailable> {
        self.draft_grant(revision, None)
    }

    fn draft_grant(
        &self,
        revision: &str,
        enrollment: Option<&str>,
    ) -> Result<String, LedgerUnavailable> {
        let issuer = self.client.issuer;
        let bytes = serde_json::to_vec(&(
            &self.ledger.holder,
            "grant",
            issuer.client_id,
            issuer.resource,
            revision,
            "draft-folder",
            enrollment,
        ))
        .map_err(|_| LedgerUnavailable)?;
        sha256_hex(&bytes)
    }

    pub(super) fn exchange_hash(&self, challenge: &str) -> Result<String, LedgerUnavailable> {
        hash_fields(&[
            &self.ledger.holder,
            &super::tool_review::bind("code-exchange"),
            &self.grant(self.revision)?,
            self.client.redirect_uri,
            challenge,
        ])
    }

    pub(super) fn state(&self, state: &str) -> Result<String, LedgerUnavailable> {
        hash_fields(&[&self.ledger.holder, "state", state])
    }

    pub(super) fn cookie(&self, token: &str) -> Result<String, LedgerUnavailable> {
        hash_fields(&[
            &self.ledger.holder,
            &super::tool_review::bind("consent-cookie/idle-v1"),
            token,
        ])
    }

    pub(crate) fn review(
        &self,
        login: &BrowserProof<'_>,
        request: &AuthorizationRequest<'_>,
        expires: i64,
        evidence: ConsentEvidence,
        calendar_setup: CalendarSetupReview,
    ) -> Result<Option<Review>, LedgerUnavailable> {
        let offer = Offer::new(request, self.revision, self.offers_notifications);
        self.review_original(login, &offer, expires, evidence, calendar_setup, None)
    }

    /// A replacement has already passed the provider login check for this proof.
    pub(crate) fn review_original(
        &self,
        login: &BrowserProof<'_>,
        request: &Offer,
        expires: i64,
        evidence: ConsentEvidence,
        calendar_setup: CalendarSetupReview,
        replacement: Option<&str>,
    ) -> Result<Option<Review>, LedgerUnavailable> {
        if !self.matches(request) || request.revision != self.revision {
            return Ok(None);
        }
        let restarting = request.restart.as_ref();
        if restarting.is_some() != replacement.is_some()
            || replacement.is_some_and(|password| {
                !self.ledger.is_migrated() || !super::accounts::valid_password(password)
            })
        {
            return Ok(None);
        }
        let cookie = nonce()?;
        let holder = &self.ledger.holder;
        let ConsentEvidence {
            mail: mut verified,
            draft,
            calendar,
        } = evidence;
        if let Some(draft) = &draft {
            draft.exclude_aliases(&mut verified);
        }
        self.ledger.file.write_request(holder, |db| {
            self.with_verified_mail(db, verified, |db, verified| {
                require_active_request()?;
                let now = self.clock()?;
                pending::purge_expired(db, now)?;
                let state = self.state(login.state)?;
                let browser = sha256_hex(login.token.as_bytes())?;
                if restarting.is_some_and(|restart| restart.browser_hash != browser) {
                    return Ok(None);
                }
                if !self.is_login_current(db, &state, &browser, expires, now)? {
                    return Ok(None);
                }
                let ledger = self.current_mail(db, now)?;
                let draft = match (&ledger, draft) {
                    (MailLedger::Supported(mail), evidence) => {
                        let observed = match evidence {
                            Some(VerifiedDraft::Review(observed)) => observed,
                            _ => Vec::new(),
                        };
                        self.draft_offer(db, now, observed, mail)?
                    }
                    _ => None,
                };
                let mut connection = super::ConnectionChoices::default();
                let mut mail = match ledger {
                    MailLedger::Legacy if self.requires_calendar_review || restarting.is_some() => {
                        return Ok(None);
                    }
                    MailLedger::Legacy => None,
                    MailLedger::Unsupported => return Ok(None),
                    MailLedger::Supported(mut mail) => {
                        let prior = mail.probe(db, now, self.revision, |_| true)?;
                        let is_current_restart = restarting
                            .is_none_or(|restart| restart.mail_version == prior.review_version);
                        if !is_current_restart
                            || (!prior.folders.is_empty() && verified.probe != prior)
                        {
                            return Ok(None);
                        }
                        if restarting.is_none() {
                            self.retire_stale_pending(db, now, &mut mail)?;
                            self.retire_replaced_draft_pending(db, &mut mail)?;
                        }
                        connection = self.holder_connection_choices(db, &mail)?;
                        if !self.ledger.is_migrated()
                            && !self.requires_calendar_review
                            && self.draft_permissions().is_none()
                            && !self.grants.can_change_read_state()
                            && mail.permits_baseline_sign_in(&self.grants)
                        {
                            None
                        } else {
                            // This transaction may have retired an expired pending code.
                            // That changes the review ID, but preserves these folder bindings.
                            let verified = VerifiedMail {
                                probe: mail.probe(db, now, self.revision, |_| true)?,
                                keys: verified.keys.clone(),
                            };
                            let mut review =
                                mail.review(db, now, self.revision, &self.grants, &verified)?;
                            mail.suggest_previous_choices(&mut review, self.revision, &self.grants);
                            if self.requires_calendar_review {
                                let choices = self.reviewable_calendars(&calendar)?;
                                mail.add_calendar_review(self.revision, &mut review, &choices);
                                if !review.offer.has_calendar_choices() {
                                    review.offer.calendar_creation = calendar_setup.offer.clone();
                                }
                            }
                            Some(review)
                        }
                    }
                };
                if expires <= self.clock()? {
                    return Ok(None);
                }
                let proof = BrowserProof {
                    state: login.state,
                    token: &cookie,
                };
                let csrf = proof.csrf()?;
                if let Some(mail) = &mut mail {
                    mail.offer.prepared_password = replacement.map(str::to_owned);
                }
                let offers_notifications =
                    request.offers_notifications && self.offers_notifications;
                let sealed = proof.seal_review(
                    holder,
                    request.browser_fields(),
                    ConsentPayload {
                        revision: self.revision,
                        offers_notifications,
                        draft_offer: draft.as_ref(),
                        mail_offer: mail.as_ref().map(|mail| &mail.offer),
                        stock_offer: calendar
                            .iter()
                            .find_map(|evidence| evidence.stock.as_ref())
                            .filter(|_| {
                                mail.as_ref()
                                    .is_some_and(|mail| mail.offer.has_calendar_categories())
                            }),
                    },
                )?;
                if let Some(mail) = &mut mail {
                    mail.offer.prepared_password = None;
                }
                require_active_request()?;
                let changed = db.execute(
                    "UPDATE browser_authorization SET browser_hash=?,request=?
                 WHERE state_hash=? AND browser_hash=? AND request IS NULL AND expires_at=?",
                    params![self.cookie(&cookie)?, sealed, state, browser, expires],
                )?;
                Ok((changed == 1).then_some(Review {
                    cookie,
                    csrf,
                    remaining: expires - now,
                    scope: canonical_scope(&request.scope).ok_or(LedgerUnavailable)?,
                    offers_notifications,
                    connection,
                    mail,
                    draft,
                    draft_declined: false,
                    calendar_setup,
                }))
            })
        })
    }

    pub(crate) fn decide<T>(
        &self,
        proof: &BrowserProof<'_>,
        decision: Decision<'_>,
        evidence: ConsentEvidence,
        redirect: impl FnOnce(Option<String>, Option<&str>) -> T,
    ) -> Result<Option<DecisionOutcome<T>>, LedgerUnavailable> {
        let holder = &self.ledger.holder;
        let ConsentEvidence {
            mail: mut verified,
            draft: observed_draft,
            calendar: observed_calendar,
        } = evidence;
        if let Some(draft) = &observed_draft {
            draft.exclude_aliases(&mut verified);
        }
        // Acquire after opening the sign-in write transaction, and hold
        // through its commit so retirement cannot overtake an approval.
        let mut calendar_hold = None;
        let denied = matches!(decision, Decision::Deny);
        let change = |db: &Transaction<'_>| {
            let mut switch = None;
            let result = self.with_verified_mail(db, verified, |db, verified| {
                if !denied {
                    require_active_request()?;
                }
                let now = self.clock()?;
                pending::purge_expired(db, now)?;
                let state = self.state(proof.state)?;
                let Some(mut record) = self.review_record(db, proof, &state, now)? else {
                    return Ok(None);
                };
                // Spend authenticated decisions, including stale and denied reviews.
                if db.execute(
                    "DELETE FROM browser_authorization WHERE state_hash = ?",
                    [state],
                )? != 1
                {
                    return Err(LedgerUnavailable);
                }
                let clear = proof.open(holder, "consent", &mut record.sealed)?;
                let Some(RecordedReview {
                    request: offer,
                    mail: mail_offer,
                    stock: stock_offer,
                    draft: draft_offer,
                }) = RecordedReview::restore(clear)
                else {
                    return Ok(None);
                };
                if !self.matches(&offer) {
                    return Ok(None);
                }
                let mut chose_offered_folder = false;
                let code = match decision {
                    Decision::Deny => None,
                    Decision::Unavailable => return Ok(None),
                    Decision::Allow {
                        renew,
                        notifications,
                        replacement_password,
                        inbox,
                        requests_mark_permission,
                        choices,
                        calendar,
                        draft,
                        has_draft_choice,
                    } => {
                        let can_replace_password = replacement_password.is_none_or(|password| {
                            self.ledger.is_migrated()
                                && mail_offer.is_some()
                                && inbox.is_some()
                                && super::accounts::valid_password(password)
                        });
                        if !can_replace_password {
                            return Ok(None);
                        }
                        if let Some(staged) = mail_offer
                            .as_ref()
                            .and_then(|offer| offer.prepared_password.as_deref())
                            && replacement_password != Some(staged)
                        {
                            return Ok(None);
                        }
                        if (renew && offer.scope != crate::authorization::INTERACTIVE)
                            || offer.revision != self.revision
                            || (inbox.is_some() && mail_offer.is_none())
                            || self.requires_calendar_review != calendar.is_some()
                            || mail_offer
                                .as_ref()
                                .is_some_and(MailOffer::has_calendar_picker)
                                != calendar.is_some()
                        {
                            return Ok(None);
                        }
                        if !self.accepts_notifications(&offer, renew, notifications) {
                            return Ok(None);
                        }
                        let needs_draft_choice = !has_draft_choice
                            && draft_offer
                                .as_ref()
                                .is_some_and(DraftOffer::requires_choice);
                        chose_offered_folder = draft
                            .zip(draft_offer.as_ref())
                            .is_some_and(|(id, offer)| offer.existing(id).is_some());
                        match (self.current_mail(db, now)?, mail_offer) {
                            (MailLedger::Legacy, None)
                                if draft.is_none()
                                    && draft_offer.is_none()
                                    && !requests_mark_permission
                                    && choices.is_empty()
                                    && self.permits_baseline_notifications(notifications) =>
                            {
                                Some(self.issue(db, now, self.approve_code(&offer, renew, notifications)?, None)?)
                            }
                            (MailLedger::Supported(mut mail), None)
                                if draft.is_none()
                                    && draft_offer.is_none()
                                    && !requests_mark_permission
                                    && choices.is_empty()
                                    && self.permits_baseline_notifications(notifications) =>
                            {
                                self.retire_stale_pending(db, now, &mut mail)?;
                                if !mail.permits_baseline_sign_in(&self.grants) {
                                    return Ok(None);
                                }
                                Some(self.issue(db, now, self.approve_code(&offer, renew, notifications)?, None)?)
                            }
                            (MailLedger::Supported(mail), None)
                                if draft_offer.is_some()
                                    && !requests_mark_permission
                                    && choices.is_empty()
                                    && self.permits_draft_only(&mail)
                                    && self.permits_baseline_notifications(notifications) =>
                            {
                                if needs_draft_choice {
                                    return Ok(Some((
                                        DecisionOutcome::ChooseDraftFolder,
                                        record.expires_at,
                                    )));
                                }
                                self.with_approved_draft(
                                    draft,
                                    draft_offer.as_ref(),
                                    observed_draft,
                                    |accepted| {
                                        require_active_request()?;
                                        let now = self.clock()?;
                                        if record.expires_at <= now {
                                            return Ok(None);
                                        }
                                        let grant = accepted
                                            .apply(db, self.declined(self.revision)?, &mut switch)?
                                            .map(|(grant, _)| grant);
                                        self.issue(db, now, self.approve_code(&offer, renew, notifications)?, grant).map(Some)
                                    },
                                )?
                            }
                            (MailLedger::Supported(mut mail), Some(mail_offer)) => {
                                let current =
                                    mail.review(db, now, self.revision, &self.grants, verified)?;
                                let inbox = inbox.or_else(|| {
                                    (self.ledger.is_migrated() && calendar.is_none()).then(|| {
                                        mail.legacy_inbox(
                                            &current,
                                            self.revision,
                                            &self.grants,
                                            choices,
                                            requests_mark_permission,
                                        )
                                    })
                                });
                                if !mail.accepts_inbox(
                                    inbox,
                                    &self.grants,
                                    choices,
                                    requests_mark_permission,
                                ) || !mail.approve(
                                    &mail_offer,
                                    &current,
                                    &self.grants,
                                    choices,
                                    requests_mark_permission,
                                ) {
                                    return Ok(None);
                                }
                                let observed = calendar.and_then(|request| {
                                    let option = request.offered(&mail_offer)?;
                                    observed_calendar
                                        .iter()
                                        .find(|evidence| evidence.matches(option))
                                });
                                let calendar_grant = if let Some(calendar) = calendar {
                                    let Some(grant) = calendar.selection(
                                        &mail_offer,
                                        stock_offer.as_ref(),
                                        observed,
                                    ) else {
                                        return Ok(None);
                                    };
                                    grant
                                } else {
                                    None
                                };
                                let mail_is_off = match (calendar, inbox) {
                                    (Some(_), Some(reads)) => {
                                        !reads.list
                                            && !reads.body
                                            && draft.is_none()
                                            && !asks_for_mail(choices, requests_mark_permission)
                                    }
                                    (Some(calendar), None) => calendar.mail_is_off(
                                        &mail,
                                        db,
                                        now,
                                        asks_for_mail(choices, requests_mark_permission),
                                    )?,
                                    (None, _) => false,
                                };
                                let can_list = !mail_is_off && self.grants.can_list()
                                    && inbox.is_none_or(|reads| reads.list);
                                let has_details = calendar_grant.as_ref().is_some_and(|grant| grant.permissions().details);
                                if (notifications.inbox() && !can_list)
                                    || (notifications.requires_details() && !has_details)
                                    || (notifications.tasks() && !calendar_grant.as_ref().is_some_and(|grant| grant.permissions().task_read))
                                {
                                    return Ok(None);
                                }
                                if !mail_is_off && needs_draft_choice {
                                    return Ok(Some((
                                        DecisionOutcome::ChooseDraftFolder,
                                        record.expires_at,
                                    )));
                                }

                                let empty = BTreeMap::new();
                                let allowed = if mail_is_off { &empty } else { choices };
                                let issue = |draft: drafts::DraftApproval| -> Result<
                                        Option<String>,
                                        LedgerUnavailable,
                                    > {
                                        if let Some(evidence) = observed {
                                            let Some(current) = self.current_calendar(evidence)
                                            else {
                                                return Ok(None);
                                            };
                                            current.prepare_commit(db)?;
                                            calendar_hold = Some(current);
                                        }
                                        require_active_request()?;
                                        let now = self.clock()?;
                                        if record.expires_at <= now {
                                            return Ok(None);
                                        }
                                        // The sealed stock offer is present only when
                                        // this page offered the category-bearing Tasks section.
                                        if let Some(stock) = stock_offer.filter(|_| {
                                            observed.is_none_or(|evidence| evidence.combined)
                                        }) {
                                            stock.withdraw(
                                                db,
                                                holder,
                                                &offer.client,
                                                &offer.resource,
                                            )?;
                                        }
                                        let (grant, destination) = match draft.apply(
                                            db,
                                            self.declined(self.revision)?,
                                            &mut switch,
                                        )? {
                                            Some((grant, destination)) => {
                                                (Some(grant), Some(destination))
                                            }
                                            None => (None, None),
                                        };
                                        mail.retire_pending(db)?;
                                        let approval = self.approve_code(&offer, renew, notifications)?;
                                        mail.confirm(
                                            current,
                                            allowed,
                                            !mail_is_off && requests_mark_permission,
                                            self.revision,
                                            sha256_hex(approval.value.as_bytes())?,
                                            destination,
                                        )?;
                                        if let Some(password) = replacement_password {
                                            mail.replace_password(db, password)?;
                                        }
                                        let code = self.issue(db, now, approval, grant)?;
                                        if let Some(reads) = inbox {
                                            mail.confirm_inbox(db, now, reads)?;
                                        }
                                        if calendar.is_some() {
                                            mail.confirm_calendar(
                                                db,
                                                now,
                                                calendar_grant,
                                                mail_is_off,
                                            )?;
                                        }
                                        mail.save(db, self.mail_key)?;
                                        Ok(Some(code))
                                    };
                                if mail_is_off {
                                    // The calendar review's mail block covers all active
                                    // mail and draft credentials through later opt-ins.
                                    issue(drafts::DraftApproval::NoGrant)?
                                } else {
                                    self.with_approved_draft(
                                        draft,
                                        draft_offer.as_ref(),
                                        observed_draft,
                                        issue,
                                    )?
                                }
                            }
                            _ => return Ok(None),
                        }
                    }
                };
                let outcome = if chose_offered_folder && code.is_none() {
                    DecisionOutcome::DraftFolderUnavailable
                } else {
                    DecisionOutcome::Redirect(redirect(code, offer.downstream.as_deref()))
                };
                Ok(Some((outcome, record.expires_at)))
            })?;
            let Some((outcome, expires)) = result else {
                return Ok(None);
            };
            if let Some(switch) = switch {
                require_active_request()?;
                self.activate_draft(switch, expires)?;
            }
            Ok(Some(outcome))
        };
        let result = self.ledger.file.write_checked(holder, || !denied, change);
        drop(calendar_hold);
        result
    }

    pub(super) fn is_login_current(
        &self,
        db: &Transaction<'_>,
        state: &str,
        browser: &str,
        expires: i64,
        now: i64,
    ) -> Result<bool, LedgerUnavailable> {
        Ok(expires > now
            && db
                .prepare(
                    "SELECT 1 FROM browser_authorization
             WHERE state_hash=? AND browser_hash=? AND request IS NULL AND expires_at=?",
                )?
                .exists(params![state, browser, expires])?)
    }

    pub(crate) fn login_probe(
        &self,
        proof: &BrowserProof<'_>,
        expires: i64,
        folder_key: Option<&str>,
    ) -> Result<Option<MailProbe>, LedgerUnavailable> {
        self.with_mail_probe(folder_key, |db| {
            let now = self.clock()?;
            let state = self.state(proof.state)?;
            let browser = sha256_hex(proof.token.as_bytes())?;
            if !self.is_login_current(db, &state, &browser, expires, now)? {
                return Ok(None);
            }
            match self.current_mail(db, now)? {
                MailLedger::Supported(mail) => {
                    mail.probe(db, now, self.revision, |_| true).map(Some)
                }
                MailLedger::Legacy | MailLedger::Unsupported => Ok(None),
            }
        })
    }

    pub(super) fn review_record(
        &self,
        db: &Transaction<'_>,
        proof: &BrowserProof<'_>,
        state: &str,
        now: i64,
    ) -> Result<Option<ReviewRecord>, LedgerUnavailable> {
        Ok(self
            .read_review_record(db, proof, state, now)?
            .filter(|record| !record.account))
    }

    pub(super) fn read_review_record(
        &self,
        db: &Transaction<'_>,
        proof: &BrowserProof<'_>,
        state: &str,
        now: i64,
    ) -> Result<Option<ReviewRecord>, LedgerUnavailable> {
        let sql = if self.ledger.is_migrated() {
            "SELECT substr(request, 1, ?), expires_at, account_review IS NOT NULL
             FROM browser_authorization
             WHERE state_hash=? AND browser_hash=? AND request IS NOT NULL AND expires_at>?"
        } else {
            "SELECT substr(request, 1, ?), expires_at, 0 FROM browser_authorization
             WHERE state_hash=? AND browser_hash=? AND request IS NOT NULL AND expires_at>?"
        };
        Ok(db
            .query_row(
                sql,
                params![pending::READ_LIMIT, state, self.cookie(proof.token)?, now],
                |r| {
                    Ok(ReviewRecord {
                        sealed: r.get(0)?,
                        expires_at: r.get(1)?,
                        account: self.ledger.is_server() || r.get(2)?,
                    })
                },
            )
            .optional()?)
    }

    pub(crate) fn consent_probe(
        &self,
        proof: &BrowserProof<'_>,
        choices: &BTreeMap<String, MailChoice>,
        requests_mark_permission: bool,
        folder_key: Option<&str>,
    ) -> Result<Option<MailProbe>, LedgerUnavailable> {
        self.with_mail_probe(folder_key, |db| {
            let now = self.clock()?;
            let state = self.state(proof.state)?;
            let Some(mut record) = self.review_record(db, proof, &state, now)? else {
                return Ok(None);
            };
            let clear = proof.open(&self.ledger.holder, "consent", &mut record.sealed)?;
            let Some(RecordedReview {
                request: offer,
                mail: Some(mail_offer),
                ..
            }) = RecordedReview::restore(clear)
            else {
                return Ok(None);
            };
            if !self.matches(&offer)
                || offer.revision != self.revision
                || (requests_mark_permission && !mail_offer.allows_marking(&self.grants))
            {
                return Ok(None);
            }
            match self.current_mail(db, now)? {
                MailLedger::Supported(mail) => {
                    mail.choice_probe(db, now, self.revision, &self.grants, &mail_offer, choices)
                }
                MailLedger::Legacy | MailLedger::Unsupported => Ok(None),
            }
        })
    }

    fn with_mail_probe(
        &self,
        folder_key: Option<&str>,
        inspect: impl FnOnce(&Transaction<'_>) -> Result<Option<MailProbe>, LedgerUnavailable>,
    ) -> Result<Option<MailProbe>, LedgerUnavailable> {
        self.ledger.file.read(&self.ledger.holder, |db| {
            let Some(probe) = inspect(db)? else {
                return Ok(None);
            };
            let Some(key) = folder_key else {
                return Ok(Some(probe));
            };
            let Some(folder) = probe.folders.iter().find(|folder| folder.key == key) else {
                return Ok(None);
            };
            let Some((settings, enrollment)) = &self.draft_exclusions else {
                return Ok(None);
            };
            let Some(target) = folder.target() else {
                return Ok(None);
            };
            let is_available = settings
                .with_exclusions(enrollment.map(|grant| grant.enrollment), |excluded| {
                    !excluded.contains(target, folder.provider_id.as_deref())
                })
                .unwrap_or(false);
            Ok(is_available.then_some(probe))
        })
    }

    /// The sign-in transaction precedes draft setup, even when no selection
    /// database exists yet. Keep the selection read open through the decision.
    fn with_verified_mail<T>(
        &self,
        sign_in: &Transaction<'_>,
        mut verified: VerifiedMail,
        apply: impl FnOnce(&Transaction<'_>, &VerifiedMail) -> Result<T, LedgerUnavailable>,
    ) -> Result<T, LedgerUnavailable> {
        if verified.keys.is_empty() {
            return apply(sign_in, &verified);
        }
        let mut apply = Some(apply);
        if let Some((settings, enrollment)) = &self.draft_exclusions {
            let result =
                settings.with_exclusions(enrollment.map(|grant| grant.enrollment), |excluded| {
                    verified.keys.retain(|key| {
                        verified.probe.folders.iter().any(|folder| {
                            folder.key == *key
                                && folder.target().is_some_and(|target| {
                                    !excluded.contains(target, folder.provider_id.as_deref())
                                })
                        })
                    });
                    apply.take().ok_or(LedgerUnavailable)?(sign_in, &verified)
                });
            if let Some(result) = result {
                return result;
            }
        }
        // A late selection verification failure rolls the sign-in transaction
        // back. Only missing evidence before the effect permits an empty result.
        let apply = apply.ok_or(LedgerUnavailable)?;
        verified.keys.clear();
        apply(sign_in, &verified)
    }

    pub(super) fn matches(&self, review: &Offer) -> bool {
        review.client == self.client.issuer.client_id
            && review.uri == self.client.redirect_uri
            && review.resource == self.client.issuer.resource
            && canonical_scope(&review.scope) == Some(review.scope.as_str())
            && is_canonical_32_byte_base64url(&review.challenge)
            && valid_client_state(review.downstream.as_deref())
    }

    pub(super) fn reserve_code(
        &self,
        db: &Transaction<'_>,
        now: i64,
    ) -> Result<(), LedgerUnavailable> {
        db.execute(
            "DELETE FROM authorization_code WHERE expires_at <= ?",
            [now],
        )?;
        let count: i64 =
            db.query_row("SELECT count(*) FROM authorization_code", [], |r| r.get(0))?;
        if count >= 256 {
            return Err(LedgerUnavailable);
        }
        Ok(())
    }

    fn issue(
        &self,
        db: &Transaction<'_>,
        now: i64,
        code: ApprovedCode,
        draft_grant: Option<String>,
    ) -> Result<String, LedgerUnavailable> {
        self.reserve_code(db, now)?;
        db.execute(
            "INSERT INTO authorization_code(code_hash, grant_hash, exchange_hash, scope, expires_at)
             VALUES (?, ?, ?, ?, ?)",
            params![
                sha256_hex(code.value.as_bytes())?, draft_grant.unwrap_or(self.declined(self.revision)?),
                code.exchange, code.scope,
                renewal::code_expiry(now)?
            ],
        )?;
        Ok(code.value)
    }
}
