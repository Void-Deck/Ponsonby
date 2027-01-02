// SPDX-License-Identifier: AGPL-3.0-only

//! Project saved decisions without exposing folder names, calendar IDs,
//! credentials or identifiers from the session ledger to the browser.

use super::{Connection, LedgerUnavailable, Owner, mail_consent};
use crate::{
    inbox_grants::{InboxGrants, InboxReads, ListField, SearchField},
    session_ledger::{
        InboxConsent, NotificationChoices, SearchChoice, calendar_consent::CalendarPermissions,
        hash_fields, renewal, sha256_hex, tool_review,
    },
};
use rusqlite::{Transaction, params};
use serde::Serialize;

pub(crate) struct Card {
    pub(super) fingerprint: String,
    pub(crate) id: String,
    pub(crate) account: bool,
    pub(crate) choice: String,
    pub(crate) number: usize,
    pub(crate) expires: i64,
    pub(crate) renewable: bool,
    pub(crate) rolling: bool,
    pub(crate) access: Option<Access>,
    pub(crate) alerts: NotificationChoices,
}

#[derive(Default, Serialize)]
pub(crate) struct Access {
    pub list: bool,
    pub previews: bool,
    pub body: bool,
    pub read_state: bool,
    pub search: SearchChoice,
    pub other_folders: FolderAccess,
    pub drafts: Option<(bool, bool)>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub send_requests: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub approved_submission: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub save_sent_copy: bool,
    pub calendar: CalendarPermissions,
}

#[derive(Default, Serialize)]
pub(crate) struct FolderAccess {
    pub list: usize,
    pub open: usize,
    pub search: usize,
    pub full_text: usize,
}

impl FolderAccess {
    fn include(&mut self, grants: &InboxGrants) {
        self.list += usize::from(grants.can_list());
        self.open += usize::from(grants.can_open_body());
        self.search += usize::from(grants.can_search());
        self.full_text += usize::from(grants.searches(SearchField::Body));
    }
}

struct Session {
    id: String,
    grant: String,
    scope: String,
    expires: i64,
    renewable: bool,
}

impl Connection<'_> {
    pub(super) fn session_cards(
        &self,
        db: &Transaction<'_>,
        owner: &Owner,
        now: i64,
    ) -> Result<Vec<Card>, LedgerUnavailable> {
        let (relation, subject) = match owner {
            Owner::Original if !self.ledger.accepts_accounts() => ("session", None),
            Owner::Original => ("session LEFT JOIN account_session USING(session_id)", None),
            Owner::Account(subject) => (
                "session JOIN account_session USING(session_id)",
                Some(subject),
            ),
        };
        let filter = if self.ledger.accepts_accounts() {
            "account_session.subject IS ?2"
        } else {
            "?2 IS NULL"
        };
        let sql = format!(
            "SELECT session.session_id,grant_hash,scope,expires_at,
                EXISTS(SELECT 1 FROM refresh_token WHERE session_id=session.session_id AND used=0)
             FROM {relation} WHERE expires_at > ?1 AND {filter}
             ORDER BY expires_at DESC,session.session_id LIMIT 257"
        );
        let sessions = db
            .prepare(&sql)?
            .query_map(params![now, subject], |row| {
                Ok(Session {
                    id: row.get(0)?,
                    grant: row.get(1)?,
                    scope: row.get(2)?,
                    expires: row.get(3)?,
                    renewable: row.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        if sessions.len() > 256 {
            return Err(LedgerUnavailable);
        }
        let mut cards = Vec::with_capacity(sessions.len());
        let mail = if subject.is_none() && !sessions.is_empty() {
            mail_consent::read(db, self.mail_key)?
        } else {
            None
        };
        for session in sessions {
            let access = match subject {
                Some(subject) => self
                    .managed_approval(db, &self.account_keys()?, subject, &session.id)?
                    .map(|p| {
                        let mut other_folders = FolderAccess::default();
                        for folder in &p.mail.folders {
                            other_folders.include(&folder.rights.inbox().ok_or(LedgerUnavailable)?);
                        }
                        Ok::<_, LedgerUnavailable>(Access {
                            list: p.list,
                            previews: p.list
                                && p.preview.unwrap_or(true)
                                && self.grants.lists(ListField::Preview),
                            body: p.body,
                            read_state: p.read_state,
                            search: p.search,
                            other_folders,
                            drafts: p.mail.draft.as_ref().map(|d| (d.read, d.write)),
                            send_requests: self.ledger.mailbox_owners()
                                && p.mail.send_request_destination().is_some(),
                            approved_submission: self.ledger.mailbox_owners()
                                && p.mail.approved_submission(),
                            save_sent_copy: self.ledger.mailbox_owners()
                                && p.mail.sent_destination().is_some(),
                            calendar: p
                                .calendar
                                .selected
                                .map(|c| c.permissions)
                                .unwrap_or_default(),
                        })
                    })
                    .transpose()?,
                None => self.original_access(&session, mail.as_ref())?,
            }
            .filter(|_| tool_review::current(&session.scope));
            let alerts = renewal::notification_scope(&session.scope)
                .filter(|_| session.renewable)
                .zip(access.as_ref())
                .map_or(NotificationChoices::NONE, |((_, choices), rights)| {
                    choices.restricted_to(
                        rights.list && self.grants.can_list(),
                        rights.calendar.details,
                        rights.calendar.task_read,
                    )
                });
            // An unrelated session may expire or a tool call may extend the
            // inactivity deadline during review. Neither changes authority.
            // Confirmation checks the current deadlines separately.
            let fingerprint = hash_fields(&[
                "connection-review-v1",
                subject.map_or("", String::as_str),
                &session.id,
                &session.grant,
                &session.scope,
                if session.renewable { "renew" } else { "fixed" },
                &sha256_hex(&serde_json::to_vec(&access).map_err(|_| LedgerUnavailable)?)?,
            ])?;
            cards.push(Card {
                fingerprint,
                id: session.id,
                account: subject.is_some(),
                choice: String::new(),
                number: cards.len() + 1,
                expires: session.expires,
                renewable: session.renewable,
                rolling: renewal::rolling_scope(&session.scope).is_some(),
                access,
                alerts,
            });
        }
        Ok(cards)
    }

    fn original_access(
        &self,
        session: &Session,
        mail: Option<&mail_consent::SavedMail>,
    ) -> Result<Option<Access>, LedgerUnavailable> {
        let drafts = if self.is_inbox_grant(&session.grant, self.revision)? {
            None
        } else if self.current_draft_grant(self.revision)?.as_ref() == Some(&session.grant) {
            self.draft_permissions()
        } else {
            return Ok(None);
        };
        let offered = InboxReads::offered(&self.grants);
        let mut access = Access {
            list: offered.list,
            body: offered.body,
            drafts,
            ..Default::default()
        };
        if let Some(mail) = mail {
            let (consent, saved) = mail.inbox_consent(
                &session.id,
                self.revision,
                self.grants.can_change_read_state(),
            );
            if let Some(choice) = saved.calendar {
                access.calendar = CalendarPermissions {
                    availability: choice.availability,
                    details: choice.details,
                    location: choice.location,
                    write: choice.write,
                    delete: choice.delete,
                    task_read: choice.task_categories.is_some(),
                    task_write: choice.task_write,
                    task_delete: choice.task_delete,
                    task_categories: choice.task_categories == Some(true),
                };
            }
            if matches!(consent, InboxConsent::Blocked { .. }) {
                access.list = false;
                access.body = false;
                access.drafts = None;
            } else {
                let reads = saved.inbox.unwrap_or(offered).intersect(offered);
                access.list = reads.list;
                access.body = reads.body;
                access.read_state = reads.list && saved.read_state;
                access.search = saved.search;
                for folder in &saved.folders {
                    access.other_folders.include(&folder.permissions);
                }
            }
        }
        access.previews = access.list && self.grants.lists(ListField::Preview);
        Ok(Some(access))
    }
}
