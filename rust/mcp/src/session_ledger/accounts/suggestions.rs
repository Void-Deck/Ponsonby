// SPDX-License-Identifier: AGPL-3.0-only

//! Browser defaults recorded only when an additional mailbox's code is exchanged.

use rusqlite::Transaction;
use serde::{Deserialize, Serialize};

use super::{Account, AccountKeys, Permissions, encode, no_search};
use crate::{
    account_folders::{AccountDraftChoice, AccountFolderChoice},
    inbox_grants::InboxGrants,
    session_ledger::{
        ConnectionChoices, LedgerUnavailable, SearchChoice, calendar_consent::CalendarPermissions,
        connection::Connection, sha256_hex,
    },
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PermissionSuggestions {
    binding: String,
    session: String,
    #[serde(
        rename = "previous_scope",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    stored_scope: Option<String>,
    pub(crate) inbox: InboxSuggestions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mail: Option<MailSuggestions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) calendar: Option<CalendarSuggestion>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InboxSuggestions {
    pub(crate) list: bool,
    pub(crate) body: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) preview: Option<bool>,
    #[serde(default, skip_serializing_if = "no_search")]
    pub(crate) search: SearchChoice,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) read_state: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MailSuggestions {
    pub(crate) policy: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    folders: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    draft: Option<String>,
}

impl MailSuggestions {
    pub(crate) fn selects_folder(&self, choice: &AccountFolderChoice) -> bool {
        choice_digest(choice).is_ok_and(|digest| self.folders.contains(&digest))
    }

    pub(crate) fn selects_draft(&self, choice: &AccountDraftChoice) -> bool {
        choice_digest(choice).is_ok_and(|digest| self.draft.as_ref() == Some(&digest))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CalendarSuggestion {
    pub(crate) offer: String,
    pub(crate) permissions: CalendarPermissions,
    #[serde(default, skip_serializing_if = "CalendarDeletionHistory::is_empty")]
    pub(crate) previously_approved_deletion: CalendarDeletionHistory,
}

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CalendarDeletionHistory {
    pub(crate) appointments: bool,
    pub(crate) tasks: bool,
}

impl CalendarDeletionHistory {
    pub(in crate::session_ledger) fn separate_from(
        permissions: CalendarPermissions,
    ) -> (CalendarPermissions, Self) {
        (
            CalendarPermissions {
                delete: false,
                task_delete: false,
                ..permissions
            },
            Self {
                appointments: permissions.delete,
                tasks: permissions.task_delete,
            },
        )
    }

    fn is_empty(&self) -> bool {
        !self.appointments && !self.tasks
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ApprovalEvidence {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) mail_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) calendar_offer: Option<String>,
}

impl PermissionSuggestions {
    pub(super) fn new(
        binding: String,
        session: &str,
        stored_scope: String,
        permissions: &Permissions,
        evidence: Option<&ApprovalEvidence>,
    ) -> Result<Self, LedgerUnavailable> {
        let mail = evidence
            .and_then(|e| e.mail_policy.as_ref())
            .map(|policy| -> Result<_, LedgerUnavailable> {
                Ok(MailSuggestions {
                    policy: policy.clone(),
                    folders: permissions
                        .mail
                        .folders
                        .iter()
                        .map(choice_digest)
                        .collect::<Result<_, _>>()?,
                    draft: permissions
                        .mail
                        .draft
                        .as_ref()
                        .map(choice_digest)
                        .transpose()?,
                })
            })
            .transpose()?;
        let calendar = evidence
            .and_then(|e| e.calendar_offer.as_ref())
            .zip(permissions.calendar.selected.as_ref())
            .map(|(offer, selected)| {
                let (permissions, previously_approved_deletion) =
                    CalendarDeletionHistory::separate_from(selected.permissions);
                CalendarSuggestion {
                    offer: offer.clone(),
                    permissions,
                    previously_approved_deletion,
                }
            });
        Ok(Self {
            binding,
            session: session.to_owned(),
            stored_scope: Some(stored_scope),
            inbox: InboxSuggestions {
                list: permissions.list,
                body: permissions.body,
                preview: permissions.preview,
                search: permissions.search,
                read_state: permissions.read_state,
            },
            mail,
            calendar,
        })
    }

    pub(crate) fn connection(&self) -> ConnectionChoices {
        self.stored_scope.as_deref().map_or_else(
            ConnectionChoices::default,
            ConnectionChoices::from_previous_scope,
        )
    }

    pub(crate) fn inbox(&self, ceiling: &InboxGrants) -> Option<&InboxSuggestions> {
        let choices = &self.inbox;
        let compare = Permissions {
            list: choices.list,
            body: choices.body,
            preview: choices.preview,
            search: choices.search,
            read_state: choices.read_state,
            mail: Default::default(),
            calendar: Default::default(),
        };
        compare.inbox(ceiling).map(|_| choices)
    }
}

fn choice_digest(choice: impl Serialize) -> Result<String, LedgerUnavailable> {
    sha256_hex(&encode(choice)?)
}

impl Connection<'_> {
    pub(super) fn account_review_suggestions(
        &self,
        db: &Transaction<'_>,
        keys: &AccountKeys,
        account: Account,
        offered_calendars: Option<&[String]>,
    ) -> Result<Option<PermissionSuggestions>, LedgerUnavailable> {
        let subject = account.subject.clone();
        let binding = self.suggestion_binding()?;
        let Some(mut suggestions) = account.take_suggestions(&binding) else {
            return Ok(None);
        };
        if let Some(offered) = offered_calendars {
            suggestions.calendar = suggestions
                .calendar
                .filter(|calendar| offered.contains(&calendar.offer));
        }
        let needs_deletion_history = offered_calendars.is_some()
            && suggestions
                .calendar
                .as_ref()
                .is_some_and(|calendar| calendar.previously_approved_deletion.is_empty());
        // Older encrypted records name the exact exchange. Only its
        // authenticated session can supply missing choices during an upgrade.
        if (suggestions.stored_scope.is_none() || needs_deletion_history)
            && let Some((scope, permissions)) =
                self.prior_account_approval(db, keys, &subject, &suggestions.session)?
        {
            suggestions.stored_scope.get_or_insert(scope);
            if needs_deletion_history
                && let Some(calendar) = &mut suggestions.calendar
                && let Some(selected) = permissions
                    .calendar
                    .selected
                    .filter(|selected| selected.is_valid())
            {
                let (approved, history) =
                    CalendarDeletionHistory::separate_from(selected.permissions);
                if approved == calendar.permissions {
                    calendar.previously_approved_deletion = history;
                }
            }
        }
        Ok(Some(suggestions))
    }
}

impl Account {
    pub(super) fn take_suggestions(self, binding: &str) -> Option<PermissionSuggestions> {
        self.credential
            .suggestions
            .into_iter()
            .find(|suggestions| suggestions.binding == binding)
    }

    pub(super) fn remember_suggestions(
        &mut self,
        db: &Transaction<'_>,
        keys: &AccountKeys,
        latest: PermissionSuggestions,
    ) -> Result<(), LedgerUnavailable> {
        self.credential
            .suggestions
            .retain(|saved| saved.binding != latest.binding);
        self.credential.suggestions.push(latest);
        self.save_credential(db, keys)
    }

    pub(super) fn clear_session_suggestions(
        db: &Transaction<'_>,
        keys: &AccountKeys,
        subject: &str,
        session: &str,
    ) -> Result<(), LedgerUnavailable> {
        Self::remove_suggestions(db, keys, subject, |saved| saved.session == session)
    }

    fn remove_suggestions(
        db: &Transaction<'_>,
        keys: &AccountKeys,
        subject: &str,
        remove: impl Fn(&PermissionSuggestions) -> bool,
    ) -> Result<(), LedgerUnavailable> {
        let (key, record) = Self::stored_by_subject(db, subject)?;
        // A damaged credential cannot offer suggestions. Revocation must
        // still withdraw tokens, including other accounts' usable sessions.
        let Ok(mut account) = Self::open(keys, subject.to_owned(), &key, record) else {
            return Ok(());
        };
        let previous = account.credential.suggestions.len();
        account
            .credential
            .suggestions
            .retain(|saved| !remove(saved));
        if previous != account.credential.suggestions.len() {
            account.save_credential(db, keys)?;
        }
        Ok(())
    }
}

pub(in crate::session_ledger) fn clear_suggestions(
    db: &Transaction<'_>,
    holder: &str,
    mail_key: &[u8; 32],
) -> Result<(), LedgerUnavailable> {
    let keys = AccountKeys::derive(holder, mail_key)?;
    keys.verify_installation(db)?;
    let subjects = db
        .prepare("SELECT subject FROM account")?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    for subject in subjects {
        Account::remove_suggestions(db, &keys, &subject, |_| true)?;
    }
    Ok(())
}
