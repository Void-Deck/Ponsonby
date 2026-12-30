// SPDX-License-Identifier: AGPL-3.0-only

//! Reopen provider access for one locally authorized notification family.

use super::Endpoint;
use crate::{
    http::trial_callback::notification::Kind,
    request_budget,
    session_ledger::NotificationKind,
    stored_session::{Principal, StoredSearch, notifications::Binding},
};

impl Endpoint {
    pub(super) fn notification_retired(&self, binding: &str, kind: Kind) -> bool {
        let Some(binding) = Binding::parse(binding) else {
            return false;
        };
        let kind = match kind {
            Kind::Arrival => NotificationKind::Inbox,
            Kind::Reminder => NotificationKind::Reminders,
            Kind::TaskChange => NotificationKind::Tasks,
            Kind::AppointmentChange => NotificationKind::AppointmentChanges,
        };
        let family_retired = self
            .grants
            .with_current(|snapshot| match binding.principal {
                Principal::Holder => self.sessions.holder_notification_retired(
                    binding.session_id,
                    kind,
                    snapshot,
                    &self.config.mail_key,
                    self.now,
                ),
                Principal::Account => self.sessions.account_notification_retired(
                    binding.session_id,
                    kind,
                    &snapshot.permissions,
                    &self.config.mail_key,
                    &self.config.mailbox,
                    self.now,
                ),
            })
            .is_ok_and(|retired| retired == Ok(true));
        if family_retired {
            return true;
        }

        let mut inbox = self.inbox();
        let account;
        if binding.principal == Principal::Account {
            let loaded = self.sessions.account_for_notification_family(
                binding.session_id,
                &self.config.mail_key,
                || (self.now)().unwrap_or_default(),
            );
            let Ok(Some(loaded)) = loaded else {
                return false;
            };
            account = loaded;
            if !matches!(kind, NotificationKind::Inbox)
                && self.account_calendar_setup.as_ref().is_some_and(|setup| {
                    setup.selection_replaced(
                        &self.config.reference_key,
                        &account.mailbox,
                        &account.password,
                        &account.permissions.calendar,
                    )
                })
            {
                return true;
            }
            inbox.scope.owner_id = &account.subject;
            inbox.scope.mailbox_id = &account.subject;
        }
        inbox.notification_binding_mismatched(&binding, &self.now, |choice| {
            if binding.principal != Principal::Holder || matches!(kind, NotificationKind::Inbox) {
                return false;
            }
            if choice.combined {
                return self
                    .calendar(None)
                    .is_some_and(|source| source.replaces_combined_calendar(choice));
            }
            self.calendar_setup.as_ref().is_some_and(|setup| {
                setup.existing_selection_replaced(
                    &self.config,
                    choice.enrollment,
                    choice.collection,
                )
            })
        })
    }

    pub(super) fn with_notification_access<T>(
        &self,
        binding: &str,
        inspect: impl FnOnce(&StoredSearch<'_>) -> T,
    ) -> Option<T> {
        if !self.notifications_enabled() {
            return None;
        }
        self.with_notification_authority(binding, inspect)
    }

    /// Check the stored permission independently of sender availability.
    /// Only local status reads may use this without a connected sender.
    pub(super) fn with_notification_authority<T>(
        &self,
        binding: &str,
        inspect: impl FnOnce(&StoredSearch<'_>) -> T,
    ) -> Option<T> {
        let binding = Binding::parse(binding)?;
        let now = || {
            request_budget::may_check_authority()
                .then(|| (self.now)())
                .flatten()
        };
        let mut inbox = self.inbox();
        let account = match binding.principal {
            Principal::Holder => None,
            Principal::Account => Some(
                self.sessions
                    .account_for_notification_family(
                        binding.session_id,
                        &self.config.mail_key,
                        || now().unwrap_or_default(),
                    )
                    .ok()??,
            ),
        };
        let replacement = if account.is_none() {
            self.sessions
                .original_credential(&self.config.mail_key)
                .ok()?
        } else {
            None
        };
        let password = replacement
            .as_ref()
            .map(|credential| credential.password.as_str());
        let reference_id = replacement
            .as_ref()
            .map(|credential| credential.reference_id.as_str());
        let mut imap = self.provider(password);
        if let Some(account) = &account {
            if account.mailbox.eq_ignore_ascii_case(&self.config.mailbox) {
                return None;
            }
            inbox.scope.owner_id = &account.subject;
            inbox.scope.mailbox_id = &account.subject;
            imap.username = &account.mailbox;
            imap.password = &account.password;
        }
        let session = inbox
            .bind_notification(&binding, &now)?
            .with_mail_reference_id(reference_id);
        let target;
        let account_calendar;
        let calendar = match &account {
            Some(account) => {
                account_calendar = self.account_calendar_setup.as_ref().and_then(|setup| {
                    setup.access(
                        &self.config.reference_key,
                        &account.mailbox,
                        &account.password,
                        &account.permissions.calendar,
                    )
                });
                account_calendar.as_ref().map(|access| access.source())
            }
            None => {
                target = session.existing_calendar_target();
                match &target {
                    Some((enrollment, collection)) => {
                        self.calendar_setup.as_ref().and_then(|setup| {
                            setup.existing_source(&self.config, password, enrollment, collection)
                        })
                    }
                    None => self.calendar(password),
                }
            }
        };
        let search = StoredSearch {
            session: &session,
            imap: &imap,
            calendar,
            drafts: None,
        };
        search.notification_access()?;
        Some(inspect(&search))
    }
}
