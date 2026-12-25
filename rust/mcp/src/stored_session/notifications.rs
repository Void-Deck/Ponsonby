// SPDX-License-Identifier: AGPL-3.0-only

//! Revalidate a notification against the renewable family that approved it.

use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use subtle::ConstantTimeEq;

use super::{Principal, Request, RequestAuthority, StoredInbox, StoredSearch, StoredSession};
use crate::{
    authorization::browser::is_canonical_32_byte_base64url, inbox_reference::Purpose,
    mail_read::MessageKey,
};

pub(crate) struct NotificationAccess {
    pub(crate) binding: String,
    pub(crate) inbox: bool,
    pub(crate) reminders: bool,
    pub(crate) tasks: bool,
    pub(crate) appointment_changes: bool,
}

/// This private reference survives bearer rotation within the approved family.
/// The tag binds it to the current mailbox and authorization revision.
pub(crate) struct Binding<'a> {
    pub(crate) principal: Principal,
    pub(crate) session_id: &'a str,
    tag: &'a str,
}

fn principal_key(principal: Principal) -> &'static str {
    match principal {
        Principal::Holder => "h",
        Principal::Account => "a",
    }
}

impl<'a> Binding<'a> {
    pub(crate) fn parse(encoded: &'a str) -> Option<Self> {
        let (principal, rest) = encoded.split_once('.')?;
        let principal = match principal {
            "h" => Principal::Holder,
            "a" => Principal::Account,
            _ => return None,
        };
        let (session_id, tag) = rest.split_once('.')?;
        if !is_canonical_32_byte_base64url(session_id) || !is_canonical_32_byte_base64url(tag) {
            return None;
        }
        Some(Self {
            principal,
            session_id,
            tag,
        })
    }

    fn tag(
        request: &Request<'_>,
        session_id: &str,
        authorization_revision: &str,
    ) -> Option<String> {
        let scope = &request.inbox.scope;
        let fields = serde_json::to_vec(&[
            "ponsonby/notification-family/v1",
            principal_key(request.principal),
            session_id,
            scope.owner_id,
            scope.mailbox_id,
            scope.connection_id,
            authorization_revision,
        ])
        .ok()?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, request.inbox.reference_key);
        Some(BASE64_URL_SAFE_NO_PAD.encode(hmac::sign(&key, &fields)))
    }

    pub(super) fn matches(
        &self,
        request: &Request<'_>,
        authorization_revision: &str,
    ) -> Option<bool> {
        if self.principal != request.principal {
            return None;
        }
        let tag = Self::tag(request, self.session_id, authorization_revision)?;
        Some(bool::from(tag.as_bytes().ct_eq(self.tag.as_bytes())))
    }
}

impl super::CalendarSource<'_> {
    pub(crate) fn replaces_combined_calendar(
        &self,
        choice: crate::session_ledger::CalendarChoice<'_>,
    ) -> bool {
        self.with_current(|current| current && choice.combined && !self.matches(choice))
    }
}

impl<'a> StoredInbox<'a> {
    pub(crate) fn notification_binding_mismatched(
        self,
        binding: &'a Binding<'a>,
        now: &'a dyn Fn() -> Option<i64>,
        calendar_replaced: impl FnOnce(crate::session_ledger::CalendarChoice<'_>) -> bool,
    ) -> bool {
        if !self.scope.has_identifiers() {
            return false;
        }
        let request = Request {
            drafts: None,
            principal: binding.principal,
            inbox: self,
            authority: RequestAuthority::Notification(binding),
            current_time: now,
        };
        request.inspect_binding(
            |decision| Some(decision.calendar.is_some_and(calendar_replaced)),
            || Some(true),
        ) == Some(true)
    }

    pub(crate) fn bind_notification(
        self,
        binding: &'a Binding<'a>,
        now: &'a dyn Fn() -> Option<i64>,
    ) -> Option<StoredSession<'a>> {
        self.bind_authority(
            RequestAuthority::Notification(binding),
            now,
            binding.principal,
            None,
        )
    }
}

impl StoredSearch<'_> {
    pub(super) fn change_fingerprint(
        &self,
        reference: &str,
        fields: &impl serde::Serialize,
    ) -> Option<String> {
        let key = hmac::Key::new(hmac::HMAC_SHA256, self.session.request.inbox.reference_key);
        let input = serde_json::to_vec(&("ponsonby/visible-change/v1", reference, fields)).ok()?;
        Some(BASE64_URL_SAFE_NO_PAD.encode(hmac::sign(&key, &input)))
    }

    pub(crate) fn notification_access(&self) -> Option<NotificationAccess> {
        self.with_current_notifications(|access| access)
    }

    /// Allow the consumer to commit a synchronous in-memory handoff while
    /// the grants and family are still current. The callback must not do I/O.
    pub(crate) fn with_current_notifications<T>(
        &self,
        use_access: impl FnOnce(NotificationAccess) -> T,
    ) -> Option<T> {
        self.with_access(|grants, rights, latest| {
            let grants = grants?;
            let decision = latest?;
            let inbox = decision.notifications.inbox() && decision.grant.permissions.can_list();
            let current = self
                .calendar
                .as_ref()
                .is_some_and(|source| source.policy_is_current());
            if self.session.request.now()? >= decision.session_expires_at {
                return None;
            }
            let details = current && grants.calendar.is_some();
            let reminders = details && decision.notifications.reminders();
            let appointment_changes = details && decision.notifications.appointment_changes();
            let tasks = current && rights.tasks.is_some() && decision.notifications.tasks();
            if !inbox && !reminders && !tasks && !appointment_changes {
                return None;
            }
            let principal = principal_key(self.session.request.principal);
            let session_id = &self.session.session_id;
            let tag = Binding::tag(
                &self.session.request,
                session_id,
                decision.authorization_revision,
            )?;
            Some(use_access(NotificationAccess {
                binding: format!("{principal}.{session_id}.{tag}"),
                inbox,
                reminders,
                tasks,
                appointment_changes,
            }))
        })
    }

    pub(crate) fn notification_inbox_reference(&self, key: MessageKey) -> Option<String> {
        self.session.with_decision(|decision| {
            let decision = decision?;
            if !decision.notifications.inbox()
                || !decision.grant.permissions.can_list()
                || self.session.request.now()? >= decision.session_expires_at
            {
                return None;
            }
            let mut nonce = [0; 12];
            SystemRandom::new().fill(&mut nonce).ok()?;
            self.session.request.inbox.scope.seal_position(
                self.session.request.inbox.reference_key,
                key,
                Purpose::Message,
                nonce,
            )
        })
    }
}
