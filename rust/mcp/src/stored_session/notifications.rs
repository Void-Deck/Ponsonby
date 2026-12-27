// SPDX-License-Identifier: AGPL-3.0-only

//! Revalidate a notification against the renewable family that approved it.

mod confirmed;
use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
pub(crate) use confirmed::ConfirmedEdit;
pub(super) use confirmed::Transition;
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use super::{
    Decision, Principal, Request, RequestAuthority, StoredInbox, StoredSearch, StoredSession,
    search::EventRights,
};
use crate::{
    authorization::browser::is_canonical_32_byte_base64url,
    event_calendar::{AppointmentField, ChangedAppointmentFields},
    inbox_reference::Purpose,
    mail_read::MessageKey,
    universal_search::Grants,
};

/// A new subscription needs a baseline before it can reply. A background
/// poll can defer to the next check when the calendar is busy.
pub(crate) enum ChangeRead {
    Subscribe,
    Poll(crate::calendar_claim::PollCleanup),
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum ChangeFingerprint {
    // The original string representation remains readable for tasks and saved appointments.
    Aggregate(String),
    Appointment {
        aggregate: String,
        fields: [Option<String>; 5],
    },
}

impl ChangeFingerprint {
    fn aggregate(&self) -> &str {
        match self {
            Self::Aggregate(digest)
            | Self::Appointment {
                aggregate: digest, ..
            } => digest,
        }
    }

    pub(crate) fn same_revision(&self, other: &Self) -> bool {
        self.aggregate() == other.aggregate()
    }

    pub(crate) fn enrich_unchanged(&mut self, observed: &Self) {
        if matches!(self, Self::Aggregate(_))
            && matches!(observed, Self::Appointment { .. })
            && self.same_revision(observed)
        {
            *self = observed.clone();
        }
    }

    pub(crate) fn changed_appointment_fields(
        &self,
        previous: &Self,
    ) -> Option<ChangedAppointmentFields> {
        let Self::Appointment {
            fields: current, ..
        } = self
        else {
            return None;
        };
        let Self::Appointment {
            fields: previous, ..
        } = previous
        else {
            return None;
        };
        let mut changed = Vec::new();
        for (field, (before, after)) in AppointmentField::ALL
            .into_iter()
            .zip(previous.iter().zip(current))
        {
            match (before, after) {
                (Some(before), Some(after)) => {
                    if before != after {
                        changed.push(field);
                    }
                }
                (None, None) if field == AppointmentField::Location => {}
                _ => return None,
            }
        }
        ChangedAppointmentFields::try_from(changed).ok()
    }
}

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
            mail_reference_id: None,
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
        fields: &impl Serialize,
    ) -> Option<String> {
        let tag = self.change_tag(("ponsonby/visible-change/v1", reference, fields))?;
        Some(BASE64_URL_SAFE_NO_PAD.encode(tag))
    }

    fn change_tag(&self, input: impl Serialize) -> Option<hmac::Tag> {
        let key = hmac::Key::new(hmac::HMAC_SHA256, self.session.request.inbox.reference_key);
        Some(hmac::sign(&key, &serde_json::to_vec(&input).ok()?))
    }

    fn appointment_field_fingerprint(
        &self,
        reference: &str,
        field: AppointmentField,
        value: impl Serialize,
    ) -> Option<String> {
        let tag = self.change_tag((
            "ponsonby/visible-appointment-field/v1",
            reference,
            field,
            value,
        ))?;
        // Keep five comparison tags per appointment within the subscription store limit.
        Some(BASE64_URL_SAFE_NO_PAD.encode(&tag.as_ref()[..16]))
    }

    pub(super) fn appointment_fingerprint(
        &self,
        reference: &str,
        visible: (&str, i64, i64, bool, Option<&str>),
        has_location_access: bool,
    ) -> Option<ChangeFingerprint> {
        use AppointmentField::{AllDay, End, Location, Start, Title};

        let (title, start_ms, end_ms, all_day, location) = visible;
        let location = if has_location_access { location } else { None };
        // Preserve the exact pre-upgrade aggregate for quiet migration and pending retries.
        let aggregate =
            self.change_fingerprint(reference, &(title, start_ms, end_ms, all_day, location))?;
        let fields = [
            Some(self.appointment_field_fingerprint(reference, Title, title)?),
            Some(self.appointment_field_fingerprint(reference, Start, start_ms)?),
            Some(self.appointment_field_fingerprint(reference, End, end_ms)?),
            Some(self.appointment_field_fingerprint(reference, AllDay, all_day)?),
            if has_location_access {
                Some(self.appointment_field_fingerprint(reference, Location, location)?)
            } else {
                None
            },
        ];
        Some(ChangeFingerprint::Appointment { aggregate, fields })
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
            Some(use_access(
                self.notification_access_for(&grants?, rights, latest?)?,
            ))
        })
    }

    pub(super) fn notification_access_for(
        &self,
        grants: &Grants<'_>,
        rights: EventRights,
        decision: &Decision<'_>,
    ) -> Option<NotificationAccess> {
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
        Some(NotificationAccess {
            binding: format!("{principal}.{session_id}.{tag}"),
            inbox,
            reminders,
            tasks,
            appointment_changes,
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
            self.session.request.mail_scope().seal_position(
                self.session.request.inbox.reference_key,
                key,
                Purpose::Message,
                nonce,
            )
        })
    }
}

pub(super) fn origin_tool() -> serde_json::Value {
    serde_json::json!({
        "name":"get_notification_origin",
        "description":concat!(
            "Get a private pairing code before subscribing in this conversation. Pass it as origin ",
            "so notification status can identify the subscription. For task and appointment change ",
            "alerts it also skips this conversation’s own confirmed changes. Keep the code private."
        ),
        "inputSchema":{"type":"object","properties":{},"additionalProperties":false},
        "annotations":{"readOnlyHint":true,"destructiveHint":false,"openWorldHint":false}
    })
}

pub(super) fn status_tool() -> serde_json::Value {
    serde_json::json!({
        "name":"get_notification_status",
        "description":concat!(
            "After connecting or reconnecting, after subscribing, or after an alert gap, check approved ",
            "alerts for this connection and conversation. Check registration, initial monitoring, ",
            "the renewal deadline and callback acknowledgment. A callback acknowledgment cannot ",
            "confirm that the chat woke up. Start a subscription only for a missing alert the user ",
            "explicitly requested on this connection. Stop on unknown, registered or senderUnavailable. ",
            "Leave intentionally stopped alerts off."
        ),
        "inputSchema":{"type":"object","properties":{},"additionalProperties":false},
        "annotations":{"readOnlyHint":true,"destructiveHint":false,"openWorldHint":false}
    })
}
