// SPDX-License-Identifier: AGPL-3.0-only

//! Decode the holder's form without granting access. A valid
//! submission alone proves neither a live review nor consent to any effect.

mod choices;

use super::{is_canonical_32_byte_base64url, login::matching_cookie};
use crate::{
    authorization::issuer_request::form_fields,
    session_ledger::{
        NotificationChoices, calendar_consent::CalendarPermissions, pending::BrowserProof,
    },
};
use std::collections::BTreeMap;

/// Transport admits an unencoded POST to exactly /authorize. Preserve every
/// header instance. Enforce the five-second body deadline before parsing.
pub struct ConsentPost<'a> {
    pub origins: &'a [&'a str],
    pub cookies: &'a [&'a str],
    pub content_types: &'a [&'a str],
    pub body: &'a [u8],
}

/// Match the cookie, state and reviewed scope to the server's single-use
/// encrypted offer before processing even a denial or setup request.
pub struct Submission {
    state: String,
    action: Action,
    has_draft_choice: bool,
    pub(crate) check_access: bool,
    pub(crate) replacement_password: Option<String>,
    pub(crate) renew: bool,
    pub(crate) notifications: NotificationChoices,
}

impl Submission {
    pub fn state(&self) -> &str {
        &self.state
    }

    pub fn action(&self) -> &Action {
        &self.action
    }

    pub(crate) fn has_draft_choice(&self) -> bool {
        self.has_draft_choice
    }
}

pub enum Action {
    Deny,
    Allow(Choices),
    /// Redisplay the same review with the calendar and its permissions off.
    ResetCalendar(Choices),
    /// Retain edits for display only. Refresh the offer and rotate handles.
    RecheckCalendar(Choices),
    /// Check the current creation offer before attempting provisioning.
    CreateCalendar(Choices),
}

/// All identifiers are untrusted form handles, never provider paths.
pub struct Choices {
    pub inbox: Option<crate::inbox_grants::InboxReads>,
    pub mail: MailIntent,
    pub folders: BTreeMap<String, MailChoice>,
    pub read_state: bool,
    pub draft_folder: Option<String>,
    pub tasks: TaskIntent,
    pub calendar: CalendarIntent,
    pub rights: CalendarPermissions,
}

#[derive(Debug, Eq, PartialEq)]
pub enum MailIntent {
    KeepOff,
    Include,
    /// Consult the actual offer and prior decision. Omission cannot turn
    /// a calendar-only connection into a mailbox grant.
    Review,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MailChoice {
    Off,
    List,
    Read,
    Search,
    Full,
}

impl MailChoice {
    pub(crate) fn value(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::List => "list",
            Self::Read => "read",
            Self::Search => "search",
            Self::Full => "full",
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum TaskIntent {
    None,
    Read,
    ReadWrite,
    Stock {
        create_lists: bool,
        read: bool,
        write: bool,
        delete: bool,
    },
}

#[derive(Debug, Eq, PartialEq)]
pub enum CalendarIntent {
    Default,
    Off,
    Selected(String),
}

pub(crate) fn notification_choices(
    fields: &mut BTreeMap<std::borrow::Cow<'_, str>, std::borrow::Cow<'_, str>>,
) -> Option<NotificationChoices> {
    let mut checked = |name| match fields.remove(name).as_deref() {
        Some("on") => Some(true),
        None => Some(false),
        _ => None,
    };
    let inbox = checked("notifyInbox")?;
    let reminders = checked("notifyAppointments")?;
    let tasks = checked("notifyTaskChanges")?;
    let appointments = checked("notifyAppointmentChanges")?;
    Some(NotificationChoices::from_checks(
        inbox,
        reminders,
        tasks,
        appointments,
    ))
}

/// An autofilled field on a reconnect is never authority to replace a credential.
pub(crate) fn submitted_password(
    fields: &mut BTreeMap<std::borrow::Cow<'_, str>, std::borrow::Cow<'_, str>>,
    saved: bool,
) -> Option<Option<String>> {
    let password = fields.remove("password").filter(|value| !value.is_empty());
    let confirmed = fields.remove("replacePassword");
    if confirmed.as_deref() != (saved && password.is_some()).then_some("on")
        || password
            .as_ref()
            .is_some_and(|value| value.len() > 1024 || value.chars().any(char::is_control))
    {
        return None;
    }
    Some(password.map(|value| value.into_owned()))
}

impl ConsentPost<'_> {
    pub fn parse(&self, issuer: &str) -> Option<Submission> {
        self.parse_with_calendar_review(issuer, false, |_, _| false)
    }

    /// The current offer may turn an approval into a second review.
    /// Decide that before discarding any fields used only for redisplay.
    pub(crate) fn parse_with_calendar_review(
        &self,
        issuer: &str,
        migrated: bool,
        needs_review: impl FnOnce(&BrowserProof<'_>, &str) -> bool,
    ) -> Option<Submission> {
        if self.origins != [issuer] {
            return None;
        }
        let [media_type] = self.content_types else {
            return None;
        };
        let mut fields = form_fields(media_type, self.body)?;
        let state = fields.remove("state")?;
        if !is_canonical_32_byte_base64url(&state) {
            return None;
        }
        let proof = BrowserProof {
            state: &state,
            token: matching_cookie(&state, self.cookies)?,
        };
        if !proof.accepts_csrf(&fields.remove("csrf")?) {
            return None;
        }
        let decision = fields.remove("decision")?;
        let renew = match fields.remove("renew").as_deref() {
            Some("on") => true,
            None => false,
            _ => return None,
        };
        let replacement_password = if !migrated {
            None
        } else if decision == "deny" {
            fields.remove("replacePassword");
            fields.remove("password");
            None
        } else {
            submitted_password(&mut fields, true)?
        };
        let notifications = notification_choices(&mut fields)?;
        let has_draft_choice = fields.contains_key("draftFolder");
        // A new credential cannot accompany the legacy all-inbox shortcut.
        if replacement_password.is_some() && !fields.contains_key("inboxChoices") {
            return None;
        }
        let check_access = decision == "checkAccess";
        if check_access && replacement_password.is_none() {
            return None;
        }
        let action = choices::action(
            if check_access { "allow" } else { &decision },
            fields,
            |id| !check_access && needs_review(&proof, id),
        )?;
        Some(Submission {
            check_access,
            replacement_password,
            state: state.into_owned(),
            action,
            has_draft_choice,
            renew,
            notifications,
        })
    }
}
