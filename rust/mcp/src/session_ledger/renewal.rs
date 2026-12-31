// SPDX-License-Identifier: AGPL-3.0-only

//! Rotate credentials and enforce the lifetime approved for each connection.

#[cfg(test)]
mod activity_tests;

use std::cell::Cell;

use super::{
    LedgerUnavailable, SessionLedger, hash_fields, opaque_id, sha256_hex,
    storage::require_active_request, tool_review,
};
use rusqlite::{OptionalExtension, Transaction, params};

pub(crate) const OFFLINE: &str = "ponsonby.inbox.interactive offline_access";

/// Scope on the wire and consent to renew are distinct. An interactive
/// connection has a refresh family only after a separate holder opt-in.
#[derive(Clone, Copy)]
pub(super) enum Grant {
    Interactive,
    RenewableInteractive(NotificationChoices),
    Offline(NotificationChoices),
    FixedOffline,
}

impl Grant {
    pub(super) fn scope(self) -> &'static str {
        match self {
            Self::Interactive | Self::RenewableInteractive(_) => crate::authorization::INTERACTIVE,
            Self::Offline(_) | Self::FixedOffline => OFFLINE,
        }
    }

    // Only session rows carry this policy marker. Unmarked families keep
    // the fixed deadline displayed by older consent screens.
    pub(super) fn stored_scope(self) -> String {
        let scope = match self {
            Self::Interactive | Self::FixedOffline => self.scope().to_owned(),
            Self::RenewableInteractive(choices) => choices.stored_scope(IDLE_INTERACTIVE),
            Self::Offline(choices) => choices.stored_scope(IDLE_OFFLINE),
        };
        tool_review::bind(&scope)
    }

    pub(super) fn renewable(self) -> bool {
        !matches!(self, Self::Interactive)
    }
}

/// Display hints only. The current POST and code exchange decide access.
/// A required offline scope was never a choice on the interactive form.
#[derive(Clone, Copy, Default)]
pub(crate) struct ConnectionChoices {
    pub(crate) reviewed_tools: usize,
    pub(crate) renew: bool,
    pub(crate) notifications: NotificationChoices,
}

impl ConnectionChoices {
    pub(super) fn from_previous_scope(scope: &str) -> Self {
        Self {
            reviewed_tools: tool_review::reviewed_count(scope),
            renew: rolling_scope(scope) == Some(crate::authorization::INTERACTIVE),
            notifications: notification_scope(scope)
                .map_or(NotificationChoices::NONE, |(_, choices)| choices),
        }
    }
}

const IDLE_INTERACTIVE: &str = "idle-v1:ponsonby.inbox.interactive";
const IDLE_OFFLINE: &str = "idle-v1:ponsonby.inbox.interactive offline_access";
const IDLE_SECONDS: i64 = 30 * 86_400;

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub(crate) struct NotificationChoices(u8);

#[derive(Clone, Copy)]
pub(crate) enum NotificationKind {
    Inbox,
    Reminders,
    Tasks,
    AppointmentChanges,
}

impl NotificationChoices {
    pub(crate) const NONE: Self = Self(0);
    const INBOX: u8 = 1;
    const REMINDERS: u8 = 2;
    const TASKS: u8 = 4;
    const APPOINTMENT_CHANGES: u8 = 8;
    const ALL: u8 = Self::INBOX | Self::REMINDERS | Self::TASKS | Self::APPOINTMENT_CHANGES;

    pub(crate) fn from_checks(
        inbox: bool,
        reminders: bool,
        tasks: bool,
        appointments: bool,
    ) -> Self {
        let mut bits = 0;
        if inbox {
            bits |= Self::INBOX;
        }
        if reminders {
            bits |= Self::REMINDERS;
        }
        if tasks {
            bits |= Self::TASKS;
        }
        if appointments {
            bits |= Self::APPOINTMENT_CHANGES;
        }
        Self(bits)
    }

    pub(crate) fn inbox(self) -> bool {
        self.0 & Self::INBOX != 0
    }
    pub(crate) fn reminders(self) -> bool {
        self.0 & Self::REMINDERS != 0
    }
    pub(crate) fn tasks(self) -> bool {
        self.0 & Self::TASKS != 0
    }
    pub(crate) fn appointment_changes(self) -> bool {
        self.0 & Self::APPOINTMENT_CHANGES != 0
    }

    pub(super) fn requires_details(self) -> bool {
        self.reminders() || self.appointment_changes()
    }

    pub(super) fn permits(
        self,
        kind: NotificationKind,
        can_list: bool,
        calendar: Option<super::CalendarChoice<'_>>,
    ) -> bool {
        let permitted = self.restricted_to(
            can_list,
            calendar.is_some_and(|choice| choice.details),
            calendar.is_some_and(|choice| choice.task_categories.is_some()),
        );
        match kind {
            NotificationKind::Inbox => permitted.inbox(),
            NotificationKind::Reminders => permitted.reminders(),
            NotificationKind::Tasks => permitted.tasks(),
            NotificationKind::AppointmentChanges => permitted.appointment_changes(),
        }
    }

    /// Saved notification choices cannot replace a withdrawn read permission.
    pub(super) fn restricted_to(self, can_list: bool, details: bool, tasks: bool) -> Self {
        Self::from_checks(
            self.inbox() && can_list,
            self.reminders() && details,
            self.tasks() && tasks,
            self.appointment_changes() && details,
        )
    }

    pub(super) fn enabled() -> impl Iterator<Item = Self> {
        (1..=Self::ALL).map(Self)
    }

    // The first three keys also authenticate previously issued codes. In
    // particular, "both" can never include a change feed.
    pub(super) fn key(self) -> &'static str {
        const KEYS: [&str; 16] = [
            "",
            "inbox",
            "appointments",
            "both",
            "tasks",
            "inbox-tasks",
            "reminders-tasks",
            "both-tasks",
            "events",
            "inbox-events",
            "reminders-events",
            "both-events",
            "tasks-events",
            "inbox-tasks-events",
            "reminders-tasks-events",
            "both-tasks-events",
        ];
        KEYS[usize::from(self.0)]
    }

    fn stored_scope(self, rolling: &str) -> String {
        if self == Self::NONE {
            rolling.to_owned()
        } else {
            format!("{rolling}:notify-v1-{}", self.key())
        }
    }
}

pub(super) fn notification_scope(stored: &str) -> Option<(&str, NotificationChoices)> {
    let (rolling, key) = stored.split_once(":notify-v1-")?;
    if !matches!(
        tool_review::unmarked(rolling),
        IDLE_INTERACTIVE | IDLE_OFFLINE
    ) {
        return None;
    }
    let choices = NotificationChoices::enabled().find(|choice| choice.key() == key)?;
    Some((rolling, choices))
}

pub(super) fn rolling_scope(stored: &str) -> Option<&'static str> {
    let rolling = notification_scope(stored).map_or(stored, |(rolling, _)| rolling);
    match tool_review::unmarked(rolling) {
        IDLE_INTERACTIVE => Some(crate::authorization::INTERACTIVE),
        IDLE_OFFLINE => Some(OFFLINE),
        _ => None,
    }
}

// Only call after looking up a matching refresh credential. The presence
// of an interactive session alone never authorizes rotation.
pub(super) fn refresh_scope(stored: &str) -> Option<&'static str> {
    rolling_scope(stored).or_else(|| {
        let scope = tool_review::unmarked(stored);
        crate::authorization::canonical_scope(scope).filter(|wire| *wire == scope)
    })
}

/// A successful response was enqueued under the final authorization locks.
/// The bearer must cover that instant. The issuer lock keeps the family
/// stable while the writer rechecks the original session.
pub(crate) struct ToolActivity<'a> {
    pub session_id: &'a str,
    pub bearer_expires_at: i64,
    pub completed_at: i64,
}

impl ToolActivity<'_> {
    // Use the authorized completion instant, even if recording the result
    // crosses a deadline. Never recreate a family that has been removed.
    fn next_deadline(&self, current_deadline: i64, recorded_at: Option<i64>) -> Option<i64> {
        let now = recorded_at?;
        if self.completed_at <= 0
            || self.completed_at >= current_deadline.min(self.bearer_expires_at)
            || now < self.completed_at
        {
            return None;
        }
        let next = self.completed_at.checked_add(IDLE_SECONDS)?;
        (next > current_deadline && now < next).then_some(next)
    }

    pub(super) fn advance(
        &self,
        db: &Transaction<'_>,
        deadline: i64,
        now: Option<i64>,
    ) -> Result<Option<i64>, LedgerUnavailable> {
        let Some(next) = self.next_deadline(deadline, now) else {
            return Ok(None);
        };
        let changed = db.execute(
            "UPDATE session SET expires_at=?1 WHERE session_id=?2 AND expires_at=?3
             AND EXISTS (SELECT 1 FROM refresh_token WHERE session_id=?2 AND used=0)",
            params![next, self.session_id, deadline],
        )?;
        Ok((changed == 1).then_some(next))
    }
}

impl SessionLedger {
    pub(crate) fn record_holder_call(
        &self,
        activity: ToolActivity<'_>,
        now: impl FnOnce() -> Option<i64>,
    ) -> Result<(), LedgerUnavailable> {
        self.file.write_request(&self.holder, |db| {
            let row = db
                .query_row(
                    "SELECT scope, expires_at FROM session WHERE session_id=?",
                    [activity.session_id],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
                )
                .optional()?;
            if let Some((scope, expires)) = row
                && rolling_scope(&scope).is_some()
            {
                activity.advance(db, expires, now())?;
            }
            Ok(())
        })
    }
}

pub(crate) struct Rotation<'a> {
    pub client: &'a str,
    pub resource: &'a str,
    pub revision: &'a str,
    pub credential: &'a str,
    pub requested_scope: Option<&'a str>,
    pub access_id: &'a str,
    pub nonce: &'a str,
}

/// Only a committed withdrawal distinguishes replay from ordinary rejection.
/// Both refusals keep the same OAuth error on the wire.
pub(crate) enum RotationOutcome<T> {
    Rotated(T),
    Rejected,
    ReplayRejected,
}

struct Family {
    id: String,
    grant: String,
    scope: String,
    expires: i64,
    spent: bool,
}

impl SessionLedger {
    /// Only return a bearer after the credential change durably commits.
    /// A recognized replay must commit its withdrawal even on denial.
    pub(crate) fn rotate<T>(
        &self,
        request: Rotation<'_>,
        mail_key: &[u8; 32],
        clock: fn() -> Option<i64>,
        issue: impl FnOnce(&'static str, i64, i64, String) -> Option<T>,
    ) -> Result<RotationOutcome<T>, LedgerUnavailable> {
        use RotationOutcome::*;
        if self.is_server() {
            return Err(LedgerUnavailable);
        }
        let token = sha256_hex(request.credential.as_bytes())?;
        let [access, _] = self.access_keys(request.access_id, request.revision)?;
        let accepted_replay = Cell::new(false);
        let change = |db: &Transaction<'_>| {
            let now = clock().filter(|t| *t > 0).ok_or(LedgerUnavailable)?;
            let family = db
                .query_row(
                    "SELECT session_id, grant_hash, scope, expires_at, used
             FROM refresh_token JOIN session USING(session_id) WHERE token_hash = ?",
                    [&token],
                    |row| {
                        Ok(Family {
                            id: row.get(0)?,
                            grant: row.get(1)?,
                            scope: row.get(2)?,
                            expires: row.get(3)?,
                            spent: row.get(4)?,
                        })
                    },
                )
                .optional()?;
            let Some(family) = family else {
                return Ok(Rejected);
            };
            let Some(scope) = refresh_scope(&family.scope) else {
                return Ok(Rejected);
            };
            if family.expires <= now || family.id.len() != 43 || !opaque_id(&family.id) {
                return Ok(Rejected);
            }
            let Some(next) = request.successor(&self.holder, &family.grant)? else {
                return Ok(Rejected);
            };
            if family.spent {
                require_active_request()?;
                db.execute("DELETE FROM session WHERE session_id = ?", [&family.id])?;
                super::mail_consent::withdraw_suggestions(db, mail_key, &family.id)?;
                accepted_replay.set(true);
                return Ok(ReplayRejected);
            }
            if !tool_review::current(&family.scope)
                || request
                    .requested_scope
                    .is_some_and(|requested| requested != scope)
            {
                return Ok(Rejected);
            }
            check_capacity(db, now, &family.id)?;
            let expiry = access_expiry(now)?.min(family.expires);
            let hash = sha256_hex(next.as_bytes())?;
            let response = issue(scope, now, expiry, next).ok_or(LedgerUnavailable)?;
            require_active_request()?;
            if db.execute(
                "UPDATE refresh_token SET used = 1 WHERE token_hash = ? AND used = 0",
                [token],
            )? != 1
            {
                return Err(LedgerUnavailable);
            }
            db.execute(
                "INSERT INTO access_token (jti_hash,session_id,expires_at) VALUES (?,?,?)",
                params![access, family.id, expiry],
            )?;
            db.execute(
                "INSERT INTO refresh_token (token_hash,session_id) VALUES (?,?)",
                [hash, family.id],
            )?;
            Ok(Rotated(response))
        };
        self.file
            .write_checked(&self.holder, || !accepted_replay.get(), change)
    }
}

impl Rotation<'_> {
    pub(super) fn inbox_grant(&self, holder: &str) -> Result<String, LedgerUnavailable> {
        hash_fields(&[holder, "grant", self.client, self.resource, self.revision])
    }

    // Use an opaque nonce for inbox-only and explicitly declined
    // destinations. A folder-bound credential carries a second binding so
    // inbox access can survive a move without changing the grant on the family.
    fn successor(&self, holder: &str, stored: &str) -> Result<Option<String>, LedgerUnavailable> {
        let inbox = self.inbox_grant(holder)?;
        if let Some((previous, suffix)) = self.credential.split_once('.') {
            let binding = |nonce: &str| hash_fields(&["ponsonby/draft-refresh/v1", nonce, &inbox]);
            if binding(previous)? != suffix {
                return Ok(None);
            }
            return Ok(Some(format!("{}.{}", self.nonce, binding(self.nonce)?)));
        }
        let declined = serde_json::to_vec(&(
            holder,
            "grant",
            self.client,
            self.resource,
            self.revision,
            "draft-folder",
            Option::<&str>::None,
        ))
        .map_err(|_| LedgerUnavailable)?;
        Ok((stored == inbox || stored == sha256_hex(&declined)?).then(|| self.nonce.to_owned()))
    }
}

pub(super) struct Lifetime {
    pub access: i64,
    pub family: i64,
}

// Both authorization-code stores persist the deadline, not a separate approval time.
// The fixed lifetime is part of their stored format.
const CODE_SECONDS: i64 = 60;

pub(super) fn code_expiry(approved_at: i64) -> Result<i64, LedgerUnavailable> {
    approved_at
        .checked_add(CODE_SECONDS)
        .ok_or(LedgerUnavailable)
}

pub(super) fn access_expiry(now: i64) -> Result<i64, LedgerUnavailable> {
    now.checked_add(600).ok_or(LedgerUnavailable)
}

pub(super) fn new_session(
    db: &Transaction<'_>,
    now: i64,
    id: &str,
    grant: Grant,
    code_expires_at: i64,
) -> Result<Lifetime, LedgerUnavailable> {
    check_capacity(db, now, id)?;
    if db.query_row("SELECT count(*) FROM session", [], |r| r.get::<_, i64>(0))? >= 256 {
        return Err(LedgerUnavailable);
    }
    let access = access_expiry(now)?;
    let family = if grant.renewable() {
        let approved_at = code_expires_at
            .checked_sub(CODE_SECONDS)
            .ok_or(LedgerUnavailable)?
            .min(now);
        approved_at
            .checked_add(IDLE_SECONDS)
            .ok_or(LedgerUnavailable)?
    } else {
        access
    };
    Ok(Lifetime { access, family })
}

pub(super) fn check_capacity(
    db: &Transaction<'_>,
    now: i64,
    id: &str,
) -> Result<(), LedgerUnavailable> {
    // Keep spent credentials until the family expires so replay stays detectable.
    db.execute("DELETE FROM access_token WHERE expires_at <= ?", [now])?;
    db.execute("DELETE FROM session WHERE expires_at <= ?", [now])?;
    let full: bool = db.query_row(
        "SELECT (SELECT count(*) FROM access_token) >= 16384
         OR (SELECT count(*) FROM refresh_token) >= 32768
         OR (SELECT count(*) FROM refresh_token WHERE session_id = ?) >= 8192",
        [id],
        |row| row.get(0),
    )?;
    if full {
        return Err(LedgerUnavailable);
    }
    Ok(())
}
