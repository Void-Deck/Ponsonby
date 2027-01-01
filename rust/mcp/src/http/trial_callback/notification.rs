// SPDX-License-Identifier: AGPL-3.0-only

//! Closed reader-to-sender protocol. There is no arbitrary HTTP body,
//! provider identity, appointment text or mailbox credential on this link.

use jiff::{Timestamp, tz::Offset};
use serde::{Deserialize, Deserializer, Serialize};

use crate::event_calendar::ChangedAppointmentFields;

pub const SOCKET: &str = "notify.sock";
pub const MAX_FRAME: usize = 20 * 1024;

/// Format a notification deadline or occurrence with exactly three UTC
/// fractional digits. Preserve the signed year range of earlier senders.
pub fn format_timestamp(unix_ms: i64) -> Option<String> {
    // The Gregorian calendar repeats every 400 years. Project into a cycle
    // starting in 1970 so Jiff can also render dates beyond its UTC limits.
    const CYCLE_MS: i64 = 146_097 * 86_400_000;
    let within_cycle = Timestamp::from_millisecond(unix_ms.rem_euclid(CYCLE_MS)).ok()?;
    let utc = Offset::UTC.to_datetime(within_cycle);
    let year = i64::from(utc.year()) + 400 * unix_ms.div_euclid(CYCLE_MS);
    if !(-262_143..=262_142).contains(&year) {
        return None;
    }
    let year = if (0..=9999).contains(&year) {
        format!("{year:04}")
    } else {
        format!("{year:+05}")
    };
    Some(format!(
        "{year}-{:02}-{:02}T{:.3}Z",
        utc.month(),
        utc.day(),
        utc.time()
    ))
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    #[serde(rename = "ponsonby.inbox.arrived")]
    Arrival,
    #[serde(rename = "ponsonby.appointment.reminder")]
    Reminder,
    #[serde(rename = "ponsonby.task.changed")]
    TaskChange,
    #[serde(rename = "ponsonby.appointment.changed")]
    AppointmentChange,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Change {
    Added,
    Revised,
    NoLongerListed,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Notice {
    pub kind: Kind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<Change>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_changed_fields"
    )]
    pub changed_fields: Option<ChangedAppointmentFields>,
    pub reference: String,
    pub event_id: String,
    pub occurred_ms: i64,
}

fn present_changed_fields<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<ChangedAppointmentFields>, D::Error> {
    ChangedAppointmentFields::deserialize(deserializer).map(Some)
}

impl Notice {
    pub fn has_valid_change(&self) -> bool {
        matches!(
            (self.kind, self.change, &self.changed_fields),
            (Kind::AppointmentChange, Some(Change::Revised), _)
                | (Kind::AppointmentChange | Kind::TaskChange, Some(_), None)
                | (Kind::Arrival | Kind::Reminder, None, None)
        )
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dispatch {
    pub subscription: String,
    pub url: String,
    pub secret: String,
    // Absence requests a signed, one-use challenge only.
    pub notice: Option<Notice>,
}
