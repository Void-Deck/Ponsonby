// SPDX-License-Identifier: AGPL-3.0-only

//! Closed reader-to-sender protocol. There is no arbitrary HTTP body,
//! provider identity, appointment text or mailbox credential on this link.

use serde::{Deserialize, Serialize};

pub const SOCKET: &str = "notify.sock";
pub const MAX_FRAME: usize = 20 * 1024;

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
    pub reference: String,
    pub event_id: String,
    pub occurred_ms: i64,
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
