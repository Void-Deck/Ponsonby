// SPDX-License-Identifier: AGPL-3.0-only

//! Ponsonby MCP service and provider contracts.

// Rustdoc compiles runnable examples in separate crates.
#![doc(test(attr(forbid(unsafe_code))))]

use std::fmt;

#[cfg(unix)]
mod account_folders;
pub mod appointment_reminder;
#[cfg(unix)]
pub mod authorization;
pub mod caldav;
#[cfg(unix)]
mod calendar_claim;
mod calendar_file;
pub mod calendar_membership;
pub mod discovery;
pub mod event_calendar;
pub mod get_message;
#[cfg(unix)]
pub mod grant_snapshot;
pub mod html;
#[cfg(unix)]
pub mod http;
pub mod imap;
pub mod inbox_grants;
pub mod inbox_listing;
pub mod inbox_reference;
pub mod list_messages;
mod mail_headers;
mod mail_page;
pub mod mail_read;
mod mailcow_https;
pub mod message_body;
mod mime;
mod named_fields;
pub use named_fields::named_fields;
pub mod outbox;
pub mod plain_text;
#[cfg(unix)]
mod private_socket;
#[cfg(unix)]
mod private_storage;
pub mod protocol;
mod request_budget;
#[cfg(unix)]
pub mod response_framing;
pub mod search_messages;
#[cfg(unix)]
pub mod session_ledger;
pub mod session_reader;
#[cfg(unix)]
pub mod socket_proxy;
#[cfg(unix)]
pub mod stored_session;
pub mod task_calendar;
pub mod task_reader;
pub mod universal_search;

const MAX_BODY_BYTES: usize = 16 * 1024;

/// Accumulates raw chunks. An overflow consumes the partial body so the
/// caller cannot accidentally dispatch a truncated request.
#[derive(Default)]
pub struct RequestBody(Vec<u8>);

impl RequestBody {
    pub fn append(mut self, chunk: &[u8]) -> Result<Self, BodyTooLarge> {
        if chunk.len() > MAX_BODY_BYTES - self.0.len() {
            return Err(BodyTooLarge);
        }
        self.0.extend_from_slice(chunk);
        Ok(self)
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct BodyTooLarge;

impl fmt::Display for BodyTooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MCP request body exceeds {MAX_BODY_BYTES} bytes")
    }
}

impl std::error::Error for BodyTooLarge {}
