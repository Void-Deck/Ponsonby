// SPDX-License-Identifier: AGPL-3.0-only

//! Calendar discovery, coverage and filtered reports for an authenticated mailbox.
//! The caller supplies trusted enrollment and policy, never MCP arguments.

use std::{collections::BTreeSet, fmt};

use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use rustls::RootCertStore;

mod creation;
mod eligibility;
mod inventory;
mod multistatus;
mod transport;
pub(crate) use creation::CALENDAR_NAME;
pub(crate) use inventory::changes::{EventTarget, MemberFile};
pub(crate) use transport::Acknowledgment;

pub use inventory::task::{ManagedTask, evaluate_task_report};
pub(crate) use inventory::task::{
    TaskRead,
    mutation::{TaskLookup, TaskTarget, TaskWrite},
};
pub use inventory::{
    CalendarChange, CalendarObservation, CalendarSnapshot, VerifiedInventory,
    evaluate_event_only_inventory, evaluate_event_only_report, evaluate_event_report,
    evaluate_inventory,
};
pub(crate) use multistatus::selectable as selectable_collection;

const MAX_HOME_BYTES: usize = 2 * 1024 * 1024;

pub struct CalDavAccount<'a> {
    /// Canonical Mailcow HTTPS origin, without a path.
    pub origin: &'a str,
    /// Port of the existing loopback forward, independent of the origin port.
    pub port: u16,
    pub roots: &'a RootCertStore,
    pub username: &'a str,
    pub password: &'a str,
}

#[derive(Clone, Copy)]
pub struct DiscoveryPolicy<'a> {
    /// Operator evidence. Calendar home metadata cannot prove this.
    pub unrestricted_history: bool,
    pub write: bool,
    /// Confirmed creation record for this enrollment, never a name or a pending claim.
    pub confirmed_combined: Option<&'a str>,
}

#[derive(PartialEq, Eq)]
pub struct CalendarChoice {
    pub collection: String,
    pub name: String,
    pub combined: bool,
    pub(crate) writable: bool,
    pub(crate) deletable: bool,
}

/// Candidates for holder review only. No consent, creation or access follows from this result.
pub struct CalendarHome {
    pub options: Vec<CalendarChoice>,
    pub issues: BTreeSet<CalendarIssue>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CalendarIssue {
    Sharing,
    FreeBusy,
    Alarms,
    Notifications,
    Permissions,
    Tasks,
    Metadata,
    Duplicates,
}

#[derive(Debug, Eq, PartialEq)]
pub struct DiscoveryUnavailable;

impl fmt::Display for DiscoveryUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Calendar discovery unavailable.")
    }
}

impl std::error::Error for DiscoveryUnavailable {}

impl CalDavAccount<'_> {
    /// Revalidate authentication, enrollment, credential and policy evidence before
    /// sending credentials and immediately before handing choices to the caller.
    pub async fn discover(
        &self,
        policy: DiscoveryPolicy<'_>,
        still_current: impl Fn() -> bool,
    ) -> Result<CalendarHome, DiscoveryUnavailable> {
        if !policy.unrestricted_history {
            return Err(DiscoveryUnavailable);
        }
        let home = Home::new(self.origin, self.username).ok_or(DiscoveryUnavailable)?;
        if self.roots.is_empty() || self.port == 0 || !credential(self.password) || !still_current()
        {
            return Err(DiscoveryUnavailable);
        }
        let bytes = transport::read_observing(
            self,
            &home,
            transport::ReadRequest::Home,
            || {},
            &still_current,
        )
        .await
        .ok_or(DiscoveryUnavailable)?;
        let options = multistatus::read(&home, &bytes, policy).ok_or(DiscoveryUnavailable)?;
        still_current()
            .then_some(options)
            .ok_or(DiscoveryUnavailable)
    }
}

/// Deterministic policy boundary for the same bounded response as live discovery.
pub fn evaluate_home(
    origin: &str,
    username: &str,
    xml: &[u8],
    policy: DiscoveryPolicy<'_>,
) -> Result<CalendarHome, DiscoveryUnavailable> {
    if !policy.unrestricted_history {
        return Err(DiscoveryUnavailable);
    }
    let home = Home::new(origin, username).ok_or(DiscoveryUnavailable)?;
    multistatus::read(&home, xml, policy).ok_or(DiscoveryUnavailable)
}

pub(crate) fn encoded_principal(origin: &str, mailbox: &str) -> Option<String> {
    let home = Home::new(origin, mailbox)?;
    Some(home.path.strip_suffix("/Calendar/")?.to_owned())
}

fn credential(value: &str) -> bool {
    (1..=1024).contains(&value.len()) && value.bytes().all(|b| (32..=126).contains(&b))
}

struct Home<'a> {
    origin: &'a str,
    endpoint: crate::mailcow_https::Origin<'a>,
    principal: String,
    path: String,
}

impl<'a> Home<'a> {
    fn new(origin: &'a str, username: &str) -> Option<Self> {
        if !credential(username)
            || username.trim() != username
            // Mailcow reserves '*' for selecting another mailbox via a master login.
            || username.contains('*')
            || matches!(username, "." | "..")
            || username.contains([':', '/', '\\', '%', '?', '#'])
        {
            return None;
        }
        let endpoint = crate::mailcow_https::Origin::parse(origin)?;
        const SAFE: &percent_encoding::AsciiSet = &NON_ALPHANUMERIC
            .remove(b'-')
            .remove(b'.')
            .remove(b'_')
            .remove(b'~')
            .remove(b'!')
            .remove(b'\'')
            .remove(b'(')
            .remove(b')')
            .remove(b'*');
        let principal = format!("/SOGo/dav/{}", utf8_percent_encode(username, SAFE));
        let path = format!("{principal}/Calendar/");
        if path.len() > 2048 {
            return None;
        }
        Some(Self {
            origin,
            endpoint,
            principal: format!("/SOGo/dav/{username}"),
            path,
        })
    }

    // Compare only decoded safe path segments. Never resolve an observed href
    // as a new URL, normalize dot segments, or follow it over the network.
    fn path_for(&self, href: &str) -> Option<String> {
        let path = href
            .strip_prefix(self.origin)
            .filter(|p| p.starts_with('/'))
            .unwrap_or(href);
        if !path.starts_with('/')
            || path.contains("//")
            || !path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._~!$&'()*+,;=:@/-%".contains(&b))
        {
            return None;
        }
        let decoded = percent_encoding::percent_decode_str(path)
            .decode_utf8()
            .ok()?;
        if decoded.matches('/').count() != path.matches('/').count()
            || decoded.contains(['\\', '%', '?', '#'])
            || decoded.chars().any(char::is_control)
            || decoded.split('/').any(|s| matches!(s, "." | ".."))
        {
            return None;
        }
        Some(decoded.into_owned())
    }

    fn owns(&self, href: &str) -> bool {
        self.path_for(href)
            .is_some_and(|s| s.trim_end_matches('/') == self.principal)
    }
}
