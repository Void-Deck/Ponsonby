// SPDX-License-Identifier: AGPL-3.0-only

//! The catalog tracks a release history, independent of a mailbox's live
//! permissions and provider availability. A new name must be registered
//! here before it can be advertised or called.

use base64::{Engine as _, prelude::BASE64_URL_SAFE_NO_PAD};
use ring::digest::{SHA256, digest};
use std::{collections::BTreeSet, sync::LazyLock};

// Frozen pre-review catalog. Append subsequent names in tool_additions.txt.
pub(crate) fn registered(name: &str) -> bool {
    matches!(
        name,
        "get_message"
            | "list_messages"
            | "search_messages"
            | "set_read_state"
            | "get_draft"
            | "save_draft"
            | "search"
            | "get_notification_origin"
            | "list_task_lists"
            | "list_tasks"
            | "search_tasks"
            | "get_task"
            | "create_task"
            | "update_task"
            | "delete_task"
            | "check_calendar_availability"
            | "list_calendar_events"
            | "search_calendar_events"
            | "get_calendar_event"
            | "save_calendar_event"
            | "delete_calendar_event"
    ) || ADDITIONS
        .iter()
        .any(|(tool, description)| *tool == name && *description != "-")
}

type Addition = (&'static str, &'static str);

static ADDITIONS: LazyLock<Vec<Addition>> = LazyLock::new(|| {
    let mut seen = BTreeSet::new();
    include_str!("tool_additions.txt")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| line.split_once('|'))
        .map(|(name, summary)| (name.trim(), summary.trim()))
        .filter(|(name, summary)| !name.is_empty() && !summary.is_empty() && seen.insert(*name))
        .collect()
});

// Only persistent session metadata carries the version. Keep the longest
// marked notification grant within the ledger's 128 character limit.
// Compare names independently of their order and explanatory copy.
fn marker(entries: &[Addition]) -> String {
    if entries.is_empty() {
        return String::new();
    }
    let mut names = entries.iter().map(|item| item.0).collect::<Vec<_>>();
    names.sort_unstable();
    let version = digest(&SHA256, names.join("\n").as_bytes());
    format!(
        "tools-v1-{}:",
        BASE64_URL_SAFE_NO_PAD.encode(&version.as_ref()[..16])
    )
}

static MARKER: LazyLock<String> = LazyLock::new(|| marker(&ADDITIONS));

// This history is only a display hint. It never grants tool access.
// If a previous set cannot be identified, show every active addition.
pub(super) fn reviewed_count(scope: &str) -> usize {
    if current(scope) {
        return ADDITIONS.len();
    }
    (1..ADDITIONS.len())
        .rev()
        .find(|&n| scope.starts_with(&marker(&ADDITIONS[..n])))
        .unwrap_or(0)
}

pub(crate) fn additions_since(reviewed: usize) -> impl Iterator<Item = Addition> {
    ADDITIONS
        .iter()
        .skip(reviewed)
        .copied()
        .filter(|(_, summary)| *summary != "-")
}

pub(super) fn bind(value: &str) -> String {
    format!("{}{value}", MARKER.as_str())
}

pub(super) fn current(stored: &str) -> bool {
    if MARKER.is_empty() {
        !stored.starts_with("tools-v1-")
    } else {
        stored.starts_with(MARKER.as_str())
    }
}

// An old scope still describes choices the holder may review or revoke.
pub(super) fn unmarked(stored: &str) -> &str {
    let Some((version, scope)) = stored
        .strip_prefix("tools-v1-")
        .and_then(|v| v.split_once(':'))
    else {
        return stored;
    };
    if version.len() == 22 && BASE64_URL_SAFE_NO_PAD.decode(version).is_ok() {
        scope
    } else {
        stored
    }
}
