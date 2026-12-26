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
    ) || ADDITIONS.contains(name)
}

static ADDITIONS: LazyLock<BTreeSet<&'static str>> = LazyLock::new(|| {
    include_str!("tool_additions.txt")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
});

pub(crate) fn additions() -> String {
    ADDITIONS.iter().copied().collect::<Vec<_>>().join(", ")
}

// Only persistent session metadata carries the version. Keep the longest
// marked notification grant within the ledger's 128 character limit.
// Use the sorted set so reordering, formatting and duplicates do not matter.
static MARKER: LazyLock<String> = LazyLock::new(|| {
    if ADDITIONS.is_empty() {
        return String::new();
    }
    let catalog = ADDITIONS.iter().copied().collect::<Vec<_>>().join("\n");
    let version = digest(&SHA256, catalog.as_bytes());
    format!(
        "tools-v1-{}:",
        BASE64_URL_SAFE_NO_PAD.encode(&version.as_ref()[..16])
    )
});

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
