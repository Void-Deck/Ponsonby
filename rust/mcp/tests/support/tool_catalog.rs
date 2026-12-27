// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeSet;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::digest::{SHA256, digest};

/// Stamp fixture scopes that represent approvals made with the current tool catalog.
pub(crate) fn reviewed_scope(scope: &str) -> String {
    let mut active = BTreeSet::new();
    for line in include_str!("../../src/session_ledger/tool_additions.txt").lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, summary) = line.split_once('|').expect("public tool addition entry");
        if summary.trim() != "-" {
            active.insert(name.trim());
        }
    }
    if active.is_empty() {
        return scope.to_owned();
    }
    let names = active.into_iter().collect::<Vec<_>>().join("\n");
    let hash = digest(&SHA256, names.as_bytes());
    let revision = URL_SAFE_NO_PAD.encode(&hash.as_ref()[..16]);
    format!("tools-v1-{revision}:{scope}")
}
