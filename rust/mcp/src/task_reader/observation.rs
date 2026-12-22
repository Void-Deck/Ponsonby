// SPDX-License-Identifier: AGPL-3.0-only

//! Derive task revisions and comparison fingerprints. No task
//! text, category, or native calendar coordinate belongs in a checkpoint.

use super::{Checkpoint, Claim, Grant, TaskFields};
use crate::task_calendar::{TaskStatus, is_managed_uid};
use base64::prelude::{BASE64_URL_SAFE_NO_PAD as B64, Engine as _};
use ring::hmac;
use serde_json::{Value, json};
use unicode_normalization::UnicodeNormalization;

pub(crate) fn mac(key: &[u8; 32], scope: &str, parts: &[&str]) -> Option<String> {
    let mut values = vec!["ponsonby/task-notes/v1", scope];
    values.extend_from_slice(parts);
    let data = serde_json::to_vec(&values).ok()?;
    Some(B64.encode(hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), &data)))
}

pub(crate) struct Note {
    reference: String,
    pub(crate) revision: String,
    pub fields: TaskFields,
}

impl Note {
    pub(crate) fn new(
        key: &[u8; 32],
        grant: &Grant,
        claim: &Claim,
        etag: &str,
        fields: TaskFields,
    ) -> Option<Self> {
        Some(Self {
            reference: claim.reference.clone(),
            revision: mac(
                key,
                &grant.note_scope,
                &["revision", &claim.reference, &claim.uid, etag],
            )?,
            fields,
        })
    }

    pub(super) fn status(&self) -> &'static str {
        match self.fields.status {
            TaskStatus::Open => "open",
            TaskStatus::Completed => "completed",
            TaskStatus::Cancelled => "cancelled",
        }
    }

    pub(crate) fn view(&self) -> Value {
        let mut view = json!({"reference":self.reference,"revision":self.revision,"title":self.fields.title,"status":self.status()});
        for (name, optional) in [
            ("due", &self.fields.due),
            ("dueTimeZone", &self.fields.due_time_zone),
            ("progress", &self.fields.progress),
        ] {
            if let Some(value) = optional {
                view[name] = json!(value);
            }
        }
        if !self.fields.categories.is_empty() {
            view["categories"] = json!(self.fields.categories);
        }
        view
    }

    pub(crate) fn fingerprints(
        &self,
        key: &[u8; 32],
        grant: &Grant,
        claim: &Claim,
    ) -> Option<Checkpoint> {
        let seal = |field: &str, values: Value| {
            mac(
                key,
                &grant.note_scope,
                &[
                    "note-checkpoint",
                    &self.reference,
                    &claim.uid,
                    field,
                    &values.to_string(),
                ],
            )
        };
        let nfc = |value: &str| value.nfc().collect::<String>();
        Some(Checkpoint {
            title: seal("title", json!([nfc(&self.fields.title)]))?,
            due: seal("due", json!([self.fields.due, self.fields.due_time_zone]))?,
            status: seal("status", json!([self.status()]))?,
            progress: seal(
                "progress",
                json!([self.fields.progress.as_deref().map(nfc)]),
            )?,
            categories: if grant.categories {
                Some(seal("categories", json!([self.fields.categories]))?)
            } else {
                None
            },
        })
    }
}

impl Checkpoint {
    pub(super) fn changed_fields(&self, after: &Self) -> Option<Vec<&'static str>> {
        let mut changes = Vec::new();
        for (field, before, now) in [
            ("title", &self.title, &after.title),
            ("due", &self.due, &after.due),
            ("status", &self.status, &after.status),
            ("progress", &self.progress, &after.progress),
        ] {
            if !is_managed_uid(before) {
                return None;
            }
            if before != now {
                changes.push(field);
            }
        }
        if let (Some(before), Some(now)) = (&self.categories, &after.categories) {
            if !is_managed_uid(before) {
                return None;
            }
            if before != now {
                changes.push("categories");
            }
        }
        Some(changes)
    }
}
