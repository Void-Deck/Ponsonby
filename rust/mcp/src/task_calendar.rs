// SPDX-License-Identifier: AGPL-3.0-only

//! Project one managed VTODO from filtered CalDAV calendar data.

use crate::calendar_file::{Component, read_component, unfold};

mod fields;
mod render;
pub(crate) use render::{TaskChange, create_task, edit_task, preserved_task_fields, writable_task};

/// The caller supplies access under the live grant for the managed task.
#[derive(Clone, Copy)]
pub enum CategoryAccess {
    Hidden,
    Granted,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TaskStatus {
    Open,
    Completed,
    Cancelled,
}

/// The supported managed task fields from the native record.
pub struct TaskFields {
    pub title: String,
    pub due: Option<String>,
    pub due_time_zone: Option<String>,
    pub status: TaskStatus,
    pub progress: Option<String>,
    pub categories: Vec<String>,
}

pub(crate) fn is_managed_uid(uid: &str) -> bool {
    uid.len() == 43
        && uid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// A substring query can match a foreign UID at the same address. Only
/// structurally complete, unambiguous identity evidence retires a claim.
/// Do not require a replacement to have a Ponsonby-generated identifier.
pub(crate) fn observed_replacement(data: &str, expected: &str) -> Option<bool> {
    use crate::calendar_file::{
        InvalidCalendar,
        properties::{release_whitespace, text},
    };
    let calendar = unfold(data)?;
    let mut observed = None;
    read_component(&calendar, Component::Task, |line| {
        let name = line.name.get();
        if name.eq_ignore_ascii_case("RECURRENCE-ID") {
            return Err(InvalidCalendar);
        }
        if name.eq_ignore_ascii_case("UID") {
            let uid = text(&line)?;
            if observed.is_some()
                || uid.is_empty()
                || uid.encode_utf16().count() > 255
                || uid
                    .chars()
                    .any(|c| release_whitespace(c) || c.is_ascii_control())
            {
                return Err(InvalidCalendar);
            }
            observed = Some(uid != expected);
        }
        Ok(())
    })
    .ok()?;
    observed
}

/// Return the native UID and permitted fields for one usable record.
/// The caller still checks the requested UID, member, ETag, and live authorization.
pub fn parse_managed_task(text: &str, categories: CategoryAccess) -> Option<(String, TaskFields)> {
    let calendar = unfold(text)?;
    let mut task = fields::TaskProperties::default();
    read_component(&calendar, Component::Task, |line| {
        task.insert(line, categories)
    })
    .ok()?;
    task.project().ok()
}

#[cfg(test)]
mod write_contract;
