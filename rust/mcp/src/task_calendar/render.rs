// SPDX-License-Identifier: AGPL-3.0-only

//! Write only a single managed, private, unscheduled task. Preserve the
//! provider's unrelated properties, including labels outside the read grant.

use super::{CategoryAccess, TaskStatus, parse_managed_task};
use crate::calendar_file::{properties::release_whitespace, text_line};
use chrono::{DateTime, Datelike, Utc};
use ical::tree::line::IcalLine;

mod shape;
use shape::Editable;

pub(crate) enum TaskChange {
    Progress(String),
    Complete,
    Categories(Vec<String>),
}

impl TaskChange {
    fn replaces(&self, field: &str) -> bool {
        field == "DTSTAMP"
            || match self {
                Self::Progress(_) => field == "X-PONSONBY-PROGRESS",
                Self::Complete => matches!(field, "STATUS" | "COMPLETED" | "PERCENT-COMPLETE"),
                Self::Categories(_) => field == "CATEGORIES",
            }
    }
}

fn timestamp(now: i64) -> Option<String> {
    let instant = DateTime::<Utc>::from_timestamp(now, 0)?;
    (1..=9999)
        .contains(&instant.year())
        .then(|| instant.format("%Y%m%dT%H%M%SZ").to_string())
}

fn writable_text(value: &str) -> bool {
    !value.trim_matches(release_whitespace).is_empty()
        && value.encode_utf16().count() <= 256
        && !value.bytes().any(|b| b.is_ascii_control())
}

fn add_categories(output: &mut String, categories: &[String]) -> Option<()> {
    if !categories.is_empty() {
        if categories
            .iter()
            .any(|c| c.contains([',', ';', '\\']) || c.chars().any(char::is_control))
        {
            return None;
        }
        output.push_str(&text_line("CATEGORIES", categories));
    }
    Some(())
}

pub(crate) fn create_task(
    uid: &str,
    title: &str,
    due: Option<&str>,
    categories: &[String],
    now: i64,
) -> Option<String> {
    if !super::is_managed_uid(uid) || !writable_text(title) {
        return None;
    }
    let mut out = String::from(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Void Deck//Ponsonby Tasks//EN\r\nBEGIN:VTODO\r\n",
    );
    out.push_str(&IcalLine::text("UID", uid).to_string());
    out.push_str(&text_line("SUMMARY", &[title]));
    out.push_str("STATUS:NEEDS-ACTION\r\nCLASS:PRIVATE\r\nX-PONSONBY-TASK:1\r\n");
    out.push_str(&IcalLine::text("DTSTAMP", timestamp(now)?).to_string());
    if let Some(value) = due {
        if value.ends_with('Z') {
            let dt = chrono::NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%SZ").ok()?;
            out.push_str(&format!("DUE:{}\r\n", dt.format("%Y%m%dT%H%M%SZ")));
        } else {
            let date = chrono::NaiveDate::parse_from_str(value, "%Y-%m-%d").ok()?;
            out.push_str(&format!("DUE;VALUE=DATE:{}\r\n", date.format("%Y%m%d")));
        }
    }
    add_categories(&mut out, categories)?;
    out.push_str("END:VTODO\r\nEND:VCALENDAR\r\n");
    let (id, fields) = parse_managed_task(&out, CategoryAccess::Granted)?;
    (id == uid
        && fields.title == title
        && fields.due.as_deref() == due
        && fields.categories == categories)
        .then_some(out)
}

pub(crate) fn writable_task(calendar: &str, uid: &str, categories: CategoryAccess) -> bool {
    Editable::parse(calendar, categories).is_some_and(|task| task.uid == uid)
}

pub(crate) fn edit_task(
    calendar: &str,
    uid: &str,
    change: &TaskChange,
    categories: CategoryAccess,
    now: i64,
) -> Option<String> {
    let task = Editable::parse(calendar, categories)?;
    if task.uid != uid || task.status != TaskStatus::Open {
        return None;
    }
    let stamp = timestamp(now)?;
    let mut out = task.retained(change);
    out.push_str(&IcalLine::text("DTSTAMP", &*stamp).to_string());
    match change {
        TaskChange::Progress(note) if writable_text(note) => {
            out.push_str(&text_line("X-PONSONBY-PROGRESS;VALUE=TEXT", &[note]));
        }
        TaskChange::Complete => {
            out.push_str("STATUS:COMPLETED\r\nPERCENT-COMPLETE:100\r\n");
            out.push_str(&IcalLine::text("COMPLETED", stamp).to_string());
        }
        TaskChange::Categories(labels) if matches!(categories, CategoryAccess::Granted) => {
            add_categories(&mut out, labels)?;
        }
        _ => return None,
    }
    out.push_str("END:VTODO\r\nEND:VCALENDAR\r\n");
    let (_, fields) = parse_managed_task(&out, categories)?;
    let changed = match change {
        TaskChange::Progress(note) => fields.progress.as_ref() == Some(note),
        TaskChange::Complete => fields.status == TaskStatus::Completed,
        TaskChange::Categories(labels) => fields.categories == *labels,
    };
    changed.then_some(out)
}

pub(crate) fn preserved_task_fields(before: &str, after: &str, change: &TaskChange) -> bool {
    let read = |data| Editable::parse(data, CategoryAccess::Hidden);
    let (Some(old), Some(new)) = (read(before), read(after)) else {
        return false;
    };
    old.same_untouched_fields(&new, change)
}
