// SPDX-License-Identifier: AGPL-3.0-only

//! A read can ignore unsupported properties. A rewrite or deletion must
//! account for every line, including properties outside the VTODO.

use ical::tree::line::IcalLine;
use std::collections::BTreeMap;

use super::{CategoryAccess, TaskChange, TaskStatus, parse_managed_task};
use crate::calendar_file::{
    content_line,
    properties::{datetime, digits, text, utc_millis},
    unfold,
};

type Fields = BTreeMap<String, String>;

pub(super) struct Editable {
    pub uid: String,
    pub status: TaskStatus,
    calendar: Fields,
    todo: Fields,
    zone: Fields,
    standard: Fields,
}

#[derive(Clone, Copy, PartialEq)]
enum Section {
    Calendar,
    Task,
    Zone,
    Standard,
}

impl Editable {
    pub(super) fn parse(data: &str, access: CategoryAccess) -> Option<Self> {
        // The shared reader verifies the complete component tree, all
        // BEGIN/END pairs, the single task, and the projected field types.
        let (uid, fields) = parse_managed_task(data, access)?;
        let mut parsed = Self {
            uid,
            status: fields.status,
            calendar: Fields::new(),
            todo: Fields::new(),
            zone: Fields::new(),
            standard: Fields::new(),
        };
        let due_zone = fields.due_time_zone.as_deref();
        let mut section = Section::Calendar;
        let mut seen_zone = false;
        let mut seen_standard = false;
        let mut from = None;
        let mut to = None;
        let mut start = false;
        for row in unfold(data)?.split('\n') {
            let (mut line, tail) = content_line(row.as_bytes()).ok()?;
            if !tail.is_empty() {
                return None;
            }
            let name = line.name.get().to_owned();
            let raw = line.raw_value_str();
            let raw = raw.as_ref();
            if name == "BEGIN" || name == "END" {
                if !line.params.is_empty() {
                    return None;
                }
                section = match (name.as_str(), raw) {
                    ("BEGIN" | "END", "VCALENDAR") | ("END", "VTODO" | "VTIMEZONE") => {
                        Section::Calendar
                    }
                    ("BEGIN", "VTODO") => Section::Task,
                    ("BEGIN", "VTIMEZONE") if !seen_zone && due_zone.is_some() => {
                        seen_zone = true;
                        Section::Zone
                    }
                    ("BEGIN", "STANDARD") if !seen_standard => {
                        seen_standard = true;
                        Section::Standard
                    }
                    ("END", "STANDARD") => Section::Zone,
                    _ => return None,
                };
                continue;
            }

            let properties = match section {
                Section::Calendar if matches!(name.as_str(), "VERSION" | "PRODID" | "CALSCALE") => {
                    if name == "CALSCALE" && raw != "GREGORIAN" {
                        return None;
                    }
                    text(&line).ok()?;
                    &mut parsed.calendar
                }
                Section::Task => {
                    validate_task_field(&line, due_zone)?;
                    &mut parsed.todo
                }
                Section::Zone => {
                    match name.as_str() {
                        "TZID" | "X-LIC-LOCATION" if Some(raw) == due_zone => {}
                        "LAST-MODIFIED" => {
                            utc_millis(&line).ok()?;
                        }
                        _ => return None,
                    }
                    &mut parsed.zone
                }
                Section::Standard => {
                    match name.as_str() {
                        "TZOFFSETFROM" if offset(raw) => from = Some(raw.to_owned()),
                        "TZOFFSETTO" if offset(raw) => to = Some(raw.to_owned()),
                        "DTSTART" if !datetime(raw).ok()?.1 => start = true,
                        "TZNAME" if !text(&line).ok()?.is_empty() => {}
                        _ => return None,
                    }
                    &mut parsed.standard
                }
                _ => return None,
            };
            if section != Section::Task && !line.params.is_empty() {
                return None;
            }
            // Keep parameter spelling and value bytes. Let ical-rs handle
            // wire folding, then require a lossless logical-line round trip.
            line.wire = Default::default();
            line.eol = "\r\n".into();
            let encoded = line.to_string();
            if unfold(&encoded)? != row || properties.insert(name, encoded).is_some() {
                return None;
            }
        }
        if !parsed.todo.contains_key("CLASS") || !parsed.todo.contains_key("X-PONSONBY-TASK") {
            return None;
        }
        if due_zone.is_some()
            && (!parsed.zone.contains_key("TZID") || !start || from.is_none() || from != to)
        {
            return None;
        }
        Some(parsed)
    }

    pub(super) fn retained(&self, change: &TaskChange) -> String {
        let mut output = String::from("BEGIN:VCALENDAR\r\n");
        output.extend(self.calendar.values().map(String::as_str));
        if !self.zone.is_empty() {
            output.push_str("BEGIN:VTIMEZONE\r\n");
            output.extend(self.zone.values().map(String::as_str));
            output.push_str("BEGIN:STANDARD\r\n");
            output.extend(self.standard.values().map(String::as_str));
            output.push_str("END:STANDARD\r\nEND:VTIMEZONE\r\n");
        }
        output.push_str("BEGIN:VTODO\r\n");
        for (name, field) in &self.todo {
            if !change.replaces(name) {
                output.push_str(field);
            }
        }
        output
    }

    pub(super) fn same_untouched_fields(mut self, other: &Self, change: &TaskChange) -> bool {
        // The server may stamp a new revision and replace its own product
        // identifier. Preserve all other properties, including hidden labels.
        self.todo.retain(|name, _| {
            !change.replaces(name) && !matches!(name.as_str(), "LAST-MODIFIED" | "SEQUENCE")
        });
        self.zone == other.zone
            && self.standard == other.standard
            && self
                .todo
                .iter()
                .all(|(name, field)| other.todo.get(name) == Some(field))
            && other.todo.keys().all(|name| {
                self.todo.contains_key(name)
                    || change.replaces(name)
                    || matches!(name.as_str(), "LAST-MODIFIED" | "SEQUENCE")
            })
    }
}

fn validate_task_field(line: &IcalLine<'_>, due_zone: Option<&str>) -> Option<()> {
    let name = line.name.get();
    let raw = line.raw_value_str();
    if !line.params.is_empty() {
        let [parameter] = line.params.as_slice() else {
            return None;
        };
        let [value] = parameter.values.as_slice() else {
            return None;
        };
        match (name, parameter.name.get(), value.get()) {
            ("DUE" | "DTSTART", "VALUE", "DATE") | ("X-PONSONBY-PROGRESS", "VALUE", "TEXT") => {}
            ("DUE", "TZID", zone) if Some(zone) == due_zone => {}
            _ => return None,
        }
    }
    match name {
        "X-PONSONBY-TASK" if raw == "1" => {}
        "CLASS" if raw == "PRIVATE" => {}
        "DTSTAMP" | "LAST-MODIFIED" | "CREATED" => {
            utc_millis(line).ok()?;
        }
        "PRIORITY" if raw.len() == 1 && digits(&raw) => {}
        "SEQUENCE" if digits(&raw) && raw.parse::<i32>().is_ok() => {}
        "DTSTART" if !line.params.is_empty() && raw.len() == 8 && digits(&raw) => {
            chrono::NaiveDate::parse_from_str(&raw, "%Y%m%d").ok()?;
        }
        "DTSTART" if line.params.is_empty() => {
            datetime(&raw).ok()?;
        }
        // Already validated by the reader. Opaque CATEGORIES are retained
        // verbatim when the holder has withheld access to their content.
        "UID"
        | "SUMMARY"
        | "DESCRIPTION"
        | "DUE"
        | "X-PONSONBY-PROGRESS"
        | "STATUS"
        | "COMPLETED"
        | "PERCENT-COMPLETE"
        | "CATEGORIES" => {}
        _ => return None,
    }
    Some(())
}

fn offset(value: &str) -> bool {
    let Some(hhmm) = value.strip_prefix(['+', '-']) else {
        return false;
    };
    hhmm.len() == 4 && digits(hhmm) && &hhmm[..2] <= "23" && &hhmm[2..] <= "59" && value != "-0000"
}
