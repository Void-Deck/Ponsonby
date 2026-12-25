// SPDX-License-Identifier: AGPL-3.0-only

//! The editable subset of the calendar reader. These types describe provider
//! data, never authority. A caller must still match the current grant, native
//! resource, revision and ETag at dispatch.

use super::{EventAccess, EventWindow, UtcEvent, parse_utc_event};
use crate::calendar_file::{content_line, properties::text, text_line, unfold};
use chrono::{DateTime, Datelike, Utc};
use ical::tree::line::IcalLine;
use std::collections::BTreeMap;
use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};

pub struct Save<'a> {
    pub title: &'a str,
    pub location: Option<&'a str>,
    pub start_ms: i64,
    pub end_ms: i64,
}

/// Only direct properties in the edit profile can be preserved.
/// Keep the raw escaped values so an omitted field is never rewritten from
/// the more limited projection shown to the client.
pub struct Editable {
    uid: String,
    event: UtcEvent,
    header: BTreeMap<String, String>,
    fields: BTreeMap<String, String>,
}

fn linked(text: &str) -> bool {
    let mapper = icu_casemap::CaseMapper::new();
    let lower: String = text
        .chars()
        .map(|value| mapper.simple_fold(value))
        .collect();
    lower
        .match_indices(['h', 'f', 'w', 'm', 't', 's', 'd'])
        .any(|(index, _)| {
            let boundary = index == 0 || {
                let prior = lower.as_bytes()[index - 1];
                !prior.is_ascii_alphanumeric() && prior != b'_'
            };
            boundary
                && [
                    "http:", "https:", "ftp:", "webcal:", "mailto:", "tel:", "sip:", "sips:",
                    "file:", "data:", "www.",
                ]
                .iter()
                .any(|token| lower[index..].starts_with(token))
        })
}

fn stamp(ms: i64) -> Option<String> {
    let instant = DateTime::<Utc>::from_timestamp_millis(ms)?;
    (1..=9999)
        .contains(&instant.year())
        .then(|| instant.format("%Y%m%dT%H%M%SZ").to_string())
}

fn plain(text: &str, limit: usize) -> bool {
    !text.is_empty()
        && text.trim() == text
        && text.encode_utf16().count() <= limit
        && !text
            .chars()
            .any(|c| c.is_control() || c.general_category() == GeneralCategory::Format)
        && !linked(text)
}

impl Editable {
    pub fn parse(data: &str) -> Option<Self> {
        let (uid, event) = parse_utc_event(data, EventAccess::DetailsWithLocation)?;
        let event = event?;
        if event.end_ms <= event.start_ms {
            return None;
        }
        let mut header = BTreeMap::new();
        let mut fields = BTreeMap::new();
        let logical = unfold(data)?;
        let mut rest = logical.as_bytes();
        let mut in_event = false;
        while !rest.is_empty() {
            let (line, tail) = content_line(rest).ok()?;
            rest = tail;
            if !line.params.is_empty() {
                return None;
            }
            let name = line.name.get().to_ascii_uppercase();
            let value = str::from_utf8(line.raw_value().as_ref()).ok()?.to_owned();
            match name.as_str() {
                "BEGIN" | "END" => {
                    if value.eq_ignore_ascii_case("VEVENT") {
                        in_event = name == "BEGIN";
                    } else if !value.eq_ignore_ascii_case("VCALENDAR") {
                        return None;
                    }
                    continue;
                }
                "VERSION" | "PRODID" | "CALSCALE" if !in_event => {
                    if header.insert(name, value).is_some() {
                        return None;
                    }
                    continue;
                }
                _ if !in_event => return None,
                "UID" | "DTSTART" | "DTEND" | "DTSTAMP" | "CREATED" | "LAST-MODIFIED"
                | "SEQUENCE" | "STATUS" | "TRANSP" | "CATEGORIES" | "PRIORITY" | "GEO" => {}
                "CLASS" if value.eq_ignore_ascii_case("PRIVATE") => {}
                "LOCATION" | "SUMMARY" | "DESCRIPTION" if !linked(&text(&line).ok()?) => {}
                _ => return None,
            }
            if fields.insert(name, value).is_some() {
                return None;
            }
        }
        Some(Self {
            uid,
            event,
            header,
            fields,
        })
    }

    /// Absence of CLASS is compatible with an edit in an owner-only calendar,
    /// but never establishes a private appointment for permanent removal.
    pub fn explicitly_private(&self) -> bool {
        self.fields.contains_key("CLASS")
    }

    pub(crate) fn location(&self) -> Option<&str> {
        self.event.details.as_ref()?.location.as_deref()
    }

    pub(crate) fn utc_event(&self) -> &UtcEvent {
        &self.event
    }

    pub fn uid(&self) -> &str {
        &self.uid
    }

    /// Provider-managed timestamps, sequence and folding can change. This
    /// projection stays local and is compared under the attempt's keyed MAC.
    /// Ponsonby stores the seven serialized properties in fixed order,
    /// followed by the decoded location. An empty location means absent.
    pub(crate) fn preservation(&self) -> ([Option<String>; 7], Option<&str>) {
        let retained = [
            "CLASS",
            "DESCRIPTION",
            "CATEGORIES",
            "PRIORITY",
            "STATUS",
            "TRANSP",
            "GEO",
        ]
        .map(|name| self.fields.get(name).map(|raw| format!("{name}:{raw}")));
        (retained, self.location().filter(|value| !value.is_empty()))
    }

    pub fn matches(&self, uid: &str, save: &Save<'_>) -> bool {
        self.uid == uid
            && self.event.start_ms == save.start_ms
            && self.event.end_ms == save.end_ms
            && self.event.details.as_ref().is_some_and(|details| {
                details.title == save.title
                    && save.location.is_none_or(|place| {
                        details.location.as_deref() == (!place.is_empty()).then_some(place)
                    })
            })
    }
}

fn retain(output: &mut String, name: &str, raw: &str) {
    // A parsed value may itself be a list. Fold the original property with
    // the library without treating its separators as new TEXT input.
    let mut line = IcalLine::text(name, "");
    line.value = ical::tree::value::node::IcalValueNode::parse(raw.as_bytes());
    output.push_str(&line.to_string());
}

impl Save<'_> {
    /// UID and timestamp come from the trusted caller, never MCP arguments.
    /// A missing location preserves it, while an explicit empty value clears it.
    pub fn render(&self, uid: &str, now_ms: i64, prior: Option<&Editable>) -> Option<String> {
        EventWindow::new(self.start_ms, self.end_ms)?;
        if self.start_ms % 1000 != 0
            || self.end_ms % 1000 != 0
            || !plain(self.title, 256)
            || self
                .location
                .is_some_and(|s| !s.is_empty() && !plain(s, 512))
            || uid.trim().is_empty()
            || uid.encode_utf16().count() > 1024
            || uid.chars().any(char::is_control)
            || prior.is_some_and(|previous| previous.uid != uid)
        {
            return None;
        }
        let mut out = String::from("BEGIN:VCALENDAR\r\n");
        if let Some(previous) = prior {
            for (name, value) in &previous.header {
                retain(&mut out, name, value);
            }
        } else {
            out.push_str("VERSION:2.0\r\nPRODID:-//Void Deck//Ponsonby Calendar//EN\r\n");
        }
        out.push_str("BEGIN:VEVENT\r\n");
        if let Some(previous) = prior {
            for (name, value) in &previous.fields {
                match name.as_str() {
                    "DTSTART" | "DTEND" | "DTSTAMP" | "SUMMARY" => continue,
                    "LOCATION" if self.location.is_some() => continue,
                    _ => retain(&mut out, name, value),
                }
            }
        } else {
            out.push_str(&text_line("UID", &[uid]));
            out.push_str("CLASS:PRIVATE\r\n");
        }
        for (name, ms) in [
            ("DTSTAMP", now_ms),
            ("DTSTART", self.start_ms),
            ("DTEND", self.end_ms),
        ] {
            out.push_str(&IcalLine::text(name, stamp(ms)?).to_string());
        }
        out.push_str(&text_line("SUMMARY", &[self.title]));
        if let Some(place) = self.location.filter(|s| !s.is_empty()) {
            out.push_str(&text_line("LOCATION", &[place]));
        }
        out.push_str("END:VEVENT\r\nEND:VCALENDAR\r\n");
        Editable::parse(&out)?.matches(uid, self).then_some(out)
    }
}
