// SPDX-License-Identifier: AGPL-3.0-only

use super::super::arguments::{boundary, opaque};
use crate::{
    calendar_file::properties::release_whitespace,
    event_calendar::{EventWindow, change::Save},
};
use serde_json::Value;
use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};

pub(super) enum Change<'a> {
    Write {
        request: &'a str,
        prior: Option<Version<'a>>,
        save: Save<'a>,
    },
    Delete(Version<'a>),
}

#[derive(Clone, Copy)]
pub(super) struct Version<'a> {
    pub reference: &'a str,
    pub revision: &'a str,
}

fn plain(value: &Value, limit: usize) -> Option<&str> {
    let text = value.as_str()?.trim_matches(release_whitespace);
    (!text.is_empty()
        && text.encode_utf16().count() <= limit
        && !text
            .chars()
            .any(|c| c.is_control() || c.general_category() == GeneralCategory::Format))
    .then_some(text)
}

impl<'a> Change<'a> {
    pub(super) fn parse(name: &str, params: &'a Value) -> Option<Self> {
        if params.get("task").is_some() {
            return None;
        }
        let args = params.get("arguments")?.as_object()?;
        let prior = match (args.get("reference"), args.get("revision")) {
            (None, None) => None,
            (Some(r), Some(v)) => Some(Version {
                reference: opaque(r)?,
                revision: opaque(v)?,
            }),
            _ => return None,
        };
        if name == "delete_calendar_event" {
            return (args.len() == 2).then_some(Self::Delete(prior?));
        }
        let location = match args.get("location") {
            None => None,
            Some(v) if v.as_str() == Some("") => Some(""),
            Some(v) => Some(plain(v, 512)?),
        };
        let request = opaque(args.get("requestId")?)?;
        let start_ms = boundary(args.get("start")?)?;
        let end_ms = boundary(args.get("end")?)?;
        EventWindow::new(start_ms, end_ms)?;
        if name != "save_calendar_event"
            || request.len() > 128
            || start_ms % 1000 != 0
            || end_ms % 1000 != 0
            || args.len() != 4 + 2 * usize::from(prior.is_some()) + usize::from(location.is_some())
        {
            return None;
        }
        Some(Self::Write {
            request,
            prior,
            save: Save {
                start_ms,
                end_ms,
                location,
                title: plain(args.get("title")?, 256)?,
            },
        })
    }
}
