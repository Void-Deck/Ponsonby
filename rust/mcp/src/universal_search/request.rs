// SPDX-License-Identifier: AGPL-3.0-only

use super::{Folder, Grants};
use crate::{inbox_reference::SearchBinding, protocol::safe_integer};
use chrono::{DateTime, Datelike, SecondsFormat, Utc};
use serde_json::Value;
use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};

const DAY: i64 = 86_400_000;

#[derive(PartialEq, Eq, serde::Serialize)]
pub(super) enum Source {
    All,
    Mail,
    Calendar,
}

pub(super) struct Arguments<'a> {
    pub source: Source,
    pub query: &'a str,
    pub limit: usize,
    pub cursor: Option<&'a str>,
    pub start: i64,
    pub end: i64,
}

pub(crate) fn literal(value: &str) -> bool {
    !value.is_empty()
        && value.encode_utf16().take(257).count() <= 256
        && !value
            .chars()
            .any(|c| c.is_control() || c.general_category() == GeneralCategory::Format)
}

pub(super) fn instant(ms: i64) -> Option<String> {
    let value = DateTime::<Utc>::from_timestamp_millis(ms)?;
    (1..=9999)
        .contains(&value.year())
        .then(|| value.to_rfc3339_opts(SecondsFormat::AutoSi, true))
}

fn boundary(value: &Value) -> Option<i64> {
    let text = value.as_str()?;
    if !matches!(text.as_bytes().get(10), Some(b'T' | b't'))
        || text
            .split_once('.')
            .is_some_and(|(_, digits)| digits.bytes().take_while(u8::is_ascii_digit).count() > 3)
    {
        return None;
    }
    let date = DateTime::parse_from_rfc3339(text).ok()?;
    if date.timestamp_subsec_millis() >= 1000 || date.year() == 0 {
        return None;
    }
    Some(date.timestamp_millis())
}

impl<'a> Arguments<'a> {
    pub(super) fn parse(params: &'a Value, now: i64) -> Option<Self> {
        let args = params.get("arguments")?;
        if args.as_object()?.keys().any(|key| {
            !matches!(
                key.as_str(),
                "query" | "source" | "limit" | "cursor" | "start" | "end"
            )
        }) {
            return None;
        }
        let limit = match args.get("limit") {
            None => 10,
            Some(value) => usize::try_from(safe_integer(value.as_f64()?)?)
                .ok()
                .filter(|n| (1..=25).contains(n))?,
        };
        let cursor = match args.get("cursor") {
            None => None,
            Some(value) => Some(value.as_str()?),
        };
        let source = match args.get("source").map(Value::as_str) {
            None | Some(Some("all")) => Source::All,
            Some(Some("mail")) => Source::Mail,
            Some(Some("calendar")) => Source::Calendar,
            _ => return None,
        };
        let raw = args["query"].as_str()?;
        let query = raw.trim();
        if !literal(query) || raw.chars().any(char::is_control) {
            return None;
        }
        let (start, end) = match (args.get("start"), args.get("end")) {
            (None, None) => {
                let today = now.div_euclid(DAY).checked_mul(DAY)?;
                (today.checked_sub(31 * DAY)?, today.checked_add(62 * DAY)?)
            }
            (Some(a), Some(b)) if source != Source::Mail => (boundary(a)?, boundary(b)?),
            _ => return None,
        };
        if !(1..=93 * DAY).contains(&end.checked_sub(start)?) {
            return None;
        }
        instant(start)?;
        instant(end)?;
        Some(Self {
            source,
            query,
            limit,
            cursor,
            start,
            end,
        })
    }

    // Bind the entire authorized traversal. A changed source, path, order,
    // instant or mask can never reinterpret an earlier position.
    pub(super) fn binding(
        &self,
        grants: &Grants<'_>,
        field: &'static str,
        position: &str,
    ) -> Option<SearchBinding> {
        let mail = grants
            .mail
            .iter()
            .map(|grant| {
                let identity = match grant.folder {
                    Folder::Inbox => None,
                    Folder::Private {
                        key,
                        path,
                        uid_validity,
                        binding,
                    } => Some((key, path, uid_validity, binding)),
                };
                (
                    identity,
                    grant.permissions.masks(),
                    grant.permissions.can_open_body(),
                )
            })
            .collect::<Vec<_>>();
        let calendar = grants.calendar.map(|c| (c.collection, c.zone, c.location));
        let range =
            (self.source != Source::Mail && calendar.is_some()).then_some((self.start, self.end));
        let context =
            serde_json::to_string(&(&self.source, range, mail, calendar, position)).ok()?;
        Some(SearchBinding {
            revision: grants.revision.to_owned(),
            field,
            query: self.query.to_owned(),
            context,
        })
    }
}
