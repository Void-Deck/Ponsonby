// SPDX-License-Identifier: AGPL-3.0-only

use crate::{
    calendar_file::properties::release_whitespace, event_calendar::EventWindow,
    universal_search::request::literal,
};
use serde_json::{Value, json};

pub(super) const BUSY: &str = "check_calendar_availability";
const LIST: &str = "list_calendar_events";
const SEARCH: &str = "search_calendar_events";
const GET: &str = "get_calendar_event";

pub(in crate::stored_session) fn tools(
    rights: super::super::search::EventRights,
    details: bool,
) -> Vec<Value> {
    let mut result = Vec::new();
    let date = json!({"type":"string","format":"date-time"});
    let opaque = json!({"type":"string","minLength":1,"maxLength":1024});
    let mut add = |name: &str, description: &str, properties: Value, required: Vec<&str>| {
        result.push(json!({
            "name":name,"description":description,
            "inputSchema":{"$schema":"http://json-schema.org/draft-07/schema#","type":"object","properties":properties,"required":required,"additionalProperties":false},
            "annotations":{"readOnlyHint":true,"destructiveHint":false,"openWorldHint":false},
            "execution":{"taskSupport":"forbidden"}
        }));
    };
    if rights.available {
        add(
            BUSY,
            "Check up to 93 days for busy intervals. Unknown availability does not mean free.",
            json!({"start":date,"end":date}),
            vec!["start", "end"],
        );
    }
    if details {
        add(
            LIST,
            "List up to 25 appointments over at most 93 days. Continue with nextCursor and the same dates.",
            json!({"start":date,"end":date,"cursor":opaque}),
            vec!["start", "end"],
        );
        add(
            SEARCH,
            "Find a literal phrase in titles and permitted locations over at most 93 days. Continue with nextCursor and the same dates and query.",
            json!({"start":date,"end":date,"query":{"type":"string","minLength":1,"maxLength":256},"cursor":opaque}),
            vec!["start", "end", "query"],
        );
        add(
            GET,
            "Open the latest appointment using its reference from a list or search.",
            json!({"reference":opaque}),
            vec!["reference"],
        );
    }
    if rights.write {
        let mut mutation = |name: &str,
                            description: &str,
                            properties: Value,
                            required: Vec<&str>,
                            idempotent: bool| {
            result.push(json!({
                "name": name, "description": description,
                "inputSchema":{"$schema":"http://json-schema.org/draft-07/schema#","type":"object","properties":properties,"required":required,"additionalProperties":false},
                "annotations":{"readOnlyHint":false,"destructiveHint":true,"openWorldHint":false,"idempotentHint":idempotent},
                "execution":{"taskSupport":"forbidden"}
            }));
        };
        mutation(
            "save_calendar_event",
            "Create a private timed appointment or edit it with its current reference and revision. Use whole seconds with an offset. Omit location to preserve it. Clearing it requires location permission. Use the same requestId after uncertainty. Stop on conflict. No invitations or recurring edits.",
            json!({
                "requestId":{"type":"string","minLength":1,"maxLength":128},
                "title":{"type":"string","minLength":1,"maxLength":256},
                "start":date,"end":date,"location":{"type":"string","maxLength":512},
                "reference":opaque,"revision":opaque
            }),
            vec!["requestId", "title", "start", "end"],
            true,
        );
        if rights.delete {
            mutation(
                "delete_calendar_event",
                "Permanently delete one editable private appointment, including one the holder created. Excludes invitations and recurring events. Stop on conflict. If the outcome is unknown, check SOGo and do not retry.",
                json!({"reference":opaque,"revision":opaque}),
                vec!["reference", "revision"],
                false,
            );
        }
    }
    result
}

pub(super) enum Read<'a> {
    Busy(EventWindow),
    Page {
        start: i64,
        end: i64,
        query: Option<&'a str>,
        cursor: Option<&'a str>,
    },
    Open(&'a str),
}

// The released calendar accepts fractional seconds of any precision.
// Keep its uppercase RFC 3339 form and compare instants in milliseconds.
pub(super) fn boundary(value: &Value) -> Option<i64> {
    let text = value.as_str()?;
    if !text.is_ascii() || text.as_bytes().get(10) != Some(&b'T') || text.ends_with('z') {
        return None;
    }
    let date = chrono::DateTime::parse_from_rfc3339(text).ok()?;
    (date.timestamp_subsec_millis() < 1000).then(|| date.timestamp_millis())
}

pub(super) fn opaque(value: &Value) -> Option<&str> {
    let token = value.as_str()?;
    ((1..=1024).contains(&token.len())
        && token
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')))
    .then_some(token)
}

impl<'a> Read<'a> {
    pub(super) fn parse(name: &str, params: &'a Value) -> Option<Self> {
        if params.get("task").is_some() {
            return None;
        }
        let input = params.get("arguments")?.as_object()?;
        if name == GET && input.len() == 1 {
            return Some(Self::Open(opaque(input.get("reference")?)?));
        }
        let start = boundary(input.get("start")?)?;
        let end = boundary(input.get("end")?)?;
        let window = EventWindow::new(start, end)?;
        if name == BUSY && input.len() == 2 {
            return Some(Self::Busy(window));
        }
        let query = match name {
            LIST => None,
            SEARCH => {
                let text = input
                    .get("query")?
                    .as_str()?
                    .trim_matches(release_whitespace);
                Some(literal(text).then_some(text)?)
            }
            _ => return None,
        };
        let cursor = match input.get("cursor") {
            None => None,
            Some(value) => Some(opaque(value)?),
        };
        (input.len() == 2 + usize::from(query.is_some()) + usize::from(cursor.is_some())).then_some(
            Self::Page {
                start,
                end,
                query,
                cursor,
            },
        )
    }
}
