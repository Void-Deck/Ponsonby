// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeSet;

use chrono::{NaiveDate, NaiveDateTime};
use serde_json::{Value, json};
use unicode_normalization::UnicodeNormalization;

use crate::{
    calendar_file::properties::release_whitespace,
    task_calendar::{TaskChange, is_managed_uid},
};

pub(super) const CREATE: &str = "create_task";
pub(super) const UPDATE: &str = "update_task";
pub(super) const DELETE: &str = "delete_task";

pub(super) struct Create<'a> {
    pub request: &'a str,
    pub title: &'a str,
    pub due: Option<&'a str>,
    pub categories: Vec<String>,
}

#[derive(Clone, Copy)]
pub(super) struct Version<'a> {
    pub reference: &'a str,
    pub revision: &'a str,
}

pub(super) enum Mutation<'a> {
    Create(Create<'a>),
    Update(Version<'a>, TaskChange),
    Delete(Version<'a>),
}

impl<'a> Mutation<'a> {
    pub(super) fn parse(name: &str, input: &'a Value, categories: bool) -> Option<(&'a str, Self)> {
        let args = input.as_object()?;
        let get = |key| args.get(key)?.as_str();
        let list = get("listRef").filter(|s| is_managed_uid(s))?;
        let version = || {
            Some(Version {
                reference: get("reference").filter(|s| is_managed_uid(s))?,
                revision: get("revision").filter(|s| is_managed_uid(s))?,
            })
        };
        let mutation = match name {
            CREATE => {
                let request = get("requestId").filter(|id| {
                    (1..=128).contains(&id.len())
                        && id
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                })?;
                let title = short_text(args.get("title")?)?;
                let due = match args.get("due") {
                    Some(value) => Some(due(value.as_str()?)?),
                    None => None,
                };
                let labels = match args.get("categories") {
                    Some(value) => task_categories(value, categories)?,
                    None => Vec::new(),
                };
                if args.len()
                    != 3 + usize::from(due.is_some()) + usize::from(args.contains_key("categories"))
                {
                    return None;
                }
                Self::Create(Create {
                    request,
                    title,
                    due,
                    categories: labels,
                })
            }
            UPDATE if args.len() == 4 => {
                let change = args.get("change")?.as_object()?;
                if change.len() != 1 {
                    return None;
                }
                let (kind, value) = change.iter().next()?;
                let change = match kind.as_str() {
                    "progress" => TaskChange::Progress(short_text(value)?.to_owned()),
                    "complete" if value == &Value::Bool(true) => TaskChange::Complete,
                    "categories" => TaskChange::Categories(task_categories(value, categories)?),
                    _ => return None,
                };
                Self::Update(version()?, change)
            }
            DELETE if args.len() == 3 => Self::Delete(version()?),
            _ => return None,
        };
        Some((list, mutation))
    }
}

fn short_text(value: &Value) -> Option<&str> {
    let text = value.as_str()?.trim_matches(release_whitespace);
    (!text.is_empty()
        && text.encode_utf16().count() <= 256
        && !text.chars().any(|c| c.is_ascii_control()))
    .then_some(text)
}

fn due(text: &str) -> Option<&str> {
    let shape = text.as_bytes();
    let date = matches!(shape.get(..10)?, [a,b,c,d,b'-',e,f,b'-',g,h]
        if [a,b,c,d,e,f,g,h].into_iter().all(u8::is_ascii_digit));
    let time = matches!(shape.get(10..)?, [b'T',a,b,b':',c,d,b':',e,f,b'Z']
        if [a,b,c,d,e,f].into_iter().all(u8::is_ascii_digit));
    (date
        && match shape.len() {
            10 => NaiveDate::parse_from_str(text, "%Y-%m-%d").is_ok(),
            20 if time => NaiveDateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%SZ")
                .is_ok_and(|value| chrono::Timelike::nanosecond(&value) == 0),
            _ => false,
        })
    .then_some(text)
}

fn task_categories(value: &Value, allowed: bool) -> Option<Vec<String>> {
    let labels = value.as_array()?;
    if !allowed || labels.len() > 16 {
        return None;
    }
    let mut seen = BTreeSet::new();
    labels
        .iter()
        .map(|value| {
            let label = value.as_str()?;
            if label.is_empty()
                || label.trim_matches(release_whitespace) != label
                || label.encode_utf16().count() > 64
                || label
                    .chars()
                    .any(|c| c.is_control() || matches!(c, ',' | ';' | '\\'))
            {
                return None;
            }
            let label: String = label.nfc().collect();
            (label.encode_utf16().count() <= 64
                && seen.insert(label.to_lowercase().nfc().collect::<String>()))
            .then_some(label)
        })
        .collect()
}

pub(in crate::stored_session) fn tools(categories: bool, write: bool, delete: bool) -> Vec<Value> {
    if !write {
        return Vec::new();
    }

    let reference = json!({"type":"string","pattern":"^[A-Za-z0-9_-]{43}$"});
    let labels = json!({"type":"array","maxItems":16,"items":{"type":"string","minLength":1,"maxLength":64}});
    let short_text = json!({"type":"string","minLength":1,"maxLength":256});
    let mut create = json!({
        "listRef": reference, "requestId":{"type":"string","pattern":"^[A-Za-z0-9_-]{1,128}$"},
        "title":short_text, "due":{"anyOf":[{"type":"string","format":"date"},{"type":"string","format":"date-time"}]}
    });
    let shape = |kind: &str, value: Value| {
        json!({
            "type":"object", "properties":{(kind):value}, "required":[kind], "additionalProperties":false
        })
    };
    let mut changes = vec![
        shape("progress", short_text),
        shape("complete", json!({"const":true})),
    ];
    if categories {
        create["categories"] = labels.clone();
        changes.push(shape("categories", labels));
    }

    let tool = |name,
                description,
                properties: Value,
                required: &[&str],
                destructive: bool,
                idempotent: Option<Value>| {
        let mut tool = json!({
            "name":name, "description":description,
            "inputSchema":{
                "$schema":"http://json-schema.org/draft-07/schema#","type":"object",
                "properties":properties,"required":required,"additionalProperties":false
            },
            "annotations":{"readOnlyHint":false,"destructiveHint":destructive,"openWorldHint":true},
            "execution":{"taskSupport":"forbidden"}
        });
        if let Some(hint) = idempotent {
            tool["annotations"]["idempotentHint"] = hint;
        }
        tool
    };
    let mut tools = vec![
        tool(
            CREATE,
            concat!(
                "Save a private task in the selected calendar. ",
                "For due, use YYYY-MM-DD or a UTC time with whole seconds, such as 2041-02-05T09:15:00Z. ",
                "Omit fractional seconds and numeric offsets. Reuse the requestId after an uncertain save."
            ),
            create,
            &["listRef", "requestId", "title"],
            false,
            Some(json!(true)),
        ),
        tool(
            UPDATE,
            if categories {
                "Save progress, mark an open task complete, or replace its categories at the supplied revision. Use [] to clear categories. Reopen after a conflict."
            } else {
                "Save progress or mark an open task complete at the supplied revision. Reopen after a conflict."
            },
            json!({"listRef":reference,"reference":reference,"revision":reference,"change":{"anyOf":changes}}),
            &["listRef", "reference", "revision", "change"],
            false,
            None,
        ),
    ];
    if delete {
        tools.push(tool(
            DELETE,
            concat!(
                "Permanently delete one managed task at the supplied revision. ",
                "If the result is conflict or unknown, stop, tell the mailbox holder, and do not retry the deletion."
            ),
            json!({"listRef":reference,"reference":reference,"revision":reference}),
            &["listRef", "reference", "revision"],
            true,
            Some(json!(false)),
        ));
    }
    tools
}
