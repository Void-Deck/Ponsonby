// SPDX-License-Identifier: AGPL-3.0-only

//! Common MCP paging arguments and bounded INBOX response shapes.

use crate::protocol::{request_id, safe_integer, valid_envelope};
use serde::Serialize;
use serde_json::{Value, json};

pub(crate) struct PageOptions<'a> {
    pub folder: &'a str,
    pub limit: usize,
    pub cursor: Option<&'a str>,
}

impl<'a> PageOptions<'a> {
    pub fn parse(args: &'a Value, filters: &[&str]) -> Option<Self> {
        let mut options = Self {
            folder: "INBOX",
            limit: 10,
            cursor: None,
        };
        let Some(value) = args.get("arguments") else {
            return Some(options);
        };
        for (name, value) in value.as_object()? {
            match name.as_str() {
                "folder" => {
                    let folder = value.as_str()?;
                    if folder.len() > 32
                        || !folder.as_bytes().first()?.is_ascii_alphabetic()
                        || !folder
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                    {
                        return None;
                    }
                    options.folder = folder;
                }
                "limit" => {
                    let limit = safe_integer(value.as_f64()?)?;
                    if !(1..=25).contains(&limit) {
                        return None;
                    }
                    options.limit = usize::try_from(limit).ok()?;
                }
                "cursor" => {
                    let cursor = value.as_str()?;
                    if !(1..=256).contains(&cursor.encode_utf16().count()) {
                        return None;
                    }
                    options.cursor = Some(cursor);
                }
                key if filters.contains(&key) => {}
                _ => return None,
            }
        }
        Some(options)
    }
}

pub(crate) struct PageCall<'a> {
    id: Value,
    pub params: &'a Value,
}

impl<'a> PageCall<'a> {
    pub fn parse(request: &'a Value, name: &str) -> Option<Self> {
        let params = &request["params"];
        if !valid_envelope(request) || request["method"] != "tools/call" || params["name"] != name {
            return None;
        }
        Some(Self {
            id: request_id(&request["id"])?,
            params,
        })
    }

    pub fn invalid_arguments(&self) -> Vec<u8> {
        self.invalid("Invalid mail arguments.")
    }

    pub fn invalid_search(&self) -> Vec<u8> {
        self.invalid("Invalid search arguments.")
    }

    pub(crate) fn invalid(&self, message: &str) -> Vec<u8> {
        json!({
            "jsonrpc":"2.0", "id":self.id,
            "error":{"code":-32602,"message":message}
        })
        .to_string()
        .into_bytes()
    }

    pub fn unavailable(&self) -> Vec<u8> {
        self.failure("Inbox unavailable.")
    }

    pub fn search_unavailable(&self) -> Vec<u8> {
        self.failure("Search unavailable.")
    }

    pub(crate) fn task_failure(&self, page: &impl Serialize) -> Option<Vec<u8>> {
        Some(self.failure(&serde_json::to_string(page).ok()?))
    }

    fn failure(&self, message: &str) -> Vec<u8> {
        json!({
            "jsonrpc":"2.0", "id":self.id,
            "result":{"isError":true,"content":[{"type":"text","text":message}]}
        })
        .to_string()
        .into_bytes()
    }

    pub fn success(&self, page: &impl Serialize) -> Option<Vec<u8>> {
        let text = serde_json::to_string(page).ok()?;
        Some(
            json!({
                "jsonrpc":"2.0", "id":self.id, "result":{"content":[{"type":"text","text":text}]}
            })
            .to_string()
            .into_bytes(),
        )
    }
}
