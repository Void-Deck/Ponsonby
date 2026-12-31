// SPDX-License-Identifier: AGPL-3.0-only

//! Stateless MCP discovery for authenticated readers.

pub(crate) mod client_capabilities;
mod params;

use crate::{
    RequestBody,
    inbox_grants::InboxGrants,
    protocol::{Revision, request_id},
};
use serde_json::{Value, json};
use std::fmt;

/// Bind this decision to the authenticated session. Call enqueue exactly
/// once while the latest effective grants are protected from withdrawal.
/// Pass None on session loss or uncertainty, even if a cached grant exists.
pub trait DiscoveryAccess {
    fn release_tools(&self, enqueue: impl FnOnce(Option<&InboxGrants>));
}

#[derive(Debug, PartialEq, Eq)]
pub enum DiscoveryReply {
    Json(Vec<u8>),
    /// Acknowledge a notification with HTTP 202 and an empty body.
    Accepted,
    /// The transport must challenge again without exposing any tools.
    Unauthorized,
}

#[derive(Debug, PartialEq, Eq)]
pub struct InvalidRequest;

impl fmt::Display for InvalidRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Invalid discovery request.")
    }
}

impl std::error::Error for InvalidRequest {}

fn reply(id: Value, result: Value) -> DiscoveryReply {
    let message = json!({"jsonrpc": "2.0", "id": id, "result": result});
    DiscoveryReply::Json(message.to_string().into_bytes())
}

fn initialize(params: &Value) -> Result<Value, InvalidRequest> {
    let proposal = params["protocolVersion"].as_str().ok_or(InvalidRequest)?;
    if !params::valid_capabilities(&params["capabilities"])
        || !params::valid_client(&params["clientInfo"])
    {
        return Err(InvalidRequest);
    }
    Ok(json!({
        "protocolVersion": Revision::initialize(proposal).as_str(),
        "capabilities": {"tools": {"listChanged": true}},
        "serverInfo": {"name": "ponsonby", "version": env!("CARGO_PKG_VERSION")}
    }))
}

fn get_message_tool() -> Value {
    json!({
        "name": "get_message",
        "description": concat!(
            "Open one message from an approved folder using its reference. ",
            "Readable HTML is returned as text. Opening preserves read state."
        ),
        "inputSchema": {
            "$schema": "http://json-schema.org/draft-07/schema#",
            "type": "object",
            "properties": {"reference": {"type": "string", "minLength": 1, "maxLength": 256}},
            "required": ["reference"],
            "additionalProperties": false
        },
        "annotations": {
            "readOnlyHint": true,
            "destructiveHint": false,
            "openWorldHint": false
        },
        "execution": {"taskSupport": "forbidden"}
    })
}

fn list_messages_tool() -> Value {
    json!({
        "name": "list_messages",
        "description": concat!(
            "List one approved folder, newest first. The default is INBOX. ",
            "Use a reference with get_message and nextCursor to continue. Listing preserves read state."
        ),
        "inputSchema": {
            "$schema": "http://json-schema.org/draft-07/schema#",
            "type": "object",
            "properties": {
                "folder": {"type": "string", "pattern": "^[A-Za-z][A-Za-z0-9-]{0,31}$"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 25},
                "cursor": {"type": "string", "minLength": 1, "maxLength": 256}
            },
            "additionalProperties": false
        },
        "annotations": {"readOnlyHint": true, "destructiveHint": false, "openWorldHint": false},
        "execution": {"taskSupport": "forbidden"}
    })
}

fn search_messages_tool() -> Value {
    let day = json!({"type": "string", "format": "date"});
    json!({
        "name": "search_messages",
        "description": concat!(
            "Search approved mail by literal text or a UTC received day (YYYY-MM-DD). ",
            "Use since and before for an inclusive start day and exclusive end day. ",
            "The default folder is INBOX. Use all to search approved folders, one per page. ",
            "Reuse the same folder and filters with nextCursor, even when a page is empty. ",
            "An incomplete page may have missed matches."
        ),
        "inputSchema": {
            "$schema": "http://json-schema.org/draft-07/schema#",
            "type": "object",
            "properties": {
                "folder": {"type":"string","pattern":"^[A-Za-z][A-Za-z0-9-]{0,31}$"},
                "field": {"type":"string","enum":["from","subject","preview","receivedAt","body"]},
                "query": {"type":"string"},
                "limit": {"type":"integer","minimum":1,"maximum":25},
                "cursor": {"type":"string","minLength":1,"maxLength":256},
                "since": day,
                "before": day
            },
            "required":["field","query"],
            "additionalProperties": false
        },
        "annotations":{"readOnlyHint":true,"destructiveHint":false,"openWorldHint":false},
        "execution":{"taskSupport":"forbidden"}
    })
}

fn set_read_state_tool() -> Value {
    json!({
        "name": "set_read_state",
        "description": concat!(
            "Explicitly mark one selected INBOX message read or unread. ",
            "Use its message reference and set read to true or false. ",
            "If an update cannot be confirmed, check its state before requesting another change."
        ),
        "inputSchema": {
            "$schema": "http://json-schema.org/draft-07/schema#",
            "type": "object",
            "properties": {
                "reference": {"type": "string", "minLength": 1, "maxLength": 256},
                "read": {"type": "boolean"}
            },
            "required": ["reference", "read"],
            "additionalProperties": false
        },
        "annotations": {"readOnlyHint": false, "destructiveHint": false, "openWorldHint": false},
        "execution": {"taskSupport": "forbidden"}
    })
}

/// Authentication and complete, bounded body collection precede this call.
/// Invalid or unsupported inputs return to the transport without sending.
pub fn handle_discovery(
    body: RequestBody,
    protocol: Option<&str>,
    access: &impl DiscoveryAccess,
    send: impl FnOnce(DiscoveryReply),
) -> Result<(), InvalidRequest> {
    discover(
        body,
        protocol,
        access,
        false,
        NotificationTools::Disabled,
        send,
    )
}

pub(crate) enum ToolSet<'a> {
    BodyOnly(&'a InboxGrants),
    StoredSession {
        inbox: &'a InboxGrants,
        mail: &'a [crate::universal_search::MailGrant<'a>],
        additional: Vec<Value>,
    },
}

/// A configured but temporarily unreachable sender still has a local
/// subscription ledger. Only pairing requires a live sender.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum NotificationTools {
    Disabled,
    StatusOnly,
    StatusAndPairing,
}

/// Select the entire inventory during a single protected handoff.
pub(crate) trait InventoryAccess {
    // The body-only library interface does not serve app resources.
    const SERVES_APPS: bool;

    fn release_inventory(
        &self,
        notifications: NotificationTools,
        enqueue: impl FnOnce(Option<ToolSet<'_>>),
    );
}

impl<T: DiscoveryAccess> InventoryAccess for T {
    const SERVES_APPS: bool = false;

    fn release_inventory(
        &self,
        _notifications: NotificationTools,
        enqueue: impl FnOnce(Option<ToolSet<'_>>),
    ) {
        self.release_tools(|current| enqueue(current.map(ToolSet::BodyOnly)));
    }
}

pub(crate) fn discover<A: InventoryAccess>(
    body: RequestBody,
    protocol: Option<&str>,
    access: &A,
    events: bool,
    notifications: NotificationTools,
    send: impl FnOnce(DiscoveryReply),
) -> Result<(), InvalidRequest> {
    let request: Value = serde_json::from_slice(&body.into_bytes()).map_err(|_| InvalidRequest)?;
    if !crate::protocol::valid_envelope(&request) {
        return Err(InvalidRequest);
    }
    let method = request["method"].as_str().ok_or(InvalidRequest)?;
    let params = &request["params"];
    if method != "initialize" {
        Revision::subsequent(protocol).map_err(|_| InvalidRequest)?;
    }
    match method {
        "initialize" => {
            let id = request_id(&request["id"]).ok_or(InvalidRequest)?;
            let mut result = initialize(params)?;
            if A::SERVES_APPS && client_capabilities::available() {
                result["capabilities"]["resources"] = json!({});
            }
            if events {
                result["capabilities"]["events"] = json!({});
            }
            send(reply(id, result));
        }
        "notifications/initialized" if request.get("id").is_none() => {
            send(DiscoveryReply::Accepted);
        }
        "tools/list" if params.get("cursor").is_none() => {
            let id = request_id(&request["id"]).ok_or(InvalidRequest)?;
            // Build the fixed schemas before the synchronized decision. Only
            // the final selection and bounded JSON reply depend on live access.
            let open = get_message_tool();
            let list = list_messages_tool();
            let search = search_messages_tool();
            let mark = set_read_state_tool();
            let check = A::SERVES_APPS.then(client_capabilities::descriptor);
            access.release_inventory(notifications, |current| {
                let mut visible = Vec::with_capacity(5);
                match current {
                    None => return send(DiscoveryReply::Unauthorized),
                    Some(ToolSet::BodyOnly(inbox)) => {
                        if inbox.can_open_body() {
                            visible.push(open);
                        }
                    }
                    Some(ToolSet::StoredSession {
                        inbox,
                        mail,
                        additional,
                    }) => {
                        if mail.iter().any(|grant| grant.permissions.can_open_body()) {
                            visible.push(open);
                        }
                        if mail.iter().any(|grant| grant.permissions.can_list()) {
                            visible.push(list);
                        }
                        if mail.iter().any(|grant| grant.permissions.can_search()) {
                            visible.push(search);
                        }
                        if inbox.can_change_read_state() {
                            visible.push(mark);
                        }
                        visible.extend(additional);
                        visible.extend(check);
                    }
                }
                visible.retain(|tool| {
                    tool["name"]
                        .as_str()
                        .is_some_and(crate::session_ledger::tool_review::registered)
                });
                send(reply(id, json!({"tools": visible})));
            });
        }
        _ => return Err(InvalidRequest),
    }
    Ok(())
}
