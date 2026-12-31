// SPDX-License-Identifier: AGPL-3.0-only

//! One authenticated tools/call request for a dedicated INBOX.
//! The HTTP adapter owns authentication, routing and body completion.

use crate::{
    RequestBody,
    inbox_grants::InboxGrants,
    mail_read::{InboxSection, MessageKey, MessageUnavailable, read_section},
    message_body::MessageBody,
    plain_text::PlainText,
    protocol::{Revision, request_id},
};
use serde_json::{Value, json};
use std::fmt;

/// Snapshot from a verified reference in a single session. The revision
/// must change on any grant change, including withdrawal followed by renewal.
#[derive(PartialEq, Eq)]
pub struct BodyGrant {
    pub mailbox_id: String,
    pub revision: String,
    pub folder_binding: Option<String>,
    pub key: MessageKey,
    pub permissions: InboxGrants,
}

impl BodyGrant {
    fn permits_read(&self) -> bool {
        self.permissions.can_open_body()
            && !self.mailbox_id.is_empty()
            && !self.revision.is_empty()
            && self
                .folder_binding
                .as_ref()
                .is_none_or(|binding| !binding.is_empty())
    }

    fn still_current(&self, current: Option<Self>) -> bool {
        current.is_some_and(|grant| {
            grant.permits_read()
                && grant.mailbox_id == self.mailbox_id
                && grant.revision == self.revision
                && grant.folder_binding == self.folder_binding
                && grant.key == self.key
        })
    }
}

/// Bound to one authenticated owner, connection and session for this call.
/// Missing or uncertain evidence must produce None at every boundary.
pub trait InboxAccess {
    type Section: InboxSection;

    /// Resolve the opaque reference against the active session and current rights.
    fn resolve_body(&self, reference: &str) -> Option<BodyGrant>;

    /// Open only the matching read-only INBOX and an eligible, fixed inline
    /// text/plain part. Never substitute an attachment or another representation.
    fn open_plain_text(&self, _grant: &BodyGrant) -> Option<(Self::Section, PlainText)> {
        None
    }

    /// Return a confirmed, eligible section without fetching its content.
    /// Plain-text-only adapters use their existing narrower contract.
    fn open_body(&self, grant: &BodyGrant) -> Option<(Self::Section, MessageBody)> {
        self.open_plain_text(grant)
            .map(|(section, text)| (section, MessageBody::Plain(text)))
    }

    /// Serialize the final lookup and synchronous enqueue with revocation.
    /// Invoke enqueue exactly once, passing None on denial or lookup failure.
    fn release(&self, reference: &str, enqueue: impl FnOnce(Option<BodyGrant>));
}

#[derive(Debug, PartialEq, Eq)]
pub struct InvalidRequest;

impl fmt::Display for InvalidRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Invalid get_message request.")
    }
}

impl std::error::Error for InvalidRequest {}

fn reference_argument(arguments: &Value) -> Option<&str> {
    let fields = arguments.as_object()?;
    if fields.len() != 1 {
        return None;
    }
    let reference = fields.get("reference")?.as_str()?;
    // Ponsonby uses JavaScript string lengths.
    (1..=256)
        .contains(&reference.encode_utf16().count())
        .then_some(reference)
}

fn read_body(
    access: &impl InboxAccess,
    reference: &str,
) -> Result<(BodyGrant, String), MessageUnavailable> {
    let grant = access
        .resolve_body(reference)
        .filter(BodyGrant::permits_read)
        .ok_or(MessageUnavailable)?;
    let (mut section, text) = access.open_body(&grant).ok_or(MessageUnavailable)?;
    let still_current = || grant.still_current(access.resolve_body(reference));
    let encoded = read_section(&mut section, grant.key, still_current)?;
    let body = text.decode(encoded)?;
    if !still_current() {
        return Err(MessageUnavailable);
    }
    Ok((grant, body))
}

/// Send one JSON-RPC reply on a recognized call. Unsupported requests return
/// to the transport without invoking the provider or sending any bytes.
pub fn handle_get_message(
    body: RequestBody,
    protocol: Option<&str>,
    access: &impl InboxAccess,
    send: impl FnOnce(Vec<u8>),
) -> Result<(), InvalidRequest> {
    Revision::subsequent(protocol).map_err(|_| InvalidRequest)?;
    let request: Value = serde_json::from_slice(&body.into_bytes()).map_err(|_| InvalidRequest)?;
    let params = &request["params"];
    if request["jsonrpc"] != "2.0"
        || request["method"] != "tools/call"
        || params["name"] != "get_message"
    {
        return Err(InvalidRequest);
    }
    let id = request_id(&request["id"]).ok_or(InvalidRequest)?;
    let Some(reference) = reference_argument(&params["arguments"]) else {
        send(
            json!({
                "jsonrpc": "2.0", "id": id,
                "error": {"code": -32602, "message": "Invalid mail arguments."}
            })
            .to_string()
            .into_bytes(),
        );
        return Ok(());
    };

    let unavailable = json!({
        "jsonrpc": "2.0", "id": id,
        "result": {"isError": true, "content": [{"type": "text", "text": "Message unavailable."}]}
    })
    .to_string()
    .into_bytes();
    let Ok((grant, text)) = read_body(access, reference) else {
        send(unavailable);
        return Ok(());
    };
    let response = json!({
        "jsonrpc": "2.0", "id": id,
        "result": {"content": [{"type": "text", "text": text}]}
    })
    .to_string()
    .into_bytes();

    // Encode privately. Only enqueue while the same decision is still live.
    access.release(reference, |current| {
        send(if grant.still_current(current) {
            response
        } else {
            unavailable
        });
    });
    Ok(())
}
