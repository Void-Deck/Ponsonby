// SPDX-License-Identifier: AGPL-3.0-only

//! One interactive flag change on the authenticated request's enrolled INBOX.

use serde_json::{Value, json};

use super::StoredSession;
use crate::{
    imap::{ImapAccount, ReadStateError},
    inbox_reference::Purpose,
    protocol::{Revision, request_id},
};

fn arguments(params: &Value) -> Option<(&str, bool)> {
    let fields = params.get("arguments")?.as_object()?;
    if fields.len() != 2 || params.get("task").is_some() {
        return None;
    }
    let reference = fields.get("reference")?.as_str()?;
    if !(1..=256).contains(&reference.encode_utf16().count()) {
        return None;
    }
    Some((reference, fields.get("read")?.as_bool()?))
}

fn reply(id: &Value, outcome: Result<bool, ReadStateError>) -> Vec<u8> {
    let result = match outcome {
        Ok(read) => json!({"content":[{"type":"text","text":json!({"read":read}).to_string()}]}),
        Err(error) => json!({"isError":true,"content":[{"type":"text","text":error.to_string()}]}),
    };
    json!({"jsonrpc":"2.0", "id":id, "result":result})
        .to_string()
        .into_bytes()
}

impl StoredSession<'_> {
    /// The HTTP dispatcher authenticates and checks the envelope and tool name.
    pub(crate) fn set_read_state(
        &self,
        provider: &ImapAccount<'_>,
        protocol: Option<&str>,
        request: &Value,
        send: impl FnOnce(Vec<u8>),
    ) -> Option<()> {
        Revision::subsequent(protocol).ok()?;
        let id = request_id(&request["id"])?;
        let Some((reference, read)) = arguments(&request["params"]) else {
            send(
                json!({
                    "jsonrpc":"2.0", "id":id,
                    "error":{"code":-32602,"message":"Invalid mail arguments."}
                })
                .to_string()
                .into_bytes(),
            );
            return Some(());
        };

        let denied = reply(&id, Err(ReadStateError::Unavailable));
        let inbox = &self.request.inbox;
        let Some(key) = self.request.mail_scope().open_position(
            inbox.reference_key,
            reference,
            Purpose::Message,
        ) else {
            send(denied);
            return Some(());
        };

        // The provider checks the same live decision before connecting and
        // immediately before STORE. No network activity holds a storage lock.
        let outcome = provider.set_read_state(key, read, || {
            self.with_decision(|decision| {
                decision.is_some_and(|d| d.grant.permissions.can_change_read_state())
            })
        });
        let response = reply(&id, outcome.map(|()| read));
        self.with_decision(|current| {
            send(
                if current.is_some_and(|d| d.grant.permissions.can_change_read_state()) {
                    response
                } else {
                    denied
                },
            );
        });
        Some(())
    }
}
