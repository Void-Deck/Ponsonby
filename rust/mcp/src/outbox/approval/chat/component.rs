// SPDX-License-Identifier: AGPL-3.0-only

//! Static MCP Apps interface and the exact per-card review the user signs.

use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};

use super::{ApprovalError, CardAccess};
use crate::outbox::{
    ReplyMode,
    approval::{SavedDraft, reviewable_text},
    message,
};

const URI: &str = "ui://ponsonby/send-review-v1.html";

pub fn tools(access: CardAccess<'_>) -> Vec<Value> {
    tools_for(access, URI)
}

pub(crate) fn tools_for(access: CardAccess<'_>, uri: &str) -> Vec<Value> {
    if !access.available()
        || ![super::REQUEST_TOOL, super::DECISION_TOOL]
            .into_iter()
            .all(crate::session_ledger::tool_review::registered)
    {
        return Vec::new();
    }
    let mut request_meta = json!({"ui":{"resourceUri":uri,"visibility":["model"]}});
    if uri != URI {
        request_meta["openai/outputTemplate"] = json!(uri);
    }
    vec![
        json!({
            "name":super::REQUEST_TOOL,
            "title":"Ask to send a saved draft",
            "description":"Ask the mailbox holder to review this exact saved revision. This does not send mail. A chat response cannot approve it.",
            "inputSchema":{
                "type":"object","additionalProperties":false,
                "properties":{
                    "reference":{"type":"string","minLength":1,"maxLength":128},
                    "expectedRevision":{"type":"string","pattern":"^[0-9a-f]{64}$"}
                },
                "required":["reference","expectedRevision"]
            },
            "annotations":{"readOnlyHint":false,"destructiveHint":false,"openWorldHint":false},
            "_meta":request_meta
        }),
        json!({
            "name":super::DECISION_TOOL,
            "title":"Record the mailbox holder’s decision",
            "description":"Verify a decision confirmed with the mailbox holder’s passkey. Approval can submit this message once.",
            "inputSchema":{
                "type":"object","additionalProperties":false,
                "properties":{
                    "nonce":{"type":"string","pattern":"^[0-9a-f]{64}$"},
                    "decision":{"type":"string","enum":["send","decline"]},
                    "credentialId":{"type":"string","maxLength":1364},
                    "userHandle":{"type":["string","null"],"maxLength":86},
                    "authenticatorData":{"type":"string","maxLength":50},
                    "clientDataJSON":{"type":"string","maxLength":2731},
                    "signature":{"type":"string","maxLength":96}
                },
                "required":["nonce","decision","credentialId","authenticatorData","clientDataJSON","signature"]
            },
            "annotations":{"readOnlyHint":false,"destructiveHint":true,"openWorldHint":true},
            "_meta":{"ui":{"visibility":["app"]},"openai/visibility":"private"}
        }),
    ]
}

pub fn resource(uri: &str) -> Option<Value> {
    (uri == URI).then(|| review_resource(uri, Value::Null))
}

pub(crate) fn review_resource(uri: &str, site: Value) -> Value {
    json!({"contents":[{
        "uri":uri,
        "mimeType":"text/html;profile=mcp-app",
        "text":include_str!("review.html")
            .replace("{{routes}}", include_str!("routes.js"))
            .replace("{{reviewSite}}", &site.to_string()),
        "_meta":{"ui":{
            "prefersBorder":true,
            "csp":{"connectDomains":[],"resourceDomains":[],"frameDomains":[],"baseUriDomains":[]}
        }}
    }]})
}

pub(super) fn nonce() -> Result<String, ApprovalError> {
    let mut bytes = [0; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| ApprovalError::Unavailable)?;
    Ok(message::hex(&bytes))
}

pub(super) fn review(
    saved: &SavedDraft<'_>,
    nonce: &str,
    access: CardAccess<'_>,
) -> Option<String> {
    let draft = saved.draft();
    let fields = [saved.sender(), &draft.subject, &draft.body];
    if !fields
        .into_iter()
        .chain(
            draft
                .to
                .iter()
                .chain(&draft.cc)
                .chain(&draft.bcc)
                .map(String::as_str),
        )
        .all(reviewable_text)
    {
        return None;
    }
    let reply = saved.reply().map(|context| {
        let mode = match context.mode() {
            ReplyMode::Reply => "reply",
            ReplyMode::ReplyAll => "replyAll",
        };
        json!({
            "mode":mode, "inReplyTo":context.in_reply_to(), "references":context.references()
        })
    });
    let mut review = json!({
        "nonce":nonce, "device":message::hex(access.paired_key),
        "credentialId":access.passkey.id(), "rpId":access.passkey.rp_id()?, "from":saved.sender(),
        "to":draft.to, "cc":draft.cc, "bcc":draft.bcc,
        "subject":draft.subject, "body":draft.body, "reply":reply
    });
    if let Some(folder) = saved.sent_folder() {
        review["sentFolder"] = json!(folder);
    }
    Some(review.to_string())
}
