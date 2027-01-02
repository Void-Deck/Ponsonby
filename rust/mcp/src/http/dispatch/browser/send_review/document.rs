// SPDX-License-Identifier: AGPL-3.0-only

use super::super::page::{STYLE, text};
use super::ACTION;
use crate::outbox::{
    ReplyMode,
    approval::{
        ApprovalError, ReviewStamp, SavedDraft,
        passkey::{Choice, Review},
    },
};
use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD, Engine as _};
use hyper::{Response, header};
use ring::digest::{SHA256, digest};

const DECISION_SCRIPT: &str = include_str!("decision.js");
const REVIEW_STYLE: &str = "
main { max-width: 40rem; }
dd, .message { white-space: pre-wrap; overflow-wrap: anywhere; }
.message { padding: 1rem; border: 1px solid #b9d1c2; border-radius: .6rem; }
button[value=send] { background: #165740; color: white; }
button:disabled { cursor: default; }
button:disabled:hover { text-decoration: none; }
button:disabled, button[value=send]:disabled { background: #edf2ef; border-color: #b7c6bb; color: #466056; }
";

pub(super) fn render(
    saved: &SavedDraft<'_>,
    proof: &str,
    stamp: &ReviewStamp,
    credential_id: Option<&[u8]>,
) -> Result<Response<String>, ApprovalError> {
    let draft = saved.draft();
    let from = visible(saved.sender())?;
    let to = recipients(&draft.to)?;
    let cc = recipients(&draft.cc)?;
    let bcc = recipients(&draft.bcc)?;
    let copy = match saved.sent_folder() {
        Some(folder) => format!(
            "<dt>Save a private copy with Bcc in</dt><dd>{}</dd>",
            visible(folder)?
        ),
        None => String::new(),
    };
    let subject = visible(&draft.subject)?;
    let message = visible(&draft.body)?;
    let mut thread = String::new();
    if let Some(reply) = saved.reply() {
        let mode = match reply.mode() {
            ReplyMode::Reply => "Reply",
            ReplyMode::ReplyAll => "Reply all",
        };
        let parent = visible(reply.in_reply_to())?;
        let references = visible(&reply.references().join("\n"))?;
        thread = format!(
            "<dt>{mode} to message</dt><dd>{parent}</dd><dt>References</dt><dd>{references}</dd>"
        );
    }
    let style = format!("{STYLE}{REVIEW_STYLE}");
    let hash = BASE64_STANDARD.encode(digest(&SHA256, style.as_bytes()));
    let script_hash = BASE64_STANDARD.encode(digest(&SHA256, DECISION_SCRIPT.as_bytes()));
    let credential_hint = credential_id
        .map(|id| {
            format!(
                r#" data-credential-id="{}""#,
                BASE64_URL_SAFE_NO_PAD.encode(id)
            )
        })
        .unwrap_or_default();
    let review = Review::Browser { proof, stamp };
    let send = review.challenge(Choice::Send);
    let decline = review.challenge(Choice::Decline);
    let policy = format!(
        "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; style-src 'sha256-{hash}'; script-src 'sha256-{script_hash}'"
    );
    let html = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Review before sending · Ponsonby</title><style>{style}</style></head>
<body><main><header>Ponsonby</header><h1>Review before sending</h1>
<p>Check every address, including blind copies. Sending can’t be undone.</p>
<dl><dt>From</dt><dd>{from}</dd><dt>To</dt><dd>{to}</dd>
<dt>Cc</dt><dd>{cc}</dd><dt>Bcc</dt><dd>{bcc}</dd>{copy}{thread}
<dt>Subject</dt><dd dir="auto">{subject}</dd></dl>
<h2>Message</h2><div class="message" dir="auto">{message}</div>
<form action="{ACTION}" method="post"{credential_hint}>
<input type="hidden" name="proof" value="{proof}">
<div class="flag-choice"><label><input type="checkbox" name="confirm" value="yes" required disabled>
I’ve reviewed this message and all its recipients.</label></div>
<p role="status" id="status">To confirm a decision, open this page in a browser with passkeys and JavaScript enabled. Your draft is safe.</p>
<button type="submit" name="decision" value="decline" data-challenge="{decline}" formnovalidate disabled>Decline</button>
<button type="submit" name="decision" value="send" data-challenge="{send}" disabled>Send this message</button>
</form></main><script>{DECISION_SCRIPT}</script></body></html>"#
    );
    Response::builder()
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_SECURITY_POLICY, policy)
        .header(header::REFERRER_POLICY, "strict-origin")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(html)
        .map_err(|_| ApprovalError::Unavailable)
}

fn recipients(addresses: &[String]) -> Result<String, ApprovalError> {
    if addresses.is_empty() {
        return Ok("<em>None</em>".to_owned());
    }
    visible(&addresses.join("\n"))
}

// Review must not silently hide or reorder text in the submitted message.
// Only escaped element content can come from mail. All controls are fixed.
fn visible(value: &str) -> Result<String, ApprovalError> {
    if !crate::outbox::approval::reviewable_text(value) {
        return Err(ApprovalError::Denied);
    }
    Ok(if value.trim().is_empty() {
        format!("<em>Blank</em>{}", text(value))
    } else {
        text(value)
    })
}
