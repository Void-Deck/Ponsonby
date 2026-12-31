// SPDX-License-Identifier: AGPL-3.0-only

use super::super::page::{STYLE, text};
use super::ACTION;
use crate::outbox::{
    ReplyMode,
    approval::{ApprovalError, SavedDraft},
};
use base64::prelude::{BASE64_STANDARD, Engine as _};
use hyper::{Response, header};
use ring::digest::{SHA256, digest};

const REVIEW_STYLE: &str = "
main { max-width: 40rem; }
dd, .message { white-space: pre-wrap; overflow-wrap: anywhere; }
.message { padding: 1rem; border: 1px solid #b9d1c2; border-radius: .6rem; }
button[value=send] { background: #165740; color: white; }
";

pub(super) fn render(
    saved: &SavedDraft<'_>,
    proof: &str,
) -> Result<Response<String>, ApprovalError> {
    let draft = saved.draft();
    let from = visible(saved.sender())?;
    let to = recipients(&draft.to)?;
    let cc = recipients(&draft.cc)?;
    let bcc = recipients(&draft.bcc)?;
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
    let policy = format!(
        "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; style-src 'sha256-{hash}'"
    );
    let html = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Review before sending · Ponsonby</title><style>{style}</style></head>
<body><main><header>Ponsonby</header><h1>Review before sending</h1>
<p>Check every address, including blind copies. Sending can’t be undone.</p>
<dl><dt>From</dt><dd>{from}</dd><dt>To</dt><dd>{to}</dd>
<dt>Cc</dt><dd>{cc}</dd><dt>Bcc</dt><dd>{bcc}</dd>{thread}
<dt>Subject</dt><dd dir="auto">{subject}</dd></dl>
<h2>Message</h2><div class="message" dir="auto">{message}</div>
<form action="{ACTION}" method="post">
<input type="hidden" name="proof" value="{proof}">
<div class="flag-choice"><label><input type="checkbox" name="confirm" value="yes" required>
I’ve reviewed this message and all its recipients.</label></div>
<p>Declining keeps the draft and sends nothing.</p>
<button type="submit" name="decision" value="decline" formnovalidate>Decline</button>
<button type="submit" name="decision" value="send">Send this message</button>
</form></main></body></html>"#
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
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\r' if chars.peek() == Some(&'\n') => (),
            '\n' | '\t' => (),
            '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}' => return Err(ApprovalError::Denied),
            _ if ch.is_control() => return Err(ApprovalError::Denied),
            _ => (),
        }
    }
    Ok(if value.trim().is_empty() {
        format!("<em>Blank</em>{}", text(value))
    } else {
        text(value)
    })
}
