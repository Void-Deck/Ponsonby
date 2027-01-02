// SPDX-License-Identifier: AGPL-3.0-only

use base64::prelude::{BASE64_STANDARD, Engine as _};
use http_body_util::Full;
use hyper::{Response, StatusCode, header};
use ring::digest::{SHA256, digest};

use super::super::{Failure, Reply, Unavailable};
use crate::http::dispatch::browser::page::STYLE;

const SCRIPT: &str = include_str!("landing.js");
const RECOVERY: &str = "<p>If you were only opening the preview and haven’t approved a send for this draft, return to your chat and ask for a new review of the same saved draft.</p>
<p>If you already approved a send or are unsure, do not request another review. Ask your mail administrator to check the outcome.</p>";

/// The page only redeems the fragment on an explicit form submission.
/// No automatic preview, redirect or request carries it to another site.
pub(super) fn page(mode: super::Delivery) -> Result<Reply, Failure> {
    let (heading, notice) = match mode {
        super::Delivery::Mailcow { .. } => (
            "Open a draft for review",
            "Approving this draft submits it to your mail server.",
        ),
        #[cfg(feature = "approval-rehearsal")]
        super::Delivery::Rehearsal => (
            "Open a test draft",
            "This test delivers only to a local mail server.",
        ),
    };
    let script = BASE64_STANDARD.encode(digest(&SHA256, SCRIPT.as_bytes()));
    let style = BASE64_STANDARD.encode(digest(&SHA256, STYLE.as_bytes()));
    let policy = format!(
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; style-src 'sha256-{style}'; script-src 'sha256-{script}'"
    );
    let html = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{heading} · Ponsonby</title><style>{STYLE}</style></head>
<body><main><header>Ponsonby</header><h1>{heading}</h1>
<div id="missing">
<p>This page needs the private review link from the card in your chat.</p>
<noscript><p>Use a browser with JavaScript enabled to open the preview.</p></noscript>
{RECOVERY}</div>
<div id="review" hidden>
<p>{notice}</p>
<p>Keep this link private. Anyone with it can open the draft once, including all recipient addresses. The link expires within five minutes.</p>
<form method="post" action="/send-review"><input type="hidden" name="locator" autocomplete="off">
<button type="submit">Review the draft</button></form>
<p>Opening the draft won’t send it. You’ll need your passkey to confirm your decision.</p></div>
</main><script>{SCRIPT}</script></body></html>"#
    );
    Response::builder()
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CONTENT_SECURITY_POLICY, policy)
        .header(header::REFERRER_POLICY, "strict-origin")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Full::from(html))
        .map_err(|_| Unavailable)
}

// The HTTP status remains meaningful. The page never identifies the draft,
// the link, or the specific check that stopped the preview.
pub(super) fn preview_refused(status: StatusCode) -> Result<Reply, Failure> {
    let style = BASE64_STANDARD.encode(digest(&SHA256, STYLE.as_bytes()));
    let policy = format!(
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; style-src 'sha256-{style}'"
    );
    let html = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Couldn’t open the draft · Ponsonby</title><style>{STYLE}</style></head>
<body><main><header>Ponsonby</header><h1>Couldn’t open the draft</h1>
<p>This preview attempt did not send any email.</p>
{RECOVERY}
</main></body></html>"#
    );
    Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CONTENT_SECURITY_POLICY, policy)
        .header(header::REFERRER_POLICY, "no-referrer")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Full::from(html))
        .map_err(|_| Unavailable)
}
