// SPDX-License-Identifier: AGPL-3.0-only

//! A static, top-level device test. No sign-in, mailbox state or server proof.

use super::{Reply, Unavailable};
use crate::discovery::client_capabilities::TestSite;
use base64::prelude::{BASE64_STANDARD, Engine as _};
use http_body_util::Full;
use hyper::{Response, header};
use ring::digest::{SHA256, digest};

fn hash(source: &str) -> String {
    BASE64_STANDARD.encode(digest(&SHA256, source.as_bytes()))
}

pub(super) fn page(chat_enabled: bool) -> Result<Reply, super::Failure> {
    let style = include_str!("passkey_test/page.css");
    let script = format!(
        "{}{}",
        TestSite::Issuer.ceremony(),
        include_str!("passkey_test/page.js").replace("{{chatEnabled}}", &chat_enabled.to_string())
    );
    let policy = format!(
        "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; style-src 'sha256-{}'; script-src 'sha256-{}'",
        hash(style),
        hash(&script)
    );
    let html = include_str!("passkey_test/page.html")
        .replace("{{style}}", style)
        .replace("{{script}}", &script);
    Response::builder()
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CONTENT_SECURITY_POLICY, policy)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::X_FRAME_OPTIONS, "DENY")
        .header(header::REFERRER_POLICY, "no-referrer")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(
            "permissions-policy",
            "publickey-credentials-create=(self), publickey-credentials-get=(self)",
        )
        .body(Full::from(html))
        .map_err(|_| Unavailable)
}
