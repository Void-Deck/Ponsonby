// SPDX-License-Identifier: AGPL-3.0-only

//! Ponsonby holder verification through the private HTTPS relay.
//! Never return an upstream credential or treat a profile as a grant.

use std::{fmt, time::Duration};

use base64::{Engine, engine::general_purpose::STANDARD};
use form_urlencoded::Serializer;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header,
};
use rustls::RootCertStore;
use serde::{Deserialize, de::IgnoredAny};
use serde_json::Value;
use tokio::time::timeout;

use super::browser::is_canonical_32_byte_base64url;
use crate::{
    MAX_BODY_BYTES,
    mailcow_https::{Exchange, Origin},
    request_budget,
};

/// Supply the pinned registration, unescaped client credentials and
/// mailbox from the same enrollment as the consumed browser transaction.
pub struct MailcowSignIn<'a> {
    pub origin: &'a str,
    /// Local relay port, independent of the upstream HTTPS authority.
    pub port: u16,
    pub roots: &'a RootCertStore,
    pub client_id: &'a str,
    pub client_secret: &'a str,
    pub issuer: &'a str,
    pub mailbox: &'a str,
}

#[derive(Debug, PartialEq, Eq)]
pub struct MailcowUnavailable;

impl fmt::Display for MailcowUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Mailcow sign-in unavailable.")
    }
}

impl std::error::Error for MailcowUnavailable {}

#[derive(Deserialize)]
struct Token {
    access_token: String,
    token_type: String,
}

impl Token {
    fn authorization(&self) -> Option<header::HeaderValue> {
        let bare = self.access_token.trim_end_matches('=');
        let padding = self.access_token.len() - bare.len();
        let valid_alphabet = bare
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._~+/-".contains(&b));
        if !self.token_type.eq_ignore_ascii_case("bearer")
            || !(1..=2048).contains(&bare.len())
            || padding > 2
            || !valid_alphabet
        {
            return None;
        }
        sensitive_header(format!("Bearer {}", self.access_token))
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Profile<T> {
    success: T,
    active: T,
    username: T,
    email: T,
}

impl Profile<Value> {
    fn verify(document: &str, mailbox: &str) -> Result<bool, MailcowUnavailable> {
        if let Ok(profile) = serde_json::from_str::<Self>(document) {
            return Ok(profile.matches(mailbox));
        }
        // A valid number outside the finite range cannot match a holder.
        // Check the same schema without materializing values. Malformed
        // JSON and duplicate identity fields must still stop sign-in.
        serde_json::from_str::<Profile<IgnoredAny>>(document)
            .map(|_| false)
            .map_err(|_| MailcowUnavailable)
    }

    fn matches(&self, mailbox: &str) -> bool {
        let active = self.active == true || self.active == "1" || self.active.as_f64() == Some(1.0);
        let same_mailbox = |field: &Value| {
            field
                .as_str()
                .is_some_and(|value| value.eq_ignore_ascii_case(mailbox))
        };
        self.success == true && active && same_mailbox(&self.username) && same_mailbox(&self.email)
    }
}

impl MailcowSignIn<'_> {
    /// Call only for a successful, single-use callback. Recheck enrollment,
    /// holder and pending transaction after the await, before offering consent.
    pub async fn matches_holder(
        &self,
        code: &str,
        verifier: &str,
    ) -> Result<bool, MailcowUnavailable> {
        Profile::verify(&self.profile(code, verifier).await?, self.mailbox)
    }

    /// Only an active mailbox profile from the configured Mailcow origin may
    /// select an account. Never derive the login from browser or MCP fields.
    pub(crate) async fn active_mailbox(
        &self,
        code: &str,
        verifier: &str,
    ) -> Result<Option<String>, MailcowUnavailable> {
        let document = self.profile(code, verifier).await?;
        let profile =
            serde_json::from_str::<Profile<Value>>(&document).map_err(|_| MailcowUnavailable)?;
        let Some(name) = profile.username.as_str() else {
            return Ok(None);
        };
        Ok((crate::imap::mailbox_login(name) && profile.matches(name))
            .then(|| name.to_ascii_lowercase()))
    }

    async fn profile(&self, code: &str, verifier: &str) -> Result<String, MailcowUnavailable> {
        let origin = self.target(code, verifier).ok_or(MailcowUnavailable)?;
        let request = self
            .token_request(code, verifier)
            .ok_or(MailcowUnavailable)?;
        let token: Token = serde_json::from_str(&self.fetch(&origin, request).await?)
            .map_err(|_| MailcowUnavailable)?;
        let authorization = token.authorization().ok_or(MailcowUnavailable)?;
        let request = Request::get("/oauth/profile")
            .header(header::AUTHORIZATION, authorization)
            .header(header::ACCEPT, "application/json")
            .body(Full::new(Bytes::new()))
            .map_err(|_| MailcowUnavailable)?;
        self.fetch(&origin, request).await
    }

    fn target(&self, code: &str, verifier: &str) -> Option<Origin<'_>> {
        let valid_code =
            (1..=1024).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_graphic());
        let fields = [self.mailbox, self.client_id, self.client_secret];
        let valid_settings = fields.iter().all(|value| {
            !value.is_empty()
                && value.len() <= MAX_BODY_BYTES
                && !value.chars().any(char::is_control)
        });
        if self.port == 0
            || self.origin == self.issuer
            || !valid_settings
            || self.client_id.contains(':')
            || !valid_code
            || !is_canonical_32_byte_base64url(verifier)
        {
            return None;
        }
        Origin::parse(self.issuer)?;
        Origin::parse(self.origin)
    }

    fn token_request(&self, code: &str, verifier: &str) -> Option<Request<Full<Bytes>>> {
        // Mailcow compares raw Basic credentials, without form escaping.
        let credentials = STANDARD.encode(format!("{}:{}", self.client_id, self.client_secret));
        let authorization = sensitive_header(format!("Basic {credentials}"))?;
        let form = Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", code)
            .append_pair("redirect_uri", &format!("{}/callback", self.issuer))
            .append_pair("code_verifier", verifier)
            .finish();
        Request::post("/oauth/token")
            .header(header::AUTHORIZATION, authorization)
            .header(header::ACCEPT, "application/json")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::CONTENT_LENGTH, form.len())
            .body(Full::new(Bytes::from(form)))
            .ok()
    }

    async fn fetch(
        &self,
        origin: &Origin<'_>,
        request: Request<Full<Bytes>>,
    ) -> Result<String, MailcowUnavailable> {
        let request = if request.method() == hyper::Method::GET {
            Exchange::Read(request)
        } else {
            Exchange::Write(request)
        };
        let exchange = origin.exchange(
            self.port,
            self.roots,
            crate::response_framing::CheckedResponse::new,
            request,
            |send| send(),
            read_json,
        );
        request_budget::cancel_read(timeout(Duration::from_secs(5), exchange))
            .await
            .and_then(Result::ok)
            .flatten()
            .ok_or(MailcowUnavailable)
    }
}

fn sensitive_header(value: String) -> Option<header::HeaderValue> {
    let mut value = header::HeaderValue::from_str(&value).ok()?;
    value.set_sensitive(true);
    Some(value)
}

async fn read_json(response: Response<Incoming>) -> Option<String> {
    let headers = response.headers();
    let mut types = headers.get_all(header::CONTENT_TYPE).iter();
    let media = types.next()?.to_str().ok()?.split(';').next()?.trim();
    let json = media.eq_ignore_ascii_case("application/json") && types.next().is_none();
    let encoded = headers.contains_key(header::CONTENT_ENCODING);
    let has_trailers = headers.contains_key(header::TRAILER);
    let valid_transfer = match headers.get(header::TRANSFER_ENCODING) {
        None => true,
        Some(value) => {
            !headers.contains_key(header::CONTENT_LENGTH)
                && headers.get_all(header::TRANSFER_ENCODING).iter().count() == 1
                && value.as_bytes().eq_ignore_ascii_case(b"chunked")
        }
    };
    if response.status() != StatusCode::OK || !json || encoded || has_trailers || !valid_transfer {
        return None;
    }

    let body = Limited::new(response.into_body(), MAX_BODY_BYTES)
        .collect()
        .await
        .ok()?;
    if body.trailers().is_some() {
        return None;
    }
    let bytes = body.to_bytes();
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes);
    // Serde can also decode a struct from a positional array. Only accept
    // objects here and let derived decoders reject repeated identity fields.
    if bytes.trim_ascii_start().first() != Some(&b'{') {
        return None;
    }
    // Validate even fields that the provider-specific decoder skips.
    Some(std::str::from_utf8(bytes).ok()?.to_owned())
}
