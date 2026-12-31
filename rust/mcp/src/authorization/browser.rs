// SPDX-License-Identifier: AGPL-3.0-only

//! Pure decisions for the browser-facing side of the bundled issuer.
//! The caller checks current enrollment before admission and before saving state.

pub mod consent;
pub(crate) mod login;
pub use login::{LoginCallback, LoginError, LoginStart, MailcowReply};

use super::{INTERACTIVE, Issuer, canonical_scope, issuer_request::parameters};
use crate::MAX_BODY_BYTES;
use base64::prelude::{BASE64_URL_SAFE_NO_PAD as URL, Engine as _};
use form_urlencoded::Serializer;
use ring::digest::{SHA256, digest};
use serde_json::{Value, json};

pub(crate) const STABLE_CALLBACK: &str = "https://chatgpt.com/connector_platform_oauth_redirect";

/// Supply the verified enrollment. The issuer must be a canonical HTTPS
/// origin without a trailing slash. Prevalidate the exact HTTPS redirect
/// including its query. Exclude user information, fragments and the OAuth
/// response keys code, error, error_description, iss and state. Never
/// derive this registration from the request.
pub struct BrowserClient<'a> {
    pub issuer: &'a Issuer<'a>,
    pub redirect_uri: &'a str,
}

/// An admitted request can start Mailcow sign-in. It cannot issue a grant.
pub struct AuthorizationRequest<'a> {
    client: &'a Issuer<'a>,
    redirect_uri: &'a str,
    scope: &'static str,
    code_challenge: String,
    client_state: Option<String>,
}

/// Send a local invalid_request response unless the client, redirect and
/// state are trusted. The redirect may contain private state. Never log it.
pub enum AuthorizationError {
    Local,
    Redirect(String),
}

impl<'a> BrowserClient<'a> {
    /// Serve the discovery document only when the issuer has
    /// an enrolled browser client and can exchange authorization codes.
    pub fn metadata(&self) -> Value {
        let origin = self.issuer.issuer;
        let mut document = json!({
            "issuer": origin,
            "authorization_endpoint": format!("{origin}/authorize"),
            "token_endpoint": format!("{origin}/token"),
            "revocation_endpoint": format!("{origin}/revoke"),
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "scopes_supported": [INTERACTIVE, "offline_access"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["client_secret_basic"],
            "revocation_endpoint_auth_methods_supported": ["client_secret_basic"],
        });
        if self.redirect_uri == STABLE_CALLBACK {
            document["authorization_response_iss_parameter_supported"] = Value::Bool(true);
        }
        document
    }

    /// Admit the complete, unmodified origin-form target of a bodyless GET.
    pub fn authorize(&self, target: &str) -> Result<AuthorizationRequest<'a>, AuthorizationError> {
        use AuthorizationError::Local;
        if target.len() > MAX_BODY_BYTES || target.contains('#') {
            return Err(Local);
        }
        let fields = target
            .strip_prefix("/authorize?")
            .and_then(parameters)
            .ok_or(Local)?;
        let field = |name: &str| fields.get(name).map(|v| v.as_ref());
        // The exact rehearsal URL is served before OAuth dispatch. A
        // decoded rehearsal selector here must never start a sign-in,
        // even alongside a complete authorization request.
        if field("view") == Some("passkey-test") {
            return Err(Local);
        }
        let state = field("state");
        if field("client_id") != Some(self.issuer.client_id)
            || field("redirect_uri") != Some(self.redirect_uri)
            || !login::valid_client_state(state)
        {
            return Err(Local);
        }

        let reject = |error| self.redirect_error(error, state);
        if field("response_type") != Some("code") {
            return Err(reject("unsupported_response_type"));
        }
        if field("resource") != Some(self.issuer.resource) {
            return Err(reject("invalid_target"));
        }
        let scope = field("scope")
            .and_then(canonical_scope)
            .ok_or_else(|| reject("invalid_scope"))?;
        let challenge = field("code_challenge")
            .filter(|s| is_canonical_32_byte_base64url(s))
            .ok_or_else(|| reject("invalid_request"))?;
        let forbidden_parameter = [
            "request",
            "request_uri",
            "client_secret",
            "client_assertion",
            "access_token",
        ]
        .iter()
        .any(|name| fields.contains_key(*name));
        if field("code_challenge_method") != Some("S256")
            || field("response_mode").is_some_and(|m| m != "query")
            || forbidden_parameter
        {
            return Err(reject("invalid_request"));
        }
        Ok(AuthorizationRequest {
            client: self.issuer,
            redirect_uri: self.redirect_uri,
            scope,
            code_challenge: challenge.to_owned(),
            client_state: state.map(str::to_owned),
        })
    }

    fn redirect_error(&self, error: &str, state: Option<&str>) -> AuthorizationError {
        AuthorizationError::Redirect(self.response("error", error, state))
    }

    pub(crate) fn response(&self, field: &str, value: &str, state: Option<&str>) -> String {
        let mut query = Serializer::new(String::new());
        query.append_pair(field, value);
        if let Some(state) = state {
            query.append_pair("state", state);
        }
        if self.redirect_uri == STABLE_CALLBACK {
            query.append_pair("iss", self.issuer.issuer);
        }
        let separator = if self.redirect_uri.contains('?') {
            '&'
        } else {
            '?'
        };
        format!("{}{separator}{}", self.redirect_uri, query.finish())
    }
}

pub(crate) fn is_canonical_32_byte_base64url(value: &str) -> bool {
    value.len() == 43 && URL.decode_slice(value, &mut [0; 32]) == Ok(32)
}

impl AuthorizationRequest<'_> {
    pub fn client_id(&self) -> &str {
        self.client.client_id
    }
    pub fn redirect_uri(&self) -> &str {
        self.redirect_uri
    }
    pub fn resource(&self) -> &str {
        self.client.resource
    }
    pub fn scope(&self) -> &str {
        self.scope
    }
    pub fn code_challenge(&self) -> &str {
        &self.code_challenge
    }
    pub fn client_state(&self) -> Option<&str> {
        self.client_state.as_deref()
    }

    /// Use the enrolled Mailcow client ID and canonical HTTPS origin,
    /// distinct from the issuer and without a trailing slash. The caller
    /// supplies fresh, independent state and verifier values. Mailcow gets
    /// the upstream state and S256 challenge. Keep the verifier and the
    /// downstream request private.
    pub fn mailcow_url(
        &self,
        origin: &str,
        mailcow_client_id: &str,
        state: &str,
        verifier: &str,
    ) -> Option<String> {
        self.client
            .mailcow_url(origin, mailcow_client_id, state, verifier)
    }
}

impl Issuer<'_> {
    fn mailcow_url(
        &self,
        origin: &str,
        mailcow_client_id: &str,
        state: &str,
        verifier: &str,
    ) -> Option<String> {
        if !is_canonical_32_byte_base64url(state) || !is_canonical_32_byte_base64url(verifier) {
            return None;
        }
        let callback = format!("{}/callback", self.issuer);
        let challenge = URL.encode(digest(&SHA256, verifier.as_bytes()));
        let query = Serializer::new(String::new())
            .append_pair("response_type", "code")
            .append_pair("client_id", mailcow_client_id)
            .append_pair("redirect_uri", &callback)
            .append_pair("scope", "profile")
            .append_pair("state", state)
            .append_pair("code_challenge_method", "S256")
            .append_pair("code_challenge", &challenge)
            .finish();
        Some(format!("{origin}/oauth/authorize?{query}"))
    }
}
