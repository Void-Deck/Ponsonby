// SPDX-License-Identifier: AGPL-3.0-only

//! Keep the browser's cookie and the downstream OAuth state off both redirects.
//! Use the same trusted holder ledger and registration for the entire flow.

use super::{AuthorizationRequest, BrowserClient, is_canonical_32_byte_base64url};
use crate::{
    MAX_BODY_BYTES,
    authorization::{canonical_scope, fresh_id, issuer_request::parameters},
    session_ledger::{LedgerUnavailable, SessionLedger, pending::BrowserProof},
};

#[derive(Debug, Eq, PartialEq)]
pub enum LoginError {
    Invalid,
    Unavailable,
}

impl From<LedgerUnavailable> for LoginError {
    fn from(_: LedgerUnavailable) -> Self {
        Self::Unavailable
    }
}

pub struct LoginStart {
    pub location: String,
    pub set_cookie: String,
}

pub struct LoginCallback<'a> {
    pub request: AuthorizationRequest<'a>,
    pub set_cookie: String,
    pub state: String,
    pub expires_at: i64,
    pub outcome: MailcowReply,
}

/// Upstream credentials are for the configured Mailcow token endpoint alone.
pub enum MailcowReply {
    Denied,
    Exchange { code: String, verifier: String },
}

const PREFIX: &str = "__Host-ponsonby-signin-";

pub(crate) fn set_cookie(state: &str, value: &str, seconds: i64) -> String {
    format!("{PREFIX}{state}={value}; Path=/; Max-Age={seconds}; HttpOnly; Secure; SameSite=Lax")
}

pub(crate) fn matching_cookie<'a>(state: &str, headers: &[&'a str]) -> Option<&'a str> {
    let mut remaining = MAX_BODY_BYTES;
    let name = format!("{PREFIX}{state}=");
    let mut token = None;
    for (i, header) in headers.iter().enumerate() {
        if i != 0 {
            remaining = remaining.checked_sub(2)?;
        }
        remaining = remaining.checked_sub(header.len())?;
        for pair in header.split(';') {
            if let Some(value) = pair.trim().strip_prefix(&name) {
                if token.is_some() || !is_canonical_32_byte_base64url(value) {
                    return None;
                }
                token = Some(value);
            }
        }
    }
    token
}

impl AuthorizationRequest<'_> {
    /// Pass the enrolled upstream origin and client. Send the cookie and
    /// redirect only after this write succeeds. The clock returns Unix seconds.
    pub fn begin(
        self,
        ledger: &SessionLedger,
        mailcow_origin: &str,
        mailcow_client_id: &str,
        now: impl FnOnce() -> i64,
    ) -> Result<LoginStart, LoginError> {
        let state = fresh_id().ok_or(LoginError::Unavailable)?;
        let token = fresh_id().ok_or(LoginError::Unavailable)?;
        let proof = BrowserProof {
            state: &state,
            token: &token,
        };
        let location = self
            .mailcow_url(
                mailcow_origin,
                mailcow_client_id,
                &state,
                &proof.verifier()?,
            )
            .ok_or(LoginError::Unavailable)?;
        let lifetime = ledger.begin_login(&proof, &self, now)?;
        Ok(LoginStart {
            location,
            set_cookie: set_cookie(&state, &token, lifetime),
        })
    }
}

impl<'a> BrowserClient<'a> {
    /// Admit a bodyless callback GET. Consuming a callback authenticates
    /// neither the upstream code nor the holder. After exchange, recheck
    /// enrollment, pending state and expiry before presenting consent.
    pub fn callback(
        &self,
        ledger: &SessionLedger,
        target: &str,
        cookies: &[&str],
        now: impl FnOnce() -> i64,
    ) -> Result<LoginCallback<'a>, LoginError> {
        use LoginError::Invalid;
        if target.len() > MAX_BODY_BYTES || target.contains('#') {
            return Err(Invalid);
        }
        let fields = target
            .strip_prefix("/callback?")
            .and_then(parameters)
            .ok_or(Invalid)?;
        let state = fields
            .get("state")
            .filter(|s| is_canonical_32_byte_base64url(s))
            .ok_or(Invalid)?;
        let token = matching_cookie(state, cookies).ok_or(Invalid)?;
        let proof = BrowserProof { state, token };
        let outcome = match (fields.get("code"), fields.get("error")) {
            (Some(code), None)
                if (1..=1024).contains(&code.len())
                    && code.bytes().all(|b| b.is_ascii_graphic()) =>
            {
                MailcowReply::Exchange {
                    code: code.to_string(),
                    verifier: proof.verifier()?,
                }
            }
            (None, Some(error))
                if (1..=64).contains(&error.len())
                    && error
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_') =>
            {
                MailcowReply::Denied
            }
            _ => return Err(Invalid),
        };
        let (request, expires_at) = ledger
            .consume_login(&proof, now, |data| self.restore(data))?
            .ok_or(Invalid)?;
        Ok(LoginCallback {
            request,
            set_cookie: set_cookie(state, "", 0),
            state: state.to_string(),
            expires_at,
            outcome,
        })
    }

    fn restore(&self, data: &[u8]) -> Result<Option<AuthorizationRequest<'a>>, LedgerUnavailable> {
        // A valid old registration is a stale request, not a damaged ledger.
        let (client, redirect, challenge, resource, scope, state): (
            String,
            String,
            String,
            String,
            String,
            Option<String>,
        ) = serde_json::from_slice(data).map_err(|_| LedgerUnavailable)?;
        if client != self.issuer.client_id
            || redirect != self.redirect_uri
            || resource != self.issuer.resource
        {
            return Ok(None);
        }
        if !is_canonical_32_byte_base64url(&challenge) || !valid_client_state(state.as_deref()) {
            return Err(LedgerUnavailable);
        }
        let canonical = canonical_scope(&scope)
            .filter(|s| *s == scope)
            .ok_or(LedgerUnavailable)?;
        Ok(Some(AuthorizationRequest {
            client: self.issuer,
            redirect_uri: self.redirect_uri,
            code_challenge: challenge,
            scope: canonical,
            client_state: state,
        }))
    }
}

pub(crate) fn valid_client_state(state: Option<&str>) -> bool {
    state
        .is_none_or(|s| (1..=512).contains(&s.len()) && s.bytes().all(|b| matches!(b, b' '..=b'~')))
}
