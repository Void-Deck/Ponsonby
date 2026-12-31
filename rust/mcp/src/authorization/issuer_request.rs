// SPDX-License-Identifier: AGPL-3.0-only

use std::{borrow::Cow, collections::BTreeMap};

use base64::prelude::{BASE64_STANDARD, Engine as _};
use percent_encoding::percent_decode;
use ring::digest::{SHA256, digest};
use subtle::ConstantTimeEq;

use super::{Issuer, credential, opaque_id};
use crate::MAX_BODY_BYTES;

/// The transport admits issuer POSTs without query or content coding,
/// one Content-Type and a complete bounded body. Preserve all Authorization fields.
pub struct IssuerRequest<'a> {
    pub authorization: &'a [&'a str],
    pub content_type: &'a str,
    pub body: &'a [u8],
}

impl Issuer<'_> {
    pub(crate) fn client_matches(&self, authorization: &[&str], expected: &[u8; 32]) -> bool {
        let Some(encoded) = credential(authorization, "Basic") else {
            return false;
        };
        let Ok(bytes) = BASE64_STANDARD.decode(encoded) else {
            return false;
        };
        let Some((id, secret)) = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|s| s.strip_prefix('\u{feff}').unwrap_or(s).split_once(':'))
        else {
            return false;
        };
        // RFC 6749 encodes the two components independently, before Base64.
        let (Some(id), Some(secret)) = (decode_component(id), decode_component(secret)) else {
            return false;
        };
        let matches = digest(&SHA256, secret.as_bytes()).as_ref().ct_eq(expected);
        bool::from(matches) && !id.is_empty() && id == self.client_id
    }
}

pub(crate) fn is_refresh(token: &str) -> bool {
    let nonce = match token.split_once('.') {
        Some((nonce, suffix)) => {
            if suffix.len() != 64
                || !suffix
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                return false;
            }
            nonce
        }
        None => token,
    };
    nonce.len() == 43 && opaque_id(nonce)
}

impl<'a> IssuerRequest<'a> {
    pub(crate) fn form(&self, client_id: &str) -> Option<BTreeMap<Cow<'a, str>, Cow<'a, str>>> {
        let fields = form_fields(self.content_type, self.body)?;
        if fields.get("client_id").is_some_and(|id| id != client_id)
            || fields.contains_key("client_secret")
            || fields.contains_key("client_assertion")
            || fields.contains_key("client_assertion_type")
        {
            return None;
        }
        Some(fields)
    }
}

pub(crate) fn form_fields<'a>(
    content_type: &str,
    body: &'a [u8],
) -> Option<BTreeMap<Cow<'a, str>, Cow<'a, str>>> {
    parameters(form_text(content_type, body)?)
}

/// Only the activated mailbox review can submit three controls per private
/// folder. OAuth requests and the earlier consent form retain their own limit.
pub(crate) fn owner_consent_fields<'a>(
    content_type: &str,
    body: &'a [u8],
) -> Option<BTreeMap<Cow<'a, str>, Cow<'a, str>>> {
    let form = form_text(content_type, body)?;
    bounded_parameters(form, 32 + 3 * crate::account_folders::MAX_FOLDERS)
}

fn form_text<'a>(content_type: &str, body: &'a [u8]) -> Option<&'a str> {
    let media_type = content_type.split(';').next()?.trim();
    if !media_type.eq_ignore_ascii_case("application/x-www-form-urlencoded")
        || body.len() > MAX_BODY_BYTES
    {
        return None;
    }

    let form = std::str::from_utf8(body).ok()?;
    Some(form.strip_prefix('\u{feff}').unwrap_or(form))
}

// URLSearchParams and form_urlencoded both tolerate invalid escapes and
// replace malformed UTF-8. Ponsonby rejects them before parsing.
pub(super) fn parameters(input: &str) -> Option<BTreeMap<Cow<'_, str>, Cow<'_, str>>> {
    bounded_parameters(input, 32)
}

fn bounded_parameters(input: &str, limit: usize) -> Option<BTreeMap<Cow<'_, str>, Cow<'_, str>>> {
    let form = input.strip_prefix('?').unwrap_or(input);
    check_encoding(form)?;
    let mut fields = BTreeMap::new();
    for (name, value) in form_urlencoded::parse(form.as_bytes()) {
        if fields.len() == limit || fields.insert(name, value).is_some() {
            return None;
        }
    }
    Some(fields)
}

fn check_encoding(input: &str) -> Option<Cow<'_, str>> {
    for escape in input.split('%').skip(1) {
        if !escape
            .as_bytes()
            .get(..2)?
            .iter()
            .all(u8::is_ascii_hexdigit)
        {
            return None;
        }
    }
    percent_decode(input.as_bytes()).decode_utf8().ok()
}

fn decode_component(input: &str) -> Option<String> {
    check_encoding(&input.replace('+', " ")).map(Cow::into_owned)
}
