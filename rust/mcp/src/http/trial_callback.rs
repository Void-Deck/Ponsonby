// SPDX-License-Identifier: AGPL-3.0-only

//! Validation and framing shared by the reader and isolated event sender.
pub mod notification;
use base64::prelude::{BASE64_STANDARD, Engine as _};
use hyper::Uri;

const MAX_CALLBACK_URL: usize = 8 * 1024;

/// Return the validated host, authority and origin-form request target.
/// The sender still has to validate every resolved IP before connecting.
pub fn callback_target(url: &str) -> Option<(&str, &str, Uri)> {
    if url.len() > MAX_CALLBACK_URL
        || url
            .bytes()
            .any(|byte| !byte.is_ascii_graphic() || matches!(byte, b'\\' | b'#'))
    {
        return None;
    }
    let (scheme, destination) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let boundary = destination.find(['/', '?']).unwrap_or(destination.len());
    let (authority, path_query) = destination.split_at(boundary);
    let host = authority.strip_suffix(":443").unwrap_or(authority);
    if !is_callback_host(host) {
        return None;
    }

    let path_query = match path_query.as_bytes().first() {
        Some(b'/') => path_query.to_owned(),
        Some(b'?') => format!("/{path_query}"),
        _ => "/".to_owned(),
    };
    let has_invalid_escape = path_query.split('%').skip(1).any(|suffix| {
        suffix
            .as_bytes()
            .get(..2)
            .is_none_or(|hex| !hex.iter().all(u8::is_ascii_hexdigit))
    });
    if path_query.starts_with("//") || has_invalid_escape {
        return None;
    }

    let target: Uri = path_query.parse().ok()?;
    if target.path_and_query()?.as_str() != path_query {
        return None;
    }
    Some((host, authority, target))
}

fn is_callback_host(host: &str) -> bool {
    if host.len() > 253
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return false;
    }

    // Trial deployment allowlist. The MCP Events documentation does not name
    // a callback origin; a host outside these domains needs owner approval.
    let hostname = host.to_ascii_lowercase();
    matches!(hostname.as_str(), "chatgpt.com" | "openai.com")
        || hostname.ends_with(".chatgpt.com")
        || hostname.ends_with(".openai.com")
}

/// Decode a bounded Standard Webhooks signing key.
pub fn signing_key(secret: &str) -> Option<Vec<u8>> {
    let secret = secret.strip_prefix("whsec_")?;
    // A standard-base64 encoding of at most 64 bytes cannot exceed 88 bytes.
    if secret.len() > 88 {
        return None;
    }
    let key = BASE64_STANDARD.decode(secret).ok()?;
    if !(24..=64).contains(&key.len()) {
        return None;
    }

    Some(key)
}
