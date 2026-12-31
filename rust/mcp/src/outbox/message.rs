// SPDX-License-Identifier: AGPL-3.0-only

use std::{collections::BTreeMap, fmt::Write};

use base64::prelude::*;
use ring::{digest, hmac};

use super::{Draft, ReplyContext, Scope, valid_enrollment, valid_request_id, valid_revision};

pub const MAX_MESSAGE_BYTES: usize = 80 * 1024;
const MAX_BODY_BYTES: usize = 32 * 1024;
const MAX_SUBJECT_BYTES: usize = 998;
pub(super) const MAX_RECIPIENTS: usize = 25;
const BASE64_LINE_BYTES: usize = 76;
const LINE: &str = "\r\n";
const HEADER_END: &str = "\r\n\r\n";

pub(crate) fn valid_address(address: &str) -> bool {
    if address.len() > 254 {
        return false;
    }
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    let valid_local = local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || b"!#$%&'*+/=?^_`{|}~-".contains(&byte)
                })
        });
    valid_local
        && domain.split('.').all(|label| {
            let bytes = label.as_bytes();
            bytes.len() <= 63
                && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
                && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
                && bytes
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        })
}

/// The base key is the qualified Outbox key, after qualification key derivation.
pub fn operation_id(key: &[u8; 32], enrollment_id: &str, request_id: &str) -> Option<String> {
    if !valid_enrollment(enrollment_id) || !valid_request_id(request_id) {
        return None;
    }
    let fields =
        serde_json::to_vec(&["ponsonby/draft-operation/v1", enrollment_id, request_id]).ok()?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    Some(BASE64_URL_SAFE_NO_PAD.encode(hmac::sign(&key, &fields)))
}

/// Derive the HKDF-SHA256 IMAP marker key from the qualification key.
pub fn marker_key(key: &[u8; 32]) -> [u8; 32] {
    let salt = hmac::Key::new(hmac::HMAC_SHA256, &[0; 32]);
    let extracted = hmac::sign(&salt, key);
    let expand = hmac::Key::new(hmac::HMAC_SHA256, extracted.as_ref());
    let mut output = [0; 32];
    output.copy_from_slice(hmac::sign(&expand, b"ponsonby/outbox/imap-marker/v1\x01").as_ref());
    output
}

/// The key is the IMAP marker key. The request ID is the internal operation ID.
pub fn message_id(key: &[u8; 32], scope: &Scope, request_id: &str) -> Option<String> {
    if !scope.is_valid() || !valid_request_id(request_id) {
        return None;
    }
    let fields = serde_json::to_vec(&[
        scope.owner_id.as_str(),
        scope.connection_id.as_str(),
        scope.mailbox_id.as_str(),
        scope.folder.as_str(),
        &scope.uid_validity.to_string(),
        request_id,
    ])
    .ok()?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut signed = hmac::Context::with_key(&key);
    signed.update(b"ponsonby/outbox-create/v1\0");
    signed.update(&fields);
    Some(format!(
        "<{}@ponsonby.invalid>",
        hex(signed.sign().as_ref())
    ))
}

pub fn revision(source: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, source).as_ref())
}

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        })
}

#[derive(Clone, Copy)]
enum SubjectFormat {
    Folded,
    Legacy,
}

impl SubjectFormat {
    const fn chunk_bytes(self) -> usize {
        match self {
            // The 76-column limit leaves 55 columns after "Subject: " and
            // the encoded-word wrapper. Base64 uses at most 52 of them.
            Self::Folded => 39,
            Self::Legacy => 45,
        }
    }
}

fn append_subject(wire: &mut String, subject: &str, format: SubjectFormat) {
    wire.push_str("Subject: ");
    let mut remaining = subject;
    while !remaining.is_empty() {
        let end = remaining.floor_char_boundary(remaining.len().min(format.chunk_bytes()));
        let (chunk, rest) = remaining.split_at(end);
        wire.push_str("=?UTF-8?B?");
        BASE64_STANDARD.encode_string(chunk, wire);
        wire.push_str("?=");
        remaining = rest;
        if !remaining.is_empty() {
            wire.push_str("\r\n ");
        }
    }
    wire.push_str(LINE);
}

pub(super) fn valid_subject(subject: &str) -> bool {
    subject.len() <= MAX_SUBJECT_BYTES
        && !subject.chars().any(|ch| {
            ch.is_control()
                || matches!(
                    ch,
                    '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}' | '\u{2029}'
                        | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                )
        })
}

fn valid_message_id(message_id: &str) -> bool {
    message_id
        .strip_prefix('<')
        .and_then(|id| id.strip_suffix("@ponsonby.invalid>"))
        .is_some_and(valid_revision)
}

fn encode_with_format(
    from: &str,
    message_id: &str,
    draft: &Draft,
    format: SubjectFormat,
    reply: Option<&ReplyContext>,
) -> Option<Vec<u8>> {
    if !valid_address(from) || !valid_message_id(message_id) || !valid_subject(&draft.subject) {
        return None;
    }
    if draft.body.len() > MAX_BODY_BYTES || draft.body.contains('\0') {
        return None;
    }
    let mut wire = format!("From: {from}{LINE}");
    for (name, addresses) in [("To", &draft.to), ("Cc", &draft.cc), ("Bcc", &draft.bcc)] {
        if addresses.len() > MAX_RECIPIENTS
            || !addresses.iter().all(|address| valid_address(address))
        {
            return None;
        }
        if !addresses.is_empty() {
            let _ = write!(wire, "{name}: {}{LINE}", addresses.join(",\r\n "));
        }
    }
    if let Some(reply) = reply {
        reply.write_headers(&mut wire);
    }
    append_subject(&mut wire, &draft.subject, format);
    let _ = write!(
        wire,
        "Message-ID: {message_id}{LINE}MIME-Version: 1.0{LINE}Content-Type: text/plain; charset=UTF-8{LINE}Content-Transfer-Encoding: base64{HEADER_END}",
    );
    let body = BASE64_STANDARD.encode(draft.body.as_bytes());
    for line in body.as_bytes().chunks(BASE64_LINE_BYTES) {
        wire.push_str(std::str::from_utf8(line).ok()?);
        wire.push_str(LINE);
    }
    if body.is_empty() {
        wire.push_str(LINE);
    }
    (wire.len() <= MAX_MESSAGE_BYTES).then(|| wire.into_bytes())
}

/// Encode the canonical RFC 5322 source, including CRLF.
pub fn encode(from: &str, message_id: &str, draft: &Draft) -> Option<Vec<u8>> {
    encode_version(from, message_id, draft, None)
}

pub(super) fn encode_version(
    from: &str,
    message_id: &str,
    draft: &Draft,
    reply: Option<&ReplyContext>,
) -> Option<Vec<u8>> {
    encode_with_format(from, message_id, draft, SubjectFormat::Folded, reply)
}

fn decode_utf8_base64(base64: &str) -> Option<String> {
    String::from_utf8(BASE64_STANDARD.decode(base64).ok()?).ok()
}

fn decode_subject(header: &str) -> Option<String> {
    let mut subject = String::new();
    if !header.is_empty() {
        for word in header.split(' ') {
            let encoded = word.strip_prefix("=?UTF-8?B?")?.strip_suffix("?=")?;
            subject.push_str(&decode_utf8_base64(encoded)?);
        }
    }
    Some(subject)
}

/// Accept only canonical source in either stored format for this sender and marker.
pub fn decode(from: &str, message_id: &str, source: &[u8]) -> Option<Draft> {
    let (draft, reply) = decode_version(from, message_id, source)?;
    reply.is_none().then_some(draft)
}

pub(super) fn decode_version(
    from: &str,
    message_id: &str,
    source: &[u8],
) -> Option<(Draft, Option<ReplyContext>)> {
    if source.len() > MAX_MESSAGE_BYTES || !source.is_ascii() {
        return None;
    }
    let wire = std::str::from_utf8(source).ok()?;
    let (header_block, body) = wire.split_once(HEADER_END)?;
    let unfolded = header_block.replace("\r\n ", " ");
    let mut headers = BTreeMap::new();
    for line in unfolded.split(LINE) {
        let (name, value) = line.split_once(": ")?;
        if headers.insert(name, value).is_some() {
            return None;
        }
    }
    if headers.get("From").copied() != Some(from)
        || headers.get("Message-ID").copied() != Some(message_id)
    {
        return None;
    }
    let addresses = |name| {
        headers.get(name).map_or_else(Vec::new, |value| {
            value.split(", ").map(str::to_owned).collect()
        })
    };
    let draft = Draft {
        subject: decode_subject(headers.get("Subject")?)?,
        body: decode_utf8_base64(&body.replace(LINE, ""))?,
        to: addresses("To"),
        cc: addresses("Cc"),
        bcc: addresses("Bcc"),
    };
    let reply = match headers.get("X-Ponsonby-Reply") {
        Some(marker) => Some(ReplyContext::read_headers(
            marker,
            headers.get("In-Reply-To")?,
            headers.get("References")?,
        )?),
        None => None,
    };
    let matches = [SubjectFormat::Folded, SubjectFormat::Legacy]
        .into_iter()
        .any(|format| {
            (reply.is_none() || matches!(format, SubjectFormat::Folded))
                && encode_with_format(from, message_id, &draft, format, reply.as_ref()).as_deref()
                    == Some(source)
        });
    matches.then_some((draft, reply))
}

pub fn legacy_revision(from: &str, message_id: &str, source: &[u8]) -> Option<String> {
    let draft = decode(from, message_id, source)?;
    revision_in_legacy_format(from, message_id, &draft)
}

pub(super) fn revision_in_legacy_format(
    from: &str,
    message_id: &str,
    draft: &Draft,
) -> Option<String> {
    Some(revision(&encode_with_format(
        from,
        message_id,
        draft,
        SubjectFormat::Legacy,
        None,
    )?))
}
