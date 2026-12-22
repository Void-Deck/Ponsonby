// SPDX-License-Identifier: AGPL-3.0-only

//! Confirm the section path independently of the server's BODYSTRUCTURE.

use super::{
    Layout, MessageUnavailable, Multipart, Parameters, SelectedBody, TransferEncoding, content_id,
    encoding, parameters, text_body,
};
use mime::Mime;

struct Headers {
    media: String,
    params: Parameters,
    encoding: TransferEncoding,
    id: Option<String>,
}

fn parse(headers: &[u8], root: bool, limit: usize) -> Option<Headers> {
    if headers.len() > limit || !headers.is_ascii() {
        return None;
    }
    if headers.split_inclusive(|b| *b == b'\n').any(|line| {
        !line.ends_with(b"\r\n")
            || !line[..line.len() - 2]
                .iter()
                .all(|b| matches!(b, b'\t' | b' '..=b'~'))
    }) {
        return None;
    }
    let (fields, used) = mailparse::parse_headers(headers).ok()?;
    if used != headers.len() {
        return None;
    }
    let mut media_type = None;
    let mut transfer = None;
    let mut disposition = None;
    let mut id = None;
    for field in fields {
        let key = field.get_key_raw();
        if key.is_empty() || !key.iter().all(u8::is_ascii_graphic) {
            return None;
        }
        let slot = match field.get_key_ref().to_ascii_lowercase().as_str() {
            "content-type" => &mut media_type,
            "content-transfer-encoding" => &mut transfer,
            "content-disposition" => &mut disposition,
            "content-id" if !root => &mut id,
            _ if root => return None,
            _ => continue,
        };
        // Header values are structural ASCII, never decoded display words.
        let value = std::str::from_utf8(field.get_value_raw())
            .ok()?
            .replace("\r\n", "")
            .replace('\t', " ");
        if slot.replace(value.trim().to_owned()).is_some() {
            return None;
        }
    }
    if disposition
        .as_ref()
        .is_some_and(|value| !value.eq_ignore_ascii_case("inline"))
    {
        return None;
    }
    let value = media_type.as_deref().unwrap_or("text/plain");
    let normalized = normalize_parameters(&normalize_content_type(value)?)?;
    let parsed: Mime = normalized.parse().ok()?;
    let media = parsed.essence_str().to_owned();
    let mut params = parameters(
        &media,
        parsed
            .params()
            .map(|(key, value)| (key.as_str(), value.as_str())),
    )?;
    for value in params.values_mut() {
        if value.contains(ESCAPED_QUOTE) {
            *value = value.replace(ESCAPED_QUOTE, "\"");
        }
    }
    // Preserve the single trailing separator accepted on the original
    // top-level multipart/alternative messages.
    if normalized.ends_with(';')
        && !(root && media == "multipart/alternative" && params.contains_key("boundary"))
    {
        return None;
    }
    Some(Headers {
        media,
        params,
        encoding: encoding(transfer.as_deref().unwrap_or("7bit"))?,
        id,
    })
}

pub(crate) enum Root {
    Single {
        format: super::MessageBody,
        has_delimiter: bool,
    },
    Multipart(Multipart),
}

fn has_delimiter(block: &[u8]) -> bool {
    block == b"\r\n" || block.ends_with(b"\r\n\r\n")
}

impl Headers {
    fn multipart(&self) -> Option<Multipart> {
        match self.encoding {
            TransferEncoding::SevenBit | TransferEncoding::EightBit | TransferEncoding::Binary => {
                Multipart::parse(&self.media, &self.params)
            }
            TransferEncoding::Base64 | TransferEncoding::QuotedPrintable => None,
        }
    }
}

impl Root {
    pub(crate) fn parse(block: &[u8]) -> Result<Self, MessageUnavailable> {
        Self::parse_root(block, 8192)
    }

    pub(crate) fn for_preview(block: &[u8]) -> Result<Self, MessageUnavailable> {
        Self::parse_root(block, super::MAX_ENCODED_BYTES + 1)
    }

    fn parse_root(block: &[u8], limit: usize) -> Result<Self, MessageUnavailable> {
        let headers = parse(block, true, limit).ok_or(MessageUnavailable)?;
        if let Some(format) = text_body(&headers.media, &headers.params, headers.encoding) {
            // IMAP may omit the blank separator for a header-only message.
            // The bounded PEEK must then confirm an empty body.
            return Ok(Self::Single {
                format,
                has_delimiter: has_delimiter(block),
            });
        }
        if !has_delimiter(block) {
            return Err(MessageUnavailable);
        }
        headers
            .multipart()
            .map(Self::Multipart)
            .ok_or(MessageUnavailable)
    }
}

impl SelectedBody {
    pub(crate) fn confirm_header(
        &self,
        depth: usize,
        block: &[u8],
    ) -> Result<(), MessageUnavailable> {
        let headers = parse(block, false, 8192).ok_or(MessageUnavailable)?;
        let parent = self
            .parents
            .get(depth.checked_sub(1).ok_or(MessageUnavailable)?)
            .ok_or(MessageUnavailable)?;
        if let Layout::Related {
            start: Some(id), ..
        } = &parent.layout
            && headers.id.as_deref().and_then(content_id) != Some(id.as_str())
        {
            return Err(MessageUnavailable);
        }
        if let Some(expected) = self.parents.get(depth) {
            if !has_delimiter(block) || headers.multipart().as_ref() != Some(expected) {
                return Err(MessageUnavailable);
            }
        } else if (!has_delimiter(block) && self.encoded_size != 0)
            || text_body(&headers.media, &headers.params, headers.encoding) != Some(self.format)
        {
            return Err(MessageUnavailable);
        }
        Ok(())
    }
}

// The mime crate handles HTTP media types. Mail also permits quoted pairs
// and the reference accepts comments on text/plain. The source is ASCII,
// so an escaped quote can pass through the parser as an unambiguous marker.
const ESCAPED_QUOTE: char = '\u{e000}';

fn normalize_content_type(value: &str) -> Option<String> {
    let mut normalized = String::with_capacity(value.len());
    let mut quoted = false;
    let mut comments = 0;
    let mut had_comment = false;
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' if quoted || comments > 0 => {
                let escaped = chars.next()?;
                if quoted {
                    normalized.push(if escaped == '"' {
                        ESCAPED_QUOTE
                    } else {
                        escaped
                    });
                }
            }
            '(' if !quoted => {
                comments += 1;
                had_comment = true;
                if comments == 1 {
                    normalized.push(' ');
                }
            }
            ')' if !quoted => {
                if comments == 0 {
                    return None;
                }
                comments -= 1;
            }
            _ if comments != 0 => (),
            '"' => {
                quoted = !quoted;
                normalized.push(ch);
            }
            _ => normalized.push(ch),
        }
    }
    if quoted || comments != 0 {
        return None;
    }
    if had_comment {
        let (media, params) = normalized.split_once(';').unwrap_or((&normalized, ""));
        let (kind, subtype) = media.split_once('/')?;
        if !kind.trim().eq_ignore_ascii_case("text")
            || !subtype.trim().eq_ignore_ascii_case("plain")
        {
            return None;
        }
        return Some(if params.is_empty() && !normalized.contains(';') {
            "text/plain".to_owned()
        } else {
            format!("text/plain;{}", params.trim_end())
        });
    }
    Some(normalized)
}

// The HTTP media parser needs compact parameters and quoted Content-IDs.
// Quotes escaped within a value have already been protected above.
fn normalize_parameters(value: &str) -> Option<String> {
    let mut quoted = false;
    let mut fields = value.split(|ch| {
        if ch == '"' {
            quoted = !quoted;
        }
        !quoted && ch == ';'
    });
    let mut normalized = fields.next()?.trim().to_owned();
    let mut params = fields.peekable();
    while let Some(field) = params.next() {
        normalized.push(';');
        if field.is_empty() && params.peek().is_none() {
            // The caller checks whether this final separator is allowed.
            break;
        }
        let (key, raw) = field.split_once('=')?;
        let raw = raw.trim();
        if raw.is_empty() {
            return None;
        }
        normalized.push_str(key.trim());
        normalized.push('=');
        if !raw.starts_with('"') && raw.contains(['<', '>', '@']) {
            // Only add quotes to an otherwise valid token with mail ID
            // punctuation. Never turn whitespace or delimiters into data.
            if !raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~<>@".contains(&b))
            {
                return None;
            }
            normalized.push('"');
            normalized.push_str(raw);
            normalized.push('"');
        } else {
            normalized.push_str(raw);
        }
    }
    Some(normalized)
}
