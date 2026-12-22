// SPDX-License-Identifier: AGPL-3.0-only

//! Decode one complete, preselected fixed-format text/plain body.

use crate::mail_read::{MAX_ENCODED_BYTES, MessageUnavailable};
use base64::prelude::{BASE64_STANDARD, Engine as _};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Charset {
    Utf8,
    UsAscii,
    Windows1252,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TransferEncoding {
    SevenBit,
    EightBit,
    Binary,
    Base64,
    QuotedPrintable,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PlainText {
    pub charset: Charset,
    pub encoding: TransferEncoding,
}

impl PlainText {
    /// The limit includes transport whitespace. There is no prefix recovery
    /// for a partial read or a damaged character at the end of the body.
    pub fn decode(self, encoded: Vec<u8>) -> Result<String, MessageUnavailable> {
        self.decode_prefix(encoded, false)
    }

    pub(crate) fn decode_prefix(
        self,
        encoded: Vec<u8>,
        truncated: bool,
    ) -> Result<String, MessageUnavailable> {
        let bytes = self.encoding.decode_prefix(encoded, truncated)?;
        match self.charset {
            Charset::Windows1252 => Err(MessageUnavailable),
            Charset::UsAscii if !bytes.is_ascii() => Err(MessageUnavailable),
            Charset::UsAscii | Charset::Utf8 => match String::from_utf8(bytes) {
                Err(error) if truncated && error.utf8_error().error_len().is_none() => {
                    let valid = error.utf8_error().valid_up_to();
                    let mut prefix = error.into_bytes();
                    prefix.truncate(valid);
                    String::from_utf8(prefix).map_err(|_| MessageUnavailable)
                }
                result => result.map_err(|_| MessageUnavailable),
            },
        }
    }
}

impl TransferEncoding {
    pub(crate) fn decode(self, encoded: Vec<u8>) -> Result<Vec<u8>, MessageUnavailable> {
        self.decode_prefix(encoded, false)
    }

    fn decode_prefix(
        self,
        mut encoded: Vec<u8>,
        truncated: bool,
    ) -> Result<Vec<u8>, MessageUnavailable> {
        if encoded.len() > MAX_ENCODED_BYTES {
            return Err(MessageUnavailable);
        }
        let bytes = match self {
            TransferEncoding::SevenBit => {
                if !encoded.is_ascii() || encoded.contains(&0) {
                    return Err(MessageUnavailable);
                }
                encoded
            }
            TransferEncoding::EightBit => {
                if encoded.contains(&0) {
                    return Err(MessageUnavailable);
                }
                encoded
            }
            TransferEncoding::Binary => encoded,
            TransferEncoding::Base64 => {
                encoded.retain(|byte| !matches!(byte, b' ' | b'\t' | b'\r' | b'\n'));
                if truncated {
                    encoded.truncate(encoded.len() / 4 * 4);
                }
                BASE64_STANDARD
                    .decode(encoded)
                    .map_err(|_| MessageUnavailable)?
            }
            TransferEncoding::QuotedPrintable => {
                let mut bytes = encoded.as_slice();
                if truncated {
                    bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
                    if let [prefix @ .., b'=', digit] = bytes
                        && digit.is_ascii_hexdigit()
                    {
                        bytes = prefix;
                    } else {
                        bytes = bytes.strip_suffix(b"=").unwrap_or(bytes);
                    }
                }
                decode_quoted_printable(bytes)?
            }
        };
        Ok(bytes)
    }
}

// The reference accepts lowercase hex and long lines, but never bare LF,
// discarded control bytes, or a soft break without an actual CRLF.
fn decode_quoted_printable(encoded: &[u8]) -> Result<Vec<u8>, MessageUnavailable> {
    let source = std::str::from_utf8(encoded).map_err(|_| MessageUnavailable)?;
    let mut lines = source.split("\r\n").peekable();
    while let Some(line) = lines.next() {
        if !line.bytes().all(|b| matches!(b, b'\t' | b' '..=b'~')) {
            return Err(MessageUnavailable);
        }
        let mut bytes = line.trim_end().as_bytes();
        while let Some(pos) = bytes.iter().position(|b| *b == b'=') {
            bytes = &bytes[pos + 1..];
            if bytes.is_empty() && lines.peek().is_some() {
                break;
            }
            let (hex, tail) = bytes.split_at_checked(2).ok_or(MessageUnavailable)?;
            if !hex.iter().all(u8::is_ascii_hexdigit) {
                return Err(MessageUnavailable);
            }
            bytes = tail;
        }
    }
    quoted_printable::decode(encoded, quoted_printable::ParseMode::Robust)
        .map_err(|_| MessageUnavailable)
}
