// SPDX-License-Identifier: AGPL-3.0-only

//! Decode just the representation selected for an authorized body read.

use crate::{
    html::extract_text,
    mail_read::MessageUnavailable,
    plain_text::{Charset, PlainText, TransferEncoding},
};

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum MessageBody {
    Plain(PlainText),
    Flowed {
        text: PlainText,
        delete_space: bool,
    },
    Html {
        charset: Charset,
        encoding: TransferEncoding,
    },
}

impl MessageBody {
    pub fn decode(self, bytes: Vec<u8>) -> Result<String, MessageUnavailable> {
        match self {
            Self::Plain(text) => text.decode(bytes),
            Self::Flowed { text, delete_space } => Ok(unflow(&text.decode(bytes)?, delete_space)),
            Self::Html { charset, encoding } => {
                let source = match charset {
                    Charset::Windows1252 => {
                        return crate::html::extract_windows_1252_text(&encoding.decode(bytes)?);
                    }
                    Charset::UsAscii | Charset::Utf8 => {
                        PlainText { charset, encoding }.decode(bytes)?
                    }
                };
                extract_text(&source)
            }
        }
    }

    /// Only a previously verified inline plain-text format can yield a preview.
    pub(crate) fn decode_plain_prefix(
        self,
        bytes: Vec<u8>,
        truncated: bool,
    ) -> Result<String, MessageUnavailable> {
        match self {
            Self::Plain(text) => text.decode_prefix(bytes, truncated),
            Self::Flowed { text, delete_space } => {
                let decoded = text.decode_prefix(bytes, truncated)?;
                let source = if truncated {
                    decoded.strip_suffix('\r').unwrap_or(&decoded)
                } else {
                    &decoded
                };
                Ok(unflow(source, delete_space))
            }
            Self::Html { .. } => Err(MessageUnavailable),
        }
    }
}

// RFC 3676. Join only lines at the same quote depth. The signature
// separator is always a hard line, even after a trailing space.
fn unflow(text: &str, delete_space: bool) -> String {
    let mut output = String::with_capacity(text.len());
    let mut continuation = None;
    let mut previous_break = "";
    for line in text.split_inclusive('\n') {
        let content = line
            .strip_suffix("\r\n")
            .or_else(|| line.strip_suffix('\n'))
            .unwrap_or(line);
        let line_break = &line[content.len()..];
        let unquoted = content.trim_start_matches('>');
        let depth = content.len() - unquoted.len();
        let unstuffed = unquoted.strip_prefix(' ').unwrap_or(unquoted);
        let signature = unstuffed == "-- ";
        if continuation != Some(depth) || signature {
            output.push_str(previous_break);
            if depth != 0 {
                output.push_str(&content[..content.len() - unstuffed.len()]);
            }
        }
        let flowed = !line_break.is_empty() && unstuffed.ends_with(' ') && !signature;
        if flowed && delete_space {
            output.push_str(&unstuffed[..unstuffed.len() - 1]);
        } else {
            output.push_str(unstuffed);
        }
        continuation = flowed.then_some(depth);
        previous_break = line_break;
    }
    output.push_str(previous_break);
    output
}
