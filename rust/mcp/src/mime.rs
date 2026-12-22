// SPDX-License-Identifier: AGPL-3.0-only

//! Choose one IMAP section from bounded navigation metadata. Its own MIME
//! header and every enclosing header must agree before any body fetch.

mod headers;
pub(crate) use headers::Root;

use crate::{
    mail_read::{MAX_ENCODED_BYTES, MessageUnavailable},
    message_body::MessageBody,
    plain_text::{Charset, PlainText, TransferEncoding},
};
use imap_next::imap_types::{
    body::{BodyStructure, Disposition, SpecificFields},
    core::IString,
};
use std::{collections::BTreeMap, num::NonZeroU32};

const MAX_DEPTH: usize = 12;
const MAX_PARTS: usize = 128;

type Parameters = BTreeMap<String, String>;

pub(crate) struct SelectedBody {
    pub(crate) section: Vec<NonZeroU32>,
    pub(crate) format: MessageBody,
    pub(crate) encoded_size: usize,
    parents: Vec<Multipart>,
}

#[derive(Eq, PartialEq)]
pub(crate) struct Multipart {
    boundary: String,
    layout: Layout,
}

#[derive(Eq, PartialEq)]
enum Layout {
    Alternative,
    Mixed,
    Related {
        start: Option<String>,
        media: Option<String>,
    },
}

fn content_id(value: &str) -> Option<&str> {
    let id = value
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .unwrap_or(value);
    (!id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'<' | b'>')))
    .then_some(id)
}

fn parameters<'a>(
    media: &str,
    pairs: impl Iterator<Item = (&'a str, &'a str)>,
) -> Option<Parameters> {
    let mut result = Parameters::new();
    for (key, value) in pairs {
        // Exclude named parts, including extended and continued filenames.
        // An encoded selector could override a literal boundary or charset.
        let name = key.to_ascii_lowercase();
        let (base, encoded) = name
            .split_once('*')
            .map_or((name.as_str(), false), |(key, _)| (key, true));
        let selector = match media {
            "multipart/related" => matches!(base, "boundary" | "start" | "type"),
            "multipart/mixed" | "multipart/alternative" => base == "boundary",
            _ => true,
        };
        if matches!(base, "name" | "filename")
            || (selector && encoded)
            || result.insert(name, value.to_owned()).is_some()
        {
            return None;
        }
    }
    Some(result)
}

fn encoding(value: &str) -> Option<TransferEncoding> {
    match value.to_ascii_lowercase().as_str() {
        "7bit" => Some(TransferEncoding::SevenBit),
        "8bit" => Some(TransferEncoding::EightBit),
        "binary" => Some(TransferEncoding::Binary),
        "base64" => Some(TransferEncoding::Base64),
        "quoted-printable" => Some(TransferEncoding::QuotedPrintable),
        _ => None,
    }
}

fn text_body(media: &str, params: &Parameters, encoding: TransferEncoding) -> Option<MessageBody> {
    let charset = match params
        .get("charset")
        .map(String::as_str)
        .unwrap_or("us-ascii")
        .to_ascii_lowercase()
        .as_str()
    {
        "us-ascii" => Charset::UsAscii,
        "utf-8" => Charset::Utf8,
        "windows-1252" | "iso-8859-1" if media == "text/html" => Charset::Windows1252,
        _ => return None,
    };
    match media {
        "text/html" if params.keys().all(|k| k == "charset") => {
            Some(MessageBody::Html { charset, encoding })
        }
        "text/plain"
            if params
                .keys()
                .all(|k| matches!(k.as_str(), "charset" | "format" | "delsp")) =>
        {
            let text = PlainText { charset, encoding };
            if params
                .get("format")
                .is_some_and(|v| v.eq_ignore_ascii_case("flowed"))
            {
                let delete_space = params
                    .get("delsp")
                    .is_some_and(|v| v.eq_ignore_ascii_case("yes"));
                Some(MessageBody::Flowed { text, delete_space })
            } else {
                Some(MessageBody::Plain(text))
            }
        }
        _ => None,
    }
}

impl Multipart {
    fn parse(media: &str, params: &Parameters) -> Option<Self> {
        let boundary = params.get("boundary").filter(|s| !s.is_empty())?.clone();
        let layout = match media {
            "multipart/mixed" => Layout::Mixed,
            "multipart/alternative" => Layout::Alternative,
            "multipart/related" => Layout::Related {
                start: match params.get("start") {
                    Some(value) => Some(content_id(value)?.to_owned()),
                    None => None,
                },
                media: params.get("type").map(|s| s.to_ascii_lowercase()),
            },
            _ => return None,
        };
        Some(Self { boundary, layout })
    }
}

fn ascii<'a>(value: &'a IString<'_>) -> Option<&'a str> {
    let bytes = value.as_ref();
    bytes
        .is_ascii()
        .then(|| std::str::from_utf8(bytes).ok())
        .flatten()
}

fn media_type(node: &BodyStructure<'_>) -> Option<String> {
    let (kind, subtype) = match node {
        BodyStructure::Single { body, .. } => match &body.specific {
            SpecificFields::Text { subtype, .. } => ("text", subtype),
            SpecificFields::Basic { .. } | SpecificFields::Message { .. } => return None,
        },
        BodyStructure::Multi { subtype, .. } => ("multipart", subtype),
    };
    Some(format!("{kind}/{}", ascii(subtype)?.to_ascii_lowercase()))
}

type ParameterList<'a> = [(IString<'a>, IString<'a>)];

fn inline_fields<'a, 'b>(node: &'a BodyStructure<'b>) -> Option<&'a ParameterList<'b>> {
    let (pairs, tail) = match node {
        BodyStructure::Single {
            body,
            extension_data,
        } => (
            &body.basic.parameter_list,
            extension_data.as_ref().and_then(|ext| ext.tail.as_ref()),
        ),
        BodyStructure::Multi { extension_data, .. } => {
            let Some(ext) = extension_data.as_ref() else {
                return Some(&[]);
            };
            (&ext.parameter_list, ext.tail.as_ref())
        }
    };
    if let Some(Disposition {
        disposition: Some((name, parameters)),
        ..
    }) = tail
        && (!ascii(name)?.eq_ignore_ascii_case("inline") || !parameters.is_empty())
    {
        return None;
    }
    let named = pairs.iter().any(|(key, _)| {
        let base = key
            .as_ref()
            .split(|byte| *byte == b'*')
            .next()
            .unwrap_or_default();
        base.eq_ignore_ascii_case(b"name") || base.eq_ignore_ascii_case(b"filename")
    });
    (!named).then_some(pairs.as_slice())
}

fn inline_parameters(media: &str, node: &BodyStructure<'_>) -> Option<Parameters> {
    let fields = inline_fields(node)?
        .iter()
        .map(|(k, v)| Some((ascii(k)?, ascii(v)?)))
        .collect::<Option<Vec<_>>>()?;
    parameters(media, fields.into_iter())
}

fn related_root(
    children: &[BodyStructure<'_>],
    start: Option<&str>,
    media: Option<&str>,
) -> Option<usize> {
    let matches_type =
        |child| media.is_none_or(|expected| media_type(child).as_deref() == Some(expected));
    let Some(id) = start else {
        return matches_type(children.first()?).then_some(0);
    };
    let mut matches = children.iter().enumerate().filter(|(_, child)| {
        matches_type(child)
            && match child {
                BodyStructure::Single { body, .. } => {
                    body.basic
                        .id
                        .0
                        .as_ref()
                        .and_then(ascii)
                        .and_then(content_id)
                        == Some(id)
                }
                // BODYSTRUCTURE omits the Content-ID for multipart nodes. Accept
                // only a unique candidate, then require the ID on its MIME header.
                BodyStructure::Multi { .. } => true,
            }
    });
    let (index, _) = matches.next()?;
    matches.next().is_none().then_some(index)
}

fn is_body_branch(node: &BodyStructure<'_>) -> bool {
    match node {
        BodyStructure::Multi { .. } => true,
        BodyStructure::Single { body, .. } => matches!(body.specific, SpecificFields::Text { .. }),
    }
}

fn choose(node: &BodyStructure<'_>) -> Option<SelectedBody> {
    let media = media_type(node)?;
    let params = inline_parameters(&media, node)?;
    match node {
        BodyStructure::Single { body, .. } => {
            let encoded_size = usize::try_from(body.basic.size).ok()?;
            if encoded_size > MAX_ENCODED_BYTES {
                return None;
            }
            let encoding = encoding(ascii(&body.basic.content_transfer_encoding)?)?;
            let format = text_body(&media, &params, encoding)?;
            Some(SelectedBody {
                section: Vec::new(),
                format,
                encoded_size,
                parents: Vec::new(),
            })
        }
        BodyStructure::Multi { bodies, .. } => {
            let parent = Multipart::parse(&media, &params)?;
            let children = bodies.as_ref();
            let (index, mut selected) = match &parent.layout {
                Layout::Related { start, media } => {
                    let i = related_root(children, start.as_deref(), media.as_deref())?;
                    (i, choose(&children[i])?)
                }
                Layout::Mixed => {
                    // Never substitute an unrelated later text sibling when
                    // the first inline body branch cannot be decoded.
                    let i = children.iter().position(|child| {
                        is_body_branch(child) && inline_fields(child).is_some()
                    })?;
                    (i, choose(&children[i])?)
                }
                Layout::Alternative => {
                    let mut preferred = None;
                    for (i, child) in children.iter().enumerate().rev() {
                        let Some(part) = choose(child) else {
                            continue;
                        };
                        if matches!(
                            part.format,
                            MessageBody::Plain(_) | MessageBody::Flowed { .. }
                        ) {
                            preferred = Some((i, part));
                            break;
                        }
                        preferred.get_or_insert((i, part));
                    }
                    preferred?
                }
            };
            selected
                .section
                .push(NonZeroU32::new(u32::try_from(index + 1).ok()?)?);
            selected.parents.push(parent);
            Some(selected)
        }
    }
}

pub(crate) fn select_body(
    root: &BodyStructure<'_>,
    expected: &Multipart,
) -> Result<SelectedBody, MessageUnavailable> {
    let mut pending = vec![(root, 0)];
    let mut count = 0;
    while let Some((node, depth)) = pending.pop() {
        count += 1;
        if depth > MAX_DEPTH {
            return Err(MessageUnavailable);
        }
        if let BodyStructure::Multi { bodies, .. } = node {
            let children = bodies.as_ref();
            if count + pending.len() + children.len() > MAX_PARTS {
                return Err(MessageUnavailable);
            }
            pending.extend(children.iter().map(|child| (child, depth + 1)));
        }
    }
    let mut selected = choose(root).ok_or(MessageUnavailable)?;
    if selected.parents.last() != Some(expected) {
        return Err(MessageUnavailable);
    }
    selected.section.reverse();
    selected.parents.reverse();
    Ok(selected)
}
