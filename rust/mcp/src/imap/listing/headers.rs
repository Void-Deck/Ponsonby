// SPDX-License-Identifier: AGPL-3.0-only

//! Display bounded, explicitly requested address and subject headers.

mod sender;

use crate::inbox_listing::InboxRow;

const MAX_FIELD_BYTES: usize = 4096;

pub(super) fn populate(bytes: &[u8], names: &[&str], row: &mut InboxRow) {
    let Ok(source) = std::str::from_utf8(bytes) else {
        return;
    };
    if !source.ends_with("\r\n")
        || source
            .split_terminator("\r\n")
            .any(|line| line.bytes().any(|b| matches!(b, 0..=8 | 10..=31 | 127)))
    {
        return;
    }
    let Ok((fields, consumed)) = mailparse::parse_headers(bytes) else {
        return;
    };
    if consumed != bytes.len() {
        return;
    }
    let mut subject = None;
    let mut from = None;
    for field in fields {
        let name = field.get_key_raw();
        let slot = match name {
            name if name.eq_ignore_ascii_case(b"FROM") && names.contains(&"FROM") => &mut from,
            name if name.eq_ignore_ascii_case(b"SUBJECT") && names.contains(&"SUBJECT") => {
                &mut subject
            }
            _ => return,
        };
        let Ok(raw) = std::str::from_utf8(field.get_value_raw()) else {
            return;
        };
        let value = raw.replace("\r\n", "");
        if slot.replace(value).is_some() {
            return;
        }
    }
    row.from = from
        .as_deref()
        .map(trim)
        .filter(|text| text.len() <= MAX_FIELD_BYTES)
        .and_then(sender::display)
        .filter(|text| suitable(text));
    row.subject = subject
        .as_deref()
        .map(trim)
        .filter(|text| text.len() <= MAX_FIELD_BYTES)
        .and_then(|text| decode_words(&text.replace('\t', " ")))
        .filter(|text| suitable(text))
        .map(|text| trim(&text).to_owned());
}

fn decode_words(text: &str) -> Option<String> {
    if text.is_empty() {
        return Some(String::new());
    }
    let line = format!("Display: {text}\r\n");
    let (field, _) = mailparse::parse_header(line.as_bytes()).ok()?;
    field.get_value_utf8().ok()
}

pub(super) fn trim(text: &str) -> &str {
    text.trim_matches(|ch: char| (ch.is_whitespace() && ch != '\u{85}') || ch == '\u{feff}')
}

fn suitable(text: &str) -> bool {
    text.len() <= MAX_FIELD_BYTES
        && !text.chars().any(|ch| {
            ch.is_control()
                || matches!(
                    ch,
                    '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' |
                    '\u{2066}'..='\u{2069}'
                )
        })
}
