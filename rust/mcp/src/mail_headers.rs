// SPDX-License-Identifier: AGPL-3.0-only

//! Interpret address lists consistently for mailbox display and reply defaults.

use base64::prelude::{BASE64_STANDARD, Engine as _};
use mailparse::MailAddr;

pub(crate) fn decode_words(text: &str) -> Option<String> {
    if text.is_empty() {
        return Some(String::new());
    }
    let line = format!("Display: {text}\r\n");
    let (field, _) = mailparse::parse_header(line.as_bytes()).ok()?;
    field.get_value_utf8().ok()
}

pub(crate) fn display_addresses(raw: &str) -> Option<String> {
    let displays = mailboxes(raw)?
        .into_iter()
        .map(|(name, address)| {
            if name.is_empty() {
                address
            } else {
                format!("{name} <{address}>")
            }
        })
        .collect::<Vec<_>>();
    Some(displays.join(", "))
}

pub(crate) fn addresses(raw: &str) -> Option<Vec<String>> {
    Some(
        mailboxes(raw)?
            .into_iter()
            .map(|(_, address)| address)
            .collect(),
    )
}

/// Decode phrase words separately from addr-specs. The mailparse display
/// decoder also accepts encoded words inside quoted names and comments.
fn mailboxes(raw: &str) -> Option<Vec<(String, String)>> {
    let raw = raw.replace('\t', " ");
    let mut mailboxes = Vec::new();
    let mut start = 0;
    let mut angle_open = None;
    let mut angle_close = None;
    let mut syntax = Syntax::default();
    for (index, ch) in raw.char_indices() {
        if !syntax.separator(ch) {
            continue;
        }
        match ch {
            '<' if angle_open.is_none() => angle_open = Some(index),
            '>' if angle_open.is_some() && angle_close.is_none() => angle_close = Some(index),
            ',' if angle_open.is_none() || angle_close.is_some() => {
                let mailbox = raw.get(start..index)?;
                mailboxes.push(parse_mailbox(
                    mailbox,
                    angle_open
                        .zip(angle_close)
                        .map(|(left, right)| (left - start, right - start)),
                )?);
                start = index + 1;
                angle_open = None;
                angle_close = None;
            }
            ':' | ';' | '<' | '>' | ',' => return None,
            _ => {}
        }
    }
    if !syntax.complete() || angle_open.is_some() != angle_close.is_some() {
        return None;
    }
    mailboxes.push(parse_mailbox(
        &raw[start..],
        angle_open
            .zip(angle_close)
            .map(|(left, right)| (left - start, right - start)),
    )?);
    Some(mailboxes)
}

#[derive(Default)]
struct Syntax {
    comment_depth: usize,
    quoted: bool,
    domain_literal: bool,
    escape: bool,
    invalid: bool,
}

impl Syntax {
    fn separator(&mut self, ch: char) -> bool {
        if std::mem::take(&mut self.escape) {
            return false;
        }
        if ch == '\\' && (self.quoted || self.domain_literal || self.comment_depth != 0) {
            self.escape = true;
            return false;
        }
        if self.quoted {
            self.quoted = ch != '"';
            return false;
        }
        if self.domain_literal {
            self.domain_literal = ch != ']';
            return false;
        }
        match ch {
            '(' => {
                self.comment_depth += 1;
                false
            }
            ')' => {
                if self.comment_depth == 0 {
                    self.invalid = true;
                }
                self.comment_depth = self.comment_depth.saturating_sub(1);
                false
            }
            _ if self.comment_depth != 0 => false,
            '"' => {
                self.quoted = true;
                false
            }
            '[' => {
                self.domain_literal = true;
                false
            }
            ']' | '\\' => {
                self.invalid = true;
                false
            }
            _ => true,
        }
    }

    fn complete(&self) -> bool {
        !self.invalid && !self.quoted && !self.domain_literal && self.comment_depth == 0
    }
}

fn parse_mailbox(mailbox: &str, angles: Option<(usize, usize)>) -> Option<(String, String)> {
    let (phrase, address) = if let Some((left, right)) = angles {
        if !without_comments(&mailbox[right + 1..]).trim().is_empty() {
            return None;
        }
        (&mailbox[..left], &mailbox[left + 1..right])
    } else {
        ("", mailbox)
    };
    let address = without_comments(address);
    let address = address.trim_matches(' ');
    let mut syntax = Syntax::default();
    let mut at = None;
    for (index, ch) in address.char_indices() {
        if syntax.separator(ch) && ch == '@' && at.replace(index).is_some() {
            return None;
        }
    }
    let (local, domain) = address.split_at(at?);
    let local = local.trim_end_matches(' ');
    let domain = domain[1..].trim_start_matches(' ');
    if !(dot_atom(local) || (local.starts_with('"') && local.ends_with('"') && local.len() >= 2))
        || !(dot_atom(domain)
            || (domain.starts_with('[') && domain.ends_with(']') && domain.len() > 2))
    {
        return None;
    }
    let address = format!("{local}@{domain}");
    let parsed = mailparse::addrparse(&format!("<{address}>")).ok()?;
    let [MailAddr::Single(mailbox)] = parsed.as_slice() else {
        return None;
    };
    if !syntax.complete() || mailbox.addr != address {
        return None;
    }
    let name = display_name(phrase.trim_start_matches(' '))?;
    Some((name, address))
}

fn without_comments(text: &str) -> String {
    let mut syntax = Syntax::default();
    let mut output = String::with_capacity(text.len());
    for ch in text.chars() {
        let before = syntax.comment_depth;
        syntax.separator(ch);
        if before == 0 {
            output.push(if syntax.comment_depth == 0 { ch } else { ' ' });
        }
    }
    output
}

pub(crate) fn dot_atom(value: &str) -> bool {
    value.split('.').all(|atom| {
        !atom.is_empty()
            && atom.chars().all(|ch| {
                ch.is_ascii_alphanumeric()
                    || "!#$%&'*+-/=?^_`{|}~".contains(ch)
                    || (!ch.is_ascii() && !ch.is_whitespace() && !ch.is_control())
            })
    })
}

fn display_name(phrase: &str) -> Option<String> {
    let mut syntax = Syntax::default();
    let mut decoded = String::new();
    let mut start = None;
    let mut previous_end = 0;
    let mut previous_encoded = false;
    let mut any_encoded = false;
    let mut had_quoted_word = false;

    // A comment separates phrase tokens, but only actual whitespace qualifies
    // an adjacent encoded word. Keep the original syntax if no word qualifies.
    for (index, ch) in phrase.char_indices().chain([(phrase.len(), ' ')]) {
        let in_comment = syntax.comment_depth != 0;
        // A domain literal is legal only inside the address. A leading dot
        // cannot introduce an obsolete phrase before its first word.
        if !in_comment
            && !syntax.quoted
            && (ch == '[' || (ch == '.' && start.is_none() && previous_end == 0))
        {
            return None;
        }
        let unquoted = syntax.separator(ch);
        if unquoted && matches!(ch, '@' | ':' | ';' | '<' | '>' | ',') {
            return None;
        }
        if !in_comment && syntax.comment_depth == 0 && !(unquoted && ch == ' ') {
            start.get_or_insert(index);
            continue;
        }
        let Some(first) = start.take() else {
            continue;
        };
        let word = &phrase[first..index];
        let encoded = (first == 0 || phrase[..first].ends_with(' '))
            && phrase[index..].starts_with(' ')
            && is_encoded_word(word);
        let join =
            encoded && previous_encoded && phrase[previous_end..first].trim_matches(' ').is_empty();
        if !decoded.is_empty() && !join {
            decoded.push(' ');
        }
        if encoded {
            decoded.push_str(&decode_words(word)?);
        } else {
            had_quoted_word |= push_raw_word(&mut decoded, word);
        }
        previous_end = index;
        previous_encoded = encoded;
        any_encoded |= encoded;
    }
    if !syntax.complete() {
        return None;
    }
    if previous_end == 0 {
        // Comments alone are whitespace belonging to the angle address.
        return Some(String::new());
    }
    if !any_encoded {
        return Some(phrase.trim_end_matches(' ').to_owned());
    }
    // Quote decoded text that could otherwise look like another address.
    if had_quoted_word
        || decoded.contains([
            '(', ')', '<', '>', '[', ']', ':', ';', '@', '\\', '"', ',', '.',
        ])
        || decoded.contains("=?")
    {
        Some(format!(
            "\"{}\"",
            decoded.replace('\\', "\\\\").replace('"', "\\\"")
        ))
    } else {
        Some(decoded)
    }
}

fn push_raw_word(output: &mut String, word: &str) -> bool {
    let Some(quoted) = word
        .strip_prefix('"')
        .and_then(|word| word.strip_suffix('"'))
    else {
        output.push_str(word);
        return false;
    };
    let mut chars = quoted.chars();
    while let Some(ch) = chars.next() {
        output.push(if ch == '\\' {
            chars.next().unwrap_or(ch)
        } else {
            ch
        });
    }
    true
}

fn is_encoded_word(word: &str) -> bool {
    if word.len() > 75 {
        return false;
    }
    let Some(inner) = word
        .strip_prefix("=?")
        .and_then(|word| word.strip_suffix("?="))
    else {
        return false;
    };
    let mut parts = inner.split('?');
    let (Some(charset), Some(encoding), Some(payload), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if charset.is_empty()
        || payload.is_empty()
        || !charset
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-*".contains(&b))
    {
        return false;
    }
    if encoding.eq_ignore_ascii_case("b") {
        return BASE64_STANDARD.decode(payload).is_ok();
    }
    if !encoding.eq_ignore_ascii_case("q") {
        return false;
    }
    let mut bytes = payload.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'=' {
            if !bytes.next().is_some_and(|b| b.is_ascii_hexdigit())
                || !bytes.next().is_some_and(|b| b.is_ascii_hexdigit())
            {
                return false;
            }
        } else if !byte.is_ascii_alphanumeric() && !b"!*+/_-".contains(&byte) {
            return false;
        }
    }
    true
}
