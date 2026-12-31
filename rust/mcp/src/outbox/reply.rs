// SPDX-License-Identifier: AGPL-3.0-only

//! Compose an unsent reply from headers selected by an authorized mail reader.

use std::fmt::Write;

use mailparse::MailHeader;
use ring::hmac;

use super::{Draft, Mailbox, Outbox, SaveOutcome, Scope, is_lowercase_hex, message, valid_address};
use crate::mail_headers;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplyMode {
    Reply,
    ReplyAll,
}

/// Generate only the defaults the caller will keep. The original can
/// contain more recipients or a longer subject than a managed draft.
#[derive(Clone, Copy)]
pub(crate) struct ReplyDefaults {
    pub subject: bool,
    pub recipients: bool,
}

/// Only the editable content is exposed. The relationship is fixed at preparation.
pub struct ReplyDraft {
    pub draft: Draft,
    context: ReplyContext,
    scope: Scope,
    enrollment: String,
    sender: String,
    proof: hmac::Tag,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ReplyContext {
    mode: ReplyMode,
    original_binding: String,
    parent: String,
    references: Vec<String>,
}

impl ReplyContext {
    pub fn mode(&self) -> ReplyMode {
        self.mode
    }

    pub fn in_reply_to(&self) -> &str {
        &self.parent
    }

    pub fn references(&self) -> &[String] {
        &self.references
    }

    pub(super) fn write_headers(&self, wire: &mut String) {
        let mode = match self.mode {
            ReplyMode::Reply => "reply",
            ReplyMode::ReplyAll => "reply-all",
        };
        let _ = write!(
            wire,
            "In-Reply-To: {}\r\nReferences: {}\r\nX-Ponsonby-Reply: {mode} {}\r\n",
            self.parent,
            self.references.join("\r\n "),
            self.original_binding
        );
    }

    pub(super) fn read_headers(marker: &str, parent: &str, chain: &str) -> Option<Self> {
        let (intent, original_binding) = marker.split_once(' ')?;
        let mode = match intent {
            "reply" => ReplyMode::Reply,
            "reply-all" => ReplyMode::ReplyAll,
            _ => return None,
        };
        let references = identifiers(chain)?;
        if !is_lowercase_hex(original_binding, 64) || references.last()?.as_str() != parent {
            return None;
        }
        Some(Self {
            mode,
            original_binding: original_binding.into(),
            parent: parent.into(),
            references,
        })
    }
}

impl Outbox<'_> {
    /// The caller must resolve the original under a current message-read grant.
    /// Neither the identity nor these bytes may be taken from assistant input.
    pub fn prepare_reply(
        &self,
        mode: ReplyMode,
        original: &str,
        headers: &[u8],
    ) -> Option<ReplyDraft> {
        self.prepare_reply_with_defaults(
            mode,
            original,
            headers,
            ReplyDefaults {
                subject: true,
                recipients: true,
            },
        )
    }

    pub(crate) fn prepare_reply_with_defaults(
        &self,
        mode: ReplyMode,
        original: &str,
        headers: &[u8],
        defaults: ReplyDefaults,
    ) -> Option<ReplyDraft> {
        if !(1..=1024).contains(&original.len()) || !original.bytes().all(|b| b.is_ascii_graphic())
        {
            return None;
        }
        let fields = message::original_fields(headers)?;
        let lookup = |name: &str| {
            fields
                .iter()
                .find(|f| f.get_key_raw().eq_ignore_ascii_case(name.as_bytes()))
        };
        let parent = single_id(lookup("Message-ID")?)?;
        // RFC 5322 §3.6.4 permits a single In-Reply-To as a fallback chain.
        let previous = match lookup("In-Reply-To") {
            Some(field) => identifiers(raw(field)?)?,
            None => Vec::new(),
        };
        let mut references = match lookup("References") {
            Some(chain) => identifiers(raw(chain)?)?,
            None if previous.len() <= 1 => previous,
            None => return None,
        };
        if references.contains(&parent) {
            return None;
        }
        references.push(parent.clone());

        let from = single_address(lookup("From")?)?;
        let target = match lookup("Reply-To") {
            Some(header) => single_address(header)?,
            None => from,
        };
        let mut to = if defaults.recipients {
            vec![target]
        } else {
            Vec::new()
        };
        let mut cc = Vec::new();
        if defaults.recipients && mode == ReplyMode::ReplyAll {
            if let Some(header) = lookup("To") {
                to.extend(addresses(header)?);
            }
            if let Some(header) = lookup("Cc") {
                cc = addresses(header)?;
            }
        }
        let subject = if defaults.subject {
            message::prefixed_subject(lookup("Subject"), "Re:")?
        } else {
            String::new()
        };
        if !message::valid_subject(&subject) {
            return None;
        }
        let mut draft = Draft {
            to,
            cc,
            bcc: Vec::new(),
            subject,
            body: String::new(),
        };
        message::unique_recipients(&mut draft, Some(&self.from))?;

        // Bind even two copies with the same Message-ID to their own source.
        // The saved message must never carry a reusable message reference.
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.key);
        let mut binding = hmac::Context::with_key(&key);
        binding.update(b"ponsonby/outbox/reply/v1\0");
        binding.update(original.as_bytes());
        binding.update(b"\0");
        binding.update(headers);
        let original_binding = message::hex(binding.sign().as_ref());
        // Keep this proof in memory. A rotated key must invalidate even an
        // otherwise identical Outbox before it can append a new draft.
        let proof = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, &self.marker_key),
            original_binding.as_bytes(),
        );
        Some(ReplyDraft {
            proof,
            draft,
            context: ReplyContext {
                mode,
                original_binding,
                parent,
                references,
            },
            scope: self.scope.clone(),
            enrollment: self.enrollment_id.clone(),
            sender: self.from.clone(),
        })
    }

    /// An edit's recipients replace the defaults completely, even if empty.
    pub fn save_reply(
        &self,
        mailbox: &mut dyn Mailbox,
        request_key: &str,
        reply: &ReplyDraft,
        reference: Option<&str>,
        expected_revision: Option<&str>,
    ) -> SaveOutcome {
        if reply.scope != self.scope
            || reply.enrollment != self.enrollment_id
            || reply.sender != self.from
            || hmac::verify(
                &hmac::Key::new(hmac::HMAC_SHA256, &self.marker_key),
                reply.context.original_binding.as_bytes(),
                reply.proof.as_ref(),
            )
            .is_err()
        {
            return SaveOutcome::Unavailable;
        }
        let mut draft = reply.draft.clone();
        if message::unique_recipients(&mut draft, None).is_none() {
            return SaveOutcome::Unavailable;
        }
        self.save_version(
            mailbox,
            request_key,
            &draft,
            &super::DraftAssociation::Reply(reply.context.clone()),
            reference,
            expected_revision,
        )
    }
}

fn addresses(field: &MailHeader<'_>) -> Option<Vec<String>> {
    let unfolded = raw(field)?.replace("\r\n", "");
    let addresses = mail_headers::addresses(&unfolded)?;
    addresses
        .iter()
        .all(|address| valid_address(address))
        .then_some(addresses)
}

fn single_address(field: &MailHeader<'_>) -> Option<String> {
    let [address] = addresses(field)?.try_into().ok()?;
    Some(address)
}

fn raw<'a>(field: &'a MailHeader<'_>) -> Option<&'a str> {
    std::str::from_utf8(field.get_value_raw()).ok()
}

fn single_id(field: &MailHeader<'_>) -> Option<String> {
    let [id] = identifiers(raw(field)?)?.try_into().ok()?;
    Some(id)
}

// Deliberately support only unambiguous dot-atom IDs. Never substitute the
// display value of a MIME encoded word for a wire identifier.
fn identifiers(raw: &str) -> Option<Vec<String>> {
    let mut chain = Vec::new();
    for item in raw.split_ascii_whitespace() {
        let id = item.strip_prefix('<')?.strip_suffix('>')?;
        let (left, right) = id.split_once('@')?;
        if item.len() + "In-Reply-To: ".len() > 998
            || !id.is_ascii()
            || !mail_headers::dot_atom(left)
            || !mail_headers::dot_atom(right)
        {
            return None;
        }
        chain.push(item.to_owned());
    }
    (!chain.is_empty()).then_some(chain)
}
