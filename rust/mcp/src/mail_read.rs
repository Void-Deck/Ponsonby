// SPDX-License-Identifier: AGPL-3.0-only

//! Read one eligible encoded section from a dedicated INBOX. The caller
//! has already resolved the scoped reference and selected the MIME part.

use std::{fmt, num::NonZeroU32};

use unicode_properties::{GeneralCategoryGroup, UnicodeGeneralCategory};

/// An exact private mailbox candidate under the folder policy.
pub(crate) fn valid_private_folder_path(path: &str) -> bool {
    if !(1..=255).contains(&path.len())
        || path.starts_with('\\')
        || path.trim() != path
        || path.contains(['%', '*'])
        || path
            .chars()
            .any(|ch| ch.general_category_group() == GeneralCategoryGroup::Other)
        || path.to_uppercase() == "INBOX"
    {
        return false;
    }

    // The frozen reserved-name expression matches ASCII words with
    // Unicode simple folding. Lowercase handles the Kelvin sign, but
    // only simple folding maps the long s to an ASCII s.
    let name = path.to_lowercase().replace('\u{017f}', "s");
    !matches!(
        name.as_str(),
        "inbox"
            | "outbox"
            | "drafts"
            | "sent"
            | "sent items"
            | "sent mail"
            | "all"
            | "all mail"
            | "junk"
            | "spam"
            | "trash"
            | "deleted items"
            | "flagged"
            | "important"
    )
}

pub(crate) const MAX_ENCODED_BYTES: usize = 65_536;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MessageKey {
    pub uid_validity: NonZeroU32,
    pub uid: NonZeroU32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Selection {
    pub uid_validity: NonZeroU32,
    pub read_only: bool,
}

pub struct SectionResponse {
    pub key: MessageKey,
    pub bytes: Vec<u8>,
}

/// Bound to the same authorized account, INBOX and body section for the
/// entire read. Losing that binding must invalidate the selection.
pub trait InboxSection {
    fn selection(&self) -> Option<Selection>;

    /// Request BODY.PEEK from offset zero. Bound the literal before
    /// allocating it and reject ambiguous or unsolicited responses.
    fn peek(&mut self, uid: NonZeroU32, max_bytes: usize) -> Option<SectionResponse>;
}

/// The permission check must confirm the same live session, scope, grant
/// revision and body right. The caller must check again after decoding
/// before disclosing any text outside the reader.
pub fn read_section(
    inbox: &mut impl InboxSection,
    key: MessageKey,
    mut still_permitted: impl FnMut() -> bool,
) -> Result<Vec<u8>, MessageUnavailable> {
    let expected = Some(Selection {
        uid_validity: key.uid_validity,
        read_only: true,
    });
    if !still_permitted() || inbox.selection() != expected {
        return Err(MessageUnavailable);
    }

    // One byte beyond the limit distinguishes a complete section from
    // a larger one truncated by the provider.
    let section = inbox
        .peek(key.uid, MAX_ENCODED_BYTES + 1)
        .ok_or(MessageUnavailable)?;
    if section.key != key || section.bytes.len() > MAX_ENCODED_BYTES {
        return Err(MessageUnavailable);
    }
    if inbox.selection() != expected || !still_permitted() {
        return Err(MessageUnavailable);
    }
    Ok(section.bytes)
}

#[derive(Debug, Eq, PartialEq)]
pub struct MessageUnavailable;

impl fmt::Display for MessageUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Message unavailable.")
    }
}

impl std::error::Error for MessageUnavailable {}
