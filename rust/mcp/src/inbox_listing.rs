// SPDX-License-Identifier: AGPL-3.0-only

//! One read-only page of the authenticated session's INBOX or one approved private folder.

use std::{fmt, num::NonZeroU32};

use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;

use crate::{
    inbox_grants::{InboxGrants, ListField},
    inbox_reference::{InboxScope, Purpose, SearchBinding},
    mail_read::MessageKey,
    universal_search::Folder,
};

pub(crate) const FIELDS: [ListField; 5] = [
    ListField::From,
    ListField::Subject,
    ListField::ReceivedAt,
    ListField::Read,
    ListField::Preview,
];

pub struct ListingGrant<'a> {
    pub scope: InboxScope<'a>,
    pub revision: &'a str,
    pub permissions: InboxGrants,
}

impl ListingGrant<'_> {
    pub(crate) fn current(&self, latest: &Self) -> bool {
        self.scope == latest.scope
            && self.revision == latest.revision
            && self.permissions.masks().0 == latest.permissions.masks().0
    }
}

/// Both calls are bound to the same verified session and mailbox. Recompute
/// effective rights from live state. Unknown authorization or I/O returns None.
pub trait ListingSource {
    /// Fixed for this request. The caller supplies a public key, never a path.
    fn folder(&self) -> Folder<'_> {
        Folder::Inbox
    }

    fn current_grant(&self) -> Option<ListingGrant<'_>>;

    /// Fetch only requested, bounded fields without changing message flags.
    /// The adapter owns decoding, header and preview limits and IMAP framing.
    fn read_page(&self, request: PageRequest<'_>) -> Option<InboxPage>;
}

pub struct PageRequest<'a> {
    pub fields: &'a [ListField],
    pub limit: usize,
    pub before: Option<MessageKey>,
}

pub struct InboxPage {
    pub uid_validity: u32,
    pub messages: Vec<InboxRow>,
    pub has_more: bool,
}

#[derive(Default, Clone)]
pub struct InboxRow {
    pub uid: u32,
    pub from: Option<String>,
    pub subject: Option<String>,
    pub received_at: Option<String>,
    pub read: Option<bool>,
    pub preview: Option<String>,
}

// Only the projected type can be serialized. Provider UIDs are never fields.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ListedMessage {
    reference: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    received_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    read: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    preview: Option<String>,
}

impl InboxRow {
    pub(crate) fn project(self, reference: String, grants: &InboxGrants) -> ListedMessage {
        ListedMessage {
            reference,
            from: self.from.filter(|_| grants.lists(ListField::From)),
            subject: self.subject.filter(|_| grants.lists(ListField::Subject)),
            received_at: self
                .received_at
                .filter(|_| grants.lists(ListField::ReceivedAt)),
            read: self.read.filter(|_| grants.lists(ListField::Read)),
            preview: self.preview.filter(|_| grants.lists(ListField::Preview)),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListedPage {
    pub(crate) messages: Vec<ListedMessage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) next_cursor: Option<String>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct InboxUnavailable;

impl fmt::Display for InboxUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Inbox unavailable.")
    }
}

impl std::error::Error for InboxUnavailable {}

/// Do not cache the result. A transport must recheck the session at disclosure.
pub fn list_inbox(
    source: &impl ListingSource,
    key: &[u8],
    folder: &str,
    limit: usize,
    cursor: Option<&str>,
) -> Result<ListedPage, InboxUnavailable> {
    list_with_nonces(source, key, folder, limit, cursor, random_nonce)
}

pub(crate) fn random_nonce() -> Option<[u8; 12]> {
    let mut bytes = [0; 12];
    SystemRandom::new().fill(&mut bytes).ok()?;
    Some(bytes)
}

pub(crate) fn prepare_page<'a>(
    source: &'a impl ListingSource,
    key: &[u8],
    folder: &str,
    limit: usize,
    cursor: Option<&str>,
) -> Result<(ListingGrant<'a>, ListedPage), InboxUnavailable> {
    prepare_with_nonces(source, key, folder, limit, cursor, random_nonce)
}

// Keep nonce injection inside the crate. Production callers always draw
// fresh OS entropy. A replay can control the draw or fail it at any row.
pub(crate) fn list_with_nonces(
    source: &impl ListingSource,
    key: &[u8],
    folder: &str,
    limit: usize,
    cursor: Option<&str>,
    nonces: impl FnMut() -> Option<[u8; 12]>,
) -> Result<ListedPage, InboxUnavailable> {
    prepare_with_nonces(source, key, folder, limit, cursor, nonces).map(|(_, page)| page)
}

fn prepare_with_nonces<'a>(
    source: &'a impl ListingSource,
    key: &[u8],
    folder: &str,
    limit: usize,
    cursor: Option<&str>,
    nonces: impl FnMut() -> Option<[u8; 12]>,
) -> Result<(ListingGrant<'a>, ListedPage), InboxUnavailable> {
    let target = source.folder();
    if !target.valid() || folder != target.key() || key.len() != 32 || !(1..=25).contains(&limit) {
        return Err(InboxUnavailable);
    }
    let grant = source.current_grant().ok_or(InboxUnavailable)?;
    if !grant.permissions.can_list() || grant.revision.is_empty() || !grant.scope.has_identifiers()
    {
        return Err(InboxUnavailable);
    }
    let before = cursor
        .map(|token| {
            grant
                .scope
                .open_position(key, token, target.list_cursor(grant.revision))
                .filter(|position| {
                    target
                        .epoch()
                        .is_none_or(|epoch| epoch == position.uid_validity)
                })
                .ok_or(InboxUnavailable)
        })
        .transpose()?;
    let fields: Vec<_> = FIELDS
        .into_iter()
        .filter(|&field| grant.permissions.lists(field))
        .collect();
    let page = source
        .read_page(PageRequest {
            fields: &fields,
            limit,
            before,
        })
        .ok_or(InboxUnavailable)?;
    let rows = PageRows {
        uid_validity: page.uid_validity,
        messages: page.messages,
    };
    let listed = rows.project(
        key,
        &grant,
        limit,
        before,
        Continuation::List {
            folder: target,
            has_more: page.has_more,
        },
        nonces,
    )?;
    let latest = source.current_grant().ok_or(InboxUnavailable)?;
    if !grant.current(&latest) {
        return Err(InboxUnavailable);
    }
    Ok((grant, listed))
}

pub(crate) struct PageRows {
    pub uid_validity: u32,
    pub messages: Vec<InboxRow>,
}

pub(crate) enum Continuation<'a> {
    List {
        folder: Folder<'a>,
        has_more: bool,
    },
    Search {
        folder: Folder<'a>,
        next_before_uid: Option<u32>,
        binding: &'a SearchBinding,
    },
}

impl<'a> Folder<'a> {
    fn list_cursor(self, revision: &'a str) -> Purpose<'a> {
        match self {
            Self::Inbox => Purpose::List(revision),
            Self::Private { binding, .. } => Purpose::FolderList { binding, revision },
        }
    }
}

impl PageRows {
    pub(crate) fn project(
        self,
        key: &[u8],
        grant: &ListingGrant<'_>,
        limit: usize,
        before: Option<MessageKey>,
        continuation: Continuation<'_>,
        mut nonces: impl FnMut() -> Option<[u8; 12]>,
    ) -> Result<ListedPage, InboxUnavailable> {
        let uid_validity = NonZeroU32::new(self.uid_validity).ok_or(InboxUnavailable)?;
        let folder = match continuation {
            Continuation::List { folder, .. } | Continuation::Search { folder, .. } => folder,
        };
        if self.messages.len() > limit
            || before.is_some_and(|position| position.uid_validity != uid_validity)
            || folder.epoch().is_some_and(|epoch| epoch != uid_validity)
        {
            return Err(InboxUnavailable);
        }
        let mut messages = Vec::with_capacity(self.messages.len());
        let mut last = None;
        for row in self.messages {
            let uid = NonZeroU32::new(row.uid).ok_or(InboxUnavailable)?;
            if last.or(before).is_some_and(|position| uid >= position.uid) {
                return Err(InboxUnavailable);
            }
            let position = MessageKey { uid_validity, uid };
            let reference = grant
                .scope
                .seal_position(
                    key,
                    position,
                    folder.purpose(),
                    nonces().ok_or(InboxUnavailable)?,
                )
                .ok_or(InboxUnavailable)?;
            messages.push(row.project(reference, &grant.permissions));
            last = Some(position);
        }
        // A search can advance past nonmatching rows, including a whole
        // empty page. Listing always resumes at the last displayed UID.
        let next = match continuation {
            Continuation::List {
                has_more: false, ..
            }
            | Continuation::Search {
                next_before_uid: None,
                ..
            } => None,
            Continuation::List { has_more: true, .. } => Some((
                last.ok_or(InboxUnavailable)?,
                folder.list_cursor(grant.revision),
            )),
            Continuation::Search {
                next_before_uid: Some(value),
                binding,
                ..
            } => {
                let uid = NonZeroU32::new(value).ok_or(InboxUnavailable)?;
                if last.is_some_and(|row| uid > row.uid)
                    || before.is_some_and(|position| uid >= position.uid)
                {
                    return Err(InboxUnavailable);
                }
                Some((MessageKey { uid_validity, uid }, binding.for_folder(folder)))
            }
        };
        let next_cursor = next
            .map(|(position, purpose)| {
                grant
                    .scope
                    .seal_position(key, position, purpose, nonces().ok_or(InboxUnavailable)?)
                    .ok_or(InboxUnavailable)
            })
            .transpose()?;
        Ok(ListedPage {
            messages,
            next_cursor,
        })
    }
}

#[cfg(test)]
mod replay;
