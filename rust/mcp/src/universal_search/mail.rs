// SPDX-License-Identifier: AGPL-3.0-only

use serde::Serialize;
use std::{collections::BTreeSet, num::NonZeroU32};

use super::{Arguments, Folder, Grants, MailGrant, SearchAccess, TextRequest, searchable};
use crate::{
    inbox_listing::{ListedMessage, random_nonce},
    inbox_reference::Purpose,
    mail_read::{MessageKey, valid_private_folder_path},
};

impl TextRequest<'_> {
    pub(crate) fn valid(&self) -> bool {
        super::request::literal(self.query)
            && self.query.trim() == self.query
            && self.folder.valid()
            && self
                .before
                .zip(self.folder.epoch())
                .is_none_or(|(position, epoch)| position.uid_validity == epoch)
    }
}
impl<'a> Folder<'a> {
    pub(crate) fn purpose(self) -> Purpose<'a> {
        match self {
            Self::Inbox => Purpose::Message,
            Self::Private { binding, .. } => Purpose::FolderMessage(binding),
        }
    }
    /// Check an identifier against the caller's currently confirmed folder.
    /// This conveys no authority to open or change a message.
    pub fn resolve_reference(
        self,
        scope: &crate::inbox_reference::InboxScope<'_>,
        key: &[u8; 32],
        reference: &str,
    ) -> Option<MessageKey> {
        if !scope.has_search_identity() || !self.valid() {
            return None;
        }
        let message = scope.open_position(key, reference, self.purpose())?;
        self.epoch()
            .is_none_or(|epoch| message.uid_validity == epoch)
            .then_some(message)
    }
    pub(crate) fn key(self) -> &'a str {
        match self {
            Self::Inbox => "INBOX",
            Self::Private { key, .. } => key,
        }
    }
    pub(crate) fn path(self) -> &'a str {
        match self {
            Self::Inbox => "INBOX",
            Self::Private { path, .. } => path,
        }
    }
    pub(crate) fn epoch(self) -> Option<NonZeroU32> {
        match self {
            Self::Inbox => None,
            Self::Private { uid_validity, .. } => Some(uid_validity),
        }
    }
    pub(crate) fn valid(self) -> bool {
        let Self::Private {
            path, key, binding, ..
        } = self
        else {
            return true;
        };
        (1..=32).contains(&key.len())
            && key.as_bytes()[0].is_ascii_alphabetic()
            && key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            && !key.eq_ignore_ascii_case("inbox")
            && !key.eq_ignore_ascii_case("all")
            && !binding.trim().is_empty()
            && path.is_ascii()
            // An ampersand introduces a modified UTF-7 sequence in IMAP4rev1.
            // This adapter requires identical readable and wire paths.
            && !path.contains('&')
            && valid_private_folder_path(path)
    }
}

pub(super) fn valid_folders(grants: &[MailGrant<'_>]) -> bool {
    let mut keys = BTreeSet::new();
    let mut paths = BTreeSet::new();
    let mut bindings = BTreeSet::new();
    grants.len() <= 13
        && grants
            .iter()
            .enumerate()
            .all(|(index, grant)| match grant.folder {
                Folder::Inbox => index == 0,
                folder @ Folder::Private { binding, .. } => {
                    folder.valid()
                        && keys.insert(folder.key().to_ascii_lowercase())
                        && paths.insert(folder.path().to_ascii_lowercase())
                        && bindings.insert(binding)
                        && keys.len() <= 12
                }
            })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Page {
    folder: String,
    messages: Vec<ListedMessage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    incomplete: Option<bool>,
}

pub(super) struct Plan {
    index: usize,
    before: Option<MessageKey>,
}

const WITHIN: &str = "universal-mail/v1";
const START: &str = "universal-folder-start/v1";

pub(super) fn locate(grants: &Grants<'_>, args: &Arguments<'_>, key: &[u8; 32]) -> Option<Plan> {
    for (index, grant) in grants
        .mail
        .iter()
        .enumerate()
        .filter(|(_, g)| searchable(&g.permissions))
    {
        let Some(cursor) = args.cursor else {
            return Some(Plan {
                index,
                before: None,
            });
        };
        let folder = grant.folder;
        let open = |kind| {
            grants.scope.open_position(
                key,
                cursor,
                Purpose::Search(&args.binding(grants, kind, folder.key())?),
            )
        };
        if let Some(position) = open(WITHIN) {
            return Some(Plan {
                index,
                before: Some(position),
            });
        }
        if let Some(start) = open(START)
            && Some(start.uid_validity) == folder.epoch()
            && start.uid.get() == 1
        {
            return Some(Plan {
                index,
                before: None,
            });
        }
    }
    None
}

impl Plan {
    pub(super) fn scan(
        self,
        grants: &Grants<'_>,
        args: &Arguments<'_>,
        access: &impl SearchAccess,
        key: &[u8; 32],
        current: impl Fn() -> bool,
    ) -> Option<Page> {
        let grant = &grants.mail[self.index];
        let folder = grant.folder;
        let request = TextRequest {
            folder,
            query: args.query,
            limit: args.limit,
            before: self.before,
        };
        let page = access.messages(request, &grant.permissions, &current)?;
        let epoch = NonZeroU32::new(page.uid_validity)?;
        if !current()
            || page.messages.len() > args.limit
            || folder.epoch().is_some_and(|e| e != epoch)
            || self.before.is_some_and(|p| p.uid_validity != epoch)
        {
            return None;
        }
        let mut last = self.before.map(|p| p.uid);
        let mut messages = Vec::with_capacity(page.messages.len());
        for row in page.messages {
            let uid = NonZeroU32::new(row.uid)?;
            if last.is_some_and(|bound| uid >= bound) {
                return None;
            }
            let purpose = folder.purpose();
            let reference = grants.scope.seal_position(
                key,
                MessageKey {
                    uid_validity: epoch,
                    uid,
                },
                purpose,
                random_nonce()?,
            )?;
            messages.push(row.project(reference, &grant.permissions));
            last = Some(uid);
        }
        let next = |kind, folder: Folder<'_>, uid_validity, uid| {
            grants.scope.seal_position(
                key,
                MessageKey { uid_validity, uid },
                Purpose::Search(&args.binding(grants, kind, folder.key())?),
                random_nonce()?,
            )
        };
        let next_cursor = if let Some(value) = page.next_before_uid {
            let uid = NonZeroU32::new(value)?;
            if last.is_some_and(|last| uid > last) || self.before.is_some_and(|p| uid >= p.uid) {
                return None;
            }
            Some(next(WITHIN, folder, epoch, uid)?)
        } else if let Some(grant) = grants.mail[self.index + 1..]
            .iter()
            .find(|g| searchable(&g.permissions))
        {
            Some(next(
                START,
                grant.folder,
                grant.folder.epoch()?,
                NonZeroU32::MIN,
            )?)
        } else {
            None
        };
        Some(Page {
            folder: folder.key().to_owned(),
            messages,
            next_cursor,
            incomplete: page.incomplete.then_some(true),
        })
    }
}
