// SPDX-License-Identifier: AGPL-3.0-only

//! Issue and open opaque message references and page cursors for a dedicated INBOX.

use std::num::NonZeroU32;

use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};

use crate::{
    get_message::BodyGrant,
    inbox_grants::InboxGrants,
    mail_read::{MessageKey, MessageUnavailable},
    universal_search::Folder,
};

/// Identities from the authenticated connection, never from MCP arguments.
/// Additional folders have different authenticated data and are not INBOX.
#[derive(PartialEq, Eq)]
pub struct InboxScope<'a> {
    pub owner_id: &'a str,
    pub connection_id: &'a str,
    pub mailbox_id: &'a str,
}

impl InboxScope<'_> {
    pub(crate) fn has_identifiers(&self) -> bool {
        !self.owner_id.is_empty() && !self.connection_id.is_empty() && !self.mailbox_id.is_empty()
    }

    pub(crate) fn has_search_identity(&self) -> bool {
        [self.owner_id, self.connection_id, self.mailbox_id]
            .iter()
            .all(|id| !id.trim().is_empty())
    }

    /// Call at each access check with the current session's effective grant.
    /// A reference identifies a message but carries no permission or revision.
    pub fn resolve_body(
        &self,
        key: &[u8],
        reference: &str,
        revision: &str,
        permissions: InboxGrants,
    ) -> Result<BodyGrant, MessageUnavailable> {
        if !permissions.can_open_body() || revision.is_empty() || !self.has_identifiers() {
            return Err(MessageUnavailable);
        }
        let message = self
            .open_position(key, reference, Purpose::Message)
            .ok_or(MessageUnavailable)?;
        Ok(BodyGrant {
            mailbox_id: self.mailbox_id.to_owned(),
            revision: revision.to_owned(),
            folder_binding: None,
            key: message,
            permissions,
        })
    }

    fn binding(&self, purpose: Purpose<'_>) -> Option<Vec<u8>> {
        let mut fields = vec![
            match purpose {
                Purpose::Message | Purpose::FolderMessage(_) => "ponsonby/inbox-reference/v1",
                Purpose::List(_) | Purpose::FolderList { .. } => "ponsonby/inbox-cursor/v1",
                Purpose::Search(_) | Purpose::FolderSearch { .. } => {
                    "ponsonby/inbox-search-cursor/v1"
                }
                Purpose::SearchFolderStart { .. } => "ponsonby/inbox-search-folder-start/v1",
            },
            self.owner_id,
            self.connection_id,
            self.mailbox_id,
            "INBOX",
        ];
        match purpose {
            Purpose::Message => {}
            Purpose::FolderMessage(binding) => fields.extend(["mail-folder/v1", binding]),
            Purpose::List(revision) => fields.push(revision),
            Purpose::FolderList { binding, revision } => {
                fields.extend(["mail-folder/v1", binding, revision])
            }
            Purpose::Search(search) => fields.extend([
                search.revision.as_str(),
                search.field,
                &search.query,
                &search.context,
            ]),
            Purpose::FolderSearch { binding, search }
            | Purpose::SearchFolderStart { binding, search } => {
                fields.extend([
                    "mail-folder/v1",
                    binding,
                    &search.revision,
                    search.field,
                    &search.query,
                    &search.context,
                ]);
            }
        }
        serde_json::to_vec(&fields).ok()
    }

    pub(crate) fn seal_position(
        &self,
        key: &[u8],
        position: MessageKey,
        purpose: Purpose<'_>,
        nonce: [u8; 12],
    ) -> Option<String> {
        let cipher = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).ok()?);
        let mut bytes = [0; 36];
        bytes[..12].copy_from_slice(&nonce);
        bytes[12..16].copy_from_slice(&position.uid_validity.get().to_be_bytes());
        bytes[16..20].copy_from_slice(&position.uid.get().to_be_bytes());
        let tag = cipher
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(self.binding(purpose)?),
                &mut bytes[12..20],
            )
            .ok()?;
        bytes[20..].copy_from_slice(tag.as_ref());
        Some(BASE64_URL_SAFE_NO_PAD.encode(bytes))
    }

    pub(crate) fn open_position(
        &self,
        key: &[u8],
        reference: &str,
        purpose: Purpose<'_>,
    ) -> Option<MessageKey> {
        // 12-byte nonce, two encrypted uint32s and the 16-byte GCM tag.
        if reference.len() != 48 {
            return None;
        }
        let mut envelope = [0; 36];
        let length = BASE64_URL_SAFE_NO_PAD
            .decode_slice(reference, &mut envelope)
            .ok()?;
        if length != envelope.len() {
            return None;
        }
        let (nonce, sealed) = envelope.split_at_mut(12);
        let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
        let scope = self.binding(purpose)?;
        let key = UnboundKey::new(&AES_256_GCM, key).ok()?;
        let plaintext = LessSafeKey::new(key)
            .open_in_place(nonce, Aad::from(scope), sealed)
            .ok()?;
        let (epoch, uid) = plaintext.split_at_checked(4)?;
        Some(MessageKey {
            uid_validity: NonZeroU32::new(u32::from_be_bytes(epoch.try_into().ok()?))?,
            uid: NonZeroU32::new(u32::from_be_bytes(uid.try_into().ok()?))?,
        })
    }
}

/// Cursors expire with the permission revision. A message reference instead
/// needs an independent access check each time it is opened.
pub(crate) enum Purpose<'a> {
    Message,
    FolderMessage(&'a str),
    List(&'a str),
    FolderList {
        binding: &'a str,
        revision: &'a str,
    },
    Search(&'a SearchBinding),
    FolderSearch {
        binding: &'a str,
        search: &'a SearchBinding,
    },
    SearchFolderStart {
        binding: &'a str,
        search: &'a SearchBinding,
    },
}

/// Ponsonby authenticates the complete traversal, even for one folder.
/// The normalized literal and dates stay out of the encrypted position.
pub(crate) struct SearchBinding {
    pub revision: String,
    pub field: &'static str,
    pub query: String,
    pub context: String,
}

impl SearchBinding {
    pub(crate) fn for_folder<'a>(&'a self, folder: Folder<'a>) -> Purpose<'a> {
        match folder {
            Folder::Inbox => Purpose::Search(self),
            Folder::Private { binding, .. } => Purpose::FolderSearch {
                binding,
                search: self,
            },
        }
    }
}
