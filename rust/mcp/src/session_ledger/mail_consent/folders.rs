// SPDX-License-Identifier: AGPL-3.0-only

//! Project only unambiguous folder decisions from the authenticated mail record.

use super::{MailFolder, Object, SavedMail};
use crate::{
    account_folders::AccountFolder,
    inbox_grants::{InboxGrants, ListField, SearchField},
    session_ledger::hash_fields,
    universal_search::Folder,
};
use std::num::NonZeroU32;

#[derive(PartialEq, Eq)]
pub(crate) struct FolderChoice {
    key: String,
    path: String,
    validity: NonZeroU32,
    pub(crate) binding: String,
    list_binding: String,
    pub(crate) list_revision: String,
    pub(crate) provider_id: Option<String>,
    pub(crate) permissions: InboxGrants,
}

impl FolderChoice {
    pub(crate) fn account(
        key: &str,
        folder: &AccountFolder,
        permissions: InboxGrants,
        session: &str,
        revision: &str,
    ) -> Option<Self> {
        let (listing, search) = permissions.masks();
        let binding = hash_fields(&[
            "ponsonby/account-private-folder/v1",
            session,
            revision,
            key,
            &folder.path,
            &folder.uid_validity.to_string(),
            folder.provider_id.as_deref().unwrap_or(""),
            &listing.to_string(),
            &search.to_string(),
            if permissions.can_open_body() {
                "body"
            } else {
                "no-body"
            },
        ])
        .ok()?;
        let choice = Self {
            key: key.to_owned(),
            path: folder.path.clone(),
            validity: folder.uid_validity,
            list_binding: binding.clone(),
            list_revision: revision.to_owned(),
            binding,
            provider_id: folder.provider_id.clone(),
            permissions,
        };
        choice.folder().valid().then_some(choice)
    }

    pub(crate) fn listing_folder(&self) -> Folder<'_> {
        self.bound_folder(&self.list_binding)
    }

    pub(crate) fn folder(&self) -> Folder<'_> {
        self.bound_folder(&self.binding)
    }

    fn bound_folder<'a>(&'a self, binding: &'a str) -> Folder<'a> {
        Folder::Private {
            key: &self.key,
            path: &self.path,
            uid_validity: self.validity,
            binding,
        }
    }
}

impl SavedMail {
    pub(super) fn folder_choices(&self, session: &str, revision: &str) -> Vec<FolderChoice> {
        if self.epoch.is_empty() || self.revision.is_empty() {
            return Vec::new();
        }
        self.folders
            .iter()
            .filter_map(|Object(folder)| {
                let mut matches = self
                    .selected
                    .iter()
                    .filter(|Object(item)| item.key.eq_ignore_ascii_case(&folder.key));
                let Object(selection) = matches.next()?;
                if selection.key != folder.key || matches.next().is_some() {
                    return None;
                }
                let permissions = folder.permissions(&selection.choice)?;
                let (listing, search) = permissions.masks();
                // References and cursors must not survive a holder change, new
                // exchange, provider remap, or replacement of either policy.
                let binding = hash_fields(&[
                    "ponsonby/private-search/v1",
                    session,
                    revision,
                    &self.revision,
                    &self.epoch,
                    &folder.key,
                    &folder.path,
                    &folder.uid_validity,
                    folder.provider_id.as_deref().unwrap_or(""),
                    &selection.choice,
                    &listing.to_string(),
                    &search.to_string(),
                ])
                .ok()?;
                // Ponsonby binds a folder reference to the exchanged epoch.
                // Its list cursor also authenticates the operator revision.
                let list_binding = serde_json::to_string(&(
                    &self.epoch,
                    &folder.key,
                    &folder.path,
                    &folder.uid_validity,
                    &folder.provider_id,
                ))
                .ok()?;
                let choice = FolderChoice {
                    list_binding,
                    list_revision: serde_json::to_string(&(revision, &self.epoch)).ok()?,
                    key: folder.key.clone(),
                    path: folder.path.clone(),
                    validity: folder.uid_validity.parse().ok()?,
                    binding,
                    provider_id: folder.provider_id.clone(),
                    permissions,
                };
                choice.folder().valid().then_some(choice)
            })
            .collect()
    }
}

impl MailFolder {
    pub(crate) fn target(&self) -> Option<Folder<'_>> {
        let folder = Folder::Private {
            key: &self.key,
            path: &self.path,
            uid_validity: self.uid_validity.parse().ok()?,
            binding: &self.key,
        };
        folder.valid().then_some(folder)
    }

    pub(crate) fn permissions(&self, choice: &str) -> Option<InboxGrants> {
        let (body, searchable) = match choice {
            "list" => (false, false),
            "read" if self.plain_text_body => (true, false),
            "search" => (false, true),
            "full" if self.plain_text_body => (true, true),
            _ => return None,
        };
        let mut list = 1;
        for field in &self.list_fields {
            list |= match field.as_str() {
                "from" => ListField::From,
                "subject" => ListField::Subject,
                "receivedAt" => ListField::ReceivedAt,
                "read" => ListField::Read,
                "preview" => ListField::Preview,
                _ => return None,
            } as u64;
        }
        if !searchable {
            return InboxGrants::decode(body, Some(list), None, None).ok();
        }
        let mut search = 0;
        for field in self.search_fields.iter().flatten() {
            search |= match field.as_str() {
                "from" => SearchField::From,
                "subject" => SearchField::Subject,
                "receivedAt" => SearchField::ReceivedAt,
                "preview" => SearchField::Preview,
                _ => return None,
            } as u64;
        }
        if body && self.full_text_search == Some(true) {
            search |= SearchField::Body as u64;
        }
        let rights = InboxGrants::decode(body, Some(list), Some(search), None).ok()?;
        rights.can_search().then_some(rights)
    }
}
