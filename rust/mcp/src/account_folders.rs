// SPDX-License-Identifier: AGPL-3.0-only

//! The account-specific result of reviewing private mail access.

use std::{collections::HashSet, num::NonZeroU32};

use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

use crate::{
    inbox_grants::{InboxGrants, ListField, SearchField},
    outbox,
    session_ledger::{FolderChoice, valid_folder_key},
    universal_search::Folder,
};

pub(crate) const MAX_FOLDERS: usize = 12;
pub(crate) const SEPARATE_DRAFTS: &str = "Ponsonby Drafts";

#[derive(Clone, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct AccountMailPermissions {
    pub(crate) folders: Vec<AccountFolderChoice>,
    pub(crate) draft: Option<AccountDraftChoice>,
    // This belongs to the sealed connection approval, never to mailbox suggestions.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    send_requests: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    submission: Option<Submission>,
}

#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountFolderChoice {
    pub(crate) key: String,
    pub(crate) folder: AccountFolder,
    pub(crate) rights: FolderRights,
}

#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountDraftChoice {
    pub(crate) folder: AccountFolder,
    pub(crate) read: bool,
    pub(crate) write: bool,
}

#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountFolder {
    pub(crate) path: String,
    pub(crate) uid_validity: NonZeroU32,
    pub(crate) provider_id: Option<String>,
}

#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
pub(crate) enum Submission {
    Submit,
    SubmitAndFile(AccountFolder),
}

impl Submission {
    pub(crate) fn sent_destination(&self) -> Option<&AccountFolder> {
        match self {
            Self::Submit => None,
            Self::SubmitAndFile(folder) => Some(folder),
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FolderRights {
    pub(crate) body: bool,
    pub(crate) listing: u64,
    pub(crate) search: u64,
}

#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountMailOffer {
    pub(crate) policy: String,
    pub(crate) folders: Vec<AccountFolderChoice>,
    pub(crate) drafts: Vec<AccountDraftChoice>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) creation: Option<DraftCreation>,
    #[serde(default)]
    pub(crate) owner_choices: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) submission: Option<Submission>,
}

#[derive(Clone, Copy, Eq, PartialEq, Deserialize, Serialize)]
pub(crate) enum DraftCreation {
    Save,
    OpenAndSave,
}

impl DraftCreation {
    pub(crate) fn permits(self, choice: Self) -> bool {
        choice == Self::Save || self == Self::OpenAndSave
    }
}

impl AccountMailPermissions {
    pub(crate) fn is_empty(&self) -> bool {
        self.folders.is_empty()
            && self.draft.is_none()
            && !self.send_requests
            && self.submission.is_none()
    }

    pub(crate) fn is_valid(&self) -> bool {
        self.folders.len() <= MAX_FOLDERS
            && self.draft.as_ref().is_none_or(AccountDraftChoice::is_valid)
            && (!self.send_requests || self.send_request_destination().is_some())
            && self
                .submission
                .as_ref()
                .is_none_or(|submission| self.can_approve_submission(submission))
            && unique_folders(&self.folders)
            && self.folders.iter().all(|choice| {
                self.draft
                    .as_ref()
                    .is_none_or(|draft| !draft.folder.overlaps(&choice.folder))
            })
    }

    pub(crate) fn allow_send_requests(&mut self) -> Option<()> {
        self.draft
            .as_ref()
            .filter(|draft| draft.can_open_and_save() && draft.is_valid())?;
        self.send_requests = true;
        Some(())
    }

    pub(crate) fn allow_approved_submission(&mut self, submission: Submission) -> Option<()> {
        self.can_approve_submission(&submission).then_some(())?;
        self.submission = Some(submission);
        Some(())
    }

    pub(crate) fn approved_submission(&self) -> bool {
        self.submission
            .as_ref()
            .is_some_and(|submission| self.can_approve_submission(submission))
    }

    pub(crate) fn sent_destination(&self) -> Option<&AccountFolder> {
        self.approved_submission().then_some(())?;
        self.submission.as_ref()?.sent_destination()
    }

    fn can_approve_submission(&self, submission: &Submission) -> bool {
        self.send_request_destination().is_some_and(|draft| {
            submission
                .sent_destination()
                .is_none_or(|sent| sent.valid_sent() && !draft.aliases(sent))
        })
    }

    /// The approved destination. A future request still needs live authority checks.
    pub(crate) fn send_request_destination(&self) -> Option<&AccountFolder> {
        let draft = self.draft.as_ref()?;
        (self.send_requests && draft.can_open_and_save() && draft.is_valid())
            .then_some(&draft.folder)
    }

    pub(crate) fn folder_choices(
        &self,
        session: &str,
        operator_revision: &str,
    ) -> Option<Vec<FolderChoice>> {
        self.folders
            .iter()
            .map(|choice| {
                FolderChoice::account(
                    &choice.key,
                    &choice.folder,
                    choice.rights.inbox()?,
                    session,
                    operator_revision,
                )
            })
            .collect()
    }
}

impl AccountMailOffer {
    pub(crate) fn offers_send_requests(&self) -> bool {
        self.owner_choices
            && (self.creation == Some(DraftCreation::OpenAndSave)
                || self
                    .drafts
                    .iter()
                    .any(AccountDraftChoice::can_open_and_save))
    }

    pub(crate) fn permits_submission(&self, permissions: &AccountMailPermissions) -> bool {
        permissions.submission.as_ref().is_none_or(|submission| {
            permissions.approved_submission()
                && self.submission.as_ref().is_some_and(|offered| {
                    submission
                        .sent_destination()
                        .is_none_or(|sent| offered.sent_destination() == Some(sent))
                })
        })
    }

    pub(crate) fn is_valid(&self) -> bool {
        outbox::is_lowercase_hex(&self.policy, 64)
            && self.folders.len() <= MAX_FOLDERS
            && self.drafts.len() + usize::from(self.creation.is_some()) <= MAX_FOLDERS
            && self.submission.as_ref().is_none_or(|submission| {
                self.offers_send_requests()
                    && submission
                        .sent_destination()
                        .is_none_or(AccountFolder::valid_sent)
            })
            && unique_folders(&self.folders)
            && self.drafts.iter().enumerate().all(|(index, draft)| {
                draft.is_valid()
                    && !self.drafts[..index]
                        .iter()
                        .any(|other| draft.folder.aliases(&other.folder))
            })
            && (self.owner_choices
                || self.folders.iter().all(|choice| {
                    !self
                        .drafts
                        .iter()
                        .any(|draft| draft.folder.overlaps(&choice.folder))
                }))
    }
}

fn unique_folders(folders: &[AccountFolderChoice]) -> bool {
    let mut keys = HashSet::new();
    let mut paths = HashSet::new();
    let mut provider_ids = HashSet::new();
    folders.iter().all(|choice| {
        choice.is_valid()
            && keys.insert(choice.key.to_ascii_lowercase())
            && paths.insert(choice.folder.path.to_ascii_lowercase())
            && choice
                .folder
                .provider_id
                .as_ref()
                .is_none_or(|id| provider_ids.insert(id))
    })
}

impl AccountFolderChoice {
    pub(crate) fn is_valid(&self) -> bool {
        self.folder.target(&self.key).valid()
            && self.folder.valid_provider()
            && self.rights.inbox().is_some()
    }
}

impl AccountFolder {
    pub(crate) fn valid_sent(&self) -> bool {
        self.path.is_ascii()
            && !self.path.contains('&')
            && outbox::valid_folder(&self.path)
            && self.valid_provider()
    }

    pub(crate) fn target<'a>(&'a self, key: &'a str) -> Folder<'a> {
        Folder::Private {
            key,
            path: &self.path,
            uid_validity: self.uid_validity,
            binding: key,
        }
    }

    fn valid_provider(&self) -> bool {
        self.provider_id.as_deref().is_none_or(|id| {
            (1..=255).contains(&id.len())
                && id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
        })
    }

    pub(crate) fn overlaps(&self, other: &Self) -> bool {
        self.uid_validity == other.uid_validity || self.aliases(other)
    }

    pub(crate) fn aliases(&self, other: &Self) -> bool {
        normalized(&self.path) == normalized(&other.path)
            || self
                .provider_id
                .as_ref()
                .is_some_and(|id| other.provider_id.as_ref() == Some(id))
    }
}

fn normalized(path: &str) -> String {
    path.nfc().collect::<String>().to_lowercase()
}

impl AccountDraftChoice {
    pub(crate) fn can_open_and_save(&self) -> bool {
        self.read && self.write
    }

    fn is_valid(&self) -> bool {
        (self.read || self.write)
            && outbox::valid_folder(&self.folder.path)
            && self.folder.valid_provider()
    }
}

impl FolderRights {
    pub(crate) fn inbox(self) -> Option<InboxGrants> {
        let rights =
            InboxGrants::decode(self.body, Some(self.listing), Some(self.search), None).ok()?;
        rights.can_list().then_some(rights)
    }

    pub(crate) fn includes(self, choice: Self) -> bool {
        (!choice.body || self.body)
            && choice.listing & !self.listing == 0
            && choice.search & !self.search == 0
            && choice.inbox().is_some()
    }

    pub(crate) fn selected(self, mode: &str) -> Option<Self> {
        let (body, search) = match mode {
            "list" => (false, 0),
            "read" if self.body => (true, 0),
            "search" => (false, self.search & !(SearchField::Body as u64)),
            "read-search" if self.body => (true, self.search & !(SearchField::Body as u64)),
            "full" if self.body && self.search & SearchField::Body as u64 != 0 => {
                (true, self.search)
            }
            _ => return None,
        };
        if matches!(mode, "search" | "read-search" | "full") && search == 0 {
            return None;
        }
        Some(Self {
            body,
            search,
            listing: self.listing,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct AccountMailPolicy {
    #[serde(skip)]
    pub(crate) owner_choices: bool,
    version: u8,
    pub(crate) folders: Vec<FolderPolicy>,
    pub(crate) drafts: DraftPolicy,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct FolderPolicy {
    pub(crate) key: String,
    pub(crate) path: String,
    list_fields: Vec<ListPermission>,
    plain_text_body: bool,
    #[serde(default)]
    search_fields: Vec<SearchPermission>,
    #[serde(default)]
    full_text_search: bool,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
enum ListPermission {
    From,
    Subject,
    ReceivedAt,
    Read,
    Preview,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
enum SearchPermission {
    From,
    Subject,
    ReceivedAt,
    Preview,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DraftPolicy {
    pub(crate) folders: Vec<String>,
    pub(crate) read: bool,
    pub(crate) write: bool,
    #[serde(default)]
    pub(crate) create: bool,
}

impl AccountMailPolicy {
    /// Activated servers derive the choices from the authenticated mailbox.
    /// An old configuration file cannot opt into this mode.
    pub(crate) fn for_mailbox_owner() -> Self {
        Self {
            owner_choices: true,
            version: 1,
            folders: Vec::new(),
            drafts: DraftPolicy {
                folders: Vec::new(),
                read: true,
                write: true,
                create: true,
            },
        }
    }

    pub(crate) fn is_valid(&self) -> bool {
        let mut keys = HashSet::new();
        let mut paths = HashSet::new();
        self.version == 1
            && self.folders.len() <= MAX_FOLDERS
            && self.drafts.folders.len() + usize::from(self.drafts.create) <= MAX_FOLDERS
            && (!self.drafts.create || paths.insert(normalized(SEPARATE_DRAFTS)))
            && (self.drafts.folders.is_empty() || self.drafts.read || self.drafts.write)
            && self.folders.iter().all(|folder| {
                valid_folder_key(&folder.key)
                    && !folder.key.eq_ignore_ascii_case("inbox")
                    && !folder.key.eq_ignore_ascii_case("all")
                    && folder.path.is_ascii()
                    && !folder.path.contains('&')
                    && crate::mail_read::valid_private_folder_path(&folder.path)
                    && folder.rights().is_some()
                    && keys.insert(folder.key.to_ascii_lowercase())
                    && paths.insert(normalized(&folder.path))
            })
            && self
                .drafts
                .folders
                .iter()
                .all(|path| outbox::valid_folder(path) && paths.insert(normalized(path)))
    }

    pub(crate) fn permits_folder(&self, choice: &AccountFolderChoice) -> bool {
        if self.owner_choices {
            return FolderPolicy::discovered(&choice.folder.path).is_some_and(|rule| {
                rule.key == choice.key
                    && rule
                        .rights()
                        .is_some_and(|rights| rights.includes(choice.rights))
            });
        }
        self.folders.iter().any(|folder| {
            folder.key == choice.key
                && folder.path == choice.folder.path
                && folder
                    .rights()
                    .is_some_and(|rights| rights.includes(choice.rights))
        })
    }

    pub(crate) fn permits_draft(&self, choice: &AccountDraftChoice) -> bool {
        (!choice.read || self.drafts.read)
            && (!choice.write || self.drafts.write)
            && self.permits_draft_path(&choice.folder.path)
    }

    pub(crate) fn permits_draft_path(&self, path: &str) -> bool {
        (self.owner_choices && outbox::valid_folder(path))
            || (self.drafts.create && path == SEPARATE_DRAFTS)
            || self.drafts.folders.iter().any(|allowed| allowed == path)
    }
}

impl FolderPolicy {
    pub(crate) fn discovered(path: &str) -> Option<Self> {
        if !crate::mail_read::valid_private_folder_path(path)
            || !path.is_ascii()
            || path.contains('&')
            || path.eq_ignore_ascii_case(SEPARATE_DRAFTS)
        {
            return None;
        }
        let key = format!("folder-{}", &outbox::revision(path.as_bytes())[..24]);
        Some(Self {
            key,
            path: path.to_owned(),
            list_fields: vec![
                ListPermission::From,
                ListPermission::Subject,
                ListPermission::ReceivedAt,
                ListPermission::Read,
            ],
            plain_text_body: true,
            search_fields: vec![
                SearchPermission::From,
                SearchPermission::Subject,
                SearchPermission::ReceivedAt,
            ],
            full_text_search: true,
        })
    }

    pub(crate) fn rights(&self) -> Option<FolderRights> {
        if self.list_fields.len() > 5 || self.search_fields.len() > 4 {
            return None;
        }
        let mut listing = 1;
        for field in &self.list_fields {
            let bit = match field {
                ListPermission::From => ListField::From,
                ListPermission::Subject => ListField::Subject,
                ListPermission::ReceivedAt => ListField::ReceivedAt,
                ListPermission::Read => ListField::Read,
                ListPermission::Preview => ListField::Preview,
            } as u64;
            if listing & bit != 0 {
                return None;
            }
            listing |= bit;
        }
        let mut search = if self.full_text_search {
            SearchField::Body as u64
        } else {
            0
        };
        for field in &self.search_fields {
            let bit = match field {
                SearchPermission::From => SearchField::From,
                SearchPermission::Subject => SearchField::Subject,
                SearchPermission::ReceivedAt => SearchField::ReceivedAt,
                SearchPermission::Preview => SearchField::Preview,
            } as u64;
            if search & bit != 0 {
                return None;
            }
            search |= bit;
        }
        let rights = FolderRights {
            body: self.plain_text_body,
            listing,
            search,
        };
        rights.inbox()?;
        Some(rights)
    }
}
