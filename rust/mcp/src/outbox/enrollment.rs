// SPDX-License-Identifier: AGPL-3.0-only

//! Resolve the operator-approved destination and keep the selection leased
//! until the caller finishes checking the same enrolled draft ledger.

mod account;
mod exclusions;
mod review;
mod selection;
pub(crate) use exclusions::Exclusions;
pub(crate) use review::{Review, SelectionApproval, new_identity};

use super::{Scope, message, valid_enrollment, valid_folder};
use crate::private_storage::PrivateDirectory;
use ring::{hkdf, hmac};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    num::NonZeroU32,
    path::{Path, PathBuf},
};

pub(crate) struct Settings<'a> {
    pub(crate) mailbox_owners: bool,
    pub(crate) uid: u32,
    pub(crate) config_dir: &'a Path,
    pub(crate) session_dir: &'a Path,
    pub(crate) grant_dir: &'a Path,
    pub(crate) anchor_dir: &'a Path,
    pub(crate) reference_key: &'a [u8; 32],
    pub(crate) owner_id: &'a str,
    pub(crate) connection_id: &'a str,
    pub(crate) mailbox_id: &'a str,
    pub(crate) imap_host: &'a str,
    pub(crate) imap_port: u16,
    pub(crate) imap_server_name: &'a str,
    pub(crate) imap_user: &'a str,
}

#[derive(Clone)]
pub(crate) struct Enrollment {
    pub(crate) scope: Scope,
    pub(crate) enrollment_id: String,
    pub(crate) directory: PathBuf,
    pub(crate) key: [u8; 32],
    pub(crate) binding: String,
    pub(crate) provider_id: Option<String>,
    pub(crate) allow_legacy_session: bool,
}

const MAX_BYTES: usize = 128 * 1024;
const SELECTION: &str = "outbox-selection";

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Policy {
    version: u8,
    enrollment_id: String,
    folders: Vec<String>,
    #[serde(default, deserialize_with = "present_folder")]
    create_folder: Option<String>,
    private_folder: bool,
    no_delivery: bool,
    no_purge: bool,
    proof: String,
}

// A missing create option is valid. An explicit null is not a reviewed path.
fn present_folder<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Option<String>, D::Error> {
    String::deserialize(input).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Qualification {
    version: u8,
    folder: String,
    uid_validity: String,
    enrollment_id: String,
    proof: String,
}

fn derive(key: &[u8; 32], salt: &[u8], info: &[u8]) -> Option<[u8; 32]> {
    let secret = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(key);
    let mut bytes = [0; 32];
    secret
        .expand(&[info], hkdf::HKDF_SHA256)
        .ok()?
        .fill(&mut bytes)
        .ok()?;
    Some(bytes)
}

fn parse_hex<const N: usize>(input: &str) -> Option<[u8; N]> {
    if !super::is_lowercase_hex(input, 2 * N) {
        return None;
    }
    let mut output = [0; N];
    for (part, byte) in input.as_bytes().as_chunks::<2>().0.iter().zip(&mut output) {
        *byte = u8::from_str_radix(str::from_utf8(part).ok()?, 16).ok()?;
    }
    Some(output)
}

fn proof(key: &[u8; 32], fields: impl Serialize, supplied: &str) -> Option<()> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let bytes = serde_json::to_vec(&fields).ok()?;
    hmac::verify(&key, &bytes, &parse_hex::<32>(supplied)?).ok()
}

fn binding(key: &[u8; 32], fields: impl Serialize) -> Option<String> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    Some(message::hex(
        hmac::sign(&key, &serde_json::to_vec(&fields).ok()?).as_ref(),
    ))
}

fn epoch(raw: &str) -> Option<NonZeroU32> {
    let value = raw.parse::<NonZeroU32>().ok()?;
    (value.to_string() == raw).then_some(value)
}

impl Policy {
    fn verify(&self, root: &[u8; 32]) -> Option<[u8; 32]> {
        let count = self.folders.len() + usize::from(self.create_folder.is_some());
        if self.version != 1
            || !valid_enrollment(&self.enrollment_id)
            || !(1..=64).contains(&count)
            || !self.private_folder
            || !self.no_delivery
            || !self.no_purge
            || self.folders.iter().collect::<HashSet<_>>().len() != self.folders.len()
            || !self
                .folders
                .iter()
                .chain(&self.create_folder)
                .all(|folder| valid_folder(folder))
        {
            return None;
        }
        let tag = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, root),
            b"ponsonby/outbox-policy-key/v1",
        );
        let key = tag.as_ref().try_into().ok()?;
        proof(
            &key,
            (
                "ponsonby/outbox-policy/v1",
                &self.enrollment_id,
                &self.folders,
                &self.create_folder,
                true,
                true,
                true,
            ),
            &self.proof,
        )?;
        Some(key)
    }
}

impl Settings<'_> {
    fn directories(&self) -> Option<(PrivateDirectory, PrivateDirectory)> {
        let config = PrivateDirectory::open(self.config_dir, self.uid).ok()?;
        let sessions = PrivateDirectory::open(self.session_dir, self.uid).ok()?;
        sessions.require_separate(&config).ok()?;
        for path in [self.grant_dir, self.anchor_dir] {
            sessions
                .require_separate(&PrivateDirectory::open(path, self.uid).ok()?)
                .ok()?;
        }
        Some((config, sessions))
    }

    /// Only local ledger operations may run under this synchronous callback.
    pub(crate) fn with_current<T>(
        &self,
        grant_outbox: &str,
        use_enrollment: impl FnOnce(&Enrollment) -> Option<T>,
    ) -> Option<T> {
        self.with_binding(grant_outbox, |current| {
            PrivateDirectory::open(&current.directory, self.uid).ok()?;
            use_enrollment(current)
        })
    }

    /// Identify the current binding independently of its per-folder operation
    /// ledger. The callback can narrow consent even when that ledger is down.
    pub(crate) fn with_binding<T>(
        &self,
        grant_outbox: &str,
        use_enrollment: impl FnOnce(&Enrollment) -> Option<T>,
    ) -> Option<T> {
        self.with_selection_binding(grant_outbox, |current, _| use_enrollment(current))
    }

    /// Reproduce the review revision and existing-option handle
    /// from the authenticated local selection and the same holder scope.
    pub(crate) fn with_review<T>(
        &self,
        grant_outbox: &str,
        revision: &str,
        use_review: impl FnOnce(&Enrollment, String, String) -> Option<T>,
    ) -> Option<T> {
        self.with_selection_binding(grant_outbox, |current, selected| {
            let epoch = current.scope.uid_validity.to_string();
            let review = self.review_revision(
                revision,
                Some((&current.enrollment_id, &current.scope.folder, &epoch)),
                selected,
            )?;
            let option = self.option_id(&review, &current.scope.folder, &epoch)?;
            use_review(current, review, option)
        })
    }

    fn with_selection_binding<T>(
        &self,
        grant_outbox: &str,
        use_enrollment: impl FnOnce(&Enrollment, Option<(&Policy, &selection::Selection)>) -> Option<T>,
    ) -> Option<T> {
        if !valid_enrollment(grant_outbox) || !message::valid_address(self.imap_user) {
            return None;
        }
        let (config, sessions) = self.directories()?;
        let legacy = || {
            self.legacy(&config)
                .filter(|e| e.enrollment_id == grant_outbox)
        };
        let Some(encoded) = config.read_bounded("outbox-policy.json", MAX_BYTES).ok()? else {
            if sessions.exists(SELECTION).ok()? {
                return None;
            }
            return use_enrollment(&legacy()?, None);
        };
        let policy: Policy = serde_json::from_slice(&encoded).ok()?;
        let key = policy.verify(self.reference_key)?;
        self.with_selection(&policy, &key, |selection, _| {
            // Staging a new policy does not change the legacy grant. A
            // selection or creation record would make that fallback unsafe.
            if policy.enrollment_id != grant_outbox {
                if selection.active.is_some() || selection.creation.is_some() {
                    return None;
                }
                return use_enrollment(&legacy()?, None);
            }
            let chosen = match &selection.active {
                Some(active) => self.managed(&policy, &key, active)?,
                None => self.legacy(&config)?,
            };
            if !selection.allows(&policy, &chosen.scope) {
                return None;
            }
            use_enrollment(&chosen, Some((&policy, selection)))
        })
    }

    fn scope(&self, folder: &str, validity: &str) -> Option<Scope> {
        let scope = Scope {
            owner_id: self.owner_id.to_owned(),
            connection_id: self.connection_id.to_owned(),
            mailbox_id: self.mailbox_id.to_owned(),
            folder: folder.to_owned(),
            uid_validity: epoch(validity)?,
        };
        scope.is_valid().then_some(scope)
    }

    fn legacy(&self, config: &PrivateDirectory) -> Option<Enrollment> {
        let saved: Qualification =
            serde_json::from_slice(&config.read_bounded("outbox.json", MAX_BYTES).ok()??).ok()?;
        if saved.version != 1
            || !valid_enrollment(&saved.enrollment_id)
            || !saved.folder.is_ascii()
            || matches!(
                saved.folder.to_ascii_lowercase().as_str(),
                "all"
                    | "all mail"
                    | "archive"
                    | "deleted items"
                    | "drafts"
                    | "flagged"
                    | "important"
                    | "inbox"
                    | "junk"
                    | "sent"
                    | "sent items"
                    | "sent mail"
                    | "spam"
                    | "trash"
            )
        {
            return None;
        }
        let scope = self.scope(&saved.folder, &saved.uid_validity)?;
        let key = derive(self.reference_key, &[], b"ponsonby/outbox/qualification/v1")?;
        let binding = binding(
            &key,
            (
                "ponsonby/outbox-connection/v1",
                [
                    self.owner_id,
                    self.connection_id,
                    self.mailbox_id,
                    &saved.folder,
                    &saved.uid_validity,
                ],
                self.imap_host,
                self.imap_port,
                self.imap_server_name,
                self.imap_user,
            ),
        )?;
        proof(
            &key,
            (
                "ponsonby/outbox-owner-qualification/v1",
                &binding,
                &saved.enrollment_id,
            ),
            &saved.proof,
        )?;
        let directory = self.session_dir.join("outbox");
        Some(Enrollment {
            scope,
            enrollment_id: saved.enrollment_id,
            directory,
            key,
            binding,
            provider_id: None,
            allow_legacy_session: true,
        })
    }

    fn managed(
        &self,
        policy: &Policy,
        policy_key: &[u8; 32],
        active: &selection::Active,
    ) -> Option<Enrollment> {
        let scope = self.scope(&active.path, &active.validity)?;
        let key = derive(
            policy_key,
            &parse_hex::<16>(&active.directory_id)?,
            b"ponsonby/outbox-selected-key/v1",
        )?;
        let binding = binding(
            &key,
            (
                "ponsonby/outbox-selected/v1",
                &policy.enrollment_id,
                &active.directory_id,
                self.owner_id,
                self.connection_id,
                self.mailbox_id,
                &active.path,
                &active.validity,
            ),
        )?;
        let directory = self.session_dir.join(SELECTION).join(&active.directory_id);
        Some(Enrollment {
            scope,
            enrollment_id: active.enrollment_id.clone(),
            directory,
            key,
            binding,
            provider_id: active.provider_id.clone(),
            allow_legacy_session: false,
        })
    }
}
