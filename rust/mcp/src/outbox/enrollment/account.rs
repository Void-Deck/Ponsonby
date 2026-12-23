// SPDX-License-Identifier: AGPL-3.0-only

//! The configured account ceiling and private draft enrollment history.

use std::{
    fs::{self, DirBuilder, File},
    io::ErrorKind,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

use ring::digest::{SHA256, digest};

use super::{Enrollment, Exclusions, MAX_BYTES, Settings, binding, derive, message};
use crate::{
    account_folders::{AccountDraftChoice, AccountFolder, AccountMailPolicy},
    outbox::{Scope, ledger::Ledger},
    private_storage::PrivateDirectory,
};

const DIRECTORY: &str = "account-outboxes";
const RECORD: &str = "folder.json";
const POLICY: &str = "account-mail-policy.json";

impl Settings<'_> {
    pub(crate) fn account_policy(&self) -> Option<(AccountMailPolicy, String)> {
        let (config, _) = self.directories()?;
        let bytes = config.read_bounded(POLICY, MAX_BYTES).ok()??;
        let policy: AccountMailPolicy = serde_json::from_slice(&bytes).ok()?;
        policy
            .is_valid()
            .then(|| (policy, message::hex(digest(&SHA256, &bytes).as_ref())))
    }

    pub(crate) fn account_exclusions(
        &self,
        mailbox: &str,
        policy: &AccountMailPolicy,
        expected: &[String],
    ) -> Option<Exclusions> {
        let mut exclusions = Exclusions::default();
        for path in &policy.drafts.folders {
            exclusions.exclude_path(path);
        }
        let Some(history) = self.account_history(mailbox, false)? else {
            return expected.is_empty().then_some(exclusions);
        };
        let mut pending: std::collections::BTreeSet<_> = expected.iter().collect();
        for (index, entry) in fs::read_dir(&history.path).ok()?.enumerate() {
            if index >= super::exclusions::HISTORY_LIMIT {
                return None;
            }
            let entry = entry.ok()?;
            let name = entry.file_name().into_string().ok()?;
            let storage = PrivateDirectory::open(&entry.path(), self.uid).ok()?;
            let saved = storage.read_bounded(RECORD, 4096).ok()??;
            let folder: AccountFolder = serde_json::from_slice(&saved).ok()?;
            if history
                .enrollment(&folder, self.connection_id)?
                .enrollment_id
                != name
            {
                return None;
            }
            pending.remove(&name);
            exclusions.exclude_account_folder(&folder);
        }
        history.storage.verify().ok()?;
        pending.is_empty().then_some(exclusions)
    }

    pub(crate) fn account_enrollment(
        &self,
        mailbox: &str,
        choice: &AccountDraftChoice,
    ) -> Option<Enrollment> {
        let history = self.account_history(mailbox, false)??;
        let enrollment = history.enrollment(&choice.folder, self.connection_id)?;
        let storage = PrivateDirectory::open(&enrollment.directory, self.uid).ok()?;
        let record = storage.read_bounded(RECORD, 4096).ok()??;
        (record == serde_json::to_vec(&choice.folder).ok()?).then_some(enrollment)
    }

    pub(crate) fn prepare_account_enrollment(
        &self,
        mailbox: &str,
        choice: &AccountDraftChoice,
    ) -> Option<String> {
        let history = self.account_history(mailbox, true)??;
        let enrollment = history.enrollment(&choice.folder, self.connection_id)?;
        let record = serde_json::to_vec(&choice.folder).ok()?;
        let exists = history.storage.exists(&enrollment.enrollment_id).ok()?;
        if !exists {
            let existing = fs::read_dir(&history.path)
                .ok()?
                .take(super::exclusions::HISTORY_LIMIT)
                .count();
            if existing >= super::exclusions::HISTORY_LIMIT {
                return None;
            }
            // Build outside the live inventory. A stopped writer leaves only an
            // unreferenced staging directory, never a half-enrolled draft folder.
            let parent = history.path.parent()?;
            let mut staged = enrollment.clone();
            let suffix = message::hex(&crate::inbox_listing::random_nonce()?);
            staged.directory = parent.join(format!(".pending-{suffix}"));
            if !make_private(&staged.directory)? {
                return None;
            }
            let storage = PrivateDirectory::open(&staged.directory, self.uid).ok()?;
            storage.initialize_slot(RECORD, &record).ok()?;
            Ledger::initialize(self.uid, &staged).ok()?;
            storage.verify().ok()?;
            history.storage.verify().ok()?;
            fs::rename(&staged.directory, &enrollment.directory).ok()?;
            File::open(&history.path).ok()?.sync_all().ok()?;
            File::open(parent).ok()?.sync_all().ok()?;
        }
        let storage = PrivateDirectory::open(&enrollment.directory, self.uid).ok()?;
        if storage.read_bounded(RECORD, 4096).ok()?? != record {
            return None;
        }
        Ledger::open(self.uid, &enrollment).ok()?;
        history.storage.verify().ok()?;
        Some(enrollment.enrollment_id)
    }

    fn account_history(&self, mailbox: &str, create: bool) -> Option<Option<AccountHistory>> {
        if !crate::imap::mailbox_login(mailbox)
            || mailbox.eq_ignore_ascii_case(self.imap_user)
            || mailbox.bytes().any(|c| c.is_ascii_uppercase())
        {
            return None;
        }
        let (_, sessions) = self.directories()?;
        let root = self.session_dir.join(DIRECTORY);
        if create || sessions.exists(DIRECTORY).ok()? {
            if create {
                make_private(&root)?;
            }
            let root_storage = PrivateDirectory::open(&root, self.uid).ok()?;
            let owner = binding(
                self.reference_key,
                (
                    "ponsonby/account-outbox-owner/v1",
                    self.connection_id,
                    self.imap_host,
                    self.imap_port,
                    self.imap_server_name,
                    mailbox,
                ),
            )?;
            let path = root.join(&owner);
            if create || root_storage.exists(&owner).ok()? {
                if create {
                    make_private(&path)?;
                }
                let storage = PrivateDirectory::open(&path, self.uid).ok()?;
                let key = derive(
                    self.reference_key,
                    owner.as_bytes(),
                    b"ponsonby/account-outbox/v1",
                )?;
                root_storage.verify().ok()?;
                return Some(Some(AccountHistory {
                    owner,
                    path,
                    storage,
                    key,
                }));
            }
        }
        Some(None)
    }
}

struct AccountHistory {
    owner: String,
    path: PathBuf,
    storage: PrivateDirectory,
    key: [u8; 32],
}

impl AccountHistory {
    fn enrollment(&self, folder: &AccountFolder, connection: &str) -> Option<Enrollment> {
        let scope = Scope {
            owner_id: self.owner.clone(),
            connection_id: connection.to_owned(),
            mailbox_id: self.owner.clone(),
            folder: folder.path.clone(),
            uid_validity: folder.uid_validity,
        };
        if !scope.is_valid() {
            return None;
        }
        let binding = binding(&self.key, ("ponsonby/account-outbox-folder/v1", folder))?;
        let key = derive(
            &self.key,
            binding.as_bytes(),
            b"ponsonby/account-outbox-ledger/v1",
        )?;
        let enrollment_id = binding.get(..32)?.to_owned();
        let directory = self.path.join(&enrollment_id);
        Some(Enrollment {
            scope,
            directory,
            key,
            binding,
            enrollment_id,
            provider_id: folder.provider_id.clone(),
            allow_legacy_session: false,
        })
    }
}

/// Return true only when this call created a new private leaf.
fn make_private(path: &Path) -> Option<bool> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {
            File::open(path.parent()?).ok()?.sync_all().ok()?;
            Some(true)
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Some(false),
        Err(_) => None,
    }
}
