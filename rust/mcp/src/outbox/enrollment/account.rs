// SPDX-License-Identifier: AGPL-3.0-only

//! The configured account ceiling and private draft enrollment history.

mod creation;
mod destination;
mod upgrade;

use std::{
    fs::{self, DirBuilder, File},
    io::ErrorKind,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

use ring::digest::{SHA256, digest};

use super::{Enrollment, Exclusions, MAX_BYTES, Settings, binding, derive, message};
use crate::{
    account_folders::{AccountDraftChoice, AccountFolder, AccountMailPolicy, SEPARATE_DRAFTS},
    outbox::{Scope, ledger::Ledger},
    private_storage::PrivateDirectory,
};

const DIRECTORY: &str = "account-outboxes";
const POLICY: &str = "account-mail-policy.json";

impl Settings<'_> {
    pub(crate) fn account_policy(&self) -> Option<(AccountMailPolicy, String)> {
        let (config, _) = self.directories()?;
        if self.mailbox_owners {
            let revision = digest(&SHA256, b"ponsonby/mailbox-owner/mail/v1");
            return Some((
                AccountMailPolicy::for_mailbox_owner(),
                message::hex(revision.as_ref()),
            ));
        }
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
        let mut exclusions = if self.is_upgraded_owner(mailbox) {
            self.with_exclusions(None, Clone::clone)?
        } else {
            Exclusions::default()
        };
        for path in &policy.drafts.folders {
            exclusions.exclude_path(path);
        }
        if policy.drafts.create || !self.can_attempt_draft_creation(mailbox)? {
            exclusions.exclude_path(SEPARATE_DRAFTS);
        }
        let Some(history) = self.account_history(mailbox, false)? else {
            return expected.is_empty().then_some(exclusions);
        };
        // The sealed account record is the commit point. Staged folders left
        // behind by an interrupted approval confer no rights or exclusions.
        for name in expected {
            let folder = history.load_destination(self.uid, self.connection_id, name)?;
            exclusions.exclude_account_folder(&folder);
        }
        history.storage.verify().ok()?;
        Some(exclusions)
    }

    pub(crate) fn account_enrollment(
        &self,
        mailbox: &str,
        choice: &AccountDraftChoice,
    ) -> Option<Enrollment> {
        let history = self.account_history(mailbox, false)??;
        let enrollment = history.enrollment(&choice.folder, self.connection_id)?;
        let folder =
            history.load_destination(self.uid, self.connection_id, &enrollment.enrollment_id)?;
        if folder != choice.folder {
            return None;
        }
        self.resolve_account_destination(mailbox, &folder, enrollment)
    }

    pub(crate) fn prepare_account_enrollment(
        &self,
        mailbox: &str,
        choice: &AccountDraftChoice,
    ) -> Option<String> {
        let history = self.account_history(mailbox, true)??;
        let enrollment = history.enrollment(&choice.folder, self.connection_id)?;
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
            history.initialize_destination(&storage, &enrollment.enrollment_id, &choice.folder)?;
            if self
                .original_destination(mailbox, &choice.folder)?
                .is_none()
            {
                Ledger::initialize(self.uid, &staged).ok()?;
            }
            storage.verify().ok()?;
            history.storage.verify().ok()?;
            fs::rename(&staged.directory, &enrollment.directory).ok()?;
            File::open(&history.path).ok()?.sync_all().ok()?;
            File::open(parent).ok()?.sync_all().ok()?;
        }
        if history.load_destination(self.uid, self.connection_id, &enrollment.enrollment_id)?
            != choice.folder
        {
            return None;
        }
        let live = self.resolve_account_destination(mailbox, &choice.folder, enrollment.clone())?;
        Ledger::open(self.uid, &live).ok()?;
        history.storage.verify().ok()?;
        Some(enrollment.enrollment_id)
    }

    fn account_history(&self, mailbox: &str, create: bool) -> Option<Option<AccountHistory>> {
        if !crate::imap::mailbox_login(mailbox)
            || (!self.mailbox_owners && mailbox.eq_ignore_ascii_case(self.imap_user))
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
