// SPDX-License-Identifier: AGPL-3.0-only

//! Reserve one CREATE per account. The fixed destination has a single lifetime.
//! An empty reservation or a lost response requires operator reconciliation.

use super::{AccountFolder, AccountHistory, PrivateDirectory, Settings, binding, make_private};
use crate::account_folders::{DraftCreation, SEPARATE_DRAFTS};

const DIRECTORY: &str = ".draft-creation";
const RECORD: &str = "receipt";

impl Settings<'_> {
    pub(crate) fn can_attempt_draft_creation(&self, mailbox: &str) -> Option<bool> {
        match self.account_history(mailbox, false)? {
            None => Some(true),
            Some(history) => history.storage.exists(DIRECTORY).ok().map(|exists| !exists),
        }
    }

    /// The account key already binds the connection, provider and holder.
    /// Never persist a raw browser proof, mailbox name or provider identity.
    pub(crate) fn claim_draft_creation(
        &self,
        mailbox: &str,
        review_hash: &str,
        policy: &str,
        requested: DraftCreation,
    ) -> Option<String> {
        let history = self.account_history(mailbox, true)??;
        let claim = binding(
            &history.key,
            (
                "ponsonby/draft-creation/claim/v1",
                SEPARATE_DRAFTS,
                review_hash,
                policy,
                requested,
            ),
        )?;
        let path = history.path.join(DIRECTORY);
        if !make_private(&path)? {
            return None;
        }
        let storage = PrivateDirectory::open(&path, self.uid).ok()?;
        storage.initialize_slot(RECORD, claim.as_bytes()).ok()?;
        history.storage.verify().ok()?;
        Some(claim)
    }

    pub(crate) fn confirm_draft_creation(
        &self,
        mailbox: &str,
        claim: &str,
        folder: &AccountFolder,
    ) -> Option<()> {
        let history = self.account_history(mailbox, false)??;
        let receipt = history.creation_receipt(folder)?;
        let storage = PrivateDirectory::open(&history.path.join(DIRECTORY), self.uid).ok()?;
        let _guard = storage
            .lock_records_for(crate::private_storage::LOCK_WAIT)
            .ok()?;
        storage
            .replace_config(RECORD, ".confirming", claim.as_bytes(), receipt.as_bytes())
            .ok()?;
        history.storage.verify().ok()
    }

    pub(crate) fn confirms_draft_creation(&self, mailbox: &str, folder: &AccountFolder) -> bool {
        let check = || {
            let history = self.account_history(mailbox, false)??;
            let receipt = history.creation_receipt(folder)?;
            let storage = PrivateDirectory::open(&history.path.join(DIRECTORY), self.uid).ok()?;
            let bytes = storage.read_bounded(RECORD, receipt.len()).ok()??;
            history.storage.verify().ok()?;
            (bytes == receipt.as_bytes()).then_some(())
        };
        check().is_some()
    }
}

impl AccountHistory {
    fn creation_receipt(&self, folder: &AccountFolder) -> Option<String> {
        if folder.path != SEPARATE_DRAFTS {
            return None;
        }
        binding(&self.key, ("ponsonby/draft-creation/verified/v1", folder))
    }
}
