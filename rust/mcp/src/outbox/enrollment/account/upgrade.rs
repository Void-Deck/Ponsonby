// SPDX-License-Identifier: AGPL-3.0-only

//! Keep each authenticated destination bound to its original operation ledger.
//! An account history entry stores the identity. It never copies a grant.

use super::super::{Policy, SELECTION};
use super::{AccountFolder, Enrollment, MAX_BYTES, Settings};

impl Settings<'_> {
    pub(super) fn is_upgraded_owner(&self, mailbox: &str) -> bool {
        self.mailbox_owners && mailbox.eq_ignore_ascii_case(self.imap_user)
    }

    fn original_enrollment(&self, mailbox: &str) -> Option<Option<Enrollment>> {
        if !self.is_upgraded_owner(mailbox) {
            return Some(None);
        }
        let (config, sessions) = self.directories()?;
        let Some(encoded) = config.read_bounded("outbox-policy.json", MAX_BYTES).ok()? else {
            if sessions.exists(SELECTION).ok()? {
                return None;
            }
            return self.previous_legacy(&config, &sessions);
        };
        let policy: Policy = serde_json::from_slice(&encoded).ok()?;
        let key = policy.verify(self.reference_key)?;
        self.with_selection(&policy, &key, |selection, _| {
            let Some(active) = &selection.active else {
                return self.previous_legacy(&config, &sessions);
            };
            let original = self.managed(&policy, &key, active)?;
            selection
                .allows(&policy, &original.scope)
                .then_some(Some(original))
        })
    }

    pub(super) fn original_destination(
        &self,
        mailbox: &str,
        folder: &AccountFolder,
    ) -> Option<Option<Enrollment>> {
        let Some(original) = self.original_enrollment(mailbox)? else {
            return Some(None);
        };
        if original.scope.folder != folder.path {
            return Some(None);
        }
        (original.scope.uid_validity == folder.uid_validity
            && original.provider_id == folder.provider_id)
            .then_some(Some(original))
    }

    pub(super) fn resolve_account_destination(
        &self,
        mailbox: &str,
        folder: &AccountFolder,
        account: Enrollment,
    ) -> Option<Enrollment> {
        Some(
            self.original_destination(mailbox, folder)?
                .unwrap_or(account),
        )
    }

    pub(crate) fn saved_draft_destinations(
        &self,
        mailbox: &str,
        expected: &[String],
    ) -> Option<Vec<AccountFolder>> {
        let mut folders = Vec::new();
        if let Some(original) = self.original_enrollment(mailbox)? {
            folders.push(AccountFolder {
                path: original.scope.folder,
                uid_validity: original.scope.uid_validity,
                provider_id: original.provider_id,
            });
        }
        if !expected.is_empty() {
            let history = self.account_history(mailbox, false)??;
            for id in expected.iter().rev() {
                let folder = history.load_destination(self.uid, self.connection_id, id)?;
                if !folders.contains(&folder) {
                    folders.push(folder);
                }
            }
        }
        Some(folders)
    }
}
