// SPDX-License-Identifier: AGPL-3.0-only

//! Reconcile the legacy destination and every managed selection before
//! exposing private-folder search. A draft grant is never required to exclude it.

use super::{
    MAX_BYTES, Policy, SELECTION, Settings, epoch,
    selection::{Creation, Selection},
    valid_enrollment,
};
use crate::{private_storage::PrivateDirectory, universal_search::Folder};
use rusqlite::Connection;
use std::{collections::HashSet, fs, num::NonZeroU32, path::Path};
use unicode_normalization::UnicodeNormalization;

// Keep per-operation storage work finite even for a damaged ledger.
pub(super) const HISTORY_LIMIT: usize = 4096;

#[derive(Clone, Default)]
pub(crate) struct Exclusions {
    paths: HashSet<String>,
    epochs: HashSet<NonZeroU32>,
    providers: HashSet<String>,
}

fn normalized(path: &str) -> String {
    path.nfc().collect::<String>().to_lowercase()
}

impl Exclusions {
    pub(crate) fn contains(&self, folder: Folder<'_>, provider: Option<&str>) -> bool {
        self.paths.contains(&normalized(folder.path()))
            || folder.epoch().is_none_or(|id| self.epochs.contains(&id))
            || provider.is_some_and(|id| self.providers.contains(id))
    }

    pub(super) fn exclude_path(&mut self, path: &str) {
        self.paths.insert(normalized(path));
    }

    pub(super) fn exclude_account_folder(
        &mut self,
        folder: &crate::account_folders::AccountFolder,
    ) {
        self.exclude_path(&folder.path);
        self.epochs.insert(folder.uid_validity);
        if let Some(id) = &folder.provider_id {
            self.providers.insert(id.clone());
        }
    }

    fn reconcile(&mut self, db: &Connection, selection: &Selection) -> Option<HashSet<String>> {
        match selection.creation {
            Some(Creation::Claimed) => return None,
            Some(Creation::Verified(validity)) => {
                self.epochs.insert(validity);
            }
            None => {}
        }
        let mut expected = HashSet::new();
        let history: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='draft_history')",
            [], |row| row.get(0),
        ).ok()?;
        if let Some(active) = &selection.active {
            self.paths.insert(normalized(&active.path));
            self.epochs.insert(epoch(&active.validity)?);
            if !history {
                expected.insert(active.directory_id.clone());
            }
        }
        if history {
            let mut statement = db
                .prepare(
                    "SELECT CASE WHEN length(CAST(directory_id AS BLOB)) = 32 THEN directory_id END,
                            CASE WHEN length(CAST(uid_validity AS BLOB)) BETWEEN 1 AND 10 THEN uid_validity END,
                            CASE WHEN provider_id IS NULL OR length(CAST(provider_id AS BLOB)) BETWEEN 1 AND 255
                                 THEN provider_id ELSE x'' END
                       FROM draft_history LIMIT ?1",
                )
                .ok()?;
            let mut rows = statement
                .query([i64::try_from(HISTORY_LIMIT).ok()? + 1])
                .ok()?;
            while let Some(row) = rows.next().ok()? {
                let directory: String = row.get(0).ok()?;
                let validity: String = row.get(1).ok()?;
                let provider: Option<String> = row.get(2).ok()?;
                if expected.len() >= HISTORY_LIMIT
                    || !valid_enrollment(&directory)
                    || !expected.insert(directory)
                {
                    return None;
                }
                self.epochs.insert(epoch(&validity)?);
                if let Some(id) = provider {
                    self.providers.insert(id);
                }
            }
        }
        Some(expected)
    }

    pub(super) fn check_history(
        &mut self,
        db: &Connection,
        selection: &Selection,
        directory: &Path,
        uid: u32,
    ) -> Option<usize> {
        let mut expected = self.reconcile(db, selection)?;
        let count = expected.len();
        for entry in fs::read_dir(directory).ok()? {
            let entry = entry.ok()?;
            let name = entry.file_name().into_string().ok()?;
            if matches!(
                name.as_str(),
                "selection.sqlite" | "selection.sqlite-journal"
            ) {
                continue;
            }
            if !expected.remove(&name) || !entry.file_type().ok()?.is_dir() {
                return None;
            }
            PrivateDirectory::open(&entry.path(), uid).ok()?;
        }
        expected.is_empty().then_some(count)
    }
}

impl Settings<'_> {
    /// Hold the authenticated selection transaction through synchronous
    /// handoff. If evidence is missing, do not invoke the caller at all.
    pub(crate) fn with_exclusions<T>(
        &self,
        enrollment: Option<&str>,
        provide: impl FnOnce(&Exclusions) -> T,
    ) -> Option<T> {
        let (config, sessions) = self.directories()?;
        let mut excluded = Exclusions::default();
        let mut outstanding = enrollment;
        if config.exists("outbox.json").ok()? || sessions.exists("outbox").ok()? {
            let legacy = self.legacy(&config)?;
            PrivateDirectory::open(&legacy.directory, self.uid).ok()?;
            excluded.paths.insert(normalized(&legacy.scope.folder));
            excluded.epochs.insert(legacy.scope.uid_validity);
            if outstanding == Some(&legacy.enrollment_id) {
                outstanding = None;
            }
        }
        let Some(bytes) = config.read_bounded("outbox-policy.json", MAX_BYTES).ok()? else {
            if outstanding.is_some() || sessions.exists(SELECTION).ok()? {
                return None;
            }
            return Some(provide(&excluded));
        };
        let policy: Policy = serde_json::from_slice(&bytes).ok()?;
        let key = policy.verify(self.reference_key)?;
        if outstanding.is_some_and(|id| id != policy.enrollment_id) {
            return None;
        }
        excluded.paths.extend(
            policy
                .folders
                .iter()
                .chain(&policy.create_folder)
                .map(|p| normalized(p)),
        );
        self.with_selection(&policy, &key, |selection, db| {
            excluded.check_history(db, selection, &self.session_dir.join(SELECTION), self.uid)?;
            Some(provide(&excluded))
        })
    }
}
