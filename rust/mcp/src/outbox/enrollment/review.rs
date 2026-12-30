// SPDX-License-Identifier: AGPL-3.0-only

//! Review existing destinations and commit a fresh binding.

use ring::rand::{SecureRandom, SystemRandom};
use std::{
    fs::{DirBuilder, File},
    num::NonZeroU32,
    os::unix::fs::DirBuilderExt,
};

use super::{
    Enrollment, Exclusions, MAX_BYTES, Policy, SELECTION, Settings, binding,
    exclusions::HISTORY_LIMIT,
    selection::{Active, Creation, Selection},
};
use crate::{outbox::ledger::Ledger, private_storage::PrivateDirectory};

pub(crate) fn new_identity() -> Option<String> {
    let mut bytes = [0; 16];
    SystemRandom::new().fill(&mut bytes).ok()?;
    Some(super::message::hex(&bytes))
}

pub(crate) struct Review {
    pub(crate) revision: String,
    pub(crate) previous: Option<Enrollment>,
    pub(crate) current_is_eligible: bool,
    pub(crate) managed: bool,
    pub(crate) paths: Vec<String>,
    creation_path: Option<String>,
    creation_epoch: Option<NonZeroU32>,
}

pub(crate) struct SelectionApproval<'a> {
    pub(crate) review_revision: &'a str,
    pub(crate) enrollment_id: &'a str,
    pub(crate) directory_id: &'a str,
    pub(crate) path: &'a str,
    pub(crate) uid_validity: &'a str,
    pub(crate) provider_id: Option<&'a str>,
}

impl Review {
    pub(crate) fn permits(&self, path: &str, validity: NonZeroU32, provider: Option<&str>) -> bool {
        if let Some(previous) = self
            .previous
            .as_ref()
            .filter(|old| old.scope.folder == path)
        {
            return self.current_is_eligible
                && previous.scope.uid_validity == validity
                && previous.provider_id.as_deref() == provider;
        }
        self.paths.iter().any(|allowed| allowed == path)
            && (self.creation_path.as_deref() != Some(path)
                || self.creation_epoch == Some(validity))
    }
}

impl Settings<'_> {
    /// A verified current enrollment and accounted history establish that an
    /// earlier selection retired. Ponsonby does not retain the old managed
    /// enrollment ID, so the history cannot authenticate an old grant hash.
    pub(crate) fn replacement_history(&self, grant: &str) -> Option<(bool, Option<String>)> {
        let (config, sessions) = self.directories()?;
        let encoded = config
            .read_bounded("outbox-policy.json", MAX_BYTES)
            .ok()??;
        let policy: Policy = serde_json::from_slice(&encoded).ok()?;
        let key = policy.verify(self.reference_key)?;
        if policy.enrollment_id != grant {
            return None;
        }
        self.with_selection(&policy, &key, |selection, db| {
            let enrollment = self.managed(&policy, &key, selection.active.as_ref()?)?;
            if !selection.allows(&policy, &enrollment.scope) {
                return None;
            }
            Ledger::open(self.uid, &enrollment).ok()?;
            let count = Exclusions::default().check_history(
                db,
                selection,
                &self.session_dir.join(SELECTION),
                self.uid,
            )?;
            let legacy = self.previous_legacy(&config, &sessions)?;
            Some((count > 1, legacy.map(|old| old.enrollment_id)))
        })
    }

    pub(crate) fn with_review_state<T>(
        &self,
        grant: &str,
        revision: &str,
        visit: impl FnOnce(&Review) -> Option<T>,
    ) -> Option<T> {
        let (config, sessions) = self.directories()?;
        let legacy = || {
            let previous = self
                .legacy(&config)
                .filter(|old| old.enrollment_id == grant)?;
            self.build_review(revision, Some(previous), None)
        };
        let Some(encoded) = config.read_bounded("outbox-policy.json", MAX_BYTES).ok()? else {
            if sessions.exists(SELECTION).ok()? {
                return None;
            }
            return visit(&legacy()?);
        };
        let policy: Policy = serde_json::from_slice(&encoded).ok()?;
        let key = policy.verify(self.reference_key)?;
        self.with_selection(&policy, &key, |selection, _| {
            if policy.enrollment_id != grant {
                if selection.active.is_some() || selection.creation.is_some() {
                    return None;
                }
                return visit(&legacy()?);
            }
            let previous = match &selection.active {
                Some(active) => Some(self.managed(&policy, &key, active)?),
                None => self.previous_legacy(&config, &sessions)?,
            };
            visit(&self.build_review(revision, previous, Some((&policy, selection)))?)
        })
    }

    fn build_review(
        &self,
        revision: &str,
        previous: Option<Enrollment>,
        selected: Option<(&Policy, &Selection)>,
    ) -> Option<Review> {
        let previous_identity = previous.as_ref().map(|current| {
            (
                &current.enrollment_id,
                &current.scope.folder,
                current.scope.uid_validity.to_string(),
            )
        });
        let revision = self.review_revision(
            revision,
            previous_identity
                .as_ref()
                .map(|(id, path, epoch)| (id.as_str(), path.as_str(), epoch.as_str())),
            selected,
        )?;
        let current_is_eligible = previous.as_ref().is_some_and(|old| {
            selected.is_none_or(|(policy, state)| state.allows(policy, &old.scope))
                && Ledger::open(self.uid, old).is_ok()
        });
        let (mut paths, creation_path, creation_epoch) = match selected {
            Some((policy, state)) => {
                let mut paths = policy.folders.clone();
                let mut created_path = None;
                let mut created_epoch = None;
                if let Some(path) = &policy.create_folder {
                    match state.creation {
                        Some(Creation::Claimed) => paths.retain(|item| item != path),
                        Some(Creation::Verified(validity)) if !paths.contains(path) => {
                            paths.push(path.clone());
                            created_path = Some(path.clone());
                            created_epoch = Some(validity);
                        }
                        _ => {}
                    }
                }
                (paths, created_path, created_epoch)
            }
            None => (
                previous
                    .iter()
                    .map(|old| old.scope.folder.clone())
                    .collect(),
                None,
                None,
            ),
        };
        if !current_is_eligible && let Some(old) = &previous {
            paths.retain(|path| path != &old.scope.folder);
        }
        Some(Review {
            revision,
            previous,
            current_is_eligible,
            managed: selected.is_some(),
            paths,
            creation_path,
            creation_epoch,
        })
    }

    pub(super) fn review_revision(
        &self,
        revision: &str,
        previous: Option<(&str, &str, &str)>,
        selected: Option<(&Policy, &Selection)>,
    ) -> Option<String> {
        let previous = binding(
            self.reference_key,
            (
                "ponsonby/outbox-selection-binding/v1",
                revision,
                selected.map(|(policy, _)| &policy.proof),
                previous.map(|(enrollment, _, _)| enrollment),
                previous.map(|(_, path, _)| path),
                previous.map(|(_, _, epoch)| epoch),
            ),
        )?;
        let creation = selected.map(|(_, selection)| match selection.creation {
            None => serde_json::json!({"status": "none"}),
            Some(Creation::Claimed) => serde_json::json!({"status": "claimed"}),
            Some(Creation::Verified(validity)) => {
                serde_json::json!({"status": "verified", "uidValidity": validity.to_string()})
            }
        });
        binding(
            self.reference_key,
            ("ponsonby/outbox-selection-review/v1", previous, creation),
        )
    }

    pub(crate) fn option_id(&self, review: &str, path: &str, epoch: &str) -> Option<String> {
        binding(
            self.reference_key,
            (
                "ponsonby/outbox-folder-option/v1",
                review,
                "existing",
                path,
                epoch,
            ),
        )
    }

    pub(super) fn previous_legacy(
        &self,
        config: &PrivateDirectory,
        sessions: &PrivateDirectory,
    ) -> Option<Option<Enrollment>> {
        if !config.exists("outbox.json").ok()? && !sessions.exists("outbox").ok()? {
            return Some(None);
        }
        let enrollment = self.legacy(config)?;
        PrivateDirectory::open(&enrollment.directory, self.uid).ok()?;
        Some(Some(enrollment))
    }

    pub(crate) fn activate(
        &self,
        operator: &str,
        revision: &str,
        approved: SelectionApproval<'_>,
        is_current: impl Fn() -> bool,
    ) -> Option<()> {
        let (config, sessions) = self.directories()?;
        let encoded = config
            .read_bounded("outbox-policy.json", MAX_BYTES)
            .ok()??;
        let policy: Policy = serde_json::from_slice(&encoded).ok()?;
        let key = policy.verify(self.reference_key)?;
        if policy.enrollment_id != operator || !is_current() {
            return None;
        }
        self.change_selection(&policy, &key, |selection, tx| {
            let previous = match &selection.active {
                Some(active) => Some(self.managed(&policy, &key, active)?),
                None => self.previous_legacy(&config, &sessions)?,
            };
            let review = self.build_review(revision, previous, Some((&policy, selection)))?;
            let active = Active {
                directory_id: approved.directory_id.to_owned(),
                enrollment_id: approved.enrollment_id.to_owned(),
                path: approved.path.to_owned(),
                validity: approved.uid_validity.to_owned(),
                provider_id: approved.provider_id.map(str::to_owned),
            };
            let selected = self.managed(&policy, &key, &active)?;
            if review.revision != approved.review_revision
                || review
                    .previous
                    .as_ref()
                    .is_some_and(|old| old.scope.folder == approved.path)
                || !review.permits(
                    approved.path,
                    selected.scope.uid_validity,
                    approved.provider_id,
                )
                || !is_current()
            {
                return None;
            }
            let dir = self.session_dir.join(SELECTION);
            let storage = PrivateDirectory::open(&dir, self.uid).ok()?;
            if Exclusions::default().check_history(tx, selection, &dir, self.uid)? >= HISTORY_LIMIT
            {
                return None;
            }
            DirBuilder::new()
                .mode(0o700)
                .create(&selected.directory)
                .ok()?;
            File::open(&dir).ok()?.sync_all().ok()?;
            Ledger::initialize(self.uid, &selected).ok()?;
            storage.verify().ok()?;
            if !is_current()
                || config
                    .read_bounded("outbox-policy.json", MAX_BYTES)
                    .ok()??
                    != encoded
            {
                return None;
            }
            active.record(tx)?;
            Some(())
        })
    }
}
