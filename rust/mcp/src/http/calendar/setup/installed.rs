// SPDX-License-Identifier: AGPL-3.0-only

//! Read a stopped picker and its enrolled claim storage in place.
//! Paths in the stock profile attest the mounts but never select them.

use std::{ffi::OsStr, path::Path};

use serde::Deserialize;

use super::{Enrollment, PolicyInput, Profile, Settings, Setup};
use crate::{
    http::Settings as Reader,
    private_storage::{PrivateDirectory, Unavailable},
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StockProfile {
    version: u8,
    mailbox: String,
    #[serde(deserialize_with = "crate::named_fields")]
    claim_storage: ClaimStorage,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ClaimStorage {
    state_dir: String,
    anchor_dir: String,
    store_id: String,
}

pub(super) struct StockPolicy {
    file: PolicyInput,
    raw: String,
}

impl StockPolicy {
    pub(super) fn is_current(&self) -> bool {
        self.file.read(4096).as_deref() == Some(&self.raw)
    }
}

fn present(path: &Path) -> Result<bool, Unavailable> {
    match path.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(Unavailable),
    }
}

impl Setup {
    pub(in crate::http) fn installed(
        root: &Path,
        config: &Reader,
    ) -> Result<Option<Self>, Unavailable> {
        let policy_path = root.join("config/calendar.json");
        let stock_path = root.join("config/stock-tasks.json");
        let state_dir = root.join("task-state");
        let anchor_dir = root.join("task-anchor");
        match [
            present(&policy_path)?,
            present(&stock_path)?,
            present(&state_dir)?,
            present(&anchor_dir)?,
        ] {
            [false, false, false, false] => return Ok(None),
            // A migrated installation may provision only additional account
            // calendars. Their policy never enrolls the original holder.
            [false, false, true, true]
                if present(&root.join("config").join(super::super::account::POLICY_NAME))? =>
            {
                return Ok(None);
            }
            [true, true, true, true] => {}
            _ => return Err(Unavailable),
        }
        let targets = crate::session_ledger::SessionLedger::open(
            &config.session_dir,
            config.uid,
            &config.session_binding,
            &config.mailbox,
        )
        .and_then(|ledger| ledger.combined_calendar_targets(&config.mail_key))
        .map_err(|_| Unavailable)?;

        let state = PrivateDirectory::open(&state_dir, config.uid)?;
        let anchor = PrivateDirectory::open(&anchor_dir, config.uid)?;
        state.require_separate(&anchor)?;
        for name in ["config", "reader", "key", "grants", "anchor", "sessions"] {
            let other = PrivateDirectory::open(&root.join(name), config.uid)?;
            state.require_separate(&other)?;
            anchor.require_separate(&other)?;
        }

        let file = PolicyInput::open(&stock_path, config.uid).ok_or(Unavailable)?;
        let raw = file.read(4096).ok_or(Unavailable)?;
        let mut document = serde_json::Deserializer::from_str(&raw);
        let stock: StockProfile = crate::named_fields(&mut document).map_err(|_| Unavailable)?;
        document.end().map_err(|_| Unavailable)?;
        let storage = stock.claim_storage;
        if stock.version != 1
            || stock.mailbox != config.mailbox
            || OsStr::new(&storage.state_dir) != state_dir.as_os_str()
            || OsStr::new(&storage.anchor_dir) != anchor_dir.as_os_str()
        {
            return Err(Unavailable);
        }

        let calendar = PolicyInput::open(&policy_path, config.uid).ok_or(Unavailable)?;
        let saved = calendar.read(4096).ok_or(Unavailable)?;
        let policy = Profile::parse(&saved).ok_or(Unavailable)?.policy;
        let browser = config.browser.as_ref().ok_or(Unavailable)?;
        let combined = policy.allow_creation == Some(true) && policy.write;
        let enrollment = Enrollment {
            setup: Some(Settings {
                state_dir,
                anchor_dir,
                store_id: storage.store_id,
                policy_path,
                password_path: root.join("reader/imap-password"),
            }),
            creation: None,
            picker: true,
            origin: browser.origin.clone(),
            port: 1443,
            roots: config.imap.roots.clone(),
            password: config.imap.password.clone(),
            enrollment: String::new(),
            collection: String::new(),
            zone: policy.zone,
            unrestricted_history: policy.dav_history_days == 0,
            availability: policy.availability,
            details: policy.details,
            location: policy.location,
            write: policy.write,
            // Only an anchored creation may offer these independent choices.
            // Holder consent and current DAV rights still narrow each one.
            task_read: combined,
            task_write: combined,
            task_delete: combined,
        };
        let setup = Self::open_with_stock(enrollment, config, Some(StockPolicy { file, raw }))
            .ok_or(Unavailable)?;
        // Ponsonby chose the native calendar address independently of
        // the claim UID. Check the current and pending holder records against
        // the original confirmed intent without contacting the provider.
        if setup.confirmed().is_none()
            && let Some((files, _, operation)) = setup.current_operation()
            && let Some(super::AttemptState::Confirmed(record)) = files.status(&operation)
            && let Some(child) = targets
                .iter()
                .flatten()
                .find(|child| files.matches(&record, child))
        {
            setup
                .bind_confirmed(config, files, &record, child)
                .ok_or(Unavailable)?;
        }
        if setup.policy.as_ref().ok_or(Unavailable)?.operator.raw != saved
            || !setup.installation_current()
        {
            return Err(Unavailable);
        }
        state.verify()?;
        anchor.verify()?;
        Ok(Some(setup))
    }

    pub(in crate::http) fn installation_current(&self) -> bool {
        self.existing_is_current() && self.files.as_ref().is_some_and(|files| files.is_current())
    }
}
