// SPDX-License-Identifier: AGPL-3.0-only

//! The operator controls the DAV route, feature ceilings and receipt storage.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use serde::{Deserialize, Serialize, de::DeserializeOwned};

use super::{
    AccountSetup, CalendarPermissions, ExistingPolicy, Files, POLICY_NAME, PolicyValues, SetupStore,
};
use crate::{
    calendar_claim::setup,
    event_calendar::valid_zone,
    grant_snapshot::installed::require_separate_from_managed_key,
    http::{
        Settings,
        calendar::setup::{PolicyInput, Setup},
    },
    private_storage::{PrivateDirectory, Unavailable},
};

const POLICY_BYTES: usize = 4096;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Profile {
    version: u8,
    zone: String,
    availability: bool,
    details: bool,
    location: bool,
    write: bool,
    allow_creation: bool,
    task_read: bool,
    task_write: bool,
    task_delete: bool,
    dav_history_days: u32,
    store_id: Option<String>,
}

struct PolicyFile {
    file: PolicyInput,
    raw: String,
}

impl ExistingPolicy for PolicyFile {
    fn is_current(&self) -> bool {
        self.file.read(POLICY_BYTES).as_deref() == Some(&self.raw)
    }
}

struct FallbackPolicy {
    config: PrivateDirectory,
    original: Arc<dyn ExistingPolicy + Send + Sync>,
}

impl ExistingPolicy for FallbackPolicy {
    fn is_current(&self) -> bool {
        matches!(self.config.exists(POLICY_NAME), Ok(false)) && self.original.is_current()
    }
}

fn parse_object<T: DeserializeOwned>(raw: &[u8]) -> Result<T, Unavailable> {
    // Ignored receipt fields can otherwise skip UTF-8 validation.
    let text = std::str::from_utf8(raw).map_err(|_| Unavailable)?;
    let mut document = serde_json::Deserializer::from_str(text);
    let object = crate::named_fields(&mut document).map_err(|_| Unavailable)?;
    document.end().map_err(|_| Unavailable)?;
    Ok(object)
}

fn parse_profile(raw: &[u8]) -> Result<(Profile, CalendarPermissions), Unavailable> {
    let profile: Profile = parse_object(raw)?;
    let limits = CalendarPermissions {
        availability: profile.availability,
        details: profile.details,
        location: profile.location,
        write: profile.write,
        delete: profile.write,
        task_read: profile.task_read,
        task_categories: profile.task_read,
        task_write: profile.task_write,
        task_delete: profile.task_delete,
    };
    let needs_store = limits.write || limits.task_read || profile.allow_creation;
    if profile.version != 1
        || profile.dav_history_days != 0
        || !valid_zone(&profile.zone)
        || !limits.valid(true)
        || needs_store && profile.store_id.is_none()
        || profile.allow_creation && !(limits.write || limits.task_read)
    {
        return Err(Unavailable);
    }
    Ok((profile, limits))
}

fn from_file(path: &Path, uid: u32) -> Result<PolicyValues, Unavailable> {
    let file = PolicyInput::open(path, uid).ok_or(Unavailable)?;
    let raw = file.read(POLICY_BYTES).ok_or(Unavailable)?;
    let (profile, limits) = parse_profile(raw.as_bytes())?;
    Ok(PolicyValues {
        current: Arc::new(PolicyFile {
            file,
            raw: raw.clone(),
        }),
        revision: raw,
        zone: profile.zone,
        limits,
        allows_creation: profile.allow_creation,
        store_id: profile.store_id,
    })
}

struct CalendarDirectories {
    state_dir: PathBuf,
    anchor_dir: PathBuf,
    state: PrivateDirectory,
    anchor: PrivateDirectory,
}

fn storage(root: &Path, uid: u32) -> Result<CalendarDirectories, Unavailable> {
    let state_dir = root.join("task-state");
    let anchor_dir = root.join("task-anchor");
    let state = PrivateDirectory::open(&state_dir, uid)?;
    let anchor = PrivateDirectory::open(&anchor_dir, uid)?;
    state.require_separate(&anchor)?;
    require_separate_from_managed_key(root, uid, &[&state, &anchor]).map_err(|_| Unavailable)?;
    for name in ["config", "reader", "grants", "anchor", "sessions"] {
        let other = PrivateDirectory::open(&root.join(name), uid)?;
        state.require_separate(&other)?;
        anchor.require_separate(&other)?;
    }
    state.verify()?;
    anchor.verify()?;
    Ok(CalendarDirectories {
        state_dir,
        anchor_dir,
        state,
        anchor,
    })
}

fn files(root: &Path, uid: u32, store_id: String) -> Result<Files, Unavailable> {
    let CalendarDirectories {
        state_dir,
        anchor_dir,
        ..
    } = storage(root, uid)?;
    Ok(Files {
        state_dir,
        anchor_dir,
        store_id,
    })
}

/// Offline only. Create empty, separately mounted account calendar receipt
/// databases. The operator records the returned store ID in the policy.
pub fn initialize_account_calendar_storage(root: &Path, uid: u32) -> Option<String> {
    crate::grant_snapshot::verify_installed(root, uid).ok()?;
    let CalendarDirectories {
        state_dir,
        anchor_dir,
        state,
        anchor,
    } = storage(root, uid).ok()?;
    let store_id = setup::initialize(&state, &anchor).ok()?;
    let files = Files {
        state_dir,
        anchor_dir,
        store_id: store_id.clone(),
    };
    validate_storage(&files, uid).then_some(())?;
    crate::grant_snapshot::verify_installed(root, uid).ok()?;
    Some(store_id)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StorageReceipt {
    status: String,
    store_id: String,
}

/// Offline first installation only. Bind the private policy template to the
/// newly initialized stores before the installer publishes it.
pub fn prepare_account_calendar_policy(root: &Path, uid: u32, work: &Path) -> Option<Vec<u8>> {
    crate::grant_snapshot::verify_installed(root, uid).ok()?;
    let work = PrivateDirectory::open(work, uid).ok()?;
    let receipt = work
        .read_bounded("calendar-receipt.json", POLICY_BYTES)
        .ok()??;
    let receipt: StorageReceipt = parse_object(&receipt).ok()?;
    if receipt.status != "account-calendar-storage-initialized" {
        return None;
    }
    let template = work.read_bounded(POLICY_NAME, POLICY_BYTES).ok()??;
    let (mut profile, _) = parse_profile(&template).ok()?;
    if profile.store_id.as_deref() != Some("PENDING") {
        return None;
    }
    let stores = files(root, uid, receipt.store_id).ok()?;
    validate_storage(&stores, uid).then_some(())?;
    profile.store_id = Some(stores.store_id);
    serde_json::to_vec(&profile).ok()
}

fn validate_storage(files: &Files, uid: u32) -> bool {
    // Store identities are installation-wide. Account keys are needed only
    // for looking up the account's actual records.
    SetupStore::open(files.clone(), uid, &[0; 32], "@server")
        .is_some_and(|store| store.is_current())
}

impl AccountSetup {
    pub(in crate::http) fn installed(
        root: &Path,
        settings: &Settings,
        legacy: Option<&Setup>,
        mailbox_owners: bool,
    ) -> Result<Option<Self>, Unavailable> {
        let config_dir = root.join("config");
        let config = PrivateDirectory::open(&config_dir, settings.uid)?;
        let policy = if config.exists(POLICY_NAME)? {
            from_file(&config_dir.join(POLICY_NAME), settings.uid)?
        } else if let Some(mut policy) = legacy.and_then(Setup::account_policy) {
            policy.current = Arc::new(FallbackPolicy {
                config,
                original: policy.current,
            });
            policy
        } else {
            return Ok(None);
        };
        let origin = settings.browser.as_ref().ok_or(Unavailable)?.origin.clone();
        let legacy = match (mailbox_owners, legacy) {
            (true, Some(legacy)) => Some(legacy.legacy_calendar(settings).ok_or(Unavailable)?),
            (false, _) | (true, None) => None,
        };
        let store_id = policy
            .store_id
            .or_else(|| legacy.as_ref().map(|calendar| calendar.store_id.clone()));
        let mut setup = Self {
            uid: settings.uid,
            origin,
            roots: settings.imap.roots.clone(),
            policy: policy.current,
            revision: policy.revision,
            zone: policy.zone,
            limits: policy.limits,
            allows_creation: policy.allows_creation,
            mailbox_owners,
            storage: store_id
                .map(|id| {
                    let files = files(root, settings.uid, id)?;
                    SetupStore::open(files, settings.uid, &[0; 32], "@server").ok_or(Unavailable)
                })
                .transpose()?,
            legacy,
            claims: Mutex::default(),
        };
        if setup.mailbox_owners {
            setup.use_mailbox_permissions();
        }
        if !setup.installation_current() {
            return Err(Unavailable);
        }
        Ok(Some(setup))
    }

    pub(in crate::http) fn installation_current(&self) -> bool {
        self.policy.is_current() && self.storage.as_ref().is_none_or(SetupStore::is_current)
    }

    pub(in crate::http) fn same_installation(&self, prepared: &Self) -> bool {
        self.origin == prepared.origin
            && self.revision == prepared.revision
            && self.mailbox_owners == prepared.mailbox_owners
            && self.storage.as_ref().map(SetupStore::store_id)
                == prepared.storage.as_ref().map(SetupStore::store_id)
            && self.installation_current()
            && prepared.installation_current()
    }
}
