// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
};

use crate::private_storage::{Identity, PrivateDirectory, Unavailable, read_external_config};

use super::{
    GrantUnavailable, KeySelection, configured_key, load, load_with_key, read_config, validate_root,
};

pub const EXTERNAL_INSTALLATION_KEY_FILE: &str = "/run/secrets/ponsonby-installation-key";
const KEY_FILE: &str = "grant.key";
const KEY_BYTES: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum InstallationKeyStorage {
    Managed,
    External,
}

impl InstallationKeyStorage {
    pub(super) fn from_profile(root: &Path, file: &str) -> Option<Self> {
        if file == EXTERNAL_INSTALLATION_KEY_FILE {
            Some(Self::External)
        } else if OsStr::new(file) == Self::Managed.path(root).as_os_str() {
            Some(Self::Managed)
        } else {
            None
        }
    }

    pub(super) fn path(self, root: &Path) -> PathBuf {
        match self {
            Self::Managed => root.join("key").join(KEY_FILE),
            Self::External => PathBuf::from(EXTERNAL_INSTALLATION_KEY_FILE),
        }
    }
}

/// Keep the identity as well as the bytes so replacing a live source causes refusal.
#[derive(PartialEq, Eq)]
pub struct ExternalInstallationKey {
    identity: Identity,
    bytes: [u8; KEY_BYTES],
}

impl ExternalInstallationKey {
    pub fn read(uid: u32) -> Result<Self, GrantUnavailable> {
        Ok(Self::read_file(
            Path::new(EXTERNAL_INSTALLATION_KEY_FILE),
            uid,
        )?)
    }

    pub fn bytes(&self) -> &[u8; KEY_BYTES] {
        &self.bytes
    }

    fn read_file(file: &Path, uid: u32) -> Result<Self, Unavailable> {
        let (identity, bytes) = read_external_config(file, uid, KEY_BYTES)?;
        let bytes = bytes.try_into().map_err(|_| Unavailable)?;
        Ok(Self { identity, bytes })
    }
}

pub(super) enum KeySource<'a> {
    Managed(PrivateDirectory),
    External {
        file: &'a Path,
        managed: Option<PrivateDirectory>,
        uid: u32,
    },
}

impl KeySource<'_> {
    pub(super) fn read(&self) -> Result<([u8; KEY_BYTES], Option<Identity>), Unavailable> {
        match self {
            Self::Managed(directory) => {
                let bytes = directory
                    .read_bounded(KEY_FILE, KEY_BYTES)?
                    .ok_or(Unavailable)?;
                Ok((bytes.try_into().map_err(|_| Unavailable)?, None))
            }
            Self::External { file, managed, uid } => {
                let key = ExternalInstallationKey::read_file(file, *uid)?;
                if let Some(managed) = managed {
                    managed.require_distinct_file(KEY_FILE, &key.identity)?;
                }
                Ok((key.bytes, Some(key.identity)))
            }
        }
    }

    pub(super) fn managed_directory(&self) -> Option<&PrivateDirectory> {
        match self {
            Self::Managed(directory) => Some(directory),
            Self::External { managed, .. } => managed.as_ref(),
        }
    }
}

/// Switch a stopped installation to a different storage location for its current key.
/// Authenticate the target before changing the profile. Leave the stores and both key files alone.
pub fn set_installation_key_storage(
    root: &Path,
    uid: u32,
    storage: InstallationKeyStorage,
) -> Result<(), GrantUnavailable> {
    validate_root(root, uid)?;
    let config = PrivateDirectory::open(&root.join("config"), uid)?;
    let _lock = config.lock_records()?;
    let selection = match storage {
        InstallationKeyStorage::Managed => KeySelection::Managed,
        InstallationKeyStorage::External => {
            KeySelection::External(Path::new(EXTERNAL_INSTALLATION_KEY_FILE))
        }
    };
    let (_, files) = load_with_key(root, uid, selection)?;
    if configured_key(root, &files.config).ok_or(GrantUnavailable)? != storage {
        let mut updated: serde_json::Value =
            serde_json::from_slice(&files.config).map_err(|_| GrantUnavailable)?;
        let path = storage.path(root);
        *updated
            .as_object_mut()
            .and_then(|profile| profile.get_mut("keyFile"))
            .ok_or(GrantUnavailable)? =
            serde_json::Value::String(path.to_str().ok_or(GrantUnavailable)?.to_owned());
        let updated = serde_json::to_vec(&updated).map_err(|_| GrantUnavailable)?;
        let (_, current) = load_with_key(root, uid, selection)?;
        if files != current || read_config(&config).as_ref() != Some(&files.config) {
            return Err(GrantUnavailable);
        }
        config.replace_config(
            "config.json",
            ".key-storage-pending",
            &files.config,
            &updated,
        )?;
    }
    let (_, committed) = load(root, uid)?;
    if committed.grant_key != files.grant_key
        || committed.external_identity != files.external_identity
    {
        return Err(GrantUnavailable);
    }
    Ok(())
}
