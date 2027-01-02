// SPDX-License-Identifier: AGPL-3.0-only

//! One authenticated private record with a process-wide writer reservation.

use std::{collections::BTreeMap, path::Path};

use base64::prelude::{BASE64_URL_SAFE_NO_PAD as URL64, Engine as _};
use ring::hmac;
use serde::{Deserialize, Serialize};

use super::{ApprovalError, CeremonyBinding, Credential, EnrollmentLogin, Passkey, random};
use crate::{
    private_storage::{CheckedFile, LOCK_WAIT, PrivateDirectory, Unavailable},
    request_budget,
};

const NAME: &str = "holder-passkeys";
const PENDING: &str = ".holder-passkeys-pending";
const LIMIT: usize = 4 * 1024 * 1024;
const MAC_LENGTH: usize = 32;
const SCHEMA: u32 = 1;

pub struct PasskeyStore {
    directory: PrivateDirectory,
    key: hmac::Key,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct State {
    schema: u32,
    #[serde(rename = "id")]
    ceremony_epoch: String,
    holders: BTreeMap<String, Entry>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    generation: String,
    // Keep a generation when a key is removed. It invalidates older changes
    // that started while the holder had no key.
    credential: Option<Credential>,
}

pub struct Pairing {
    generation: String,
    credential: Credential,
}

impl Pairing {
    pub fn public_key(&self) -> &[u8] {
        &self.credential.key
    }

    pub fn passkey(&self) -> Passkey<'_> {
        self.credential.as_passkey()
    }

    pub fn generation(&self) -> &str {
        &self.generation
    }
}

impl PasskeyStore {
    pub fn initialize(
        directory: &Path,
        owner_uid: u32,
        secret: &[u8; 32],
    ) -> Result<Self, ApprovalError> {
        let store = Self::private(directory, owner_uid, secret)?;
        let _lock = storage(store.directory.lock_records_for(LOCK_WAIT))?;
        if storage(store.directory.exists(NAME))? {
            return Err(ApprovalError::Unavailable);
        }
        let state = State {
            schema: SCHEMA,
            ceremony_epoch: URL64.encode(random()?),
            holders: BTreeMap::new(),
        };
        let bytes = store.encode(&state)?;
        storage(store.directory.publish_record(NAME, PENDING, &bytes))?;
        Ok(store)
    }

    pub fn open(
        directory: &Path,
        owner_uid: u32,
        secret: &[u8; 32],
    ) -> Result<Self, ApprovalError> {
        let store = Self::private(directory, owner_uid, secret)?;
        store.read()?;
        Ok(store)
    }

    fn private(directory: &Path, owner_uid: u32, secret: &[u8; 32]) -> Result<Self, ApprovalError> {
        if secret == &[0; 32] {
            return Err(ApprovalError::Unavailable);
        }
        Ok(Self {
            directory: storage(PrivateDirectory::open(directory, owner_uid))?,
            key: hmac::Key::new(
                hmac::HMAC_SHA256,
                hmac::sign(
                    &hmac::Key::new(hmac::HMAC_SHA256, secret),
                    b"ponsonby/holder-passkeys/store/v1",
                )
                .as_ref(),
            ),
        })
    }

    /// Invalidate unfinished ceremonies across a service restart. The caller
    /// holds the state directory lock. Pairing generations remain unchanged.
    pub(crate) fn rotate_ceremony_epoch(&self) -> Result<String, ApprovalError> {
        let (mut state, previous) = self.read()?;
        state.ceremony_epoch = URL64.encode(random()?);
        let updated = self.encode(&state)?;
        storage(
            self.directory
                .replace_record(NAME, PENDING, &previous, &updated),
        )?;
        Ok(state.ceremony_epoch)
    }

    pub(crate) fn require_ceremony_epoch(&self, epoch: &str) -> Result<(), ApprovalError> {
        if self.read()?.0.ceremony_epoch != epoch {
            return Err(ApprovalError::Unavailable);
        }
        Ok(())
    }

    pub fn pairing(&self, login: EnrollmentLogin<'_>) -> Result<Option<Pairing>, ApprovalError> {
        login.rp_id()?;
        self.stored_pairing(login.holder_id, login.origin)
    }

    pub(in crate::http) fn stored_pairing(
        &self,
        holder: &str,
        origin: &str,
    ) -> Result<Option<Pairing>, ApprovalError> {
        let (_, generation, credential) = self.lookup(holder, origin)?;
        Ok(generation
            .zip(credential)
            .map(|(generation, credential)| Pairing {
                generation,
                credential,
            }))
    }

    pub(super) fn current(
        &self,
        login: EnrollmentLogin<'_>,
    ) -> Result<(String, Option<String>, Option<Credential>), ApprovalError> {
        self.lookup(login.holder_id, login.origin)
    }

    fn lookup(
        &self,
        holder: &str,
        origin: &str,
    ) -> Result<(String, Option<String>, Option<Credential>), ApprovalError> {
        let (mut state, _) = self.read()?;
        let holder = self.holder(holder);
        let (generation, credential) = match state.holders.remove(&holder) {
            Some(entry) => (Some(entry.generation), entry.credential),
            None => (None, None),
        };
        if credential.as_ref().is_some_and(|key| key.origin != origin) {
            return Err(ApprovalError::Denied);
        }
        Ok((state.ceremony_epoch, generation, credential))
    }

    pub(super) fn commit(
        &self,
        login: EnrollmentLogin<'_>,
        binding: CeremonyBinding,
        credential: Option<Credential>,
    ) -> Result<(), ApprovalError> {
        let _lock = storage(self.directory.lock_records_for(LOCK_WAIT))?;
        let (mut state, previous) = self.read()?;
        let holder = self.holder(login.holder_id);
        let generation = state.holders.get(&holder).map(|entry| &entry.generation);
        if state.ceremony_epoch != binding.ceremony_epoch
            || generation != binding.expected_pairing_generation.as_ref()
        {
            return Err(ApprovalError::Changed);
        }
        if credential.as_ref().is_some_and(|new| {
            state.holders.iter().any(|(owner, entry)| {
                owner != &holder
                    && entry
                        .credential
                        .as_ref()
                        .is_some_and(|known| known.shares_identity(new))
            })
        }) {
            return Err(ApprovalError::Denied);
        }
        state.holders.insert(
            holder,
            Entry {
                generation: URL64.encode(random()?),
                credential,
            },
        );
        let updated = self.encode(&state)?;
        if !request_budget::is_active() {
            return Err(ApprovalError::Unavailable);
        }
        storage(
            self.directory
                .replace_record(NAME, PENDING, &previous, &updated),
        )
    }

    fn holder(&self, holder: &str) -> String {
        let mut hash = hmac::Context::with_key(&self.key);
        hash.update(b"holder/v1\0");
        hash.update(holder.as_bytes());
        URL64.encode(hash.sign().as_ref())
    }

    fn read(&self) -> Result<(State, CheckedFile), ApprovalError> {
        let record = storage(self.directory.read_bounded_record(NAME, LIMIT))?;
        let (mac, content) = record
            .bytes()
            .split_at_checked(MAC_LENGTH)
            .ok_or(ApprovalError::Unavailable)?;
        hmac::verify(&self.key, content, mac).map_err(|_| ApprovalError::Unavailable)?;
        let state: State =
            serde_json::from_slice(content).map_err(|_| ApprovalError::Unavailable)?;
        if state.schema != SCHEMA {
            return Err(ApprovalError::Unavailable);
        }
        Ok((state, record))
    }

    fn encode(&self, state: &State) -> Result<Vec<u8>, ApprovalError> {
        let content = serde_json::to_vec(state).map_err(|_| ApprovalError::Unavailable)?;
        if content.len() > LIMIT - MAC_LENGTH {
            return Err(ApprovalError::Unavailable);
        }
        let mut result = Vec::with_capacity(MAC_LENGTH + content.len());
        result.extend_from_slice(hmac::sign(&self.key, &content).as_ref());
        result.extend_from_slice(&content);
        Ok(result)
    }
}

fn storage<T>(result: Result<T, Unavailable>) -> Result<T, ApprovalError> {
    result.map_err(|_| ApprovalError::Unavailable)
}
