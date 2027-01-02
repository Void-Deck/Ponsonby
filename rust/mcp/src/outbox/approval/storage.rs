// SPDX-License-Identifier: AGPL-3.0-only

//! Service lifecycle for offline recovery. The operator must keep the anchor
//! outside the restored files and must never roll back both together.

use std::{path::Path, sync::Arc};

use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use subtle::ConstantTimeEq;

use super::{ApprovalError, ApprovalLedger, fingerprint};
use crate::{
    http::passkey_enrollment::PasskeyStore,
    private_storage::{
        CheckedFile, Database, DatabaseFile, PrivateDirectory, RecordLock, Unavailable,
    },
};

const KEY: &str = "approval.key";
const RECEIPT: &str = "approval-checkpoint";
const PENDING: &str = ".approval-checkpoint-pending";
const RUNNING: &[u8] = b"running";
const MAX_LEDGER_BYTES: usize = 64 * 1024 * 1024;
const MAX_PAIRINGS_BYTES: usize = 4 * 1024 * 1024;

/// One service instance owns both stores until all requests drain. Drop cannot
/// prove the service stopped cleanly, so only shutdown publishes a checkpoint.
pub struct ApprovalStorage {
    ledger: ApprovalLedger,
    database: DatabaseFile,
    passkeys: Arc<PasskeyStore>,
    ceremony_epoch: String,
    active: CheckedFile,
    secret: [u8; 32],
    roots: Roots,
}

struct Roots {
    state: PrivateDirectory,
    anchor: PrivateDirectory,
    _reservation: RecordLock,
}

fn storage<T>(result: Result<T, Unavailable>) -> Result<T, ApprovalError> {
    result.map_err(|_| ApprovalError::Unavailable)
}

impl Roots {
    fn reserve(state: &Path, anchor: &Path, uid: u32) -> Result<Self, Unavailable> {
        let state = PrivateDirectory::open(state, uid)?;
        let anchor = PrivateDirectory::open(anchor, uid)?;
        state.require_separate(&anchor)?;
        let reservation = anchor.lock_records()?;
        Ok(Self {
            state,
            anchor,
            _reservation: reservation,
        })
    }

    fn verify_layout(&self) -> Result<(), Unavailable> {
        self.state
            .require_files(&["approvals.sqlite", "holder-passkeys"])?;
        self.anchor.require_files(&[KEY, RECEIPT])
    }

    fn checkpoint(&self, key: &hmac::Key) -> Result<[u8; 32], Unavailable> {
        // Check both files while quiescent, before SQLite can interpret or
        // recover anything from the restored directory.
        let ledger = self
            .state
            .read_bounded_record("approvals.sqlite", MAX_LEDGER_BYTES)?;
        let pairings = self
            .state
            .read_bounded_record("holder-passkeys", MAX_PAIRINGS_BYTES)?;
        Ok(fingerprint(
            key,
            b"offline-checkpoint",
            &[ledger.bytes(), pairings.bytes()],
        ))
    }

    fn replace(&self, previous: &CheckedFile, next: &[u8]) -> Result<(), Unavailable> {
        self.anchor.replace_record(RECEIPT, PENDING, previous, next)
    }
}

impl ApprovalStorage {
    /// Provision once on fresh, disjoint private mounts. Never initialize as
    /// a fallback for missing history, even on a replacement host.
    pub fn initialize(state: &Path, anchor: &Path, owner_uid: u32) -> Result<(), ApprovalError> {
        let roots = storage(Roots::reserve(state, anchor, owner_uid))?;
        storage(roots.state.require_empty())?;
        storage(roots.anchor.require_empty())?;
        let mut secret = [0; 32];
        SystemRandom::new()
            .fill(&mut secret)
            .map_err(|_| ApprovalError::Unavailable)?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, &secret);
        storage(roots.anchor.initialize_slot(KEY, &secret))?;
        let ledger_key = hmac::Key::new(hmac::HMAC_SHA256, &fingerprint(&key, b"ledger", &[]));
        storage(roots.state.initialize_database(Database::Approvals, |tx| {
            ApprovalLedger::create_schema(tx, &ledger_key)
                .map(|_| ())
                .map_err(|_| Unavailable)
        }))?;
        PasskeyStore::initialize(state, owner_uid, &fingerprint(&key, b"pairings", &[]))?;
        let proof = storage(roots.checkpoint(&key))?;
        storage(roots.anchor.publish_record(RECEIPT, PENDING, &proof))
    }

    /// A stale backup, lost anchor or interrupted run cannot establish which
    /// messages reached the provider. In each case release neither store.
    pub fn open(state: &Path, anchor: &Path, owner_uid: u32) -> Result<Self, ApprovalError> {
        let roots = storage(Roots::reserve(state, anchor, owner_uid))?;
        let _writer = storage(roots.state.lock_records())?;
        storage(roots.verify_layout())?;
        let secret = storage(roots.anchor.read_record::<32>(KEY))?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, &secret);
        let receipt = storage(roots.anchor.read_bounded_record(RECEIPT, 32))?;
        let expected = storage(roots.checkpoint(&key))?;
        if !bool::from(receipt.bytes().ct_eq(&expected)) {
            return Err(ApprovalError::Unavailable);
        }
        // Consume the last good checkpoint durably before the first write.
        storage(roots.replace(&receipt, RUNNING))?;
        let active = storage(roots.anchor.read_bounded_record(RECEIPT, RUNNING.len()))?;
        if active.bytes() != RUNNING {
            return Err(ApprovalError::Unavailable);
        }
        let database = storage(DatabaseFile::open(state, owner_uid, Database::Approvals))?;
        let mut ledger = ApprovalLedger::open(
            storage(database.connect_approvals())?,
            &fingerprint(&key, b"ledger", &[]),
        )?;
        ledger.start_service(MAX_LEDGER_BYTES)?;
        let passkeys = PasskeyStore::open(state, owner_uid, &fingerprint(&key, b"pairings", &[]))?;
        let ceremony_epoch = passkeys.rotate_ceremony_epoch()?;
        Ok(Self {
            ledger,
            database,
            passkeys: Arc::new(passkeys),
            ceremony_epoch,
            active,
            secret,
            roots,
        })
    }

    pub fn ledger(&mut self) -> &mut ApprovalLedger {
        &mut self.ledger
    }

    pub fn passkeys(&self) -> &PasskeyStore {
        &self.passkeys
    }

    #[cfg(feature = "approval-rehearsal")]
    pub(crate) fn shared_pairings(&self) -> Arc<PasskeyStore> {
        Arc::clone(&self.passkeys)
    }

    /// Call after draining all users. The atomic checkpoint replacement
    /// publishes the stopped state before directory sync confirms durability.
    /// An error forbids backup even if a later open verifies a surviving proof.
    pub fn shutdown(self) -> Result<(), ApprovalError> {
        if Arc::strong_count(&self.passkeys) != 1 {
            return Err(ApprovalError::Unavailable);
        }
        let _writer = storage(self.roots.state.lock_records())?;
        self.ledger.close(&self.database)?;
        self.passkeys.require_ceremony_epoch(&self.ceremony_epoch)?;
        storage(self.roots.verify_layout())?;
        let current = storage(self.roots.anchor.read_record::<32>(KEY))?;
        if !bool::from(self.secret.ct_eq(&current)) {
            return Err(ApprovalError::Unavailable);
        }
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.secret);
        let proof = storage(self.roots.checkpoint(&key))?;
        storage(self.roots.replace(&self.active, &proof))
    }
}
