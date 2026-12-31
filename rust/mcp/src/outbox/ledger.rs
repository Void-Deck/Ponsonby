// SPDX-License-Identifier: AGPL-3.0-only

//! Claims written in the Outbox ledger format.

mod discovery;

use std::{
    fmt::Write,
    fs::{File, OpenOptions},
    num::NonZeroU32,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
};

use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    hkdf::{HKDF_SHA256, Salt},
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use subtle::ConstantTimeEq;

use super::{
    Claim, ClaimOutcome, Reference, enrollment::Enrollment, valid_request_id, valid_revision,
};
use crate::private_storage::{Database, DatabaseFile, Unavailable};

const REQUEST_BYTES: usize = 128;
const TAG_BYTES: usize = 16;
const NONCE_BYTES: usize = 12;
const DOMAIN: &str = "ponsonby/outbox-ledger/v1";

pub(crate) struct Ledger {
    file: DatabaseFile,
    proof: String,
    scope_identity: String,
    key: hmac::Key,
    request_key: LessSafeKey,
}

struct Operation {
    revision: String,
    uid: Option<NonZeroU32>,
    previous: Option<String>,
    root: String,
    version: i64,
}

impl Ledger {
    /// Initialize a new selection's ledger in its newly-created private directory.
    pub(crate) fn initialize(uid: u32, enrollment: &Enrollment) -> Result<(), Unavailable> {
        let path = enrollment.directory.join("outbox-ledger.sqlite");
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        let inode = file.metadata()?.ino();
        let proof = enrollment_proof(enrollment, inode)?;
        let mut db = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.execute_batch(
            "PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;
             PRAGMA fullfsync=ON; PRAGMA journal_mode=TRUNCATE;",
        )?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "CREATE TABLE enrollment (
                 singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                 proof TEXT NOT NULL CHECK (length(proof) = 64)
             ) STRICT;
             CREATE TABLE operation (
                 request TEXT PRIMARY KEY CHECK (length(request) = 64),
                 sealed_request BLOB NOT NULL CHECK (length(sealed_request) = 156),
                 revision TEXT NOT NULL CHECK (length(revision) = 64),
                 uid INTEGER UNIQUE CHECK (uid BETWEEN 1 AND 4294967295),
                 previous TEXT UNIQUE REFERENCES operation(request) CHECK (previous <> request),
                 root TEXT NOT NULL REFERENCES operation(request),
                 version INTEGER NOT NULL,
                 UNIQUE (root, version),
                 CHECK ((previous IS NULL AND root = request AND version = 0) OR (previous IS NOT NULL AND version > 0))
             ) STRICT;
             CREATE INDEX confirmed_revision ON operation (root, revision) WHERE uid IS NOT NULL;
             PRAGMA user_version=1;",
        )?;
        tx.execute("INSERT INTO enrollment VALUES (1, ?)", [&proof])?;
        tx.commit()?;
        drop(db);
        File::open(&enrollment.directory)?.sync_all()?;
        let ledger = Self::open(uid, enrollment)?;
        if ledger.file.inode() != inode {
            return Err(Unavailable);
        }
        Ok(())
    }

    pub(crate) fn open(uid: u32, enrollment: &Enrollment) -> Result<Self, Unavailable> {
        let scope_identity = scope_identity(enrollment)?;
        let file = DatabaseFile::open(&enrollment.directory, uid, Database::DraftLedger)?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, &enrollment.key);
        let proof = enrollment_proof(enrollment, file.inode())?;
        let secret = Salt::new(HKDF_SHA256, &[]).extract(&enrollment.key);
        let info = [b"ponsonby/outbox-ledger/request/v1".as_slice()];
        let request_key = LessSafeKey::new(UnboundKey::from(
            secret
                .expand(&info, &AES_256_GCM)
                .map_err(|_| Unavailable)?,
        ));
        let ledger = Self {
            file,
            proof,
            scope_identity,
            key,
            request_key,
        };
        if !ledger.check() {
            return Err(Unavailable);
        }
        Ok(ledger)
    }

    pub(crate) fn check(&self) -> bool {
        self.inspect(TransactionBehavior::Deferred, |db| {
            db.prepare("SELECT request, sealed_request, revision, uid, previous, root, version FROM operation LIMIT 0")?;
            Ok(())
        }).is_ok()
    }

    pub(crate) fn claim(
        &self,
        id: &str,
        revision: &str,
        previous: Option<&Reference>,
        still_live: impl FnOnce() -> bool,
    ) -> ClaimOutcome {
        if !valid_request_id(id) || !valid_revision(revision) {
            return ClaimOutcome::Unavailable;
        }
        if previous.is_some_and(|prior| !prior.is_valid() || prior.request_id == id) {
            return ClaimOutcome::Conflict;
        }
        let mut recording = false;
        let result = self.inspect(TransactionBehavior::Immediate, |db| {
            let request = self.identifier(id)?;
            let claimed = operation(db, &request)?;
            let (root, version, predecessor) = if let Some(prior) = previous {
                let key = self.identifier(&prior.request_id)?;
                let Some(stored) = operation(db, &key)? else {
                    return Ok(ClaimOutcome::Conflict);
                };
                if stored.uid != Some(prior.uid) || stored.revision != prior.revision {
                    return Ok(ClaimOutcome::Conflict);
                }
                let successor = db.query_row("SELECT 1 FROM operation WHERE previous=?1", [&key], |_| Ok(())).optional()?;
                if claimed.is_none() && successor.is_some() {
                    return Ok(ClaimOutcome::Conflict);
                }
                let version = stored.version.checked_add(1).filter(|&v| v <= 9_007_199_254_740_991).ok_or(Unavailable)?;
                (stored.root, version, Some(key))
            } else {
                (request.clone(), 0, None)
            };
            if let Some(claimed) = claimed {
                let exact = claimed.revision == revision && claimed.previous == predecessor
                    && claimed.root == root && claimed.version == version;
                return Ok(if exact { ClaimOutcome::Existing } else { ClaimOutcome::Conflict });
            }
            let sealed = self.seal(&request, id)?;
            if !still_live() {
                return Ok(ClaimOutcome::Unavailable);
            }
            recording = true;
            if db.execute(
                "INSERT INTO operation (request, sealed_request, revision, previous, root, version) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![request, sealed, revision, predecessor, root, version],
            )? != 1 {
                return Err(Unavailable);
            }
            Ok(ClaimOutcome::Acquired)
        });
        result.unwrap_or(if recording {
            ClaimOutcome::Unknown
        } else {
            ClaimOutcome::Unavailable
        })
    }

    pub(crate) fn find(&self, id: &str) -> Option<Claim> {
        let request = self.identifier(id).ok()?;
        self.inspect(TransactionBehavior::Deferred, |db| {
            let Some(claim) = operation(db, &request)? else { return Ok(None); };
            let sealed: Vec<u8> = db.query_row("SELECT sealed_request FROM operation WHERE request=?1 AND root=request AND previous IS NULL AND version=0", [&claim.root], |row| row.get(0))?;
            Ok(Some(Claim { root_request_id: self.unseal(&claim.root, sealed)?, revision: claim.revision, uid: claim.uid }))
        }).ok().flatten()
    }

    pub(crate) fn confirm(&self, reference: &Reference) -> bool {
        let Ok(request) = self.identifier(&reference.request_id) else {
            return false;
        };
        self.inspect(TransactionBehavior::Immediate, |db| {
            let Some(claim) = operation(db, &request)? else {
                return Ok(false);
            };
            if claim.revision != reference.revision {
                return Ok(false);
            }
            if let Some(uid) = claim.uid {
                return Ok(uid == reference.uid);
            }
            if let Some(prior) = claim.previous {
                let prior_uid = operation(db, &prior)?
                    .and_then(|record| record.uid)
                    .ok_or(Unavailable)?;
                if reference.uid <= prior_uid {
                    return Ok(false);
                }
            }
            Ok(db.execute(
                "UPDATE operation SET uid=?1 WHERE request=?2 AND uid IS NULL",
                params![reference.uid.get(), request],
            )? == 1)
        })
        .unwrap_or(false)
    }

    pub(crate) fn with_head<T>(
        &self,
        root: &str,
        use_head: impl FnOnce(Option<Reference>) -> T,
    ) -> Option<T> {
        let root = self.identifier(root).ok()?;
        self.inspect(TransactionBehavior::Deferred, |db| {
            let mut query = db.prepare("SELECT request, sealed_request, revision, uid FROM operation WHERE root=?1 ORDER BY version DESC LIMIT 1")?;
            let mut rows = query.query([root])?;
            let head = rows.next()?.map(|row| self.reference(row)).transpose()?.flatten();
            self.file.verify_connection(db)?;
            Ok(use_head(head))
        }).ok()
    }

    pub(crate) fn confirmed_revision(&self, root: &str, revision: &str) -> Option<Reference> {
        if !valid_revision(revision) {
            return None;
        }
        let root = self.identifier(root).ok()?;
        self.inspect(TransactionBehavior::Deferred, |db| {
            let mut query = db.prepare("SELECT request, sealed_request, revision, uid FROM operation WHERE root=?1 AND revision=?2 AND uid IS NOT NULL LIMIT 2")?;
            let mut rows = query.query([root.as_str(), revision])?;
            let first = rows.next()?.map(|row| self.reference(row)).transpose()?.flatten();
            if rows.next()?.is_some() {
                return Err(Unavailable);
            }
            Ok(first)
        }).ok().flatten()
    }

    fn reference(&self, row: &rusqlite::Row<'_>) -> Result<Option<Reference>, Unavailable> {
        let Some(uid) = uid(row.get(3)?)? else {
            return Ok(None);
        };
        let revision: String = row.get(2)?;
        if !valid_revision(&revision) {
            return Err(Unavailable);
        }
        let request: String = row.get(0)?;
        Ok(Some(Reference {
            request_id: self.unseal(&request, row.get(1)?)?,
            uid,
            revision,
        }))
    }

    fn inspect<T>(
        &self,
        behavior: TransactionBehavior,
        apply: impl FnOnce(&Transaction<'_>) -> Result<T, Unavailable>,
    ) -> Result<T, Unavailable> {
        let mut db = self.file.connect_draft_ledger()?;
        let tx = db.transaction_with_behavior(behavior)?;
        let version: u32 = tx.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        let proof: String = tx.query_row(
            "SELECT proof FROM enrollment WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        if version != 1 || !bool::from(proof.as_bytes().ct_eq(self.proof.as_bytes())) {
            return Err(Unavailable);
        }
        self.file.verify_connection(&tx)?;
        let result = apply(&tx)?;
        self.file.verify_connection(&tx)?;
        if matches!(behavior, TransactionBehavior::Immediate) {
            tx.commit()?;
        }
        Ok(result)
    }

    fn identifier(&self, id: &str) -> Result<String, Unavailable> {
        if !valid_request_id(id) {
            return Err(Unavailable);
        }
        identifier(&self.key, "request", &self.scope_identity, &[id])
    }

    fn seal(&self, request: &str, id: &str) -> Result<Vec<u8>, Unavailable> {
        let mut nonce = [0; NONCE_BYTES];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| Unavailable)?;
        let mut bytes = [0; REQUEST_BYTES];
        bytes
            .get_mut(..id.len())
            .ok_or(Unavailable)?
            .copy_from_slice(id.as_bytes());
        let tag = self
            .request_key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(decode_identifier(request)?),
                &mut bytes,
            )
            .map_err(|_| Unavailable)?;
        Ok([nonce.as_slice(), tag.as_ref(), bytes.as_slice()].concat())
    }

    fn unseal(&self, request: &str, mut bytes: Vec<u8>) -> Result<String, Unavailable> {
        if bytes.len() != NONCE_BYTES + TAG_BYTES + REQUEST_BYTES {
            return Err(Unavailable);
        }
        let (nonce, sealed) = bytes.split_at_mut(NONCE_BYTES);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| Unavailable)?;
        sealed.rotate_left(TAG_BYTES);
        let clear = self
            .request_key
            .open_in_place(nonce, Aad::from(decode_identifier(request)?), sealed)
            .map_err(|_| Unavailable)?;
        let id = std::str::from_utf8(clear)
            .map_err(|_| Unavailable)?
            .trim_end_matches('\0');
        let actual = self.identifier(id)?;
        if !bool::from(actual.as_bytes().ct_eq(request.as_bytes())) {
            return Err(Unavailable);
        }
        Ok(id.to_owned())
    }
}

fn scope_identity(enrollment: &Enrollment) -> Result<String, Unavailable> {
    let scope = &enrollment.scope;
    serde_json::to_string(&[
        &scope.owner_id,
        &scope.connection_id,
        &scope.mailbox_id,
        &scope.folder,
        &scope.uid_validity.to_string(),
    ])
    .map_err(|_| Unavailable)
}

fn enrollment_proof(enrollment: &Enrollment, inode: u64) -> Result<String, Unavailable> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, &enrollment.key);
    identifier(
        &key,
        "enrollment",
        &scope_identity(enrollment)?,
        &[
            &enrollment.binding,
            &enrollment.enrollment_id,
            &inode.to_string(),
        ],
    )
}

fn identifier(
    key: &hmac::Key,
    kind: &str,
    scope: &str,
    fields: &[&str],
) -> Result<String, Unavailable> {
    let mut input = vec![DOMAIN, kind, scope];
    input.extend_from_slice(fields);
    let bytes = serde_json::to_vec(&input).map_err(|_| Unavailable)?;
    let mut hex = String::with_capacity(64);
    for byte in hmac::sign(key, &bytes).as_ref() {
        write!(hex, "{byte:02x}").map_err(|_| Unavailable)?;
    }
    Ok(hex)
}

fn decode_identifier(value: &str) -> Result<[u8; 32], Unavailable> {
    if !valid_revision(value) {
        return Err(Unavailable);
    }
    let mut bytes = [0; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte =
            u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).map_err(|_| Unavailable)?;
    }
    Ok(bytes)
}

fn uid(value: Option<u32>) -> Result<Option<NonZeroU32>, Unavailable> {
    value
        .map(|value| NonZeroU32::new(value).ok_or(Unavailable))
        .transpose()
}

fn operation(db: &Transaction<'_>, request: &str) -> Result<Option<Operation>, Unavailable> {
    let row = db
        .query_row(
            "SELECT revision, uid, previous, root, version FROM operation WHERE request=?1",
            [request],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            },
        )
        .optional()?;
    let Some((revision, value, previous, root, version)) = row else {
        return Ok(None);
    };
    let valid_lineage = match previous.as_deref() {
        None => root == request && version == 0,
        Some(prior) => {
            valid_revision(prior)
                && prior != request
                && root != request
                && (1..=9_007_199_254_740_991).contains(&version)
        }
    };
    if !valid_revision(&revision) || !valid_revision(&root) || !valid_lineage {
        return Err(Unavailable);
    }
    Ok(Some(Operation {
        revision,
        uid: uid(value)?,
        previous,
        root,
        version,
    }))
}
