// SPDX-License-Identifier: AGPL-3.0-only

//! Durable calendar provisioning on the anchored task store.

mod initialize;

pub(crate) use initialize::initialize;

use std::{collections::BTreeSet, path::PathBuf, sync::Arc};

use base64::prelude::{BASE64_URL_SAFE_NO_PAD as B64, Engine as _};
use ring::hmac;
use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior, params};
use serde::Deserialize;

use super::{
    CalendarChecks, CalendarClaim, Creation, advance_head,
    attempts::{Phase, Record},
    check_attempt_lock, check_pair, claim_key, fresh_identity, identity, is_retired,
};
use crate::private_storage::{Database, DatabaseFile, LOCK_WAIT, Unavailable};

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Files {
    pub(crate) state_dir: PathBuf,
    pub(crate) anchor_dir: PathBuf,
    pub(crate) store_id: String,
}

pub(crate) struct SetupStore {
    pub(crate) checks: CalendarChecks,
    files: Files,
    state: Arc<DatabaseFile>,
    anchor: Arc<DatabaseFile>,
    attempt_lock: Arc<DatabaseFile>,
    scope: String,
    key: hmac::Key,
}

/// Live policy evidence for an existing calendar, independent of the HTTP
/// picker. Write-capable enrollments also carry their anchored attempt store.
pub(crate) trait ExistingPolicy {
    fn is_current(&self) -> bool;
}

#[derive(Clone, Copy)]
pub(crate) struct ExistingAuthority<'a> {
    pub(crate) policy: &'a dyn ExistingPolicy,
    pub(crate) store: Option<&'a SetupStore>,
}

impl ExistingAuthority<'_> {
    pub(crate) fn is_current(self) -> bool {
        self.policy.is_current() && self.store.is_none_or(SetupStore::is_current)
    }
}

pub(crate) struct SetupOperation {
    reference: String,
    cursor: String,
    pub(crate) binding: String,
}

pub(crate) enum AttemptState {
    Unused,
    Interrupted(Record),
    Finished(Record),
    Retired(Record),
    Confirmed(Record),
}

/// A lock-only transaction shared with the installed owner policy tool and
/// other native calendar writers. Never hold a claim-store transaction over DAV.
pub(crate) struct SetupLock<'a> {
    store: &'a SetupStore,
    lock: Connection,
}

impl SetupStore {
    pub(crate) fn open(
        files: Files,
        owner_uid: u32,
        reference_key: &[u8; 32],
        mailbox: &str,
    ) -> Option<Self> {
        if !identity(&files.store_id) {
            return None;
        }
        let (scope, key) = Self::binding(&files, reference_key, mailbox)?;
        let state = DatabaseFile::open(&files.state_dir, owner_uid, Database::TaskClaims).ok()?;
        let anchor =
            DatabaseFile::open(&files.anchor_dir, owner_uid, Database::TaskClaimAnchor).ok()?;
        state.require_separate_claim_anchor(&anchor).ok()?;
        let attempt_lock =
            DatabaseFile::open(&files.anchor_dir, owner_uid, Database::TaskClaimAttemptLock)
                .ok()?;
        Some(Self {
            files,
            checks: CalendarChecks::default(),
            state: Arc::new(state),
            anchor: Arc::new(anchor),
            attempt_lock: Arc::new(attempt_lock),
            scope,
            key,
        })
    }

    fn binding(
        files: &Files,
        reference_key: &[u8; 32],
        mailbox: &str,
    ) -> Option<(String, hmac::Key)> {
        let key = hmac::Key::new(hmac::HMAC_SHA256, reference_key);
        let scope = claim_key(
            &key,
            [
                "ponsonby/calendar-setup/v1",
                "scope",
                &files.store_id,
                mailbox,
            ],
        )?;
        Some((scope, key))
    }

    /// Keep the original state, anchor and attempt-lock identities for the
    /// reader's lifetime. Only the account-specific scope and key change.
    pub(crate) fn for_mailbox(&self, reference_key: &[u8; 32], mailbox: &str) -> Option<Self> {
        let (scope, key) = Self::binding(&self.files, reference_key, mailbox)?;
        self.is_current().then(|| Self {
            files: self.files.clone(),
            checks: self.checks.clone(),
            state: self.state.clone(),
            anchor: self.anchor.clone(),
            attempt_lock: self.attempt_lock.clone(),
            scope,
            key,
        })
    }

    pub(crate) fn is_current(&self) -> bool {
        let current_lock = self.attempt_lock.connect().ok().and_then(|mut connection| {
            let read = connection.transaction().ok()?;
            check_attempt_lock(&self.attempt_lock, self.store_id(), &read).ok()
        });
        current_lock.is_some() && self.read(|_| Ok(())).is_some()
    }

    pub(crate) fn store_id(&self) -> &str {
        &self.files.store_id
    }

    pub(crate) fn operation(&self, raw_policy: &str, credential: &str) -> Option<SetupOperation> {
        let reference = claim_key(
            &self.key,
            [
                "ponsonby/calendar-setup/v1",
                "operation",
                &self.scope,
                raw_policy,
            ],
        )?;
        let cursor = claim_key(
            &self.key,
            ["ponsonby/calendar-setup/v1", "cursor", &reference],
        )?;
        let binding = claim_key(
            &self.key,
            [
                "ponsonby/calendar-setup/v1",
                "review",
                &reference,
                credential,
            ],
        )?;
        Some(SetupOperation {
            reference,
            cursor,
            binding,
        })
    }

    /// Compare the bounded picker inventory to persisted intents. A matching
    /// child still needs provider verification before it clears a warning.
    pub(crate) fn interrupted_children<'a>(
        &self,
        children: impl IntoIterator<Item = &'a str>,
    ) -> Option<BTreeSet<String>> {
        self.read(|db| {
            let mut statement = db.prepare(
                "SELECT 1 FROM main.note_claims
                 WHERE scope = ?1 AND phase = 'reconciling' AND intent = ?2",
            )?;
            let mut matches = BTreeSet::new();
            for child in children {
                let intent = self.target(child).ok_or(Unavailable)?;
                if statement.exists(params![self.scope, intent])? {
                    matches.insert(child.to_owned());
                }
            }
            Ok(matches)
        })
    }

    pub(crate) fn has_interrupted<'a>(
        &self,
        verified_children: impl IntoIterator<Item = &'a str>,
    ) -> Option<bool> {
        let verified = verified_children
            .into_iter()
            .map(|child| self.target(child))
            .collect::<Option<BTreeSet<_>>>()?;
        self.read(|db| {
            // At most one unresolved target beyond the verified set is needed.
            let limit = i64::try_from(verified.len() + 1).map_err(|_| Unavailable)?;
            let mut statement = db.prepare(
                "SELECT DISTINCT intent FROM main.note_claims
                 WHERE scope = ?1 AND phase = 'reconciling' LIMIT ?2",
            )?;
            let mut rows = statement.query(params![self.scope, limit])?;
            while let Some(row) = rows.next()? {
                let intent: String = row.get(0)?;
                if !verified.contains(&intent) {
                    return Ok(true);
                }
            }
            Ok(false)
        })
    }

    fn target(&self, child: &str) -> Option<String> {
        claim_key(&self.key, ["ponsonby/calendar-setup/v1", "target", child])
    }

    pub(crate) fn matches(&self, record: &Record, child: &str) -> bool {
        self.target(child).as_deref() == Some(&record.intent)
    }

    pub(crate) fn original_child(&self, record: &Record) -> Option<String> {
        // In new Rust attempts the first half of the random claim UID also
        // names the child. The authenticated intent must agree independently.
        let child = child_from_uid(&record.uid)?;
        self.matches(record, &child).then_some(child)
    }

    pub(crate) fn claim(
        &self,
        record: &Record,
        child: &str,
        owner_uid: u32,
        reference_key: &[u8; 32],
        mailbox: &str,
        current: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Option<CalendarClaim> {
        if !self.matches(record, child) || record.phase != Phase::Confirmed {
            return None;
        }
        CalendarClaim::open(
            &Creation {
                state_dir: self.files.state_dir.clone(),
                anchor_dir: self.files.anchor_dir.clone(),
                store_id: self.files.store_id.clone(),
                operation: record.reference.clone(),
                uid: record.uid.clone(),
            },
            self.checks.clone(),
            owner_uid,
            reference_key,
            mailbox,
            child,
        )?
        .with_live_policy(current)
    }

    pub(crate) fn is_pending(&self, record: &Record) -> bool {
        self.read(|db| {
            Ok(db
                .prepare(
                    "SELECT 1 FROM main.note_claims
             WHERE scope = ?1 AND ref = ?2 AND cursor = ?3 AND intent = ?4
                AND uid = ?5 AND resource_name = ?6 AND phase = 'reconciling'",
                )?
                .exists(params![
                    record.scope,
                    record.reference,
                    record.cursor,
                    record.intent,
                    record.uid,
                    record.name
                ])?)
        }) == Some(true)
    }

    pub(crate) fn status(&self, operation: &SetupOperation) -> Option<AttemptState> {
        self.read(|db| {
            let record = db
                .query_row(
                    "SELECT scope, ref, cursor, intent, uid, resource_name, phase
                 FROM main.note_claims WHERE scope = ? AND ref = ?",
                    [&self.scope, &operation.reference],
                    Record::decode,
                )
                .optional()?;
            let Some(record) = record else {
                return Ok(AttemptState::Unused);
            };
            if record.cursor != operation.cursor {
                return Err(Unavailable);
            }
            match record.phase {
                Phase::Pending | Phase::Reconciling => Ok(AttemptState::Interrupted(record)),
                Phase::Confirmed if !is_retired(db, &record.reference)? => {
                    Ok(AttemptState::Confirmed(record))
                }
                Phase::Confirmed => Ok(AttemptState::Retired(record)),
                Phase::Rejected | Phase::Denied => Ok(AttemptState::Finished(record)),
            }
        })
    }

    /// An older picker policy may leave a fence without its raw policy.
    /// Its authenticated target still must not be offered as unmanaged.
    pub(crate) fn other_attempt_exists(
        &self,
        operation: &SetupOperation,
        child: Option<&str>,
    ) -> Option<bool> {
        let target = match child {
            Some(child) => Some(self.target(child)?),
            None => None,
        };
        self.read(|db| {
            Ok(db
                .prepare(
                    "SELECT 1 FROM main.note_claims
                     WHERE scope = ?1 AND ref <> ?2 AND (?3 IS NULL OR intent = ?3)",
                )?
                .exists(params![self.scope, operation.reference, target])?)
        })
    }

    pub(crate) fn lock(&self) -> Option<SetupLock<'_>> {
        let lock = self.attempt_lock.connect_task_attempt_writer().ok()?;
        lock.execute_batch("BEGIN IMMEDIATE").ok()?;
        let lock = SetupLock { store: self, lock };
        lock.is_current().then_some(lock)
    }

    pub(super) fn read<T>(
        &self,
        use_store: impl FnOnce(&Connection) -> Result<T, Unavailable>,
    ) -> Option<T> {
        let mut db = self.state.connect_task_claims(&self.anchor, false).ok()?;
        let read = db.transaction().ok()?;
        check_pair(&self.state, &self.anchor, self.store_id(), &read, false).ok()?;
        let result = use_store(&read).ok()?;
        self.state
            .verify_task_claims(&read, &self.anchor, false)
            .ok()?;
        Some(result)
    }
}

impl SetupLock<'_> {
    pub(crate) fn is_current(&self) -> bool {
        !self.lock.is_autocommit()
            && check_attempt_lock(&self.store.attempt_lock, self.store.store_id(), &self.lock)
                .is_ok()
    }

    pub(crate) fn reserve(
        &self,
        operation: &SetupOperation,
        current: &impl Fn() -> bool,
    ) -> Option<(Record, String)> {
        let uid = fresh_identity().ok()?;
        let child = child_from_uid(&uid)?;
        let record = Record {
            scope: self.store.scope.clone(),
            reference: operation.reference.clone(),
            cursor: operation.cursor.clone(),
            intent: self.store.target(&child)?,
            uid,
            name: format!("{}.ics", fresh_identity().ok()?),
            phase: Phase::Reconciling,
        };
        self.write(current, |db| {
            // The INSERT leaves an existing attempt untouched, even on concurrent replay.
            if db.execute(
                "INSERT INTO main.note_claims (scope, ref, cursor, intent, uid, resource_name, phase)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'reconciling')",
                params![record.scope, record.reference, record.cursor, record.intent, record.uid, record.name],
            )? != 1 {
                return Err(Unavailable);
            }
            Ok(())
        })?;
        Some((record, child))
    }

    pub(crate) fn confirm(&self, record: &mut Record, current: &impl Fn() -> bool) -> Option<()> {
        self.write(current, |db| {
            if db.execute(
                "UPDATE main.note_claims SET phase = 'confirmed'
                 WHERE scope = ?1 AND ref = ?2 AND cursor = ?3 AND intent = ?4
                    AND uid = ?5 AND resource_name = ?6 AND phase = 'reconciling'",
                params![
                    record.scope,
                    record.reference,
                    record.cursor,
                    record.intent,
                    record.uid,
                    record.name
                ],
            )? != 1
            {
                return Err(Unavailable);
            }
            Ok(())
        })?;
        record.phase = Phase::Confirmed;
        Some(())
    }

    pub(super) fn write<T>(
        &self,
        current: &impl Fn() -> bool,
        change: impl FnOnce(&Connection) -> Result<T, Unavailable>,
    ) -> Option<T> {
        if !current() || !self.is_current() {
            return None;
        }
        let store = self.store;
        let mut reader = store.state.connect_task_claims(&store.anchor, false).ok()?;
        let read = reader.transaction().ok()?;
        check_pair(&store.state, &store.anchor, store.store_id(), &read, false).ok()?;
        let mut db = store.state.connect_task_claims(&store.anchor, true).ok()?;
        let write = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .ok()?;
        check_pair(&store.state, &store.anchor, store.store_id(), &write, false).ok()?;
        read.rollback().ok()?;
        drop(reader);
        write.busy_timeout(LOCK_WAIT).ok()?;

        let result = change(&write).ok()?;
        advance_head(&write).ok()?;
        if !self.is_current() || !current() {
            return None;
        }
        store
            .state
            .verify_task_claims(&write, &store.anchor, true)
            .ok()?;
        write.commit().ok()?;
        Some(result)
    }
}

fn child_from_uid(uid: &str) -> Option<String> {
    let bytes = B64.decode(uid).ok()?;
    Some(
        bytes
            .get(..16)?
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    )
}
