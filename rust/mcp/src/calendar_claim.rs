// SPDX-License-Identifier: AGPL-3.0-only

//! The anchored creation record for one combined calendar.

pub(crate) mod attempts;
pub(crate) mod setup;
pub(crate) mod tasks;

use std::{
    collections::HashSet,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use ring::{hmac, rand};
use rusqlite::{Connection, Transaction, TransactionBehavior};
use serde::Deserialize;
use tokio::{
    sync::Notify,
    time::{Instant, timeout_at},
};

use crate::{
    private_storage::{
        CalendarReadMarker, Database, DatabaseFile, LOCK_WAIT, StartReadError, Unavailable,
    },
    session_ledger::opaque_id,
};

/// The trusted launcher supplies the reference of the exact enrollment policy.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Creation {
    state_dir: PathBuf,
    anchor_dir: PathBuf,
    store_id: String,
    operation: String,
    uid: String,
}

pub(crate) struct CalendarClaim {
    state: DatabaseFile,
    anchor: DatabaseFile,
    attempt_lock: DatabaseFile,
    store_id: String,
    scope: String,
    operation: String,
    intent: String,
    uid: String,
    pub(crate) checks: CalendarChecks,
    observation: Mutex<Observation>,
    observation_changed: Notify,
    policy_current: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
}

enum Observation {
    Idle,
    Active {
        marker: Arc<CalendarReadMarker>,
        operation: CalendarOperation,
    },
    Blocked,
}

pub(crate) enum CalendarOperation {
    Read,
    Write,
}

/// A failed check belongs to the running reader, even if the affected
/// mailbox's last session ends before shutdown. Other calendars stay usable.
#[derive(Clone, Default)]
pub(crate) struct CalendarChecks {
    // Claims can be reopened after the last request releases its Arc.
    // Keep only the opaque operation for each failed calendar, never a session.
    blocked: Arc<Mutex<HashSet<String>>>,
}

impl CalendarChecks {
    fn record_failure(&self, operation: &str) {
        if let Ok(mut blocked) = self.blocked.lock() {
            blocked.insert(operation.to_owned());
        }
    }

    fn allows(&self, operation: &str) -> bool {
        self.blocked
            .lock()
            .is_ok_and(|blocked| !blocked.contains(operation))
    }

    pub(crate) fn failed(&self) -> bool {
        !self.blocked.lock().is_ok_and(|blocked| blocked.is_empty())
    }
}

/// One exclusive DAV observation for this creation. No SQLite or mutex
/// guard is held over I/O. Drop clears the marker unless access was blocked.
pub(crate) struct CalendarObservationGuard<'a> {
    claim: &'a CalendarClaim,
}

impl CalendarObservationGuard<'_> {
    pub(crate) fn block(&self) {
        if let Ok(mut state) = self.claim.observation.lock() {
            *state = Observation::Blocked;
            self.claim.observation_changed.notify_waiters();
        }
    }

    pub(crate) fn retire(&self) {
        let Ok(mut state) = self.claim.observation.lock() else {
            return;
        };
        // From this point even cancellation or a failed SQLite commit must
        // leave the collection unavailable across a process restart.
        if let Observation::Active { marker, .. } =
            std::mem::replace(&mut *state, Observation::Blocked)
            && self.claim.persist_retirement().is_ok()
            && let Ok(marker) = Arc::try_unwrap(marker)
        {
            // A failed unlink only preserves a redundant denial.
            let _ = marker.clear(&self.claim.anchor);
        }
        self.claim.observation_changed.notify_waiters();
    }
}

impl Drop for CalendarObservationGuard<'_> {
    fn drop(&mut self) {
        let Ok(mut state) = self.claim.observation.lock() else {
            self.claim.checks.record_failure(&self.claim.operation);
            return;
        };
        // An intentionally blocked or retired calendar stays blocked. Only
        // the guard for an active check may remove its own reservation.
        if let Observation::Active { marker, .. } =
            std::mem::replace(&mut *state, Observation::Blocked)
        {
            if let Ok(marker) = Arc::try_unwrap(marker)
                && marker.clear(&self.claim.anchor).is_ok()
            {
                *state = Observation::Idle;
            } else {
                self.claim.checks.record_failure(&self.claim.operation);
            }
        }
        self.claim.observation_changed.notify_waiters();
    }
}

/// Holds the exact anchored read and retirement gate through an authority
/// handoff. Drop closes the read transactions before releasing the mutex.
pub(crate) struct CurrentClaim<'a> {
    pair: Connection,
    _attempt_lock: Connection,
    _observation: MutexGuard<'a, Observation>,
}

enum ClaimStatus {
    Active,
    Retired,
}

impl CalendarClaim {
    pub(crate) fn open(
        creation: &Creation,
        checks: CalendarChecks,
        owner_uid: u32,
        reference_key: &[u8; 32],
        mailbox: &str,
        collection: &str,
    ) -> Option<Self> {
        if !identity(&creation.store_id)
            || !identity(&creation.operation)
            || !identity(&creation.uid)
        {
            return None;
        }
        let key = hmac::Key::new(hmac::HMAC_SHA256, reference_key);
        let state =
            DatabaseFile::open(&creation.state_dir, owner_uid, Database::TaskClaims).ok()?;
        let anchor =
            DatabaseFile::open(&creation.anchor_dir, owner_uid, Database::TaskClaimAnchor).ok()?;
        state.require_separate_claim_anchor(&anchor).ok()?;
        let claim = Self {
            state,
            anchor,
            attempt_lock: DatabaseFile::open(
                &creation.anchor_dir,
                owner_uid,
                Database::TaskClaimAttemptLock,
            )
            .ok()?,
            store_id: creation.store_id.clone(),
            scope: claim_key(
                &key,
                [
                    "ponsonby/calendar-setup/v1",
                    "scope",
                    &creation.store_id,
                    mailbox,
                ],
            )?,
            operation: creation.operation.clone(),
            intent: claim_key(&key, ["ponsonby/calendar-setup/v1", "target", collection])?,
            uid: creation.uid.clone(),
            checks,
            observation: Mutex::new(Observation::Idle),
            observation_changed: Notify::new(),
            policy_current: None,
        };
        claim.with_current(|active| active).then_some(claim)
    }

    /// Keep the read transaction and retirement gate through the synchronous handoff.
    pub(crate) fn with_current<T>(&self, f: impl FnOnce(bool) -> T) -> T {
        let current = self.hold_current();
        f(current.is_some())
    }

    pub(crate) fn store_id(&self) -> &str {
        &self.store_id
    }

    fn readable(&self, state: &Observation) -> bool {
        if !self.checks.allows(&self.operation) || !self.policy_is_current() {
            return false;
        }
        match state {
            Observation::Idle => self.anchor.no_pending_read(&self.operation),
            Observation::Active { marker, .. } => marker.verify(&self.anchor).is_ok(),
            Observation::Blocked => false,
        }
    }

    fn hold_current(&self) -> Option<CurrentClaim<'_>> {
        self.checked_current(self.observation.lock().ok()?)
    }

    pub(crate) fn try_hold_current(&self) -> Option<CurrentClaim<'_>> {
        self.checked_current(self.observation.try_lock().ok()?)
    }

    fn checked_current<'a>(
        &'a self,
        observation: MutexGuard<'a, Observation>,
    ) -> Option<CurrentClaim<'a>> {
        if !self.readable(&observation) {
            return None;
        }
        let attempt_lock = self.attempt_lock.connect().ok()?;
        attempt_lock.execute_batch("BEGIN").ok()?;
        let pair = self.state.connect_task_claims(&self.anchor, false).ok()?;
        pair.execute_batch("BEGIN").ok()?;
        self.check_attempt_lock(&attempt_lock).ok()?;
        if !matches!(self.check_claim(&pair), Ok(ClaimStatus::Active)) {
            return None;
        }
        Some(CurrentClaim {
            pair,
            _attempt_lock: attempt_lock,
            _observation: observation,
        })
    }

    pub(crate) fn with_live_policy(
        mut self,
        current: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Option<Self> {
        self.policy_current = Some(current);
        self.with_current(|active| active).then_some(self)
    }

    fn policy_is_current(&self) -> bool {
        self.policy_current.as_ref().is_none_or(|current| current())
    }

    pub(crate) fn begin_read(&self) -> Option<CalendarObservationGuard<'_>> {
        self.try_observe(CalendarOperation::Read)
    }

    pub(crate) async fn begin_task_read(
        &self,
        current: impl Fn() -> bool,
    ) -> Option<CalendarObservationGuard<'_>> {
        self.wait_for_observation(CalendarOperation::Read, current)
            .await
    }

    /// Wait only for an in-process read. Leave time for a fresh DAV check and
    /// recheck authority before taking the marker. A stale marker or an active
    /// write remains a refusal.
    pub(crate) async fn wait_for_observation(
        &self,
        operation: CalendarOperation,
        current: impl Fn() -> bool,
    ) -> Option<CalendarObservationGuard<'_>> {
        let deadline = Instant::now() + Duration::from_secs(15);
        let wait = async {
            loop {
                // Register before inspecting the state so Drop cannot race the wait.
                let changed = self.observation_changed.notified();
                if !current() || !self.policy_is_current() {
                    return None;
                }
                {
                    let mut state = self.observation.lock().ok()?;
                    // Both the wake-up and timer can be ready on a late poll.
                    // Check the admission deadline while we hold the slot.
                    if Instant::now() >= deadline {
                        return None;
                    }
                    match *state {
                        Observation::Idle => return self.mark_observation(&mut state, operation),
                        Observation::Active {
                            operation: CalendarOperation::Read,
                            ..
                        } => {}
                        Observation::Active {
                            operation: CalendarOperation::Write,
                            ..
                        }
                        | Observation::Blocked => return None,
                    }
                }
                changed.await;
            }
        };
        crate::request_budget::cancel_read(timeout_at(deadline, wait))
            .await?
            .ok()?
    }

    fn try_observe(&self, operation: CalendarOperation) -> Option<CalendarObservationGuard<'_>> {
        if !self.policy_is_current() {
            return None;
        }
        let mut state = self.observation.lock().ok()?;
        if !matches!(*state, Observation::Idle) {
            return None;
        }
        self.mark_observation(&mut state, operation)
    }

    fn mark_observation(
        &self,
        state: &mut Observation,
        operation: CalendarOperation,
    ) -> Option<CalendarObservationGuard<'_>> {
        if !self.checks.allows(&self.operation) {
            return None;
        }
        let marker = match self.anchor.start_read(&self.operation) {
            Ok(marker) => marker,
            Err(StartReadError::Refused) => return None,
            Err(StartReadError::Uncertain) => {
                *state = Observation::Blocked;
                self.checks.record_failure(&self.operation);
                self.observation_changed.notify_waiters();
                return None;
            }
        };
        *state = Observation::Active {
            marker: Arc::new(marker),
            operation,
        };
        Some(CalendarObservationGuard { claim: self })
    }

    fn persist_retirement(&self) -> Result<(), Unavailable> {
        let mut lock = self.attempt_lock.connect()?;
        let lock = lock.transaction()?;
        self.check_attempt_lock(&lock)?;

        // Confirm the rollback modes and existing pair under read locks
        // before opening a writer. Acquire the reservation without waiting
        // for a competing writer whose commit our read locks could block.
        let mut reader = self.state.connect_task_claims(&self.anchor, false)?;
        let read = reader.transaction()?;
        if matches!(self.check_claim(&read)?, ClaimStatus::Retired) {
            return Ok(());
        }
        let mut writer = self.state.connect_task_claims(&self.anchor, true)?;
        let transaction = writer.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if matches!(self.check_claim(&transaction)?, ClaimStatus::Retired) {
            return Ok(());
        }
        read.rollback()?;
        drop(reader);

        transaction.busy_timeout(LOCK_WAIT)?;
        transaction.execute_batch(RETIREMENTS)?;
        if transaction.execute(
            "INSERT INTO main.stock_note_retirements (ref) VALUES (?1)",
            [&self.operation],
        )? != 1
        {
            return Err(Unavailable);
        }
        advance_head(&transaction)?;
        self.attempt_lock.verify_connection(&lock)?;
        self.state
            .verify_task_claims(&transaction, &self.anchor, true)?;
        Ok(transaction.commit()?)
    }

    fn check_attempt_lock(&self, db: &Connection) -> Result<(), Unavailable> {
        check_attempt_lock(&self.attempt_lock, &self.store_id, db)
    }

    /// Confirm both current heads and the exact creation in the caller's transaction.
    fn check_claim(&self, db: &Connection) -> Result<ClaimStatus, Unavailable> {
        if !self.policy_is_current() {
            return Err(Unavailable);
        }
        check_pair(&self.state, &self.anchor, &self.store_id, db, false)?;
        let (cursor, resource_name): (String, String) = db.query_row(
            "SELECT cursor, resource_name FROM main.note_claims WHERE scope = ?1 AND ref = ?2
             AND intent = ?3 AND uid = ?4 AND phase = 'confirmed'",
            [&self.scope, &self.operation, &self.intent, &self.uid],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if !identity(&cursor) || !resource_name.strip_suffix(".ics").is_some_and(identity) {
            return Err(Unavailable);
        }
        let retired = is_retired(db, &self.operation)?;
        self.state.verify_task_claims(db, &self.anchor, false)?;
        Ok(if retired {
            ClaimStatus::Retired
        } else {
            ClaimStatus::Active
        })
    }
}

fn check_attempt_lock(
    lock: &DatabaseFile,
    store: &str,
    db: &Connection,
) -> Result<(), Unavailable> {
    check_header(db, "main")?;
    check_schema(db, "main", &[("attempt_lock", ATTEMPT_LOCK)], &[])?;
    let store_id: String = db.query_row(
        "SELECT store_id FROM main.attempt_lock WHERE singleton = 1",
        [],
        |row| row.get(0),
    )?;
    if store_id != store {
        return Err(Unavailable);
    }
    lock.verify_connection(db)
}

fn check_pair(
    state: &DatabaseFile,
    anchor: &DatabaseFile,
    store_id: &str,
    db: &Connection,
    has_written: bool,
) -> Result<(), Unavailable> {
    check_header(db, "main")?;
    check_header(db, "anchor")?;
    check_schema(db, "main", &STATE_SCHEMA, &OPTIONAL_STATE_SCHEMA)?;
    check_schema(db, "anchor", &[("claim_store", CLAIM_STORE)], &[])?;
    let head: String = db.query_row(
        "SELECT state.store_head FROM main.claim_store AS state
             JOIN anchor.claim_store AS anchor USING (singleton, store_id, store_head)
             WHERE state.singleton = 1 AND state.store_id = ?1",
        [store_id],
        |row| row.get(0),
    )?;
    if !identity(&head) {
        return Err(Unavailable);
    }
    state.verify_task_claims(db, anchor, has_written)
}

fn is_retired(db: &Connection, operation: &str) -> Result<bool, Unavailable> {
    let has_retirements = db.prepare(
        "SELECT 1 FROM main.sqlite_schema WHERE type = 'table' AND name = 'stock_note_retirements'",
    )?.exists([])?;
    Ok(has_retirements
        && db
            .prepare("SELECT 1 FROM main.stock_note_retirements WHERE ref = ?")?
            .exists([operation])?)
}

fn fresh_identity() -> Result<String, Unavailable> {
    let mut bytes = [0; 32];
    rand::SecureRandom::fill(&rand::SystemRandom::new(), &mut bytes).map_err(|_| Unavailable)?;
    Ok(BASE64_URL_SAFE_NO_PAD.encode(bytes))
}

fn advance_head(transaction: &Transaction<'_>) -> Result<(), Unavailable> {
    let head = fresh_identity()?;
    for sql in [
        "UPDATE main.claim_store SET store_head = ?1 WHERE singleton = 1",
        "UPDATE anchor.claim_store SET store_head = ?1 WHERE singleton = 1",
    ] {
        if transaction.execute(sql, [&head])? != 1 {
            return Err(Unavailable);
        }
    }
    Ok(())
}

fn identity(value: &str) -> bool {
    value.len() == 43 && opaque_id(value)
}

fn claim_key<const N: usize>(key: &hmac::Key, fields: [&str; N]) -> Option<String> {
    let bytes = serde_json::to_vec(&fields[..]).ok()?;
    Some(BASE64_URL_SAFE_NO_PAD.encode(hmac::sign(key, &bytes)))
}

fn check_header(db: &Connection, schema: &str) -> Result<(), Unavailable> {
    let mode: String = db.pragma_query_value(Some(schema), "journal_mode", |row| row.get(0))?;
    let app: i64 = db.pragma_query_value(Some(schema), "application_id", |row| row.get(0))?;
    let version: i64 = db.pragma_query_value(Some(schema), "user_version", |row| row.get(0))?;
    if mode != "delete" || app != 0 || version != 0 {
        return Err(Unavailable);
    }
    Ok(())
}

// SQLite removes database qualifiers and IF NOT EXISTS from stored CREATE
// statements. The remaining declarations match the installed store.
const CLAIM_STORE: &str = "CREATE TABLE claim_store (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1), store_id TEXT NOT NULL, store_head TEXT NOT NULL
) STRICT";
const ATTEMPT_LOCK: &str = "CREATE TABLE attempt_lock (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), store_id TEXT NOT NULL) STRICT";
const RETIREMENT_SCHEMA: &str = "CREATE TABLE stock_note_retirements (
    ref TEXT PRIMARY KEY REFERENCES note_claims (ref)
) STRICT";
const RETIREMENTS: &str = "CREATE TABLE IF NOT EXISTS main.stock_note_retirements (
    ref TEXT PRIMARY KEY REFERENCES note_claims (ref)
) STRICT";

const STATE_SCHEMA: [(&str, &str); 3] = [
    ("claim_store", CLAIM_STORE),
    ("note_claims", "CREATE TABLE note_claims (
        ref TEXT PRIMARY KEY, scope TEXT NOT NULL, cursor TEXT NOT NULL UNIQUE, intent TEXT NOT NULL,
        resource_name TEXT NOT NULL UNIQUE, uid TEXT NOT NULL UNIQUE,
        phase TEXT NOT NULL CHECK (phase IN ('pending', 'reconciling', 'confirmed', 'rejected', 'denied'))
    ) STRICT"),
    ("note_claims_scope_ref", "CREATE INDEX note_claims_scope_ref ON note_claims (scope, ref)"),
];

const OPTIONAL_STATE_SCHEMA: [(&str, &str); 5] = [
    ("stock_note_retirements", RETIREMENT_SCHEMA),
    (
        "stock_list_generations",
        "CREATE TABLE stock_list_generations (
        ref TEXT PRIMARY KEY REFERENCES note_claims (ref), generation TEXT NOT NULL
    ) STRICT",
    ),
    (
        "stock_note_deletions",
        "CREATE TABLE stock_note_deletions (
        ref TEXT PRIMARY KEY REFERENCES note_claims (ref), revision TEXT NOT NULL,
        phase TEXT NOT NULL CHECK (phase IN ('pending', 'acknowledged'))
    ) STRICT",
    ),
    (
        "note_checkpoints",
        "CREATE TABLE note_checkpoints (
        ref TEXT PRIMARY KEY REFERENCES note_claims (ref), generation TEXT NOT NULL,
        title TEXT NOT NULL, due TEXT NOT NULL, status TEXT NOT NULL, progress TEXT NOT NULL
    ) STRICT",
    ),
    (
        "note_category_checkpoints",
        "CREATE TABLE note_category_checkpoints (
        ref TEXT PRIMARY KEY REFERENCES note_claims (ref), categories TEXT NOT NULL
    ) STRICT",
    ),
];

fn check_schema(
    db: &Connection,
    schema: &str,
    required: &[(&str, &str)],
    optional: &[(&str, &str)],
) -> Result<(), Unavailable> {
    let mut declarations = db.prepare(&format!(
        "SELECT name, sql FROM {schema}.sqlite_schema WHERE sql IS NOT NULL"
    ))?;
    let mut rows = declarations.query([])?;
    let mut required_count = 0;
    while let Some(row) = rows.next()? {
        let name = row.get_ref(0)?.as_str().map_err(|_| Unavailable)?;
        let sql = row.get_ref(1)?.as_str().map_err(|_| Unavailable)?;
        let matches = |(expected_name, expected_sql): &(&str, &str)| {
            name == *expected_name
                && sql
                    .split_ascii_whitespace()
                    .eq(expected_sql.split_ascii_whitespace())
        };
        if required.iter().any(matches) {
            required_count += 1;
        } else if !optional.iter().any(matches) {
            return Err(Unavailable);
        }
    }
    if required_count != required.len() {
        return Err(Unavailable);
    }
    Ok(())
}
