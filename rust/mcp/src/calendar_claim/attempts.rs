// SPDX-License-Identifier: AGPL-3.0-only

//! Serialize native calendar mutation attempts in the anchored stores.

use std::sync::{Arc, Weak};

use ring::hmac;
use serde::Serialize;

use rusqlite::{Connection, OptionalExtension as _, Row, Transaction, TransactionBehavior, params};

use super::setup::{SetupLock, SetupStore};
use super::{CalendarClaim, ClaimStatus, Observation, advance_head, fresh_identity, identity};
use crate::private_storage::{CalendarReadMarker, LOCK_WAIT, Unavailable};

const SELECT: &str =
    "SELECT scope, ref, cursor, intent, uid, resource_name, phase FROM main.note_claims";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phase {
    Pending,
    Reconciling,
    Confirmed,
    Rejected,
    Denied,
}

impl Phase {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(Self::Pending),
            "reconciling" => Some(Self::Reconciling),
            "confirmed" => Some(Self::Confirmed),
            "rejected" => Some(Self::Rejected),
            "denied" => Some(Self::Denied),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Reconciling => "reconciling",
            Self::Confirmed => "confirmed",
            Self::Rejected => "rejected",
            Self::Denied => "denied",
        }
    }
}

pub(crate) struct Record {
    pub scope: String,
    pub reference: String,
    pub cursor: String,
    pub intent: String,
    pub uid: String,
    pub name: String,
    pub phase: Phase,
}

impl Record {
    fn valid(&self) -> bool {
        [
            &self.scope,
            &self.reference,
            &self.cursor,
            &self.intent,
            &self.uid,
        ]
        .into_iter()
        .all(|field| identity(field))
            && self.name.strip_suffix(".ics").is_some_and(identity)
    }

    pub(super) fn decode(row: &Row<'_>) -> rusqlite::Result<Self> {
        let phase: String = row.get(6)?;
        let phase = Phase::parse(&phase).ok_or(rusqlite::Error::InvalidQuery)?;
        let record = Self {
            scope: row.get(0)?,
            reference: row.get(1)?,
            cursor: row.get(2)?,
            intent: row.get(3)?,
            uid: row.get(4)?,
            name: row.get(5)?,
            phase,
        };
        record
            .valid()
            .then_some(record)
            .ok_or(rusqlite::Error::InvalidQuery)
    }
}

// Retain the property order in legacy authenticated inputs.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CalendarReferenceScope<'a> {
    pub(crate) owner_id: &'a str,
    pub(crate) connection_id: &'a str,
    pub(crate) mailbox_id: &'a str,
}

pub(crate) struct CalendarAttemptIdentity<'a> {
    pub(crate) scope: CalendarReferenceScope<'a>,
    pub(crate) principal: &'a str,
}

impl CalendarAttemptIdentity<'_> {
    pub(crate) fn key(
        &self,
        reference_key: &[u8; 32],
        origin: &str,
        collection: &str,
    ) -> Option<hmac::Key> {
        let path = format!("{}/Calendar/{collection}/", self.principal);
        let bytes = serde_json::to_vec(&(
            "ponsonby/calendar/v1",
            &self.scope,
            origin,
            path,
            "references",
        ))
        .ok()?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, reference_key);
        Some(hmac::Key::new(
            hmac::HMAC_SHA256,
            hmac::sign(&key, &bytes).as_ref(),
        ))
    }
}

/// The dedicated attempt database stays reserved across the bounded
/// operation. Dropping its connection rolls back this lock-only transaction.
/// Grant and paired-store transactions live only inside individual calls.
pub(crate) struct Attempts<'a>(AttemptOwner<'a>);

enum AttemptOwner<'a> {
    Combined(CombinedAttempts<'a>),
    Existing {
        store: &'a SetupStore,
        policy_current: &'a dyn Fn() -> bool,
        lock: SetupLock<'a>,
    },
}

struct CombinedAttempts<'a> {
    claim: &'a CalendarClaim,
    lock: Connection,
    marker: Weak<CalendarReadMarker>,
}

impl CalendarClaim {
    pub(crate) fn lock_attempts(&self) -> Option<Attempts<'_>> {
        let state = self.observation.lock().ok()?;
        let Observation::Active { marker, .. } = &*state else {
            return None;
        };
        marker.verify(&self.anchor).ok()?;
        let lock = self.attempt_lock.connect_task_attempt_writer().ok()?;
        lock.execute_batch("BEGIN IMMEDIATE").ok()?;
        let attempts = CombinedAttempts {
            claim: self,
            lock,
            marker: Arc::downgrade(marker),
        };
        attempts.checked_lock()?;
        let mut db = self.state.connect_task_claims(&self.anchor, false).ok()?;
        let read = db.transaction().ok()?;
        attempts.active_pair(&read)?;
        Some(Attempts(AttemptOwner::Combined(attempts)))
    }
}

impl<'a> Attempts<'a> {
    pub(crate) fn open_existing(
        store: &'a SetupStore,
        policy_current: &'a dyn Fn() -> bool,
    ) -> Option<Self> {
        let lock = store.lock()?;
        (policy_current() && store.is_current()).then_some(Self(AttemptOwner::Existing {
            store,
            policy_current,
            lock,
        }))
    }

    pub(crate) fn get(&self, scope: &str, reference: &str) -> Option<Option<Record>> {
        if !identity(scope) || !identity(reference) {
            return None;
        }
        self.read(|db| {
            db.query_row(
                &format!("{SELECT} WHERE scope = ?1 AND ref = ?2"),
                [scope, reference],
                Record::decode,
            )
            .optional()
        })
    }

    pub(crate) fn cursor(&self, cursor: &str) -> Option<Option<Record>> {
        if !identity(cursor) {
            return None;
        }
        self.read(|db| {
            db.query_row(
                &format!("{SELECT} WHERE cursor = ?1"),
                [cursor],
                Record::decode,
            )
            .optional()
        })
    }

    pub(crate) fn interrupted(&self, scope: &str) -> Option<bool> {
        if !identity(scope) {
            return None;
        }
        self.read(|db| {
            db.query_row(
                &format!("{SELECT} WHERE scope = ?1 AND phase = 'reconciling' LIMIT 1"),
                [scope],
                Record::decode,
            )
            .optional()
            .map(|record| record.is_some())
        })
    }

    pub(crate) fn reserve(
        &self,
        scope: &str,
        reference: &str,
        cursor: &str,
        intent: &str,
        phase: Phase,
    ) -> Option<Record> {
        self.reserve_when(scope, reference, cursor, intent, phase, |_| true)
    }

    pub(super) fn reserve_when(
        &self,
        scope: &str,
        reference: &str,
        cursor: &str,
        intent: &str,
        phase: Phase,
        current: impl FnOnce(&Connection) -> bool,
    ) -> Option<Record> {
        if !matches!(phase, Phase::Pending | Phase::Reconciling) {
            return None;
        }
        if ![scope, reference, cursor, intent].into_iter().all(identity) {
            return None;
        }
        let record = Record {
            scope: scope.to_owned(),
            reference: reference.to_owned(),
            cursor: cursor.to_owned(),
            intent: intent.to_owned(),
            uid: fresh_identity().ok()?,
            name: format!("{}.ics", fresh_identity().ok()?),
            phase,
        };
        self.write(|db| {
            if !current(db) || db.execute(
                "INSERT INTO main.note_claims (scope, ref, cursor, intent, uid, resource_name, phase)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![scope, reference, cursor, intent, record.uid, record.name, phase.as_str()],
            )? != 1 {
                return Err(Unavailable);
            }
            Ok(record)
        })
    }

    pub(crate) fn transition(&self, record: &Record, next: Phase) -> Option<()> {
        let allowed = matches!(
            (record.phase, next),
            (
                Phase::Pending,
                Phase::Reconciling | Phase::Rejected | Phase::Denied
            ) | (
                Phase::Reconciling,
                Phase::Confirmed | Phase::Rejected | Phase::Denied
            )
        );
        if !allowed || !record.valid() {
            return None;
        }
        self.write(|db| {
            if db.execute(
                "UPDATE main.note_claims SET phase = ?1
                 WHERE scope = ?2 AND ref = ?3 AND cursor = ?4 AND intent = ?5
                   AND uid = ?6 AND resource_name = ?7 AND phase = ?8",
                params![
                    next.as_str(),
                    record.scope,
                    record.reference,
                    record.cursor,
                    record.intent,
                    record.uid,
                    record.name,
                    record.phase.as_str()
                ],
            )? != 1
            {
                return Err(Unavailable);
            }
            Ok(())
        })
    }

    pub(super) fn read<T>(
        &self,
        use_record: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Option<T> {
        match &self.0 {
            AttemptOwner::Combined(attempts) => attempts.read(use_record),
            AttemptOwner::Existing {
                store,
                policy_current,
                lock,
            } => {
                if !lock.is_current() || !policy_current() {
                    return None;
                }
                let read = store.read(|db| Ok(use_record(db)?))?;
                (lock.is_current() && policy_current()).then_some(read)
            }
        }
    }

    pub(super) fn write<T>(
        &self,
        change: impl FnOnce(&Connection) -> Result<T, Unavailable>,
    ) -> Option<T> {
        match &self.0 {
            AttemptOwner::Combined(attempts) => attempts.write(change),
            AttemptOwner::Existing {
                policy_current,
                lock,
                ..
            } => lock.write(policy_current, change),
        }
    }
}

impl CombinedAttempts<'_> {
    fn check_observation(&self, state: &Observation) -> Option<()> {
        let Observation::Active { marker, .. } = state else {
            return None;
        };
        if !self.marker.ptr_eq(&Arc::downgrade(marker)) {
            return None;
        }
        marker.verify(&self.claim.anchor).ok()
    }

    fn checked_lock(&self) -> Option<()> {
        if self.lock.is_autocommit() {
            return None;
        }
        self.claim.check_attempt_lock(&self.lock).ok()
    }

    fn active_pair(&self, db: &Transaction<'_>) -> Option<()> {
        matches!(self.claim.check_claim(db), Ok(ClaimStatus::Active)).then_some(())
    }

    pub(super) fn read<T>(
        &self,
        use_record: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Option<T> {
        let state = self.claim.observation.lock().ok()?;
        self.check_observation(&state)?;
        self.checked_lock()?;
        let mut db = self
            .claim
            .state
            .connect_task_claims(&self.claim.anchor, false)
            .ok()?;
        let read = db.transaction().ok()?;
        self.active_pair(&read)?;
        let result = use_record(&read).ok()?;
        self.checked_lock()?;
        self.claim
            .state
            .verify_task_claims(&read, &self.claim.anchor, false)
            .ok()?;
        self.check_observation(&state)?;
        Some(result)
    }

    pub(super) fn write<T>(
        &self,
        change: impl FnOnce(&Connection) -> Result<T, Unavailable>,
    ) -> Option<T> {
        let state = self.claim.observation.lock().ok()?;
        self.check_observation(&state)?;
        self.checked_lock()?;
        let mut reader = self
            .claim
            .state
            .connect_task_claims(&self.claim.anchor, false)
            .ok()?;
        let read = reader.transaction().ok()?;
        self.active_pair(&read)?;
        // Pin the checked DELETE mode while the writer reserves both stores.
        // Do not wait for another writer whose commit our read locks could block.
        let mut writer = self
            .claim
            .state
            .connect_task_claims(&self.claim.anchor, true)
            .ok()?;
        let write = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .ok()?;
        self.active_pair(&write)?;
        read.rollback().ok()?;
        drop(reader);

        write.busy_timeout(LOCK_WAIT).ok()?;
        let result = change(&write).ok()?;
        advance_head(&write).ok()?;
        self.checked_lock()?;
        self.check_observation(&state)?;
        self.claim
            .state
            .verify_task_claims(&write, &self.claim.anchor, true)
            .ok()?;
        write.commit().ok()?;
        Some(result)
    }
}
