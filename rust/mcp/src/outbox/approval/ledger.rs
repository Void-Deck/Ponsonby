// SPDX-License-Identifier: AGPL-3.0-only

use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use rusqlite::{Connection, MAIN_DB, OptionalExtension, Transaction, TransactionBehavior, params};
use subtle::ConstantTimeEq;

use super::{
    ApprovalError, ApprovalId, ApprovalState, Cancellation, FreshDraft, ReviewStamp, SavedDraft,
    Submission, SubmissionOutcome, fingerprint, holder_fingerprint, message,
};
use crate::private_storage::LOCK_WAIT;

const SCHEMA_VERSION: i64 = 1;
// Use the same CREATE statements for initialization and sqlite_schema readback.
const STORE_TABLE: &str = "CREATE TABLE approval_store (
                 singleton INTEGER PRIMARY KEY CHECK (singleton=1),
                 proof BLOB NOT NULL CHECK (length(proof)=32)
             ) STRICT";
const APPROVAL_TABLE: &str = "CREATE TABLE send_approval (
                 id BLOB PRIMARY KEY NOT NULL CHECK (length(id)=32),
                 holder BLOB NOT NULL CHECK (length(holder)=32),
                 draft BLOB NOT NULL CHECK (length(draft)=32),
                 snapshot BLOB NOT NULL CHECK (length(snapshot)=32),
                 created_at INTEGER NOT NULL CHECK (created_at>=0),
                 expires_at INTEGER NOT NULL CHECK (expires_at>created_at),
                 state TEXT NOT NULL CHECK (state IN ('pending', 'declined', 'withdrawn',
                    'expired', 'invalidated', 'attempted', 'accepted', 'rejected', 'unknown'))
             ) STRICT";
const EXCLUSIVE_DRAFT_INDEX: &str = "CREATE UNIQUE INDEX exclusive_draft ON send_approval(draft)
                 WHERE state IN ('pending', 'attempted', 'accepted', 'unknown')";

enum RecordedState {
    Pending,
    Declined,
    Withdrawn,
    Expired,
    Invalidated,
    Attempted,
    Accepted,
    Rejected,
    Unknown,
}

impl RecordedState {
    fn read(value: &str) -> Result<Self, rusqlite::Error> {
        match value {
            "pending" => Ok(Self::Pending),
            "declined" => Ok(Self::Declined),
            "withdrawn" => Ok(Self::Withdrawn),
            "expired" => Ok(Self::Expired),
            "invalidated" => Ok(Self::Invalidated),
            "attempted" => Ok(Self::Attempted),
            "accepted" => Ok(Self::Accepted),
            "rejected" => Ok(Self::Rejected),
            "unknown" => Ok(Self::Unknown),
            _ => Err(rusqlite::Error::InvalidQuery),
        }
    }

    fn name(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Declined => "declined",
            Self::Withdrawn => "withdrawn",
            Self::Expired => "expired",
            Self::Invalidated => "invalidated",
            Self::Attempted => "attempted",
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Unknown => "unknown",
        }
    }

    fn state_at(&self, in_window: bool) -> ApprovalState {
        match self {
            Self::Pending if in_window => ApprovalState::Pending,
            Self::Pending | Self::Expired => ApprovalState::Expired,
            Self::Declined => ApprovalState::Declined,
            Self::Withdrawn => ApprovalState::Withdrawn,
            Self::Invalidated => ApprovalState::Invalidated,
            Self::Attempted | Self::Unknown => ApprovalState::OutcomeUnknown,
            Self::Accepted => ApprovalState::Accepted,
            Self::Rejected => ApprovalState::Rejected,
        }
    }
}

struct Request {
    id: [u8; 32],
    snapshot: [u8; 32],
    created_at: i64,
    expires_at: i64,
    state: RecordedState,
}

impl Request {
    fn for_holder(
        db: &Connection,
        key: &hmac::Key,
        id: &ApprovalId,
        holder: &str,
    ) -> Result<Self, ApprovalError> {
        let id = fingerprint(key, b"request-id", &[id.as_str().as_bytes()]);
        let holder = holder_fingerprint(key, holder);
        db.query_row(
            "SELECT snapshot, created_at, expires_at, state
             FROM main.send_approval WHERE id=?1 AND holder=?2",
            params![id, holder],
            |row| {
                Ok(Self {
                    id,
                    snapshot: row.get(0)?,
                    created_at: row.get(1)?,
                    expires_at: row.get(2)?,
                    state: RecordedState::read(&row.get::<_, String>(3)?)?,
                })
            },
        )
        .optional()?
        .ok_or(ApprovalError::Denied)
    }

    fn require_pending(&self) -> Result<(), ApprovalError> {
        if !matches!(self.state, RecordedState::Pending) {
            return Err(ApprovalError::Closed);
        }
        Ok(())
    }

    fn require_review(&self, key: &hmac::Key, review: &ReviewStamp) -> Result<(), ApprovalError> {
        self.require_pending()?;
        let expected = self.stamp(key);
        if !bool::from(
            expected
                .as_str()
                .as_bytes()
                .ct_eq(review.as_str().as_bytes()),
        ) {
            return Err(ApprovalError::Denied);
        }
        Ok(())
    }

    fn matches(&self, key: &hmac::Key, live: &FreshDraft<'_>) -> bool {
        live.binding(key)
            .is_some_and(|binding| bool::from(self.snapshot.ct_eq(&binding.snapshot)))
    }

    fn stamp(&self, key: &hmac::Key) -> ReviewStamp {
        let stamp = fingerprint(key, b"review-stamp", &[&self.id, &self.snapshot]);
        ReviewStamp(message::hex(&stamp))
    }

    fn state_at(&self, now: i64) -> ApprovalState {
        self.state
            .state_at((self.created_at..self.expires_at).contains(&now))
    }

    fn leave_pending(&self, db: &Connection, state: &RecordedState) -> Result<(), ApprovalError> {
        let changed = db.execute(
            "UPDATE main.send_approval SET state=?2 WHERE id=?1 AND state='pending'",
            params![self.id, state.name()],
        )?;
        if changed != 1 {
            return Err(ApprovalError::Closed);
        }
        Ok(())
    }
}

impl From<rusqlite::Error> for ApprovalError {
    fn from(_: rusqlite::Error) -> Self {
        Self::Unavailable
    }
}

/// A dedicated file-backed database. The caller owns its private file and the stable secret key.
pub struct ApprovalLedger {
    connection: Connection,
    key: hmac::Key,
    schema_cookie: i64,
}

impl ApprovalLedger {
    /// Initialize an intentionally created empty database; never use to recover missing state.
    pub fn initialize(mut connection: Connection, key: &[u8; 32]) -> Result<Self, ApprovalError> {
        Self::configure(&connection)?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, key);
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let schema_cookie = Self::create_schema(&tx, &key)?;
        tx.commit()?;
        Ok(Self {
            connection,
            key,
            schema_cookie,
        })
    }

    pub(super) fn create_schema(
        tx: &Transaction<'_>,
        key: &hmac::Key,
    ) -> Result<i64, ApprovalError> {
        Self::verify_namespaces(tx)?;
        let empty: bool = tx.query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM main.sqlite_schema)",
            [],
            |row| row.get(0),
        )?;
        let version: i64 = tx.pragma_query_value(Some("main"), "user_version", |row| row.get(0))?;
        if !empty || version != 0 {
            return Err(ApprovalError::Unavailable);
        }
        tx.execute(STORE_TABLE, [])?;
        tx.execute(APPROVAL_TABLE, [])?;
        tx.execute(EXCLUSIVE_DRAFT_INDEX, [])?;
        tx.pragma_update(Some("main"), "user_version", SCHEMA_VERSION)?;
        tx.execute(
            "INSERT INTO main.approval_store VALUES (1, ?1)",
            [fingerprint(key, b"store-proof", &[])],
        )?;
        Self::verify_database(tx, key)
    }

    /// Run once per service start, never when opening another request connection.
    pub(super) fn start_service(&mut self, max_bytes: usize) -> Result<(), ApprovalError> {
        // Refuse growth beyond what offline verification can read back.
        let page_size: u32 =
            self.connection
                .pragma_query_value(Some("main"), "page_size", |row| row.get(0))?;
        let limit = u32::try_from(max_bytes)
            .ok()
            .and_then(|size| size.checked_div(page_size))
            .ok_or(ApprovalError::Unavailable)?;
        let actual: u32 = self.connection.pragma_update_and_check(
            Some("main"),
            "max_page_count",
            limit,
            |row| row.get(0),
        )?;
        if limit == 0 || actual != limit {
            return Err(ApprovalError::Unavailable);
        }
        let tx = Self::write(&mut self.connection, &self.key, self.schema_cookie)?;
        tx.execute(
            "UPDATE main.send_approval SET state='invalidated' WHERE state='pending'",
            [],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(super) fn close(
        self,
        file: &crate::private_storage::DatabaseFile,
    ) -> Result<(), ApprovalError> {
        file.verify_connection(&self.connection)
            .map_err(|_| ApprovalError::Unavailable)?;
        self.connection
            .close()
            .map_err(|_| ApprovalError::Unavailable)
    }

    pub fn open(connection: Connection, key: &[u8; 32]) -> Result<Self, ApprovalError> {
        Self::configure(&connection)?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, key);
        let tx = connection.unchecked_transaction()?;
        let schema_cookie = Self::verify_database(&tx, &key)?;
        tx.commit()?;
        Ok(Self {
            connection,
            key,
            schema_cookie,
        })
    }

    fn verify_namespaces(db: &Connection) -> Result<(), ApprovalError> {
        let mut query = db.prepare("PRAGMA database_list")?;
        let mut databases = query.query([])?;
        while let Some(database) = databases.next()? {
            let name: String = database.get(1)?;
            if !matches!(name.as_str(), "main" | "temp") {
                return Err(ApprovalError::Unavailable);
            }
        }
        let temp_empty: bool = db.query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM temp.sqlite_schema)",
            [],
            |row| row.get(0),
        )?;
        if !temp_empty {
            return Err(ApprovalError::Unavailable);
        }
        Ok(())
    }

    fn verify_database(db: &Connection, key: &hmac::Key) -> Result<i64, ApprovalError> {
        Self::verify_namespaces(db)?;
        let version: i64 = db.pragma_query_value(Some("main"), "user_version", |row| row.get(0))?;
        if version != SCHEMA_VERSION {
            return Err(ApprovalError::Unavailable);
        }
        let exact_schema: bool = db.query_row(
            "SELECT count(*)=4 AND min(rootpage)>1
             AND count(*) FILTER (WHERE type='table' AND name='approval_store'
                 AND tbl_name='approval_store' AND sql=?1)=1
             AND count(*) FILTER (WHERE type='table' AND name='send_approval'
                 AND tbl_name='send_approval' AND sql=?2)=1
             AND count(*) FILTER (WHERE type='index' AND name='exclusive_draft'
                 AND tbl_name='send_approval' AND sql=?3)=1
             AND count(*) FILTER (WHERE type='index' AND name='sqlite_autoindex_send_approval_1'
                 AND tbl_name='send_approval' AND sql IS NULL)=1
             FROM main.sqlite_schema",
            [STORE_TABLE, APPROVAL_TABLE, EXCLUSIVE_DRAFT_INDEX],
            |row| row.get(0),
        )?;
        if !exact_schema {
            return Err(ApprovalError::Unavailable);
        }
        let proof: [u8; 32] = db.query_row(
            "SELECT proof FROM main.approval_store WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        if !bool::from(proof.ct_eq(&fingerprint(key, b"store-proof", &[]))) {
            return Err(ApprovalError::Unavailable);
        }
        Ok(db.pragma_query_value(Some("main"), "schema_version", |row| row.get(0))?)
    }

    fn require_unchanged(
        transaction: &Transaction<'_>,
        key: &hmac::Key,
        schema_cookie: i64,
    ) -> Result<(), ApprovalError> {
        if Self::verify_database(transaction, key)? != schema_cookie {
            return Err(ApprovalError::Unavailable);
        }
        Ok(())
    }

    fn write<'connection>(
        connection: &'connection mut Connection,
        key: &hmac::Key,
        schema_cookie: i64,
    ) -> Result<Transaction<'connection>, ApprovalError> {
        // The same writer lock protects the schema check and the approval update.
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::require_unchanged(&tx, key, schema_cookie)?;
        Ok(tx)
    }

    fn read_request(&self, id: &ApprovalId, holder_id: &str) -> Result<Request, ApprovalError> {
        let tx = self.connection.unchecked_transaction()?;
        Self::require_unchanged(&tx, &self.key, self.schema_cookie)?;
        let request = Request::for_holder(&tx, &self.key, id, holder_id)?;
        tx.commit()?;
        Ok(request)
    }

    fn configure(db: &Connection) -> Result<(), ApprovalError> {
        let on_disk = db.path().is_some_and(|path| !path.is_empty());
        if !on_disk || !db.is_autocommit() || db.is_readonly(MAIN_DB)? {
            return Err(ApprovalError::Unavailable);
        }
        db.busy_timeout(LOCK_WAIT)?;
        db.execute_batch(
            "PRAGMA trusted_schema=OFF; PRAGMA writable_schema=OFF;
             PRAGMA ignore_check_constraints=OFF; PRAGMA main.synchronous=EXTRA; PRAGMA fullfsync=ON;",
        )?;
        let journal: String =
            db.pragma_query_value(Some("main"), "journal_mode", |row| row.get(0))?;
        if !matches!(journal.as_str(), "delete" | "truncate" | "persist" | "wal") {
            return Err(ApprovalError::Unavailable);
        }
        Ok(())
    }

    /// Record a request only with fresh authority for the caller's expected revision.
    pub fn request<'a>(
        &mut self,
        expected_revision: &str,
        expires_at: i64,
        fresh: impl FnOnce() -> Option<FreshDraft<'a>>,
    ) -> Result<ApprovalId, ApprovalError> {
        let tx = Self::write(&mut self.connection, &self.key, self.schema_cookie)?;
        let live = fresh().ok_or(ApprovalError::Changed)?;
        let binding = live.binding(&self.key).ok_or(ApprovalError::Changed)?;
        if live.saved.reference.revision != expected_revision {
            return Err(ApprovalError::Changed);
        }
        if live.now < 0 || expires_at <= live.now {
            return Err(ApprovalError::Closed);
        }

        tx.execute(
            "UPDATE main.send_approval SET state='expired'
             WHERE draft=?1 AND state='pending' AND expires_at<=?2",
            params![binding.managed_root, live.now],
        )?;
        let reserved: bool = tx.query_row(
            "SELECT EXISTS(
                 SELECT 1 FROM main.send_approval
                 WHERE draft=?1 AND state IN ('pending', 'attempted', 'accepted', 'unknown'))",
            [binding.managed_root],
            |row| row.get(0),
        )?;
        if reserved {
            return Err(ApprovalError::AlreadyRequested);
        }
        let mut random = [0; 32];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| ApprovalError::Unavailable)?;
        let id = ApprovalId(message::hex(&random));
        let record = fingerprint(&self.key, b"request-id", &[id.as_str().as_bytes()]);
        let inserted = tx.execute(
            "INSERT INTO main.send_approval (id, holder, draft, snapshot, created_at, expires_at, state)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending')",
            params![
                record,
                binding.holder,
                binding.managed_root,
                binding.snapshot,
                live.now,
                expires_at
            ],
        )?;
        if inserted != 1 {
            return Err(ApprovalError::Unavailable);
        }
        tx.commit()?;
        Ok(id)
    }

    /// Check a request using a separately authenticated holder and trusted clock.
    pub fn status(
        &self,
        id: &ApprovalId,
        holder_id: &str,
        now: i64,
    ) -> Result<ApprovalState, ApprovalError> {
        Ok(self.read_request(id, holder_id)?.state_at(now))
    }

    /// Inspect the exact current snapshot without changing the request or acquiring a claim.
    pub fn review<'a>(
        &self,
        id: &ApprovalId,
        holder_id: &str,
        fresh: impl FnOnce() -> Option<FreshDraft<'a>>,
    ) -> Result<ReviewStamp, ApprovalError> {
        self.read_request(id, holder_id)?.require_pending()?;
        let live = fresh().ok_or(ApprovalError::Changed)?;
        let request = self.read_request(id, holder_id)?;
        if request.state_at(live.now) != ApprovalState::Pending {
            return Err(ApprovalError::Closed);
        }
        if !request.matches(&self.key, &live) {
            return Err(ApprovalError::Changed);
        }
        Ok(request.stamp(&self.key))
    }

    /// Unlike a holder withdrawing an outstanding request directly, a
    /// decision from an old review must never act on renewed authority.
    pub(crate) fn decline_reviewed<'a>(
        &mut self,
        id: &ApprovalId,
        holder_id: &str,
        review: &ReviewStamp,
        fresh: impl FnOnce() -> Option<FreshDraft<'a>>,
    ) -> Result<(), ApprovalError> {
        let tx = Self::write(&mut self.connection, &self.key, self.schema_cookie)?;
        let request = Request::for_holder(&tx, &self.key, id, holder_id)?;
        request.require_review(&self.key, review)?;
        let live = fresh().ok_or(ApprovalError::Changed)?;
        if request.state_at(live.now) != ApprovalState::Pending {
            return Err(ApprovalError::Closed);
        }
        if !request.matches(&self.key, &live) {
            return Err(ApprovalError::Changed);
        }
        request.leave_pending(&tx, &RecordedState::Declined)?;
        tx.commit()?;
        Ok(())
    }

    pub fn cancel(
        &mut self,
        id: &ApprovalId,
        holder_id: &str,
        now: i64,
        cancellation: Cancellation,
    ) -> Result<(), ApprovalError> {
        let tx = Self::write(&mut self.connection, &self.key, self.schema_cookie)?;
        let request = Request::for_holder(&tx, &self.key, id, holder_id)?;
        if request.state_at(now) != ApprovalState::Pending {
            return Err(ApprovalError::Closed);
        }
        let state = match cancellation {
            Cancellation::Decline => RecordedState::Declined,
            Cancellation::Withdraw => RecordedState::Withdrawn,
        };
        request.leave_pending(&tx, &state)?;
        tx.commit()?;
        Ok(())
    }

    /// Call only from the authenticated holder's explicit approval action.
    /// The fresh check runs under the writer lock and must be bounded and non-reentrant.
    pub fn begin_submission<'a>(
        &mut self,
        id: &ApprovalId,
        holder_id: &str,
        review: &ReviewStamp,
        fresh: impl FnOnce() -> Option<FreshDraft<'a>>,
    ) -> Result<Submission, ApprovalError> {
        self.claim_snapshot(id, holder_id, review, fresh)
            .map(|(submission, _)| submission)
    }

    pub(super) fn claim_snapshot<'a>(
        &mut self,
        id: &ApprovalId,
        holder_id: &str,
        review: &ReviewStamp,
        fresh: impl FnOnce() -> Option<FreshDraft<'a>>,
    ) -> Result<(Submission, &'a SavedDraft<'a>), ApprovalError> {
        let tx = Self::write(&mut self.connection, &self.key, self.schema_cookie)?;
        let request = Request::for_holder(&tx, &self.key, id, holder_id)?;
        request.require_review(&self.key, review)?;

        let approved = match fresh() {
            Some(live) if live.now < request.created_at => return Err(ApprovalError::Closed),
            Some(live) if live.now >= request.expires_at => {
                Err((RecordedState::Expired, ApprovalError::Closed))
            }
            Some(live) if request.matches(&self.key, &live) => Ok(live.saved),
            _ => Err((RecordedState::Invalidated, ApprovalError::Changed)),
        };
        let state = match &approved {
            Ok(_) => &RecordedState::Attempted,
            Err((state, _)) => state,
        };
        request.leave_pending(&tx, state)?;
        // No claim can escape before the irreversible transition is durable.
        tx.commit()?;
        approved
            .map(|saved| (Submission { record: request.id }, saved))
            .map_err(|(_, error)| error)
    }

    /// Check the same durable claim again after the SMTP envelope exchange.
    /// An already claimed request is no longer eligible for a second claim.
    #[cfg(feature = "approval-rehearsal")]
    pub(crate) fn may_release_message(
        &self,
        submission: &Submission,
        id: &ApprovalId,
        live: &FreshDraft<'_>,
    ) -> bool {
        self.read_request(id, &live.scope.owner_id)
            .is_ok_and(|request| {
                matches!(request.state, RecordedState::Attempted)
                    && request.id == submission.record
                    && (request.created_at..request.expires_at).contains(&live.now)
                    && request.matches(&self.key, live)
            })
    }

    /// Consume the in-process claim. A failed settlement leaves no reusable authorization.
    pub fn finish(
        &mut self,
        submission: Submission,
        outcome: SubmissionOutcome,
    ) -> Result<(), ApprovalError> {
        let state = match outcome {
            SubmissionOutcome::Accepted | SubmissionOutcome::AcceptedWithCopy(_) => {
                RecordedState::Accepted
            }
            SubmissionOutcome::Rejected => RecordedState::Rejected,
            SubmissionOutcome::Unknown => RecordedState::Unknown,
        };
        let tx = Self::write(&mut self.connection, &self.key, self.schema_cookie)?;
        let changed = tx.execute(
            "UPDATE main.send_approval SET state=?2 WHERE id=?1 AND state='attempted'",
            params![submission.record, state.name()],
        )?;
        if changed != 1 {
            return Err(ApprovalError::Closed);
        }
        tx.commit()?;
        Ok(())
    }
}
