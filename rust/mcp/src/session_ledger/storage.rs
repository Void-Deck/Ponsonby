// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    path::Path,
    thread,
    time::{Duration, Instant},
};

use rusqlite::{Connection, Error, ErrorCode, Transaction, TransactionBehavior};

use super::{LedgerUnavailable, accounts, hash_fields, mail_consent};
use crate::{
    private_storage::{Database, DatabaseFile, LOCK_WAIT, Unavailable},
    request_budget,
};

const MAILBOX_SCHEMA: i64 = 3;
const SERVER_SCHEMA: i64 = 4;
const MIXED_SCHEMA: i64 = 5;
const EXTENDED_SERVER: i64 = 6;
const EXTENDED_MIXED: i64 = 7;
const OWNER_SERVER: i64 = 8;
const OWNER_MIXED: i64 = 9;
const EXTENDED_OWNER_SERVER: i64 = 10;
const EXTENDED_OWNER_MIXED: i64 = 11;

/// Upgrade only when a new consent needs more than the initial two flags.
/// This runs in the same transaction as approval and preserves all sessions.
pub(super) fn ensure_account_capacity(db: &Transaction<'_>) -> Result<(), LedgerUnavailable> {
    let next = match check_schema(db)? {
        SERVER_SCHEMA => EXTENDED_SERVER,
        MIXED_SCHEMA => EXTENDED_MIXED,
        OWNER_SERVER => EXTENDED_OWNER_SERVER,
        OWNER_MIXED => EXTENDED_OWNER_MIXED,
        EXTENDED_SERVER | EXTENDED_MIXED | EXTENDED_OWNER_SERVER | EXTENDED_OWNER_MIXED => {
            return Ok(());
        }
        _ => return Err(LedgerUnavailable),
    };
    db.execute_batch(include_str!("accounts/expand.sql"))?;
    db.pragma_update(None, "user_version", next)?;
    if check_schema(db)? != next {
        return Err(LedgerUnavailable);
    }
    check_integrity(db)
}

pub(super) fn has_mixed_schema(db: &Connection) -> Result<bool, LedgerUnavailable> {
    let version: i64 = db.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    Ok(is_mixed_schema(version))
}

pub(super) fn is_mixed_schema(version: i64) -> bool {
    matches!(Profile::for_version(version), Some(Profile::Mixed { .. }))
}

pub(super) fn require_active_request() -> Result<(), LedgerUnavailable> {
    request_budget::is_active()
        .then_some(())
        .ok_or(LedgerUnavailable)
}

fn commit_while_active(transaction: Transaction<'_>) -> Result<(), LedgerUnavailable> {
    const RETRY: Duration = Duration::from_millis(5);
    let busy_ms: i64 = transaction.query_row("PRAGMA busy_timeout", [], |row| row.get(0))?;
    let busy_ms = u64::try_from(busy_ms).map_err(|_| LedgerUnavailable)?;
    let wait = LOCK_WAIT.min(Duration::from_millis(busy_ms));
    let deadline = Instant::now() + wait;
    transaction.busy_timeout(Duration::ZERO)?;
    loop {
        require_active_request()?;
        // A busy COMMIT leaves the transaction active. Use a nonblocking
        // attempt so each retry can check the connection first. Dropping this
        // transaction with an error rolls back the staged credential change.
        match transaction.execute_batch("COMMIT") {
            Err(Error::SqliteFailure(error, _))
                if error.code == ErrorCode::DatabaseBusy && Instant::now() < deadline =>
            {
                thread::sleep(RETRY.min(deadline.saturating_duration_since(Instant::now())));
            }
            result => return Ok(result?),
        }
    }
}

impl From<Unavailable> for LedgerUnavailable {
    fn from(_: Unavailable) -> Self {
        Self
    }
}

pub(super) struct LedgerFile {
    database: DatabaseFile,
    installed: Option<crate::grant_snapshot::installed::Current>,
    profile: Profile,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Profile {
    Mailbox,
    Mixed { mailbox_owners: bool },
    Server { mailbox_owners: bool },
}

impl Profile {
    fn for_version(version: i64) -> Option<Self> {
        match version {
            1..=MAILBOX_SCHEMA => Some(Self::Mailbox),
            MIXED_SCHEMA | EXTENDED_MIXED => Some(Self::Mixed {
                mailbox_owners: false,
            }),
            SERVER_SCHEMA | EXTENDED_SERVER => Some(Self::Server {
                mailbox_owners: false,
            }),
            OWNER_MIXED | EXTENDED_OWNER_MIXED => Some(Self::Mixed {
                mailbox_owners: true,
            }),
            OWNER_SERVER | EXTENDED_OWNER_SERVER => Some(Self::Server {
                mailbox_owners: true,
            }),
            _ => None,
        }
    }

    fn supports(self, version: i64) -> bool {
        Self::for_version(version) == Some(self)
    }

    fn mailbox_owners(self) -> bool {
        match self {
            Self::Mailbox => false,
            Self::Mixed { mailbox_owners } | Self::Server { mailbox_owners } => mailbox_owners,
        }
    }
}

impl super::SessionLedger {
    pub(crate) fn pin_installation(&mut self, current: crate::grant_snapshot::installed::Current) {
        self.file.installed = Some(current);
    }

    pub(crate) fn verify_installation(&self) -> Result<(), LedgerUnavailable> {
        self.file.verify_installation()
    }

    /// Enable the mixed profile while the owner holds the grant read lock.
    /// Preserve the entire mailbox ledger and verify both consent records
    /// before publishing the new profile in memory.
    pub(crate) fn enable_multi_mailbox(
        &mut self,
        mail_key: &[u8; 32],
        is_current: impl Fn() -> bool,
    ) -> Result<(), LedgerUnavailable> {
        if self.is_server() {
            return Err(LedgerUnavailable);
        }
        let profile = self.file.write_in(
            &self.holder,
            |version| {
                version == MAILBOX_SCHEMA
                    || matches!(Profile::for_version(version), Some(Profile::Mixed { .. }))
            },
            || false,
            |transaction, version| {
                if !is_current() {
                    return Err(LedgerUnavailable);
                }
                check_integrity(transaction)?;
                mail_consent::read(transaction, mail_key)?.ok_or(LedgerUnavailable)?;
                let profile = if version == MAILBOX_SCHEMA {
                    add_account_storage(transaction, &self.holder, mail_key)?;
                    Profile::for_version(MIXED_SCHEMA)
                } else {
                    Profile::for_version(version)
                };
                accounts::verify(transaction, &self.holder, mail_key)?;
                if !is_current() {
                    return Err(LedgerUnavailable);
                }
                profile.ok_or(LedgerUnavailable)
            },
        )?;
        self.file.profile = profile;
        Ok(())
    }

    pub(crate) fn activate_mailbox_owners(
        &mut self,
        mail_key: &[u8; 32],
        is_current: impl Fn() -> bool,
    ) -> Result<(), LedgerUnavailable> {
        let profile = self.file.write_in(
            &self.holder,
            |version| version >= MAILBOX_SCHEMA && self.file.profile.supports(version),
            || false,
            |transaction, version| {
                if !is_current() {
                    return Err(LedgerUnavailable);
                }
                check_integrity(transaction)?;
                self.verify_consent_records(transaction, mail_key)?;

                // An activated ledger may already contain new connections.
                // A retry must validate it without retiring those connections.
                let activated = match version {
                    MAILBOX_SCHEMA | MIXED_SCHEMA => OWNER_MIXED,
                    SERVER_SCHEMA => OWNER_SERVER,
                    EXTENDED_MIXED => EXTENDED_OWNER_MIXED,
                    EXTENDED_SERVER => EXTENDED_OWNER_SERVER,
                    _ => version,
                };
                if activated != version {
                    self.withdraw_all_sessions(transaction, mail_key)?;
                    if version == MAILBOX_SCHEMA {
                        add_account_storage(transaction, &self.holder, mail_key)?;
                    }
                    transaction.pragma_update(None, "user_version", activated)?;
                    if check_schema(transaction)? != activated {
                        return Err(LedgerUnavailable);
                    }
                    check_integrity(transaction)?;
                }
                if !is_current() {
                    return Err(LedgerUnavailable);
                }
                Profile::for_version(activated).ok_or(LedgerUnavailable)
            },
        )?;
        self.file.profile = profile;
        Ok(())
    }
}

fn add_account_storage(
    transaction: &Transaction<'_>,
    holder: &str,
    mail_key: &[u8; 32],
) -> Result<(), LedgerUnavailable> {
    transaction.execute_batch(include_str!("accounts/migrate.sql"))?;
    transaction.execute_batch(include_str!("accounts/tables.sql"))?;
    let tag = accounts::installation_tag(holder, mail_key)?;
    transaction.execute(
        "INSERT INTO account_installation VALUES (1, ?)",
        [tag.as_ref()],
    )?;
    if check_schema(transaction)? != MIXED_SCHEMA {
        return Err(LedgerUnavailable);
    }
    Ok(())
}

impl LedgerFile {
    pub(super) fn open(
        directory: &Path,
        owner_uid: u32,
        holder: &str,
        server: bool,
    ) -> Result<Self, LedgerUnavailable> {
        let mut ledger = Self {
            database: DatabaseFile::open(directory, owner_uid, Database::SignIn)?,
            installed: None,
            profile: if server {
                Profile::Server {
                    mailbox_owners: false,
                }
            } else {
                Profile::Mailbox
            },
        };
        let version = {
            let mut db = ledger.database.connect()?;
            let transaction = db.transaction()?;
            let version =
                ledger.check_ledger(&transaction, holder, |version| match Profile::for_version(
                    version,
                ) {
                    Some(Profile::Server { .. }) => server,
                    Some(Profile::Mailbox | Profile::Mixed { .. }) => !server,
                    None => false,
                })?;
            check_integrity(&transaction)?;
            version
        };
        ledger.profile = Profile::for_version(version).ok_or(LedgerUnavailable)?;
        Ok(ledger)
    }

    pub(super) fn is_server(&self) -> bool {
        matches!(self.profile, Profile::Server { .. })
    }

    pub(super) fn is_migrated(&self) -> bool {
        matches!(self.profile, Profile::Mixed { .. })
    }

    pub(super) fn mailbox_owners(&self) -> bool {
        self.profile.mailbox_owners()
    }

    fn verify_installation(&self) -> Result<(), LedgerUnavailable> {
        if let Some(current) = &self.installed {
            current.verify().ok_or(LedgerUnavailable)?;
        }
        Ok(())
    }

    pub(super) fn verify_connection(&self, db: &Connection) -> Result<(), LedgerUnavailable> {
        self.verify_installation()?;
        Ok(self.database.verify_connection(db)?)
    }

    pub(super) fn read<T>(
        &self,
        holder: &str,
        inspect: impl FnOnce(&Transaction<'_>) -> Result<T, LedgerUnavailable>,
    ) -> Result<T, LedgerUnavailable> {
        let mut db = self.database.connect()?;
        let transaction = db.transaction()?;
        self.check_ledger(&transaction, holder, |version| {
            self.profile.supports(version)
        })?;
        inspect(&transaction)
    }

    pub(super) fn write<T>(
        &self,
        holder: &str,
        change: impl FnOnce(&Transaction<'_>) -> Result<T, LedgerUnavailable>,
    ) -> Result<T, LedgerUnavailable> {
        self.write_checked(holder, || false, change)
    }

    pub(super) fn write_request<T>(
        &self,
        holder: &str,
        change: impl FnOnce(&Transaction<'_>) -> Result<T, LedgerUnavailable>,
    ) -> Result<T, LedgerUnavailable> {
        self.write_checked(holder, || true, change)
    }

    pub(super) fn write_checked<T>(
        &self,
        holder: &str,
        needs_live_request: impl Fn() -> bool,
        change: impl FnOnce(&Transaction<'_>) -> Result<T, LedgerUnavailable>,
    ) -> Result<T, LedgerUnavailable> {
        self.write_in(
            holder,
            |version| self.profile.supports(version),
            needs_live_request,
            |transaction, _| change(transaction),
        )
    }

    fn write_in<T>(
        &self,
        holder: &str,
        supports: impl FnOnce(i64) -> bool,
        needs_live_request: impl Fn() -> bool,
        change: impl FnOnce(&Transaction<'_>, i64) -> Result<T, LedgerUnavailable>,
    ) -> Result<T, LedgerUnavailable> {
        // Keep a read lock on the checked rollback database until the writer
        // holds its reservation. This prevents recovery and journal-mode changes.
        let mut reader = self.database.connect()?;
        let read = reader.transaction()?;
        let version = self.check_ledger(&read, holder, supports)?;

        let mut writer = self.database.connect_sign_in_writer()?;
        let transaction = writer.transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.verify_connection(&transaction)?;
        read.rollback()?;
        drop(reader);
        transaction.busy_timeout(LOCK_WAIT)?;
        if needs_live_request() {
            require_active_request()?;
        }
        let result = change(&transaction, version)?;
        self.verify_installation()?;
        self.database.verify_sign_in_write(&transaction)?;
        if needs_live_request() {
            // A competing reader may delay COMMIT after the credential change
            // is staged. Refuse the commit if that wait outlives the caller.
            // Anchored calendar operations explicitly disable the busy wait to
            // avoid waiting for a reader that needs the claim held by this writer.
            commit_while_active(transaction)?;
        } else {
            transaction.commit()?;
        }
        Ok(result)
    }

    fn check_ledger(
        &self,
        transaction: &Transaction<'_>,
        holder: &str,
        supports: impl FnOnce(i64) -> bool,
    ) -> Result<i64, LedgerUnavailable> {
        let version = check_schema(transaction)?;
        if !supports(version) {
            return Err(LedgerUnavailable);
        }
        let binding: String = transaction.query_row(
            "SELECT binding FROM enrollment WHERE singleton = 1",
            [],
            |row| row.get(0),
        )?;
        if binding != holder {
            return Err(LedgerUnavailable);
        }
        self.verify_connection(transaction)?;
        Ok(version)
    }
}

pub(super) fn check_integrity(transaction: &Transaction<'_>) -> Result<(), LedgerUnavailable> {
    let check: String = transaction.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
    if check != "ok"
        || transaction
            .prepare("PRAGMA foreign_key_check")?
            .exists([])?
    {
        return Err(LedgerUnavailable);
    }
    Ok(())
}

// The baseline compares the complete set of non-null declarations. Pin
// their sorted digest for each supported schema, independent of row order.
fn check_schema(transaction: &Transaction<'_>) -> Result<i64, LedgerUnavailable> {
    let mode: String = transaction.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
    let application: i64 = transaction.query_row("PRAGMA application_id", [], |row| row.get(0))?;
    if mode != "delete" || application != 0x5041_5331 {
        return Err(LedgerUnavailable);
    }
    let version: i64 = transaction.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    let (expected, limit) = match version {
        1 => (
            "6fb0319c9d15129995a2671973f3df1f7faba4edfc440372e7d768a5e545ea47",
            13,
        ),
        2 => (
            "41683e78848264422ce14e532e5a9ff7bba15f7ff0e547eef573123e33c8b813",
            13,
        ),
        MAILBOX_SCHEMA => (
            "47af9ffbf4900337d6beb93aa7ec914ac274f939bc15e0c817524a7132ca33c7",
            13,
        ),
        EXTENDED_SERVER | EXTENDED_OWNER_SERVER => (
            "5012b9c8d6d0ef09ff3e6ae02f443fc2fb7fa8bdb045b876dbf15d70ec8cfd2c",
            16,
        ),
        EXTENDED_MIXED | EXTENDED_OWNER_MIXED => (
            "215eeeef3a9c83648110f596cc0e01d11a6cbe1516b49c34570385fbc48292a2",
            19,
        ),
        SERVER_SCHEMA | OWNER_SERVER => (
            "b3d32aed26013ee413a28e9b8516e481f0f30debed64cd590258aa090b831bc9",
            16,
        ),
        MIXED_SCHEMA | OWNER_MIXED => (
            "40765998b6bea44410b95137037b60890fe3ef1bf2d86e53577ec331337cce49",
            19,
        ),
        _ => return Err(LedgerUnavailable),
    };
    let mut schema =
        transaction.prepare("SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL LIMIT ?")?;
    let mut rows = schema.query([(limit + 1) as i64])?;
    let mut declarations = Vec::new();
    while let Some(row) = rows.next()? {
        let sql = row.get_ref(0)?.as_str().map_err(|_| LedgerUnavailable)?;
        if sql.len() > 1024 || declarations.len() == limit {
            return Err(LedgerUnavailable);
        }
        declarations.push(sql.to_owned());
    }
    declarations.sort_unstable();
    let fields: Vec<_> = declarations.iter().map(String::as_str).collect();
    if hash_fields(&fields)? != expected {
        return Err(LedgerUnavailable);
    }
    Ok(version)
}
