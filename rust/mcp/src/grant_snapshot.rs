// SPDX-License-Identifier: AGPL-3.0-only

//! Read an existing operator limit. The session, enrollment
//! configuration and holder consent must still authorize the request.

mod enrollment;
pub(crate) use enrollment::installed;
mod mutation;
mod provision;
mod records;
pub use enrollment::{
    EXTERNAL_INSTALLATION_KEY_FILE, ExternalInstallationKey, InstallationIdentity,
    InstallationKeyStorage, StoreBindings, set_installation_key_storage, verify_installation_key,
    verify_installed,
};
pub use provision::EnrolledStores;

pub use mutation::{GrantMutationError, GrantPreview, GrantSetting};

use std::{fmt, path::Path};

use rusqlite::Transaction;

use crate::{
    inbox_grants::InboxGrants,
    private_storage::{Database, DatabaseFile, PrivateDirectory, Unavailable},
    session_ledger::SessionLedger,
};
use records::{GrantKey, RECORD_BYTES, Snapshot};

/// Storage failures must not disclose paths, opaque identities or grant data.
#[derive(Debug, PartialEq, Eq)]
pub struct GrantUnavailable;

impl fmt::Display for GrantUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Grant store is unavailable.")
    }
}
impl std::error::Error for GrantUnavailable {}

impl From<Unavailable> for GrantUnavailable {
    fn from(_: Unavailable) -> Self {
        Self
    }
}

impl From<rusqlite::Error> for GrantUnavailable {
    fn from(_: rusqlite::Error) -> Self {
        Self
    }
}

pub struct InboxSnapshot<'a> {
    pub enrollment_id: &'a str,
    pub revision: &'a str,
    pub permissions: InboxGrants,
}

#[derive(Clone, Copy)]
pub(crate) struct DraftGrant<'a> {
    pub(crate) enrollment: &'a str,
    pub(crate) read: bool,
    pub(crate) write: bool,
}

/// A handle pins the enrollment and its storage, never a grant decision.
pub struct GrantStore {
    files: GrantFiles,
    enrollment_id: String,
}

struct GrantFiles {
    state: PrivateDirectory,
    anchor: DatabaseFile,
    key: GrantKey,
}

impl GrantStore {
    /// Use the same trusted directories, deployment UID, root key and
    /// configuration binding supplied to the installed grant store.
    pub fn open(
        state_dir: &Path,
        anchor_dir: &Path,
        owner_uid: u32,
        key: &[u8; 32],
        binding: &str,
    ) -> Result<Self, GrantUnavailable> {
        let state = PrivateDirectory::open(state_dir, owner_uid)?;
        let anchor = DatabaseFile::open(anchor_dir, owner_uid, Database::GrantAnchor)?;
        anchor.require_separate(&state)?;
        let files = GrantFiles {
            state,
            anchor,
            key: GrantKey::derive(key, binding)?,
        };
        let enrollment_id = files.read(|snapshot, _| Ok(snapshot.enrollment_id))?;
        Ok(Self {
            files,
            enrollment_id,
        })
    }

    /// This supplies only the operator ceiling. Recheck current provisioning,
    /// session membership and holder consent under this grant lock.
    /// Enqueue in memory before returning. Never hold the lock across I/O
    /// to IMAP, HTTP or any other external service.
    pub fn with_current<T>(
        &self,
        use_grant: impl FnOnce(InboxSnapshot<'_>) -> T,
    ) -> Result<T, GrantUnavailable> {
        self.with_current_record(|snapshot, _| use_grant(snapshot))
    }

    /// Open only the sign-in store for the trusted enrollment. Its database
    /// must be independent of both grant directories.
    pub fn open_sign_in(
        &self,
        directory: &Path,
        uid: u32,
        binding: &str,
        mailbox: &str,
    ) -> Result<SessionLedger, GrantUnavailable> {
        let sign_in = PrivateDirectory::open(directory, uid)?;
        self.files.state.require_separate(&sign_in)?;
        self.files.anchor.require_separate(&sign_in)?;
        let ledger =
            SessionLedger::open(directory, uid, binding, mailbox).map_err(|_| GrantUnavailable)?;
        sign_in.verify()?;
        Ok(ledger)
    }

    pub(crate) fn with_current_record<T>(
        &self,
        use_grant: impl FnOnce(InboxSnapshot<'_>, Option<DraftGrant<'_>>) -> T,
    ) -> Result<T, GrantUnavailable> {
        self.with_current_snapshot(|snapshot, _| {
            let drafts = snapshot
                .drafts
                .as_ref()
                .map(|(enrollment, bits)| DraftGrant {
                    enrollment,
                    read: bits & 1 != 0,
                    write: bits & 2 != 0,
                });
            Ok(use_grant(
                InboxSnapshot {
                    enrollment_id: &snapshot.enrollment_id,
                    revision: &snapshot.revision,
                    permissions: snapshot.permissions,
                },
                drafts,
            ))
        })
    }

    /// Keep the authenticated grant locked throughout the session write.
    /// The enrollment check must not recursively reopen the session database.
    pub(crate) fn revoke_sessions(
        &self,
        sessions: &SessionLedger,
        mail_key: &[u8; 32],
        installation: &installed::Current,
    ) -> Result<(), GrantUnavailable> {
        self.with_current_snapshot(|_, anchor| {
            sessions
                .revoke_all(mail_key, || {
                    installation.verify().is_some() && self.files.read_snapshot(anchor).is_ok()
                })
                .map_err(|_| GrantUnavailable)
        })
    }

    /// Activate the offline mailbox-owner upgrade under the existing grant.
    pub(crate) fn activate_mailbox_owners(
        &self,
        sessions: &mut SessionLedger,
        mail_key: &[u8; 32],
        installation: &installed::Current,
    ) -> Result<(), GrantUnavailable> {
        self.with_current_snapshot(|_, anchor| {
            sessions
                .activate_mailbox_owners(mail_key, || {
                    installation.verify().is_some() && self.files.read_snapshot(anchor).is_ok()
                })
                .map_err(|_| GrantUnavailable)
        })
    }

    fn with_current_snapshot<T>(
        &self,
        use_snapshot: impl FnOnce(Snapshot, &Transaction<'_>) -> Result<T, GrantUnavailable>,
    ) -> Result<T, GrantUnavailable> {
        self.files.read(|snapshot, anchor| {
            if snapshot.enrollment_id != self.enrollment_id {
                return Err(GrantUnavailable);
            }
            use_snapshot(snapshot, anchor)
        })
    }
}

impl GrantFiles {
    fn read<T>(
        &self,
        use_snapshot: impl FnOnce(Snapshot, &Transaction<'_>) -> Result<T, GrantUnavailable>,
    ) -> Result<T, GrantUnavailable> {
        let mut db = self.anchor.connect()?;
        let transaction = db.transaction()?;
        let snapshot = self.read_snapshot(&transaction)?;
        use_snapshot(snapshot, &transaction)
    }

    fn read_snapshot(&self, anchor: &Transaction<'_>) -> Result<Snapshot, GrantUnavailable> {
        let commit = read_commit(anchor)?;
        let snapshot = self
            .key
            .read(commit, |name| Ok(self.state.read_record(name)?))?;
        self.state.verify()?;
        self.anchor.verify_connection(anchor)?;
        Ok(snapshot)
    }
}

// SQLite stores the original CREATE statement. Keep its whitespace in
// sync with the grant writer.
const SCHEMA: &str = "CREATE TABLE grant_commit (
          singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
          encrypted_record BLOB NOT NULL
        ) STRICT";

fn read_commit(db: &Transaction<'_>) -> Result<[u8; RECORD_BYTES], GrantUnavailable> {
    check_anchor(db, "delete")?;
    read_commit_row(db)
}

fn check_anchor(db: &rusqlite::Connection, expected_mode: &str) -> Result<(), GrantUnavailable> {
    let mode: String = db.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
    let app: i64 = db.query_row("PRAGMA application_id", [], |row| row.get(0))?;
    let version: i64 = db.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if mode != expected_mode || app != 0 || version != 0 {
        return Err(GrantUnavailable);
    }
    let matching: bool = db.query_row(
        "SELECT count(*) = 1 AND count(*) FILTER (WHERE type='table' AND name='grant_commit' AND sql=?1) = 1
         FROM sqlite_schema",
        [SCHEMA],
        |row| row.get(0),
    )?;
    if !matching {
        return Err(GrantUnavailable);
    }
    let integrity: String = db.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
    if integrity != "ok" {
        return Err(GrantUnavailable);
    }
    Ok(())
}

fn read_commit_row(db: &Transaction<'_>) -> Result<[u8; RECORD_BYTES], GrantUnavailable> {
    Ok(db.query_row(
        "SELECT encrypted_record FROM grant_commit WHERE singleton = 1
          AND (SELECT count(*) FROM grant_commit) = 1 AND length(encrypted_record)=?1",
        [RECORD_BYTES as i64],
        |row| row.get(0),
    )?)
}
