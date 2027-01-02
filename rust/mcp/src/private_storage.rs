// SPDX-License-Identifier: AGPL-3.0-only

//! Existing, private files owned by the deployment account. Only this
//! account may write here. The host must keep the mounts stable.

mod calendar_read;
mod initialize;
mod notifications;
pub(crate) use calendar_read::{CalendarReadMarker, StartReadError};
pub(crate) use notifications::NotificationFile;

use std::{
    ffi::CStr,
    fs::{self, Metadata, OpenOptions, Permissions},
    io::{ErrorKind, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_encode};
use rusqlite::{Connection, FileControl, MAIN_DB, OpenFlags};

pub(crate) const LOCK_WAIT: Duration = Duration::from_secs(1);

pub(crate) struct Unavailable;

/// Release the reservation at the end of the critical section. Relying on
/// the last descriptor closing can leave it held during a concurrent spawn.
pub(crate) struct RecordLock(fs::File);

impl Drop for RecordLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

impl From<std::io::Error> for Unavailable {
    fn from(_: std::io::Error) -> Self {
        Self
    }
}

impl From<rusqlite::Error> for Unavailable {
    fn from(_: rusqlite::Error) -> Self {
        Self
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Identity {
    device: u64,
    inode: u64,
}

impl From<&Metadata> for Identity {
    fn from(entry: &Metadata) -> Self {
        Self {
            device: entry.dev(),
            inode: entry.ino(),
        }
    }
}

fn private_file(info: &Metadata, uid: u32) -> Result<Identity, Unavailable> {
    if !info.is_file() || info.uid() != uid || info.mode() & 0o7777 != 0o600 || info.nlink() != 1 {
        return Err(Unavailable);
    }
    Ok(info.into())
}

fn private_config(info: &Metadata, uid: u32) -> Result<Identity, Unavailable> {
    if !info.is_file()
        || info.uid() != uid
        || !matches!(info.mode() & 0o7777, 0o400 | 0o600)
        || info.nlink() != 1
    {
        return Err(Unavailable);
    }
    Ok(info.into())
}

#[derive(Clone, Copy)]
enum PrivateFilePolicy {
    Record,
    Config,
}

impl PrivateFilePolicy {
    fn verify(self, info: &Metadata, uid: u32) -> Result<Identity, Unavailable> {
        match self {
            Self::Record => private_file(info, uid),
            Self::Config => private_config(info, uid),
        }
    }
}

pub(crate) struct CheckedFile {
    identity: Identity,
    mode: u32,
    bytes: Vec<u8>,
}

impl CheckedFile {
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

fn read_private_file(
    path: &Path,
    uid: u32,
    limit: usize,
    policy: PrivateFilePolicy,
) -> Result<Option<CheckedFile>, Unavailable> {
    let initial = match fs::symlink_metadata(path) {
        Ok(info) => info,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Unavailable),
    };
    let expected = policy.verify(&initial, uid)?;
    let mode = initial.mode() & 0o7777;
    if initial.len() > limit as u64 {
        return Err(Unavailable);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let check = |info: Metadata| {
        let unchanged = info.mode() & 0o7777 == mode
            && info.len() == initial.len()
            && info.mtime() == initial.mtime()
            && info.mtime_nsec() == initial.mtime_nsec()
            && info.ctime() == initial.ctime()
            && info.ctime_nsec() == initial.ctime_nsec();
        if !unchanged || policy.verify(&info, uid)? != expected {
            return Err(Unavailable);
        }
        Ok(())
    };
    check(file.metadata()?)?;
    let mut bytes = Vec::new();
    (&file).take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != initial.len() {
        return Err(Unavailable);
    }
    check(file.metadata()?)?;
    check(fs::symlink_metadata(path)?)?;
    Ok(Some(CheckedFile {
        identity: expected,
        mode,
        bytes,
    }))
}

pub(crate) fn read_external_config(
    path: &Path,
    uid: u32,
    limit: usize,
) -> Result<(Identity, Vec<u8>), Unavailable> {
    let check_path = || {
        if !path.is_absolute() || path.canonicalize()?.as_os_str() != path.as_os_str() {
            return Err(Unavailable);
        }
        Ok(())
    };
    check_path()?;
    let file =
        read_private_file(path, uid, limit, PrivateFilePolicy::Config)?.ok_or(Unavailable)?;
    check_path()?;
    Ok((file.identity, file.bytes))
}

enum Publication<'a> {
    Record,
    ReplaceRecord(&'a CheckedFile),
    ReplaceConfig(&'a [u8]),
}

#[derive(PartialEq, Eq)]
pub(crate) struct PrivateDirectory {
    original: PathBuf,
    canonical: PathBuf,
    identity: Identity,
    uid: u32,
}

impl PrivateDirectory {
    pub(crate) fn open(directory: &Path, uid: u32) -> Result<Self, Unavailable> {
        // A trailing slash or "/." makes lstat follow the final link.
        let original: PathBuf = directory.components().collect();
        if !original.is_absolute() || original.file_name().is_none() {
            return Err(Unavailable);
        }
        let info = fs::symlink_metadata(&original)?;
        if !info.is_dir() || info.uid() != uid || info.mode() & 0o7777 != 0o700 {
            return Err(Unavailable);
        }
        let canonical = original.canonicalize()?;
        let identity = Identity::from(&info);
        if Identity::from(&fs::symlink_metadata(&canonical)?) != identity {
            return Err(Unavailable);
        }
        Ok(Self {
            original,
            canonical,
            identity,
            uid,
        })
    }

    pub(crate) fn verify(&self) -> Result<(), Unavailable> {
        if Self::open(&self.original, self.uid)? != *self {
            return Err(Unavailable);
        }
        Ok(())
    }

    /// Include the leaf itself. Compare identities to catch mount aliases.
    fn contains(&self, other: &Self) -> Result<bool, Unavailable> {
        for path in other.canonical.ancestors() {
            if Identity::from(&fs::metadata(path)?) == self.identity {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn require_files(&self, names: &[&str]) -> Result<(), Unavailable> {
        self.verify()?;
        let mut count = 0;
        for item in fs::read_dir(&self.canonical)? {
            let name = item?.file_name();
            if !names.iter().any(|expected| name == *expected) {
                return Err(Unavailable);
            }
            count += 1;
        }
        if count != names.len() {
            return Err(Unavailable);
        }
        Ok(())
    }

    pub(crate) fn require_separate(&self, other: &Self) -> Result<(), Unavailable> {
        if self.contains(other)? || other.contains(self)? {
            return Err(Unavailable);
        }
        Ok(())
    }

    pub(crate) fn exists(&self, name: &str) -> Result<bool, Unavailable> {
        self.verify()?;
        match fs::symlink_metadata(self.canonical.join(name)) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
            Err(_) => Err(Unavailable),
        }
    }

    pub(crate) fn read_bounded(
        &self,
        name: &str,
        limit: usize,
    ) -> Result<Option<Vec<u8>>, Unavailable> {
        Ok(self
            .read_file(name, limit, PrivateFilePolicy::Config)?
            .map(|file| file.bytes))
    }

    pub(crate) fn read_bounded_record(
        &self,
        name: &str,
        limit: usize,
    ) -> Result<CheckedFile, Unavailable> {
        self.read_file(name, limit, PrivateFilePolicy::Record)?
            .ok_or(Unavailable)
    }

    fn read_file(
        &self,
        name: &str,
        limit: usize,
        policy: PrivateFilePolicy,
    ) -> Result<Option<CheckedFile>, Unavailable> {
        self.verify()?;
        let path = self.canonical.join(name);
        let Some(file) = read_private_file(&path, self.uid, limit, policy)? else {
            return Ok(None);
        };
        self.verify()?;
        Ok(Some(file))
    }

    /// A second mount of the managed file is not a separate recovery copy.
    pub(crate) fn require_distinct_file(
        &self,
        name: &str,
        candidate: &Identity,
    ) -> Result<(), Unavailable> {
        self.verify()?;
        match fs::symlink_metadata(self.canonical.join(name)) {
            Ok(managed) if Identity::from(&managed) != *candidate => (),
            Err(error) if error.kind() == ErrorKind::NotFound => (),
            _ => return Err(Unavailable),
        }
        self.verify()
    }

    pub(crate) fn read_record<const N: usize>(&self, name: &str) -> Result<[u8; N], Unavailable> {
        self.verify()?;
        let path = self.canonical.join(name);
        let expected = private_file(&fs::symlink_metadata(&path)?, self.uid)?;
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)?;
        let check = |info: Metadata| {
            if info.len() != N as u64 || private_file(&info, self.uid)? != expected {
                return Err(Unavailable);
            }
            Ok(())
        };
        check(file.metadata()?)?;
        let mut bytes = [0; N];
        file.read_exact(&mut bytes)?;
        check(file.metadata()?)?;
        check(fs::symlink_metadata(&path)?)?;
        Ok(bytes)
    }

    /// The grant writer holds the anchor reservation. Publish only its
    /// inactive slot, and make the rename durable before changing the anchor.
    pub(crate) fn publish_grant_slot(&self, name: &str, bytes: &[u8]) -> Result<(), Unavailable> {
        self.publish_record(name, ".grant-pending", bytes)
    }

    /// Serialize all changes to a single private record across reader processes.
    pub(crate) fn lock_records(&self) -> Result<RecordLock, Unavailable> {
        self.lock_records_for(Duration::ZERO)
    }

    pub(crate) fn lock_records_for(&self, wait: Duration) -> Result<RecordLock, Unavailable> {
        self.verify()?;
        let dir = std::fs::File::open(&self.canonical)?;
        if Identity::from(&dir.metadata()?) != self.identity {
            return Err(Unavailable);
        }
        let start = Instant::now();
        loop {
            match dir.try_lock() {
                Ok(()) => return Ok(RecordLock(dir)),
                Err(fs::TryLockError::WouldBlock) => {
                    let remaining = wait.saturating_sub(start.elapsed());
                    if remaining.is_zero() {
                        return Err(Unavailable);
                    }
                    std::thread::sleep(remaining.min(Duration::from_millis(5)));
                }
                Err(_) => return Err(Unavailable),
            }
        }
    }

    pub(crate) fn publish_record(
        &self,
        name: &str,
        temporary: &str,
        bytes: &[u8],
    ) -> Result<(), Unavailable> {
        self.publish_file(name, temporary, bytes, Publication::Record, || true)
    }

    /// Replace the exact checked 0600 record under the directory lock.
    /// During an HTTP request, recheck its deadline just before publication.
    pub(crate) fn replace_record(
        &self,
        name: &str,
        temporary: &str,
        previous: &CheckedFile,
        bytes: &[u8],
    ) -> Result<(), Unavailable> {
        self.publish_file(
            name,
            temporary,
            bytes,
            Publication::ReplaceRecord(previous),
            crate::request_budget::is_active,
        )
    }

    /// Replace the caller's checked configuration, keeping its owner-only mode.
    /// The caller holds the directory lock across configuration verification and publication.
    pub(crate) fn replace_config(
        &self,
        name: &str,
        temporary: &str,
        previous: &[u8],
        bytes: &[u8],
    ) -> Result<(), Unavailable> {
        self.publish_file(
            name,
            temporary,
            bytes,
            Publication::ReplaceConfig(previous),
            || true,
        )
    }

    fn publish_file(
        &self,
        name: &str,
        temporary: &str,
        bytes: &[u8],
        publication: Publication<'_>,
        may_publish: impl FnOnce() -> bool,
    ) -> Result<(), Unavailable> {
        self.verify()?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&self.canonical)?;
        if Identity::from(&directory.metadata()?) != self.identity {
            return Err(Unavailable);
        }
        let destination = self.canonical.join(name);
        let check_existing = |previous: &[u8], policy| {
            let file = read_private_file(&destination, self.uid, previous.len(), policy)?
                .ok_or(Unavailable)?;
            if file.bytes != previous {
                return Err(Unavailable);
            }
            Ok((file.identity, file.mode))
        };
        let replacement_target = || match publication {
            Publication::Record => Ok(None),
            Publication::ReplaceConfig(previous) => {
                check_existing(previous, PrivateFilePolicy::Config).map(Some)
            }
            Publication::ReplaceRecord(previous) => {
                let (identity, mode) = check_existing(previous.bytes(), PrivateFilePolicy::Record)?;
                if identity != previous.identity {
                    return Err(Unavailable);
                }
                Ok(Some((identity, mode)))
            }
        };
        let replacement = replacement_target()?;
        let pending_policy = match publication {
            Publication::Record | Publication::ReplaceRecord(_) => PrivateFilePolicy::Record,
            Publication::ReplaceConfig(_) => PrivateFilePolicy::Config,
        };
        let check_pending = |info: &Metadata| pending_policy.verify(info, self.uid);
        let pending = self.canonical.join(temporary);
        match fs::symlink_metadata(&pending) {
            Ok(info) => {
                check_pending(&info)?;
                fs::remove_file(&pending)?;
            }
            Err(error) if error.kind() == ErrorKind::NotFound => (),
            Err(_) => return Err(Unavailable),
        }
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&pending)?;
        if let Some((_, mode)) = replacement {
            file.set_permissions(Permissions::from_mode(mode))?;
        }
        let expected = check_pending(&file.metadata()?)?;
        (&file).write_all(bytes)?;
        file.sync_all()?;
        let ready = fs::symlink_metadata(&pending)?;
        let expected_mode = replacement.map_or(0o600, |(_, mode)| mode);
        if check_pending(&ready)? != expected || ready.mode() & 0o7777 != expected_mode {
            return Err(Unavailable);
        }
        self.verify()?;
        match publication {
            Publication::Record => match fs::symlink_metadata(&destination) {
                Ok(info) => {
                    private_file(&info, self.uid)?;
                }
                Err(error) if error.kind() == ErrorKind::NotFound => (),
                Err(_) => return Err(Unavailable),
            },
            Publication::ReplaceConfig(_) | Publication::ReplaceRecord(_) => {
                if replacement_target()? != replacement {
                    return Err(Unavailable);
                }
            }
        }
        if !may_publish() {
            fs::remove_file(pending)?;
            return Err(Unavailable);
        }
        fs::rename(pending, destination)?;
        directory.sync_all()?;
        self.verify()
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Database {
    SignIn,
    GrantAnchor,
    TaskClaims,
    TaskClaimAnchor,
    TaskClaimAttemptLock,
    DraftLedger,
    Approvals,
    DraftSelection,
    Notifications,
}

#[derive(Clone, Copy)]
enum RollbackJournal {
    Idle,
    GrantWrite,
    SignInWrite,
    TaskClaimWrite,
    DraftSelectionWrite,
}

impl Database {
    fn name(self) -> &'static str {
        match self {
            Self::Notifications => "notifications.v1",
            Self::SignIn => "sign-in.sqlite",
            Self::GrantAnchor => "grant-anchor.sqlite",
            Self::TaskClaims => "task-note-claims.sqlite",
            Self::TaskClaimAnchor => "task-note-claims-anchor.sqlite",
            Self::TaskClaimAttemptLock => "task-note-claims-lock.sqlite",
            Self::Approvals => "approvals.sqlite",
            Self::DraftLedger => "outbox-ledger.sqlite",
            Self::DraftSelection => "selection.sqlite",
        }
    }

    fn inspect(
        self,
        directory: &PrivateDirectory,
        journal: RollbackJournal,
    ) -> Result<Identity, Unavailable> {
        let name = self.name();
        let info = fs::symlink_metadata(directory.canonical.join(name))?;
        if info.len() == 0 {
            return Err(Unavailable);
        }
        for suffix in ["-journal", "-wal", "-shm"] {
            let path = directory.canonical.join(format!("{name}{suffix}"));
            match fs::symlink_metadata(path) {
                Err(e) if e.kind() == ErrorKind::NotFound => (),
                Ok(entry) if suffix == "-journal" => {
                    // A zero-byte journal is the anchor's committed TRUNCATE state.
                    let allowed = match (self, journal) {
                        (Self::SignIn, RollbackJournal::SignInWrite) => true,
                        (
                            Self::TaskClaims | Self::TaskClaimAnchor,
                            RollbackJournal::TaskClaimWrite,
                        ) => true,
                        (Self::GrantAnchor, RollbackJournal::GrantWrite) => {
                            entry.dev() == info.dev()
                        }
                        (Self::GrantAnchor, _) => entry.len() == 0 && entry.dev() == info.dev(),
                        (Self::DraftSelection, RollbackJournal::DraftSelectionWrite) => {
                            entry.dev() == info.dev()
                        }
                        (Self::DraftSelection, _) => entry.len() == 0 && entry.dev() == info.dev(),
                        // An interrupted writer can leave a private journal even
                        // when SQLite can read the last commit without recovery.
                        (Self::Notifications | Self::DraftLedger, _) => entry.dev() == info.dev(),
                        _ => false,
                    };
                    if !allowed {
                        return Err(Unavailable);
                    }
                    private_file(&entry, directory.uid)?;
                }
                _ => return Err(Unavailable),
            }
        }
        private_file(&info, directory.uid)
    }
}

pub(crate) struct DatabaseFile {
    directory: PrivateDirectory,
    database: Database,
    identity: Identity,
}

impl DatabaseFile {
    pub(crate) fn open(
        path: &Path,
        owner_uid: u32,
        database: Database,
    ) -> Result<Self, Unavailable> {
        Self::open_with_journal(path, owner_uid, database, RollbackJournal::Idle)
    }

    pub(crate) fn open_grant_recovery(path: &Path, owner_uid: u32) -> Result<Self, Unavailable> {
        Self::open_with_journal(
            path,
            owner_uid,
            Database::GrantAnchor,
            RollbackJournal::GrantWrite,
        )
    }

    fn open_with_journal(
        path: &Path,
        owner_uid: u32,
        database: Database,
        journal: RollbackJournal,
    ) -> Result<Self, Unavailable> {
        let directory = PrivateDirectory::open(path, owner_uid)?;
        let identity = database.inspect(&directory, journal)?;
        Ok(Self {
            directory,
            database,
            identity,
        })
    }

    pub(crate) fn require_separate(&self, state: &PrivateDirectory) -> Result<(), Unavailable> {
        self.directory.require_separate(state)
    }

    pub(crate) fn require_separate_claim_anchor(&self, anchor: &Self) -> Result<(), Unavailable> {
        self.require_separate(&anchor.directory)
    }

    fn verify_identity(&self, journal: RollbackJournal) -> Result<(), Unavailable> {
        self.directory.verify()?;
        if self.database.inspect(&self.directory, journal)? != self.identity {
            return Err(Unavailable);
        }
        Ok(())
    }

    pub(crate) fn verify_connection(&self, db: &Connection) -> Result<(), Unavailable> {
        self.verify_open_file(db, MAIN_DB, RollbackJournal::Idle)
    }

    /// The caller holds the sign-in writer reservation and has verified the
    /// absence of a journal before making changes.
    pub(crate) fn verify_sign_in_write(&self, db: &Connection) -> Result<(), Unavailable> {
        self.verify_open_file(db, MAIN_DB, RollbackJournal::SignInWrite)
    }

    fn verify_open_file(
        &self,
        db: &Connection,
        schema: &CStr,
        journal: RollbackJournal,
    ) -> Result<(), Unavailable> {
        self.verify_identity(journal)?;
        // Check SQLite's open file as well as the directory entry.
        let mut moved = -1;
        db.file_control(Some(schema), FileControl::HasMoved(&mut moved))?;
        if moved != 0 {
            return Err(Unavailable);
        }
        Ok(())
    }

    pub(crate) fn connect(&self) -> Result<Connection, Unavailable> {
        let db = self.open_connection(OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        db.busy_timeout(LOCK_WAIT)?;
        // The bundled Unix VFS needs a writable descriptor to take the
        // exclusive lock it requests before opening a WAL in this mode.
        db.execute_batch(
            "PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA locking_mode=EXCLUSIVE;",
        )?;
        Ok(db)
    }

    pub(crate) fn connect_grant_writer(&self, recovery: bool) -> Result<Connection, Unavailable> {
        if !matches!(self.database, Database::GrantAnchor) {
            return Err(Unavailable);
        }
        let journal = if recovery {
            RollbackJournal::GrantWrite
        } else {
            RollbackJournal::Idle
        };
        let db = self.open_connection_with_journal(OpenFlags::SQLITE_OPEN_READ_WRITE, journal)?;
        if db.is_readonly(MAIN_DB)? {
            return Err(Unavailable);
        }
        db.busy_timeout(Duration::from_secs(5))?;
        db.execute_batch(
            "PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL;
             PRAGMA fullfsync=ON; PRAGMA cache_spill=OFF;",
        )?;
        Ok(db)
    }

    pub(crate) fn verify_grant_write(&self, db: &Connection) -> Result<(), Unavailable> {
        self.verify_open_file(db, MAIN_DB, RollbackJournal::GrantWrite)
    }

    /// Open only while a read-only transaction pins the checked DELETE mode.
    pub(crate) fn connect_sign_in_writer(&self) -> Result<Connection, Unavailable> {
        if !matches!(self.database, Database::SignIn) {
            return Err(Unavailable);
        }
        let db = self.open_connection(OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        if db.is_readonly(MAIN_DB)? {
            return Err(Unavailable);
        }
        // Do not wait for a writer whose commit the caller's read lock could block.
        db.busy_timeout(Duration::ZERO)?;
        // EXTRA includes FULL and syncs the directory after journal deletion.
        db.execute_batch(
            "PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA synchronous=EXTRA;
             PRAGMA fullfsync=ON; PRAGMA secure_delete=ON; PRAGMA cache_spill=OFF;",
        )?;
        let foreign_keys: bool = db.query_row("PRAGMA foreign_keys", [], |row| row.get(0))?;
        if !foreign_keys {
            return Err(Unavailable);
        }
        Ok(db)
    }

    pub(crate) fn connect_approvals(&self) -> Result<Connection, Unavailable> {
        if !matches!(self.database, Database::Approvals) {
            return Err(Unavailable);
        }
        self.open_connection(OpenFlags::SQLITE_OPEN_READ_WRITE)
    }

    pub(crate) fn connect_draft_ledger(&self) -> Result<Connection, Unavailable> {
        if !matches!(self.database, Database::DraftLedger) {
            return Err(Unavailable);
        }
        // Read/write opening allows SQLite to recover an interrupted journal.
        // The file must already exist and be bound to the enrolled inode.
        let db = self.open_connection(OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        if db.is_readonly(MAIN_DB)? {
            return Err(Unavailable);
        }
        db.busy_timeout(Duration::from_millis(250))?;
        db.execute_batch(
            "PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;
             PRAGMA fullfsync=ON; PRAGMA cache_spill=OFF;",
        )?;
        let mode: String = db.query_row("PRAGMA journal_mode=TRUNCATE", [], |row| row.get(0))?;
        if mode != "truncate" {
            return Err(Unavailable);
        }
        Ok(db)
    }

    pub(crate) fn connect_draft_selection_writer(&self) -> Result<Connection, Unavailable> {
        if !matches!(self.database, Database::DraftSelection) {
            return Err(Unavailable);
        }
        let db = self.open_connection(OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.busy_timeout(LOCK_WAIT)?;
        db.execute_batch(
            "PRAGMA trusted_schema=OFF; PRAGMA synchronous=EXTRA; PRAGMA fullfsync=ON;
             PRAGMA cache_spill=OFF;",
        )?;
        Ok(db)
    }

    pub(crate) fn verify_draft_selection_write(&self, db: &Connection) -> Result<(), Unavailable> {
        self.verify_open_file(db, MAIN_DB, RollbackJournal::DraftSelectionWrite)
    }

    pub(crate) fn inode(&self) -> u64 {
        self.identity.inode
    }

    pub(crate) fn connect_task_attempt_writer(&self) -> Result<Connection, Unavailable> {
        if !matches!(self.database, Database::TaskClaimAttemptLock) {
            return Err(Unavailable);
        }
        let db = self.open_connection(OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        if db.is_readonly(MAIN_DB)? {
            return Err(Unavailable);
        }
        // Ponsonby refuses overlapping attempts without waiting. Keep the
        // default NORMAL locking mode so current read-only checks still run.
        db.busy_timeout(Duration::ZERO)?;
        db.execute_batch("PRAGMA trusted_schema=OFF;")?;
        Ok(db)
    }

    fn open_connection(&self, access: OpenFlags) -> Result<Connection, Unavailable> {
        self.open_connection_with_journal(access, RollbackJournal::Idle)
    }

    fn open_connection_with_journal(
        &self,
        access: OpenFlags,
        journal: RollbackJournal,
    ) -> Result<Connection, Unavailable> {
        self.verify_identity(journal)?;
        let db = Connection::open_with_flags(
            self.directory.canonical.join(self.database.name()),
            access
                | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE
                | OpenFlags::SQLITE_OPEN_NOFOLLOW
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        self.verify_open_file(&db, MAIN_DB, journal)?;
        Ok(db)
    }

    pub(crate) fn connect_task_claims(
        &self,
        anchor: &Self,
        write: bool,
    ) -> Result<Connection, Unavailable> {
        let access = if write {
            OpenFlags::SQLITE_OPEN_READ_WRITE
        } else {
            OpenFlags::SQLITE_OPEN_READ_ONLY
        };
        let db = self.open_connection(access | OpenFlags::SQLITE_OPEN_URI)?;
        db.busy_timeout(if write { Duration::ZERO } else { LOCK_WAIT })?;
        db.execute_batch("PRAGMA trusted_schema=OFF;")?;
        if !write {
            db.execute_batch("PRAGMA query_only=ON; PRAGMA locking_mode=EXCLUSIVE;")?;
        }
        anchor.verify_identity(RollbackJournal::Idle)?;
        // ATTACH inherits NOFOLLOW. Explicit URI mode forbids database creation;
        // encode pathname bytes so they cannot add URI options or a fragment.
        const URI_PATH: &AsciiSet = &NON_ALPHANUMERIC.remove(b'/');
        let path = anchor.directory.canonical.join(anchor.database.name());
        let encoded = percent_encode(path.as_os_str().as_encoded_bytes(), URI_PATH);
        let mode = if write { "rw" } else { "ro" };
        let uri = format!("file:{encoded}?mode={mode}");
        db.execute("ATTACH DATABASE ?1 AS anchor", [uri])?;
        if db.is_readonly(MAIN_DB)? == write || db.is_readonly("anchor")? == write {
            return Err(Unavailable);
        }
        self.verify_task_claims(&db, anchor, false)?;
        if write {
            db.execute_batch(
                "PRAGMA main.synchronous=EXTRA; PRAGMA anchor.synchronous=EXTRA;
                 PRAGMA fullfsync=ON; PRAGMA cache_spill=OFF;",
            )?;
        }
        Ok(db)
    }

    pub(crate) fn verify_task_claims(
        &self,
        db: &Connection,
        anchor: &Self,
        has_written: bool,
    ) -> Result<(), Unavailable> {
        let journal = if has_written {
            RollbackJournal::TaskClaimWrite
        } else {
            RollbackJournal::Idle
        };
        self.verify_open_file(db, MAIN_DB, journal)?;
        anchor.verify_open_file(db, c"anchor", journal)
    }
}
