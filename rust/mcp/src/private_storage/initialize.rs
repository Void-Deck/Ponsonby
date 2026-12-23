// SPDX-License-Identifier: AGPL-3.0-only

//! Provisioning has exclusive use of three empty, private mounts. Never
//! repair, truncate or reopen an existing database for initialization.

use super::*;
use rusqlite::{Transaction, TransactionBehavior};

impl PrivateDirectory {
    pub(crate) fn require_empty(&self) -> Result<(), Unavailable> {
        self.verify()?;
        if fs::read_dir(&self.canonical)?.next().is_some() {
            return Err(Unavailable);
        }
        Ok(())
    }

    fn reserve(
        &self,
        name: &str,
        neighbor: Option<&DatabaseFile>,
    ) -> Result<fs::File, Unavailable> {
        if let Some(neighbor) = neighbor {
            if self != &neighbor.directory {
                return Err(Unavailable);
            }
            neighbor.verify_identity(RollbackJournal::Idle)?;
            for entry in fs::read_dir(&self.canonical)? {
                if entry?.file_name() != neighbor.database.name() {
                    return Err(Unavailable);
                }
            }
        } else {
            self.require_empty()?;
        }
        let file = OpenOptions::new()
            .create_new(true)
            .mode(0o600)
            .write(true)
            .open(self.canonical.join(name))?;
        self.check_entry(&file, name)?;
        Ok(file)
    }

    fn check_entry(&self, file: &fs::File, name: &str) -> Result<(), Unavailable> {
        self.verify()?;
        let info = fs::symlink_metadata(self.canonical.join(name))?;
        if private_file(&info, self.uid)? != private_file(&file.metadata()?, self.uid)? {
            return Err(Unavailable);
        }
        Ok(())
    }

    fn persist(&self, file: fs::File, name: &str) -> Result<(), Unavailable> {
        file.sync_all()?;
        let directory = fs::File::open(&self.canonical)?;
        if Identity::from(&directory.metadata()?) != self.identity {
            return Err(Unavailable);
        }
        directory.sync_all()?;
        self.check_entry(&file, name)
    }

    pub(crate) fn initialize_slot(&self, name: &str, bytes: &[u8]) -> Result<(), Unavailable> {
        let mut file = self.reserve(name, None)?;
        file.write_all(bytes)?;
        self.persist(file, name)
    }

    pub(crate) fn initialize_database(
        &self,
        database: Database,
        populate: impl FnOnce(&Transaction<'_>) -> Result<(), Unavailable>,
    ) -> Result<(), Unavailable> {
        self.initialize_database_file(database, None, populate)
    }

    /// Add the attempt lock alongside the exact anchor just installed on an
    /// otherwise empty mount. The offline caller must own both mounts.
    pub(crate) fn initialize_calendar_attempt_lock(
        &self,
        populate: impl FnOnce(&Transaction<'_>) -> Result<(), Unavailable>,
    ) -> Result<(), Unavailable> {
        let anchor = DatabaseFile::open(&self.original, self.uid, Database::TaskClaimAnchor)?;
        self.initialize_database_file(Database::TaskClaimAttemptLock, Some(&anchor), populate)
    }

    fn initialize_database_file(
        &self,
        database: Database,
        neighbor: Option<&DatabaseFile>,
        populate: impl FnOnce(&Transaction<'_>) -> Result<(), Unavailable>,
    ) -> Result<(), Unavailable> {
        let name = database.name();
        let file = self.reserve(name, neighbor)?;
        let mut db = Connection::open_with_flags(
            self.canonical.join(name),
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE
                | OpenFlags::SQLITE_OPEN_NOFOLLOW
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let verify = |db: &Connection| {
            self.check_entry(&file, name)?;
            if let Some(neighbor) = neighbor {
                neighbor.verify_identity(RollbackJournal::Idle)?;
            }
            let mut moved = -1;
            db.file_control(Some(MAIN_DB), FileControl::HasMoved(&mut moved))?;
            if moved != 0 {
                return Err(Unavailable);
            }
            Ok(())
        };
        verify(&db)?;
        if file.metadata()?.len() != 0 {
            return Err(Unavailable);
        }
        db.execute_batch(
            "PRAGMA trusted_schema=OFF; PRAGMA synchronous=EXTRA;
                          PRAGMA fullfsync=ON; PRAGMA foreign_keys=ON;",
        )?;
        let transaction = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        populate(&transaction)?;
        verify(&transaction)?;
        transaction.commit()?;
        verify(&db)?;
        db.close().map_err(|_| Unavailable)?;
        self.persist(file, name)
    }
}
