// SPDX-License-Identifier: AGPL-3.0-only

//! The previous snapshot and the SQLite database share one path. Publishing
//! the first complete database replaces the snapshot in a single rename.

use super::*;

const STORE: Database = Database::Notifications;
const MAX_DATABASE_BYTES: u64 = 16 * 1024 * 1024;

pub(crate) enum NotificationFile {
    Missing,
    Snapshot(Vec<u8>),
    Database(DatabaseFile),
}

impl PrivateDirectory {
    pub(crate) fn notification_file(
        &self,
        snapshot_limit: usize,
        recover: bool,
    ) -> Result<NotificationFile, Unavailable> {
        let name = STORE.name();
        let exists = self.exists(name)?;
        if exists {
            let journal = if recover {
                RollbackJournal::NotificationWrite
            } else {
                RollbackJournal::Idle
            };
            let identity = STORE.inspect(self, journal)?;
            let mut file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(self.canonical.join(name))?;
            let info = file.metadata()?;
            if private_file(&info, self.uid)? != identity || info.len() > MAX_DATABASE_BYTES {
                return Err(Unavailable);
            }
            let mut header = [0; 20];
            file.read_exact(&mut header)?;
            if header.starts_with(b"SQLite format 3\0") {
                // Only the 4096-byte, rollback-journal format written here.
                if header[16..] != [16, 0, 1, 1] {
                    return Err(Unavailable);
                }
                return Ok(NotificationFile::Database(DatabaseFile {
                    directory: Self::open(&self.original, self.uid)?,
                    database: STORE,
                    identity,
                }));
            }
        }
        // A partial backup with a journal must never initialize a new store.
        for suffix in ["-journal", "-wal", "-shm"] {
            if self.exists(&format!("{name}{suffix}"))? {
                return Err(Unavailable);
            }
        }
        if !exists {
            return Ok(NotificationFile::Missing);
        }
        self.read_bounded(name, snapshot_limit)?
            .map(NotificationFile::Snapshot)
            .ok_or(Unavailable)
    }

    pub(crate) fn install_notifications(&self, image: &[u8]) -> Result<(), Unavailable> {
        if image.len() as u64 > MAX_DATABASE_BYTES {
            return Err(Unavailable);
        }
        self.publish_record(STORE.name(), ".notifications-pending", image)
    }
}

impl DatabaseFile {
    pub(crate) fn verify_notification_write(&self, db: &Connection) -> Result<(), Unavailable> {
        self.verify_open_file(db, MAIN_DB, RollbackJournal::NotificationWrite)
    }

    pub(crate) fn notification_writer(&self) -> Result<Connection, Unavailable> {
        if !matches!(self.database, Database::Notifications) {
            return Err(Unavailable);
        }
        let db = self.open_connection_with_journal(
            OpenFlags::SQLITE_OPEN_READ_WRITE,
            RollbackJournal::NotificationWrite,
        )?;
        db.busy_timeout(LOCK_WAIT)?;
        db.execute_batch(
            "PRAGMA trusted_schema=OFF; PRAGMA synchronous=EXTRA;
             PRAGMA fullfsync=ON; PRAGMA cache_spill=OFF; PRAGMA max_page_count=4096;",
        )?;
        Ok(db)
    }
}
