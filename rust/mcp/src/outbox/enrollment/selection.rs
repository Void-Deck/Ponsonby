// SPDX-License-Identifier: AGPL-3.0-only

//! Hold the selection read transaction through the grant-bound ledger operation.
//! An unavailable managed selection must never silently reactivate a legacy one.

use super::{Policy, SELECTION, Scope, Settings, epoch, proof, valid_enrollment, valid_folder};
use crate::private_storage::{Database, DatabaseFile};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::num::NonZeroU32;

pub(super) struct Active {
    pub(super) directory_id: String,
    pub(super) enrollment_id: String,
    pub(super) path: String,
    pub(super) validity: String,
    pub(super) provider_id: Option<String>,
}

impl Active {
    pub(super) fn record(&self, db: &Connection) -> Option<()> {
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS draft_history (
                directory_id TEXT PRIMARY KEY, uid_validity TEXT NOT NULL, provider_id TEXT
             ) STRICT;
             INSERT OR IGNORE INTO draft_history SELECT directory_id, uid_validity, NULL FROM active;",
        ).ok()?;
        db.execute(
            "INSERT INTO draft_history VALUES (?, ?, ?)",
            params![self.directory_id, self.validity, self.provider_id],
        )
        .ok()?;
        db.execute(
            "INSERT OR REPLACE INTO active (singleton, directory_id, enrollment_id, path, uid_validity)
             VALUES (1, ?, ?, ?, ?)",
            params![self.directory_id, self.enrollment_id, self.path, self.validity],
        ).ok()?;
        Some(())
    }
}

pub(super) struct Selection {
    pub(super) active: Option<Active>,
    pub(super) creation: Option<Creation>,
}

pub(super) enum Creation {
    Claimed,
    Verified(NonZeroU32),
}

impl Selection {
    pub(super) fn allows(&self, policy: &Policy, scope: &Scope) -> bool {
        let existing = policy.folders.contains(&scope.folder);
        if policy.create_folder.as_ref() != Some(&scope.folder) {
            return existing;
        }
        match self.creation {
            Some(Creation::Claimed) => false,
            Some(Creation::Verified(uid_validity)) => {
                existing || scope.uid_validity == uid_validity
            }
            None => existing,
        }
    }

    fn read(db: &Connection, policy: &Policy) -> Option<Self> {
        let creation = db
            .query_row(
                "SELECT path,uid_validity FROM creation WHERE singleton=1",
                [],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
            )
            .optional()
            .ok()?;
        let creation = match creation {
            None => None,
            Some((path, validity)) => {
                if Some(&path) != policy.create_folder.as_ref() {
                    return None;
                }
                Some(match validity {
                    None => Creation::Claimed,
                    Some(value) => Creation::Verified(epoch(&value)?),
                })
            }
        };
        let mut active = db
            .query_row(
                "SELECT directory_id,enrollment_id,path,uid_validity FROM active WHERE singleton=1",
                [],
                |row| {
                    Ok(Active {
                        directory_id: row.get(0)?,
                        enrollment_id: row.get(1)?,
                        path: row.get(2)?,
                        validity: row.get(3)?,
                        provider_id: None,
                    })
                },
            )
            .optional()
            .ok()?;
        if let Some(item) = active.as_mut() {
            if !valid_enrollment(&item.directory_id)
                || !valid_enrollment(&item.enrollment_id)
                || !valid_folder(&item.path)
            {
                return None;
            }
            epoch(&item.validity)?;
            // Older stores have no history table. Once present it must
            // account for this exact selection, including its original epoch.
            let history:bool=db.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='draft_history')",[],|row|row.get(0)).ok()?;
            if history {
                item.provider_id=db.query_row(
                    "SELECT provider_id FROM draft_history WHERE directory_id=?1 AND uid_validity=?2",
                    [&item.directory_id, &item.validity],|row|row.get(0)
                ).ok()?;
                if item.provider_id.as_ref().is_some_and(String::is_empty) {
                    return None;
                }
            }
        }
        Some(Self { active, creation })
    }
}

fn valid_schema(db: &Connection) -> Option<()> {
    let version: i64 = db
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .ok()?;
    let journal: String = db
        .pragma_query_value(None, "journal_mode", |row| row.get(0))
        .ok()?;
    let tables:i64=db.query_row("SELECT COUNT(*) FROM pragma_table_list
        WHERE schema='main' AND type='table' AND strict=1 AND name IN ('policy','active','creation')",[],|row|row.get(0)).ok()?;
    let invalid:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type IN ('view','trigger'))
        OR (SELECT COUNT(*) FROM policy)<>1
        OR (SELECT COUNT(*) FROM active) > 1 OR EXISTS(SELECT 1 FROM active WHERE singleton<>1)
        OR (SELECT COUNT(*) FROM creation) > 1 OR EXISTS(SELECT 1 FROM creation WHERE singleton<>1)",
        [],|row|row.get(0)).ok()?;
    (version == 1 && journal == "delete" && tables == 3 && !invalid).then_some(())
}

impl Settings<'_> {
    pub(super) fn with_selection<T>(
        &self,
        policy: &Policy,
        key: &[u8; 32],
        visit: impl FnOnce(&Selection, &Connection) -> Option<T>,
    ) -> Option<T> {
        let file = self.selection_file()?;
        let mut db = file.connect().ok()?;
        let read = db.transaction().ok()?;
        let selected = self.checked_selection(&file, &read, policy, key)?;
        file.verify_connection(&read).ok()?;
        let result = visit(&selected, &read)?;
        file.verify_connection(&read).ok()?;
        read.commit().ok()?;
        Some(result)
    }

    pub(super) fn change_selection<T>(
        &self,
        policy: &Policy,
        key: &[u8; 32],
        visit: impl FnOnce(&Selection, &Connection) -> Option<T>,
    ) -> Option<T> {
        let file = self.selection_file()?;
        let mut db = file.connect_draft_selection_writer().ok()?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .ok()?;
        let selected = self.checked_selection(&file, &tx, policy, key)?;
        file.verify_connection(&tx).ok()?;
        let result = visit(&selected, &tx)?;
        file.verify_draft_selection_write(&tx).ok()?;
        tx.commit().ok()?;
        file.verify_connection(&db).ok()?;
        Some(result)
    }

    fn selection_file(&self) -> Option<DatabaseFile> {
        DatabaseFile::open(
            &self.session_dir.join(SELECTION),
            self.uid,
            Database::DraftSelection,
        )
        .ok()
    }

    fn checked_selection(
        &self,
        file: &DatabaseFile,
        db: &Connection,
        policy: &Policy,
        key: &[u8; 32],
    ) -> Option<Selection> {
        valid_schema(db)?;
        let signature: String = db
            .query_row("SELECT proof FROM policy WHERE singleton=1", [], |row| {
                row.get(0)
            })
            .ok()?;
        proof(
            key,
            (
                "ponsonby/outbox-selection/v1",
                &policy.proof,
                file.inode().to_string(),
            ),
            &signature,
        )?;
        Selection::read(db, policy)
    }
}
