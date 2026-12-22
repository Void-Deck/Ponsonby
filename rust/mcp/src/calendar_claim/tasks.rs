// SPDX-License-Identifier: AGPL-3.0-only

//! Managed notes in the anchored claim pair.

use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior, params};

use super::{
    CalendarClaim, ClaimStatus, advance_head,
    attempts::{Attempts, Phase, Record},
    fresh_identity, identity,
};
use crate::{
    private_storage::{LOCK_WAIT, Unavailable},
    task_reader::{Checkpoint, Claim, Observation, Snapshot},
};

const NOTE: &str = "SELECT ref, uid, resource_name, cursor, intent FROM main.note_claims
    WHERE scope = ?1 AND phase = 'confirmed'";
// A reservation alone does not authorize reading an unconfirmed UID.
// Only a dispatched creation can enter automatic recovery.
const CANDIDATES: &str =
    "SELECT ref, uid, resource_name, cursor, intent, phase FROM main.note_claims
    WHERE scope = ?1 AND phase IN ('confirmed','reconciling')";
const LIVE: &str = " AND ref NOT IN (SELECT ref FROM main.stock_note_retirements)";
const CHECKPOINT: &str = "CREATE TABLE IF NOT EXISTS main.note_checkpoints (
    ref TEXT PRIMARY KEY REFERENCES note_claims (ref), generation TEXT NOT NULL,
    title TEXT NOT NULL, due TEXT NOT NULL, status TEXT NOT NULL, progress TEXT NOT NULL
) STRICT";
const CATEGORY: &str = "CREATE TABLE IF NOT EXISTS main.note_category_checkpoints (
    ref TEXT PRIMARY KEY REFERENCES note_claims (ref), categories TEXT NOT NULL
) STRICT";

impl CalendarClaim {
    pub(crate) fn with_notes<T>(
        &self,
        scope: &str,
        f: impl FnOnce(Notes<'_>) -> Option<T>,
    ) -> Option<T> {
        let current = self.hold_current()?;
        f(Notes {
            db: &current.pair,
            scope,
        })
    }

    pub(crate) fn retire_note(&self, scope: &str, claim: &Claim) -> Option<()> {
        self.change_notes(
            scope,
            |notes| {
                if notes.confirmed(&claim.reference)? != *claim {
                    return None;
                }
                notes.db.execute_batch(super::RETIREMENTS).ok()?;
                (notes
                    .db
                    .execute(
                        "INSERT INTO main.stock_note_retirements (ref) VALUES (?1)",
                        [&claim.reference],
                    )
                    .ok()?
                    == 1)
                    .then_some(())
            },
            || true,
            || {},
        )
    }

    pub(crate) fn observe_note(
        &self,
        scope: &str,
        claim: &Claim,
        observation: Observation<'_>,
        authorized: impl FnOnce() -> bool,
        disclose: impl FnOnce(),
    ) -> Option<()> {
        self.change_notes(
            scope,
            |notes| {
                if notes.confirmed(&claim.reference)? != *claim
                    || notes.checkpoint(claim)?.as_ref() != observation.before
                {
                    return None;
                }
                let generation = notes.save(&claim.reference, observation.after)?;
                (notes.checkpoint(claim)??.generation == generation).then_some(())
            },
            authorized,
            disclose,
        )
    }

    fn change_notes(
        &self,
        scope: &str,
        change: impl FnOnce(Notes<'_>) -> Option<()>,
        authorized: impl FnOnce() -> bool,
        committed: impl FnOnce(),
    ) -> Option<()> {
        let state = self.observation.lock().ok()?;
        if !self.readable(&state) {
            return None;
        }
        let mut attempt = self.attempt_lock.connect().ok()?;
        let attempt = attempt.transaction().ok()?;
        self.check_attempt_lock(&attempt).ok()?;
        let mut reader = self.state.connect_task_claims(&self.anchor, false).ok()?;
        let read = reader.transaction().ok()?;
        if !matches!(self.check_claim(&read), Ok(ClaimStatus::Active)) {
            return None;
        }
        // Pin the checked DELETE mode while the writer reserves both stores.
        // Do not wait for another writer whose commit our read locks could block.
        let mut writer = self.state.connect_task_claims(&self.anchor, true).ok()?;
        let writer = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .ok()?;
        if !matches!(self.check_claim(&writer), Ok(ClaimStatus::Active)) {
            return None;
        }
        read.rollback().ok()?;
        drop(reader);
        writer.busy_timeout(LOCK_WAIT).ok()?;
        change(Notes { db: &writer, scope })?;
        advance_head(&writer).ok()?;
        self.attempt_lock.verify_connection(&attempt).ok()?;
        self.state
            .verify_task_claims(&writer, &self.anchor, true)
            .ok()?;
        // The checkpoint commit is the handoff decision. Enqueue under
        // the original grant and session locks without a second, fallible
        // transaction between committing and releasing the response.
        if !authorized() {
            return None;
        }
        writer.commit().ok()?;
        committed();
        Some(())
    }
}

pub(crate) struct Notes<'a> {
    db: &'a Connection,
    scope: &'a str,
}

impl Notes<'_> {
    pub(crate) fn retired(&self, reference: &str) -> Option<bool> {
        if !table(self.db, "stock_note_retirements").ok()? {
            return Some(false);
        }
        self.db
            .prepare("SELECT 1 FROM main.stock_note_retirements WHERE ref = ?1")
            .ok()?
            .exists([reference])
            .ok()
    }

    fn live(&self) -> Result<&'static str, Unavailable> {
        Ok(if table(self.db, "stock_note_retirements")? {
            LIVE
        } else {
            ""
        })
    }

    pub(crate) fn confirmed(&self, reference: &str) -> Option<Claim> {
        let live = self.live().ok()?;
        self.db
            .query_row(
                &format!("{NOTE}{live} AND ref = ?2"),
                [self.scope, reference],
                decode_claim,
            )
            .ok()
    }

    pub(crate) fn provisional(&self, claim: &Claim) -> Option<bool> {
        let live = self.live().ok()?;
        let row = self
            .db
            .query_row(
                &format!("{CANDIDATES}{live} AND phase != 'confirmed' AND ref = ?2"),
                [self.scope, &claim.reference],
                decode_claim,
            )
            .optional()
            .ok()?;
        Some(row.as_ref() == Some(claim))
    }

    pub(crate) fn candidates(
        &self,
        after: Option<&str>,
        limit: usize,
    ) -> Option<Vec<(Claim, bool)>> {
        let live = self.live().ok()?;
        let limit = i64::try_from(limit).ok()?;
        let mut rows = self
            .db
            .prepare(&format!(
                "{CANDIDATES}{live} AND ref > ?2 ORDER BY ref LIMIT ?3"
            ))
            .ok()?;
        rows.query_map(params![self.scope, after.unwrap_or(""), limit], |row| {
            Ok((decode_claim(row)?, row.get::<_, String>(5)? != "confirmed"))
        })
        .ok()?
        .collect::<Result<_, _>>()
        .ok()
    }

    pub(crate) fn checkpoint(&self, claim: &Claim) -> Option<Option<Snapshot>> {
        if self.confirmed(&claim.reference)? != *claim {
            return None;
        }
        let record = if table(self.db, "note_checkpoints").ok()? {
            self.db.query_row(
                "SELECT generation, title, due, progress, status FROM main.note_checkpoints WHERE ref = ?1",
                [&claim.reference],
                |row| Ok(Snapshot {
                    generation: row.get(0)?,
                    fields: Checkpoint {
                        title: row.get(1)?, due: row.get(2)?, progress: row.get(3)?,
                        status: row.get(4)?, categories: None,
                    },
                }),
            ).optional().ok()?
        } else {
            None
        };
        let categories: Option<String> = if table(self.db, "note_category_checkpoints").ok()? {
            self.db
                .query_row(
                    "SELECT categories FROM main.note_category_checkpoints WHERE ref = ?1",
                    [&claim.reference],
                    |row| row.get(0),
                )
                .optional()
                .ok()?
        } else {
            None
        };
        if categories.as_deref().is_some_and(|value| !identity(value)) {
            return None;
        }
        match record {
            Some(mut snapshot) => {
                let fields = &mut snapshot.fields;
                if [
                    &snapshot.generation,
                    &fields.title,
                    &fields.due,
                    &fields.progress,
                    &fields.status,
                ]
                .into_iter()
                .any(|value| !identity(value))
                {
                    return None;
                }
                fields.categories = categories;
                Some(Some(snapshot))
            }
            None => categories.is_none().then_some(None),
        }
    }

    fn save(&self, reference: &str, fields: &Checkpoint) -> Option<String> {
        let generation = fresh_identity().ok()?;
        self.db.execute_batch(CHECKPOINT).ok()?;
        if self
            .db
            .execute(
                "INSERT INTO main.note_checkpoints (ref, generation, title, due, status, progress)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT (ref) DO UPDATE SET
             generation = excluded.generation, title = excluded.title, due = excluded.due,
             status = excluded.status, progress = excluded.progress",
                params![
                    reference,
                    generation,
                    fields.title,
                    fields.due,
                    fields.status,
                    fields.progress
                ],
            )
            .ok()?
            != 1
        {
            return None;
        }
        if let Some(categories) = &fields.categories {
            self.db.execute_batch(CATEGORY).ok()?;
            if self
                .db
                .execute(
                    "INSERT INTO main.note_category_checkpoints (ref, categories) VALUES (?1, ?2)
                 ON CONFLICT (ref) DO UPDATE SET categories = excluded.categories",
                    [reference, categories],
                )
                .ok()?
                != 1
            {
                return None;
            }
        }
        Some(generation)
    }
}

fn table(db: &Connection, name: &str) -> Result<bool, rusqlite::Error> {
    db.prepare("SELECT 1 FROM main.sqlite_schema WHERE type = 'table' AND name = ?1")?
        .exists([name])
}

fn decode_claim(row: &rusqlite::Row<'_>) -> Result<Claim, rusqlite::Error> {
    let claim = Claim {
        reference: row.get(0)?,
        uid: row.get(1)?,
        name: row.get(2)?,
    };
    let cursor: String = row.get(3)?;
    let intent: String = row.get(4)?;
    let valid_identifiers = [&claim.reference, &claim.uid, &cursor, &intent]
        .into_iter()
        .all(|value| identity(value));
    if !valid_identifiers || !claim.name.strip_suffix(".ics").is_some_and(identity) {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(claim)
}

const DELETIONS: &str = "CREATE TABLE IF NOT EXISTS main.stock_note_deletions (
    ref TEXT PRIMARY KEY REFERENCES note_claims (ref), revision TEXT NOT NULL,
    phase TEXT NOT NULL CHECK (phase IN ('pending', 'acknowledged'))
) STRICT";

pub(crate) struct Deletion {
    pub revision: String,
    pub acknowledged: bool,
}

impl Attempts<'_> {
    pub(crate) fn reserve_note_update(
        &self,
        note_scope: &str,
        claim: &Claim,
        fence: [&str; 4],
    ) -> Option<Record> {
        let [scope, reference, cursor, intent] = fence;
        self.reserve_when(scope, reference, cursor, intent, Phase::Reconciling, |db| {
            (Notes {
                db,
                scope: note_scope,
            })
            .confirmed(&claim.reference)
            .as_ref()
                == Some(claim)
        })
    }

    pub(crate) fn deletion(&self, scope: &str, claim: &Claim) -> Option<Option<Deletion>> {
        self.read(|db| {
            if (Notes { db, scope }).confirmed(&claim.reference).as_ref() != Some(claim) {
                return Err(rusqlite::Error::InvalidQuery);
            }
            if !table(db, "stock_note_deletions")? {
                return Ok(None);
            }
            db.query_row(
                "SELECT revision, phase FROM main.stock_note_deletions WHERE ref = ?1",
                [&claim.reference],
                |row| {
                    let revision = row.get::<_, String>(0)?;
                    let phase = row.get::<_, String>(1)?;
                    if !identity(&revision) || !matches!(phase.as_str(), "pending" | "acknowledged")
                    {
                        return Err(rusqlite::Error::InvalidQuery);
                    }
                    Ok(Deletion {
                        revision,
                        acknowledged: phase == "acknowledged",
                    })
                },
            )
            .optional()
        })
    }

    pub(crate) fn reserve_deletion(
        &self,
        scope: &str,
        claim: &Claim,
        revision: &str,
    ) -> Option<()> {
        self.write(|db| {
            if !identity(revision)
                || (Notes { db, scope }).confirmed(&claim.reference).as_ref() != Some(claim)
            {
                return Err(Unavailable);
            }
            db.execute_batch(DELETIONS)?;
            if db.execute(
                "INSERT INTO main.stock_note_deletions VALUES (?1, ?2, 'pending')
                 ON CONFLICT (ref) DO NOTHING",
                [&claim.reference, revision],
            )? != 1
            {
                return Err(Unavailable);
            }
            Ok(())
        })
    }

    pub(crate) fn settle_deletion(
        &self,
        scope: &str,
        claim: &Claim,
        revision: &str,
        acknowledged: bool,
    ) -> Option<()> {
        self.write(|db| {
            if (Notes { db, scope }).confirmed(&claim.reference).as_ref() != Some(claim) {
                return Err(Unavailable);
            }
            let statement = if acknowledged {
                "UPDATE main.stock_note_deletions SET phase = 'acknowledged'"
            } else {
                "DELETE FROM main.stock_note_deletions"
            };
            if db.execute(
                &format!("{statement} WHERE ref = ?1 AND revision = ?2 AND phase = 'pending'"),
                [&claim.reference, revision],
            )? != 1
            {
                return Err(Unavailable);
            }
            Ok(())
        })
    }
}
