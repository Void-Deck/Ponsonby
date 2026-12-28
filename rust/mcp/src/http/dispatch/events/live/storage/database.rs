// SPDX-License-Identifier: AGPL-3.0-only

//! The caller owns the session directory lock through read, decision and
//! commit. No provider calls or callbacks take place inside a transaction.

use std::collections::BTreeMap;

use ring::digest::{SHA256, digest};
use rusqlite::{Connection, MAIN_DB, TransactionBehavior, params};

use super::{super::MAX_SUBSCRIPTIONS, LIMIT, Store, Subscriptions, open};
use crate::private_storage::DatabaseFile;

const ROWS: &str = "CREATE TABLE subscription (
    id TEXT PRIMARY KEY, record BLOB NOT NULL
) STRICT, WITHOUT ROWID";
const CATALOG: &str = "CREATE TABLE catalog (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1), seal BLOB NOT NULL
) STRICT";

// Authenticate membership as well as each row. Removing an encrypted row or
// replaying an earlier version of it must not silently undo a delivery.
type Inventory = BTreeMap<String, [u8; 32]>;

fn valid_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn fingerprint(record: &[u8]) -> Option<[u8; 32]> {
    digest(&SHA256, record).as_ref().try_into().ok()
}

fn schema_matches(db: &Connection) -> Option<()> {
    let schema = db
        .prepare("SELECT sql FROM sqlite_schema ORDER BY name LIMIT 3")
        .ok()?
        .query_map([], |row| row.get::<_, String>(0))
        .ok()?
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    (schema == [CATALOG, ROWS]).then_some(())
}

impl Store<'_> {
    pub(super) fn install(&self, entries: &Subscriptions) -> Option<()> {
        // Build privately in memory. Only a complete, authenticated SQLite
        // image can replace a valid 0.2 snapshot. No stale migration source
        // remains to resurrect an expired or withdrawn subscription.
        let mut db = Connection::open_in_memory().ok()?;
        db.execute_batch("PRAGMA page_size=4096;").ok()?;
        let tx = db.transaction().ok()?;
        tx.execute(ROWS, []).ok()?;
        tx.execute(CATALOG, []).ok()?;
        self.write_rows(&tx, entries, &Subscriptions::new(), Inventory::new())?;
        tx.commit().ok()?;
        let (saved, _) = self.read_rows(&db)?;
        if saved != *entries {
            return None;
        }
        let image = db.serialize(MAIN_DB).ok()?;
        self.directory.install_notifications(&image).ok()
    }

    pub(super) fn read_database(&self, file: DatabaseFile, recover: bool) -> Option<Subscriptions> {
        let mut db = if recover {
            file.notification_writer().ok()?
        } else {
            file.connect().ok()?
        };
        let tx = db.transaction().ok()?;
        let (entries, _) = self.read_rows(&tx)?;
        file.verify_connection(&tx).ok()?;
        tx.commit().ok()?;
        Some(entries)
    }

    pub(super) fn update_database(
        &self,
        file: DatabaseFile,
        entries: &Subscriptions,
    ) -> Option<()> {
        let mut db = file.notification_writer().ok()?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .ok()?;
        let (before, inventory) = self.read_rows(&tx)?;
        if before != *entries {
            self.write_rows(&tx, entries, &before, inventory)?;
        }
        file.verify_notification_write(&tx).ok()?;
        tx.commit().ok()?;
        file.verify_connection(&db).ok()
    }

    fn read_rows(&self, db: &Connection) -> Option<(Subscriptions, Inventory)> {
        schema_matches(db)?;
        let mut seal: Vec<u8> = db
            .query_row(
                "SELECT seal FROM catalog WHERE singleton=1 AND length(seal) <= 16384",
                [],
                |row| row.get(0),
            )
            .ok()?;
        // Empty AAD is reserved for the inventory. Row IDs are never empty.
        let expected = open(&self.row_key, b"", &mut seal)?;
        let mut entries = Subscriptions::new();
        let mut inventory = Inventory::new();
        let mut query = db.prepare("SELECT id, record FROM subscription").ok()?;
        let mut rows = query.query([]).ok()?;
        let mut budget = LIMIT + MAX_SUBSCRIPTIONS * super::SEAL_BYTES;
        while let Some(row) = rows.next().ok()? {
            if entries.len() >= MAX_SUBSCRIPTIONS {
                return None;
            }
            let id = row.get_ref(0).ok()?.as_str().ok()?;
            if !valid_id(id) {
                return None;
            }
            let record = row.get_ref(1).ok()?.as_blob().ok()?;
            budget = budget.checked_sub(record.len())?;
            if inventory
                .insert(id.to_owned(), fingerprint(record)?)
                .is_some()
            {
                return None;
            }
            let mut data = record.to_vec();
            let body = open(&self.row_key, id.as_bytes(), &mut data)?;
            entries.insert(id.to_owned(), serde_json::from_slice(body).ok()?);
        }
        if serde_json::to_vec(&inventory).ok()? != expected {
            return None;
        }
        Some((entries, inventory))
    }

    fn write_rows(
        &self,
        db: &Connection,
        entries: &Subscriptions,
        before: &Subscriptions,
        mut inventory: Inventory,
    ) -> Option<()> {
        for id in before.keys().filter(|id| !entries.contains_key(*id)) {
            db.execute("DELETE FROM subscription WHERE id=?1", [id])
                .ok()?;
            inventory.remove(id)?;
        }
        for (id, subscription) in entries {
            if !valid_id(id) {
                return None;
            }
            if before.get(id) == Some(subscription) {
                continue;
            }
            let record = self.seal(id, serde_json::to_vec(subscription).ok()?)?;
            inventory.insert(id.clone(), fingerprint(&record)?);
            db.execute(
                "INSERT INTO subscription (id,record) VALUES (?1,?2)
                 ON CONFLICT(id) DO UPDATE SET record=excluded.record",
                params![id, record],
            )
            .ok()?;
        }
        let seal = self.seal("", serde_json::to_vec(&inventory).ok()?)?;
        db.execute(
            "INSERT INTO catalog (singleton,seal) VALUES (1,?1)
             ON CONFLICT(singleton) DO UPDATE SET seal=excluded.seal",
            [seal],
        )
        .ok()?;
        Some(())
    }
}
