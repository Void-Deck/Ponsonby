// SPDX-License-Identifier: AGPL-3.0-only

//! Initialize empty, stopped receipt stores. No account or DAV data is written.

use super::super::{ATTEMPT_LOCK, CLAIM_STORE, STATE_SCHEMA, fresh_identity};
use crate::private_storage::{Database, PrivateDirectory, Unavailable};

pub(crate) fn initialize(
    state: &PrivateDirectory,
    anchor: &PrivateDirectory,
) -> Result<String, Unavailable> {
    state.require_separate(anchor)?;
    state.require_empty()?;
    anchor.require_empty()?;
    let store_id = fresh_identity()?;
    let head = fresh_identity()?;
    let insert = "INSERT INTO claim_store VALUES (1, ?1, ?2)";
    state.initialize_database(Database::TaskClaims, |db| {
        for (_, declaration) in STATE_SCHEMA {
            db.execute(declaration, [])?;
        }
        db.execute(insert, [&store_id, &head])?;
        Ok(())
    })?;
    anchor.initialize_database(Database::TaskClaimAnchor, |db| {
        db.execute(CLAIM_STORE, [])?;
        db.execute(insert, [&store_id, &head])?;
        Ok(())
    })?;
    // Until the last file is durable, the runtime refuses this incomplete pair.
    state.verify()?;
    anchor.initialize_calendar_attempt_lock(|db| {
        db.execute(ATTEMPT_LOCK, [])?;
        db.execute("INSERT INTO attempt_lock VALUES (1, ?1)", [&store_id])?;
        Ok(())
    })?;
    Ok(store_id)
}
