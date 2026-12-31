// SPDX-License-Identifier: AGPL-3.0-only

//! Read settled draft candidates from the selection's protected ledger.

use super::{Ledger, Unavailable, operation, uid};
use crate::outbox::discovery::{DraftCandidate, DraftHead};
use rusqlite::{Transaction, TransactionBehavior, params};
use std::num::NonZeroU32;

impl Ledger {
    pub(crate) fn discovery_heads(
        &self,
        before: Option<NonZeroU32>,
        limit: usize,
    ) -> Result<Vec<DraftCandidate>, Unavailable> {
        let before = before.map_or(i64::from(u32::MAX) + 1, |uid| i64::from(uid.get()));
        let classified_limit = limit.saturating_sub(1);
        let limit = i64::try_from(limit).map_err(|_| Unavailable)?;
        self.inspect(TransactionBehavior::Deferred, |db| {
            let mut statement = db.prepare(
                "SELECT uid, request FROM operation WHERE uid < ?1 ORDER BY uid DESC LIMIT ?2",
            )?;
            let mut rows = statement.query(params![before, limit])?;
            let mut drafts = Vec::new();
            while let Some(row) = rows.next()? {
                let uid = uid(row.get(0)?)?.ok_or(Unavailable)?;
                if drafts.len() == classified_limit {
                    drafts.push(DraftCandidate { uid, current: None });
                    break;
                }
                let request: String = row.get(1)?;
                let stored = operation(db, &request)?.ok_or(Unavailable)?;
                let current = self.discovery_head(db, &stored.root)?;
                if stored.uid != Some(uid) {
                    return Err(Unavailable);
                }
                drafts.push(DraftCandidate {
                    uid,
                    current: current.filter(|draft| draft.head.uid == uid),
                });
            }
            Ok(drafts)
        })
    }

    /// Keep the final ledger read active through the response handoff.
    pub(crate) fn with_discovery_heads<T>(
        &self,
        heads: &[DraftHead],
        use_heads: impl FnOnce() -> Option<T>,
    ) -> Option<T> {
        self.inspect(TransactionBehavior::Deferred, |db| {
            for draft in heads {
                let root = self.identifier(&draft.root_reference)?;
                let current = self.discovery_head(db, &root)?;
                if current.is_none_or(|current| {
                    current.root_reference != draft.root_reference || current.head != draft.head
                }) {
                    return Ok(None);
                }
            }
            self.file.verify_connection(db)?;
            Ok(use_heads())
        })
        .ok()
        .flatten()
    }

    fn discovery_head(
        &self,
        db: &Transaction<'_>,
        root: &str,
    ) -> Result<Option<DraftHead>, Unavailable> {
        let mut query = db.prepare(
            "SELECT request, sealed_request, revision, uid FROM operation
             WHERE root=?1 ORDER BY version DESC LIMIT 1",
        )?;
        let mut rows = query.query([root])?;
        let row = rows.next()?.ok_or(Unavailable)?;
        let request: String = row.get(0)?;
        if operation(db, &request)?.ok_or(Unavailable)?.root != root {
            return Err(Unavailable);
        }
        let Some(head) = self.reference(row)? else {
            return Ok(None);
        };
        let sealed = db.query_row(
            "SELECT sealed_request FROM operation
             WHERE request=?1 AND root=request AND previous IS NULL AND version=0",
            [root],
            |row| row.get(0),
        )?;
        Ok(Some(DraftHead {
            root_reference: self.unseal(root, sealed)?,
            head,
        }))
    }
}
