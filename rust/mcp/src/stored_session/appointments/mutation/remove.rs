// SPDX-License-Identifier: AGPL-3.0-only

use serde_json::json;

use super::{Applied, CalendarEdit, Phase, Refusal, Transition, Version, Writer, request_budget};

impl Writer<'_> {
    pub(super) async fn remove(&self, version: Version<'_>) -> Result<Applied, Refusal> {
        let store = self.source.store_id().ok_or(Refusal::Unavailable)?;
        // Different windows can identify the same appointment revision.
        let member = self
            .handles
            .open(version.reference)
            .ok_or(Refusal::Conflict)?;
        let cursor = self.mac((
            "event-delete-cursor",
            store,
            member.identity,
            version.revision,
        ))?;
        let deleted = json!({"status":"deleted"});
        let prior = self.ledger.cursor(&cursor).ok_or(Refusal::Unavailable)?;
        match prior.as_ref().map(|record| record.phase) {
            Some(Phase::Confirmed) => {
                return Ok(Applied {
                    response: deleted,
                    edit: None,
                });
            }
            Some(Phase::Rejected) => return Err(Refusal::Conflict),
            Some(Phase::Denied) => return Err(Refusal::Unavailable),
            Some(Phase::Reconciling) => return Err(Refusal::Unknown),
            Some(Phase::Pending) | None => {}
        }
        let existing = self.locate(version).await?;
        let file = &existing.file;
        let scope = self.mac(("event-deletes", store, &file.name, existing.event.uid()))?;
        if self
            .ledger
            .interrupted(&scope)
            .ok_or(Refusal::Unavailable)?
        {
            return Err(Refusal::Unknown);
        }
        if existing.revision != version.revision {
            return Err(Refusal::Conflict);
        }
        if !existing.event.explicitly_private() {
            return Err(Refusal::Unavailable);
        }

        // A fresh search window does not create a new right to repeat a
        // deletion. Keep this key compatible with the fence.
        let content = file.data.replace("\r\n", "\n");
        let operation = self.mac((
            &scope,
            "revision",
            &file.etag,
            content.trim_matches([' ', '\t', '\n']),
        ))?;
        let intent = self.mac((&scope, "delete"))?;
        let pending = self
            .ledger
            .get(&scope, &operation)
            .ok_or(Refusal::Unavailable)?;
        match (&prior, &pending) {
            (None, None) => {}
            (Some(old), Some(row))
                if row.phase == Phase::Pending
                    && row.intent == intent
                    && row.cursor == cursor
                    && old.reference == operation
                    && old.scope == scope => {}
            _ => return Err(Refusal::Conflict),
        }
        // One durable transition before enqueue. Only an exact pending
        // reservation (no previous dispatch) may resume after preflight.
        let mut attempted = None;
        let response = self
            .provider
            .change(&file.name, Some(file), None, |send| {
                self.authorized(|| {
                    let record = if let Some(mut record) = pending {
                        self.ledger.transition(&record, Phase::Reconciling)?;
                        record.phase = Phase::Reconciling;
                        record
                    } else {
                        self.ledger.reserve(
                            &scope,
                            &operation,
                            &cursor,
                            &intent,
                            Phase::Reconciling,
                        )?
                    };
                    attempted = Some(record);
                    self.search.session.request.now()?;
                    send()?;
                    self.dispatched.set(true);
                    request_budget::settle_dispatched_mutation();
                    Some(())
                })
            })
            .await;
        if response == Some(super::Acknowledgment::Conflict) {
            if let Some(attempt) = attempted {
                self.ledger
                    .transition(&attempt, Phase::Rejected)
                    .ok_or(Refusal::Unknown)?;
            }
            return Err(Refusal::Conflict);
        }
        let attempt = attempted.ok_or(Refusal::Unavailable)?;
        if !self.dispatched.get() {
            self.ledger
                .transition(&attempt, Phase::Denied)
                .ok_or(Refusal::Unknown)?;
            return Err(Refusal::Unavailable);
        }
        if response != Some(super::Acknowledgment::Accepted)
            || self.provider.absent(&file.name).await.is_none()
        {
            return Err(Refusal::Unknown);
        }
        self.authorized(|| self.ledger.transition(&attempt, Phase::Confirmed))
            .ok_or(Refusal::Unknown)?;
        let edit = prior.is_none().then_some(CalendarEdit {
            name: existing.file.name,
            transition: Transition::Deleted(existing.event),
            location: self.location,
        });
        Ok(Applied {
            response: deleted,
            edit,
        })
    }
}
