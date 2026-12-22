// SPDX-License-Identifier: AGPL-3.0-only

//! A lost creation reply must not require a fresh chat to know the original
//! request ID. Verify only the claimed address and creation intent. This
//! advances local evidence and never issues a CalDAV write.

use std::cell::Cell;

use super::{Claim, Component, Grant, Handle, ManagedTask, TaskRead, TaskSession};
use crate::{
    calendar_claim::attempts::Phase,
    task_calendar::{CategoryAccess, parse_managed_task, writable_task},
    task_reader::observation::mac,
};

impl TaskSession<'_> {
    pub(super) fn creation_intent(
        &self,
        grant: &Grant,
        title: &str,
        due: Option<&str>,
        labels: &[String],
    ) -> Option<String> {
        let key = self.session.request.inbox.reference_key;
        let scope = &grant.note_scope;
        if !labels.is_empty() {
            let encoded = serde_json::to_string(labels).ok()?;
            mac(
                key,
                scope,
                &[
                    "categorized-intent",
                    title,
                    due.unwrap_or_default(),
                    &encoded,
                ],
            )
        } else if let Some(due) = due {
            mac(key, scope, &["intent", title, due])
        } else {
            mac(key, scope, &["intent", title])
        }
    }

    pub(super) fn recover(&self, grant: &Grant, claim: &Claim) -> Option<bool> {
        if !self.unresolved.borrow().contains(claim) {
            return Some(true);
        }
        let inventory = self.inventory.borrow();
        let Some((etag, Component::Task)) = inventory.as_ref()?.member(&claim.name) else {
            // Absence cannot authorize another creation or a new target.
            return Some(false);
        };
        let replaced = Cell::new(false);
        let result = Handle::current().block_on(self.source.account.covered_task(
            ManagedTask {
                name: &claim.name,
                uid: &claim.uid,
            },
            TaskRead {
                policy: self.source.policy,
                collection: self.source.collection,
                etag,
            },
            || {
                self.with_notes(grant, |notes| notes.provisional(claim))
                    .unwrap_or(false)
            },
            || self.missing_collection(),
            || replaced.set(true),
        ));
        if replaced.get() {
            return Some(false);
        }
        let file = result.ok()?;
        let categories = if grant.categories {
            CategoryAccess::Granted
        } else {
            CategoryAccess::Hidden
        };
        if file.name != claim.name || !writable_task(&file.calendar, &claim.uid, categories) {
            return Some(false);
        }
        let (_, task) = parse_managed_task(&file.calendar, categories)?;
        if task.due_time_zone.is_some() {
            return Some(false);
        }
        let intent =
            self.creation_intent(grant, &task.title, task.due.as_deref(), &task.categories)?;

        // Serialize promotion with a possibly outstanding write and recheck
        // the creation binding and grant before changing its phase.
        let attempts = self.claim.lock_attempts()?;
        let record = attempts.get(&self.identity.claim_scope, &claim.reference)??;
        if record.uid != claim.uid || record.name != claim.name || record.intent != intent {
            return Some(false);
        }
        self.session.with_decision(|decision| {
            if self.grant(decision?)? != *grant {
                return None;
            }
            self.session.request.now()?;
            if record.phase != Phase::Reconciling {
                return None;
            }
            attempts.transition(&record, Phase::Confirmed)
        })?;
        self.unresolved.borrow_mut().retain(|item| item != claim);
        self.recovered.replace(Some(file));
        Some(true)
    }
}
