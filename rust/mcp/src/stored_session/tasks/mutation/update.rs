// SPDX-License-Identifier: AGPL-3.0-only

use super::{Acknowledgment, Cell, Failure, Saved, SavedEdit, Success, Version, Writer};
use crate::{
    caldav::TaskWrite,
    calendar_claim::attempts::Phase,
    task_calendar::{TaskChange, TaskStatus, edit_task, preserved_task_fields},
};

impl Writer<'_, '_> {
    pub(super) async fn update(
        &self,
        version: Version<'_>,
        change: &TaskChange,
    ) -> Result<Success, Failure> {
        let claim = self.claim(version.reference)?;
        let scope = self.mac(&["task-updates", &claim.reference, &claim.uid])?;
        // A provider can apply the edit and retain its ETag. The submitted
        // revision fences that attempt even if its current content changed.
        let reference = self.mac(&["task-update", &scope, version.revision])?;
        let intent = match change {
            TaskChange::Progress(progress) => self.mac(&["progress", progress])?,
            TaskChange::Complete => self.mac(&["complete"])?,
            TaskChange::Categories(labels) => {
                let encoded = serde_json::to_string(labels).map_err(|_| Failure::Unavailable)?;
                self.mac(&["categories", &encoded])?
            }
        };
        if let Some(prior) = self
            .ledger
            .get(&scope, &reference)
            .ok_or(Failure::Unavailable)?
        {
            if prior.intent != intent {
                return Err(Failure::Conflict);
            }
            return Err(match prior.phase {
                Phase::Confirmed | Phase::Rejected => Failure::Conflict,
                Phase::Denied => Failure::Unavailable,
                Phase::Pending | Phase::Reconciling => Failure::Unknown,
            });
        }

        let before = self.before(&claim)?;
        let (file, note) = self.review(version, &claim).await?;
        if note.fields.status != TaskStatus::Open {
            return Err(Failure::Conflict);
        }

        let body = edit_task(
            &file.calendar,
            &claim.uid,
            change,
            self.categories(),
            self.now()?,
        )
        .ok_or(Failure::Unavailable)?;
        let cursor = self.mac(&["task-update-cursor", &reference])?;
        let sent = Cell::new(false);
        let mut record = None;
        let answer = self
            .provider
            .change(
                &claim,
                TaskWrite::Update {
                    previous: &file,
                    body,
                },
                || self.access.missing_note(&claim),
                |send| {
                    self.enqueue(
                        || {
                            record = Some(self.ledger.reserve_note_update(
                                self.scope(),
                                &claim,
                                [&scope, &reference, &cursor, &intent],
                            )?);
                            Some(())
                        },
                        &sent,
                        send,
                    )
                },
            )
            .await;
        if answer == Some(Acknowledgment::Conflict) {
            if let Some(record) = record {
                self.ledger
                    .transition(&record, Phase::Rejected)
                    .ok_or(Failure::Unknown)?;
            }
            return Err(Failure::Conflict);
        }
        let attempted = record.ok_or(Failure::Unavailable)?;
        if !sent.get() {
            self.ledger
                .transition(&attempted, Phase::Denied)
                .ok_or(Failure::Unknown)?;
            return Err(Failure::Unavailable);
        }
        // The saved revision must be read from the original UID at its original
        // address. A lost acknowledgment cannot justify a new edit on this revision.
        if answer != Some(Acknowledgment::Accepted) {
            return Err(Failure::Unknown);
        }
        let saved = self
            .file(&claim, true)
            .await
            .map_err(|_| Failure::Unknown)?;
        let saved_note = self.note(&claim, &saved).ok_or(Failure::Unknown)?;
        let old = &note.fields;
        let new = &saved_note.fields;
        let progress = match change {
            TaskChange::Progress(progress) => Some(progress),
            _ => old.progress.as_ref(),
        };
        let categories = match change {
            TaskChange::Categories(labels) => labels,
            _ => &old.categories,
        };
        let status = if matches!(change, TaskChange::Complete) {
            &TaskStatus::Completed
        } else {
            &old.status
        };
        if new.title != old.title
            || new.due != old.due
            || new.due_time_zone != old.due_time_zone
            || new.progress.as_ref() != progress
            || &new.status != status
            || &new.categories != categories
            || !preserved_task_fields(&file.calendar, &saved.calendar, change)
        {
            return Err(Failure::Unknown);
        }
        self.authorized(|| self.ledger.transition(&attempted, Phase::Confirmed))
            .ok_or(Failure::Unknown)?;
        Ok(Success::Saved(Box::new(Saved {
            claim,
            note: saved_note,
            before,
            edit: Some(SavedEdit::Revised(note.fields)),
        })))
    }
}
