// SPDX-License-Identifier: AGPL-3.0-only

use super::{
    Acknowledgment, Cell, Failure, Saved, SavedEdit, Success, Writer, claim_for, request::Create,
};
use crate::{caldav::TaskWrite, calendar_claim::attempts::Phase, task_calendar};

impl Writer<'_, '_> {
    fn create_intent(
        &self,
        title: &str,
        due: Option<&str>,
        labels: &[String],
    ) -> Result<String, Failure> {
        self.access
            .creation_intent(self.grant, title, due, labels)
            .ok_or(Failure::Unavailable)
    }

    pub(super) async fn create(&self, input: &Create<'_>) -> Result<Success, Failure> {
        let reference = self.mac(&["reference", input.request])?;
        let intent = self.create_intent(input.title, input.due, &input.categories)?;
        let retired = self
            .access
            .with_notes(self.grant, |notes| notes.retired(&reference))
            .ok_or(Failure::Unavailable)?;
        if retired {
            return Err(Failure::Unavailable);
        }
        let prior = self
            .ledger
            .get(self.scope(), &reference)
            .ok_or(Failure::Unavailable)?;
        let (mut record, acknowledged) = match prior {
            Some(record) => {
                if record.intent != intent || record.phase == Phase::Rejected {
                    return Err(Failure::Conflict);
                }
                if record.phase == Phase::Denied {
                    return Err(Failure::Unavailable);
                }
                // A pending claim may have reached DAV. Read back
                // its original target even when the creation acknowledgment was lost.
                (record, false)
            }
            None => {
                let cursor = self.mac(&["cursor", &reference])?;
                let mut record = self
                    .authorized(|| {
                        self.ledger.reserve(
                            self.scope(),
                            &reference,
                            &cursor,
                            &intent,
                            Phase::Pending,
                        )
                    })
                    .ok_or(Failure::Unknown)?;
                let claim = claim_for(&record);
                let body = self.now().ok().and_then(|now| {
                    task_calendar::create_task(
                        &claim.uid,
                        input.title,
                        input.due,
                        &input.categories,
                        now,
                    )
                });
                let Some(body) = body else {
                    self.ledger
                        .transition(&record, Phase::Denied)
                        .ok_or(Failure::Unavailable)?;
                    return Err(Failure::Unavailable);
                };
                let sent = Cell::new(false);
                let answer = self
                    .provider
                    .change(
                        &claim,
                        TaskWrite::Create(body),
                        || {},
                        |send| {
                            self.enqueue(
                                || {
                                    self.ledger.transition(&record, Phase::Reconciling)?;
                                    record.phase = Phase::Reconciling;
                                    Some(())
                                },
                                &sent,
                                send,
                            )
                        },
                    )
                    .await;
                if answer == Some(Acknowledgment::Conflict) {
                    self.ledger
                        .transition(&record, Phase::Rejected)
                        .ok_or(Failure::Unknown)?;
                    return Err(Failure::Conflict);
                }
                if !sent.get() {
                    self.ledger
                        .transition(&record, Phase::Denied)
                        .ok_or(Failure::Unavailable)?;
                    return Err(Failure::Unavailable);
                }
                (record, answer == Some(Acknowledgment::Accepted))
            }
        };

        let claim = claim_for(&record);
        let confirmed = record.phase == Phase::Confirmed;
        let before = if confirmed {
            self.before(&claim)?
        } else {
            None
        };
        let file = self
            .file(&claim, confirmed)
            .await
            .map_err(|_| Failure::Unknown)?;
        let note = self.note(&claim, &file).ok_or(Failure::Unknown)?;
        if !confirmed {
            let fields = &note.fields;
            if fields.due_time_zone.is_some()
                || self.create_intent(&fields.title, fields.due.as_deref(), &fields.categories)?
                    != intent
                || !task_calendar::writable_task(&file.calendar, &claim.uid, self.categories())
            {
                return Err(Failure::Unknown);
            }
            self.authorized(|| {
                if record.phase == Phase::Pending {
                    self.ledger.transition(&record, Phase::Reconciling)?;
                    record.phase = Phase::Reconciling;
                }
                self.ledger.transition(&record, Phase::Confirmed)
            })
            .ok_or(Failure::Unknown)?;
        }
        // The creation intent leaves status and progress untouched in recovery.
        // Attribute the observed version only if those fields also match a fresh create.
        let edit = (acknowledged
            && note.fields.status == task_calendar::TaskStatus::Open
            && note.fields.progress.is_none())
        .then_some(SavedEdit::Created);
        Ok(Success::Saved(Box::new(Saved {
            claim,
            note,
            before,
            edit,
        })))
    }
}
