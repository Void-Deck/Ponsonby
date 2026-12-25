// SPDX-License-Identifier: AGPL-3.0-only

use super::{Acknowledgment, Cell, Claim, Deleted, Failure, Success, Version, Writer};
use crate::{caldav::TaskWrite, task_calendar::writable_task};

impl Writer<'_, '_> {
    pub(super) async fn remove(&self, version: Version<'_>) -> Result<Success, Failure> {
        let claim = self.claim(version.reference)?;
        let prior = self
            .ledger
            .deletion(self.scope(), &claim)
            .ok_or(Failure::Unavailable)?;
        if let Some(attempt) = prior {
            if attempt.revision != version.revision {
                return Err(Failure::Unknown);
            }
            return self
                .reconcile_deletion(&claim, attempt.acknowledged)
                .await
                .map(|()| Success::Deleted(None));
        }

        let (file, note) = self.review(version, &claim).await?;
        if !writable_task(&file.calendar, &claim.uid, self.categories()) {
            return Err(Failure::Unavailable);
        }
        let sent = Cell::new(false);
        let reserved = Cell::new(false);
        let answer = self
            .provider
            .change(
                &claim,
                TaskWrite::Delete(&file),
                || self.access.missing_note(&claim),
                |send| {
                    self.enqueue(
                        || {
                            self.ledger
                                .reserve_deletion(self.scope(), &claim, version.revision)?;
                            reserved.set(true);
                            Some(())
                        },
                        &sent,
                        send,
                    )
                },
            )
            .await;
        if answer == Some(Acknowledgment::Absent) {
            // A 404 is never a deletion receipt. Keep the reservation unless
            // the original target can be retired under the current grant.
            let _ = self.reconcile_deletion(&claim, false).await;
            return Err(Failure::Unavailable);
        }
        if answer == Some(Acknowledgment::Conflict) && sent.get() {
            // After a 412, distinguish a newer version of the same task from
            // a missing or replaced target before releasing the reservation.
            self.file(&claim, true).await?;
        }
        let acknowledged = answer == Some(Acknowledgment::Accepted) && sent.get();
        let refused = matches!(
            answer,
            Some(Acknowledgment::Conflict | Acknowledgment::Denied)
        );
        if reserved.get() && (acknowledged || refused || !sent.get()) {
            self.ledger
                .settle_deletion(self.scope(), &claim, version.revision, acknowledged)
                .ok_or(Failure::Unknown)?;
        }
        match answer {
            Some(Acknowledgment::Conflict) => Err(Failure::Conflict),
            Some(Acknowledgment::Denied) => Err(Failure::Unavailable),
            _ if sent.get() => {
                self.reconcile_deletion(&claim, acknowledged).await?;
                Ok(Success::Deleted(Some(Box::new(Deleted {
                    claim,
                    fields: note.fields,
                }))))
            }
            _ => Err(Failure::Unavailable),
        }
    }

    async fn reconcile_deletion(&self, claim: &Claim, acknowledged: bool) -> Result<(), Failure> {
        self.provider.absent(claim).await.ok_or(Failure::Unknown)?;
        self.access
            .claim
            .retire_note(self.scope(), claim)
            .ok_or(Failure::Unavailable)?;
        if acknowledged {
            Ok(())
        } else {
            Err(Failure::Unknown)
        }
    }
}
