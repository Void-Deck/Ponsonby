// SPDX-License-Identifier: AGPL-3.0-only

//! A baseline advances only for the reference a callback acknowledged.
//! Other edits are coalesced against the next complete observation.

use super::super::{Change, Filter, Projection};
use super::{Job, Pending, READ_PERIOD, StoredSearch, random_id};
use crate::{
    caldav::{CalendarChange, CalendarSnapshot},
    stored_session::notifications::{ChangeFingerprint, ChangeRead},
};

impl Job<'_> {
    fn projection(&self, search: &StoredSearch<'_>) -> Option<Projection> {
        self.sub
            .filter
            .snapshot(search, self.sub.started, ChangeRead::Poll, || {
                self.current(search)
            })
    }

    pub(super) fn observe_changes(&self, search: &StoredSearch<'_>) -> Option<()> {
        let current = self.projection(search)?;
        let baseline = self.sub.baseline.as_ref()?;
        // Retire old keys before adding replacements. The committed map
        // stays within the per-observation cap even if every member moves.
        let difference =
            CalendarSnapshot::compare_members(&current, baseline, ChangeFingerprint::same_revision)
                .into_iter()
                .min_by_key(|item| !matches!(item, CalendarChange::NoLongerListed { .. }));
        self.update(
            |sub, now| {
                if self.reader.origin_writing(sub) {
                    return None;
                }
                let saved = sub.baseline.as_mut()?;
                if !sub.waiting.is_empty() || saved != baseline {
                    return None;
                }
                if sub.filter == Filter::AppointmentChanges {
                    for (reference, fingerprint) in saved.iter_mut() {
                        if let Some(observed) = current.get(reference) {
                            fingerprint.enrich_unchanged(observed);
                        }
                    }
                }
                sub.failures = 0;
                sub.next_check = now + READ_PERIOD;
                if let Some(item) = difference {
                    let (reference, change) = match item {
                        CalendarChange::Added { member } => (member, Change::Added),
                        CalendarChange::Revised { member } => (member, Change::Revised),
                        CalendarChange::NoLongerListed { member } => {
                            (member, Change::NoLongerListed)
                        }
                    };
                    sub.waiting.push(Pending {
                        id: random_id()?,
                        reference: reference.to_owned(),
                        occurred_ms: now.try_into().ok()?,
                        occurrence: None,
                        change: Some(change),
                        fingerprint: current.get(reference).cloned(),
                        attempts: 0,
                        retry_ms: now,
                    });
                    sub.next_check = now;
                }
                Some(())
            },
            true,
        )
    }

    pub(super) fn revalidate_change(
        &self,
        search: &StoredSearch<'_>,
        pending: &mut Pending,
    ) -> Option<bool> {
        let latest = self.projection(search)?;
        let unchanged = match (latest.get(&pending.reference), pending.fingerprint.as_mut()) {
            (Some(observed), Some(expected)) if observed.same_revision(expected) => {
                expected.enrich_unchanged(observed);
                true
            }
            (None, None) => true,
            _ => false,
        };
        if !unchanged {
            // A later edit or withdrawal superseded this frame. The next
            // poll compares with the last acknowledged version again.
            self.discard(pending, None)?;
            return Some(false);
        }
        Some(true)
    }
}

impl Pending {
    pub(super) fn settle_change(&self, baseline: &mut Projection) -> Option<()> {
        match (self.change?, self.fingerprint.as_ref()) {
            (Change::NoLongerListed, None) => {
                baseline.remove(&self.reference)?;
            }
            (Change::Added | Change::Revised, Some(tag)) => {
                baseline.insert(self.reference.clone(), tag.clone());
            }
            _ => return None,
        }
        Some(())
    }
}
