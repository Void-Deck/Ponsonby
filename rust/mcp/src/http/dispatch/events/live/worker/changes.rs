// SPDX-License-Identifier: AGPL-3.0-only

//! A baseline advances only for the reference a callback acknowledged.
//! Other edits are coalesced against the next complete observation.

use super::super::{Change, Filter, Projection};
use super::{Job, Pending, READ_PERIOD, StoredSearch, Subscription, random_id};
use crate::{
    caldav::{CalendarChange, CalendarSnapshot},
    stored_session::notifications::{ChangeFingerprint, ChangeRead},
};

impl Job<'_> {
    fn projection(&self, search: &StoredSearch<'_>) -> Option<Projection> {
        self.calendar_read(self.sub.filter.snapshot(
            search,
            self.sub.started,
            ChangeRead::Poll(self.cleanup.clone()),
            || self.current(search),
        ))
    }

    pub(super) fn observe_changes(&self, search: &StoredSearch<'_>) -> Option<()> {
        let current = self.projection(search);
        let observation =
            CalendarObservation::compare(self.sub.baseline.as_ref()?, current.as_ref())?;
        self.update(
            |sub, now| {
                if self.reader.origin_writing(sub) {
                    return None;
                }
                sub.observe_changes(observation, now, random_id)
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
        if !pending.matches_observation(&latest) {
            // A later edit or withdrawal superseded this frame. The next
            // poll compares with the last acknowledged version again.
            self.discard(pending, None)?;
            return Some(false);
        }
        Some(true)
    }
}

/// Compare an entire snapshot before taking the subscription lock. Keep the
/// result together with the baseline that the commit must still match.
pub(super) struct CalendarObservation<'a> {
    baseline: &'a Projection,
    current: &'a Projection,
    difference: Option<CalendarChange<'a>>,
}

impl<'a> CalendarObservation<'a> {
    pub(super) fn compare(
        baseline: &'a Projection,
        snapshot: Option<&'a Projection>,
    ) -> Option<Self> {
        let current = snapshot?;
        // Retire old keys before adding replacements so a move cannot
        // overflow the per-observation cap.
        let difference =
            CalendarSnapshot::compare_members(current, baseline, ChangeFingerprint::same_revision)
                .into_iter()
                .min_by_key(|item| !matches!(item, CalendarChange::NoLongerListed { .. }));
        Some(Self {
            baseline,
            current,
            difference,
        })
    }
}

impl Subscription {
    pub(super) fn observe_changes(
        &mut self,
        observation: CalendarObservation<'_>,
        now: u64,
        identify: impl FnOnce() -> Option<String>,
    ) -> Option<()> {
        let saved = self.baseline.as_mut()?;
        if !self.waiting.is_empty() || saved != observation.baseline {
            return None;
        }
        let current = observation.current;
        if let Some(item) = observation.difference {
            let (reference, change) = match item {
                CalendarChange::Added { member } => (member, Change::Added),
                CalendarChange::Revised { member } => (member, Change::Revised),
                CalendarChange::NoLongerListed { member } => (member, Change::NoLongerListed),
            };
            self.waiting.push(Pending {
                id: identify()?,
                reference: reference.to_owned(),
                occurred_ms: now.try_into().ok()?,
                occurrence: None,
                change: Some(change),
                fingerprint: current.get(reference).cloned(),
                attempts: 0,
                retry_ms: now,
            });
            self.next_check = now;
        } else {
            self.next_check = now + READ_PERIOD;
        }
        if self.filter == Filter::AppointmentChanges {
            for (reference, fingerprint) in saved.iter_mut() {
                if let Some(observed) = current.get(reference) {
                    fingerprint.enrich_unchanged(observed);
                }
            }
        }
        self.failures = 0;
        Some(())
    }
}

impl Pending {
    pub(super) fn matches_observation(&mut self, latest: &Projection) -> bool {
        match (latest.get(&self.reference), self.fingerprint.as_mut()) {
            (Some(observed), Some(expected)) if observed.same_revision(expected) => {
                expected.enrich_unchanged(observed);
                true
            }
            (None, None) => true,
            _ => false,
        }
    }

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
