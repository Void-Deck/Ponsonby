// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, BTreeSet};

use super::{Handles, StoredSearch};
use crate::event_calendar::{EventAccess, EventWindow, ReportBudget, valid_zone};

const RECURRENCE_HORIZON_MS: i64 = 93 * 24 * 60 * 60 * 1_000;
const MAX_REFERENCES: usize = 512;

impl StoredSearch<'_> {
    pub(crate) async fn notification_appointments(
        &self,
        started_ms: i64,
        still_subscribed: impl Fn() -> bool,
    ) -> Option<BTreeMap<String, String>> {
        if !still_subscribed() {
            return None;
        }
        let source = self.calendar.as_ref()?;
        let effective_calendar =
            || self.with_access(|grants, _, _| grants.and_then(|g| g.calendar));
        let calendar = effective_calendar()?;
        if !valid_zone(calendar.zone) {
            return None;
        }
        let current = || still_subscribed() && effective_calendar() == Some(calendar);
        // Poll time must not change the set of recurring occurrences or their references.
        let end_ms = started_ms.checked_add(RECURRENCE_HORIZON_MS)?;
        let range = (started_ms, end_ms);
        let window = EventWindow::new(started_ms, end_ms)?;
        let access = if calendar.location {
            EventAccess::DetailsWithLocation
        } else {
            EventAccess::Details
        };
        let handles = Handles::for_session(self)?;
        let observation = source.begin_read()?;
        let mut budget = ReportBudget::default();
        let mut uids = BTreeSet::new();
        let mut events = BTreeMap::new();
        source
            .account
            .event_report_observing(
                source.policy,
                calendar.collection,
                current,
                || observation.retire(),
                |name, _, data| {
                    // Reopening can follow a moved one-off outside the fixed recurrence window.
                    let series =
                        budget.expand_for_read(data, access, calendar.zone, window, true)?;
                    if !uids.insert(series.uid.clone()) {
                        return None;
                    }
                    for event in series.occurrences {
                        if events.len() >= MAX_REFERENCES {
                            return None;
                        }
                        let occurrence = series.recurring.then_some(event.start_ms);
                        let reference = handles.reference(range, name, &series.uid, occurrence)?;
                        let details = event.details?;
                        let fingerprint = self.change_fingerprint(
                            &reference,
                            &(
                                details.title,
                                event.start_ms,
                                event.end_ms,
                                event.all_day,
                                details.location,
                            ),
                        )?;
                        if events.insert(reference, fingerprint).is_some() {
                            return None;
                        }
                    }
                    Some(())
                },
            )
            .await
            .ok()?;
        current().then_some(events)
    }
}
