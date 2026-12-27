// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, BTreeSet};

use super::{Handles, StoredSearch};
use crate::calendar_claim::CalendarOperation;
use crate::event_calendar::{EventAccess, EventWindow, ReportBudget, valid_zone};
use crate::stored_session::notifications::{ChangeFingerprint, ChangeRead};

const RECURRENCE_HORIZON_MS: i64 = 93 * 24 * 60 * 60 * 1_000;
const MAX_REFERENCES: usize = 512;

fn notification_range(started_ms: i64) -> Option<(i64, i64)> {
    Some((started_ms, started_ms.checked_add(RECURRENCE_HORIZON_MS)?))
}

impl StoredSearch<'_> {
    pub(in crate::stored_session) fn one_off_notification_reference(
        &self,
        started_ms: i64,
        name: &str,
        uid: &str,
    ) -> Option<String> {
        Handles::for_session(self)?.reference(notification_range(started_ms)?, name, uid, None)
    }

    pub(crate) async fn notification_appointments(
        &self,
        started_ms: i64,
        read: ChangeRead,
        still_subscribed: impl Fn() -> bool,
    ) -> Option<BTreeMap<String, ChangeFingerprint>> {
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
        let range = notification_range(started_ms)?;
        let window = EventWindow::new(range.0, range.1)?;
        let access = if calendar.location {
            EventAccess::DetailsWithLocation
        } else {
            EventAccess::Details
        };
        let handles = Handles::for_session(self)?;
        let observation = match read {
            ChangeRead::Subscribe => {
                source
                    .wait_for_observation(CalendarOperation::Read, current)
                    .await?
            }
            ChangeRead::Poll(cleanup) => source.begin_poll(cleanup)?,
        };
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
                        let fingerprint = self.appointment_fingerprint(
                            &reference,
                            (
                                &details.title,
                                event.start_ms,
                                event.end_ms,
                                event.all_day,
                                details.location.as_deref(),
                            ),
                            calendar.location,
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
