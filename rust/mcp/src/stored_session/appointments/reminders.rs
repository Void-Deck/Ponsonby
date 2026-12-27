// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeSet;

use super::{Handles, StoredSearch};
use crate::{
    appointment_reminder::{DueAppointment, ReminderWindow},
    event_calendar::{
        EventAccess, MAX_OCCURRENCES, ReportBudget, unexpanded_event_uid, valid_zone,
    },
};

impl StoredSearch<'_> {
    /// The caller checks the separate reminder consent and subscription on each
    /// callback. This read also requires the same effective private detail grant.
    pub(crate) async fn due_appointments(
        &self,
        window: ReminderWindow,
        cleanup: crate::calendar_claim::PollCleanup,
        still_subscribed: impl Fn() -> bool,
    ) -> Option<Vec<DueAppointment>> {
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
        let observation = source.begin_poll(cleanup)?;
        let handles = Handles::for_session(self)?;
        let starts = window.starts();
        let mut budget = ReportBudget::default();
        let mut uids = BTreeSet::new();
        let mut expanded = 0;
        let mut due = Vec::new();
        source
            .account
            .event_report_observing(
                source.policy,
                calendar.collection,
                current,
                || observation.retire(),
                |name, _, data| {
                    let Some(series) =
                        budget.expand(data, EventAccess::Availability, calendar.zone, starts)
                    else {
                        // A hidden exception in a second resource must still
                        // conflict with its master's UID elsewhere in the report.
                        return uids.insert(unexpanded_event_uid(data)?).then_some(());
                    };
                    if !uids.insert(series.uid.clone()) {
                        return None;
                    }
                    expanded += series.occurrences.len();
                    if expanded > MAX_OCCURRENCES {
                        return None;
                    }
                    for event in series.occurrences {
                        let Some(due_ms) = window.due_at(event.start_ms, event.all_day) else {
                            continue;
                        };
                        let occurrence = series.recurring.then_some(event.start_ms);
                        let occurrence_id = handles.reminder_identity(&series.uid, occurrence)?;
                        // Use a stable opening window independent of the poll time.
                        // A changed DAV href must still change the target.
                        let range = (event.start_ms, event.start_ms.checked_add(1)?);
                        let reference = handles.reference(range, name, &series.uid, occurrence)?;
                        due.push(DueAppointment::new(
                            occurrence_id,
                            reference,
                            due_ms,
                            event.start_ms,
                        ));
                    }
                    Some(())
                },
            )
            .await
            .ok()?;
        due.sort_unstable_by(|a, b| {
            (a.due_ms, &a.occurrence_id).cmp(&(b.due_ms, &b.occurrence_id))
        });
        current().then_some(due)
    }
}
