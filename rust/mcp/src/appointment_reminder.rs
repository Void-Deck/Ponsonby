// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded timing for an explicitly selected appointment reminder.

use crate::event_calendar::EventWindow;

const MINUTE_MS: i64 = 60_000;
const MAX_LATENESS_MS: i64 = 5 * MINUTE_MS;

/// An explicitly selected lead time of 1 to 1440 whole minutes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReminderLeadTime(u16);

impl ReminderLeadTime {
    pub fn new(minutes: u16) -> Option<Self> {
        (1..=1440).contains(&minutes).then_some(Self(minutes))
    }

    pub fn minutes(self) -> u16 {
        self.0
    }

    fn millis(self) -> i64 {
        i64::from(self.0) * MINUTE_MS
    }
}

/// The due appointments at one supplied wall-clock instant.
#[derive(Clone, Copy)]
pub struct ReminderWindow {
    lead_time: ReminderLeadTime,
    starts: EventWindow,
}

impl ReminderWindow {
    pub fn new(now_ms: i64, lead_time: ReminderLeadTime) -> Option<Self> {
        jiff::Timestamp::from_millisecond(now_ms).ok()?;
        let lead_ms = lead_time.millis();
        let latest_start = now_ms.checked_add(lead_ms)?;
        // The earliest eligible start is at least one millisecond in the future.
        let earliest_start = latest_start - MAX_LATENESS_MS.min(lead_ms - 1);
        let end = latest_start.checked_add(1)?;
        jiff::Timestamp::from_millisecond(end).ok()?;
        let starts = EventWindow::new(earliest_start, end)?;
        Some(Self { lead_time, starts })
    }

    /// Return the original due instant, even when the reminder is slightly late.
    pub fn due_at(self, start_ms: i64, all_day: bool) -> Option<i64> {
        let due_ms = start_ms.checked_sub(self.lead_time.millis())?;
        (self.starts.contains_start(start_ms) && !all_day).then_some(due_ms)
    }

    #[cfg(unix)]
    pub(crate) fn starts(self) -> EventWindow {
        self.starts
    }
}

/// Reader-local scheduling evidence. No native calendar identifiers or content.
#[cfg(unix)]
pub(crate) struct DueAppointment {
    pub(crate) occurrence_id: String,
    pub(crate) reference: String,
    pub(crate) due_ms: i64,
    start_ms: i64,
}

#[cfg(unix)]
impl DueAppointment {
    pub(crate) fn new(
        occurrence_id: String,
        reference: String,
        due_ms: i64,
        start_ms: i64,
    ) -> Self {
        Self {
            occurrence_id,
            reference,
            due_ms,
            start_ms,
        }
    }

    /// Recheck the clock immediately before delivery. A backward step can
    /// make the same occurrence eligible again, so the caller also deduplicates.
    pub(crate) fn is_due_at(&self, now_ms: i64) -> bool {
        now_ms < self.start_ms
            && now_ms
                .checked_sub(self.due_ms)
                .is_some_and(|lateness| (0..=MAX_LATENESS_MS).contains(&lateness))
    }
}
