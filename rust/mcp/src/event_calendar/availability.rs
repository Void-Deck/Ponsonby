// SPDX-License-Identifier: AGPL-3.0-only

use super::{DAY_MS, EventOccurrence, MAX_OCCURRENCES};

/// A half-open search window with at most 93 elapsed days.
#[derive(Clone, Copy)]
pub struct EventWindow {
    pub(super) start_ms: i64,
    pub(super) end_ms: i64,
}

impl EventWindow {
    pub fn new(start_ms: i64, end_ms: i64) -> Option<Self> {
        let duration = end_ms.checked_sub(start_ms)?;
        (1..=93 * DAY_MS)
            .contains(&duration)
            .then_some(Self { start_ms, end_ms })
    }

    #[cfg(unix)]
    pub(crate) fn bounds(self) -> (i64, i64) {
        (self.start_ms, self.end_ms)
    }

    pub(crate) fn contains_start(self, start_ms: i64) -> bool {
        (self.start_ms..self.end_ms).contains(&start_ms)
    }

    pub(super) fn overlaps(self, start_ms: i64, end_ms: i64) -> bool {
        let reaches_window = if end_ms == start_ms {
            start_ms >= self.start_ms
        } else {
            end_ms > self.start_ms
        };
        start_ms < self.end_ms && reaches_window
    }
}

/// Clip and merge the busy intervals from complete, authorized occurrences.
/// The caller must establish coverage before treating an empty result as free.
pub fn availability(window: EventWindow, events: &[EventOccurrence]) -> Option<Vec<(i64, i64)>> {
    if events.len() > MAX_OCCURRENCES {
        return None;
    }
    let mut intervals = Vec::new();
    for event in events {
        if event.end_ms < event.start_ms {
            return None;
        }
        let start = event.start_ms.max(window.start_ms);
        let end = event.end_ms.min(window.end_ms);
        if event.busy && start < end {
            intervals.push((start, end));
        }
    }
    intervals.sort_unstable();

    let mut merged: Vec<(i64, i64)> = Vec::new();
    for (start, end) in intervals {
        match merged.last_mut() {
            Some((_, previous_end)) if start <= *previous_end => {
                *previous_end = end.max(*previous_end);
            }
            _ => merged.push((start, end)),
        }
    }
    Some(merged)
}
