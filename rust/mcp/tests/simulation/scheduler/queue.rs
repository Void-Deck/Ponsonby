// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::VecDeque;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct StepLimitReached;

pub(super) struct Scheduler<E> {
    now: u64,
    steps_left: usize,
    pending: VecDeque<(u64, E)>,
}

impl<E> Scheduler<E> {
    pub(super) fn new(step_limit: usize) -> Self {
        Self {
            now: 0,
            steps_left: step_limit,
            pending: VecDeque::new(),
        }
    }

    pub(super) fn schedule(&mut self, delay: u64, event: E) {
        let due = self.now.checked_add(delay).expect("logical time overflow");
        let index = self.pending.partition_point(|(tick, _)| *tick <= due);
        self.pending.insert(index, (due, event));
    }

    pub(super) fn advance(&mut self) -> Result<Option<(u64, E)>, StepLimitReached> {
        if self.pending.is_empty() {
            return Ok(None);
        }
        if self.steps_left == 0 {
            return Err(StepLimitReached);
        }
        let (tick, event) = self.pending.pop_front().expect("pending event");
        self.now = tick;
        self.steps_left -= 1;
        Ok(Some((tick, event)))
    }
}
