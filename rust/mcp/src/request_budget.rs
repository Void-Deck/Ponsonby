// SPDX-License-Identifier: AGPL-3.0-only

//! The HTTP connection's deadline also governs provider work on its blocking worker.

use std::{
    cell::Cell,
    ops::Range,
    time::{Duration, Instant as BlockingInstant},
};

use tokio::{sync::watch, time::Instant};

tokio::task_local! {
    static CURRENT: RequestBudget;
    static SETTLEMENT: Cell<Option<Instant>>;
}

const SETTLEMENT_LIMIT: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub(crate) struct RequestBudget {
    deadline: Instant,
    connection: watch::Sender<()>,
    sign_in: Option<SignInWindow>,
}

#[derive(Clone)]
struct SignInWindow {
    now: fn() -> Option<i64>,
    valid: Range<i64>,
}

impl RequestBudget {
    pub(crate) fn new(deadline: Instant) -> (Self, watch::Receiver<()>) {
        let (connection, open) = watch::channel(());
        (
            Self {
                deadline,
                connection,
                sign_in: None,
            },
            open,
        )
    }

    pub(crate) fn run<T>(self, work: impl FnOnce() -> T) -> T {
        // Handle::block_on polls inline on this worker. Standalone provider
        // callers keep their own operation bounds when there is no HTTP scope.
        CURRENT.sync_scope(self, work)
    }

    pub(crate) fn active(&self) -> bool {
        !self.connection.is_closed()
            && Instant::now() < self.deadline
            && self
                .sign_in
                .as_ref()
                .is_none_or(|window| (window.now)().is_some_and(|now| window.valid.contains(&now)))
    }
}

pub(crate) fn is_active() -> bool {
    CURRENT.try_with(RequestBudget::active).unwrap_or(true)
}

/// Keep cancellation and the monotonic deadline. Also recheck the issuer
/// clock at publication in case the sign-in expires while preparing a write.
pub(crate) fn with_sign_in<T>(
    deadline: Instant,
    now: fn() -> Option<i64>,
    valid: Range<i64>,
    work: impl FnOnce() -> T,
) -> Option<T> {
    let mut budget = CURRENT.try_with(Clone::clone).ok()?;
    budget.deadline = budget.deadline.min(deadline);
    budget.sign_in = Some(SignInWindow { now, valid });
    if !budget.active() {
        return None;
    }
    Some(budget.run(work))
}

pub(crate) async fn track_mutation<T>(work: impl Future<Output = T>) -> T {
    SETTLEMENT.scope(Cell::new(None), work).await
}

pub(crate) fn settle_dispatched_mutation() {
    let _ = SETTLEMENT.try_with(|state| {
        if state.get().is_none() {
            state.set(Some(Instant::now() + SETTLEMENT_LIMIT));
        }
    });
}

fn settlement_deadline() -> Option<Instant> {
    SETTLEMENT.try_with(Cell::get).ok().flatten()
}

pub(crate) fn may_check_authority() -> bool {
    match settlement_deadline() {
        Some(deadline) => Instant::now() < deadline,
        None => is_active(),
    }
}

pub(crate) fn may_dispatch_write() -> bool {
    is_active() && settlement_deadline().is_none()
}

/// Clamp blocking socket I/O to the request deadline as well as the session's.
pub(crate) fn before(deadline: BlockingInstant) -> Option<BlockingInstant> {
    CURRENT
        .try_with(|budget| {
            budget
                .active()
                .then(|| deadline.min(budget.deadline.into_std()))
        })
        .unwrap_or(Some(deadline))
}

/// Stop read-only work, including its connection driver, when its caller leaves.
/// An accepted mutation must keep running its own bounded acknowledgment and settlement.
pub(crate) async fn cancel_read<T>(work: impl Future<Output = T>) -> Option<T> {
    let Ok(budget) = CURRENT.try_with(Clone::clone) else {
        return Some(work.await);
    };
    if let Some(deadline) = settlement_deadline() {
        if Instant::now() >= deadline {
            return None;
        }
        let result = tokio::select! {
            biased;
            _ = tokio::time::sleep_until(deadline) => return None,
            result = work => result,
        };
        return (Instant::now() < deadline).then_some(result);
    }
    if !budget.active() {
        return None;
    }
    let result = tokio::select! {
        biased;
        _ = budget.connection.closed() => return None,
        _ = tokio::time::sleep_until(budget.deadline) => return None,
        result = work => result,
    };
    budget.active().then_some(result)
}
