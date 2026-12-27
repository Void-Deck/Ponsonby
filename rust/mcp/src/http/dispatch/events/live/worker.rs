// SPDX-License-Identifier: AGPL-3.0-only

//! Provider I/O never holds the subscription lock. Before each handoff
//! the same signing revision and current authorization must still exist.

mod changes;
#[cfg(test)]
mod replay;

use std::{collections::BTreeSet, sync::Arc, time::Duration};
use tokio::{runtime::Handle, sync::watch, task::JoinSet};

use super::{
    Endpoint, Filter, ReminderLeadTime, StoredSearch, now_ms, random_id, sender,
    storage::{Pending, Subscription},
};
use crate::{
    appointment_reminder::{DueAppointment, ReminderWindow},
    calendar_claim::PollCleanup,
    http::Serving,
    imap::{InboxCursor, InboxObservation},
    mail_read::MessageKey,
};

const WORKERS: usize = 4;
const MAX_ATTEMPTS: u8 = 12;
const READ_PERIOD: u64 = 15_000;
const MAX_OCCURRENCES: usize = 2048;
const MAX_BACKOFF: u64 = 300_000;

impl Serving {
    // Only the listener owns the receiver. Dropping it cancels calendar reads,
    // while each started worker keeps Serving alive until its guards are gone.
    pub(in crate::http) fn start_notifications(self: &Arc<Self>) -> Option<watch::Receiver<()>> {
        self.endpoint.trial.broker.as_ref()?;
        let (running, listener) = watch::channel(());
        let state = Arc::clone(self);
        tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = running.closed() => (),
                _ = monitor(&state, &running) => (),
            }
        });
        Some(listener)
    }
}

async fn monitor(state: &Arc<Serving>, running: &watch::Sender<()>) {
    let mut work = JoinSet::new();
    let mut busy = BTreeSet::new();
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        while let Some(result) = work.try_join_next() {
            let Ok(id) = result else {
                return;
            };
            busy.remove(&id);
        }
        if work.len() >= WORKERS || !state.endpoint.notifications_enabled() {
            continue;
        }
        let available = WORKERS - work.len();
        let serving = Arc::clone(state);
        let occupied = busy.clone();
        let batch = tokio::task::spawn_blocking(move || {
            serving.endpoint.subscriptions(
                |entries, now| Some(due_subscriptions(entries, &occupied, available, now)),
                false,
            )
        })
        .await;
        let Ok(Some(batch)) = batch else {
            continue;
        };
        for (id, sub) in batch {
            busy.insert(id.clone());
            let serving = Arc::clone(state);
            let active = running.clone();
            work.spawn_blocking(move || {
                if active.is_closed() {
                    return id;
                }
                let job = Job {
                    reader: &serving.endpoint,
                    id: &id,
                    sub: &sub,
                    running: &active,
                    cleanup: serving.active.borrow().clone(),
                };
                if job.run().is_none() && !active.is_closed() {
                    job.defer();
                }
                id
            });
        }
    }
}

fn due_subscriptions(
    entries: &super::storage::Subscriptions,
    occupied: &BTreeSet<String>,
    available: usize,
    now: u64,
) -> Vec<(String, Subscription)> {
    let mut due = entries
        .iter()
        .filter(|(id, sub)| {
            sub.expires > now
                && !occupied.contains(*id)
                && (sub.next_check <= now || sub.next_check > now.saturating_add(MAX_BACKOFF))
        })
        .collect::<Vec<_>>();
    due.sort_by_key(|(_, sub)| sub.next_check);
    // Change feeds on one connection share a calendar read
    // marker. Keep them in due order instead of making the
    // final authorization read compete with another poll.
    let changes =
        |sub: &Subscription| matches!(sub.filter, Filter::TaskChanges | Filter::AppointmentChanges);
    let mut reading = entries
        .iter()
        .filter(|(id, sub)| occupied.contains(*id) && changes(sub))
        .map(|(_, sub)| &sub.binding)
        .collect::<BTreeSet<_>>();
    due.into_iter()
        .filter(|(_, sub)| !changes(sub) || reading.insert(&sub.binding))
        .take(available)
        .map(|(id, sub)| (id.clone(), sub.clone()))
        .collect::<Vec<_>>()
}

struct Job<'a> {
    reader: &'a Endpoint,
    id: &'a str,
    sub: &'a Subscription,
    running: &'a watch::Sender<()>,
    cleanup: PollCleanup,
}

impl Job<'_> {
    fn update<T>(
        &self,
        work: impl FnOnce(&mut Subscription, u64) -> Option<T>,
        write: bool,
    ) -> Option<T> {
        self.reader.subscriptions(
            |entries, now| {
                let current = entries.get_mut(self.id)?;
                if current.signing_revision != self.sub.signing_revision || self.running.is_closed()
                {
                    return None;
                }
                work(current, now)
            },
            write,
        )
    }

    fn defer(&self) {
        if self
            .reader
            .notification_retired(&self.sub.binding, self.sub.filter.kind())
        {
            self.terminate();
            return;
        }
        self.update(
            |sub, now| {
                sub.failures = sub.failures.saturating_add(1).min(7);
                sub.next_check = now + (5000u64 << (sub.failures - 1)).min(MAX_BACKOFF);
                Some(())
            },
            true,
        );
    }

    fn current(&self, search: &StoredSearch<'_>) -> bool {
        self.reader.notifications_enabled()
            && self.sub.filter.authorized(search).as_deref() == Some(self.sub.binding.as_str())
            && self.update(|_, _| Some(()), false).is_some()
    }

    fn run(&self) -> Option<()> {
        self.reader.sessions.verify_installation().ok()?;
        self.reader
            .with_notification_access(&self.sub.binding, |search| {
                if !self.current(search) {
                    return None;
                }
                if self.sub.waiting.is_empty() {
                    return match self.sub.filter {
                        Filter::Inbox => self.observe_inbox(search),
                        Filter::TaskChanges | Filter::AppointmentChanges => {
                            self.observe_changes(search)
                        }
                        Filter::Appointment { minutes } => {
                            self.queue_reminder(self.reminders(search, minutes)?)
                        }
                    };
                }
                let pending = self.sub.waiting.first()?;
                if !self.check_pending(search, pending)? {
                    return Some(());
                }
                if pending.attempts >= MAX_ATTEMPTS {
                    return self.terminate();
                }
                let mut socket = self.reader.prepare_delivery(self.id, self.sub, pending)?;
                // The callback may have taken time to prepare. Check the actual
                // occurrence again before releasing the final authorization.
                // Retain comparisons from the final read only on positive
                // acknowledgment. A retry must keep its original payload.
                let mut settlement = pending.clone();
                let due = match self.sub.filter {
                    Filter::Inbox => None,
                    Filter::TaskChanges | Filter::AppointmentChanges => {
                        if !self.revalidate_change(search, &mut settlement)? {
                            return Some(());
                        }
                        None
                    }
                    Filter::Appointment { minutes } => {
                        let Some(item) =
                            self.revalidate_pending_reminder(search, pending, minutes)?
                        else {
                            return Some(());
                        };
                        Some(item)
                    }
                };
                if !self.current(search) {
                    return None;
                }
                // The isolated sender cannot send without the release byte.
                // Reserve before releasing it, after the final provider read.
                // An inconclusive check must not exhaust callback retries.
                let attempt = self.reserve(pending)?;
                self.update(
                    |sub, _| {
                        let first = sub.waiting.first()?;
                        if first.id != pending.id || first.attempts != attempt {
                            return None;
                        }
                        // Authorize one byte, without waiting for I/O, while both
                        // the subscription and the effective permission are current.
                        search.with_current_notifications(|access| {
                            let now = now_ms()?;
                            if self.running.is_closed()
                                || !sub.permits_delivery(&access, now, due.as_ref())
                            {
                                return None;
                            }
                            (socket.try_write(b"+").ok()? == 1).then_some(())
                        })?
                    },
                    false,
                )?;
                match sender::outcome(&mut socket) {
                    Some(b'+') => self.discard(&settlement, Some(attempt)),
                    Some(b'-') => self.terminate(),
                    _ => Some(()),
                }
            })?
    }

    // Cancel only the read, never settlement of a callback already released.
    // Dropping the read here lets its observation guard finish on this worker.
    fn calendar_read<T>(&self, read: impl Future<Output = Option<T>>) -> Option<T> {
        Handle::current().block_on(async {
            tokio::select! {
                biased;
                _ = self.running.closed() => None,
                result = read => result,
            }
        })
    }

    fn reminders(&self, search: &StoredSearch<'_>, minutes: u16) -> Option<Vec<DueAppointment>> {
        let window =
            ReminderWindow::new(now_ms()?.try_into().ok()?, ReminderLeadTime::new(minutes)?)?;
        self.calendar_read(
            search.due_appointments(window, self.cleanup.clone(), || self.current(search)),
        )
    }

    fn revalidate_pending_reminder(
        &self,
        search: &StoredSearch<'_>,
        pending: &Pending,
        minutes: u16,
    ) -> Option<Option<DueAppointment>> {
        let latest = pending.current_reminder(self.reminders(search, minutes)?);
        let Some(item) = latest else {
            self.discard(pending, None)?;
            return Some(None);
        };
        if pending.reference != item.reference {
            // A DAV rename keeps the occurrence and event ID. Withdraw the
            // obsolete frame and retry using the new scoped reference.
            self.update(
                |sub, now| {
                    let first = sub.waiting.first_mut()?;
                    if first.id != pending.id || first.reference != pending.reference {
                        return None;
                    }
                    first.reference = item.reference;
                    first.retry_ms = now;
                    sub.next_check = now;
                    Some(())
                },
                true,
            )?;
            return Some(None);
        }
        Some(Some(item))
    }

    fn check_pending(&self, search: &StoredSearch<'_>, pending: &Pending) -> Option<bool> {
        match self.sub.filter {
            // Change feeds perform their full provider read after the sender
            // is ready and before releasing any bytes to the callback.
            Filter::TaskChanges | Filter::AppointmentChanges => {}
            Filter::Inbox => {
                // Backlogged mail must not cross an INBOX replacement.
                let saved = InboxCursor::from(self.sub.cursor?);
                let latest = search.imap.baseline_inbox().ok()?;
                if latest.uid_validity != saved.uid_validity {
                    self.update(
                        |sub, _| {
                            sub.cursor = Some(latest.into());
                            sub.waiting.clear();
                            Some(())
                        },
                        true,
                    )?;
                    return Some(false);
                }
                if latest.next_uid < saved.observed_uid_next {
                    return None;
                }
            }
            Filter::Appointment { minutes } => {
                if self
                    .revalidate_pending_reminder(search, pending, minutes)?
                    .is_none()
                {
                    return Some(false);
                }
            }
        }
        self.current(search).then_some(true)
    }

    fn observe_inbox(&self, search: &StoredSearch<'_>) -> Option<()> {
        let cursor: InboxCursor = self.sub.cursor?.into();
        let observed = search.imap.watch_inbox(cursor).ok()?;
        if !self.current(search) {
            return None;
        }
        // Seal each reference outside the subscription lock. The same cursor
        // must still be current when the whole observation is published.
        let batch = InboxBatch::prepare(cursor, observed, now_ms()?, |key| {
            Some((random_id()?, search.notification_inbox_reference(key)?))
        })?;
        self.update(|sub, now| sub.observe_inbox(batch, now), true)
    }

    fn queue_reminder(&self, due: Vec<DueAppointment>) -> Option<()> {
        self.update(
            |sub, now| {
                let started = sub.started;
                sub.queue_reminder(due, now, |event| {
                    super::reminder_id(
                        &self.reader.config.reference_key,
                        self.id,
                        started,
                        &event.occurrence_id,
                        event.due_ms,
                    )
                })
            },
            true,
        )
    }

    fn reserve(&self, pending: &Pending) -> Option<u8> {
        self.update(|sub, now| sub.reserve_attempt(pending, now), true)
    }

    // Keep the socket open until a positive receipt is committed. Shutdown or
    // a callback secret rotation must not lose this acknowledgment. Only the
    // matching attempt can settle, and a removed entry is never recreated.
    fn discard(&self, pending: &Pending, accepted: Option<u8>) -> Option<()> {
        self.reader.subscriptions(
            |entries, now| {
                let sub = entries.get_mut(self.id)?;
                sub.settle(self.sub, pending, accepted, now)
            },
            true,
        )
    }

    fn terminate(&self) -> Option<()> {
        self.reader.subscriptions(
            |entries, _| {
                if entries.get(self.id)?.signing_revision != self.sub.signing_revision {
                    return None;
                }
                entries.remove(self.id);
                Some(())
            },
            true,
        )
    }
}

impl Pending {
    fn current_reminder(&self, due: Vec<DueAppointment>) -> Option<DueAppointment> {
        due.into_iter().find(|item| {
            Some(&item.occurrence_id) == self.occurrence.as_ref() && item.due_ms == self.occurred_ms
        })
    }
}

/// References are ready for storage, but still belong to the cursor that
/// was observed. Reject a stale batch before moving that cursor forward.
struct InboxBatch {
    expected: InboxCursor,
    next: InboxCursor,
    waiting: Vec<Pending>,
}

impl InboxBatch {
    fn prepare(
        expected: InboxCursor,
        observed: InboxObservation,
        observed_ms: u64,
        mut identify: impl FnMut(MessageKey) -> Option<(String, String)>,
    ) -> Option<Self> {
        let mut waiting = Vec::new();
        let next = match observed {
            InboxObservation::Unchanged => expected,
            InboxObservation::Reset { cursor } => cursor,
            InboxObservation::Advanced { cursor, uids } => {
                for uid in uids {
                    let (id, reference) = identify(MessageKey {
                        uid_validity: cursor.uid_validity,
                        uid,
                    })?;
                    waiting.push(Pending {
                        id,
                        reference,
                        occurred_ms: observed_ms.try_into().ok()?,
                        occurrence: None,
                        change: None,
                        fingerprint: None,
                        attempts: 0,
                        retry_ms: observed_ms,
                    });
                }
                cursor
            }
        };
        Some(Self {
            expected,
            next,
            waiting,
        })
    }
}

impl Subscription {
    fn permits_delivery(
        &self,
        access: &super::NotificationAccess,
        now: u64,
        due: Option<&DueAppointment>,
    ) -> bool {
        let timely = match self.filter {
            Filter::Appointment { .. } => due.is_some_and(|item| item.is_due_at(now as i64)),
            Filter::Inbox | Filter::TaskChanges | Filter::AppointmentChanges => due.is_none(),
        };
        self.filter.permitted(access)
            && access.binding == self.binding
            && now < self.expires
            && timely
    }

    fn observe_inbox(&mut self, batch: InboxBatch, committed_ms: u64) -> Option<()> {
        if !self.waiting.is_empty() || InboxCursor::from(self.cursor?) != batch.expected {
            return None;
        }
        let caught_up =
            batch.waiting.is_empty() && batch.next.next_uid == batch.next.observed_uid_next;
        self.cursor = Some(batch.next.into());
        self.failures = 0;
        self.next_check = if caught_up {
            committed_ms + READ_PERIOD
        } else {
            committed_ms
        };
        self.waiting = batch.waiting;
        Some(())
    }

    fn queue_reminder(
        &mut self,
        due: Vec<DueAppointment>,
        now: u64,
        identify: impl FnOnce(&DueAppointment) -> String,
    ) -> Option<()> {
        if !self.waiting.is_empty() {
            return None;
        }
        // A new subscription starts quietly even inside the catch-up window.
        let event = due.into_iter().find(|item| {
            item.due_ms >= self.started as i64
                && !self.delivered.contains_key(&item.occurrence_id)
                && item.is_due_at(now as i64)
        });
        if let Some(event) = event {
            if self.delivered.len() >= MAX_OCCURRENCES {
                return None;
            }
            self.waiting.push(Pending {
                id: identify(&event),
                reference: event.reference,
                occurred_ms: event.due_ms,
                occurrence: Some(event.occurrence_id),
                change: None,
                fingerprint: None,
                attempts: 0,
                retry_ms: now,
            });
            self.next_check = now;
        } else {
            self.next_check = now + READ_PERIOD;
        }
        self.failures = 0;
        self.status.reminder_observed = Some(true);
        Some(())
    }

    fn reserve_attempt(&mut self, pending: &Pending, now: u64) -> Option<u8> {
        let first = self.waiting.first_mut()?;
        if first.attempts >= MAX_ATTEMPTS
            || first.id != pending.id
            || first.attempts != pending.attempts
            || (first.retry_ms > now && first.retry_ms <= now.saturating_add(MAX_BACKOFF))
        {
            return None;
        }
        first.attempts = first.attempts.checked_add(1)?;
        self.next_check =
            now.saturating_add((5000u64 << (first.attempts - 1).min(6)).min(MAX_BACKOFF));
        first.retry_ms = self.next_check;
        Some(first.attempts)
    }

    fn registration_id(&self) -> &str {
        self.registration_id
            .as_deref()
            .unwrap_or(&self.signing_revision)
    }

    fn settle(
        &mut self,
        original: &Subscription,
        pending: &Pending,
        accepted: Option<u8>,
        now: u64,
    ) -> Option<()> {
        let first = self.waiting.first()?;
        if first.id != pending.id
            || self.started != original.started
            || self.registration_id() != original.registration_id()
        {
            return None;
        }
        if let Some(attempt) = accepted {
            if first.attempts != attempt {
                return None;
            }
            if pending.change.is_some() {
                pending.settle_change(self.baseline.as_mut()?)?;
            }
            if let Some(occurrence) = &pending.occurrence {
                self.delivered
                    .insert(occurrence.clone(), pending.occurred_ms);
            }
            self.status.delivery_acknowledged = true;
        } else if self.signing_revision != original.signing_revision {
            return None;
        }
        self.waiting.remove(0);
        self.failures = 0;
        self.next_check = now;
        Some(())
    }
}
