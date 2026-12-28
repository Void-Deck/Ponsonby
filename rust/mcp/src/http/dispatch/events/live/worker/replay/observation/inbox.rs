// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use super::super::{Pending, PrivateStoreDirectory, due_subscriptions, queue::Scheduler};
use super::{DAY_MS, Filter, InboxBatch, SUBSCRIBED_MS, Subscription, access, cursor, register};
use crate::imap::{InboxCursor, InboxObservation};

const FIRST_CHECK_MS: u64 = 15_000;
const FIRST_RETRY_MS: u64 = FIRST_CHECK_MS + 5_000;
const EXPIRY_MS: u64 = DAY_MS;

struct Mailbox {
    key: &'static str,
    binding: &'static str,
    epoch: u32,
    arrival: &'static str,
    reference: &'static str,
}

static ALPHA: Mailbox = Mailbox {
    key: "alpha-inbox",
    binding: "alpha",
    epoch: 101,
    arrival: "alpha-first-arrival",
    reference: "alpha-first-reference",
};
static BETA: Mailbox = Mailbox {
    key: "beta-inbox",
    binding: "beta",
    epoch: 202,
    arrival: "beta-first-arrival",
    reference: "beta-first-reference",
};

struct Callback {
    registration: Subscription,
    pending: Pending,
    attempt: u8,
}

impl Callback {
    fn reserve(subscription: &mut Subscription, now_ms: u64) -> Self {
        let registration = subscription.clone();
        let pending = registration.waiting[0].clone();
        let attempt = subscription
            .reserve_attempt(&pending, now_ms)
            .expect("reserve a due inbox callback");
        Self {
            registration,
            pending,
            attempt,
        }
    }

    fn acknowledge(&self, subscription: &mut Subscription, now_ms: u64) -> Option<()> {
        subscription
            .settle(
                &self.registration,
                &self.pending,
                Some(self.attempt),
                now_ms,
            )
            .map(|_| ())
    }

    fn delivery(&self, offset_ms: u64) -> (u64, String, u8) {
        (offset_ms, self.pending.id.clone(), self.attempt)
    }
}

fn observe_arrival(
    subscription: &mut Subscription,
    mailbox: &Mailbox,
    uid: u32,
    now_ms: u64,
    event: &str,
    reference: &str,
) {
    let batch = InboxBatch::prepare(
        cursor(mailbox.epoch, uid),
        InboxObservation::Advanced {
            cursor: cursor(mailbox.epoch, uid + 1),
            uids: vec![NonZeroU32::new(uid).unwrap()],
        },
        now_ms,
        |_| Some((event.into(), reference.into())),
    )
    .expect("prepare one fictional inbox arrival");
    subscription
        .observe_inbox(batch, now_ms)
        .expect("stage the inbox arrival");
}

#[track_caller]
fn assert_inbox(subscription: &Subscription, mailbox: &Mailbox, next_uid: u32, expires: u64) {
    assert_eq!(subscription.binding, mailbox.binding);
    assert_eq!(subscription.expires, expires);
    let saved: InboxCursor = subscription.cursor.expect("inbox cursor").into();
    assert_eq!(saved.uid_validity.get(), mailbox.epoch);
    assert_eq!(saved.next_uid.get(), next_uid);
    assert_eq!(saved.observed_uid_next.get(), next_uid);
}

#[track_caller]
fn assert_first_pending(subscription: &Subscription, mailbox: &Mailbox, attempts: u8) {
    assert_eq!(subscription.waiting.len(), 1, "{}", mailbox.key);
    let pending = &subscription.waiting[0];
    assert_eq!(pending.id, mailbox.arrival);
    assert_eq!(pending.reference, mailbox.reference);
    assert_eq!(pending.attempts, attempts);
}

enum Step {
    Register(&'static Mailbox, u64),
    ReleaseBoth,
    Restart,
    Retry,
    StageBeforeExpiry,
    Expire,
}

fn replay(first: &'static Mailbox, second: &'static Mailbox) -> Vec<(u64, String, u8)> {
    let first_expiry = SUBSCRIBED_MS + EXPIRY_MS;
    let second_expiry = first_expiry + DAY_MS;
    let first_grant = access(first.binding);
    let second_grant = access(second.binding);
    let store = PrivateStoreDirectory::new();
    let mut subscriptions = BTreeMap::new();
    let mut initial_callbacks = None;
    let mut trace = Vec::new();
    let mut schedule = Scheduler::new(7);
    schedule.schedule(0, Step::Register(first, first_expiry));
    schedule.schedule(0, Step::Register(second, second_expiry));
    schedule.schedule(FIRST_CHECK_MS, Step::ReleaseBoth);
    schedule.schedule(FIRST_RETRY_MS - 1, Step::Restart);
    schedule.schedule(FIRST_RETRY_MS, Step::Retry);
    schedule.schedule(EXPIRY_MS - FIRST_CHECK_MS, Step::StageBeforeExpiry);
    schedule.schedule(EXPIRY_MS, Step::Expire);

    while let Some((offset_ms, step)) = schedule.advance().expect("bounded inbox replay") {
        let now_ms = SUBSCRIBED_MS + offset_ms;
        match step {
            Step::Register(mailbox, expires) => {
                let registration = register(
                    Filter::Inbox,
                    mailbox.binding,
                    expires,
                    Some(cursor(mailbox.epoch, 40)),
                    None,
                );
                assert!(
                    subscriptions
                        .insert(mailbox.key.into(), registration)
                        .is_none()
                );
                store
                    .open()
                    .save(&subscriptions)
                    .expect("persist registration");
                subscriptions = store.open().load().expect("restore registrations");
                assert_inbox(&subscriptions[first.key], first, 40, first_expiry);
                assert!(subscriptions[first.key].waiting.is_empty());
                if mailbox.key == first.key {
                    assert_eq!(subscriptions.len(), 1);
                    assert!(!subscriptions.contains_key(second.key));
                } else {
                    assert_eq!(subscriptions.len(), 2);
                    assert_inbox(&subscriptions[second.key], second, 40, second_expiry);
                    assert!(subscriptions[second.key].waiting.is_empty());
                }
            }
            Step::ReleaseBoth => {
                let due = due_subscriptions(&subscriptions, &BTreeSet::new(), 2, now_ms);
                assert_eq!(
                    due.iter()
                        .map(|(key, _)| key.as_str())
                        .collect::<BTreeSet<_>>(),
                    BTreeSet::from([first.key, second.key]),
                );
                let occupied = BTreeSet::from([second.key.into()]);
                let remaining = due_subscriptions(&subscriptions, &occupied, 2, now_ms);
                assert_eq!(
                    remaining
                        .iter()
                        .map(|(key, _)| key.as_str())
                        .collect::<Vec<_>>(),
                    [first.key],
                );

                // Deliver in reverse registration order. Both observations have the same UID.
                for (mailbox, grant, other_grant) in [
                    (second, &second_grant, &first_grant),
                    (first, &first_grant, &second_grant),
                ] {
                    let inbox = subscriptions.get_mut(mailbox.key).unwrap();
                    observe_arrival(
                        inbox,
                        mailbox,
                        40,
                        now_ms,
                        mailbox.arrival,
                        mailbox.reference,
                    );
                    assert!(inbox.permits_delivery(grant, now_ms, None));
                    assert!(!inbox.permits_delivery(other_grant, now_ms, None));
                    assert_first_pending(inbox, mailbox, 0);
                }
                let accepted =
                    Callback::reserve(subscriptions.get_mut(second.key).unwrap(), now_ms);
                let missed = Callback::reserve(subscriptions.get_mut(first.key).unwrap(), now_ms);
                store
                    .open()
                    .save(&subscriptions)
                    .expect("persist concurrent attempts");
                trace.extend([accepted.delivery(offset_ms), missed.delivery(offset_ms)]);
                assert_first_pending(&subscriptions[first.key], first, 1);
                assert_first_pending(&subscriptions[second.key], second, 1);

                assert!(
                    accepted
                        .acknowledge(subscriptions.get_mut(first.key).unwrap(), now_ms)
                        .is_none()
                );
                accepted
                    .acknowledge(subscriptions.get_mut(second.key).unwrap(), now_ms)
                    .expect("commit the second mailbox's receipt");
                assert_first_pending(&subscriptions[first.key], first, 1);
                assert!(subscriptions[second.key].waiting.is_empty());
                store
                    .open()
                    .save(&subscriptions)
                    .expect("persist only the received acknowledgment");
                initial_callbacks = Some((missed, accepted));
            }
            Step::Restart => {
                subscriptions = store.open().load().expect("restore both inboxes");
                assert_eq!(subscriptions.len(), 2);
                assert_inbox(&subscriptions[first.key], first, 41, first_expiry);
                assert_inbox(&subscriptions[second.key], second, 41, second_expiry);
                assert_first_pending(&subscriptions[first.key], first, 1);
                assert!(subscriptions[second.key].waiting.is_empty());
                let due = due_subscriptions(&subscriptions, &BTreeSet::new(), 2, now_ms);
                assert!(
                    due.iter().all(|(key, _)| key != first.key),
                    "the unacknowledged inbox is not due before the retry boundary"
                );

                let waiting = subscriptions.get_mut(first.key).unwrap();
                let pending = waiting.waiting[0].clone();
                assert!(waiting.reserve_attempt(&pending, now_ms).is_none());
                assert_first_pending(waiting, first, 1);
            }
            Step::Retry => {
                let due = due_subscriptions(&subscriptions, &BTreeSet::new(), 2, now_ms);
                assert!(
                    due.iter().any(|(key, _)| key == first.key),
                    "the unacknowledged inbox becomes due at the retry boundary"
                );
                let (missed, accepted) = initial_callbacks
                    .take()
                    .expect("retain both original callbacks");

                // An ordinary poll may be due without making the acknowledged callback retryable.
                let acknowledged = subscriptions.get_mut(second.key).unwrap();
                assert!(acknowledged.waiting.is_empty());
                assert!(
                    acknowledged
                        .reserve_attempt(&accepted.pending, now_ms)
                        .is_none()
                );
                let waiting = subscriptions.get_mut(first.key).unwrap();
                let retry = Callback::reserve(waiting, now_ms);
                assert_first_pending(waiting, first, 2);
                assert!(missed.acknowledge(waiting, now_ms).is_none());
                assert_first_pending(waiting, first, 2);
                retry
                    .acknowledge(waiting, now_ms)
                    .expect("commit the current receipt");
                trace.push(retry.delivery(offset_ms));
                assert!(waiting.waiting.is_empty());
                assert!(subscriptions[second.key].waiting.is_empty());
                store
                    .open()
                    .save(&subscriptions)
                    .expect("persist successful retry");
            }
            Step::StageBeforeExpiry => {
                subscriptions = store.open().load().expect("restore committed retry");
                assert!(subscriptions[first.key].waiting.is_empty());
                let inbox = subscriptions.get_mut(first.key).unwrap();
                observe_arrival(
                    inbox,
                    first,
                    41,
                    now_ms,
                    "expiry-arrival",
                    "expiry-reference",
                );
                assert!(inbox.permits_delivery(&first_grant, now_ms, None));
                assert_eq!(inbox.waiting.len(), 1);
                store
                    .open()
                    .save(&subscriptions)
                    .expect("persist pending arrival before expiry");
            }
            Step::Expire => {
                subscriptions = store.open().load().expect("restart at expiry");
                let ended = &subscriptions[first.key];
                assert_inbox(ended, first, 42, first_expiry);
                assert_eq!(ended.waiting.len(), 1);
                assert_eq!(ended.waiting[0].id, "expiry-arrival");
                assert_eq!(ended.waiting[0].attempts, 0);
                assert!(ended.permits_delivery(&first_grant, now_ms - 1, None));
                assert!(!ended.permits_delivery(&first_grant, now_ms, None));
                let due = due_subscriptions(&subscriptions, &BTreeSet::new(), 2, now_ms);
                assert_eq!(
                    due.iter().map(|(key, _)| key.as_str()).collect::<Vec<_>>(),
                    [second.key],
                );

                let active = subscriptions.get_mut(second.key).unwrap();
                assert_inbox(active, second, 41, second_expiry);
                assert!(active.waiting.is_empty());
                observe_arrival(
                    active,
                    second,
                    41,
                    now_ms,
                    "control-arrival",
                    "control-reference",
                );
                assert!(active.permits_delivery(&second_grant, now_ms, None));
                let callback = Callback::reserve(active, now_ms);
                assert_eq!(callback.pending.reference, "control-reference");
                trace.push(callback.delivery(offset_ms));
                callback
                    .acknowledge(active, now_ms)
                    .expect("the unexpired mailbox keeps delivering");
                assert_inbox(&subscriptions[first.key], first, 42, first_expiry);
                let waiting = &subscriptions[first.key].waiting;
                assert_eq!(waiting.len(), 1);
                assert_eq!(waiting[0].id, "expiry-arrival");
                assert_eq!(waiting[0].reference, "expiry-reference");
                assert_eq!(waiting[0].attempts, 0);

                store
                    .open()
                    .save(&subscriptions)
                    .expect("persist the independent delivery");
                subscriptions = store
                    .open()
                    .load()
                    .expect("restore the independent delivery");
                assert_inbox(&subscriptions[second.key], second, 42, second_expiry);
                assert!(subscriptions[second.key].waiting.is_empty());
                let due = due_subscriptions(&subscriptions, &BTreeSet::new(), 2, now_ms);
                assert!(due.iter().all(|(key, _)| key != first.key));
            }
        }
    }
    trace
}

#[test]
fn replay_keeps_two_inboxes_independent_across_restart_retry_and_expiry() {
    for (first, second) in [(&ALPHA, &BETA), (&BETA, &ALPHA)] {
        let expected = [
            (FIRST_CHECK_MS, second.arrival.to_owned(), 1),
            (FIRST_CHECK_MS, first.arrival.to_owned(), 1),
            (FIRST_RETRY_MS, first.arrival.to_owned(), 2),
            (EXPIRY_MS, "control-arrival".to_owned(), 1),
        ];
        for _ in 0..2 {
            assert_eq!(
                replay(first, second),
                expected,
                "{} registered first",
                first.key,
            );
        }
    }
}
