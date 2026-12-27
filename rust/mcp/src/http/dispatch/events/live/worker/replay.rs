// SPDX-License-Identifier: AGPL-3.0-only

mod calendar;
mod observation;
#[path = "../../../../../../tests/simulation/scheduler/queue.rs"]
mod queue;

use super::super::{Filter, storage::Store};
use super::{Pending, Subscription, due_subscriptions};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

const START: u64 = 4_000_000_000_000;
const DAY: u64 = 86_400_000;
const SUBSCRIPTION: &str = "fixture-subscription";
const EVENT: &str = "fixture-event";
const REFERENCE: &str = "fixture-reference";
const OCCURRENCE: &str = "fixture-occurrence";

fn pending_reminder() -> Pending {
    Pending {
        id: EVENT.into(),
        reference: REFERENCE.into(),
        change: None,
        fingerprint: None,
        occurred_ms: i64::try_from(START).expect("fixture time is representable"),
        occurrence: Some(OCCURRENCE.into()),
        attempts: 0,
        retry_ms: START,
    }
}

fn subscription(filter: Filter, connection: &str, next_check: u64) -> Subscription {
    Subscription {
        binding: connection.into(),
        origin: None,
        filter,
        url: "https://receiver.example.test/notifications".into(),
        secret: "fictional-callback-secret".into(),
        started: START,
        verified: START,
        expires: START + 30 * DAY,
        signing_revision: "fixture-generation".into(),
        registration_id: None,
        cursor: None,
        baseline: None,
        status: Default::default(),
        waiting: vec![],
        delivered: BTreeMap::new(),
        failures: 0,
        next_check,
    }
}

struct PrivateStoreDirectory(PathBuf);

impl PrivateStoreDirectory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let directory = std::env::temp_dir().join(format!(
            "ponsonby-notification-replay-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .expect("create private replay directory");
        Self(directory)
    }

    fn open(&self) -> Store<'_> {
        let uid = fs::metadata(&self.0)
            .expect("read replay directory owner")
            .uid();
        Store::at(&self.0, uid, &[5; 32], "notification-replay").expect("open notification store")
    }
}

impl Drop for PrivateStoreDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Copy)]
enum Step {
    LoseFirstAck,
    Reopen,
    TryBeforeRetry,
    RetryAndAccept,
    ReopenAfterAck,
}

#[derive(Debug, PartialEq, Eq)]
enum Decision {
    AttemptReserved(u8),
    PendingRestored(u8),
    AttemptDeferred,
    StaleAckIgnored,
    Acknowledged,
    AcknowledgmentRestored,
}

fn replay_restart() -> Vec<(u64, Decision)> {
    use Decision::*;
    use Step::*;
    let mut schedule = queue::Scheduler::new(5);
    for (at, step) in [
        (0, LoseFirstAck),
        (100, Reopen),
        (4_999, TryBeforeRetry),
        (5_000, RetryAndAccept),
        (5_000, ReopenAfterAck),
    ] {
        schedule.schedule(at, step);
    }

    let draft = pending_reminder();
    let mut original = subscription(Filter::Appointment { minutes: 15 }, "first", START);
    original.waiting.push(draft.clone());
    let mut entries = BTreeMap::from([(SUBSCRIPTION.into(), original.clone())]);
    let store = PrivateStoreDirectory::new();
    let mut decisions = vec![];

    while let Some((at, step)) = schedule.advance().expect("bounded replay schedule") {
        let now = START + at;
        match step {
            LoseFirstAck => {
                let current = entries.get_mut(SUBSCRIPTION).expect("first registration");
                let attempt = current
                    .reserve_attempt(&draft, now)
                    .expect("first attempt due");
                assert!(
                    current.delivered.is_empty(),
                    "reserve did not wait for acknowledgment"
                );
                decisions.push((at, AttemptReserved(attempt)));
                store
                    .open()
                    .save(&entries)
                    .expect("persist before callback");
            }
            Reopen => {
                entries = store
                    .open()
                    .load()
                    .expect("restore after losing acknowledgment");
                let current = &entries[SUBSCRIPTION];
                assert_eq!(current.waiting.len(), 1);
                let restored = &current.waiting[0];
                assert!(
                    restored.id == EVENT && restored.reference == REFERENCE,
                    "restoring the store changed the pending delivery",
                );
                assert!(
                    current.delivered.is_empty(),
                    "a lost acknowledgment marked it delivered"
                );
                decisions.push((at, PendingRestored(restored.attempts)));
            }
            TryBeforeRetry => {
                let current = entries
                    .get_mut(SUBSCRIPTION)
                    .expect("restored registration");
                let pending = current.waiting[0].clone();
                assert!(
                    current.reserve_attempt(&pending, now).is_none(),
                    "retried before the five-second boundary",
                );
                decisions.push((at, AttemptDeferred));
            }
            RetryAndAccept => {
                let current = entries
                    .get_mut(SUBSCRIPTION)
                    .expect("restored registration");
                let pending = current.waiting[0].clone();
                let attempt = current.reserve_attempt(&pending, now).expect("retry due");
                assert!(
                    current.waiting[0].id == EVENT && current.waiting[0].reference == REFERENCE,
                    "retry changed the event identity or reference",
                );
                decisions.push((at, AttemptReserved(attempt)));
                assert!(
                    current.settle(&original, &draft, Some(1), now).is_none(),
                    "an old acknowledgment settled a newer attempt",
                );
                assert_eq!(current.waiting.len(), 1);
                assert!(current.delivered.is_empty());
                decisions.push((at, StaleAckIgnored));
                current
                    .settle(&original, &pending, Some(attempt), now)
                    .expect("accept current ack");
                assert!(
                    current.waiting.is_empty(),
                    "acknowledged delivery remained pending"
                );
                assert!(
                    current.delivered.contains_key(OCCURRENCE),
                    "occurrence was not recorded"
                );
                decisions.push((at, Acknowledged));
                store.open().save(&entries).expect("persist acknowledgment");
            }
            ReopenAfterAck => {
                entries = store.open().load().expect("restore after acknowledgment");
                let current = entries
                    .get_mut(SUBSCRIPTION)
                    .expect("restored registration");
                assert!(
                    current.waiting.is_empty(),
                    "restart duplicated an acknowledged delivery"
                );
                assert!(current.delivered.contains_key(OCCURRENCE));
                assert!(
                    current.reserve_attempt(&draft, now).is_none(),
                    "settled event retried"
                );
                decisions.push((at, AcknowledgmentRestored));
            }
        }
    }
    decisions
}

#[test]
fn lost_acknowledgment_replays_across_restart() {
    use Decision::*;
    let expected = [
        (0, AttemptReserved(1)),
        (100, PendingRestored(1)),
        (4_999, AttemptDeferred),
        (5_000, AttemptReserved(2)),
        (5_000, StaleAckIgnored),
        (5_000, Acknowledged),
        (5_000, AcknowledgmentRestored),
    ];
    let observed = replay_restart();
    assert_eq!(observed, expected);
    assert_eq!(replay_restart(), observed);
}

#[test]
fn retry_delays_are_bounded_and_attempts_stop_at_twelve() {
    let mut current = subscription(Filter::Appointment { minutes: 15 }, "first", START);
    current.waiting.push(pending_reminder());
    for (index, at) in [
        0, 5_000, 15_000, 35_000, 75_000, 155_000, 315_000, 615_000, 915_000, 1_215_000, 1_515_000,
        1_815_000,
    ]
    .into_iter()
    .enumerate()
    {
        let pending = current.waiting[0].clone();
        if index != 0 {
            assert!(
                current.reserve_attempt(&pending, START + at - 1).is_none(),
                "retried before scheduled attempt {}",
                index + 1,
            );
        }
        assert_eq!(
            current.reserve_attempt(&pending, START + at),
            Some(u8::try_from(index + 1).expect("fixture attempt is representable")),
        );
        assert!(current.waiting[0].id == EVENT);
    }
    let last = current.waiting[0].clone();
    assert!(current.reserve_attempt(&last, START + 2_115_000).is_none());
}

#[test]
fn obsolete_delivery_completion_cannot_modify_a_replacement() {
    let pending = pending_reminder();
    let mut original = subscription(Filter::Appointment { minutes: 15 }, "first", START);
    original.waiting.push(pending.clone());
    // A replacement at the same tick can have the same binding, filter and timestamps.
    let mut replacement = original.clone();
    replacement.signing_revision = "replacement-generation".into();
    assert_eq!(replacement.reserve_attempt(&pending, START), Some(1));

    for completion in [None, Some(1)] {
        assert!(
            replacement
                .settle(&original, &pending, completion, START)
                .is_none(),
            "an obsolete delivery modified the replacement registration",
        );
        assert_eq!(replacement.waiting.len(), 1);
        assert!(replacement.delivered.is_empty());
    }

    let current = replacement.clone();
    let pending = current.waiting[0].clone();
    replacement
        .settle(&current, &pending, None, START)
        .expect("discard pending delivery of the current registration");
    assert!(replacement.waiting.is_empty());
    assert!(replacement.delivered.is_empty());
}

#[test]
fn verified_signing_secret_rotations_preserve_the_current_attempt_receipt() {
    const FIRST_ROTATION: &str = "first-verified-rotation";
    const SECOND_ROTATION: &str = "second-verified-rotation";
    const LATEST_SECRET: &str = "fictional-latest-secret";

    let pending = pending_reminder();
    let mut original = subscription(Filter::Appointment { minutes: 15 }, "first", START);
    original.waiting.push(pending.clone());
    let store = PrivateStoreDirectory::new();
    let mut entries = BTreeMap::from([(SUBSCRIPTION.into(), original.clone())]);
    let renewed = entries.get_mut(SUBSCRIPTION).expect("first registration");
    let attempt = renewed
        .reserve_attempt(&pending, START)
        .expect("first attempt due");
    assert_eq!(attempt, 1);

    // The same registration verifies two distinct signing secrets while the receipt is in flight.
    renewed.rotate_signing_key("fictional-rotated-secret", FIRST_ROTATION.into());
    store.open().save(&entries).expect("persist first rotation");
    let mut entries = store.open().load().expect("reopen after first rotation");
    let renewed = entries
        .get_mut(SUBSCRIPTION)
        .expect("same registration after first rotation");
    assert_eq!(renewed.signing_revision, FIRST_ROTATION);
    assert_eq!(
        renewed.registration_id.as_deref(),
        Some(original.signing_revision.as_str())
    );

    renewed.rotate_signing_key(LATEST_SECRET, SECOND_ROTATION.into());
    assert_eq!(renewed.signing_revision, SECOND_ROTATION);
    renewed.rotate_signing_key(LATEST_SECRET, "unused-generation".into());
    assert_eq!(
        renewed.signing_revision, SECOND_ROTATION,
        "unchanged key advanced generation"
    );
    store
        .open()
        .save(&entries)
        .expect("persist second rotation");
    let mut entries = store.open().load().expect("reopen after second rotation");
    let renewed = entries
        .get_mut(SUBSCRIPTION)
        .expect("same registration after second rotation");
    assert_eq!(renewed.signing_revision, SECOND_ROTATION);
    assert_eq!(
        renewed.registration_id.as_deref(),
        Some(original.signing_revision.as_str())
    );

    for completion in [None, Some(attempt + 1)] {
        assert!(
            renewed
                .settle(&original, &pending, completion, START + 3)
                .is_none(),
            "rotation accepted a discard or unmatched receipt from old delivery work",
        );
        assert_eq!(renewed.waiting.len(), 1);
        assert!(renewed.delivered.is_empty());
    }

    renewed
        .settle(&original, &pending, Some(attempt), START + 3)
        .expect("accept the current event and attempt after verified secret rotation");
    assert!(renewed.waiting.is_empty());
    assert!(renewed.delivered.contains_key(OCCURRENCE));
}

#[test]
fn due_checks_preserve_independent_feeds_and_drop_expired_subscriptions() {
    let at = START + 30 * DAY;
    let mut expired = subscription(Filter::Inbox, "first", at);
    expired.waiting.push(pending_reminder());
    let mut task = subscription(Filter::TaskChanges, "second", at - 20);
    task.expires = at + DAY;
    let mut appointment = subscription(Filter::AppointmentChanges, "second", at - 10);
    appointment.expires = at + DAY;
    let mut independent = subscription(Filter::Inbox, "third", at - 5);
    independent.expires = at + DAY;
    let mut future = subscription(Filter::Appointment { minutes: 15 }, "third", at + 1);
    future.expires = at + DAY;
    let mut entries = BTreeMap::from([
        ("expired".into(), expired),
        ("task".into(), task),
        ("appointment".into(), appointment),
        ("independent".into(), independent),
        ("future".into(), future),
    ]);

    let occupied = BTreeSet::from(["task".into()]);
    let picked = due_subscriptions(&entries, &occupied, 5, at);
    assert_eq!(
        picked
            .iter()
            .map(|(key, _)| key.as_str())
            .collect::<Vec<_>>(),
        ["independent"]
    );

    let none_occupied = BTreeSet::new();
    let picked = due_subscriptions(&entries, &none_occupied, 1, at);
    assert_eq!(
        picked
            .iter()
            .map(|(key, _)| key.as_str())
            .collect::<Vec<_>>(),
        ["task"]
    );

    // Remove a registration before its next check. The remaining connection is eligible.
    entries
        .remove("task")
        .expect("remove fictional registration");
    let picked = due_subscriptions(&entries, &none_occupied, 5, at);
    assert_eq!(
        picked
            .iter()
            .map(|(key, _)| key.as_str())
            .collect::<Vec<_>>(),
        ["appointment", "independent"],
    );
}
