// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    cell::Cell,
    os::unix::fs::MetadataExt,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use base64::{Engine as _, prelude::BASE64_URL_SAFE_NO_PAD};

use super::PrivateStoreDirectory;
use crate::{
    calendar_claim::{
        CalendarClaim, CalendarOperation,
        attempts::Phase,
        setup::{AttemptState, Files, SetupStore, initialize},
    },
    private_storage::PrivateDirectory,
};

const MAILBOX: &str = "calendar-replay@example.test";
const POLICY: &str = "test-policy";
const CREDENTIAL: &str = "test-credential";
const REFERENCE_KEY: [u8; 32] = [23; 32];

struct ConfirmedCalendar {
    state_directory: PrivateStoreDirectory,
    anchor_directory: PrivateStoreDirectory,
    store_id: String,
    owner_uid: u32,
}

impl ConfirmedCalendar {
    fn create() -> (Self, String) {
        let state_directory = PrivateStoreDirectory::new();
        let anchor_directory = PrivateStoreDirectory::new();
        let owner_uid = state_directory
            .0
            .metadata()
            .expect("state directory exists")
            .uid();
        let state = PrivateDirectory::open(&state_directory.0, owner_uid)
            .ok()
            .expect("open private state directory");
        let anchor = PrivateDirectory::open(&anchor_directory.0, owner_uid)
            .ok()
            .expect("open private anchor directory");
        let calendar = Self {
            state_directory,
            anchor_directory,
            store_id: initialize(&state, &anchor)
                .ok()
                .expect("initialize calendar store"),
            owner_uid,
        };

        let store = calendar.open().expect("open initialized calendar store");
        let operation = store
            .operation(POLICY, CREDENTIAL)
            .expect("valid calendar setup");
        let lock = store.lock().expect("lock calendar setup");
        let (mut record, child) = lock.reserve(&operation, &|| true).expect("reserve setup");
        lock.confirm(&mut record, &|| true)
            .expect("confirm calendar setup");
        (calendar, child)
    }

    fn open(&self) -> Option<SetupStore> {
        SetupStore::open(
            Files {
                state_dir: self.state_directory.0.clone(),
                anchor_dir: self.anchor_directory.0.clone(),
                store_id: self.store_id.clone(),
            },
            self.owner_uid,
            &REFERENCE_KEY,
            MAILBOX,
        )
    }

    fn claim(&self, child: &str) -> Option<CalendarClaim> {
        let store = self.open()?;
        let operation = store
            .operation(POLICY, CREDENTIAL)
            .expect("valid calendar setup");
        let Some(AttemptState::Confirmed(record)) = store.status(&operation) else {
            return None;
        };
        store.claim(
            &record,
            child,
            self.owner_uid,
            &REFERENCE_KEY,
            MAILBOX,
            Arc::new(|| true),
        )
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Observation {
    Waiting,
    Admitted,
    Denied,
}

impl Observation {
    fn from_poll<T>(poll: Poll<Option<T>>) -> Self {
        match poll {
            Poll::Pending => Self::Waiting,
            Poll::Ready(Some(_)) => Self::Admitted,
            Poll::Ready(None) => Self::Denied,
        }
    }
}

#[derive(Default)]
struct ObservationWake(AtomicBool);

impl Wake for ObservationWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

#[track_caller]
fn observe_reminder_overlap(
    claim: &CalendarClaim,
    operation: CalendarOperation,
    stays_granted: bool,
) -> [Observation; 2] {
    let reminder = claim
        .begin_read()
        .expect("background reminder starts a read");
    let has_grant = Cell::new(true);
    let mut request = pin!(claim.wait_for_observation(operation, || has_grant.get()));
    let wake = Arc::new(ObservationWake::default());
    let waker = Waker::from(Arc::clone(&wake));
    let mut context = Context::from_waker(&waker);

    let during = Observation::from_poll(request.as_mut().poll(&mut context));
    assert_eq!(
        during,
        Observation::Waiting,
        "the reminder still holds its read"
    );
    wake.0.store(false, Ordering::Relaxed);
    has_grant.set(stays_granted);
    drop(reminder);
    assert!(
        wake.0.load(Ordering::Relaxed),
        "releasing the reminder wakes the foreground request"
    );

    let after = Observation::from_poll(request.as_mut().poll(&mut context));
    [during, after]
}

#[test]
fn foreground_open_and_write_wait_for_reminders_and_recheck_withdrawn_grants() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("create calendar replay runtime");
    let _runtime = runtime.enter();

    let replay = || {
        let (calendar, child) = ConfirmedCalendar::create();
        let claim = calendar
            .claim(&child)
            .expect("claim the confirmed calendar");
        [
            (
                "open after read",
                observe_reminder_overlap(&claim, CalendarOperation::Read, true),
            ),
            (
                "write after read",
                observe_reminder_overlap(&claim, CalendarOperation::Write, true),
            ),
            (
                "open withdrawn",
                observe_reminder_overlap(&claim, CalendarOperation::Read, false),
            ),
            (
                "write withdrawn",
                observe_reminder_overlap(&claim, CalendarOperation::Write, false),
            ),
        ]
    };
    let first = replay();
    assert_eq!(
        first,
        [
            (
                "open after read",
                [Observation::Waiting, Observation::Admitted]
            ),
            (
                "write after read",
                [Observation::Waiting, Observation::Admitted]
            ),
            (
                "open withdrawn",
                [Observation::Waiting, Observation::Denied]
            ),
            (
                "write withdrawn",
                [Observation::Waiting, Observation::Denied]
            ),
        ]
    );
    assert_eq!(replay(), first, "fresh runs produce the same decisions");
}

#[test]
fn interrupted_reminder_blocks_reopened_calendar_but_clean_read_releases_it() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("create calendar replay runtime");
    let _runtime = runtime.enter();
    let mut context = Context::from_waker(Waker::noop());

    for (is_interrupted, expected) in [(false, Observation::Admitted), (true, Observation::Denied)]
    {
        let (calendar, child) = ConfirmedCalendar::create();
        {
            let claim = calendar.claim(&child).expect("claim before restart");
            let reminder = claim.begin_read().expect("start reminder before restart");
            if is_interrupted {
                reminder.block();
            }
        }

        let reopened = calendar.claim(&child);
        if let Some(claim) = reopened {
            assert_eq!(
                claim.begin_read().is_some(),
                !is_interrupted,
                "background access after reopening (interrupted={is_interrupted})"
            );
            for (name, operation) in [
                ("open", CalendarOperation::Read),
                ("write", CalendarOperation::Write),
            ] {
                let mut foreground = pin!(claim.wait_for_observation(operation, || true));
                let after_restart = Observation::from_poll(foreground.as_mut().poll(&mut context));
                assert_eq!(
                    after_restart, expected,
                    "{name} after reopening (interrupted={is_interrupted})"
                );
            }
        } else {
            assert!(
                is_interrupted,
                "clean reopen must still produce the original calendar claim"
            );
        }
    }
}

#[test]
fn uncertain_calendar_write_keeps_the_original_intent_and_revision_after_reopening() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("create calendar replay runtime");
    let _runtime = runtime.enter();
    let mut context = Context::from_waker(Waker::noop());

    let (calendar, child) = ConfirmedCalendar::create();
    let opaque = |byte| BASE64_URL_SAFE_NO_PAD.encode([byte; 32]);
    let scope = opaque(1);
    let reference = opaque(2);
    let revision = opaque(3);
    let intent = opaque(4);
    let replacement_revision = opaque(5);
    let replacement_intent = opaque(6);

    for is_reopened in [false, true] {
        let claim = calendar
            .claim(&child)
            .expect("claim the confirmed calendar");
        let mut foreground = pin!(claim.wait_for_observation(CalendarOperation::Write, || true));
        let Poll::Ready(Some(_write)) = foreground.as_mut().poll(&mut context) else {
            panic!(
                "the foreground write must acquire the available guard (reopened={is_reopened})"
            );
        };
        let attempts = claim
            .lock_attempts()
            .expect("access the calendar write ledger");
        if !is_reopened {
            assert!(matches!(attempts.get(&scope, &reference), Some(None)));
            attempts
                .reserve(&scope, &reference, &revision, &intent, Phase::Reconciling)
                .expect("reserve the write whose provider result becomes uncertain");
        }

        assert!(
            attempts
                .reserve(&scope, &reference, &revision, &intent, Phase::Reconciling)
                .is_none(),
            "an uncertain write cannot be reserved again (reopened={is_reopened})"
        );
        assert!(
            attempts
                .reserve(
                    &scope,
                    &reference,
                    &replacement_revision,
                    &replacement_intent,
                    Phase::Reconciling,
                )
                .is_none(),
            "a different revision and intent cannot replace an uncertain write (reopened={is_reopened})"
        );
        let saved = attempts
            .get(&scope, &reference)
            .flatten()
            .expect("the uncertain write record still exists");
        assert!(saved.phase == Phase::Reconciling, "write remains uncertain");
        assert_eq!(
            saved.cursor, revision,
            "the original appointment revision survives"
        );
        assert_eq!(saved.intent, intent, "the original write intent survives");
    }
}
