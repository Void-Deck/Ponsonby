// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use super::{PrivateStoreDirectory, due_subscriptions, queue::Scheduler};
use crate::appointment_reminder::{DueAppointment, ReminderLeadTime, ReminderWindow};
use crate::event_calendar::{EventAccess, EventWindow, parse_occurrences};
use crate::http::dispatch::events::live::{
    Change, Filter, NotificationAccess, Projection, Registration, Subscription,
};
use crate::imap::{InboxCursor, InboxObservation};
use crate::stored_session::notifications::ChangeFingerprint;

const MINUTE_MS: u64 = 60_000;
const DAY_MS: u64 = 24 * 60 * MINUTE_MS;
const LEAD: u16 = 15;
// March 8, 2026 at 03:30 EDT (07:30 UTC).
const APPOINTMENT_START_MS: u64 = 1_772_955_000_000;
const REMINDER_DUE_MS: u64 = APPOINTMENT_START_MS - 15 * MINUTE_MS;
const SUBSCRIBED_MS: u64 = REMINDER_DUE_MS - 14 * DAY_MS;

fn cursor(epoch: u32, next: u32) -> InboxCursor {
    InboxCursor {
        uid_validity: NonZeroU32::new(epoch).unwrap(),
        next_uid: NonZeroU32::new(next).unwrap(),
        observed_uid_next: NonZeroU32::new(next).unwrap(),
    }
}

fn register(
    filter: Filter,
    binding: &str,
    expires: u64,
    cursor: Option<InboxCursor>,
    baseline: Option<Projection>,
) -> Subscription {
    Registration {
        filter,
        binding: binding.into(),
        origin: None,
        url: "https://callback.invalid/events".into(),
        secret: "synthetic-secret".into(),
        signing_revision: "fixture-key".into(),
        started: SUBSCRIBED_MS,
        expires,
    }
    .start(cursor, baseline)
    .expect("valid subscription inputs")
}

fn access(binding: &str) -> NotificationAccess {
    NotificationAccess {
        binding: binding.into(),
        inbox: true,
        reminders: true,
        tasks: true,
        appointment_changes: true,
    }
}

fn task_snapshot(revision: &str) -> Projection {
    Projection::from([(
        "task-ref".into(),
        ChangeFingerprint::Aggregate(revision.into()),
    )])
}

fn appointment_snapshot() -> Projection {
    Projection::from([(
        "appointment-ref".into(),
        ChangeFingerprint::Appointment {
            aggregate: "appointment-added".into(),
            fields: std::array::from_fn(|_| None),
        },
    )])
}

fn timed_start(local_start: &str) -> i64 {
    let calendar = format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Fictional//Replay//EN\r\n\
         BEGIN:VEVENT\r\nUID:replay@example.invalid\r\nDTSTAMP:20260220T000000Z\r\n\
         DTSTART;TZID=America/New_York:{local_start}\r\n\
         SUMMARY:Synthetic appointment\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    );
    let range = EventWindow::new(
        (REMINDER_DUE_MS - DAY_MS) as i64,
        (REMINDER_DUE_MS + DAY_MS) as i64,
    )
    .unwrap();
    let (_, occurrences) =
        parse_occurrences(&calendar, EventAccess::Details, "America/New_York", range)
            .expect("complete CalDAV calendar");
    assert_eq!(occurrences.len(), 1, "expected one timed occurrence");
    assert!(!occurrences[0].all_day);
    occurrences[0].start_ms
}

fn reminder(now_ms: u64, start_ms: i64) -> Option<DueAppointment> {
    let lead = ReminderLeadTime::new(LEAD).unwrap();
    let window = ReminderWindow::new(now_ms as i64, lead).unwrap();
    let due_ms = window.due_at(start_ms, false)?;
    Some(DueAppointment::new(
        "occurrence".into(),
        "appointment-ref".into(),
        due_ms,
        start_ms,
    ))
}

fn observe(
    subscription: &mut Subscription,
    snapshot: Option<&Projection>,
    now_ms: u64,
    id: &str,
) -> Option<()> {
    let baseline = subscription.baseline.clone().expect("change-feed baseline");
    subscription.observe_changes(&baseline, snapshot, now_ms, || Some(id.into()))
}

fn attempt(
    subscription: &mut Subscription,
    grant: &NotificationAccess,
    now_ms: u64,
    latest: Option<&Projection>,
    due: Option<&DueAppointment>,
    acknowledge: bool,
) -> String {
    let original = subscription.clone();
    let mut pending = original.waiting[0].clone();
    if let Some(latest) = latest {
        assert!(
            pending.matches_observation(latest),
            "current calendar change"
        );
    }
    assert!(subscription.permits_delivery(grant, now_ms, due));
    let attempt = subscription
        .reserve_attempt(&pending, now_ms)
        .expect("reserve one callback");
    // The synthetic receiver records the event ID even when the receipt is lost.
    let id = pending.id.clone();
    if acknowledge {
        subscription
            .settle(&original, &pending, Some(attempt), now_ms)
            .expect("commit the accepted callback");
        assert!(
            subscription.waiting.is_empty(),
            "acknowledged queue is quiet"
        );
    }
    id
}

#[derive(Clone, Copy)]
enum Action {
    Quiet,
    Observe,
    Release,
    Restart,
    Retire,
}

#[test]
fn replay_observes_four_feeds_and_recovers_the_same_callback_after_a_gap() {
    let expected = [
        "quiet baselines",
        "staged four feeds",
        "mail receipt lost",
        "task revision accepted",
        "appointment addition accepted",
        "reminder accepted",
        "mail retry accepted",
        "stale task grant withheld",
        "pending subscriptions retired",
        "other connection still eligible",
    ];
    let first = replay();
    assert_eq!(first, expected);
    assert_eq!(replay(), first, "fresh runs must replay the same decisions");
}

fn replay() -> Vec<&'static str> {
    let store = PrivateStoreDirectory::new();
    let mut schedule = Scheduler::new(8);
    schedule.schedule(0, Action::Quiet);
    schedule.schedule(14 * DAY_MS, Action::Observe);
    schedule.schedule(14 * DAY_MS, Action::Release);
    schedule.schedule(15 * DAY_MS, Action::Restart);
    schedule.schedule(16 * DAY_MS, Action::Retire);
    let mut trace = Vec::new();
    let mut first_mail_receipt = None;
    let task_initial = task_snapshot("task-v1");
    let task_edited = task_snapshot("task-v2");
    let task_edited_again = task_snapshot("task-v3");
    let appointments_initial = Projection::new();
    let appointments_added = appointment_snapshot();
    let deadline = REMINDER_DUE_MS + 2 * DAY_MS;
    let control_deadline = deadline + DAY_MS;
    let mut subscriptions = BTreeMap::from([
        (
            "mail".into(),
            register(
                Filter::Inbox,
                "alpha",
                control_deadline,
                Some(cursor(1, 40)),
                None,
            ),
        ),
        (
            "task".into(),
            register(
                Filter::TaskChanges,
                "alpha",
                control_deadline,
                None,
                Some(task_initial.clone()),
            ),
        ),
        (
            "appointment".into(),
            register(
                Filter::AppointmentChanges,
                "beta",
                deadline,
                None,
                Some(appointments_initial.clone()),
            ),
        ),
        (
            "reminder".into(),
            register(
                Filter::Appointment { minutes: LEAD },
                "beta",
                control_deadline,
                None,
                None,
            ),
        ),
    ]);
    while let Some((offset_ms, action)) = schedule.advance().expect("bounded observation replay") {
        let now_ms = SUBSCRIBED_MS + offset_ms;
        match action {
            Action::Quiet => {
                let mail = subscriptions.get_mut("mail").unwrap();
                assert!(mail.waiting.is_empty());
                mail.observe_inbox(
                    cursor(1, 40),
                    InboxObservation::Reset {
                        cursor: cursor(2, 5),
                    },
                    now_ms,
                    |_| panic!("IMAP identity reset must stay quiet"),
                )
                .expect("record new IMAP baseline");
                let saved: InboxCursor = mail.cursor.unwrap().into();
                assert_eq!(saved.uid_validity.get(), 2);
                assert_eq!(saved.next_uid.get(), 5);

                let task = subscriptions.get_mut("task").unwrap();
                assert!(observe(task, None, now_ms, "incomplete").is_none());
                observe(task, Some(&task_initial), now_ms, "same-task").unwrap();
                observe(
                    subscriptions.get_mut("appointment").unwrap(),
                    Some(&appointments_initial),
                    now_ms,
                    "same-appointment",
                )
                .unwrap();
                assert!(subscriptions.values().all(|sub| sub.waiting.is_empty()));
                trace.push("quiet baselines");
            }
            Action::Observe => {
                let mail = subscriptions.get_mut("mail").unwrap();
                mail.observe_inbox(
                    cursor(2, 5),
                    InboxObservation::Advanced {
                        cursor: cursor(2, 6),
                        uids: vec![NonZeroU32::new(5).unwrap()],
                    },
                    now_ms,
                    |_| Some(("arrival".into(), "message-ref".into())),
                )
                .unwrap();

                let task = subscriptions.get_mut("task").unwrap();
                observe(task, Some(&task_edited), now_ms, "task-revision").unwrap();
                assert!(task.waiting[0].change == Some(Change::Revised));

                let appointments = subscriptions.get_mut("appointment").unwrap();
                observe(
                    appointments,
                    Some(&appointments_added),
                    now_ms,
                    "appointment-add",
                )
                .unwrap();
                assert!(appointments.waiting[0].change == Some(Change::Added));

                let due = reminder(now_ms, timed_start("20260308T033000")).unwrap();
                subscriptions
                    .get_mut("reminder")
                    .unwrap()
                    .queue_reminder(vec![due], now_ms, |_| "first-reminder".into())
                    .unwrap();

                assert!(subscriptions.values().all(|sub| sub.waiting.len() == 1));
                store
                    .open()
                    .save(&subscriptions)
                    .expect("persist all staged effects");
                trace.push("staged four feeds");
            }
            Action::Release => {
                subscriptions = store
                    .open()
                    .load()
                    .expect("reload staged effects before release");
                let alpha = access("alpha");
                let beta = access("beta");
                let mail = subscriptions.get_mut("mail").unwrap();
                assert!(!mail.permits_delivery(&beta, now_ms, None));
                first_mail_receipt = Some(attempt(mail, &alpha, now_ms, None, None, false));
                trace.push("mail receipt lost");
                attempt(
                    subscriptions.get_mut("task").unwrap(),
                    &alpha,
                    now_ms,
                    Some(&task_edited),
                    None,
                    true,
                );
                trace.push("task revision accepted");
                attempt(
                    subscriptions.get_mut("appointment").unwrap(),
                    &beta,
                    now_ms,
                    Some(&appointments_added),
                    None,
                    true,
                );
                trace.push("appointment addition accepted");
                let reminder_subscription = subscriptions.get_mut("reminder").unwrap();
                let fresh = reminder(now_ms, timed_start("20260308T033000")).unwrap();
                let due = reminder_subscription.waiting[0]
                    .current_reminder(vec![fresh])
                    .expect("recheck timed appointment before release");
                attempt(reminder_subscription, &beta, now_ms, None, Some(&due), true);
                assert_eq!(reminder_subscription.delivered.len(), 1);
                trace.push("reminder accepted");
                store
                    .open()
                    .save(&subscriptions)
                    .expect("persist callback outcomes");
            }
            Action::Restart => {
                subscriptions = store.open().load().expect("restore after receiver outage");
                let alpha = access("alpha");
                let mail = subscriptions.get_mut("mail").unwrap();
                assert!(mail.waiting[0].attempts > 0, "attempt survived restart");
                let retry = attempt(mail, &alpha, now_ms, None, None, true);
                assert!(
                    Some(retry) == first_mail_receipt,
                    "retry keeps the event ID"
                );
                trace.push("mail retry accepted");

                assert!(subscriptions["reminder"].waiting.is_empty());
                assert_eq!(subscriptions["reminder"].delivered.len(), 1);
                let task = subscriptions.get_mut("task").unwrap();
                observe(task, Some(&task_edited), now_ms, "unchanged-after-restart").unwrap();
                assert!(task.waiting.is_empty(), "acknowledged task did not replay");
                observe(task, Some(&task_edited_again), now_ms, "pending-task").unwrap();
                assert!(task.permits_delivery(&alpha, now_ms, None));
                let withdrawn = NotificationAccess {
                    tasks: false,
                    ..alpha
                };
                assert!(!task.permits_delivery(&withdrawn, now_ms, None));
                trace.push("stale task grant withheld");

                let appointments = subscriptions.get_mut("appointment").unwrap();
                observe(
                    appointments,
                    Some(&appointments_initial),
                    now_ms,
                    "appointment-disappearance",
                )
                .unwrap();
                assert!(appointments.waiting[0].change == Some(Change::NoLongerListed));
                assert!(appointments.permits_delivery(&access("beta"), now_ms, None));
                store
                    .open()
                    .save(&subscriptions)
                    .expect("persist pending notifications");
            }
            Action::Retire => {
                subscriptions = store.open().load().expect("reload pending notifications");
                assert_eq!(subscriptions["appointment"].expires, deadline);
                assert!(!subscriptions["appointment"].permits_delivery(
                    &access("beta"),
                    now_ms,
                    None
                ));
                // Apply the unsubscribe result while the provider stays offline.
                assert!(!subscriptions.remove("task").unwrap().waiting.is_empty());
                store
                    .open()
                    .save(&subscriptions)
                    .expect("persist unsubscribe");
                let subscriptions = store.open().load().expect("reopen after unsubscribe");
                let eligible = due_subscriptions(&subscriptions, &BTreeSet::new(), 4, now_ms);
                assert!(
                    eligible
                        .iter()
                        .all(|(key, _)| key != "task" && key != "appointment")
                );
                trace.push("pending subscriptions retired");
                assert!(eligible.iter().any(|(key, _)| key == "mail"));
                trace.push("other connection still eligible");
            }
        }
    }
    trace
}

#[test]
fn changed_calendar_snapshot_supersedes_pending_task_without_advancing_baseline() {
    let initial = task_snapshot("v1");
    let edited = task_snapshot("v2");
    let edited_again = task_snapshot("v3");
    let now_ms = REMINDER_DUE_MS;
    let mut task = register(
        Filter::TaskChanges,
        "alpha",
        now_ms + DAY_MS,
        None,
        Some(initial.clone()),
    );
    observe(&mut task, Some(&edited), now_ms, "outdated").unwrap();
    let original = task.clone();
    let mut pending = original.waiting[0].clone();
    assert!(pending.matches_observation(&edited));
    assert!(!pending.matches_observation(&edited_again));
    task.settle(&original, &pending, None, now_ms)
        .expect("discard superseded callback");
    assert!(task.waiting.is_empty());

    observe(&mut task, Some(&initial), now_ms + MINUTE_MS, "unexpected").unwrap();
    assert!(
        task.waiting.is_empty(),
        "superseded revision advanced the baseline"
    );
    observe(
        &mut task,
        Some(&edited_again),
        now_ms + 2 * MINUTE_MS,
        "fresh",
    )
    .unwrap();
    assert!(task.waiting[0].change == Some(Change::Revised));
    assert!(
        task.waiting[0].id != pending.id,
        "fresh observation uses a fresh event ID"
    );
}

#[test]
fn spring_forward_move_and_cancellation_invalidate_timed_reminders() {
    let pre_transition_ms = timed_start("20260308T013000");
    let scheduled_ms = timed_start("20260308T033000");
    assert_eq!(scheduled_ms - pre_transition_ms, (60 * MINUTE_MS) as i64);
    assert_eq!(scheduled_ms, APPOINTMENT_START_MS as i64);
    let moved_ms = timed_start("20260308T043000");
    let moved_due_ms = REMINDER_DUE_MS + 60 * MINUTE_MS;
    assert_eq!(moved_ms, scheduled_ms + (60 * MINUTE_MS) as i64);
    assert!(
        reminder(REMINDER_DUE_MS, moved_ms).is_none(),
        "no reminder at the original time"
    );

    let mut subscription = register(
        Filter::Appointment { minutes: LEAD },
        "beta",
        moved_due_ms + DAY_MS,
        None,
        None,
    );
    let due = reminder(REMINDER_DUE_MS, scheduled_ms).unwrap();
    subscription
        .queue_reminder(vec![due], REMINDER_DUE_MS, |_| "before-move".into())
        .unwrap();
    let original = subscription.clone();
    let pending = original.waiting[0].clone();
    assert_eq!(pending.occurred_ms, REMINDER_DUE_MS as i64);
    let moved_due = reminder(moved_due_ms, moved_ms).unwrap();
    assert!(pending.current_reminder(vec![moved_due]).is_none());
    subscription
        .settle(&original, &pending, None, REMINDER_DUE_MS)
        .unwrap();
    assert!(subscription.delivered.is_empty());

    let due = reminder(moved_due_ms, moved_ms).unwrap();
    subscription
        .queue_reminder(vec![due], moved_due_ms, |_| "after-move".into())
        .unwrap();
    let pending = &subscription.waiting[0];
    assert_eq!(pending.occurred_ms, moved_due_ms as i64);
    assert!(
        pending.current_reminder(Vec::new()).is_none(),
        "cancelled occurrence is absent"
    );
    assert!(!subscription.permits_delivery(&access("beta"), moved_due_ms, None));
}
