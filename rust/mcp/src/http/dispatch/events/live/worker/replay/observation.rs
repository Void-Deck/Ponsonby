// SPDX-License-Identifier: AGPL-3.0-only

mod inbox;

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use super::super::{InboxBatch, changes::CalendarObservation};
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
const QUIET_COMMIT_OFFSET_MS: u64 = 2_300;
// March 8, 2026 at 03:30 EDT (07:30 UTC).
const APPOINTMENT_START_MS: u64 = 1_772_955_000_000;
const REMINDER_DUE_MS: u64 = APPOINTMENT_START_MS - 15 * MINUTE_MS;
const SUBSCRIBED_MS: u64 = REMINDER_DUE_MS - 14 * DAY_MS;
const BETA_INBOX: &str = "beta-inbox";
const ALPHA_TASKS: &str = "alpha-tasks";
const BETA_APPOINTMENTS: &str = "beta-appointments";
const BETA_REMINDERS: &str = "beta-reminders";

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
    let observation = CalendarObservation::compare(&baseline, snapshot)?;
    subscription.observe_changes(observation, now_ms, || Some(id.into()))
}

fn attempt(
    subscription: &mut Subscription,
    grant: &NotificationAccess,
    now_ms: u64,
    latest: Option<&Projection>,
    due: Option<&DueAppointment>,
    acknowledge: bool,
) -> (String, usize) {
    let original = subscription.clone();
    let mut pending = original.waiting[0].clone();
    if let Some(latest) = latest {
        assert!(
            pending.matches_observation(latest),
            "current calendar change"
        );
    }
    let attempt = subscription
        .reserve_attempt(&pending, now_ms)
        .expect("reserve one callback");
    assert!(subscription.permits_delivery(grant, now_ms, due));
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
    (id, subscription.waiting.len())
}

#[derive(Clone, Copy)]
enum Action {
    Quiet,
    Observe,
    Release,
    Restart,
    Retire,
}

#[derive(Debug, PartialEq, Eq)]
enum Feed {
    Inbox,
    Tasks,
    AppointmentChanges,
    Reminders,
}

#[derive(Debug, PartialEq, Eq)]
enum Observed {
    NextInboxPoll {
        after_commit_ms: u64,
    },
    Queues {
        inbox: usize,
        tasks: usize,
        appointments: usize,
        reminders: usize,
    },
    Callback {
        feed: Feed,
        pending: usize,
    },
    Restart {
        same_inbox_event: bool,
        unchanged_task_pending: usize,
        delivered_reminders: usize,
    },
    Permissions {
        alpha_tasks_allowed: bool,
        beta_appointments_allowed: bool,
    },
    Retirement {
        removed_task_pending: usize,
        task_selected: bool,
        expired_appointment_selected: bool,
        beta_inbox_selected: bool,
    },
}

fn queues(subscriptions: &BTreeMap<String, Subscription>) -> Observed {
    Observed::Queues {
        inbox: subscriptions[BETA_INBOX].waiting.len(),
        tasks: subscriptions[ALPHA_TASKS].waiting.len(),
        appointments: subscriptions[BETA_APPOINTMENTS].waiting.len(),
        reminders: subscriptions[BETA_REMINDERS].waiting.len(),
    }
}

#[test]
fn replay_observes_four_feeds_and_recovers_the_same_callback_after_a_gap() {
    let observed_ms = 14 * DAY_MS;
    let restarted_ms = 15 * DAY_MS;
    let retired_ms = 16 * DAY_MS;
    let expected = [
        (
            QUIET_COMMIT_OFFSET_MS,
            Observed::NextInboxPoll {
                after_commit_ms: 15_000,
            },
        ),
        (
            QUIET_COMMIT_OFFSET_MS,
            Observed::Queues {
                inbox: 0,
                tasks: 0,
                appointments: 0,
                reminders: 0,
            },
        ),
        (
            observed_ms,
            Observed::Queues {
                inbox: 1,
                tasks: 1,
                appointments: 1,
                reminders: 1,
            },
        ),
        (
            observed_ms,
            Observed::Callback {
                feed: Feed::Inbox,
                pending: 1,
            },
        ),
        (
            observed_ms,
            Observed::Callback {
                feed: Feed::Tasks,
                pending: 0,
            },
        ),
        (
            observed_ms,
            Observed::Callback {
                feed: Feed::AppointmentChanges,
                pending: 0,
            },
        ),
        (
            observed_ms,
            Observed::Callback {
                feed: Feed::Reminders,
                pending: 0,
            },
        ),
        (
            restarted_ms,
            Observed::Callback {
                feed: Feed::Inbox,
                pending: 0,
            },
        ),
        (
            restarted_ms,
            Observed::Restart {
                same_inbox_event: true,
                unchanged_task_pending: 0,
                delivered_reminders: 1,
            },
        ),
        (
            restarted_ms,
            Observed::Permissions {
                alpha_tasks_allowed: false,
                beta_appointments_allowed: true,
            },
        ),
        (
            retired_ms,
            Observed::Retirement {
                removed_task_pending: 1,
                task_selected: false,
                expired_appointment_selected: false,
                beta_inbox_selected: true,
            },
        ),
        (
            retired_ms,
            Observed::Callback {
                feed: Feed::Inbox,
                pending: 0,
            },
        ),
    ];
    let first = replay();
    assert_eq!(first, expected);
    assert_eq!(replay(), first, "fresh runs must replay the same decisions");
}

fn replay() -> Vec<(u64, Observed)> {
    let store = PrivateStoreDirectory::new();
    let mut schedule = Scheduler::new(8);
    schedule.schedule(QUIET_COMMIT_OFFSET_MS, Action::Quiet);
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
            BETA_INBOX.into(),
            register(
                Filter::Inbox,
                "beta",
                control_deadline,
                Some(cursor(1, 40)),
                None,
            ),
        ),
        (
            ALPHA_TASKS.into(),
            register(
                Filter::TaskChanges,
                "alpha",
                control_deadline,
                None,
                Some(task_initial.clone()),
            ),
        ),
        (
            BETA_APPOINTMENTS.into(),
            register(
                Filter::AppointmentChanges,
                "beta",
                deadline,
                None,
                Some(appointments_initial.clone()),
            ),
        ),
        (
            BETA_REMINDERS.into(),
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
                let mail = subscriptions.get_mut(BETA_INBOX).unwrap();
                assert!(mail.waiting.is_empty());
                let batch = InboxBatch::prepare(
                    cursor(1, 40),
                    InboxObservation::Reset {
                        cursor: cursor(2, 5),
                    },
                    SUBSCRIBED_MS,
                    |_| panic!("IMAP identity reset must stay quiet"),
                )
                .expect("valid IMAP reset");
                mail.observe_inbox(batch, now_ms)
                    .expect("record new IMAP baseline");
                trace.push((
                    offset_ms,
                    Observed::NextInboxPoll {
                        after_commit_ms: mail.next_check - now_ms,
                    },
                ));
                let saved: InboxCursor = mail.cursor.unwrap().into();
                assert_eq!(saved.uid_validity.get(), 2);
                assert_eq!(saved.next_uid.get(), 5);

                let task = subscriptions.get_mut(ALPHA_TASKS).unwrap();
                assert!(observe(task, None, now_ms, "incomplete").is_none());
                observe(task, Some(&task_initial), now_ms, "same-task").unwrap();
                observe(
                    subscriptions.get_mut(BETA_APPOINTMENTS).unwrap(),
                    Some(&appointments_initial),
                    now_ms,
                    "same-appointment",
                )
                .unwrap();
                trace.push((offset_ms, queues(&subscriptions)));
            }
            Action::Observe => {
                let mail = subscriptions.get_mut(BETA_INBOX).unwrap();
                let batch = InboxBatch::prepare(
                    cursor(2, 5),
                    InboxObservation::Advanced {
                        cursor: cursor(2, 6),
                        uids: vec![NonZeroU32::new(5).unwrap()],
                    },
                    now_ms,
                    |_| Some(("arrival".into(), "message-ref".into())),
                )
                .expect("prepare a new IMAP message");
                mail.observe_inbox(batch, now_ms).unwrap();

                let task = subscriptions.get_mut(ALPHA_TASKS).unwrap();
                observe(task, Some(&task_edited), now_ms, "task-revision").unwrap();
                assert!(task.waiting[0].change == Some(Change::Revised));

                let appointments = subscriptions.get_mut(BETA_APPOINTMENTS).unwrap();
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
                    .get_mut(BETA_REMINDERS)
                    .unwrap()
                    .queue_reminder(vec![due], now_ms, |_| "first-reminder".into())
                    .unwrap();

                store
                    .open()
                    .save(&subscriptions)
                    .expect("persist all staged effects");
                trace.push((offset_ms, queues(&subscriptions)));
            }
            Action::Release => {
                subscriptions = store
                    .open()
                    .load()
                    .expect("reload staged effects before release");
                let alpha = access("alpha");
                let beta = access("beta");
                let mail = subscriptions.get_mut(BETA_INBOX).unwrap();
                assert!(!mail.permits_delivery(&alpha, now_ms, None));
                let (event_id, pending) = attempt(mail, &beta, now_ms, None, None, false);
                first_mail_receipt = Some(event_id);
                trace.push((
                    offset_ms,
                    Observed::Callback {
                        feed: Feed::Inbox,
                        pending,
                    },
                ));
                let (_, pending) = attempt(
                    subscriptions.get_mut(ALPHA_TASKS).unwrap(),
                    &alpha,
                    now_ms,
                    Some(&task_edited),
                    None,
                    true,
                );
                trace.push((
                    offset_ms,
                    Observed::Callback {
                        feed: Feed::Tasks,
                        pending,
                    },
                ));
                let (_, pending) = attempt(
                    subscriptions.get_mut(BETA_APPOINTMENTS).unwrap(),
                    &beta,
                    now_ms,
                    Some(&appointments_added),
                    None,
                    true,
                );
                trace.push((
                    offset_ms,
                    Observed::Callback {
                        feed: Feed::AppointmentChanges,
                        pending,
                    },
                ));
                let reminder_subscription = subscriptions.get_mut(BETA_REMINDERS).unwrap();
                let fresh = reminder(now_ms, timed_start("20260308T033000")).unwrap();
                let due = reminder_subscription.waiting[0]
                    .current_reminder(vec![fresh])
                    .expect("recheck timed appointment before release");
                let (_, pending) =
                    attempt(reminder_subscription, &beta, now_ms, None, Some(&due), true);
                trace.push((
                    offset_ms,
                    Observed::Callback {
                        feed: Feed::Reminders,
                        pending,
                    },
                ));
                store
                    .open()
                    .save(&subscriptions)
                    .expect("persist callback outcomes");
            }
            Action::Restart => {
                subscriptions = store.open().load().expect("restore after receiver outage");
                let alpha = access("alpha");
                let beta = access("beta");
                let mail = subscriptions.get_mut(BETA_INBOX).unwrap();
                assert!(mail.waiting[0].attempts > 0, "attempt survived restart");
                let (retry, pending) = attempt(mail, &beta, now_ms, None, None, true);
                trace.push((
                    offset_ms,
                    Observed::Callback {
                        feed: Feed::Inbox,
                        pending,
                    },
                ));

                assert!(subscriptions[BETA_REMINDERS].waiting.is_empty());
                let delivered_reminders = subscriptions[BETA_REMINDERS].delivered.len();
                let task = subscriptions.get_mut(ALPHA_TASKS).unwrap();
                observe(task, Some(&task_edited), now_ms, "unchanged-after-restart").unwrap();
                trace.push((
                    offset_ms,
                    Observed::Restart {
                        same_inbox_event: Some(retry) == first_mail_receipt,
                        unchanged_task_pending: task.waiting.len(),
                        delivered_reminders,
                    },
                ));
                observe(task, Some(&task_edited_again), now_ms, "pending-task").unwrap();
                assert!(task.permits_delivery(&alpha, now_ms, None));
                let pending = task.waiting[0].clone();
                task.reserve_attempt(&pending, now_ms)
                    .expect("reserve before grant withdrawal");
                let withdrawn = NotificationAccess {
                    tasks: false,
                    ..alpha
                };
                let alpha_tasks_allowed = task.permits_delivery(&withdrawn, now_ms, None);

                let appointments = subscriptions.get_mut(BETA_APPOINTMENTS).unwrap();
                observe(
                    appointments,
                    Some(&appointments_initial),
                    now_ms,
                    "appointment-disappearance",
                )
                .unwrap();
                assert!(appointments.waiting[0].change == Some(Change::NoLongerListed));
                trace.push((
                    offset_ms,
                    Observed::Permissions {
                        alpha_tasks_allowed,
                        beta_appointments_allowed: appointments
                            .permits_delivery(&beta, now_ms, None),
                    },
                ));
                store
                    .open()
                    .save(&subscriptions)
                    .expect("persist pending notifications");
            }
            Action::Retire => {
                subscriptions = store.open().load().expect("reload pending notifications");
                assert_eq!(subscriptions[BETA_APPOINTMENTS].expires, deadline);
                assert!(!subscriptions[BETA_APPOINTMENTS].permits_delivery(
                    &access("beta"),
                    now_ms,
                    None
                ));
                // The fixture supplies the result of an unsubscribe during provider downtime.
                let removed_task_pending = subscriptions.remove(ALPHA_TASKS).unwrap().waiting.len();
                store
                    .open()
                    .save(&subscriptions)
                    .expect("persist unsubscribe fixture");
                subscriptions = store
                    .open()
                    .load()
                    .expect("reopen after unsubscribe fixture");
                let eligible = due_subscriptions(&subscriptions, &BTreeSet::new(), 4, now_ms);
                let selected = |feed: &str| eligible.iter().any(|(key, _)| key == feed);
                trace.push((
                    offset_ms,
                    Observed::Retirement {
                        removed_task_pending,
                        task_selected: selected(ALPHA_TASKS),
                        expired_appointment_selected: selected(BETA_APPOINTMENTS),
                        beta_inbox_selected: selected(BETA_INBOX),
                    },
                ));
                let inbox = subscriptions.get_mut(BETA_INBOX).unwrap();
                let cursor_before: InboxCursor = inbox.cursor.unwrap().into();
                let batch = InboxBatch::prepare(
                    cursor_before,
                    InboxObservation::Advanced {
                        cursor: cursor(2, 7),
                        uids: vec![NonZeroU32::new(6).unwrap()],
                    },
                    now_ms,
                    |_| {
                        Some((
                            "post-withdrawal-arrival".into(),
                            "second-message-ref".into(),
                        ))
                    },
                )
                .expect("prepare an independent IMAP arrival");
                inbox
                    .observe_inbox(batch, now_ms)
                    .expect("the independent connection still observes new mail");
                let (_, pending) = attempt(inbox, &access("beta"), now_ms, None, None, true);
                trace.push((
                    offset_ms,
                    Observed::Callback {
                        feed: Feed::Inbox,
                        pending,
                    },
                ));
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
