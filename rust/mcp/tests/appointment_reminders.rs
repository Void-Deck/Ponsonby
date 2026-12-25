// SPDX-License-Identifier: AGPL-3.0-only

use ponsonby_mcp::appointment_reminder::{ReminderLeadTime, ReminderWindow};
use ponsonby_mcp::event_calendar::{EventAccess, EventWindow, parse_occurrences};

const MINUTE: i64 = 60_000;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;
const JAN_1_2024: i64 = 1_704_067_200_000;
const UID: &str = "reminder-fixture@example.invalid";
const NEW_YORK: &str = "America/New_York";
const UTC: &str = "UTC";

fn reminder_at(now_ms: i64, minutes: u16) -> ReminderWindow {
    let lead = ReminderLeadTime::new(minutes).expect("valid fixture lead time");
    ReminderWindow::new(now_ms, lead).expect("valid fixture time")
}

fn appointment(properties: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:{UID}\r\n\
         {properties}END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
}

fn due_reminders(
    input: &str,
    calendar_zone: &str,
    window: EventWindow,
    reminder: ReminderWindow,
) -> Option<Vec<i64>> {
    let (uid, occurrences) = parse_occurrences(input, EventAccess::Details, calendar_zone, window)?;
    assert_eq!(uid, UID);
    Some(
        occurrences
            .iter()
            .filter_map(|occurrence| reminder.due_at(occurrence.start_ms, occurrence.all_day))
            .collect(),
    )
}

#[test]
fn accepts_each_whole_minute_in_the_explicit_lead_range() {
    for minutes in 1..=1_440 {
        let lead = ReminderLeadTime::new(minutes).expect("valid whole-minute lead time");
        assert_eq!(lead.minutes(), minutes);
    }
    for minutes in [0, 1_441, u16::MAX] {
        assert!(ReminderLeadTime::new(minutes).is_none(), "{minutes}");
    }
}

#[test]
fn sends_at_the_due_instant_through_the_last_millisecond_of_catch_up() {
    let start = 15 * HOUR;
    let due = 14 * HOUR + 45 * MINUTE;
    for (now, expected) in [
        (due - 1, None),
        (due, Some(due)),
        (due + 1, Some(due)),
        (due + 300_000, Some(due)),
        (due + 300_001, None),
    ] {
        assert_eq!(reminder_at(now, 15).due_at(start, false), expected, "{now}");
    }
}

#[test]
fn stops_at_appointment_start_even_inside_the_catch_up_interval() {
    let start = 123;
    let due = -59_877;
    assert_eq!(reminder_at(due - 1, 1).due_at(start, false), None);
    assert_eq!(reminder_at(due, 1).due_at(start, false), Some(due));
    assert_eq!(reminder_at(start - 1, 1).due_at(start, false), Some(due));
    assert_eq!(reminder_at(start, 1).due_at(start, false), None);
    assert_eq!(reminder_at(start + 1, 1).due_at(start, false), None);
}

#[test]
fn supports_a_full_day_lead_and_refuses_an_unrepresentable_due_instant() {
    let due = -DAY + 789;
    assert_eq!(reminder_at(due, 1_440).due_at(789, false), Some(due));
    assert_eq!(reminder_at(due - 1, 1_440).due_at(789, false), None);
    assert_eq!(reminder_at(0, 1_440).due_at(i64::MIN, false), None);
    assert_eq!(reminder_at(0, 1_440).due_at(i64::MAX, false), None);
}

#[test]
fn refuses_clock_values_with_unrepresentable_window_endpoints() {
    let lead = ReminderLeadTime::new(1).expect("valid fixture lead time");
    assert!(ReminderWindow::new(i64::MIN, lead).is_none());
    assert!(ReminderWindow::new(i64::MAX, lead).is_none());
}

#[test]
fn suppresses_an_all_day_series_at_its_would_be_reminder_time() {
    let query = EventWindow::new(JAN_1_2024, JAN_1_2024 + 3 * DAY).expect("fixture dates");
    let all_day = appointment("DTSTART;VALUE=DATE:20240102\r\nRRULE:FREQ=DAILY;COUNT=2\r\n");
    let timed = appointment("DTSTART:20240102T000000Z\r\nRRULE:FREQ=DAILY;COUNT=2\r\n");
    let due = JAN_1_2024 + DAY - 15 * MINUTE;
    let reminder = reminder_at(due, 15);
    assert_eq!(due_reminders(&all_day, UTC, query, reminder), Some(vec![]));
    assert_eq!(due_reminders(&timed, UTC, query, reminder), Some(vec![due]));
}

#[test]
fn uses_current_times_for_moved_and_cancelled_appointments() {
    let query = EventWindow::new(JAN_1_2024, JAN_1_2024 + DAY).expect("fixture day");
    let original = appointment("DTSTART:20240101T150000Z\r\nDTEND:20240101T160000Z\r\n");
    let moved = appointment("DTSTART:20240101T160000Z\r\nDTEND:20240101T170000Z\r\n");
    let cancelled =
        appointment("DTSTART:20240101T160000Z\r\nDTEND:20240101T170000Z\r\nSTATUS:CANCELLED\r\n");
    let original_due = JAN_1_2024 + 14 * HOUR + 45 * MINUTE;
    let moved_due = original_due + HOUR;
    let original_reminder = reminder_at(original_due, 15);
    let moved_reminder = reminder_at(moved_due, 15);

    assert_eq!(
        due_reminders(&original, UTC, query, original_reminder),
        Some(vec![original_due])
    );
    assert_eq!(
        due_reminders(&moved, UTC, query, original_reminder),
        Some(vec![])
    );
    assert_eq!(
        due_reminders(&moved, UTC, query, moved_reminder),
        Some(vec![moved_due])
    );
    assert_eq!(
        due_reminders(&cancelled, UTC, query, moved_reminder),
        Some(vec![])
    );
}

#[test]
fn weekly_named_and_floating_recurrences_follow_local_wall_time_across_dst() {
    // 15:00 in New York is 20:00Z on March 3 and 19:00Z on March 10.
    let march_3 = JAN_1_2024 + 62 * DAY;
    let march_10 = march_3 + 7 * DAY;
    let first_due = march_3 + 19 * HOUR + 45 * MINUTE;
    let second_due = march_10 + 18 * HOUR + 45 * MINUTE;
    let query = EventWindow::new(march_3, march_10 + DAY).expect("fixture week");
    let rule = "RRULE:FREQ=WEEKLY;COUNT=2\r\n";
    let floating = appointment(&format!("DTSTART:20240303T150000\r\n{rule}"));
    let named = appointment(&format!(
        "DTSTART;TZID=America/New_York:20240303T150000\r\n{rule}"
    ));
    let utc = appointment(&format!("DTSTART:20240303T200000Z\r\n{rule}"));

    for (input, zone) in [(&floating, NEW_YORK), (&named, UTC)] {
        for due in [first_due, second_due] {
            assert_eq!(
                due_reminders(input, zone, query, reminder_at(due, 15)),
                Some(vec![due])
            );
        }
        assert_eq!(
            due_reminders(input, zone, query, reminder_at(second_due + HOUR, 15)),
            Some(vec![])
        );
    }
    assert_eq!(
        due_reminders(&utc, NEW_YORK, query, reminder_at(second_due, 15)),
        Some(vec![])
    );
    let utc_second_due = second_due + HOUR;
    assert_eq!(
        due_reminders(&utc, NEW_YORK, query, reminder_at(utc_second_due, 15)),
        Some(vec![utc_second_due])
    );
}

#[test]
fn withholds_excluded_and_unresolvable_recurrence_instances() {
    let master = appointment(
        "DTSTART:20240101T150000Z\r\nRRULE:FREQ=DAILY;COUNT=2\r\n\
         EXDATE:20240102T150000Z\r\nRDATE:20240102T160000Z\r\n",
    );
    let unresolved = master.replace(
        "END:VCALENDAR",
        &format!(
            "BEGIN:VEVENT\r\nUID:{UID}\r\n\
             RECURRENCE-ID;RANGE=THISANDFUTURE:20240102T150000Z\r\n\
             DTSTART:20240102T170000Z\r\nEND:VEVENT\r\nEND:VCALENDAR"
        ),
    );
    let query = EventWindow::new(JAN_1_2024, JAN_1_2024 + 3 * DAY).expect("fixture dates");
    let excluded_due = JAN_1_2024 + DAY + 14 * HOUR + 45 * MINUTE;
    let replacement_due = excluded_due + HOUR;

    assert_eq!(
        due_reminders(&master, UTC, query, reminder_at(excluded_due, 15)),
        Some(vec![])
    );
    assert_eq!(
        due_reminders(&master, UTC, query, reminder_at(replacement_due, 15)),
        Some(vec![replacement_due])
    );
    assert_eq!(
        due_reminders(&unresolved, UTC, query, reminder_at(replacement_due, 15)),
        None
    );
}
