// SPDX-License-Identifier: AGPL-3.0-only

use ponsonby_mcp::event_calendar::{
    EventAccess, EventOccurrence, EventWindow, availability, parse_event, parse_occurrences,
    parse_utc_event,
};

const UID: &str = "series-fixture@example.invalid";
const UTC: &str = "UTC";
const NEW_YORK: &str = "America/New_York";
const JAN_1_2024: i64 = 1_704_067_200_000;
const MINUTE: i64 = 60_000;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;
const UTC_START: &str = "DTSTART:20240101T000000Z\r\n";

fn appointment(properties: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:{UID}\r\n\
         {properties}END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
}

fn jan(day_offset: i64) -> i64 {
    JAN_1_2024 + day_offset * DAY
}

fn window(start: i64, end: i64) -> EventWindow {
    EventWindow::new(start, end).expect("valid fixture window")
}

fn series(
    input: &str,
    access: EventAccess,
    zone: &str,
    window: EventWindow,
) -> Vec<EventOccurrence> {
    let (uid, occurrences) =
        parse_occurrences(input, access, zone, window).expect("complete appointment evidence");
    assert_eq!(uid, UID);
    occurrences
}

fn bounds(occurrences: &[EventOccurrence]) -> Vec<(i64, i64)> {
    occurrences
        .iter()
        .map(|occurrence| (occurrence.start_ms, occurrence.end_ms))
        .collect()
}

fn point_starts(properties: &str, zone: &str, window: EventWindow, expected: &[i64]) {
    let occurrences = series(
        &appointment(properties),
        EventAccess::Availability,
        zone,
        window,
    );
    let expected: Vec<_> = expected
        .iter()
        .map(|instant| (*instant, *instant))
        .collect();
    assert_eq!(bounds(&occurrences), expected, "{properties}");
    assert!(occurrences.iter().all(|occurrence| {
        !occurrence.all_day && !occurrence.busy && occurrence.details.is_none()
    }));
}

#[test]
fn window_accepts_the_exact_elapsed_limit_and_safe_extreme_endpoints() {
    assert!(EventWindow::new(0, 93 * DAY).is_some());
    assert!(EventWindow::new(i64::MIN, i64::MIN + 93 * DAY).is_some());
    assert!(EventWindow::new(i64::MAX - 1, i64::MAX).is_some());

    for (start, end) in [(0, 0), (1, 0), (0, 93 * DAY + 1), (i64::MIN, i64::MAX)] {
        assert!(EventWindow::new(start, end).is_none());
    }
}

#[test]
fn recurring_projection_enforces_each_grant_and_old_interfaces_stay_strict() {
    let input = appointment(
        "DTSTART:20240101T090000Z\r\nDTEND:20240101T100000Z\r\n\
         RRULE:FREQ=DAILY;COUNT=2\r\nCLASS:PRIVATE\r\nSUMMARY:Fixture\\, planning\r\n\
         LOCATION:Room 3\r\nDESCRIPTION:Unprojected note\r\n\
         ATTENDEE:mailto:participant@example.invalid\r\n\
         BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT10M\r\n\
         DESCRIPTION:Unprojected alarm\r\nEND:VALARM\r\n",
    );
    let query = window(jan(0), jan(3));
    for (grant, wants_title, wants_location) in [
        (EventAccess::Availability, false, false),
        (EventAccess::Details, true, false),
        (EventAccess::DetailsWithLocation, true, true),
    ] {
        let events = series(&input, grant, UTC, query);
        assert_eq!(
            bounds(&events),
            [
                (jan(0) + 9 * HOUR, jan(0) + 10 * HOUR),
                (jan(1) + 9 * HOUR, jan(1) + 10 * HOUR)
            ]
        );
        for event in &events {
            assert!(event.busy);
            assert!(!event.all_day);
            assert_eq!(
                event.details.as_ref().map(|details| details.title.as_str()),
                wants_title.then_some("Fixture, planning")
            );
            assert_eq!(
                event
                    .details
                    .as_ref()
                    .and_then(|details| details.location.as_deref()),
                wants_location.then_some("Room 3")
            );
        }
    }
    assert!(parse_event(&input, EventAccess::Availability, UTC).is_none());
    assert!(parse_utc_event(&input, EventAccess::Availability).is_none());
}

#[test]
fn overlapping_occurrences_are_untrimmed_and_points_follow_half_open_bounds() {
    let spans = appointment(
        "DTSTART:20240101T090000Z\r\nDTEND:20240101T100000Z\r\n\
         RRULE:FREQ=DAILY;COUNT=3\r\n",
    );
    let query_start = jan(0) + 9 * HOUR + 1;
    let query_end = jan(2) + 9 * HOUR;
    let events = series(
        &spans,
        EventAccess::Availability,
        UTC,
        window(query_start, query_end),
    );
    assert_eq!(
        bounds(&events),
        [
            (jan(0) + 9 * HOUR, jan(0) + 10 * HOUR),
            (jan(1) + 9 * HOUR, jan(1) + 10 * HOUR),
        ]
    );
    assert!(
        series(
            &spans,
            EventAccess::Availability,
            UTC,
            window(jan(0) + 10 * HOUR, jan(1) + 9 * HOUR),
        )
        .is_empty()
    );
    point_starts(
        "DTSTART:20240101T000000Z\r\nRRULE:FREQ=DAILY;COUNT=3\r\n",
        UTC,
        window(jan(1), jan(2)),
        &[jan(1)],
    );
}

#[test]
fn inclusion_dates_deduplicate_by_instant_and_exclusions_do_not_extend_count() {
    let properties = "DTSTART;TZID=America/New_York:20240101T090000\r\n\
         RRULE:FREQ=DAILY;COUNT=3\r\n\
         RDATE:20240105T140000Z,20240102T140000Z\r\n\
         RDATE;TZID=America/New_York:20240105T090000,20240103T090000\r\n\
         EXDATE;TZID=Europe/London:20240101T140000\r\n\
         EXDATE:20240103T140000Z,20240103T140000Z\r\n";
    point_starts(
        properties,
        UTC,
        window(jan(0), jan(6)),
        &[jan(1) + 14 * HOUR, jan(4) + 14 * HOUR],
    );
}

#[test]
fn recurrence_dates_work_without_a_rule_and_keep_the_original_time_form() {
    point_starts(
        "DTSTART:20240102T060000\r\nRDATE:20240103T060000,20240101T060000\r\n\
         EXDATE:20240102T060000\r\n",
        "Asia/Kathmandu",
        window(jan(0), jan(3)),
        &[jan(0) + 15 * MINUTE, jan(2) + 15 * MINUTE],
    );
    let appointment = appointment(
        "DTSTART;VALUE=DATE:20240101\r\nRDATE;VALUE=DATE:20240102,20240103\r\n\
         EXDATE;VALUE=DATE:20240102\r\n",
    );
    let events = series(
        &appointment,
        EventAccess::Availability,
        UTC,
        window(jan(0), jan(4)),
    );
    assert_eq!(bounds(&events), [(jan(0), jan(1)), (jan(2), jan(3))]);
    assert!(events.iter().all(|event| event.all_day && event.busy));
}

#[test]
fn daily_interval_includes_until_at_the_last_matching_instant() {
    let query = window(jan(0), jan(8));
    point_starts(
        "DTSTART:20240101T000000Z\r\nRRULE:FREQ=DAILY;INTERVAL=2;UNTIL=20240105T000000Z\r\n",
        UTC,
        query,
        &[jan(0), jan(2), jan(4)],
    );
    point_starts(
        "DTSTART:20240101T000000Z\r\nRRULE:FREQ=DAILY;INTERVAL=2;UNTIL=20240104T235959Z\r\n",
        UTC,
        query,
        &[jan(0), jan(2)],
    );
    point_starts(
        "DTSTART;TZID=America/New_York:20240101T090000\r\n\
         RRULE:FREQ=DAILY;UNTIL=20240102T140000Z\r\n",
        UTC,
        query,
        &[jan(0) + 14 * HOUR, jan(1) + 14 * HOUR],
    );
}

#[test]
fn weekly_interval_uses_wkst_to_group_sunday_and_tuesday() {
    for (wkst, offsets) in [("SU", [1, 13, 15, 27, 29]), ("MO", [1, 6, 15, 20, 29])] {
        let properties = format!(
            "DTSTART:20240102T000000Z\r\nRRULE:FREQ=WEEKLY;INTERVAL=2;\
             BYDAY=SU,TU;WKST={wkst};COUNT=5\r\n"
        );
        point_starts(&properties, UTC, window(jan(0), jan(31)), &offsets.map(jan));
    }
}

#[test]
fn monthly_rules_skip_absent_dates_and_apply_positions_within_each_month() {
    point_starts(
        "DTSTART:20240131T000000Z\r\nRRULE:FREQ=MONTHLY;BYMONTHDAY=31;COUNT=3\r\n",
        UTC,
        window(jan(59), jan(152)),
        &[jan(90), jan(151)],
    );
    point_starts(
        "DTSTART:20240131T000000Z\r\nRRULE:FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;\
         BYSETPOS=-1;COUNT=3\r\n",
        UTC,
        window(jan(0), jan(91)),
        &[jan(30), jan(59), jan(88)],
    );
    point_starts(
        "DTSTART:20240128T000000Z\r\nRRULE:FREQ=MONTHLY;BYDAY=-1SU;COUNT=3\r\n",
        UTC,
        window(jan(0), jan(91)),
        &[jan(27), jan(55), jan(90)],
    );
}

#[test]
fn yearly_rules_support_leap_dates_and_month_scoped_ordinals() {
    point_starts(
        "DTSTART:20240229T000000Z\r\nRRULE:FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=29;COUNT=2\r\n",
        UTC,
        window(jan(1461 + 31), jan(1461 + 60)),
        &[jan(1461 + 59)],
    );
    point_starts(
        "DTSTART:20240205T000000Z\r\nRRULE:FREQ=YEARLY;BYMONTH=2;BYDAY=1MO;COUNT=2\r\n",
        UTC,
        window(jan(366 + 31), jan(366 + 59)),
        &[jan(366 + 33)],
    );
    point_starts(
        "DTSTART:20240108T000000Z\r\nRRULE:FREQ=YEARLY;BYDAY=2MO;COUNT=2\r\n",
        UTC,
        window(jan(366), jan(366 + 31)),
        &[jan(366 + 12)],
    );
}

#[test]
fn generated_timed_gaps_are_skipped_without_consuming_count() {
    // 02:30 is absent in New York on 10 March. The offsets before and after are -05:00 and -04:00.
    point_starts(
        "DTSTART:20240309T023000\r\nRRULE:FREQ=DAILY;COUNT=3\r\n",
        NEW_YORK,
        window(jan(68), jan(73)),
        &[
            jan(68) + 7 * HOUR + 30 * MINUTE,
            jan(70) + 6 * HOUR + 30 * MINUTE,
            jan(71) + 6 * HOUR + 30 * MINUTE,
        ],
    );
}

#[test]
fn timed_spans_repeat_elapsed_duration_and_dates_repeat_civil_duration() {
    let timed = appointment(
        "DTSTART;TZID=America/New_York:20240309T013000\r\n\
         DTEND;TZID=America/New_York:20240309T033000\r\nRRULE:FREQ=DAILY;COUNT=3\r\n",
    );
    let query = window(jan(68), jan(73));
    let events = series(&timed, EventAccess::Availability, UTC, query);
    assert_eq!(
        bounds(&events),
        [
            (
                jan(68) + 6 * HOUR + 30 * MINUTE,
                jan(68) + 8 * HOUR + 30 * MINUTE
            ),
            (
                jan(69) + 6 * HOUR + 30 * MINUTE,
                jan(69) + 8 * HOUR + 30 * MINUTE
            ),
            (
                jan(70) + 5 * HOUR + 30 * MINUTE,
                jan(70) + 7 * HOUR + 30 * MINUTE
            ),
        ]
    );
    assert!(events.iter().all(|event| !event.all_day && event.busy));

    let dates = appointment(
        "DTSTART;VALUE=DATE:20240309\r\nDTEND;VALUE=DATE:20240311\r\n\
         RRULE:FREQ=DAILY;UNTIL=20240311\r\n",
    );
    let events = series(&dates, EventAccess::Availability, NEW_YORK, query);
    assert_eq!(
        bounds(&events),
        [
            (jan(68) + 5 * HOUR, jan(70) + 4 * HOUR),
            (jan(69) + 5 * HOUR, jan(71) + 4 * HOUR),
            (jan(70) + 4 * HOUR, jan(72) + 4 * HOUR),
        ]
    );
    assert!(events.iter().all(|event| event.all_day && event.busy));
}

#[test]
fn all_day_series_can_include_the_last_supported_day_and_its_exclusive_end() {
    let input = appointment("DTSTART;VALUE=DATE:99991230\r\nRRULE:FREQ=DAILY;COUNT=2\r\n");
    let year_10000 = 253_402_300_800_000;
    let last_day = year_10000 - DAY;
    let first_day = last_day - DAY;
    let events = series(
        &input,
        EventAccess::Availability,
        UTC,
        window(first_day, year_10000),
    );
    assert_eq!(
        bounds(&events),
        [(first_day, last_day), (last_day, year_10000)]
    );
    assert!(events.iter().all(|event| event.all_day && event.busy));
}

#[test]
fn refuses_unsupported_starts_when_a_series_extends_into_year_10000() {
    let year_10000 = 253_402_300_800_000;
    let last_day = year_10000 - DAY;
    for rule in ["FREQ=DAILY", "FREQ=DAILY;COUNT=3"] {
        let properties = format!("DTSTART:99991230T000000Z\r\nRRULE:{rule}\r\n");
        point_starts(&properties, UTC, window(last_day, year_10000), &[last_day]);
        assert!(
            parse_occurrences(
                &appointment(&properties),
                EventAccess::Availability,
                UTC,
                window(last_day, year_10000 + 1),
            )
            .is_none(),
            "{rule} must not return an incomplete occurrence set"
        );
    }
}

#[test]
fn finished_series_have_complete_results_past_the_last_supported_start() {
    let year_10000 = 253_402_300_800_000;
    let last_day = year_10000 - DAY;
    for rule in ["FREQ=DAILY;COUNT=2", "FREQ=DAILY;UNTIL=99991231T000000Z"] {
        let properties = format!("DTSTART:99991230T000000Z\r\nRRULE:{rule}\r\n");
        point_starts(
            &properties,
            UTC,
            window(last_day, year_10000 + 1),
            &[last_day],
        );
        point_starts(&properties, UTC, window(year_10000, year_10000 + DAY), &[]);
    }
}

#[test]
fn a_single_all_day_end_at_year_10000_is_valid_and_exclusive() {
    let year_10000 = 253_402_300_800_000;
    let last_day = year_10000 - DAY;
    let input = appointment("DTSTART;VALUE=DATE:99991231\r\n");
    let crossing = window(year_10000 - HOUR, year_10000 + HOUR);
    let events = series(&input, EventAccess::Availability, UTC, crossing);
    assert_eq!(bounds(&events), [(last_day, year_10000)]);
    assert!(events.iter().all(|event| event.all_day && event.busy));
    assert_eq!(
        availability(crossing, &events),
        Some(vec![(year_10000 - HOUR, year_10000)]),
    );

    let after = window(year_10000, year_10000 + HOUR);
    assert!(series(&input, EventAccess::Availability, UTC, after).is_empty());
}

#[test]
fn extreme_windows_outside_a_singleton_can_return_a_verified_empty_set() {
    let input = appointment(UTC_START);
    for query in [
        window(i64::MIN, i64::MIN + 1),
        window(i64::MAX - 1, i64::MAX),
    ] {
        let events = series(&input, EventAccess::Availability, UTC, query);
        assert!(events.is_empty());
        assert_eq!(availability(query, &events), Some(Vec::new()));
    }
}

#[test]
fn invalid_recurrence_never_releases_an_earlier_valid_occurrence() {
    let query = window(jan(0), jan(14));
    for invalid in [
        "RRULE:FREQ=HOURLY;COUNT=2\r\n",
        "RRULE:FREQ=DAILY;BYHOUR=0,1;COUNT=2\r\n",
        "RRULE:FREQ=DAILY;COUNT=2;UNTIL=20240103T000000Z\r\n",
        "RRULE:FREQ=DAILY;INTERVAL=0\r\n",
        "RRULE:FREQ=DAILY;COUNT=0\r\n",
        "RRULE:FREQ=DAILY;COUNT=1;COUNT=2\r\n",
        "RRULE:FREQ=WEEKLY;BYDAY=TU;COUNT=2\r\n",
        "RRULE:FREQ=WEEKLY;BYDAY=+1MO;COUNT=2\r\n",
        "RRULE:FREQ=WEEKLY;BYMONTHDAY=1;COUNT=2\r\n",
        "RRULE:FREQ=DAILY;BYSETPOS=1;COUNT=2\r\n",
        "RRULE:FREQ=DAILY;UNTIL=20240103\r\n",
        "RRULE:FREQ=DAILY;COUNT=2\r\nRRULE:FREQ=DAILY;COUNT=3\r\n",
        "EXRULE:FREQ=DAILY;COUNT=2\r\n",
        "RECURRENCE-ID;RANGE=THISANDFUTURE:20240101T000000Z\r\n",
        "DURATION:PT1H\r\n",
        "RDATE;VALUE=PERIOD:20240102T000000Z/20240102T010000Z\r\n",
        "RDATE;VALUE=DATE:20240102\r\n",
        "EXDATE:20240102T000000\r\n",
        "RDATE:20240102T000000Z,20240230T000000Z\r\n",
        "RDATE:20240102T000000Z,\r\n",
        "RDATE;TZID=No/Such_Zone:20240102T000000\r\n",
        "STATUS:CANCELLED\r\nRRULE:FREQ=SECONDLY;COUNT=2\r\n",
        "RRULE:FREQ=DAILY;COUNT=2\r\nLOCATION;LANGUAGE=en;language=fr:Hidden\r\n",
    ] {
        let input = appointment(&format!("{UTC_START}{invalid}"));
        for access in [
            EventAccess::Availability,
            EventAccess::Details,
            EventAccess::DetailsWithLocation,
        ] {
            assert!(
                parse_occurrences(&input, access, UTC, query).is_none(),
                "{invalid}"
            );
        }
    }
    let valid = appointment(&format!("{UTC_START}RRULE:FREQ=DAILY;COUNT=2\r\n"));
    assert!(parse_occurrences(&valid, EventAccess::Availability, "Unknown/Zone", query).is_none());
}

#[test]
fn explicit_gaps_generated_folds_and_missing_all_day_midnights_refuse() {
    for (zone, properties, start, end) in [
        (
            NEW_YORK,
            "DTSTART:20240309T023000\r\nRRULE:FREQ=DAILY;COUNT=2\r\nRDATE:20240310T023000\r\n",
            1_709_942_400_000,
            1_710_288_000_000,
        ),
        (
            NEW_YORK,
            "DTSTART:20240309T023000\r\nRRULE:FREQ=DAILY;COUNT=2\r\nEXDATE:20240310T023000\r\n",
            1_709_942_400_000,
            1_710_288_000_000,
        ),
        (
            NEW_YORK,
            "DTSTART:20241102T013000\r\nRRULE:FREQ=DAILY;COUNT=3\r\n",
            1_730_505_600_000,
            1_730_851_200_000,
        ),
        (
            "America/Sao_Paulo",
            "DTSTART;VALUE=DATE:20181102\r\nRRULE:FREQ=DAILY;COUNT=3\r\n",
            1_541_116_800_000,
            1_541_548_800_000,
        ),
    ] {
        assert!(
            parse_occurrences(
                &appointment(properties),
                EventAccess::Availability,
                zone,
                window(start, end),
            )
            .is_none(),
            "{properties}"
        );
    }
}

#[test]
fn mixed_components_and_embedded_zone_evidence_refuse_the_entire_series() {
    let input = appointment(&format!("{UTC_START}RRULE:FREQ=DAILY;COUNT=2\r\n"));
    let query = window(jan(0), jan(3));
    for component in [
        "BEGIN:VTODO\r\nUID:fixture-task@example.invalid\r\nEND:VTODO\r\n",
        "BEGIN:VEVENT\r\nUID:series-fixture@example.invalid\r\n\
         RECURRENCE-ID:20240102T000000Z\r\nDTSTART:20240102T010000Z\r\nEND:VEVENT\r\n",
        "BEGIN:VTIMEZONE\r\nTZID:Europe/London\r\nBEGIN:STANDARD\r\n\
         DTSTART:20231029T020000\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0000\r\n\
         END:STANDARD\r\nEND:VTIMEZONE\r\n",
    ] {
        let combined = input.replace("END:VCALENDAR", &format!("{component}END:VCALENDAR"));
        assert!(parse_occurrences(&combined, EventAccess::Availability, UTC, query).is_none());
    }
    let valid = series(&input, EventAccess::Availability, UTC, query);
    assert_eq!(bounds(&valid), [(jan(0), jan(0)), (jan(1), jan(1))]);
}

#[test]
fn cancellation_is_empty_and_transparent_spans_remain_nonbusy() {
    let times = "DTSTART:20240101T080000Z\r\nDTEND:20240101T090000Z\r\n\
                 RRULE:FREQ=DAILY;COUNT=2\r\n";
    let query = window(jan(0), jan(3));
    let cancelled = appointment(&format!("{times}STATUS:CANCELLED\r\n"));
    assert!(series(&cancelled, EventAccess::Availability, UTC, query).is_empty());

    let transparent = appointment(&format!(
        "{times}STATUS:TENTATIVE\r\nTRANSP:TRANSPARENT\r\n"
    ));
    let events = series(&transparent, EventAccess::Availability, UTC, query);
    assert_eq!(
        bounds(&events),
        [
            (jan(0) + 8 * HOUR, jan(0) + 9 * HOUR),
            (jan(1) + 8 * HOUR, jan(1) + 9 * HOUR),
        ]
    );
    assert!(events.iter().all(|event| !event.busy));
    assert_eq!(availability(query, &events), Some(Vec::new()));
}

fn distinct_points(count: usize) -> String {
    use std::fmt::Write as _;

    let mut properties = format!("{UTC_START}RDATE:");
    for minute in 1..count {
        let day = 1 + minute / 1440;
        let hour = minute / 60 % 24;
        let minute_of_hour = minute % 60;
        if minute > 1 {
            properties.push(',');
        }
        if minute > 1 && minute % 4 == 1 {
            properties.push_str("\r\n ");
        }
        write!(properties, "202401{day:02}T{hour:02}{minute_of_hour:02}00Z").expect("String write");
    }
    properties.push_str("\r\n");
    appointment(&properties)
}

#[test]
fn occurrence_limit_refuses_overflow_without_returning_truncated_output() {
    let query = window(jan(0), jan(3));
    let accepted = series(
        &distinct_points(4096),
        EventAccess::Availability,
        UTC,
        query,
    );
    assert_eq!(accepted.len(), 4096);
    for (index, event) in (0_i64..4096).zip(&accepted) {
        let expected = jan(0) + index * MINUTE;
        assert_eq!((event.start_ms, event.end_ms), (expected, expected));
    }
    assert!(
        parse_occurrences(
            &distinct_points(4097),
            EventAccess::Availability,
            UTC,
            query
        )
        .is_none()
    );
}

#[test]
fn work_ceilings_refuse_far_windows_instead_of_returning_false_free_time() {
    // COUNT includes DTSTART, and excluding a candidate does not refund its processing.
    let daily = appointment(&format!(
        "{UTC_START}RRULE:FREQ=DAILY;COUNT=12001\r\nEXDATE:20240101T000000Z\r\n"
    ));
    let last_candidate = jan(11_999);
    let events = series(
        &daily,
        EventAccess::Availability,
        UTC,
        window(last_candidate, last_candidate + 1),
    );
    assert_eq!(bounds(&events), [(last_candidate, last_candidate)]);
    let over = jan(12_000);
    assert!(
        parse_occurrences(
            &daily,
            EventAccess::Availability,
            UTC,
            window(over, over + 1)
        )
        .is_none()
    );

    // The 438 yearly periods through 2461 contain 159,977 civil days. The next period exceeds 160,000.
    let yearly = appointment(&format!("{UTC_START}RRULE:FREQ=YEARLY\r\n"));
    let year_2461 = jan(159_612);
    let events = series(
        &yearly,
        EventAccess::Availability,
        UTC,
        window(year_2461, year_2461 + 1),
    );
    assert_eq!(bounds(&events), [(year_2461, year_2461)]);
    let year_2462 = jan(159_977);
    assert!(
        parse_occurrences(
            &yearly,
            EventAccess::Availability,
            UTC,
            window(year_2462, year_2462 + 1),
        )
        .is_none()
    );
}

fn occurrence(start_ms: i64, end_ms: i64, busy: bool) -> EventOccurrence {
    EventOccurrence {
        start_ms,
        end_ms,
        busy,
        all_day: false,
        details: None,
    }
}

#[test]
fn availability_clips_sorts_merges_touching_spans_and_ignores_points() {
    let events = [
        occurrence(17, 19, true),
        occurrence(4, 7, true),
        occurrence(18, i64::MAX, true),
        occurrence(6, 18, false),
        occurrence(i64::MIN, 4, true),
        occurrence(5, 9, true),
        occurrence(10, 10, true),
    ];
    assert_eq!(
        availability(window(0, 20), &events),
        Some(vec![(0, 9), (17, 20)])
    );

    let only_touching = [occurrence(-4, 0, true), occurrence(20, 22, true)];
    assert_eq!(
        availability(window(0, 20), &only_touching),
        Some(Vec::new())
    );
    assert_eq!(availability(window(0, 20), &[]), Some(Vec::new()));
}

#[test]
fn availability_rejects_reversed_intervals_and_oversized_complete_sets() {
    let query = window(0, 10);
    for bad in [occurrence(7, 6, true), occurrence(-5, -6, false)] {
        assert!(availability(query, &[occurrence(1, 2, true), bad]).is_none());
    }
    let mut events: Vec<_> = (0..4096).map(|_| occurrence(-3, -2, false)).collect();
    assert_eq!(availability(query, &events), Some(Vec::new()));
    events.push(occurrence(1, 2, true));
    assert!(availability(query, &events).is_none());

    let left = window(i64::MIN, i64::MIN + 1);
    let right = window(i64::MAX - 1, i64::MAX);
    let covering = [occurrence(i64::MIN, i64::MAX, true)];
    assert_eq!(
        availability(left, &covering),
        Some(vec![(i64::MIN, i64::MIN + 1)])
    );
    assert_eq!(
        availability(right, &covering),
        Some(vec![(i64::MAX - 1, i64::MAX)])
    );
}
