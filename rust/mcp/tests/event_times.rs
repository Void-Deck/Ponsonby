// SPDX-License-Identifier: AGPL-3.0-only

use ponsonby_mcp::event_calendar::{EventAccess, EventOccurrence, parse_event, parse_utc_event};

const UID: &str = "local-appointment@example.invalid";
const NEW_YORK: &str = "America/New_York";
const UTC_TIMES: &str = "DTSTART:19700101T000000Z\r\nDTEND:19700101T003000Z\r\n";
const FLOATING_TIMES: &str = "DTSTART:19700101T000000\r\nDTEND:19700101T003000\r\n";
const ZONED_TIMES: &str = "DTSTART;TZID=Asia/Kathmandu:20240310T121500\r\n\
                           DTEND;TZID=Asia/Kathmandu:20240310T131500\r\n";
const DATE_TIMES: &str = "DTSTART;VALUE=DATE:20240310\r\nDTEND;VALUE=DATE:20240311\r\n";

fn appointment(times: &str, properties: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Fixture//Calendar Times//EN\r\n\
         BEGIN:VEVENT\r\nUID:{UID}\r\n{times}{properties}END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
}

fn occurrence(input: &str, access: EventAccess, calendar_zone: &str) -> EventOccurrence {
    let (uid, event) = parse_event(input, access, calendar_zone).expect("usable appointment");
    assert_eq!(uid, UID);
    event.expect("active appointment")
}

fn assert_unavailable(input: &str, calendar_zone: &str, label: &str) {
    for (grant, access) in [
        ("availability", EventAccess::Availability),
        ("details", EventAccess::Details),
        ("location", EventAccess::DetailsWithLocation),
    ] {
        assert!(
            parse_event(input, access, calendar_zone).is_none(),
            "{label} released an outcome with the {grant} grant"
        );
    }
}

#[test]
fn converts_each_named_endpoint_with_its_own_offset_and_preserves_grant_projections() {
    // New York changes from UTC-05:00 to UTC-04:00 between these endpoints.
    // 01:30 EST and 03:30 EDT are one elapsed hour apart (06:30Z to 07:30Z).
    let input = appointment(
        "DTSTART;vAlUe=DATE-TIME;tZiD=\"aMeRiCa/\r\n nEw_YoRk\":20240310T013000\r\n\
         DTEND;tzid=America/New_York:20240310T033000\r\n",
        "SUMMARY:Offset review\r\nLOCATION:Room\\, east\r\nDESCRIPTION:Unprojected text\r\n",
    );
    let availability = occurrence(&input, EventAccess::Availability, "Asia/Tokyo");
    let details = occurrence(&input, EventAccess::Details, "Asia/Tokyo");
    let location = occurrence(&input, EventAccess::DetailsWithLocation, "Asia/Tokyo");

    for event in [&availability, &details, &location] {
        assert_eq!(event.start_ms, 1_710_052_200_000);
        assert_eq!(event.end_ms, 1_710_055_800_000);
        assert!(event.busy);
        assert!(!event.all_day);
    }
    assert!(availability.details.is_none());
    let details = details.details.expect("details grant");
    assert_eq!(details.title, "Offset review");
    assert!(details.location.is_none());
    let details = location.details.expect("location grant");
    assert_eq!(details.title, "Offset review");
    assert_eq!(details.location.as_deref(), Some("Room, east"));
}

#[test]
fn resolves_floating_times_in_the_calendar_zone_including_fractional_offsets() {
    for (times, zone, expected) in [
        (FLOATING_TIMES, "UTC", (0, 1_800_000)),
        (
            "DTSTART:20240115T070000\r\n",
            NEW_YORK,
            (1_705_320_000_000, 1_705_320_000_000), // 12:00Z (UTC-05:00)
        ),
        (
            "DTSTART;VALUE=DATE-TIME:20240715T070000\r\n",
            NEW_YORK,
            (1_721_041_200_000, 1_721_041_200_000), // 11:00Z (UTC-04:00)
        ),
        (
            "DTSTART:20240310T121500\r\nDTEND:20240310T131500\r\n",
            "Asia/Kathmandu",
            (1_710_052_200_000, 1_710_055_800_000), // UTC+05:45
        ),
    ] {
        let event = occurrence(&appointment(times, ""), EventAccess::Availability, zone);
        assert_eq!(
            (event.start_ms, event.end_ms),
            expected,
            "{times} in {zone}"
        );
        assert_eq!(event.busy, expected.0 != expected.1);
        assert!(!event.all_day);
        assert!(event.details.is_none());
    }
}

#[test]
fn accepts_utc_and_independently_named_endpoints_in_instant_order() {
    for (times, expected) in [
        (
            "DTSTART:20240310T063000Z\r\nDTEND;TZID=Asia/Kathmandu:20240310T131500\r\n",
            (1_710_052_200_000, 1_710_055_800_000),
        ),
        (
            "DTSTART;TZID=America/New_York:20240310T013000\r\nDTEND:20240310T073000Z\r\n",
            (1_710_052_200_000, 1_710_055_800_000),
        ),
        (
            "DTSTART;TZID=Asia/Tokyo:20240310T090000\r\n\
             DTEND;TZID=America/New_York:20240310T013000\r\n",
            (1_710_028_800_000, 1_710_052_200_000), // 00:00Z to 06:30Z
        ),
    ] {
        let event = occurrence(
            &appointment(times, "TRANSP:TRANSPARENT\r\n"),
            EventAccess::Availability,
            "UTC",
        );
        assert_eq!((event.start_ms, event.end_ms), expected, "{times}");
        assert!(!event.all_day);
        assert!(!event.busy);
    }
}

#[test]
fn uses_exclusive_calendar_midnights_for_all_day_events() {
    // New York's spring and fall transition dates span 23 and 25 elapsed hours.
    for (times, zone, expected) in [
        (
            "DTSTART;VALUE=DATE:20240310\r\n",
            NEW_YORK,
            (1_710_046_800_000, 1_710_129_600_000),
        ),
        (
            "DTSTART;VALUE=DATE:20241103\r\n",
            NEW_YORK,
            (1_730_606_400_000, 1_730_696_400_000),
        ),
        (DATE_TIMES, NEW_YORK, (1_710_046_800_000, 1_710_129_600_000)),
        (
            "DTSTART;VALUE=DATE:20240309\r\nDTEND;VALUE=DATE:20240311\r\n",
            NEW_YORK,
            (1_709_960_400_000, 1_710_129_600_000),
        ),
        (
            "DTSTART;VALUE=DATE:20240301\r\n",
            "Asia/Kathmandu",
            (1_709_230_500_000, 1_709_316_900_000), // Both midnights are 18:15Z the previous day.
        ),
    ] {
        let event = occurrence(&appointment(times, ""), EventAccess::Availability, zone);
        assert_eq!(
            (event.start_ms, event.end_ms),
            expected,
            "{times} in {zone}"
        );
        assert!(event.all_day);
        assert!(event.busy);
        assert!(event.details.is_none());
    }

    let transparent = appointment(DATE_TIMES, "TRANSP:TRANSPARENT\r\n");
    let event = occurrence(&transparent, EventAccess::Availability, NEW_YORK);
    assert_eq!(
        (event.start_ms, event.end_ms),
        (1_710_046_800_000, 1_710_129_600_000)
    );
    assert!(event.all_day);
    assert!(!event.busy);
}

#[test]
fn refuses_gaps_and_folds_at_either_timed_endpoint_or_day_boundary() {
    for (label, times, zone) in [
        (
            "floating start in spring gap",
            "DTSTART:20240310T023000\r\n",
            NEW_YORK,
        ),
        (
            "floating start in fall fold",
            "DTSTART:20241103T013000\r\n",
            NEW_YORK,
        ),
        (
            "named end in spring gap",
            "DTSTART:20240310T060000Z\r\nDTEND;TZID=America/New_York:20240310T023000\r\n",
            "UTC",
        ),
        (
            "named end in fall fold",
            "DTSTART:20241103T040000Z\r\nDTEND;TZID=America/New_York:20241103T013000\r\n",
            "UTC",
        ),
        (
            "all-day start at skipped midnight",
            "DTSTART;VALUE=DATE:20181104\r\n",
            "America/Sao_Paulo",
        ),
        (
            "implicit all-day end at skipped midnight",
            "DTSTART;VALUE=DATE:20181103\r\n",
            "America/Sao_Paulo",
        ),
        (
            "explicit all-day end at repeated midnight",
            "DTSTART;VALUE=DATE:20241102\r\nDTEND;VALUE=DATE:20241103\r\n",
            "America/Havana",
        ),
    ] {
        assert_unavailable(&appointment(times, ""), zone, label);
    }
}

#[test]
fn refuses_unknown_zones_and_ambiguous_time_parameters() {
    for zone in ["", "Unknown/Nowhere", "+0545", " Kathmandu"] {
        for times in [UTC_TIMES, ZONED_TIMES, FLOATING_TIMES, DATE_TIMES] {
            assert_unavailable(&appointment(times, ""), zone, "invalid calendar zone");
        }
    }

    for (label, times) in [
        (
            "unknown TZID",
            "DTSTART;TZID=Unknown/Nowhere:20240310T013000\r\n",
        ),
        ("offset TZID", "DTSTART;TZID=+0545:20240310T013000\r\n"),
        ("empty TZID", "DTSTART;TZID=:20240310T013000\r\n"),
        (
            "list of zone identifiers",
            "DTSTART;TZID=Asia/Tokyo,Asia/Kathmandu:20240310T013000\r\n",
        ),
        (
            "duplicate TZID",
            "DTSTART;TZID=Asia/Tokyo;tzid=Asia/Tokyo:20240310T013000\r\n",
        ),
        (
            "duplicate VALUE",
            "DTSTART;VALUE=DATE-TIME;value=DATE-TIME:20240310T013000\r\n",
        ),
        ("TZID on UTC", "DTSTART;TZID=UTC:20240310T013000Z\r\n"),
        ("TZID on DATE", "DTSTART;VALUE=DATE;TZID=UTC:20240310\r\n"),
        (
            "unrecognized time parameter",
            "DTSTART;TZID=Asia/Tokyo;X-FIXTURE=one:20240310T013000\r\n",
        ),
        (
            "unknown TZID on end",
            "DTSTART:20240310T063000Z\r\nDTEND;TZID=Unknown/Nowhere:20240310T073000\r\n",
        ),
    ] {
        assert_unavailable(&appointment(times, ""), "UTC", label);
    }
}

#[test]
fn refuses_mixed_time_types_invalid_dates_and_nonincreasing_instants() {
    for (label, times) in [
        ("untyped DATE", "DTSTART:20240310\r\n"),
        (
            "DATE-TIME carrying a date",
            "DTSTART;VALUE=DATE-TIME:20240310\r\n",
        ),
        (
            "DATE carrying a time",
            "DTSTART;VALUE=DATE:20240310T013000\r\n",
        ),
        ("numeric offset", "DTSTART:20240310T013000+0000\r\n"),
        ("extended DATE-TIME", "DTSTART:2024-03-10T01:30:00\r\n"),
        ("invalid leap day", "DTSTART;VALUE=DATE:21000229\r\n"),
        ("invalid local hour", "DTSTART:20240310T240000\r\n"),
        ("year zero", "DTSTART:00000101T000000Z\r\n"),
        ("year above 9999", "DTSTART;VALUE=DATE:100000101\r\n"),
        (
            "timed end on DATE start",
            "DTSTART;VALUE=DATE:20240310\r\nDTEND:20240311T000000Z\r\n",
        ),
        (
            "DATE end on timed start",
            "DTSTART:20240310T010000Z\r\nDTEND;VALUE=DATE:20240311\r\n",
        ),
        (
            "floating end on UTC start",
            "DTSTART:20240310T010000Z\r\nDTEND:20240311T000000\r\n",
        ),
        (
            "named end on floating start",
            "DTSTART:20240310T010000\r\nDTEND;TZID=Asia/Tokyo:20240311T000000\r\n",
        ),
        (
            "same converted instant",
            "DTSTART;TZID=America/New_York:20240310T013000\r\nDTEND:20240310T063000Z\r\n",
        ),
        (
            "reversed converted instants",
            "DTSTART;TZID=America/New_York:20240310T013000\r\nDTEND:20240310T053000Z\r\n",
        ),
        (
            "same exclusive date",
            "DTSTART;VALUE=DATE:20240310\r\nDTEND;VALUE=DATE:20240310\r\n",
        ),
    ] {
        assert_unavailable(&appointment(times, ""), "UTC", label);
    }
}

#[test]
fn retains_utc_calendar_bounds_and_keeps_the_original_interface_strict() {
    for (times, instant) in [
        ("DTSTART:00010101T000000Z\r\n", -62_135_596_800_000),
        ("DTSTART:99991231T235959Z\r\n", 253_402_300_799_000),
    ] {
        let input = appointment(times, "");
        let event = occurrence(&input, EventAccess::Availability, NEW_YORK);
        assert_eq!((event.start_ms, event.end_ms), (instant, instant));
        assert!(!event.all_day);
        assert!(!event.busy);

        let (uid, old) = parse_utc_event(&input, EventAccess::Availability).expect("UTC control");
        assert_eq!(uid, UID);
        let old = old.expect("active UTC point");
        assert_eq!((old.start_ms, old.end_ms), (instant, instant));
        assert!(!old.busy);
    }

    for times in [FLOATING_TIMES, ZONED_TIMES, DATE_TIMES] {
        let input = appointment(times, "");
        assert!(occurrence(&input, EventAccess::Availability, "UTC").busy);
        assert!(parse_utc_event(&input, EventAccess::Availability).is_none());
    }
}

#[test]
fn accepts_the_first_and_last_civil_times_as_named_and_floating_values() {
    // IANA Etc/GMT-1 is UTC+01:00, and Etc/GMT+1 is UTC-01:00.
    // Applying these offsets crosses the UTC year boundary at each extreme.
    for (times, zone, expected, busy) in [
        (
            "DTSTART;TZID=Etc/GMT-1:00010101T000000\r\n",
            "UTC",
            (-62_135_600_400_000, -62_135_600_400_000),
            false,
        ),
        (
            "DTSTART:00010101T000000\r\n",
            "Etc/GMT-1",
            (-62_135_600_400_000, -62_135_600_400_000),
            false,
        ),
        (
            "DTSTART;TZID=Etc/GMT+1:99991231T235958\r\n\
             DTEND;TZID=Etc/GMT+1:99991231T235959\r\n",
            "UTC",
            (253_402_304_398_000, 253_402_304_399_000),
            true,
        ),
        (
            "DTSTART:99991231T235958\r\nDTEND:99991231T235959\r\n",
            "Etc/GMT+1",
            (253_402_304_398_000, 253_402_304_399_000),
            true,
        ),
    ] {
        let event = occurrence(&appointment(times, ""), EventAccess::Availability, zone);
        assert_eq!(
            (event.start_ms, event.end_ms),
            expected,
            "{times} in {zone}"
        );
        assert!(!event.all_day);
        assert_eq!(event.busy, busy);
    }
}

#[test]
fn infers_the_exclusive_next_midnight_for_the_last_supported_date() {
    for (day, zone, expected) in [
        (
            "00010101",
            "Etc/GMT-1",
            (-62_135_600_400_000, -62_135_514_000_000),
        ),
        (
            "99991231",
            "UTC",
            (253_402_214_400_000, 253_402_300_800_000),
        ),
        (
            "99991231",
            "Etc/GMT+1",
            (253_402_218_000_000, 253_402_304_400_000),
        ),
    ] {
        let input = appointment(&format!("DTSTART;VALUE=DATE:{day}\r\n"), "");
        let event = occurrence(&input, EventAccess::Availability, zone);
        assert_eq!((event.start_ms, event.end_ms), expected, "{day} in {zone}");
        assert!(event.all_day);
        assert!(event.busy);
    }
}

#[test]
fn refuses_local_input_years_outside_the_four_digit_civil_range() {
    for (label, times) in [
        ("year zero in a DATE", "DTSTART;VALUE=DATE:00000101\r\n"),
        (
            "year zero in a floating time",
            "DTSTART:00000101T000000\r\n",
        ),
        (
            "year zero in a named time",
            "DTSTART;TZID=Etc/GMT-1:00000101T000000\r\n",
        ),
        (
            "explicit fifth-digit exclusive DATE end",
            "DTSTART;VALUE=DATE:99991231\r\nDTEND;VALUE=DATE:100000101\r\n",
        ),
        (
            "explicit fifth-digit floating end",
            "DTSTART:99991231T235959\r\nDTEND:100000101T000000\r\n",
        ),
        (
            "explicit fifth-digit named end",
            "DTSTART;TZID=Etc/GMT+1:99991231T235959\r\n\
             DTEND;TZID=Etc/GMT+1:100000101T000000\r\n",
        ),
    ] {
        assert_unavailable(&appointment(times, ""), "UTC", label);
    }
}

#[test]
fn keeps_cancellation_distinct_from_unusable_time_evidence() {
    let cancelled = appointment(DATE_TIMES, "STATUS:CANCELLED\r\n");
    for access in [
        EventAccess::Availability,
        EventAccess::Details,
        EventAccess::DetailsWithLocation,
    ] {
        let (uid, event) = parse_event(&cancelled, access, NEW_YORK).expect("valid cancellation");
        assert_eq!(uid, UID);
        assert!(event.is_none());
    }

    let cancelled_gap = appointment(
        "DTSTART;TZID=America/New_York:20240310T023000\r\n",
        "STATUS:CANCELLED\r\n",
    );
    assert_unavailable(&cancelled_gap, "UTC", "cancellation with a missing time");
}

#[test]
fn retains_envelope_recurrence_and_utc_metadata_checks_for_local_appointments() {
    let plain = appointment(ZONED_TIMES, "");
    let documented = appointment(
        ZONED_TIMES,
        "DTSTAMP;VALUE=DATE-TIME:20240301T000000Z\r\n\
         CREATED:20240228T120000Z\r\nLAST-MODIFIED:20240302T130000Z\r\n",
    );
    let expected = (1_710_052_200_000, 1_710_055_800_000);
    for input in [&plain, &documented] {
        let event = occurrence(input, EventAccess::Availability, "UTC");
        assert_eq!((event.start_ms, event.end_ms), expected);
    }

    for (label, properties) in [
        ("invalid UTC metadata", "LAST-MODIFIED:20240230T130000Z\r\n"),
        ("floating metadata", "DTSTAMP:20240301T000000\r\n"),
        ("named metadata", "CREATED;TZID=UTC:20240228T120000\r\n"),
        ("duration", "DURATION:PT1H\r\n"),
        ("recurrence", "RRULE:FREQ=DAILY;COUNT=2\r\n"),
        ("invalid hidden text", "LOCATION:Room\\q east\r\n"),
        (
            "duplicate ignored parameter",
            "COMMENT;X-FIXTURE=a;x-fixture=b:Ignored\r\n",
        ),
    ] {
        assert_unavailable(&appointment(ZONED_TIMES, properties), "UTC", label);
    }

    let embedded_zone = concat!(
        "BEGIN:VTIMEZONE\r\nTZID:Asia/Kathmandu\r\nBEGIN:STANDARD\r\n",
        "DTSTART:19700101T000000\r\nTZOFFSETFROM:+0545\r\nTZOFFSETTO:+0545\r\n",
        "END:STANDARD\r\nEND:VTIMEZONE\r\nBEGIN:VEVENT",
    );
    for (label, input) in [
        (
            "embedded VTIMEZONE",
            plain.replace("BEGIN:VEVENT", embedded_zone),
        ),
        (
            "calendar method",
            plain.replace("BEGIN:VEVENT", "METHOD:PUBLISH\r\nBEGIN:VEVENT"),
        ),
        (
            "empty physical line",
            plain.replace("BEGIN:VEVENT", "\r\nBEGIN:VEVENT"),
        ),
    ] {
        assert_unavailable(&input, "UTC", label);
    }
}

#[test]
fn retains_the_byte_and_unfolded_line_limits_for_local_appointments() {
    let plain = appointment(ZONED_TIMES, "");
    let comment = format!("COMMENT:{}\r\n", "é".repeat(30));
    let padding_bytes = 128 * 1024 - plain.len() - "COMMENT:\r\n".len();
    let padding = format!(
        "{}COMMENT:{}",
        comment.repeat(padding_bytes / comment.len()),
        "x".repeat(padding_bytes % comment.len()),
    );
    let limit = appointment(ZONED_TIMES, &format!("{padding}\r\n"));
    assert_eq!(limit.len(), 128 * 1024);
    assert!(limit.chars().count() < 128 * 1024);
    assert!(occurrence(&limit, EventAccess::Availability, "UTC").busy);
    assert_unavailable(
        &appointment(ZONED_TIMES, &format!("{padding}x\r\n")),
        "UTC",
        "over byte limit",
    );

    let folded_comments = "COMMENT:Part one\r\n part two\r\n".repeat(4096 - plain.lines().count());
    let limit = appointment(ZONED_TIMES, &folded_comments);
    assert!(limit.len() < 128 * 1024);
    assert!(occurrence(&limit, EventAccess::Availability, "UTC").busy);
    let excess = appointment(ZONED_TIMES, &format!("{folded_comments}COMMENT:Extra\r\n"));
    assert!(excess.len() < 128 * 1024);
    assert_unavailable(&excess, "UTC", "over unfolded line limit");
}
