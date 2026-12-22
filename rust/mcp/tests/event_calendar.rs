// SPDX-License-Identifier: AGPL-3.0-only

use ponsonby_mcp::event_calendar::{EventAccess, UtcEvent, parse_utc_event};

const UID: &str = "appointment-fixture@example.invalid";
const CALENDAR_START: &str =
    "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Fixture//Event Calendar//EN\r\n";
const CALENDAR_END: &str = "END:VCALENDAR\r\n";
const EVENT_START: &str = "BEGIN:VEVENT\r\n";
const EVENT_END: &str = "END:VEVENT\r\n";
const TIMES: &str = "DTSTART:19700101T000000Z\r\nDTEND:19700101T003000Z\r\n";

fn calendar(properties: &str, components: &str) -> String {
    format!("{CALENDAR_START}{properties}{components}{CALENDAR_END}")
}

fn event(properties: &str) -> String {
    format!("{EVENT_START}{properties}{EVENT_END}")
}

fn appointment(times: &str, properties: &str) -> String {
    calendar("", &event(&format!("UID:{UID}\r\n{times}{properties}")))
}

fn projected(input: &str, access: EventAccess) -> UtcEvent {
    let (uid, occurrence) = parse_utc_event(input, access).expect("usable appointment fixture");
    assert_eq!(uid, UID);
    occurrence.expect("active appointment fixture")
}

fn assert_refused(label: &str, input: &str) {
    for (grant, access) in [
        ("availability", EventAccess::Availability),
        ("details", EventAccess::Details),
        ("location", EventAccess::DetailsWithLocation),
    ] {
        assert!(
            parse_utc_event(input, access).is_none(),
            "{label} released an outcome with the {grant} grant"
        );
    }
}

#[test]
fn projects_exact_times_and_only_the_text_allowed_by_each_grant() {
    let properties = concat!(
        "dtstamp:20000228T000000Z\r\n",
        "dtstart;vAlUe=DATE-TIME:20000229T123456Z\r\n",
        "dTeNd:20000301T001500Z\r\n",
        "sUmMaRy;LANGUAGE=en:  Review\\, Café\\;\r\n",
        "  and \\\\ labels  \r\n",
        "lOcAtIoN;VaLuE=TEXT:Room\\N42\r\n",
        "\t\tEast wing\r\n",
        "DESCRIPTION:Unprojected appointment description\r\n",
        "ATTENDEE:mailto:attendee@example.invalid\r\n",
        "URL:https://example.invalid/event-link\r\n",
        "BEGIN:VALARM\r\n",
        "ACTION:EMAIL\r\n",
        "TRIGGER:-PT5M\r\n",
        "SUMMARY:Separate alarm title\r\n",
        "DESCRIPTION:Separate alarm message\r\n",
        "ATTENDEE:mailto:alarm@example.invalid\r\n",
        "END:VALARM\r\n",
    );
    let crlf = calendar(
        "cAlScAlE:GREGORIAN\r\n",
        &event(&format!("uId:{UID}\r\n{properties}")),
    );
    let lf = crlf.replace("\r\n", "\n");

    for input in [&crlf, &lf] {
        let availability = projected(input, EventAccess::Availability);
        let details = projected(input, EventAccess::Details);
        let location = projected(input, EventAccess::DetailsWithLocation);

        for occurrence in [&availability, &details, &location] {
            assert_eq!(occurrence.start_ms, 951_827_696_000);
            assert_eq!(occurrence.end_ms, 951_869_700_000);
            assert!(occurrence.busy);
        }
        assert!(availability.details.is_none());

        let details = details.details.expect("title grant");
        assert_eq!(details.title, "  Review, Café; and \\ labels  ");
        assert!(details.location.is_none());

        let details = location.details.expect("title and location grant");
        assert_eq!(details.title, "  Review, Café; and \\ labels  ");
        assert_eq!(details.location.as_deref(), Some("Room\n42\tEast wing"));
    }
}

#[test]
fn distinguishes_busy_appointments_transparent_spans_and_points() {
    for (properties, busy) in [
        ("", true),
        ("STATUS:TENTATIVE\r\n", true),
        ("sTaTuS:CONFIRMED\r\nTRANSP:OPAQUE\r\n", true),
        ("trAnSp:TRANSPARENT\r\n", false),
        ("STATUS:CONFIRMED\r\nTRANSP:TRANSPARENT\r\n", false),
    ] {
        let result = projected(
            &appointment(TIMES, properties),
            EventAccess::DetailsWithLocation,
        );
        assert_eq!(result.start_ms, 0);
        assert_eq!(result.end_ms, 1_800_000);
        assert_eq!(result.busy, busy, "{properties}");
        let details = result.details.expect("details projection");
        assert!(details.title.is_empty());
        assert!(details.location.is_none());
    }

    let point = appointment("DTSTART:19691231T235959Z\r\n", "STATUS:TENTATIVE\r\n");
    let result = projected(&point, EventAccess::Availability);
    assert_eq!(result.start_ms, -1_000);
    assert_eq!(result.end_ms, -1_000);
    assert!(!result.busy);
    assert!(result.details.is_none());
}

#[test]
fn distinguishes_valid_cancellation_from_unusable_evidence() {
    let cancelled = appointment(TIMES, "SUMMARY:Cancelled fixture\r\nSTATUS:CANCELLED\r\n");
    for access in [
        EventAccess::Availability,
        EventAccess::Details,
        EventAccess::DetailsWithLocation,
    ] {
        let (uid, occurrence) =
            parse_utc_event(&cancelled, access).expect("recognized cancellation");
        assert_eq!(uid, UID);
        assert!(occurrence.is_none());
    }

    let reversed = appointment(
        "DTSTART:19700101T000000Z\r\nDTEND:19691231T235959Z\r\n",
        "STATUS:CANCELLED\r\n",
    );
    assert_refused("cancelled appointment with reversed times", &reversed);
    let ambiguous = appointment(
        TIMES,
        "STATUS:CANCELLED\r\nLOCATION:Room one\r\nlocation:Room two\r\n",
    );
    assert_refused("cancelled appointment with ambiguous location", &ambiguous);
}

#[test]
fn refuses_wrong_or_ambiguous_component_and_calendar_framing() {
    let direct = event(&format!("UID:{UID}\r\n{TIMES}"));
    let valid = calendar("", &direct);
    let task = "BEGIN:VTODO\r\nUID:task@example.invalid\r\nEND:VTODO\r\n";
    let zone = concat!(
        "BEGIN:VTIMEZONE\r\n",
        "TZID:Fixture/Local-1\r\n",
        "BEGIN:STANDARD\r\n",
        "DTSTART:19700101T000000\r\n",
        "TZOFFSETFROM:+0100\r\n",
        "TZOFFSETTO:+0100\r\n",
        "END:STANDARD\r\n",
        "END:VTIMEZONE\r\n",
    );
    for (label, input) in [
        ("unwrapped appointment", direct.clone()),
        ("missing appointment", calendar("", "")),
        (
            "missing calendar close",
            valid.trim_end_matches(CALENDAR_END).to_owned(),
        ),
        ("mismatched close", valid.replace("END:VEVENT", "END:VTODO")),
        ("missing version", valid.replace("VERSION:2.0\r\n", "")),
        ("old version", valid.replace("VERSION:2.0", "VERSION:1.0")),
        ("duplicate version", calendar("version:2.0\r\n", &direct)),
        ("calendar method", calendar("METHOD:PUBLISH\r\n", &direct)),
        (
            "unsupported calendar scale",
            calendar("CALSCALE:JULIAN\r\n", &direct),
        ),
        ("malformed property", valid.replace("DTSTART:", "DTSTART")),
        ("multiple calendars", format!("{valid}{valid}")),
        (
            "multiple appointments",
            calendar("", &format!("{direct}{direct}")),
        ),
        ("nested appointment", appointment(TIMES, &direct)),
        (
            "mixed event and task",
            calendar("", &format!("{direct}{task}")),
        ),
        ("task replacement", calendar("", task)),
        (
            "time zone sibling",
            calendar("", &format!("{zone}{direct}")),
        ),
    ] {
        assert_refused(label, &input);
    }

    for (label, crlf) in [
        ("orphan first component", format!(" {valid}")),
        (
            "orphan direct component",
            valid.replace(EVENT_START, "\r\n BEGIN:VEVENT\r\n"),
        ),
        (
            "orphan required property",
            valid.replace("DTSTART:", "\r\n\tDTSTART:"),
        ),
    ] {
        assert_refused(label, &crlf);
        assert_refused(label, &crlf.replace("\r\n", "\n"));
    }
}

#[test]
fn refuses_unsupported_event_semantics_and_duplicate_evidence() {
    for (label, properties) in [
        ("occurrence ID", "RECURRENCE-ID:19700101T000000Z\r\n"),
        ("recurrence rule", "rrule:FREQ=DAILY;COUNT=2\r\n"),
        ("exception rule", "EXRULE:FREQ=DAILY;COUNT=2\r\n"),
        ("recurrence date", "RDATE:19700102T000000Z\r\n"),
        ("exception date", "EXDATE:19700101T000000Z\r\n"),
        ("duration", "DURATION:PT30M\r\n"),
        ("task status", "STATUS:COMPLETED\r\n"),
        ("unknown transparency", "TRANSP:PUBLIC\r\n"),
        ("duplicate start", "dtstart:19700101T000000Z\r\n"),
        ("duplicate end", "dtend:19700101T003000Z\r\n"),
        (
            "duplicate status",
            "STATUS:CONFIRMED\r\nstatus:CONFIRMED\r\n",
        ),
        (
            "duplicate transparency",
            "TRANSP:OPAQUE\r\ntransp:OPAQUE\r\n",
        ),
        ("duplicate title", "SUMMARY:Same\r\nsummary:Same\r\n"),
        ("duplicate location", "LOCATION:Same\r\nlocation:Same\r\n"),
        (
            "non-text title",
            "SUMMARY;VALUE=URI:https://example.invalid/title\r\n",
        ),
        (
            "non-text location",
            "LOCATION;VALUE=URI:https://example.invalid/place\r\n",
        ),
    ] {
        assert_refused(label, &appointment(TIMES, properties));
    }
    assert_refused(
        "duplicate UID",
        &appointment(TIMES, &format!("uid:{UID}\r\n")),
    );
    assert_refused(
        "duration without an end",
        &appointment("DTSTART:19700101T000000Z\r\n", "DURATION:PT30M\r\n"),
    );
}

#[test]
fn refuses_missing_invalid_or_inconsistent_utc_times() {
    for (label, times) in [
        ("missing start", "DTEND:19700101T003000Z\r\n"),
        ("floating start", "DTSTART:19700101T000000\r\n"),
        (
            "floating end",
            "DTSTART:19700101T000000Z\r\nDTEND:19700101T003000\r\n",
        ),
        ("all-day start", "DTSTART;VALUE=DATE:19700101\r\n"),
        (
            "all-day end",
            "DTSTART:19700101T000000Z\r\nDTEND;VALUE=DATE:19700102\r\n",
        ),
        (
            "start with zone ID",
            "DTSTART;tZiD=Fixture/Local:19700101T000000Z\r\n",
        ),
        (
            "end with zone ID",
            "DTSTART:19700101T000000Z\r\nDTEND;TZID=UTC:19700101T003000Z\r\n",
        ),
        ("numeric offset", "DTSTART:19700101T010000+0100\r\n"),
        ("extended date-time", "DTSTART:1970-01-01T00:00:00Z\r\n"),
        (
            "duplicate value parameter",
            "DTSTART;VALUE=DATE-TIME;value=DATE-TIME:19700101T000000Z\r\n",
        ),
        ("invalid century leap day", "DTSTART:21000229T000000Z\r\n"),
        (
            "invalid end day",
            "DTSTART:20000430T000000Z\r\nDTEND:20000431T000000Z\r\n",
        ),
        ("invalid hour", "DTSTART:19700101T240000Z\r\n"),
        ("invalid minute", "DTSTART:19700101T006000Z\r\n"),
        ("invalid second", "DTSTART:19700101T000061Z\r\n"),
        (
            "explicit zero length",
            "DTSTART:19700101T000000Z\r\nDTEND:19700101T000000Z\r\n",
        ),
        (
            "reversed bounds",
            "DTSTART:19700101T000000Z\r\nDTEND:19691231T235959Z\r\n",
        ),
    ] {
        assert_refused(label, &appointment(times, ""));
    }
    let alarm = concat!(
        "BEGIN:VALARM\r\n",
        "ACTION:DISPLAY\r\n",
        "TRIGGER:-PT5M\r\n",
        "DESCRIPTION:Fixture reminder\r\n",
        "DTSTART:19700101T000000Z\r\n",
        "END:VALARM\r\n",
    );
    assert_refused("start found only in alarm", &appointment("", alarm));
}

fn folded_text(property: &str, value: &str) -> String {
    let mut line = format!("{property}:");
    for (index, character) in value.chars().enumerate() {
        if index > 0 && index.is_multiple_of(12) {
            line.push_str("\r\n ");
        }
        line.push(character);
    }
    line.push_str("\r\n");
    line
}

#[test]
fn enforces_utf16_text_bounds_and_validates_even_unprojected_fields() {
    let max_uid = "🚲".repeat(512);
    let max_text = "🚲".repeat(2048);
    let input = calendar(
        "",
        &event(&format!(
            "{}{TIMES}{}{}",
            folded_text("UID", &max_uid),
            folded_text("SUMMARY", &max_text),
            folded_text("LOCATION", &max_text)
        )),
    );
    let (uid, occurrence) = parse_utc_event(&input, EventAccess::DetailsWithLocation)
        .expect("text at the exact UTF-16 limits");
    assert_eq!(uid, max_uid);
    let details = occurrence
        .expect("active appointment")
        .details
        .expect("details and location");
    assert_eq!(details.title, max_text);
    assert_eq!(details.location.as_deref(), Some(max_text.as_str()));

    assert_refused("missing UID", &calendar("", &event(TIMES)));
    let oversized_uid = format!("{max_uid}x");
    for uid in [
        "",
        "   ",
        "uid\tpart",
        "uid\\npart",
        "uid\u{7f}part",
        &oversized_uid,
    ] {
        assert_refused(
            "invalid UID",
            &calendar("", &event(&format!("{}{TIMES}", folded_text("UID", uid)))),
        );
    }

    let oversized = format!("{max_text}x");
    for property in ["SUMMARY", "LOCATION"] {
        for value in [
            "bad\u{1f}text",
            "bad\u{7f}text",
            "bad\\qtext",
            "bad\\",
            &oversized,
        ] {
            assert_refused(property, &appointment(TIMES, &folded_text(property, value)));
        }
    }
}

#[test]
fn enforces_the_calendar_size_limit_in_utf8_bytes() {
    const LIMIT: usize = 128 * 1024;
    let comment = format!("COMMENT:{}\r\n", "é".repeat(30));
    let available = LIMIT - appointment(TIMES, "").len();
    let complete_comments = (available - "COMMENT:\r\n".len()) / comment.len();
    let remaining = available - complete_comments * comment.len() - "COMMENT:\r\n".len();
    let padding = format!(
        "{}COMMENT:{}",
        comment.repeat(complete_comments),
        "x".repeat(remaining)
    );
    let at_limit = appointment(TIMES, &format!("{padding}\r\n"));
    assert_eq!(at_limit.len(), LIMIT);
    assert!(at_limit.chars().count() < LIMIT);
    let result = projected(&at_limit, EventAccess::Availability);
    assert!(result.busy);

    let over_limit = appointment(TIMES, &format!("{padding}x\r\n"));
    assert_eq!(over_limit.len(), LIMIT + 1);
    assert_refused("128 KiB plus one byte", &over_limit);
}

#[test]
fn validates_all_direct_event_date_times_including_unprojected_metadata() {
    let dates = [
        ("DTSTART", "19700101T000000Z"),
        ("DTEND", "19700101T003000Z"),
        ("DTSTAMP", "19691231T230000Z"),
        ("CREATED", "19691230T234500Z"),
        ("LAST-MODIFIED", "19691231T234500Z"),
    ];
    let metadata = "DTSTAMP:19691231T230000Z\r\n\
                    CREATED:19691230T234500Z\r\n\
                    LAST-MODIFIED:19691231T234500Z\r\n";
    let valid = appointment(TIMES, metadata);
    let mut explicit_values = valid.clone();
    for (property, time) in dates {
        let line = format!("{property}:{time}\r\n");
        explicit_values =
            explicit_values.replace(&line, &format!("{property};vAlUe=DATE-TIME:{time}\r\n"));

        for (label, evidence) in [
            ("date-only value type", ";VALUE=DATE:19700101".to_owned()),
            (
                "extension parameter on date-time",
                format!(";X-FIXTURE=a:{time}"),
            ),
            ("zone parameter", format!(";TZID=UTC:{time}")),
            ("floating time", format!(":{}", time.trim_end_matches('Z'))),
            ("invalid leap day", ":21000229T000000Z".to_owned()),
            ("invalid hour", ":19700101T240000Z".to_owned()),
        ] {
            let input = valid.replace(&line, &format!("{property}{evidence}\r\n"));
            assert_refused(&format!("{property} with {label}"), &input);
        }
    }
    for input in [&valid, &explicit_values] {
        let parsed = projected(input, EventAccess::Availability);
        assert_eq!((parsed.start_ms, parsed.end_ms), (0, 1_800_000));
        assert!(parsed.busy);
        assert!(parsed.details.is_none());
    }
}

#[test]
fn requires_unique_valued_parameter_names_even_on_unprojected_lines() {
    let valid = appointment(
        TIMES,
        "SUMMARY;LANGUAGE=en;X-FIXTURE=\"a;b,c\":Fixture title\r\n\
         COMMENT;X-FIXTURE=one;X-OTHER=two:Unprojected text\r\n",
    );
    let details = projected(&valid, EventAccess::Details)
        .details
        .expect("details projection");
    assert_eq!(details.title, "Fixture title");

    for (label, properties) in [
        (
            "duplicate title parameter",
            "SUMMARY;LANGUAGE=en;language=en:Fixture title\r\n",
        ),
        (
            "duplicate ignored parameter",
            "COMMENT;X-FIXTURE=one;x-fixture=one:Unprojected text\r\n",
        ),
        (
            "missing equals in ignored parameter",
            "COMMENT;X-FIXTURE:Unprojected text\r\n",
        ),
        (
            "empty ignored parameter value",
            "COMMENT;X-FIXTURE=:Unprojected text\r\n",
        ),
    ] {
        assert_refused(label, &appointment(TIMES, properties));
    }
    let components = event(&format!("UID:{UID}\r\n{TIMES}"));
    let ignored = "X-FIXTURE;X-LABEL=one;x-label=two:Unprojected text\r\n";
    assert_refused(
        "duplicate calendar parameter",
        &calendar(ignored, &components),
    );
}

#[test]
fn rejects_empty_physical_lines_and_raw_controls_in_ignored_content() {
    let valid = appointment(TIMES, "COMMENT:Fixture\ttext\r\n");
    let valid_lf = valid.replace("\r\n", "\n");
    for input in [&valid, &valid_lf] {
        assert!(projected(input, EventAccess::Availability).busy);
    }

    for (label, input) in [
        ("blank line at start", format!("\r\n{valid}")),
        (
            "blank line inside event",
            valid.replace("COMMENT:", "\r\nCOMMENT:"),
        ),
        ("second final CRLF", format!("{valid}\r\n")),
        ("second final LF", format!("{valid_lf}\n")),
        (
            "bare CR inside ignored value",
            valid.replace("Fixture\t", "Fixture\r"),
        ),
        (
            "NUL in ignored value",
            valid.replace("Fixture\t", "Fixture\0"),
        ),
        (
            "vertical tab in ignored value",
            valid.replace("Fixture\t", "Fixture\u{b}"),
        ),
        (
            "unit separator in ignored value",
            valid.replace("Fixture\t", "Fixture\u{1f}"),
        ),
        (
            "DEL in ignored value",
            valid.replace("Fixture\t", "Fixture\u{7f}"),
        ),
        (
            "DEL in ignored parameter",
            valid.replace("COMMENT:", "COMMENT;X-FIXTURE=\"bad\u{7f}\":"),
        ),
    ] {
        assert_refused(label, &input);
    }
}

#[test]
fn counts_framing_and_ignored_properties_toward_the_unfolded_line_limit() {
    const LIMIT: usize = 4096;
    let baseline_lines = appointment(TIMES, "").lines().count();
    let comment_count = LIMIT - baseline_lines;
    let properties = "COMMENT:Fixture\r\n\t text\r\n".repeat(comment_count);
    let at_limit = appointment(TIMES, &properties);
    assert_eq!(at_limit.lines().count(), LIMIT + comment_count);
    assert!(at_limit.len() < 128 * 1024);

    let over_limit = appointment(TIMES, &format!("{properties}COMMENT:One more line\r\n"));
    assert!(over_limit.len() < 128 * 1024);
    let at_limit_lf = at_limit.replace("\r\n", "\n");
    let over_limit_lf = over_limit.replace("\r\n", "\n");
    for (accepted, refused) in [(&at_limit, &over_limit), (&at_limit_lf, &over_limit_lf)] {
        assert!(projected(accepted, EventAccess::Availability).busy);
        assert_refused("4097 unfolded content lines", refused);
    }
}

#[test]
fn accepts_calendar_text_extensions_and_refuses_ambiguous_parameters() {
    let components = event(&format!("UID:{UID}\r\n{TIMES}"));
    let version = "vErSiOn;X-FIXTURE=\"compat;2\":2.0\r\n";
    let scale = "cAlScAlE;X-FIXTURE=compat:GREGORIAN\r\n";
    let valid = calendar(scale, &components).replace("VERSION:2.0\r\n", version);
    let parsed = projected(&valid, EventAccess::Availability);
    assert_eq!((parsed.start_ms, parsed.end_ms), (0, 1_800_000));
    assert!(parsed.busy);
    assert!(parsed.details.is_none());

    for (label, original, replacement) in [
        (
            "duplicate VERSION parameter",
            version,
            "VERSION;X-FIXTURE=compat;x-fixture=compat:2.0\r\n",
        ),
        (
            "duplicate CALSCALE parameter",
            scale,
            "CALSCALE;X-FIXTURE=compat;x-fixture=other:GREGORIAN\r\n",
        ),
        (
            "valueless VERSION parameter",
            version,
            "VERSION;X-FIXTURE=:2.0\r\n",
        ),
        (
            "valueless CALSCALE parameter",
            scale,
            "CALSCALE;X-FIXTURE=:GREGORIAN\r\n",
        ),
        (
            "unsupported scale with a valid extension parameter",
            scale,
            "CALSCALE;X-FIXTURE=compat:JULIAN\r\n",
        ),
    ] {
        assert_refused(label, &valid.replace(original, replacement));
    }
}

#[test]
fn refuses_malformed_temporal_evidence_outside_the_direct_event() {
    let alarm = concat!(
        "BEGIN:VALARM\r\n",
        "ACTION:DISPLAY\r\nTRIGGER:-PT5M\r\nDESCRIPTION:Fixture reminder\r\n",
        "DURATION:PT5M\r\nREPEAT:2\r\nX-FIXTURE:Alarm extension\r\n",
    );
    let calendar_extensions = "X-FIXTURE;X-LABEL=one:Calendar extension\r\n";
    let direct = event(&format!("UID:{UID}\r\n{TIMES}{alarm}END:VALARM\r\n"));
    let control = calendar(calendar_extensions, &direct);
    let active = projected(&control, EventAccess::Availability);
    assert_eq!((active.start_ms, active.end_ms), (0, 1_800_000));
    assert!(active.busy);
    assert!(active.details.is_none());

    for (property, value) in [
        ("DTSTART", "21000229T000000Z"),
        ("DTEND", "19700101T240000Z"),
    ] {
        let malformed_time = format!("{property}:{value}\r\n");
        let calendar_input = calendar(&format!("{calendar_extensions}{malformed_time}"), &direct);
        assert_refused(
            &format!("calendar-level malformed {property}"),
            &calendar_input,
        );

        let alarm_input = control.replace("END:VALARM", &format!("{malformed_time}END:VALARM"));
        assert_refused(&format!("alarm-level malformed {property}"), &alarm_input);
    }

    for unsupported in [
        "RRULE:FREQ=DAILY;COUNT=2\r\n",
        "EXRULE:FREQ=DAILY;COUNT=2\r\n",
        "RDATE:19700102T000000Z\r\n",
        "EXDATE:19700102T000000Z\r\n",
        "RECURRENCE-ID:19700101T000000Z\r\n",
        "DURATION:PT30M\r\n",
    ] {
        let input = calendar(&format!("{calendar_extensions}{unsupported}"), &direct);
        assert_refused("calendar-level unsupported temporal evidence", &input);
    }
}

#[test]
fn validates_repeated_alarm_duration_without_projecting_it() {
    let with_alarm = |duration| {
        appointment(
            TIMES,
            &format!(
                "SUMMARY:Fixture appointment\r\nLOCATION:East wing\r\n\
                 BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT5M\r\n\
                 DESCRIPTION:Fixture reminder\r\nDURATION:{duration}\r\n\
                 REPEAT:2\r\nEND:VALARM\r\n"
            ),
        )
    };
    for duration in [
        "+PT5M",
        "PT000001S",
        "P2W",
        "P1D",
        "P2DT3H4M5S",
        "P3659DT23H59M59S",
        "P3660D",
        "PT87840H",
    ] {
        let parsed = projected(&with_alarm(duration), EventAccess::DetailsWithLocation);
        assert_eq!(
            (parsed.start_ms, parsed.end_ms),
            (0, 1_800_000),
            "{duration}"
        );
        assert!(parsed.busy, "{duration}");
        let details = parsed.details.expect("appointment details");
        assert_eq!(details.title, "Fixture appointment");
        assert_eq!(details.location.as_deref(), Some("East wing"));
    }

    for duration in [
        "P",
        "PT",
        "P1DT",
        "P1W1D",
        "P1WT1M",
        "PT1.5M",
        "PT1M2H",
        "PT1M2M",
        "PT0000001S",
        "-PT5M",
        "P0D",
        "PT0H0M0S",
        "P3661D",
        "P523W",
        "PT87841H",
        "P3660DT1S",
    ] {
        assert_refused(&format!("alarm duration {duration}"), &with_alarm(duration));
    }
}
