// SPDX-License-Identifier: AGPL-3.0-only

use ponsonby_mcp::caldav::evaluate_event_report;
use ponsonby_mcp::calendar_membership::InvalidMembership;

use super::inventory::{
    APPOINTMENT, APPOINTMENT_ETAG, COLLECTION, TASK, TASK_ETAG, collection_path, complete_snapshot,
};
use super::{ORIGIN, USERNAME, multistatus, row};

const WIRE_CALENDAR: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\rBEGIN:VEVENT\nUID:fixture-event@example.invalid\r\nSUMMARY:  Caf&#233; &amp; &lt;fixture&gt;  \r\n<![CDATA[DESCRIPTION:fictional <weather> & sunshine\r\n continued &amp; text  ]]>&#x21;\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

pub(super) const CALENDAR: &str = "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VEVENT\nUID:fixture-event@example.invalid\nSUMMARY:  Café & <fixture>  \nDESCRIPTION:fictional <weather> & sunshine\n continued &amp; text  !\nEND:VEVENT\nEND:VCALENDAR\n";

pub(super) fn event_row(name: &str, etag: &str, calendar_data: &str) -> String {
    row(
        &format!("{}{name}", collection_path()),
        &format!("<d:getetag>{etag}</d:getetag>{calendar_data}"),
        "",
    )
}

pub(super) fn complete_event_snapshot() -> [String; 3] {
    let [_, tasks, inventory] = complete_snapshot();
    let event = row(
        &format!("{ORIGIN}{}%41ppointment%3B.ics", collection_path()),
        &format!(
            "<d:getetag> &quot;event-2&quot; </d:getetag><c:calendar-data>{WIRE_CALENDAR}</c:calendar-data>"
        ),
        "",
    );
    [multistatus(&[&event]), tasks, inventory]
}

fn evaluate<T>(
    parts: [&[u8]; 3],
    parse: impl FnMut(&str, &str, &str) -> Option<T>,
) -> Result<Vec<T>, InvalidMembership> {
    let [appointments, tasks, inventory] = parts;
    evaluate_event_report(
        ORIGIN,
        USERNAME,
        COLLECTION,
        appointments,
        tasks,
        inventory,
        parse,
    )
}

fn assert_refused(case: &str, index: usize, replacement: &[u8]) {
    let snapshot = complete_event_snapshot();
    let mut parts = snapshot.each_ref().map(String::as_bytes);
    parts[index] = replacement;
    let mut calls = 0;
    let result = evaluate(parts, |_, _, _| {
        calls += 1;
        Some(())
    });
    assert!(result.is_err(), "{case} must fail the report");
    assert_eq!(calls, 0, "{case} must fail before any parser call");
}

#[test]
fn passes_exact_decoded_calendar_with_canonical_identity_to_the_local_parser() {
    let mut calls = 0;
    let result = evaluate(
        complete_event_snapshot().each_ref().map(String::as_bytes),
        |name, etag, calendar| {
            calls += 1;
            assert_eq!(
                (name, etag, calendar),
                (APPOINTMENT, APPOINTMENT_ETAG, CALENDAR)
            );
            Some(42_u32)
        },
    );
    assert_eq!(calls, 1);
    assert!(matches!(result, Ok(values) if values == [42]));
}

#[test]
fn normalizes_literal_line_endings_around_cdata_and_character_references() {
    let [_, tasks, inventory] = complete_event_snapshot();
    let expected = "before\nA\nafter\n\ninside\n\n\r\n\r\nlast";

    for (case, ending) in [("CR", "\r"), ("CRLF", "\r\n"), ("LF", "\n")] {
        let data = format!(
            "<c:calendar-data>before{ending}&#65;{ending}after{ending}<![CDATA[{ending}inside{ending}]]>{ending}&#13;{ending}&#xD;{ending}last</c:calendar-data>"
        );
        let events = multistatus(&[&event_row(APPOINTMENT, APPOINTMENT_ETAG, &data)]);
        let result = evaluate(
            [&events, &tasks, &inventory].map(String::as_bytes),
            |_, _, calendar| {
                assert_eq!(calendar, expected, "literal XML line ending {case}");
                Some(())
            },
        );
        assert!(matches!(result, Ok(values) if values == [()]), "{case}");
    }
}

#[test]
fn preserves_doctype_like_calendar_text_while_refusing_xml_document_type_declarations() {
    let [_, tasks, inventory] = complete_event_snapshot();
    let literal = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nDESCRIPTION:Literal <!DOCTYPE is fixture text\nEND:VEVENT\nEND:VCALENDAR";
    let data = format!("<c:calendar-data><![CDATA[{literal}]]></c:calendar-data>");
    let calendar_text = multistatus(&[&event_row(APPOINTMENT, APPOINTMENT_ETAG, &data)]);
    let result = evaluate(
        [&calendar_text, &tasks, &inventory].map(String::as_bytes),
        |_, _, calendar| {
            assert_eq!(calendar, literal);
            Some(())
        },
    );
    assert!(matches!(result, Ok(values) if values == [()]));

    for (index, report) in complete_event_snapshot().iter().enumerate() {
        for (case, declaration) in [
            (
                "empty document type declaration",
                "<!DOCTYPE d:multistatus>",
            ),
            ("empty internal subset", "<!DOCTYPE d:multistatus []>"),
            (
                "unused entity declaration",
                "<!DOCTYPE d:multistatus [<!ENTITY fixture 'fictional'>]>",
            ),
        ] {
            let xml = report.replacen("<d:multistatus", &format!("{declaration}<d:multistatus"), 1);
            assert_refused(case, index, xml.as_bytes());
        }
    }
}

#[test]
fn accepts_the_standard_icalendar_media_type_and_version_attributes() {
    let [events, tasks, inventory] = complete_event_snapshot();
    for attributes in [
        " content-type='text/calendar'",
        " version='2.0'",
        " content-type='text/calendar' version='2.0'",
    ] {
        let events = events.replace(
            "<c:calendar-data>",
            &format!("<c:calendar-data{attributes}>"),
        );
        let result = evaluate(
            [&events, &tasks, &inventory].map(String::as_bytes),
            |_, _, calendar| (calendar == CALENDAR).then_some(()),
        );
        assert!(matches!(result, Ok(values) if values == [()]));
    }
}

#[test]
fn projects_each_verified_event_once_and_never_projects_tasks() {
    let [events, tasks, inventory] = complete_event_snapshot();
    let second_name = "second.ics";
    let second_etag = "\"second-1\"";
    let second_data =
        "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:second@example.invalid\nEND:VEVENT\nEND:VCALENDAR";
    let second = event_row(
        second_name,
        second_etag,
        &format!("<c:calendar-data>{second_data}</c:calendar-data>"),
    );
    let events = events.replace("</d:multistatus>", &format!("{second}</d:multistatus>"));
    let second_metadata = event_row(second_name, second_etag, "");
    let inventory = inventory.replace(
        "</d:multistatus>",
        &format!("{second_metadata}</d:multistatus>"),
    );
    let reports = [&events, &tasks, &inventory].map(String::as_bytes);

    let parsed = evaluate(reports, |name, etag, calendar| {
        match (name, etag, calendar) {
            (APPOINTMENT, APPOINTMENT_ETAG, CALENDAR) => Some(1),
            ("second.ics", "\"second-1\"", data) if data == second_data => Some(2),
            _ => panic!("parser received an unexpected member or revision"),
        }
    });
    let mut parsed = parsed.unwrap_or_else(|_| panic!("two verified events must be returned"));
    parsed.sort_unstable();
    assert_eq!(parsed, [1, 2]);

    let rejected = evaluate(reports, |name, _, _| (name == APPOINTMENT).then_some(1));
    assert!(
        rejected.is_err(),
        "one parser refusal invalidates the entire report"
    );
}

#[test]
fn lets_the_local_parser_reject_a_changed_component_even_at_the_same_address_and_etag() {
    let [_, tasks, inventory] = complete_event_snapshot();
    let replaced = "BEGIN:VCALENDAR\nBEGIN:VTODO\nUID:fixture-event@example.invalid\nEND:VTODO\nEND:VCALENDAR\n";
    let event = event_row(
        APPOINTMENT,
        APPOINTMENT_ETAG,
        &format!("<c:calendar-data>{replaced}</c:calendar-data>"),
    );
    let events = multistatus(&[&event]);
    let mut examined = false;
    let result = evaluate(
        [&events, &tasks, &inventory].map(String::as_bytes),
        |name, etag, calendar| {
            assert_eq!(
                (name, etag, calendar),
                (APPOINTMENT, APPOINTMENT_ETAG, replaced)
            );
            examined = true;
            calendar
                .lines()
                .any(|line| line == "BEGIN:VEVENT")
                .then_some(())
        },
    );
    assert!(
        examined,
        "caller decides whether the calendar content matches its expected component"
    );
    assert!(result.is_err());
}

#[test]
fn no_events_is_successful_only_when_all_other_members_are_classified() {
    let empty = multistatus(&[]);
    let task = event_row(TASK, TASK_ETAG, "");
    let tasks = multistatus(&[&task]);
    let parent = row(
        &collection_path(),
        "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype>",
        "",
    );
    let inventory = multistatus(&[&parent, &task]);

    let result = evaluate::<()>(
        [&empty, &tasks, &inventory].map(String::as_bytes),
        |_, _, _| {
            panic!("parser must never receive a task");
        },
    );
    assert!(matches!(result, Ok(values) if values.is_empty()));

    let omitted_task = evaluate(
        [&empty, &empty, &inventory].map(String::as_bytes),
        |_, _, _| Some(()),
    );
    assert!(omitted_task.is_err());
}

#[test]
fn rejects_missing_ambiguous_unsupported_and_nonleaf_calendar_data() {
    for (case, data) in [
        ("missing", ""),
        ("empty", "<c:calendar-data/>"),
        ("blank", "<c:calendar-data> \t\r\n&#x20; </c:calendar-data>"),
        (
            "wrong namespace",
            "<d:calendar-data>fictional</d:calendar-data>",
        ),
        (
            "nested element",
            "<c:calendar-data>fictional<c:comp/></c:calendar-data>",
        ),
        (
            "unknown attribute",
            "<c:calendar-data fixture='unexpected'>fictional</c:calendar-data>",
        ),
        (
            "unsupported content type",
            "<c:calendar-data content-type='text/plain'>fictional</c:calendar-data>",
        ),
        (
            "unsupported version",
            "<c:calendar-data version='1.0'>fictional</c:calendar-data>",
        ),
        (
            "unsupported encoding",
            "<c:calendar-data encoding='base64'>ZmljdGlvbmFs</c:calendar-data>",
        ),
        (
            "duplicate",
            "<c:calendar-data>first</c:calendar-data><c:calendar-data>second</c:calendar-data>",
        ),
        (
            "invalid XML character reference",
            "<c:calendar-data>&#x0;</c:calendar-data>",
        ),
    ] {
        let event = event_row(APPOINTMENT, APPOINTMENT_ETAG, data);
        assert_refused(case, 0, multistatus(&[&event]).as_bytes());
    }

    let valid = complete_event_snapshot()[0].clone();
    let split = valid.replace(
        "</d:response>",
        "<d:propstat><d:prop><c:calendar-data>another</c:calendar-data></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>",
    );
    assert_refused(
        "second successful calendar-data propstat",
        0,
        split.as_bytes(),
    );
    let mut invalid_utf8 = valid.as_bytes().to_vec();
    let index = valid.find("fictional").expect("fixture text location");
    invalid_utf8[index] = 0xff;
    assert_refused("non-UTF-8 calendar data", 0, &invalid_utf8);
    let invalid_encoding = valid.replace("encoding='UTF-8'", "encoding='ISO-8859-1'");
    assert_refused(
        "unsupported XML document encoding",
        0,
        invalid_encoding.as_bytes(),
    );
}

#[test]
fn rejects_calendar_data_outside_a_verified_event_row() {
    let added = "<c:calendar-data><![CDATA[BEGIN:VTODO]]></c:calendar-data>";
    let leaked_task = event_row(TASK, TASK_ETAG, added);
    let task_report = multistatus(&[&leaked_task]);
    assert_refused("task report returned body data", 1, task_report.as_bytes());

    let [_, _, inventory] = complete_event_snapshot();
    let leaked_inventory = inventory.replace("</d:getetag>", &format!("</d:getetag>{added}"));
    assert_refused(
        "independent inventory returned body data",
        2,
        leaked_inventory.as_bytes(),
    );

    let leaked_parent = inventory.replace(
        "<c:calendar/></d:resourcetype>",
        &format!("<c:calendar/></d:resourcetype>{added}"),
    );
    assert_refused("parent returned body data", 2, leaked_parent.as_bytes());

    let event_parent = row(
        &collection_path(),
        &format!("<d:getetag>{APPOINTMENT_ETAG}</d:getetag>{added}"),
        "",
    );
    assert_refused(
        "event report returned parent content",
        0,
        multistatus(&[&event_parent]).as_bytes(),
    );
}

#[test]
fn does_not_call_parser_for_incomplete_ambiguous_or_revision_mismatched_coverage() {
    let [events, tasks, inventory] = complete_event_snapshot();
    let data = "<c:calendar-data>fictional event</c:calendar-data>";
    let alias = event_row("Appointment;.ics", APPOINTMENT_ETAG, data);
    let duplicate = events.replace("</d:multistatus>", &format!("{alias}</d:multistatus>"));
    let stale = events.replace("&quot;event-2&quot;", "&quot;stale-event&quot;");
    let weak = events.replace("&quot;event-2&quot;", "W/&quot;event-2&quot;");
    let failed = events.replace("200 OK", "404 Not Found");
    let overlapping = event_row(APPOINTMENT, APPOINTMENT_ETAG, "");
    let tasks = tasks.replace(
        "</d:multistatus>",
        &format!("{overlapping}</d:multistatus>"),
    );
    for (case, index, xml) in [
        ("missing events", 0, multistatus(&[])),
        ("duplicate canonical event", 0, duplicate),
        ("stale event revision", 0, stale),
        ("weak event ETag", 0, weak),
        ("failed event row", 0, failed),
        ("event and task reports overlap", 1, tasks),
        ("missing independent inventory", 2, multistatus(&[])),
        (
            "missing inventory parent",
            2,
            inventory.replace(
                &row(
                    &collection_path(),
                    "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype>",
                    "",
                ),
                "",
            ),
        ),
    ] {
        assert_refused(case, index, xml.as_bytes());
    }
}

#[test]
fn enforces_decoded_utf8_size_in_bytes_and_the_independent_xml_report_limit() {
    const BODY_LIMIT: usize = 128 * 1024;
    const REPORT_LIMIT: usize = 4 * 1024 * 1024;
    let entity_text = format!("{}&amp;", "é".repeat((BODY_LIMIT - 2) / 2));
    let decoded = format!("{}&", "é".repeat((BODY_LIMIT - 2) / 2));
    let [_, tasks, inventory] = complete_event_snapshot();

    for (suffix, accepted) in [("x", true), ("é", false)] {
        let data = format!("<c:calendar-data>{entity_text}{suffix}</c:calendar-data>");
        let events = multistatus(&[&event_row(APPOINTMENT, APPOINTMENT_ETAG, &data)]);
        if accepted {
            let result = evaluate(
                [&events, &tasks, &inventory].map(String::as_bytes),
                |_, _, calendar| {
                    assert_eq!(calendar.len(), BODY_LIMIT);
                    assert_eq!(calendar, format!("{decoded}x"));
                    Some(())
                },
            );
            assert!(matches!(result, Ok(values) if values == [()]));
        } else {
            assert_refused(
                "decoded body larger than the byte limit",
                0,
                events.as_bytes(),
            );
        }
    }

    let [events, _, _] = complete_event_snapshot();
    let bounded = format!("{events}{}", " ".repeat(REPORT_LIMIT - events.len()));
    let result = evaluate(
        [&bounded, &tasks, &inventory].map(String::as_bytes),
        |_, _, _| Some(()),
    );
    assert!(matches!(result, Ok(values) if values == [()]));
    assert_refused(
        "XML report larger than the byte limit",
        0,
        format!("{bounded} ").as_bytes(),
    );
}

#[test]
fn enforces_the_raw_report_cap_before_xml_line_ending_normalization() {
    const REPORT_LIMIT: usize = 4 * 1024 * 1024;
    let snapshot = complete_event_snapshot();
    for (index, report) in snapshot.iter().enumerate() {
        let remaining = REPORT_LIMIT - report.len();
        let bounded = format!(
            "{report}{}{}",
            "\r\n".repeat(remaining / 2),
            " ".repeat(remaining % 2)
        );
        assert_eq!(bounded.len(), REPORT_LIMIT);
        let mut reports = snapshot.each_ref().map(String::as_bytes);
        reports[index] = bounded.as_bytes();
        let result = evaluate(reports, |_, _, _| Some(()));
        assert!(matches!(result, Ok(values) if values == [()]));

        // Normalization would reduce the padded document below the wire cap.
        let oversized = format!("{bounded}\n");
        assert_refused(
            "raw report larger than the wire cap",
            index,
            oversized.as_bytes(),
        );
    }
}

#[test]
fn parser_refusal_has_no_native_or_body_evidence_in_the_error() {
    let result = evaluate::<()>(
        complete_event_snapshot().each_ref().map(String::as_bytes),
        |_, _, _| None,
    );
    let Err(error) = result else {
        panic!("parser refusal must fail the report");
    };
    for diagnostic in [format!("{error}"), format!("{error:?}")] {
        for forbidden in [
            ORIGIN,
            USERNAME,
            COLLECTION,
            APPOINTMENT,
            APPOINTMENT_ETAG,
            "fixture-event@example.invalid",
            "fictional <weather>",
        ] {
            assert!(
                !diagnostic.contains(forbidden),
                "event report disclosed private fixture evidence"
            );
        }
    }
}
