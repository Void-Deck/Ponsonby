// SPDX-License-Identifier: AGPL-3.0-only

use ponsonby_mcp::caldav::evaluate_event_only_report;
use ponsonby_mcp::calendar_membership::InvalidMembership;

use super::{HOME, NAMED_EVENTS, ORIGIN, USERNAME, multistatus, row};

pub(super) const FIRST_NAME: &str = "Appointment;.ics";
const ALIASED_NAME: &str = "%41ppointment%3B.ics";
const SECOND_NAME: &str = "second.ics";
const FIRST_ETAG: &str = "\"event-2\"";
const SECOND_ETAG: &str = "\"event-5\"";
const FIRST_WIRE: &str = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:read-first@example.invalid\r\nSUMMARY:Rain &amp; shine\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
const FIRST_BODY: &str = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:read-first@example.invalid\nSUMMARY:Rain & shine\nEND:VEVENT\nEND:VCALENDAR\n";
const SECOND_BODY: &str =
    "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:read-second@example.invalid\nEND:VEVENT\nEND:VCALENDAR\n";

fn member(name: &str, etag: &str, properties: &str) -> String {
    row(
        &format!("{HOME}{NAMED_EVENTS}/{name}"),
        &format!("<d:getetag>{etag}</d:getetag>{properties}"),
        "",
    )
}

fn parent() -> String {
    row(
        &format!("{HOME}{NAMED_EVENTS}/"),
        "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype>",
        "",
    )
}

pub(super) fn event_snapshot() -> [String; 2] {
    let first = row(
        &format!("{ORIGIN}{HOME}{NAMED_EVENTS}/{ALIASED_NAME}"),
        &format!(
            "<d:getetag> &quot;event-2&quot; </d:getetag><c:calendar-data>{FIRST_WIRE}</c:calendar-data>"
        ),
        "",
    );
    let second = member(
        SECOND_NAME,
        SECOND_ETAG,
        &format!("<c:calendar-data>{SECOND_BODY}</c:calendar-data>"),
    );
    let first_metadata = member(FIRST_NAME, FIRST_ETAG, "");
    let second_metadata = member(SECOND_NAME, SECOND_ETAG, "");
    [
        multistatus(&[&first, &second]),
        multistatus(&[&second_metadata, &parent(), &first_metadata]),
    ]
}

fn evaluate<T>(
    reports: [&str; 2],
    parse: impl FnMut(&str, &str, &str) -> Option<T>,
) -> Result<Vec<T>, InvalidMembership> {
    let [report, inventory] = reports.map(str::as_bytes);
    evaluate_event_only_report(ORIGIN, USERNAME, NAMED_EVENTS, report, inventory, parse)
}

pub(super) fn parse_event_fixture(name: &str, etag: &str, body: &str) -> Option<&'static str> {
    match (name, etag, body) {
        (FIRST_NAME, FIRST_ETAG, FIRST_BODY) => Some(FIRST_NAME),
        (SECOND_NAME, SECOND_ETAG, SECOND_BODY) => Some(SECOND_NAME),
        _ => None,
    }
}

#[test]
fn passes_each_exact_member_revision_and_decoded_body_to_the_parser() {
    let snapshot = event_snapshot();
    let reports = snapshot.each_ref().map(String::as_str);
    let mut events =
        evaluate(reports, parse_event_fixture).expect("complete event-only membership");
    events.sort_unstable();
    assert_eq!(events, [FIRST_NAME, SECOND_NAME]);

    let rejected = evaluate(reports, |name, etag, body| {
        let parsed = parse_event_fixture(name, etag, body)?;
        (parsed == FIRST_NAME).then_some(parsed)
    });
    assert!(
        rejected.is_err(),
        "a local parser refusal invalidates the report"
    );
}

#[test]
fn empty_coverage_succeeds_only_with_a_verified_empty_collection() {
    let empty = multistatus(&[]);
    let parent = parent();
    let verified = multistatus(&[&parent]);
    let omitted = multistatus(&[&parent, &member(FIRST_NAME, FIRST_ETAG, "")]);
    for (inventory, known_empty) in [(&verified, true), (&omitted, false), (&empty, false)] {
        let result = evaluate::<()>([&empty, inventory], |_, _, _| {
            panic!("an empty event report must never invoke the parser")
        });
        if known_empty {
            assert!(matches!(result, Ok(events) if events.is_empty()));
        } else {
            assert!(result.is_err());
        }
    }
}

#[test]
fn refuses_inexact_or_unsafe_membership_before_any_parser_call() {
    let [events, inventory] = event_snapshot();
    let second_metadata = member(SECOND_NAME, SECOND_ETAG, "");
    let first_metadata = member(FIRST_NAME, FIRST_ETAG, "");
    let aliased_metadata = member(ALIASED_NAME, FIRST_ETAG, "");
    let parent = parent();
    let with_foreign_origin = events.replace(ORIGIN, "https://unrelated.invalid");
    let weak_report = events.replace("&quot;event-2&quot;", "W/&quot;event-2&quot;");
    let weak_inventory = inventory.replace(FIRST_ETAG, "W/\"event-2\"");
    let missing_calendar_data = events.replace(
        &format!("<c:calendar-data>{SECOND_BODY}</c:calendar-data>"),
        "",
    );
    let inventory_with_body = inventory.replace(
        "</d:getetag>",
        "</d:getetag><c:calendar-data>fictional body</c:calendar-data>",
    );
    let invalid_xml = events.replace("<d:multistatus", "<!DOCTYPE multistatus><d:multistatus");
    let cases = [
        (
            "foreign report origin",
            with_foreign_origin,
            inventory.clone(),
        ),
        (
            "nested inventory member",
            events.clone(),
            inventory.replace(SECOND_NAME, "nested/second.ics"),
        ),
        (
            "same count with a different member",
            events.clone(),
            inventory.replace(SECOND_NAME, "unexpected.ics"),
        ),
        (
            "extra member with no event body",
            events.clone(),
            multistatus(&[
                &parent,
                &first_metadata,
                &second_metadata,
                &member("unclassified.ics", SECOND_ETAG, ""),
            ]),
        ),
        (
            "report member omitted from the inventory",
            events.clone(),
            inventory.replace(&second_metadata, ""),
        ),
        (
            "same member at a different revision",
            events.clone(),
            inventory.replace(SECOND_ETAG, "\"changed\""),
        ),
        (
            "duplicate inventory alias",
            events.clone(),
            multistatus(&[
                &first_metadata,
                &aliased_metadata,
                &second_metadata,
                &parent,
            ]),
        ),
        ("matching weak ETags", weak_report, weak_inventory),
        (
            "missing event body",
            missing_calendar_data,
            inventory.clone(),
        ),
        (
            "unexpected body in metadata",
            events.clone(),
            inventory_with_body,
        ),
        (
            "missing collection parent",
            events.clone(),
            inventory.replace(&parent, ""),
        ),
        ("DTD at the report boundary", invalid_xml, inventory),
    ];

    for (case, report, inventory) in cases {
        let result = evaluate::<()>([&report, &inventory], |_, _, _| {
            panic!("parser called with unverified coverage for {case}")
        });
        assert!(result.is_err(), "{case}");
    }
}

#[test]
fn applies_the_512_event_ceiling_even_if_every_revision_matches() {
    let parent = parent();
    for count in [512, 513] {
        let mut report = Vec::new();
        let mut inventory = vec![parent.clone()];
        for index in 0..count {
            let name = format!("appointment-{index}.ics");
            report.push(member(
                &name,
                FIRST_ETAG,
                &format!("<c:calendar-data>{FIRST_WIRE}</c:calendar-data>"),
            ));
            inventory.push(member(&name, FIRST_ETAG, ""));
        }
        let events = multistatus(&report.iter().map(String::as_str).collect::<Vec<_>>());
        let inventory = multistatus(&inventory.iter().map(String::as_str).collect::<Vec<_>>());
        let result = evaluate([&events, &inventory], |_, _, _| {
            assert_eq!(count, 512, "oversized coverage reached the parser");
            Some(())
        });
        if count == 512 {
            assert!(matches!(result, Ok(values) if values.len() == 512));
        } else {
            assert!(result.is_err());
        }
    }
}
