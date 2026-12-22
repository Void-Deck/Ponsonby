// SPDX-License-Identifier: AGPL-3.0-only

use ponsonby_mcp::caldav::{ManagedTask, evaluate_task_report};
use ponsonby_mcp::task_calendar::{CategoryAccess, TaskFields, TaskStatus, parse_managed_task};

const UID: &str = "Abcdefghijklmnopqrstuvwxyz0123456789_-ABCDE";
const TASK_PROPERTIES: &str = "UID:Abcdefghijklmnopqrstuvwxyz0123456789_-ABCDE\r\n\
                               SUMMARY:Sort the fictional postcards\r\n";
const CALENDAR_START: &str =
    "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Fixture//Task Calendar//EN\r\n";
const CALENDAR_END: &str = "END:VCALENDAR\r\n";
const TASK_START: &str = "BEGIN:VTODO\r\n";
const TASK_END: &str = "END:VTODO\r\n";

fn calendar(components: &str) -> String {
    format!("{CALENDAR_START}{components}{CALENDAR_END}")
}

fn task(properties: &str) -> String {
    format!("{TASK_START}{properties}{TASK_END}")
}

fn with_properties(properties: &str) -> String {
    calendar(&task(&format!("{TASK_PROPERTIES}{properties}")))
}

fn fields(input: &str, categories: CategoryAccess) -> TaskFields {
    let (uid, fields) =
        parse_managed_task(input, categories).expect("usable fixture task must project");
    assert_eq!(uid, UID);
    fields
}

fn assert_refused(label: &str, input: &str, categories: CategoryAccess) {
    assert!(
        parse_managed_task(input, categories).is_none(),
        "refused fixture projected fields: {label}"
    );
}

#[test]
fn projects_only_the_present_fields_of_a_minimal_managed_task() {
    let input = with_properties("");
    let fields = fields(&input, CategoryAccess::Granted);
    assert_eq!(fields.title, "Sort the fictional postcards");
    assert_eq!(fields.status, TaskStatus::Open);
    assert_eq!(fields.due, None);
    assert_eq!(fields.due_time_zone, None);
    assert_eq!(fields.progress, None);
    assert!(fields.categories.is_empty());
}

#[test]
fn reads_folded_escaped_native_fields_and_keeps_alarm_and_time_zone_fields_local() {
    let body = concat!(
        "BEGIN:VTIMEZONE\r\n",
        "TZID:Fixture/Local-1\r\n",
        "BEGIN:STANDARD\r\n",
        "DTSTART:19700101T000000\r\n",
        "TZOFFSETFROM:+0100\r\n",
        "TZOFFSETTO:+0100\r\n",
        "TZNAME:FLT\r\n",
        "END:STANDARD\r\n",
        "END:VTIMEZONE\r\n",
        "BEGIN:VTODO\r\n",
        "UID:Abcdefghijklmnopqrstuvwxyz0123456789_-ABCDE\r\n",
        "DTSTAMP:20261217T091500Z\r\n",
        "LAST-MODIFIED:20261217T101500Z\r\n",
        "SEQUENCE:2\r\n",
        "CLASS:PRIVATE\r\n",
        "PRIORITY:5\r\n",
        "sUmMaRy;LANGUAGE=en:  Review\\, Café\\;\r\n",
        "  and \\\\ fixtures  \r\n",
        "x-ponsonby-progress:Waiting\\Nfor a reply\t\r\n",
        "dUe;TZID=\"Fixture/Local-1\":20261218T094503\r\n",
        "STATUS:IN-PROCESS\r\n",
        "PERCENT-COMPLETE:42\r\n",
        "CATEGORIES:Trips,Cafe\u{301},\r\n",
        "\tCars\r\n",
        "DESCRIPTION:Private fixture text\\nDo not project this.\r\n",
        "URL:https://example.invalid/ordinary-task-link\r\n",
        "ATTACH:https://example.invalid/ordinary-task-attachment\r\n",
        "BEGIN:VALARM\r\n",
        "ACTION:DISPLAY\r\n",
        "TRIGGER:-PT15M\r\n",
        "DESCRIPTION:Alarm text is a separate field.\r\n",
        "END:VALARM\r\n",
        "END:VTODO\r\n",
    );
    let fields = fields(&calendar(body), CategoryAccess::Granted);
    assert_eq!(fields.title, "  Review, Café; and \\ fixtures  ");
    assert_eq!(fields.progress.as_deref(), Some("Waiting\nfor a reply\t"));
    assert_eq!(fields.due.as_deref(), Some("2026-12-18T09:45:03"));
    assert_eq!(fields.due_time_zone.as_deref(), Some("Fixture/Local-1"));
    assert_eq!(fields.status, TaskStatus::Open);
    assert_eq!(fields.categories, ["Trips", "Café", "Cars"]);
}

#[test]
fn accepts_space_and_tab_continuations_with_crlf_and_dav_normalized_lf() {
    let properties = format!(
        "UID:{UID}\r\nSUMMARY:Sort the\r\n  fictional\r\n\t postcards\r\n\
         CATEGORIES:Trips,\r\n\tCars\r\n",
    );
    let crlf = calendar(&task(&properties));
    let lf = crlf.replace("\r\n", "\n");

    for input in [&crlf, &lf] {
        let granted = fields(input, CategoryAccess::Granted);
        assert_eq!(granted.title, "Sort the fictional postcards");
        assert_eq!(granted.categories, ["Trips", "Cars"]);

        let hidden = fields(input, CategoryAccess::Hidden);
        assert_eq!(hidden.title, "Sort the fictional postcards");
        assert!(hidden.categories.is_empty());
    }
}

#[test]
fn refuses_orphan_continuations_independently_of_category_access() {
    let valid = with_properties("CATEGORIES:Trips\r\n");
    for (label, crlf) in [
        ("space before the first component", format!(" {valid}")),
        ("tab before the first component", format!("\t{valid}")),
        (
            "component continuation after a blank line",
            valid.replace(TASK_START, "\r\n BEGIN:VTODO\r\n"),
        ),
        (
            "required property continuation after a blank line",
            valid.replace("SUMMARY:", "\r\n\tSUMMARY:"),
        ),
        (
            "category continuation after a blank line",
            valid.replace("CATEGORIES:", "\r\n CATEGORIES:"),
        ),
        (
            "closing component continuation after a blank line",
            valid.replace(CALENDAR_END, "\r\n\tEND:VCALENDAR\r\n"),
        ),
    ] {
        let lf = crlf.replace("\r\n", "\n");
        for input in [&crlf, &lf] {
            assert_refused(label, input, CategoryAccess::Granted);
            assert_refused(label, input, CategoryAccess::Hidden);
        }
    }
}

#[test]
fn quoted_parameter_text_cannot_hide_an_unindented_field() {
    let ignored = "X-IGNORED;X-FIXTURE=\"prefix;ENCODING=QUOTED-PRINTABLE;tail\":literal=\r\n";
    for (label, next_line) in [
        (
            "recurrence instance",
            "RECURRENCE-ID:20261217T123456Z\r\n".to_owned(),
        ),
        ("duplicate UID", format!("UID:{UID}\r\n")),
    ] {
        let input = with_properties(&format!("{ignored}{next_line}"));
        assert_refused(label, &input, CategoryAccess::Hidden);
    }
}

#[test]
fn folded_title_preserves_literal_equals_with_encoding_shaped_parameter_text() {
    for (continuation, expected_title) in [
        (" as written=", "Keep =41 as written="),
        (" as written", "Keep =41 as written"),
    ] {
        let properties = format!(
            "UID:{UID}\r\n\
             SUMMARY;X-FIXTURE=\"prefix;ENCODING=QUOTED-PRINTABLE;tail\":Keep =41 \r\n\
             {continuation}\r\n\
             STATUS:COMPLETED\r\n",
        );
        let projected = fields(&calendar(&task(&properties)), CategoryAccess::Hidden);
        assert_eq!(projected.title, expected_title);
        assert_eq!(projected.status, TaskStatus::Completed);
    }
}

#[test]
fn accepts_date_floating_and_utc_due_values_without_reinterpreting_them() {
    let long_zone = format!("{}-_+./9", "A".repeat(249));
    assert_eq!(long_zone.len(), 255);
    let long_zone_due = format!("DUE;TZID={long_zone}:20241231T235959\r\n");
    for (line, due, zone) in [
        ("DUE;VALUE=DATE:20240229\r\n", "2024-02-29", None),
        ("DUE:20240229T000000\r\n", "2024-02-29T00:00:00", None),
        (
            "DUE;VALUE=DATE-TIME:20240229T235959Z\r\n",
            "2024-02-29T23:59:59Z",
            None,
        ),
        (
            long_zone_due.as_str(),
            "2024-12-31T23:59:59",
            Some(long_zone.as_str()),
        ),
    ] {
        let fields = fields(&with_properties(line), CategoryAccess::Hidden);
        assert_eq!(fields.due.as_deref(), Some(due), "{line}");
        assert_eq!(fields.due_time_zone.as_deref(), zone, "{line}");
    }
}

#[test]
fn computes_status_from_native_completion_evidence_with_cancellation_precedence() {
    for (properties, status) in [
        (
            "STATUS:NEEDS-ACTION\r\nPERCENT-COMPLETE:0\r\n",
            TaskStatus::Open,
        ),
        (
            "STATUS:IN-PROCESS\r\nPERCENT-COMPLETE:99\r\n",
            TaskStatus::Open,
        ),
        ("STATUS:COMPLETED\r\n", TaskStatus::Completed),
        ("COMPLETED:20240229T112233Z\r\n", TaskStatus::Completed),
        (
            "STATUS:NEEDS-ACTION\r\nPERCENT-COMPLETE:100\r\n",
            TaskStatus::Completed,
        ),
        (
            "STATUS:CANCELLED\r\nCOMPLETED:20240229T112233Z\r\nPERCENT-COMPLETE:100\r\n",
            TaskStatus::Cancelled,
        ),
    ] {
        let fields = fields(&with_properties(properties), CategoryAccess::Hidden);
        assert_eq!(fields.status, status, "{properties}");
    }
}

#[test]
fn refuses_missing_mismatched_and_ambiguous_components() {
    let valid = with_properties("");
    let valid_task = task(TASK_PROPERTIES);
    let appointment = format!("BEGIN:VEVENT\r\n{TASK_PROPERTIES}END:VEVENT\r\n");
    let nested_task_and_calendar = [
        task(&format!("{TASK_PROPERTIES}{valid_task}")),
        task(&format!("{TASK_PROPERTIES}{valid}")),
    ];
    let cases = [
        ("unwrapped task", valid_task.clone()),
        ("missing VERSION", valid.replace("VERSION:2.0\r\n", "")),
        (
            "unsupported VERSION",
            valid.replace("VERSION:2.0", "VERSION:1.0"),
        ),
        (
            "duplicate VERSION",
            valid.replace("VERSION:2.0", "VERSION:2.0\r\nversion:2.0"),
        ),
        ("missing task", calendar("")),
        (
            "missing calendar close",
            valid.trim_end_matches(CALENDAR_END).to_owned(),
        ),
        ("mismatched close", valid.replace("END:VTODO", "END:VEVENT")),
        (
            "malformed property syntax",
            valid.replace("SUMMARY:", "SUMMARY"),
        ),
        (
            "calendar followed by another calendar",
            format!("{valid}{valid}"),
        ),
        (
            "second task",
            calendar(&format!("{valid_task}{valid_task}")),
        ),
        ("replacement appointment", calendar(&appointment)),
        (
            "sibling appointment",
            calendar(&format!("{appointment}{valid_task}")),
        ),
        ("nested appointment", with_properties(&appointment)),
        ("nested task", calendar(&nested_task_and_calendar[0])),
        ("nested calendar", calendar(&nested_task_and_calendar[1])),
        (
            "recurrence instance",
            with_properties("RECURRENCE-ID:20261217T123456Z\r\n"),
        ),
        ("trailing component close", format!("{valid}{TASK_END}")),
    ];
    for (label, input) in cases {
        assert_refused(label, &input, CategoryAccess::Granted);
    }
}

#[test]
fn refuses_nonmanaged_uids_and_required_fields_found_only_outside_the_task() {
    let other_uid = UID.replacen('_', "é", 1);
    for uid in [
        "",
        &UID[..42],
        &format!("{UID}x"),
        &UID.replace('_', "+"),
        &other_uid,
    ] {
        let input = calendar(&task(&format!("UID:{uid}\r\nSUMMARY:Fixture title\r\n")));
        assert_refused("invalid managed UID", &input, CategoryAccess::Hidden);
    }

    let alarm = format!(
        "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT5M\r\n\
         DESCRIPTION:Fixture alarm\r\n{TASK_PROPERTIES}END:VALARM\r\n"
    );
    for (label, input) in [
        ("missing UID", calendar(&task("SUMMARY:Fixture title\r\n"))),
        ("missing title", calendar(&task(&format!("UID:{UID}\r\n")))),
        ("nested UID and title", calendar(&task(&alarm))),
        (
            "top-level UID and title",
            calendar(&format!("{TASK_PROPERTIES}{}", task(""))),
        ),
        (
            "blank title",
            calendar(&task(&format!("UID:{UID}\r\nSUMMARY: \t \r\n"))),
        ),
    ] {
        assert_refused(label, &input, CategoryAccess::Hidden);
    }
}

#[test]
fn refuses_duplicate_singleton_fields_even_when_the_values_agree() {
    for (label, properties) in [
        ("UID", format!("uid:{UID}\r\n")),
        (
            "SUMMARY",
            "summary:Sort the fictional postcards\r\n".to_owned(),
        ),
        (
            "progress",
            "X-PONSONBY-PROGRESS:Same\r\nx-ponsonby-progress:Same\r\n".to_owned(),
        ),
        (
            "description",
            "DESCRIPTION:Same\r\ndescription:Same\r\n".to_owned(),
        ),
        (
            "due",
            "DUE:20261217T123456Z\r\ndue:20261217T123456Z\r\n".to_owned(),
        ),
        (
            "status",
            "STATUS:NEEDS-ACTION\r\nstatus:NEEDS-ACTION\r\n".to_owned(),
        ),
        (
            "completion",
            "COMPLETED:20261217T123456Z\r\ncompleted:20261217T123456Z\r\n".to_owned(),
        ),
        (
            "percent",
            "PERCENT-COMPLETE:42\r\npercent-complete:42\r\n".to_owned(),
        ),
    ] {
        assert_refused(label, &with_properties(&properties), CategoryAccess::Hidden);
    }
}

#[test]
fn refuses_invalid_dates_time_zones_and_status_evidence() {
    for properties in [
        "DUE:20240229\r\n",
        "DUE;VALUE=DATE:20230229\r\n",
        "DUE;VALUE=DATE:21000229\r\n",
        "DUE;VALUE=DATE:20241301\r\n",
        "DUE;VALUE=DATE:20240431\r\n",
        "DUE;VALUE=DATE:20240100\r\n",
        "DUE;VALUE=DATE:20240229T235959Z\r\n",
        "DUE;VALUE=DATE;TZID=Fixture/Local:20240229\r\n",
        "DUE:20241231T240000Z\r\n",
        "DUE:20241231T126059Z\r\n",
        "DUE:20241231T125961Z\r\n",
        "DUE:20241231T121212+0100\r\n",
        "DUE;TZID=Fixture/Local:20241231T121212Z\r\n",
        "DUE;TZID=:20241231T121212\r\n",
        "DUE;TZID=\"Bad zone\":20241231T121212\r\n",
        "DUE;TZID=Fixture/É:20241231T121212\r\n",
        "DUE;TZID=Zone/A;TZID=Zone/B:20241231T121212\r\n",
        "DUE;VALUE=DATE;VALUE=DATE:20241231\r\n",
        "COMPLETED:20241231T121212\r\n",
        "COMPLETED:20240230T121212Z\r\n",
        "COMPLETED;TZID=Fixture/Local:20241231T121212Z\r\n",
        "STATUS:TENTATIVE\r\n",
        "PERCENT-COMPLETE:-1\r\n",
        "PERCENT-COMPLETE:101\r\n",
        "PERCENT-COMPLETE:99.5\r\n",
        "PERCENT-COMPLETE:\r\n",
        "STATUS:CANCELLED\r\nCOMPLETED:20240230T121212Z\r\n",
        "STATUS:COMPLETED\r\nPERCENT-COMPLETE:101\r\n",
    ] {
        assert_refused(
            properties,
            &with_properties(properties),
            CategoryAccess::Hidden,
        );
    }

    let long_zone = format!("DUE;TZID={}:20241231T121212\r\n", "A".repeat(256));
    assert_refused(
        "256-byte TZID",
        &with_properties(&long_zone),
        CategoryAccess::Hidden,
    );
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
fn enforces_decoded_text_bounds_and_control_rules_including_omitted_description() {
    let limit = "🚲".repeat(2048);
    let over_limit = format!("{limit}x");
    let title = folded_text("SUMMARY", &limit);
    let progress = folded_text("X-PONSONBY-PROGRESS", &limit);
    let description = folded_text("DESCRIPTION", &limit);
    let properties = format!("UID:{UID}\r\n{title}{progress}{description}");
    let projected = fields(&calendar(&task(&properties)), CategoryAccess::Hidden);
    assert_eq!(projected.title, limit);
    assert_eq!(projected.progress.as_deref(), Some(limit.as_str()));

    for property in ["SUMMARY", "X-PONSONBY-PROGRESS", "DESCRIPTION"] {
        let prefix = if property == "SUMMARY" {
            format!("UID:{UID}\r\n")
        } else {
            TASK_PROPERTIES.to_owned()
        };
        let too_long = format!("{prefix}{}", folded_text(property, &over_limit));
        assert_refused(
            property,
            &calendar(&task(&too_long)),
            CategoryAccess::Hidden,
        );

        for value in [
            "bad\0text",
            "bad\u{1f}text",
            "bad\u{7f}text",
            "bad\\qtext",
            "bad\\",
        ] {
            let invalid = format!("{prefix}{property}:{value}\r\n");
            assert_refused(property, &calendar(&task(&invalid)), CategoryAccess::Hidden);
        }
    }
}

#[test]
fn checks_the_calendar_limit_in_utf8_bytes() {
    const LIMIT: usize = 128 * 1024;
    let comment = format!("COMMENT:{}\r\n", "é".repeat(30));
    let available = LIMIT - with_properties("").len();
    let complete_comments = (available - "COMMENT:\r\n".len()) / comment.len();
    let remaining = available - complete_comments * comment.len() - "COMMENT:\r\n".len();
    let padding = format!(
        "{}COMMENT:{}\r\n",
        comment.repeat(complete_comments),
        "x".repeat(remaining)
    );
    let input = with_properties(&padding);
    assert_eq!(input.len(), LIMIT);
    assert!(input.chars().count() < LIMIT);
    let projected = fields(&input, CategoryAccess::Hidden);
    assert_eq!(projected.title, "Sort the fictional postcards");

    let oversized = with_properties(&format!("{}x\r\n", padding.trim_end_matches("\r\n")));
    assert_eq!(oversized.len(), LIMIT + 1);
    assert_refused("128 KiB plus one byte", &oversized, CategoryAccess::Hidden);
}

#[test]
fn grants_only_ordered_well_formed_categories_within_the_release_limits() {
    let largest_label = "🚲".repeat(32);
    let mut expected = vec![largest_label.clone()];
    expected.extend((1..16).map(|number| format!("Group {number}")));
    let input = with_properties(&folded_text("CATEGORIES", &expected.join(",")));
    assert_eq!(fields(&input, CategoryAccess::Granted).categories, expected);
    assert!(fields(&input, CategoryAccess::Hidden).categories.is_empty());

    let too_long = folded_text("CATEGORIES", &format!("{largest_label}x"));
    let too_many = folded_text("CATEGORIES", &format!("{},Another", expected.join(",")));
    for properties in [
        "CATEGORIES:\r\n",
        "CATEGORIES:,Trips\r\n",
        "CATEGORIES:Trips,,Cars\r\n",
        "CATEGORIES:Trips,\r\n",
        "CATEGORIES: Trips\r\n",
        "CATEGORIES:Trips\u{a0}\r\n",
        "CATEGORIES:Two\twords\r\n",
        "CATEGORIES:Two\\nwords\r\n",
        "CATEGORIES:Two\\,words\r\n",
        "CATEGORIES:Two\\;words\r\n",
        "CATEGORIES:Two\\\\words\r\n",
        "CATEGORIES:Trips,trips\r\n",
        "CATEGORIES:Café,CAFE\u{301}\r\n",
        "CATEGORIES:Trips\r\ncategories:Cars\r\n",
        &too_long,
        &too_many,
    ] {
        let input = with_properties(properties);
        assert_refused(properties, &input, CategoryAccess::Granted);
        let hidden = fields(&input, CategoryAccess::Hidden);
        assert!(hidden.categories.is_empty(), "{properties}");
        assert_eq!(hidden.title, "Sort the fictional postcards", "{properties}");
    }
}

const ORIGIN: &str = "https://fixture.invalid:9443";
const USERNAME: &str = "fixture-owner@example.invalid";
const COLLECTION: &str = "combined-fixture";
const COLLECTION_PATH: &str =
    "/SOGo/dav/fixture-owner%40example.invalid/Calendar/combined-fixture/";
const MEMBER: &str = "postcards.ics";

fn report(rows: &[(&str, &str, Option<&str>)]) -> String {
    let mut xml =
        String::from("<d:multistatus xmlns:d='DAV:' xmlns:c='urn:ietf:params:xml:ns:caldav'>");
    for (member, etag, body) in rows {
        let body = body.map_or_else(String::new, |body| {
            format!("<c:calendar-data><![CDATA[{body}]]></c:calendar-data>")
        });
        xml.push_str(&format!(
            "<d:response><d:href>{COLLECTION_PATH}{member}</d:href>\
             <d:propstat><d:prop><d:getetag>&quot;{etag}&quot;</d:getetag>{body}</d:prop>\
             <d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
        ));
    }
    xml.push_str("</d:multistatus>");
    xml
}

#[test]
fn filtered_reports_project_the_current_native_edit_and_ignore_other_members() {
    let original = with_properties("DUE;VALUE=DATE:20261217\r\nCATEGORIES:Cars,Trips\r\n");
    let edited = calendar(&task(&format!(
        "UID:{UID}\r\nSUMMARY:Edited postcards\\, sorted\r\nDUE:20261218T093000Z\r\n\
         PERCENT-COMPLETE:100\r\nCATEGORIES:Trips\r\nX-PONSONBY-PROGRESS:Done\r\n"
    )));
    let duplicate_uid = original.replace("Sort the fictional postcards", "Private other task");
    let substring_uid = original.replace(UID, &format!("x{UID}y"));

    for (etag, body, title, due, status, progress, categories) in [
        (
            "revision-1",
            original.as_str(),
            "Sort the fictional postcards",
            "2026-12-17",
            TaskStatus::Open,
            None,
            &["Cars", "Trips"][..],
        ),
        (
            "revision-2",
            edited.as_str(),
            "Edited postcards, sorted",
            "2026-12-18T09:30:00Z",
            TaskStatus::Completed,
            Some("Done"),
            &["Trips"][..],
        ),
    ] {
        let membership = report(&[(MEMBER, etag, None)]);
        let matches = report(&[
            ("substring.ics", "other-1", Some(&substring_uid)),
            (MEMBER, etag, Some(body)),
            ("duplicate.ics", "other-2", Some(&duplicate_uid)),
        ]);
        let mut calls = 0;
        let projected = evaluate_task_report(
            ORIGIN,
            USERNAME,
            COLLECTION,
            ManagedTask {
                name: MEMBER,
                uid: UID,
            },
            membership.as_bytes(),
            matches.as_bytes(),
            |name, reported_etag, body| {
                calls += 1;
                assert_eq!(name, MEMBER);
                assert_eq!(reported_etag, format!("\"{etag}\""));
                parse_managed_task(body, CategoryAccess::Granted)
            },
        )
        .unwrap_or_else(|_| panic!("filtered report did not project {etag}"));
        assert_eq!(calls, 1);
        assert_eq!(projected.title, title);
        assert_eq!(projected.due.as_deref(), Some(due));
        assert_eq!(projected.due_time_zone, None);
        assert_eq!(projected.status, status);
        assert_eq!(projected.progress.as_deref(), progress);
        assert_eq!(projected.categories, categories);
    }
}

#[test]
fn filtered_reports_withhold_replacements_and_stale_revisions_without_leaking_evidence() {
    let etag = "revision-5";
    let membership = report(&[(MEMBER, etag, None)]);
    let task_calendar = with_properties("");
    let other_uid = UID.replacen('A', "Z", 1);
    let other_task = task_calendar.replace(UID, &other_uid);
    let replacement = task_calendar.replace("VTODO", "VEVENT");
    let ambiguous = with_properties("SUMMARY:Unexpected appointment text\r\n");
    for (label, row_etag, body, expected_calls) in [
        ("valid managed UID differs", etag, other_task.as_str(), 1),
        (
            "appointment reused UID and ETag",
            etag,
            replacement.as_str(),
            1,
        ),
        ("ambiguous summary", etag, ambiguous.as_str(), 1),
        ("stale report", "revision-4", task_calendar.as_str(), 0),
    ] {
        let matches = report(&[(MEMBER, row_etag, Some(body))]);
        let mut calls = 0;
        let result = evaluate_task_report(
            ORIGIN,
            USERNAME,
            COLLECTION,
            ManagedTask {
                name: MEMBER,
                uid: UID,
            },
            membership.as_bytes(),
            matches.as_bytes(),
            |_, _, body| {
                calls += 1;
                parse_managed_task(body, CategoryAccess::Granted)
            },
        );
        assert_eq!(calls, expected_calls, "{label}");
        let Err(error) = result else {
            panic!("filtered result released fields: {label}");
        };
        for diagnostic in [error.to_string(), format!("{error:?}")] {
            for private in [UID, &other_uid, MEMBER, etag, "Unexpected appointment text"] {
                assert!(
                    !diagnostic.contains(private),
                    "{label} disclosed task evidence"
                );
            }
        }
    }
}
