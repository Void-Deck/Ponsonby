// SPDX-License-Identifier: AGPL-3.0-only

use ponsonby_mcp::caldav::{ManagedTask, evaluate_task_report};
use ponsonby_mcp::calendar_membership::InvalidMembership;

use super::inventory::{COLLECTION, TASK, TASK_ETAG, collection_path};
use super::{HOME, ORIGIN, USERNAME, multistatus, row};

pub(super) const UID: &str = "Abcdefghijklmnopqrstuvwxyz0123456789_-ABCDE";
pub(super) const WIRE_CALENDAR: &str = concat!(
    "BEGIN:VCALENDAR\r\nVERSION:2.0\rBEGIN:VTODO\n",
    "UID:Abcdefghijklmnopqrstuvwxyz0123456789_-ABCDE\r\n",
    "SUMMARY:Caf&#233; &amp; &lt;fixture&gt;\r\n",
    "<![CDATA[DESCRIPTION:fictional <route> & destination]]>&#x21;\r\n",
    "END:VTODO\r\nEND:VCALENDAR\r\n"
);
pub(super) const CALENDAR: &str = concat!(
    "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VTODO\n",
    "UID:Abcdefghijklmnopqrstuvwxyz0123456789_-ABCDE\n",
    "SUMMARY:Café & <fixture>\nDESCRIPTION:fictional <route> & destination!\n",
    "END:VTODO\nEND:VCALENDAR\n"
);

pub(super) fn target() -> ManagedTask<'static> {
    ManagedTask {
        name: TASK,
        uid: UID,
    }
}

fn member(href: &str, etag: &str, properties: &str) -> String {
    row(
        href,
        &format!("<d:getetag>{etag}</d:getetag>{properties}"),
        "",
    )
}

fn calendar_data(calendar: &str) -> String {
    format!("<c:calendar-data>{calendar}</c:calendar-data>")
}

fn task_row(name: &str, etag: &str, extra: &str) -> String {
    member(&format!("{}{name}", collection_path()), etag, extra)
}

pub(super) fn task_reports() -> [String; 2] {
    let metadata = task_row("caf%c3%a9.ics", TASK_ETAG, "");
    let task = member(
        &format!("{ORIGIN}{}caf%C3%A9.ics", collection_path()),
        " &quot;task-4&quot; ",
        &calendar_data(WIRE_CALENDAR),
    );
    [multistatus(&[&metadata]), multistatus(&[&task])]
}

fn evaluate<T>(
    reports: [&[u8]; 2],
    parse: impl FnOnce(&str, &str, &str) -> Option<(String, T)>,
) -> Result<T, InvalidMembership> {
    let [membership, matches] = reports;
    evaluate_task_report(
        ORIGIN,
        USERNAME,
        COLLECTION,
        target(),
        membership,
        matches,
        parse,
    )
}

fn assert_refused(case: &str, report: usize, replacement: &[u8]) {
    let complete = task_reports();
    let mut reports = complete.each_ref().map(String::as_bytes);
    reports[report] = replacement;
    let result = evaluate::<()>(reports, |_, _, _| {
        panic!("{case} reached the parser without verified evidence")
    });
    let Err(error) = result else {
        panic!("{case} must fail the report");
    };
    for diagnostic in [format!("{error}"), format!("{error:?}")] {
        for secret in [
            ORIGIN,
            USERNAME,
            COLLECTION,
            TASK,
            TASK_ETAG,
            UID,
            "fictional <route>",
            "foreign-task.ics",
        ] {
            assert!(
                !diagnostic.contains(secret),
                "diagnostic disclosed task fixture evidence"
            );
        }
    }
}

#[test]
fn matches_exact_member_and_revision_without_parsing_substring_or_duplicate_uid_matches() {
    let [membership, matches] = task_reports();
    let unrelated_membership = task_row("membership-only.ics", "\"another-1\"", "");
    let membership = membership.replace(
        "</d:multistatus>",
        &format!("{unrelated_membership}</d:multistatus>"),
    );
    let substring = WIRE_CALENDAR.replace(UID, &format!("x{UID}y"));
    let duplicate = WIRE_CALENDAR.replace("&lt;fixture&gt;", "unrelated duplicate UID");
    let first = task_row(
        "substring.ics",
        "\"substring-1\"",
        &calendar_data(&substring),
    );
    let second = task_row(
        "duplicate.ics",
        "\"duplicate-7\"",
        &calendar_data(&duplicate),
    );
    let matches = matches
        .replacen("<d:response>", &format!("{first}<d:response>"), 1)
        .replace("</d:multistatus>", &format!("{second}</d:multistatus>"));

    let mut calls = 0;
    let result = evaluate(
        [membership.as_bytes(), matches.as_bytes()],
        |name, etag, body| {
            calls += 1;
            assert_eq!((name, etag, body), (TASK, TASK_ETAG, CALENDAR));
            Some((UID.to_owned(), 29))
        },
    );
    assert_eq!(calls, 1);
    assert!(matches!(result, Ok(29)));
}

#[test]
fn an_exact_uid_at_another_address_cannot_substitute_for_the_target() {
    let [membership, matches] = task_reports();
    let alias = multistatus(&[&task_row(
        "foreign-task.ics",
        TASK_ETAG,
        &calendar_data(WIRE_CALENDAR),
    )]);
    for (report, xml) in [
        (0, multistatus(&[])),
        (0, membership.replace("caf%c3%a9.ics", "foreign-task.ics")),
        (1, multistatus(&[])),
        (1, alias),
        (
            1,
            matches.replace("&quot;task-4&quot;", "&quot;task-3&quot;"),
        ),
    ] {
        assert_refused("absent or stale target", report, xml.as_bytes());
    }
}

#[test]
fn parser_uid_must_match_exactly_and_an_uncertain_parser_returns_no_value() {
    let reports = task_reports();
    for value in [
        None,
        Some(UID.to_ascii_lowercase()),
        Some(format!("x{UID}")),
        Some(format!("{UID}x")),
        Some(UID[1..].to_owned()),
    ] {
        let mut calls = 0;
        let result = evaluate(
            reports.each_ref().map(String::as_bytes),
            |name, etag, body| {
                calls += 1;
                assert_eq!((name, etag, body), (TASK, TASK_ETAG, CALENDAR));
                value.map(|uid| (uid, 29))
            },
        );
        assert_eq!(calls, 1);
        assert!(result.is_err_and(|error| {
            [error.to_string(), format!("{error:?}")]
                .iter()
                .all(|diagnostic| {
                    [UID, TASK, TASK_ETAG, "fictional <route>"]
                        .iter()
                        .all(|secret| !diagnostic.contains(*secret))
                })
        }));
    }
}

#[test]
fn lets_the_trusted_parser_reject_appointment_replacement_at_the_same_revision() {
    let [membership, matches] = task_reports();
    let matches = matches.replace("VTODO", "VEVENT");
    let result = evaluate(
        [membership.as_bytes(), matches.as_bytes()],
        |name, etag, body| {
            assert_eq!((name, etag), (TASK, TASK_ETAG));
            let safe_task = body.lines().any(|line| line == "BEGIN:VTODO")
                && !body.lines().any(|line| line == "BEGIN:VEVENT");
            safe_task.then(|| (UID.to_owned(), 29))
        },
    );
    assert!(result.is_err());
}

#[test]
fn invalid_target_name_or_uid_is_refused_before_parsing() {
    let [membership, matches] = task_reports();
    let short_uid = &UID[..42];
    let long_uid = format!("{UID}A");
    let wrong_alphabet = UID.replace('_', "+");
    let non_ascii = UID.replace('_', "é");
    for (name, uid) in [
        ("caf%c3%a9.ics", UID),
        ("../task.ics", UID),
        ("dir%2Ftask.ics", UID),
        ("task.ics?fixture", UID),
        (TASK, short_uid),
        (TASK, &long_uid),
        (TASK, &wrong_alphabet),
        (TASK, &non_ascii),
    ] {
        let result = evaluate_task_report::<()>(
            ORIGIN,
            USERNAME,
            COLLECTION,
            ManagedTask { name, uid },
            membership.as_bytes(),
            matches.as_bytes(),
            |_, _, _| panic!("invalid managed target called the parser"),
        );
        assert!(result.is_err());
    }
}

#[test]
fn refuses_ambiguous_metadata_and_untrusted_hrefs_before_disclosure() {
    let [membership, matches] = task_reports();
    for (index, xml) in [membership, matches].iter().enumerate() {
        let duplicate = if index == 0 {
            task_row(TASK, TASK_ETAG, "")
        } else {
            task_row(TASK, TASK_ETAG, &calendar_data(WIRE_CALENDAR))
        };
        for (case, changed) in [
            (
                "duplicate canonical member",
                xml.replace("</d:multistatus>", &format!("{duplicate}</d:multistatus>")),
            ),
            (
                "failed property status",
                xml.replace("200 OK", "403 Forbidden"),
            ),
            (
                "weak entity tag",
                xml.replace("\"task-4\"", "W/\"task-4\"")
                    .replace("&quot;task-4&quot;", "W/&quot;task-4&quot;"),
            ),
            ("invalid entity tag", xml.replace("task-4", "task 4")),
            (
                "sibling collection",
                xml.replace(COLLECTION, "foreign-collection"),
            ),
            (
                "nested member",
                xml.replace(&collection_path(), &format!("{}nested/", collection_path())),
            ),
            (
                "foreign mailbox",
                xml.replace(HOME, "/SOGo/dav/someone%40example.invalid/Calendar/"),
            ),
            (
                "document type",
                xml.replacen(
                    "<d:multistatus",
                    "<!DOCTYPE d:multistatus><d:multistatus",
                    1,
                ),
            ),
        ] {
            assert_refused(case, index, changed.as_bytes());
        }
    }
    let external = task_reports()[1].replace(ORIGIN, "https://external.invalid:9443");
    assert_refused("external origin", 1, external.as_bytes());
}

#[test]
fn extra_matches_need_valid_calendar_data_and_membership_must_never_contain_bodies() {
    let [membership, matches] = task_reports();
    let valid_data = calendar_data(WIRE_CALENDAR);
    let with_body = membership.replace("</d:getetag>", &format!("</d:getetag>{valid_data}"));
    assert_refused("body in membership", 0, with_body.as_bytes());

    for (case, properties) in [
        ("missing calendar data", String::new()),
        ("ambiguous calendar data", valid_data.repeat(2)),
        ("blank calendar data", calendar_data(" &#x20; ")),
        ("nested calendar data", calendar_data("<c:comp/>")),
        ("invalid XML character", calendar_data("&#x0;")),
    ] {
        let target = matches.replace(&valid_data, &properties);
        assert_refused(case, 1, target.as_bytes());
        let extra = task_row("foreign-task.ics", "\"other-1\"", &properties);
        let extra_match = matches.replace("</d:multistatus>", &format!("{extra}</d:multistatus>"));
        assert_refused(case, 1, extra_match.as_bytes());
    }
}

#[test]
fn caps_each_report_at_512_rows_including_unrelated_members() {
    let reports = task_reports();
    for (index, report) in reports.iter().enumerate() {
        let properties = if index == 0 {
            String::new()
        } else {
            calendar_data(WIRE_CALENDAR)
        };
        let unrelated: String = (1..512)
            .map(|id| task_row(&format!("extra-{id}.ics"), "\"fixture-1\"", &properties))
            .collect();
        let at_limit = report.replace("</d:multistatus>", &format!("{unrelated}</d:multistatus>"));
        let mut bounded = reports.each_ref().map(String::as_bytes);
        bounded[index] = at_limit.as_bytes();
        let result = evaluate(bounded, |name, etag, body| {
            assert_eq!((name, etag, body), (TASK, TASK_ETAG, CALENDAR));
            Some((UID.to_owned(), ()))
        });
        assert!(matches!(result, Ok(())));
        let extra = task_row("one-too-many.ics", "\"fixture-1\"", &properties);
        let too_many = at_limit.replace("</d:multistatus>", &format!("{extra}</d:multistatus>"));
        assert_refused("row count exceeds limit", index, too_many.as_bytes());
    }
}

#[test]
fn caps_each_raw_xml_report_and_each_decoded_calendar_data_in_bytes() {
    const REPORT_LIMIT: usize = 4 * 1024 * 1024;
    const BODY_LIMIT: usize = 128 * 1024;
    let reports = task_reports();
    for (index, report) in reports.iter().enumerate() {
        let remaining = REPORT_LIMIT - report.len();
        let at_limit = format!(
            "{report}{}{}",
            "\r\n".repeat(remaining / 2),
            " ".repeat(remaining % 2)
        );
        let mut bounded = reports.each_ref().map(String::as_bytes);
        bounded[index] = at_limit.as_bytes();
        let result = evaluate(bounded, |name, etag, body| {
            assert_eq!((name, etag, body), (TASK, TASK_ETAG, CALENDAR));
            Some((UID.to_owned(), ()))
        });
        assert!(matches!(result, Ok(())));
        assert_refused(
            "XML wire bytes exceed limit",
            index,
            format!("{at_limit}\n").as_bytes(),
        );
    }

    let room = BODY_LIMIT - CALENDAR.len() - 1;
    let unicode = "é".repeat(room / 2);
    let tail = "x".repeat(room % 2);
    let decoded = CALENDAR.replace("SUMMARY:", &format!("SUMMARY:{unicode}&{tail}"));
    let wire_summary = format!("SUMMARY:{unicode}&amp;{tail}");
    let wire = WIRE_CALENDAR.replace("SUMMARY:", &wire_summary);
    let at_limit = multistatus(&[&task_row(TASK, TASK_ETAG, &calendar_data(&wire))]);
    let result = evaluate(
        [reports[0].as_bytes(), at_limit.as_bytes()],
        |name, etag, body| {
            assert_eq!((name, etag, body.len()), (TASK, TASK_ETAG, BODY_LIMIT));
            assert_eq!(body, decoded);
            Some((UID.to_owned(), ()))
        },
    );
    assert!(matches!(result, Ok(())));
    let oversized = calendar_data(&wire.replace(&wire_summary, &format!("{wire_summary}x")));
    let target = multistatus(&[&task_row(TASK, TASK_ETAG, &oversized)]);
    assert_refused(
        "target decoded calendar data exceeds limit",
        1,
        target.as_bytes(),
    );
    let extra = task_row("foreign-task.ics", "\"fixture-1\"", &oversized);
    let extra_match = reports[1].replace("</d:multistatus>", &format!("{extra}</d:multistatus>"));
    assert_refused(
        "unrelated decoded calendar data exceeds limit",
        1,
        extra_match.as_bytes(),
    );
}
