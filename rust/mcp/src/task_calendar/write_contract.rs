// SPDX-License-Identifier: AGPL-3.0-only

use super::{
    CategoryAccess, TaskChange, TaskStatus, create_task, edit_task, parse_managed_task,
    preserved_task_fields, writable_task,
};

const UID: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const OTHER_UID: &str = "BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const NOW: i64 = 1_800_000_000;
const TITLE: &str = "Réviser, plan; lot\\A 🧭";
const PROGRESS: &str = "Relu, début; lot\\A 🧭";
const DESCRIPTION: &str = r"DESCRIPTION:Note\, à garder\; dossier\\B";
const PROGRESS_LINE: &str = r"X-PONSONBY-PROGRESS;VALUE=TEXT:Relu\, début\; lot\\A 🧭";
const ALL_DAY: &str = "DUE;VALUE=DATE:20270411";
const LOCAL_DUE: &str = "DUE;TZID=Fictional/Workshop:20270411T093000";
const ZONE: &str = "BEGIN:VTIMEZONE\r\n\
    TZID:Fictional/Workshop\r\n\
    X-LIC-LOCATION:Fictional/Workshop\r\n\
    BEGIN:STANDARD\r\n\
    DTSTART:19700101T000000\r\n\
    TZOFFSETFROM:+0545\r\n\
    TZOFFSETTO:+0545\r\n\
    TZNAME:Workshop Time\r\n\
    END:STANDARD\r\n\
    END:VTIMEZONE\r\n";

fn managed_task(due: &str, zone: &str) -> String {
    let start = if due == ALL_DAY {
        "DTSTART;VALUE=DATE:20270409\r\n"
    } else {
        ""
    };
    format!(
        "BEGIN:VCALENDAR\r\n\
        VERSION:2.0\r\n\
        PRODID:-//Example//Task Fixture//EN\r\n\
        {zone}BEGIN:VTODO\r\n\
        UID:{UID}\r\n\
        CLASS:PRIVATE\r\n\
        X-PONSONBY-TASK:1\r\n\
        SUMMARY:Réviser\\, plan\\; lot\\\\A 🧭\r\n\
        {DESCRIPTION}\r\n\
        {due}\r\n\
        {start}CREATED:20270101T110000Z\r\n\
        DTSTAMP:20270101T120000Z\r\n\
        LAST-MODIFIED:20270101T120000Z\r\n\
        SEQUENCE:1\r\n\
        STATUS:NEEDS-ACTION\r\n\
        PRIORITY:3\r\n\
        {PROGRESS_LINE}\r\n\
        CATEGORIES:Pièces,Atelier\r\n\
        END:VTODO\r\n\
        END:VCALENDAR\r\n"
    )
}

fn unfolded_lines(calendar: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for line in calendar.lines() {
        if let Some(continuation) = line.strip_prefix(' ').or_else(|| line.strip_prefix('\t')) {
            lines
                .last_mut()
                .expect("content line before its continuation")
                .push_str(continuation);
        } else {
            lines.push(line.to_owned());
        }
    }
    lines
}

fn assert_content_lines(calendar: &str, expected_lines: &[&str]) {
    let lines = unfolded_lines(calendar);
    for expected in expected_lines {
        assert!(
            lines.iter().any(|line| line == expected),
            "missing native content line {expected}"
        );
    }
}

#[test]
fn create_renders_private_managed_tasks_with_the_requested_due_kind() {
    let cases: [(Option<&str>, &[&str]); 3] = [
        (None, &[]),
        (Some("2028-02-29"), &["DUE;VALUE=DATE:20280229"]),
        (
            Some("2027-04-11T09:30:00Z"),
            &[
                "DUE:20270411T093000Z",
                "DUE;VALUE=DATE-TIME:20270411T093000Z",
            ],
        ),
    ];
    for (due, expected_due_lines) in cases {
        let calendar = create_task(UID, TITLE, due, &[], NOW).expect("valid task");
        assert_content_lines(
            &calendar,
            &[
                "BEGIN:VCALENDAR",
                "VERSION:2.0",
                "BEGIN:VTODO",
                &format!("UID:{UID}"),
                "CLASS:PRIVATE",
                "X-PONSONBY-TASK:1",
            ],
        );
        assert!(writable_task(&calendar, UID, CategoryAccess::Granted));

        let lines = unfolded_lines(&calendar);
        let due_lines: Vec<&str> = lines
            .iter()
            .map(String::as_str)
            .filter(|line| line.starts_with("DUE:") || line.starts_with("DUE;"))
            .collect();
        match due_lines.as_slice() {
            [] => assert!(expected_due_lines.is_empty(), "missing DUE for {due:?}"),
            [line] => assert!(
                expected_due_lines.contains(line),
                "wrong native DUE for {due:?}: {line}"
            ),
            _ => panic!("duplicate DUE for {due:?}"),
        }

        let (uid, fields) =
            parse_managed_task(&calendar, CategoryAccess::Granted).expect("reopen created task");
        assert_eq!(uid, UID);
        assert_eq!(fields.title, TITLE);
        assert_eq!(fields.due.as_deref(), due);
        assert!(fields.due_time_zone.is_none());
        assert_eq!(fields.status, TaskStatus::Open);
        assert!(fields.progress.is_none());
        assert!(fields.categories.is_empty());
    }
}

#[test]
fn rendering_keeps_valid_text_and_category_limits_at_utf16_boundaries() {
    let title = format!("{}é,;\\ A", "🧭".repeat(125));
    let labels: Vec<String> = (0..16)
        .map(|index| format!("{index:02}{}", "é".repeat(62)))
        .collect();
    let calendar = create_task(UID, &title, None, &labels, NOW).expect("valid boundary values");
    let (_, mut fields) =
        parse_managed_task(&calendar, CategoryAccess::Granted).expect("reopen large task");
    assert_eq!(fields.title, title);
    fields.categories.sort_unstable();
    assert_eq!(fields.categories, labels);

    let progress = format!("{}é,;\\ B", "🧭".repeat(125));
    let change = TaskChange::Progress(progress.clone());
    let edited = edit_task(&calendar, UID, &change, CategoryAccess::Granted, NOW)
        .expect("valid boundary progress");
    let (_, reopened) =
        parse_managed_task(&edited, CategoryAccess::Granted).expect("reopen large progress");
    assert_eq!(reopened.progress.as_deref(), Some(progress.as_str()));
}

#[test]
fn progress_edit_keeps_hidden_labels_and_other_native_fields() {
    let before = managed_task(ALL_DAY, "");
    let (_, original) =
        parse_managed_task(&before, CategoryAccess::Hidden).expect("read existing task");
    assert_eq!(original.title, TITLE);
    assert_eq!(original.progress.as_deref(), Some(PROGRESS));
    assert!(original.categories.is_empty());
    assert!(writable_task(&before, UID, CategoryAccess::Hidden));

    let change = TaskChange::Progress("Prêt, suite; dossier\\C 🧭".to_owned());
    let after = edit_task(&before, UID, &change, CategoryAccess::Hidden, NOW)
        .expect("progress edit without category access");
    assert_content_lines(
        &after,
        &[
            DESCRIPTION,
            ALL_DAY,
            "DTSTART;VALUE=DATE:20270409",
            "PRIORITY:3",
            "STATUS:NEEDS-ACTION",
            r"X-PONSONBY-PROGRESS;VALUE=TEXT:Prêt\, suite\; dossier\\C 🧭",
        ],
    );
    let (uid, hidden) =
        parse_managed_task(&after, CategoryAccess::Hidden).expect("reopen with older grant");
    assert_eq!(uid, UID);
    assert_eq!(hidden.title, TITLE);
    assert_eq!(hidden.due.as_deref(), Some("2027-04-11"));
    assert_eq!(hidden.status, TaskStatus::Open);
    assert_eq!(
        hidden.progress.as_deref(),
        Some("Prêt, suite; dossier\\C 🧭")
    );
    assert!(hidden.categories.is_empty());
    let (_, mut granted) =
        parse_managed_task(&after, CategoryAccess::Granted).expect("reopen with category access");
    granted.categories.sort_unstable();
    assert_eq!(granted.categories, ["Atelier", "Pièces"]);
    assert!(preserved_task_fields(&before, &after, &change));
}

#[test]
fn category_edits_require_access_and_can_replace_or_clear_labels() {
    let before = managed_task(ALL_DAY, "");
    let replace = TaskChange::Categories(vec!["Réunions".to_owned(), "À relire".to_owned()]);
    let clear = TaskChange::Categories(vec![]);
    assert!(edit_task(&before, UID, &replace, CategoryAccess::Hidden, NOW).is_none());
    assert!(edit_task(&before, UID, &clear, CategoryAccess::Hidden, NOW).is_none());

    let replaced = edit_task(&before, UID, &replace, CategoryAccess::Granted, NOW)
        .expect("replace labels under current access");
    let (_, mut fields) =
        parse_managed_task(&replaced, CategoryAccess::Granted).expect("reopen replacement labels");
    fields.categories.sort_unstable();
    assert_eq!(fields.categories, ["Réunions", "À relire"]);
    assert_eq!(fields.progress.as_deref(), Some(PROGRESS));
    assert!(preserved_task_fields(&before, &replaced, &replace));

    let cleared = edit_task(&replaced, UID, &clear, CategoryAccess::Granted, NOW)
        .expect("clear labels under current access");
    let (_, fields) =
        parse_managed_task(&cleared, CategoryAccess::Granted).expect("reopen uncategorized task");
    assert!(fields.categories.is_empty());
    assert_eq!(fields.progress.as_deref(), Some(PROGRESS));
    assert_content_lines(&cleared, &[DESCRIPTION, ALL_DAY, "PRIORITY:3"]);
    assert!(preserved_task_fields(&replaced, &cleared, &clear));
}

#[test]
fn logical_completion_keeps_the_native_record_and_its_fields() {
    let before = managed_task(ALL_DAY, "");
    let change = TaskChange::Complete;
    let after = edit_task(&before, UID, &change, CategoryAccess::Hidden, NOW)
        .expect("complete an open managed task");
    assert_content_lines(
        &after,
        &["STATUS:COMPLETED", DESCRIPTION, ALL_DAY, "PRIORITY:3"],
    );
    let (uid, mut fields) =
        parse_managed_task(&after, CategoryAccess::Granted).expect("reopen completed record");
    assert_eq!(uid, UID);
    assert_eq!(fields.title, TITLE);
    assert_eq!(fields.status, TaskStatus::Completed);
    assert_eq!(fields.progress.as_deref(), Some(PROGRESS));
    fields.categories.sort_unstable();
    assert_eq!(fields.categories, ["Atelier", "Pièces"]);
    assert!(preserved_task_fields(&before, &after, &change));

    let cancelled = before.replace("STATUS:NEEDS-ACTION", "STATUS:CANCELLED");
    let (_, fields) =
        parse_managed_task(&cancelled, CategoryAccess::Granted).expect("read cancelled record");
    assert_eq!(fields.status, TaskStatus::Cancelled);
    for closed in [&after, &cancelled] {
        assert!(writable_task(closed, UID, CategoryAccess::Granted));
        assert!(edit_task(closed, UID, &change, CategoryAccess::Granted, NOW).is_none());
    }
}

#[test]
fn write_requires_the_exact_expected_native_identity() {
    let calendar = managed_task(ALL_DAY, "");
    assert!(writable_task(&calendar, UID, CategoryAccess::Granted));
    assert!(!writable_task(
        &calendar,
        OTHER_UID,
        CategoryAccess::Granted
    ));
    assert!(
        edit_task(
            &calendar,
            OTHER_UID,
            &TaskChange::Complete,
            CategoryAccess::Granted,
            NOW,
        )
        .is_none()
    );

    let invalid_uid = format!("/{}", &UID[1..]);
    let malformed = calendar.replace(UID, &invalid_uid);
    assert!(!writable_task(
        &malformed,
        &invalid_uid,
        CategoryAccess::Granted
    ));
    assert!(
        edit_task(
            &malformed,
            &invalid_uid,
            &TaskChange::Complete,
            CategoryAccess::Granted,
            NOW,
        )
        .is_none()
    );
}

#[test]
fn unsafe_or_ambiguous_calendar_members_are_ineligible_for_edits() {
    let baseline = managed_task(ALL_DAY, "");
    assert!(writable_task(&baseline, UID, CategoryAccess::Granted));
    let (_, first_task) = baseline
        .split_once("BEGIN:VTODO\r\n")
        .expect("fixture task start");
    let (task_body, _) = first_task
        .split_once("END:VCALENDAR")
        .expect("fixture calendar end");
    let extra_task = format!("BEGIN:VTODO\r\n{task_body}END:VCALENDAR");
    let cases = [
        ("public class", "CLASS:PRIVATE", "CLASS:PUBLIC"),
        ("no managed marker", "X-PONSONBY-TASK:1\r\n", ""),
        ("wrong calendar version", "VERSION:2.0", "VERSION:1.0"),
        ("duplicate field", "PRIORITY:3", "PRIORITY:3\r\nPRIORITY:7"),
        (
            "unsupported parameter",
            ALL_DAY,
            "DUE;VALUE=DATE;X-FICTIONAL=VALUE:20270411",
        ),
        (
            "unknown field",
            "END:VTODO",
            "X-FICTIONAL:unknown\r\nEND:VTODO",
        ),
        (
            "scheduled task",
            "END:VTODO",
            "ATTENDEE:mailto:attendee@example.invalid\r\nEND:VTODO",
        ),
        (
            "recurring task",
            "END:VTODO",
            "RRULE:FREQ=DAILY;COUNT=2\r\nEND:VTODO",
        ),
        (
            "nested alarm",
            "END:VTODO",
            "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\n\
             DESCRIPTION:Workshop reminder\r\nEND:VALARM\r\nEND:VTODO",
        ),
        (
            "additional event",
            "END:VCALENDAR",
            "BEGIN:VEVENT\r\nUID:workshop-event\r\nDTSTAMP:20270101T120000Z\r\n\
             DTSTART:20270411T093000Z\r\nEND:VEVENT\r\nEND:VCALENDAR",
        ),
        ("duplicate task", "END:VCALENDAR", &extra_task),
    ];
    for (case, old, new) in cases {
        assert!(baseline.contains(old), "fixture for {case}");
        let calendar = baseline.replace(old, new);
        assert!(
            !writable_task(&calendar, UID, CategoryAccess::Granted),
            "{case}"
        );
        assert!(
            edit_task(
                &calendar,
                UID,
                &TaskChange::Complete,
                CategoryAccess::Granted,
                NOW
            )
            .is_none(),
            "{case}"
        );
    }
}

#[test]
fn fixed_offset_due_and_zone_survive_an_edit_and_reopen() {
    let before = managed_task(LOCAL_DUE, ZONE);
    let change = TaskChange::Progress("Prêt".to_owned());
    let after = edit_task(&before, UID, &change, CategoryAccess::Granted, NOW)
        .expect("edit task with an exact fixed-offset zone");

    assert_content_lines(
        &after,
        &[
            LOCAL_DUE,
            "BEGIN:VTIMEZONE",
            "TZID:Fictional/Workshop",
            "X-LIC-LOCATION:Fictional/Workshop",
            "BEGIN:STANDARD",
            "DTSTART:19700101T000000",
            "TZOFFSETFROM:+0545",
            "TZOFFSETTO:+0545",
            "TZNAME:Workshop Time",
        ],
    );
    let (_, fields) =
        parse_managed_task(&after, CategoryAccess::Granted).expect("reopen the zoned task");
    assert_eq!(fields.due.as_deref(), Some("2027-04-11T09:30:00"));
    assert_eq!(fields.due_time_zone.as_deref(), Some("Fictional/Workshop"));
    assert_eq!(fields.progress.as_deref(), Some("Prêt"));
    assert!(preserved_task_fields(&before, &after, &change));

    let changed_offset = after.replace("+0545", "+0530");
    assert!(writable_task(&changed_offset, UID, CategoryAccess::Granted));
    assert!(!preserved_task_fields(&before, &changed_offset, &change));
}

#[test]
fn fixed_offset_writes_refuse_mismatched_dynamic_and_invalid_zones() {
    let baseline = managed_task(LOCAL_DUE, ZONE);
    assert!(writable_task(&baseline, UID, CategoryAccess::Granted));
    let cases = [
        ("no matching zone", ZONE, ""),
        (
            "different zone identifier",
            LOCAL_DUE,
            "DUE;TZID=Fictional/Other:20270411T093000",
        ),
        ("daylight rule", "STANDARD", "DAYLIGHT"),
        ("offset transition", "TZOFFSETTO:+0545", "TZOFFSETTO:+0600"),
        ("negative zero", "+0545", "-0000"),
        ("invalid minute", "+0545", "+0560"),
        (
            "nonlocal standard start",
            "19700101T000000",
            "19700101T000000Z",
        ),
    ];
    for (case, old, new) in cases {
        assert!(baseline.contains(old), "fixture for {case}");
        let calendar = baseline.replace(old, new);
        assert!(
            !writable_task(&calendar, UID, CategoryAccess::Granted),
            "{case}"
        );
        assert!(
            edit_task(
                &calendar,
                UID,
                &TaskChange::Complete,
                CategoryAccess::Granted,
                NOW
            )
            .is_none(),
            "{case}"
        );
    }
}

#[test]
fn provider_readback_checks_untouched_native_data_even_when_it_is_not_projected() {
    let before = managed_task(ALL_DAY, "");
    let change = TaskChange::Progress("Confirmé".to_owned());
    let accepted = before
        .replace(PROGRESS_LINE, "X-PONSONBY-PROGRESS;VALUE=TEXT:Confirmé")
        .replace("20270101T120000Z", "20270115T080001Z")
        .replace("SEQUENCE:1", "SEQUENCE:2");
    assert!(writable_task(&accepted, UID, CategoryAccess::Hidden));
    assert!(preserved_task_fields(&before, &accepted, &change));

    for (old, new) in [
        (DESCRIPTION, "DESCRIPTION:Rewritten native note"),
        (ALL_DAY, "DUE;VALUE=DATE:20270412"),
        ("DTSTART;VALUE=DATE:20270409", "DTSTART;VALUE=DATE:20270410"),
        ("PRIORITY:3", "PRIORITY:7"),
        ("STATUS:NEEDS-ACTION", "STATUS:CANCELLED"),
        ("CATEGORIES:Pièces,Atelier", "CATEGORIES:Pièces,Archives"),
    ] {
        assert!(accepted.contains(old), "readback fixture for {old}");
        let changed = accepted.replace(old, new);
        assert!(
            writable_task(&changed, UID, CategoryAccess::Hidden),
            "provider change leaves the task structurally valid: {old}"
        );
        assert!(
            !preserved_task_fields(&before, &changed, &change),
            "provider changed {old}"
        );
    }
}
