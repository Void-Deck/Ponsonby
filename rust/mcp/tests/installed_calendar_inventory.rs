// SPDX-License-Identifier: AGPL-3.0-only

use ponsonby_mcp::caldav::{evaluate_event_report, evaluate_inventory};
use ponsonby_mcp::calendar_membership::Component;

const ORIGIN: &str = "https://mail.fixture.invalid";
const MAILBOX: &str = "fixture-owner@example.invalid";
const COLLECTION: &str = "confirmed-combined";
const PRINCIPAL: &str = "/SOGo/dav/fixture-owner%40example.invalid/";
const HOME: &str = "/SOGo/dav/fixture-owner%40example.invalid/Calendar/";
const PARENT: &str = "/SOGo/dav/fixture-owner%40example.invalid/Calendar/confirmed-combined/";
const APPOINTMENT: &str = "appointment.ics";
const TASK: &str = "todo.ics";
const APPOINTMENT_ETAG: &str = "\"appointment-1\"";
const TASK_ETAG: &str = "\"todo-1\"";
const EVENT: &str = "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VEVENT\nUID:fictional-appointment\nEND:VEVENT\nEND:VCALENDAR\n";
const TASK_CONTENT: &str = "<c:calendar-data>BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VTODO\nUID:fictional-task\nEND:VTODO\nEND:VCALENDAR\n</c:calendar-data>";
const AUTHENTICATED_PROTOCOL: &str = "<d:ace><d:principal><d:authenticated/></d:principal><d:grant>\
    <d:privilege><d:read/></d:privilege><d:privilege><d:read-current-user-privilege-set/></d:privilege>\
    </d:grant></d:ace>";

fn multistatus(rows: &[&str]) -> String {
    format!(
        "<d:multistatus xmlns:d='DAV:' xmlns:c='urn:ietf:params:xml:ns:caldav' \
         xmlns:i='urn:inverse:params:xml:ns:inverse-dav' xmlns:cs='http://calendarserver.org/ns/' \
         xmlns:x='urn:fictional:extra'>{}</d:multistatus>",
        rows.join("")
    )
}

fn row(href: &str, properties: &str) -> String {
    format!(
        "<d:response><d:href>{href}</d:href><d:propstat><d:prop>{properties}</d:prop>\
         <d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
    )
}

fn stock_parent(href: &str, additional: &str) -> String {
    let read = "<d:privilege><d:read/></d:privilege>";
    row(
        href,
        &format!(
            "<d:current-user-principal><d:href>{PRINCIPAL}</d:href></d:current-user-principal>\
             <d:principal-URL><d:href>{PRINCIPAL}</d:href></d:principal-URL>\
             <c:calendar-home-set><d:href>{HOME}</d:href></c:calendar-home-set>\
             <d:resourcetype><d:collection/><c:calendar/></d:resourcetype>\
             <d:owner><d:href>{PRINCIPAL}</d:href></d:owner>\
             <d:current-user-privilege-set>{read}</d:current-user-privilege-set>\
             <d:acl><d:ace><d:principal><d:href>{PRINCIPAL}</d:href></d:principal>\
             <d:grant>{read}</d:grant></d:ace>{AUTHENTICATED_PROTOCOL}</d:acl>\
             <d:displayname>Fictional confirmed calendar</d:displayname>\
             <d:resource-id>urn:fixture:calendar:confirmed-combined</d:resource-id>\
             <c:supported-calendar-component-set><c:comp name='VEVENT'/><c:comp name='VTODO'/>\
             </c:supported-calendar-component-set>\
             <c:schedule-calendar-transp><c:transparent/></c:schedule-calendar-transp>\
             <i:calendar-show-alarms>true</i:calendar-show-alarms>\
             <i:notify-on-personal-modifications>false</i:notify-on-personal-modifications>\
             <i:notify-on-external-modifications>false</i:notify-on-external-modifications>\
             <i:notify-user-on-personal-modifications>false</i:notify-user-on-personal-modifications>\
             {additional}"
        ),
    )
}

fn member(name: &str, etag: &str, additional: &str) -> String {
    row(
        &format!("{PARENT}{name}"),
        &format!("<d:getetag>{etag}</d:getetag>{additional}"),
    )
}

fn appointment_report(name: &str, etag: &str) -> String {
    multistatus(&[&member(
        name,
        etag,
        &format!("<c:calendar-data>{EVENT}</c:calendar-data>"),
    )])
}

#[test]
fn stock_collection_metadata_preserves_only_exact_combined_membership() {
    let appointment = member(APPOINTMENT, APPOINTMENT_ETAG, "");
    let task = member(TASK, TASK_ETAG, "");
    let metadata = multistatus(&[&appointment]);
    let tasks = multistatus(&[&task]);
    let parent = stock_parent(PARENT, "");
    let inventory = multistatus(&[&task, &parent, &appointment]);
    let snapshot = evaluate_inventory(
        ORIGIN,
        MAILBOX,
        COLLECTION,
        metadata.as_bytes(),
        tasks.as_bytes(),
        inventory.as_bytes(),
    )
    .expect("stock parent metadata must permit independent membership reconciliation");
    assert_eq!(
        snapshot.component(APPOINTMENT, APPOINTMENT_ETAG),
        Some(Component::Appointment)
    );
    assert_eq!(snapshot.component(TASK, TASK_ETAG), Some(Component::Task));
    assert_eq!(snapshot.component(APPOINTMENT, TASK_ETAG), None);
    assert_eq!(snapshot.component(PARENT, APPOINTMENT_ETAG), None);

    let report = appointment_report(APPOINTMENT, APPOINTMENT_ETAG);
    let events = evaluate_event_report(
        ORIGIN,
        MAILBOX,
        COLLECTION,
        report.as_bytes(),
        tasks.as_bytes(),
        inventory.as_bytes(),
        |name, etag, content| {
            assert_eq!(
                (name, etag, content),
                (APPOINTMENT, APPOINTMENT_ETAG, EVENT)
            );
            Some(name.len())
        },
    )
    .expect("only the reconciled appointment reaches the parser");
    assert_eq!(events, [APPOINTMENT.len()]);
}

fn assert_refused(case: &str, name: &str, etag: &str, tasks: &str, rows: &[&str]) {
    let inventory = multistatus(rows);
    let metadata = multistatus(&[&member(name, etag, "")]);
    assert!(
        evaluate_inventory(
            ORIGIN,
            MAILBOX,
            COLLECTION,
            metadata.as_bytes(),
            tasks.as_bytes(),
            inventory.as_bytes(),
        )
        .is_err(),
        "{case} must withhold membership"
    );

    let report = appointment_report(name, etag);
    let result = evaluate_event_report(
        ORIGIN,
        MAILBOX,
        COLLECTION,
        report.as_bytes(),
        tasks.as_bytes(),
        inventory.as_bytes(),
        |_, _, _| -> Option<()> { panic!("{case} must not reach the content parser") },
    );
    assert!(result.is_err(), "{case} must withhold appointment data");
}

#[test]
fn stock_parent_metadata_cannot_substitute_for_the_one_exact_parent() {
    let appointment = member(APPOINTMENT, APPOINTMENT_ETAG, "");
    let task = member(TASK, TASK_ETAG, "");
    let tasks = multistatus(&[&task]);
    let parent = stock_parent(PARENT, "");
    let duplicate = stock_parent(&format!("{ORIGIN}{PARENT}"), "");
    let unknown = stock_parent(PARENT, "<x:fixture-unknown/>");
    let calendar_data = stock_parent(PARENT, TASK_CONTENT);
    for (case, rows) in [
        ("missing parent", vec![&appointment, &task]),
        (
            "duplicate parent",
            vec![&parent, &duplicate, &appointment, &task],
        ),
        (
            "unknown parent property",
            vec![&unknown, &appointment, &task],
        ),
        (
            "content in parent metadata",
            vec![&calendar_data, &appointment, &task],
        ),
    ] {
        let rows = rows.into_iter().map(String::as_str).collect::<Vec<_>>();
        assert_refused(case, APPOINTMENT, APPOINTMENT_ETAG, &tasks, &rows);
    }
}

fn refuse_parent_property(parent: &str, original: &str, tag: &str) -> String {
    parent.replace(original, "").replace(
        "</d:response>",
        &format!(
            "<d:propstat><d:prop><{tag}/></d:prop><d:status>HTTP/1.1 403 Forbidden</d:status>\
             </d:propstat></d:response>"
        ),
    )
}

#[test]
fn contradictory_stock_parent_properties_withhold_both_components() {
    let appointment = member(APPOINTMENT, APPOINTMENT_ETAG, "");
    let task = member(TASK, TASK_ETAG, "");
    let tasks = multistatus(&[&task]);
    let parent = stock_parent(PARENT, "");
    let owner = format!("<d:owner><d:href>{PRINCIPAL}</d:href></d:owner>");
    let read = "<d:privilege><d:read/></d:privilege>";
    let owner_ace = format!(
        "<d:ace><d:principal><d:href>{PRINCIPAL}</d:href></d:principal><d:grant>{read}</d:grant></d:ace>"
    );
    let acl = format!("<d:acl>{owner_ace}{AUTHENTICATED_PROTOCOL}</d:acl>");
    assert!(parent.contains(&owner) && parent.contains(&acl));
    let neighbor = "/SOGo/dav/other-holder%40example.invalid/";
    let source = "<cs:source><d:href>/SOGo/dav/fictional-subscription.ics</d:href></cs:source>";
    let mut cases = vec![
        (
            "owner property denied",
            refuse_parent_property(&parent, &owner, "d:owner"),
        ),
        (
            "ACL property denied",
            refuse_parent_property(&parent, &acl, "d:acl"),
        ),
        (
            "different owner",
            parent.replace(&owner, &owner.replace(PRINCIPAL, neighbor)),
        ),
        (
            "owner read is denied by ACL",
            parent.replace(
                &owner_ace,
                &owner_ace
                    .replace("<d:grant>", "<d:deny>")
                    .replace("</d:grant>", "</d:deny>"),
            ),
        ),
        (
            "published busy time",
            parent.replace("<c:transparent/>", "<c:opaque/>"),
        ),
        (
            "task-only component set",
            parent.replace("<c:comp name='VEVENT'/>", ""),
        ),
        (
            "duplicate task component",
            parent.replace(
                "<c:comp name='VTODO'/>",
                "<c:comp name='VTODO'/><c:comp name='VTODO'/>",
            ),
        ),
        (
            "subscribed resource type",
            parent.replace("<c:calendar/>", "<c:calendar/><cs:subscribed/>"),
        ),
        ("subscription source", stock_parent(PARENT, source)),
        (
            "alarms hidden",
            parent.replace(
                "<i:calendar-show-alarms>true",
                "<i:calendar-show-alarms>false",
            ),
        ),
    ];
    for (case, privilege) in [
        (
            "authenticated principal can view whole records",
            "viewwhole-public-records",
        ),
        (
            "authenticated principal can view private dates and times",
            "viewdant-private-records",
        ),
    ] {
        let shared = AUTHENTICATED_PROTOCOL.replace(
            "</d:grant>",
            &format!("<d:privilege><i:{privilege}/></d:privilege></d:grant>"),
        );
        cases.push((case, parent.replace(AUTHENTICATED_PROTOCOL, &shared)));
    }
    for notification in [
        "notify-on-personal-modifications",
        "notify-on-external-modifications",
        "notify-user-on-personal-modifications",
    ] {
        cases.push((
            notification,
            parent.replace(
                &format!("<i:{notification}>false"),
                &format!("<i:{notification}>true"),
            ),
        ));
    }
    for (case, contradictory_parent) in cases {
        assert!(
            contradictory_parent != parent,
            "{case} must alter the stock fixture"
        );
        assert_refused(
            case,
            APPOINTMENT,
            APPOINTMENT_ETAG,
            &tasks,
            &[&contradictory_parent, &appointment, &task],
        );
    }
}

#[test]
fn stock_parent_metadata_cannot_expand_member_properties_or_hide_bad_coverage() {
    let appointment = member(APPOINTMENT, APPOINTMENT_ETAG, "");
    let task = member(TASK, TASK_ETAG, "");
    let tasks = multistatus(&[&task]);
    let no_tasks = multistatus(&[]);
    let parent = stock_parent(PARENT, "");
    let extra_metadata = member(
        APPOINTMENT,
        APPOINTMENT_ETAG,
        "<d:displayname>Title</d:displayname>",
    );
    let leaked = member(TASK, TASK_ETAG, TASK_CONTENT);
    let leaked_task_report = multistatus(&[&leaked]);
    let different_revision = member(APPOINTMENT, "\"appointment-replaced\"", "");
    for (case, task_report, rows) in [
        (
            "parent-only property on a member",
            &tasks,
            vec![&parent, &extra_metadata, &task],
        ),
        (
            "content in inventory member",
            &tasks,
            vec![&parent, &appointment, &leaked],
        ),
        (
            "content in task metadata report",
            &leaked_task_report,
            vec![&parent, &appointment, &task],
        ),
        (
            "mismatched inventory revision",
            &tasks,
            vec![&parent, &different_revision, &task],
        ),
        (
            "missing inventory member",
            &tasks,
            vec![&parent, &appointment],
        ),
        (
            "missing report member",
            &no_tasks,
            vec![&parent, &appointment, &task],
        ),
    ] {
        let rows = rows.into_iter().map(String::as_str).collect::<Vec<_>>();
        assert_refused(case, APPOINTMENT, APPOINTMENT_ETAG, task_report, &rows);
    }

    let weak_etag = "W/\"appointment-1\"";
    let weak = member(APPOINTMENT, weak_etag, "");
    assert_refused(
        "matching weak revisions",
        APPOINTMENT,
        weak_etag,
        &tasks,
        &[&parent, &weak, &task],
    );
    let nested_name = "elsewhere/appointment.ics";
    let nested = member(nested_name, APPOINTMENT_ETAG, "");
    assert_refused(
        "matching names outside the direct children",
        nested_name,
        APPOINTMENT_ETAG,
        &tasks,
        &[&parent, &nested, &task],
    );
}
