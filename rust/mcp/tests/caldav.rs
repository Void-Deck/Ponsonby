// SPDX-License-Identifier: AGPL-3.0-only

use ponsonby_mcp::caldav::{CalendarHome, CalendarIssue, DiscoveryPolicy, evaluate_home};

#[path = "caldav/event_only_report.rs"]
mod event_only_report;
#[path = "caldav/event_only_transport.rs"]
mod event_only_transport;
#[path = "caldav/event_report.rs"]
mod event_report;
#[path = "caldav/event_report_transport.rs"]
mod event_report_transport;
#[path = "caldav/inventory.rs"]
mod inventory;
#[path = "caldav/inventory_transport.rs"]
mod inventory_transport;
#[path = "caldav/task_report.rs"]
mod task_report;
#[path = "caldav/task_report_transport.rs"]
mod task_report_transport;
#[path = "caldav/transport.rs"]
mod transport;

const ORIGIN: &str = "https://reader.imap.test:9443";
const USERNAME: &str = "fixture-owner@example.invalid";
const PRINCIPAL: &str = "/SOGo/dav/fixture-owner%40example.invalid/";
const HOME: &str = "/SOGo/dav/fixture-owner%40example.invalid/Calendar/";
const NAMED_EVENTS: &str = "fixture-events";
const EVENT_COMPONENTS: &str = "<c:comp name='VEVENT'/>";
const SOURCE_ABSENT: &str = "<d:propstat><d:prop><cs:source/></d:prop><d:status>HTTP/1.1 404 Not Found</d:status></d:propstat>";
const READ: &str = "<d:privilege><d:read/></d:privilege>";
const BIND: &str = "<d:privilege><d:bind/></d:privilege>";
const READ_POLICY: DiscoveryPolicy<'static> = DiscoveryPolicy {
    unrestricted_history: true,
    write: false,
    confirmed_combined: None,
};

fn multistatus(rows: &[&str]) -> String {
    format!(
        "<?xml version='1.0' encoding='UTF-8'?>\
         <d:multistatus xmlns:d='DAV:' xmlns:c='urn:ietf:params:xml:ns:caldav' \
         xmlns:cs='http://calendarserver.org/ns/' xmlns:i='urn:inverse:params:xml:ns:inverse-dav' \
         xmlns:g='http://groupdav.org/'>{}</d:multistatus>",
        rows.join("")
    )
}

fn row(href: &str, properties: &str, extra: &str) -> String {
    format!(
        "<d:response><d:href>{href}</d:href><d:propstat><d:prop>{properties}</d:prop>\
         <d:status>HTTP/1.1 200 OK</d:status></d:propstat>{extra}</d:response>"
    )
}

fn identities() -> String {
    format!(
        "<d:owner><d:href>{PRINCIPAL}</d:href></d:owner>\
         <d:current-user-principal><d:href>{PRINCIPAL}</d:href></d:current-user-principal>\
         <d:principal-URL><d:href>{PRINCIPAL}</d:href></d:principal-URL>\
         <c:calendar-home-set><d:href>{HOME}</d:href></c:calendar-home-set>"
    )
}

fn home_row() -> String {
    row(
        HOME,
        &format!(
            "{}<d:resourcetype><d:collection/></d:resourcetype>\
             <d:current-user-privilege-set>{READ}{BIND}</d:current-user-privilege-set>",
            identities()
        ),
        "",
    )
}

fn candidate(id: &str, name: &str) -> String {
    let owner = format!("<d:href>{PRINCIPAL}</d:href>");
    let protocol = "<d:privilege><d:read-current-user-privilege-set/></d:privilege>";
    row(
        &format!("{HOME}{id}/"),
        &format!(
            "{}<d:resourcetype><d:collection/><c:calendar/></d:resourcetype>\
             <d:current-user-privilege-set>{READ}{BIND}</d:current-user-privilege-set>\
             <d:acl>{}{}</d:acl><d:displayname>{name}</d:displayname>\
             <c:supported-calendar-component-set>{EVENT_COMPONENTS}</c:supported-calendar-component-set>\
             <c:schedule-calendar-transp><c:transparent/></c:schedule-calendar-transp>\
             <i:calendar-show-alarms>true</i:calendar-show-alarms>\
             <i:notify-on-personal-modifications>false</i:notify-on-personal-modifications>\
             <i:notify-on-external-modifications>false</i:notify-on-external-modifications>\
             <i:notify-user-on-personal-modifications>false</i:notify-user-on-personal-modifications>",
            identities(),
            access_entry(&owner, &format!("{READ}{BIND}")),
            access_entry("<d:authenticated/>", &format!("{READ}{protocol}")),
        ),
        SOURCE_ABSENT,
    )
}

fn access_entry(principal: &str, privileges: &str) -> String {
    format!("<d:ace><d:principal>{principal}</d:principal><d:grant>{privileges}</d:grant></d:ace>")
}

fn selected(case: &str, rows: &[&str], policy: DiscoveryPolicy<'_>) -> CalendarHome {
    let home = home_row();
    let xml = multistatus(&[&[home.as_str()], rows].concat());
    evaluate_home(ORIGIN, USERNAME, xml.as_bytes(), policy)
        .unwrap_or_else(|_| panic!("{case} made the entire home unavailable"))
}

fn assert_choice(home: &CalendarHome, id: &str, name: &str, combined: bool) {
    assert_eq!(home.options.len(), 1);
    let choice = &home.options[0];
    assert!(choice.collection == id && choice.name == name && choice.combined == combined);
}

#[test]
fn read_and_write_policies_have_independent_privilege_requirements() {
    let events = candidate(NAMED_EVENTS, "Fictional Café &amp; Notes");
    let read_only = events.replace(BIND, "");
    let write = DiscoveryPolicy {
        write: true,
        ..READ_POLICY
    };
    for (row, policy) in [(&read_only, READ_POLICY), (&events, write)] {
        let available = selected("event-only choice", &[row], policy);
        assert_choice(&available, NAMED_EVENTS, "Fictional Café & Notes", false);
        assert!(available.issues.is_empty());
    }
    let denied_write = selected("bind required", &[&read_only], write);
    assert!(denied_write.options.is_empty());
    assert!(denied_write.issues.contains(&CalendarIssue::Permissions));
}

#[test]
fn mixed_requires_exact_confirmed_id_and_task_only_never_qualifies() {
    let mixed = candidate(NAMED_EVENTS, "Fictional mixed").replace(
        EVENT_COMPONENTS,
        "<c:comp name='VEVENT'/><c:comp name='VTODO'/>",
    );
    let task_only = candidate(NAMED_EVENTS, "Fictional mixed")
        .replace(EVENT_COMPONENTS, "<c:comp name='VTODO'/>");
    for anchor in [None, Some("fixture-other")] {
        let policy = DiscoveryPolicy {
            confirmed_combined: anchor,
            ..READ_POLICY
        };
        let home = selected("unconfirmed mixed calendar", &[&mixed], policy);
        assert!(home.options.is_empty());
        assert!(home.issues.contains(&CalendarIssue::Tasks));
    }
    let policy = DiscoveryPolicy {
        confirmed_combined: Some(NAMED_EVENTS),
        ..READ_POLICY
    };
    let confirmed = selected("confirmed mixed calendar", &[&mixed], policy);
    assert_choice(&confirmed, NAMED_EVENTS, "Fictional mixed", true);
    let tasks = selected("confirmed ID without events", &[&task_only], policy);
    assert!(tasks.options.is_empty());

    for (case, components) in [
        ("only namespaced name", "<c:comp c:name='VEVENT'/>"),
        (
            "conflicting namespaced name",
            "<c:comp name='VTODO' c:name='VEVENT'/>",
        ),
    ] {
        let forged = candidate(NAMED_EVENTS, "Fictional misleading task list")
            .replace(EVENT_COMPONENTS, components);
        assert!(
            selected(case, &[&forged], policy).options.is_empty(),
            "{case}"
        );
    }
}

#[test]
fn stock_exclusions_withhold_scheduling_managed_and_subscribed_collections() {
    let managed = format!("ponsonby-{}", "A".repeat(43));
    for id in ["PeRsOnAl", "inbox", "outbox", &managed] {
        let events = candidate(id, "Fictional reserved");
        let home = selected("reserved collection", &[&events], READ_POLICY);
        assert!(home.options.is_empty());
    }
    let events = candidate(NAMED_EVENTS, "Fictional events");
    for (case, candidate) in [
        (
            "schedule special role",
            events.replace("<c:calendar/>", "<c:calendar/><c:schedule-inbox/>"),
        ),
        (
            "subscription resource",
            events.replace("<c:calendar/>", "<c:calendar/><cs:subscribed/>"),
        ),
        (
            "subscription source omitted",
            events.replace(SOURCE_ABSENT, ""),
        ),
        (
            "subscription source denied",
            events.replace("404 Not Found", "403 Forbidden"),
        ),
        (
            "foreign href",
            events.replacen(HOME, &format!("https://unrelated.invalid{HOME}"), 1),
        ),
        (
            "nested href",
            events.replacen(NAMED_EVENTS, "folder/fixture-events", 1),
        ),
    ] {
        let home = selected(case, &[&candidate], READ_POLICY);
        assert!(home.options.is_empty(), "{case}");
    }
}

#[test]
fn privacy_requires_explicit_current_metadata_and_withholds_a_bad_row_only() {
    let events = candidate(NAMED_EVENTS, "Fictional events");
    let control = candidate("control", "Fictional control");
    let foreign = access_entry(
        "<d:href>/SOGo/dav/neighbor%40example.invalid/</d:href>",
        READ,
    );
    let cases = [
        (
            "shared",
            events.replace("</d:acl>", &format!("{foreign}</d:acl>")),
            CalendarIssue::Sharing,
        ),
        (
            "public availability",
            events.replace("<c:transparent/>", "<c:opaque/>"),
            CalendarIssue::FreeBusy,
        ),
        (
            "missing alarms",
            events.replace("<i:calendar-show-alarms>true</i:calendar-show-alarms>", ""),
            CalendarIssue::Alarms,
        ),
        (
            "notification enabled",
            events.replace(
                "false</i:notify-on-external-modifications>",
                "true</i:notify-on-external-modifications>",
            ),
            CalendarIssue::Notifications,
        ),
        (
            "no read",
            events.replace(READ, ""),
            CalendarIssue::Permissions,
        ),
    ];
    for (case, changed, issue) in cases {
        let home = selected(case, &[&changed, &control], READ_POLICY);
        assert_choice(&home, "control", "Fictional control", false);
        assert!(home.issues.contains(&issue), "{case}");
    }

    let unsafe_label = events.replace("Fictional events", "Fictional &#13;events");
    let ambiguous = events.replace(
        "</d:displayname>",
        "</d:displayname><d:displayname>Another</d:displayname>",
    );
    let mismatch = events.replace(PRINCIPAL, "/SOGo/dav/unrelated%40example.invalid/");
    for (case, invalid) in [
        ("unsafe label", unsafe_label),
        ("duplicate property", ambiguous),
        ("unrelated principal and owner", mismatch),
    ] {
        let home = selected(case, &[&invalid, &control], READ_POLICY);
        assert_choice(&home, "control", "Fictional control", false);
    }
}

#[test]
fn discards_all_duplicate_ids_aliases_and_normalized_labels() {
    let first = candidate(NAMED_EVENTS, "Fictional Café");
    let control = candidate("control", "Fictional control");
    for (case, duplicate) in [
        (
            "duplicate ID",
            candidate(NAMED_EVENTS, "Fictional second label"),
        ),
        (
            "percent alias",
            candidate("%66ixture-events", "Fictional second label"),
        ),
        (
            "NFC duplicate label",
            candidate("other-id", "FICTIONAL CAFE&#x301;"),
        ),
    ] {
        let home = selected(case, &[&first, &duplicate, &control], READ_POLICY);
        assert_choice(&home, "control", "Fictional control", false);
        assert!(home.issues.contains(&CalendarIssue::Duplicates), "{case}");
    }
}

#[test]
fn an_out_of_range_auxiliary_property_status_withholds_only_its_calendar() {
    let events = candidate(NAMED_EVENTS, "Fictional events");
    let sibling = candidate("control", "Fictional control");
    let auxiliary_status = |status: &str| {
        format!(
            "<d:propstat><d:prop><d:resource-id>\
             <d:href>urn:uuid:6be67883-43bb-4bce-9cfe-33f820d6602c</d:href>\
             </d:resource-id></d:prop><d:status>HTTP/1.1 {status}</d:status>\
             </d:propstat></d:response>"
        )
    };
    let verified = events.replace("</d:response>", &auxiliary_status("200 OK"));
    let control = selected("valid auxiliary property status", &[&verified], READ_POLICY);
    assert_choice(&control, NAMED_EVENTS, "Fictional events", false);

    for status in ["199 Invalid", "600 Invalid", "999 Invalid"] {
        let malformed = events.replace("</d:response>", &auxiliary_status(status));
        let home = selected(
            "invalid auxiliary property status",
            &[&malformed, &sibling],
            READ_POLICY,
        );
        assert_choice(&home, "control", "Fictional control", false);
    }
}

#[test]
fn home_must_prove_enrolled_identity_read_and_collection_before_offering_children() {
    let home = home_row();
    let name = "Fictional home evidence control";
    let child = candidate(NAMED_EVENTS, name);
    let control = multistatus(&[&child, &home.replace(BIND, "")]);
    let available = evaluate_home(ORIGIN, USERNAME, control.as_bytes(), READ_POLICY)
        .expect("the enrolled, readable DAV collection proves the home");
    assert_choice(&available, NAMED_EVENTS, name, false);

    let owner = format!("<d:owner><d:href>{PRINCIPAL}</d:href></d:owner>");
    let principal = format!(
        "<d:current-user-principal><d:href>{PRINCIPAL}</d:href></d:current-user-principal>"
    );
    let read = format!("<d:current-user-privilege-set>{READ}{BIND}</d:current-user-privilege-set>");
    let collection = "<d:resourcetype><d:collection/></d:resourcetype>";
    let denied_read = format!(
        "<d:propstat><d:prop>{read}</d:prop><d:status>HTTP/1.1 403 Forbidden</d:status></d:propstat></d:response>"
    );
    let cases = [
        ("no owner", home.replace(&owner, "")),
        (
            "owner is a different mailbox",
            home.replace(
                &owner,
                &owner.replace(PRINCIPAL, "/SOGo/dav/unrelated%40example.invalid/"),
            ),
        ),
        ("no current user principal", home.replace(&principal, "")),
        (
            "principal is on a different origin",
            home.replace(
                &principal,
                &principal.replace(PRINCIPAL, &format!("https://unrelated.invalid{PRINCIPAL}")),
            ),
        ),
        ("no read privilege", home.replace(READ, "")),
        (
            "read evidence refused",
            home.replace(&read, "")
                .replace("</d:response>", &denied_read),
        ),
        ("no resource type", home.replace(collection, "")),
        (
            "resource type lacks DAV collection",
            home.replace("<d:collection/>", "<c:collection/>"),
        ),
        (
            "resource type also declares a calendar",
            home.replace("<d:collection/>", "<d:collection/><c:calendar/>"),
        ),
        (
            "duplicate DAV collection marker",
            home.replace("<d:collection/>", "<d:collection/><d:collection/>"),
        ),
    ];
    for (case, unverified_home) in cases {
        let xml = multistatus(&[&child, &unverified_home]);
        assert!(
            evaluate_home(ORIGIN, USERNAME, xml.as_bytes(), READ_POLICY).is_err(),
            "{case} did not make the home unavailable"
        );
    }
}

#[test]
fn refuses_invalid_home_documents_and_redacts_provider_errors() {
    let home = home_row();
    let events = candidate(NAMED_EVENTS, "Fictional hidden marker");
    let valid = multistatus(&[&home, &events]);
    let wrong_identity = home.replace(PRINCIPAL, "/SOGo/dav/unrelated%40example.invalid/");
    let over_depth = format!("{}{}{}", "<x>".repeat(33), events, "</x>".repeat(33));
    let repeated = vec![events.as_str(); 129];
    let cases = [
        ("missing home", multistatus(&[&events])),
        ("duplicate home", multistatus(&[&home, &home, &events])),
        (
            "unrelated home owner and principal",
            multistatus(&[&wrong_identity, &events]),
        ),
        (
            "too many responses",
            multistatus(&[&[home.as_str()], repeated.as_slice()].concat()),
        ),
        ("nesting limit", multistatus(&[&home, &over_depth])),
        (
            "DTD",
            valid.replace("<d:multistatus", "<!DOCTYPE multistatus><d:multistatus"),
        ),
        (
            "xml base",
            valid.replace(
                "<d:multistatus",
                "<d:multistatus xml:base='https://unrelated.invalid/'",
            ),
        ),
        (
            "truncated document",
            valid.trim_end_matches("</d:multistatus>").to_owned(),
        ),
    ];
    for (case, xml) in cases {
        let Err(error) = evaluate_home(ORIGIN, USERNAME, xml.as_bytes(), READ_POLICY) else {
            panic!("accepted {case}");
        };
        for rendered in [error.to_string(), format!("{error:?}")] {
            assert!(!rendered.contains("Fictional hidden marker"));
            assert!(!rendered.contains(USERNAME) && !rendered.contains("/SOGo/dav/"));
        }
    }
    let invalid_utf8 = valid
        .replace("Fictional hidden marker", "\u{fffd}")
        .into_bytes();
    let mut invalid_utf8 = invalid_utf8;
    let first = invalid_utf8
        .iter()
        .position(|byte| *byte == 0xef)
        .expect("replacement location");
    invalid_utf8[first] = 0xff;
    assert!(evaluate_home(ORIGIN, USERNAME, &invalid_utf8, READ_POLICY).is_err());
    let no_history = DiscoveryPolicy {
        unrestricted_history: false,
        ..READ_POLICY
    };
    assert!(evaluate_home(ORIGIN, USERNAME, valid.as_bytes(), no_history).is_err());
}
