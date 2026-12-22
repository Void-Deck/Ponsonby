// SPDX-License-Identifier: AGPL-3.0-only

use ponsonby_mcp::caldav::evaluate_inventory;
use ponsonby_mcp::calendar_membership::Component;
use serde::Deserialize;

use super::{HOME, ORIGIN, USERNAME, multistatus, row};

pub(super) const COLLECTION: &str = "combined-fixture";
pub(super) const APPOINTMENT: &str = "Appointment;.ics";
pub(super) const TASK: &str = "caf%C3%A9.ics";
pub(super) const APPOINTMENT_ETAG: &str = "\"event-2\"";
pub(super) const TASK_ETAG: &str = "\"task-4\"";

pub(super) fn collection_path() -> String {
    format!("{HOME}{COLLECTION}/")
}

fn member_href(href: &str, etag: &str) -> String {
    row(href, &format!("<d:getetag>{etag}</d:getetag>"), "")
}

fn member(name: &str, etag: &str) -> String {
    member_href(&format!("{}{name}", collection_path()), etag)
}

fn parent() -> String {
    row(
        &collection_path(),
        "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype>",
        "",
    )
}

pub(super) fn complete_snapshot() -> [String; 3] {
    let appointment = member(APPOINTMENT, APPOINTMENT_ETAG);
    let task = member("caf%c3%a9.ics", TASK_ETAG);
    let inventory_appointment = row(
        &format!("{ORIGIN}{}%41ppointment%3B.ics", collection_path()),
        "<d:getetag> &quot;event-2&quot; </d:getetag><d:resourcetype/>\
         <d:current-user-privilege-set><d:privilege><d:read/></d:privilege>\
         </d:current-user-privilege-set>",
        "",
    );
    let inventory_task = member(TASK, TASK_ETAG);
    [
        multistatus(&[&appointment]),
        multistatus(&[&task]),
        multistatus(&[&inventory_task, &parent(), &inventory_appointment]),
    ]
}

fn classify(reports: [&[u8]; 3]) -> [Option<Component>; 4] {
    let [appointments, tasks, inventory] = reports;
    let snapshot = evaluate_inventory(ORIGIN, USERNAME, COLLECTION, appointments, tasks, inventory)
        .unwrap_or_else(|_| panic!("complete metadata did not establish membership"));
    [
        snapshot.component(APPOINTMENT, APPOINTMENT_ETAG),
        snapshot.component(TASK, TASK_ETAG),
        snapshot.component("Appointment%3B.ics", APPOINTMENT_ETAG),
        snapshot.component(TASK, "\"task-3\""),
    ]
}

#[derive(Deserialize)]
struct MembershipVector {
    name: String,
    inventory: Vec<[String; 2]>,
    events: Vec<[String; 2]>,
    tasks: Vec<[String; 2]>,
    verified: bool,
}

fn wire_rows(rows: &[[String; 2]], collection_row: bool) -> String {
    let mut xml_rows: Vec<_> = rows.iter().map(|[name, etag]| member(name, etag)).collect();
    if collection_row {
        xml_rows.push(parent());
    }
    let xml_rows: Vec<_> = xml_rows.iter().map(String::as_str).collect();
    multistatus(&xml_rows)
}

#[test]
fn verifies_release_312_vectors_at_the_dav_boundary() {
    let fixtures: Vec<MembershipVector> =
        serde_json::from_str(include_str!("../fixtures/calendar_membership.json"))
            .expect("decode release 312 membership vectors");
    assert!(!fixtures.is_empty());
    for fixture in fixtures {
        let appointments = wire_rows(&fixture.events, false);
        let tasks = wire_rows(&fixture.tasks, false);
        let inventory = wire_rows(&fixture.inventory, true);
        let result = evaluate_inventory(
            ORIGIN,
            USERNAME,
            COLLECTION,
            appointments.as_bytes(),
            tasks.as_bytes(),
            inventory.as_bytes(),
        );
        assert_eq!(result.is_ok(), fixture.verified, "{}", fixture.name);
        if let Ok(snapshot) = result {
            for (rows, component) in [
                (fixture.events, Component::Appointment),
                (fixture.tasks, Component::Task),
            ] {
                for [name, etag] in rows {
                    assert_eq!(
                        snapshot.component(&name, &etag),
                        Some(component),
                        "{}",
                        fixture.name
                    );
                }
            }
        }
    }
}

#[test]
fn accepts_only_canonical_lookup_names_and_exact_revisions_after_href_normalization() {
    assert_eq!(
        classify(complete_snapshot().each_ref().map(String::as_bytes)),
        [
            Some(Component::Appointment),
            Some(Component::Task),
            None,
            None
        ]
    );
}

#[test]
fn a_fresh_partition_classifies_replacement_at_the_same_name_and_etag() {
    let replaced = multistatus(&[
        &member(APPOINTMENT, APPOINTMENT_ETAG),
        &member(TASK, TASK_ETAG),
    ]);
    let empty = multistatus(&[]);
    let [original_appointments, original_tasks, inventory] = complete_snapshot();
    let original = evaluate_inventory(
        ORIGIN,
        USERNAME,
        COLLECTION,
        original_appointments.as_bytes(),
        original_tasks.as_bytes(),
        inventory.as_bytes(),
    );
    let replacement = evaluate_inventory(
        ORIGIN,
        USERNAME,
        COLLECTION,
        empty.as_bytes(),
        replaced.as_bytes(),
        inventory.as_bytes(),
    );
    assert!(
        matches!(original, Ok(snapshot) if snapshot.component(APPOINTMENT, APPOINTMENT_ETAG) == Some(Component::Appointment))
    );
    assert!(
        matches!(replacement, Ok(snapshot) if snapshot.component(APPOINTMENT, APPOINTMENT_ETAG) == Some(Component::Task))
    );
}

fn assert_refused(case: &str, index: usize, response: &[u8]) {
    let complete = complete_snapshot();
    let mut parts = complete.each_ref().map(String::as_bytes);
    parts[index] = response;
    let [appointments, tasks, inventory] = parts;
    assert!(
        evaluate_inventory(ORIGIN, USERNAME, COLLECTION, appointments, tasks, inventory).is_err(),
        "accepted {case} in snapshot input {index}"
    );
}

#[test]
fn refuses_ambiguous_or_non_direct_member_hrefs() {
    let base = collection_path();
    for (case, href) in [
        (
            "external origin",
            format!("https://outside.invalid{base}{APPOINTMENT}"),
        ),
        (
            "different port",
            format!("https://reader.imap.test{base}{APPOINTMENT}"),
        ),
        (
            "authority-like path",
            format!("//reader.imap.test:9443{base}{APPOINTMENT}"),
        ),
        ("relative reference", APPOINTMENT.to_owned()),
        (
            "sibling calendar",
            format!("{HOME}combined-fixture-other/{APPOINTMENT}"),
        ),
        ("nested member", format!("{base}dir/{APPOINTMENT}")),
        ("dot segment", format!("{base}./{APPOINTMENT}")),
        ("escaped dot segment", format!("{base}%2e/{APPOINTMENT}")),
        ("escaped slash", format!("{base}dir%2F{APPOINTMENT}")),
        (
            "escaped reverse slash",
            format!("{base}dir%5c{APPOINTMENT}"),
        ),
        ("query", format!("{base}{APPOINTMENT}?scope=hidden")),
        ("fragment", format!("{base}{APPOINTMENT}#scope")),
    ] {
        let unexpected = href.replace(APPOINTMENT, "unrequested.ics");
        let xml = multistatus(&[
            &member(APPOINTMENT, APPOINTMENT_ETAG),
            &member_href(&unexpected, APPOINTMENT_ETAG),
        ]);
        assert_refused(case, 0, xml.as_bytes());
    }

    for (index, xml) in [
        (
            0,
            multistatus(&[
                &member(APPOINTMENT, APPOINTMENT_ETAG),
                &member("%41ppointment;.ics", APPOINTMENT_ETAG),
            ]),
        ),
        (
            2,
            multistatus(&[
                &parent(),
                &member(APPOINTMENT, APPOINTMENT_ETAG),
                &member("%41ppointment;.ics", APPOINTMENT_ETAG),
                &member(TASK, TASK_ETAG),
            ]),
        ),
    ] {
        assert_refused(
            "two rows normalize to the same member",
            index,
            xml.as_bytes(),
        );
    }
}

#[test]
fn requires_exactly_one_successful_parent_in_the_independent_inventory() {
    let collection = collection_path();
    let duplicate = parent().replacen(&collection, &format!("{ORIGIN}{collection}"), 1);
    let failed = parent().replace("200 OK", "404 Not Found");
    let sibling = parent().replacen(COLLECTION, "other-fixture", 1);
    let appointment = member(APPOINTMENT, APPOINTMENT_ETAG);
    let task = member(TASK, TASK_ETAG);
    for (case, parents) in [
        ("missing", vec![]),
        ("failed", vec![failed]),
        ("sibling", vec![sibling]),
        ("duplicate via equivalent href", vec![parent(), duplicate]),
    ] {
        let mut rows = vec![appointment.as_str(), task.as_str()];
        rows.extend(parents.iter().map(String::as_str));
        assert_refused(case, 2, multistatus(&rows).as_bytes());
    }
}

#[test]
fn an_explicit_parent_type_must_identify_exactly_one_calendar_collection() {
    let [appointments, tasks, _] = complete_snapshot();
    let no_members = multistatus(&[]);
    let collection = collection_path();
    let appointment = member(APPOINTMENT, APPOINTMENT_ETAG);
    let task = member(TASK, TASK_ETAG);

    for (case, properties, valid) in [
        ("type omitted", r#"<d:getetag>"parent-1"</d:getetag>"#, true),
        (
            "calendar collection",
            "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype>",
            true,
        ),
        ("explicitly empty type", "<d:resourcetype/>", false),
        (
            "only DAV collection",
            "<d:resourcetype><d:collection/></d:resourcetype>",
            false,
        ),
        (
            "only CalDAV calendar",
            "<d:resourcetype><c:calendar/></d:resourcetype>",
            false,
        ),
        (
            "calendar marker in the wrong namespace",
            "<d:resourcetype><d:collection/><d:calendar/></d:resourcetype>",
            false,
        ),
        (
            "duplicate collection marker",
            "<d:resourcetype><d:collection/><c:calendar/><d:collection/></d:resourcetype>",
            false,
        ),
        (
            "duplicate calendar marker",
            "<d:resourcetype><c:calendar/><d:collection/><c:calendar/></d:resourcetype>",
            false,
        ),
    ] {
        let parent = row(&collection, properties, "");
        let empty_inventory = multistatus(&[&parent]);
        let populated_inventory = multistatus(&[&parent, &appointment, &task]);
        for (listing, appointments, tasks, inventory) in [
            ("empty", &no_members, &no_members, &empty_inventory),
            ("populated", &appointments, &tasks, &populated_inventory),
        ] {
            assert_eq!(
                evaluate_inventory(
                    ORIGIN,
                    USERNAME,
                    COLLECTION,
                    appointments.as_bytes(),
                    tasks.as_bytes(),
                    inventory.as_bytes(),
                )
                .is_ok(),
                valid,
                "{case} in a {listing} listing",
            );
        }
    }
}

#[test]
fn refuses_failed_mixed_missing_or_non_metadata_member_responses() {
    let good = member(APPOINTMENT, APPOINTMENT_ETAG);
    let path = format!("{}{APPOINTMENT}", collection_path());
    let second_propstat = "<d:propstat><d:prop><d:getetag>\"other\"</d:getetag></d:prop>\
                           <d:status>HTTP/1.1 200 OK</d:status></d:propstat>";
    for (case, row) in [
        ("failed propstat", good.replace("200 OK", "403 Forbidden")),
        (
            "response status mixed with propstat",
            good.replace(
                "</d:response>",
                "<d:status>HTTP/1.1 404 Not Found</d:status></d:response>",
            ),
        ),
        (
            "duplicate href in one row",
            good.replace("</d:href>", &format!("</d:href><d:href>{path}</d:href>")),
        ),
        ("missing getetag", row(&path, "<d:resourcetype/>", "")),
        (
            "wrong getetag namespace",
            row(&path, "<c:getetag>\"event-2\"</c:getetag>", ""),
        ),
        (
            "multiple etags in one propstat",
            row(
                &path,
                "<d:getetag>\"event-2\"</d:getetag><d:getetag>\"other\"</d:getetag>",
                "",
            ),
        ),
        (
            "ambiguous propstats",
            good.replace("</d:response>", &format!("{second_propstat}</d:response>")),
        ),
        (
            "calendar-data",
            row(
                &path,
                "<d:getetag>\"event-2\"</d:getetag><c:calendar-data>synthetic-body</c:calendar-data>",
                "",
            ),
        ),
        (
            "mixed content in getetag",
            row(&path, "<d:getetag>\"event-2\"<d:href/></d:getetag>", ""),
        ),
    ] {
        assert_refused(case, 0, multistatus(&[&row]).as_bytes());
    }
}

#[test]
fn rejects_unsafe_xml_and_oversized_input_at_each_boundary() {
    let complete = complete_snapshot();
    for (index, xml) in complete.iter().enumerate() {
        let oversized = format!("{xml}{}", " ".repeat(4 * 1024 * 1024 + 1 - xml.len()));
        let dtd = xml.replace(
            "<d:multistatus",
            "<!DOCTYPE d:multistatus [<!ENTITY x 'fixture'>]><d:multistatus",
        );
        let override_base = xml.replace(
            "<d:multistatus",
            "<d:multistatus xml:base='https://outside.invalid/'",
        );
        let comment = xml.replace("</d:multistatus>", "<!-- fixture --></d:multistatus>");
        let instruction = xml.replace("</d:multistatus>", "<?fixture synthetic?></d:multistatus>");
        let mut non_utf8 = xml.as_bytes().to_vec();
        non_utf8.push(0xff);
        for (case, bytes) in [
            ("oversized document", oversized.as_bytes()),
            ("DTD", dtd.as_bytes()),
            ("base override", override_base.as_bytes()),
            ("comment", comment.as_bytes()),
            ("processing instruction", instruction.as_bytes()),
            ("invalid UTF-8", non_utf8.as_slice()),
        ] {
            assert_refused(case, index, bytes);
        }
    }
}

#[test]
fn enforces_component_report_limit_without_equating_it_to_a_home_listing_limit() {
    for count in [512, 513] {
        let appointments: Vec<_> = (0..count)
            .map(|index| {
                [
                    format!("appointment-{index}.ics"),
                    APPOINTMENT_ETAG.to_owned(),
                ]
            })
            .collect();
        let tasks: Vec<_> = (0..512)
            .map(|index| [format!("task-{index}.ics"), TASK_ETAG.to_owned()])
            .collect();
        let inventory = [&appointments[..], &tasks[..]].concat();
        let result = evaluate_inventory(
            ORIGIN,
            USERNAME,
            COLLECTION,
            wire_rows(&appointments, false).as_bytes(),
            wire_rows(&tasks, false).as_bytes(),
            wire_rows(&inventory, true).as_bytes(),
        );
        assert_eq!(result.is_ok(), count == 512, "{count} appointment rows");
    }
}

#[test]
fn refuses_invalid_origin_login_and_collection_even_with_matching_member_sets() {
    let [appointments, tasks, inventory] = complete_snapshot();
    for (origin, username, collection) in [
        ("http://reader.imap.test:9443", USERNAME, COLLECTION),
        ("https://reader.imap.test:9443/", USERNAME, COLLECTION),
        (
            ORIGIN,
            "fixture-owner@example.invalid*fixture-master",
            COLLECTION,
        ),
        (ORIGIN, " fixture-owner@example.invalid", COLLECTION),
        (ORIGIN, USERNAME, "Combined%2Fchild"),
        (ORIGIN, USERNAME, "./combined-fixture"),
    ] {
        assert!(
            evaluate_inventory(
                origin,
                username,
                collection,
                appointments.as_bytes(),
                tasks.as_bytes(),
                inventory.as_bytes(),
            )
            .is_err()
        );
    }
}

#[test]
fn refusal_omits_dav_identifiers_credentials_context_and_injected_calendar_data() {
    let marker = "fictional-content-marker";
    let path = format!("{}fictional-name-marker.ics", collection_path());
    let injected = row(
        &path,
        &format!(
            "<d:getetag>\"fictional-etag-marker\"</d:getetag><c:calendar-data>{marker}</c:calendar-data>"
        ),
        "",
    );
    let invalid = multistatus(&[&injected]);
    let [_, tasks, inventory] = complete_snapshot();
    let result = evaluate_inventory(
        ORIGIN,
        USERNAME,
        COLLECTION,
        invalid.as_bytes(),
        tasks.as_bytes(),
        inventory.as_bytes(),
    );
    let Err(error) = result else {
        panic!("calendar content must be refused");
    };
    for diagnostic in [format!("{error}"), format!("{error:?}")] {
        for forbidden in [
            marker,
            "fictional-name-marker",
            "fictional-etag-marker",
            ORIGIN,
            USERNAME,
            COLLECTION,
        ] {
            assert!(
                !diagnostic.contains(forbidden),
                "inventory refusal disclosed private fixture evidence"
            );
        }
    }
}
