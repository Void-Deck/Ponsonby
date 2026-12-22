// SPDX-License-Identifier: AGPL-3.0-only

use ponsonby_mcp::calendar_membership::{Component, Member, verify};
use serde::Deserialize;

#[derive(Deserialize)]
struct MembershipFixture {
    name: String,
    inventory: Vec<[String; 2]>,
    events: Vec<[String; 2]>,
    tasks: Vec<[String; 2]>,
    verified: bool,
}

fn member<'a>(name: &'a str, etag: &'a str) -> Member<'a> {
    Member { name, etag }
}

fn members(rows: &[[String; 2]]) -> Vec<Member<'_>> {
    rows.iter().map(|[name, etag]| member(name, etag)).collect()
}

#[test]
fn agrees_with_release_312_membership_vectors() {
    let fixtures: Vec<MembershipFixture> =
        serde_json::from_str(include_str!("fixtures/calendar_membership.json"))
            .expect("decode release 312 membership vectors");
    assert!(!fixtures.is_empty());

    for fixture in fixtures {
        let inventory = members(&fixture.inventory);
        let appointments = members(&fixture.events);
        let tasks = members(&fixture.tasks);
        let membership = verify(&inventory, &appointments, &tasks);
        assert_eq!(membership.is_ok(), fixture.verified, "{}", fixture.name);

        if let Ok(membership) = membership {
            assert_eq!(membership.len(), inventory.len(), "{}", fixture.name);
            assert_eq!(
                membership.is_empty(),
                inventory.is_empty(),
                "{}",
                fixture.name
            );
            for (report, component) in [
                (&appointments, Component::Appointment),
                (&tasks, Component::Task),
            ] {
                for row in report {
                    assert_eq!(
                        membership.component(row.name, row.etag),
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
fn matches_exact_names_and_revisions_across_independently_ordered_reports() {
    let upper = member("A.ics", "\"Shared\"");
    let lower = member("a.ics", "\"Shared\"");
    let second_appointment = member("b.ics", "\"Shared\"");
    let second_task = member("c.ics", "\"Task\"");
    let membership = verify(
        &[upper, lower, second_appointment, second_task],
        &[second_appointment, upper],
        &[second_task, lower],
    )
    .expect("distinct names may share a revision value in any report order");

    assert_eq!(membership.len(), 4);
    assert!(!membership.is_empty());
    assert_eq!(
        membership.component("A.ics", "\"Shared\""),
        Some(Component::Appointment)
    );
    assert_eq!(
        membership.component("a.ics", "\"Shared\""),
        Some(Component::Task)
    );
    assert_eq!(
        membership.component("b.ics", "\"Shared\""),
        Some(Component::Appointment)
    );
    assert_eq!(
        membership.component("c.ics", "\"Task\""),
        Some(Component::Task)
    );
    assert_eq!(membership.component("absent.ics", "\"Shared\""), None);
    assert_eq!(membership.component("%41.ics", "\"Shared\""), None);
    assert_eq!(membership.component("A.ics", "\"shared\""), None);
    assert_eq!(membership.component("A.ics", "\"Task\""), None);
    assert_eq!(membership.component("A.ics", "Shared"), None);
    assert_eq!(membership.component("A.ics", "W/\"Shared\""), None);
}

#[test]
fn classifies_replacements_using_each_fresh_partition() {
    let original = member("shared-address.ics", "\"reused\"");
    let edited = member(original.name, "\"new-revision\"");
    let task = verify(&[original], &[], &[original]).expect("initial task partition");
    let appointment =
        verify(&[original], &[original], &[]).expect("same address and ETag, new component");
    let replacement_task =
        verify(&[edited], &[], &[edited]).expect("return to task at a new revision");

    assert_eq!(
        task.component(original.name, original.etag),
        Some(Component::Task)
    );
    assert_eq!(
        appointment.component(original.name, original.etag),
        Some(Component::Appointment)
    );
    assert_eq!(
        replacement_task.component(edited.name, edited.etag),
        Some(Component::Task)
    );
    assert_eq!(
        replacement_task.component(original.name, original.etag),
        None
    );
    assert!(verify(&[edited], &[original], &[]).is_err());
    assert!(verify(&[original], &[original], &[original]).is_err());
}

#[test]
fn rejects_duplicate_inventory_with_equal_count_and_disjoint_reports() {
    let appointment = member("appointment.ics", "\"current\"");
    let task = member("task.ics", "\"current\"");

    assert!(verify(&[appointment, appointment], &[appointment], &[task]).is_err());
}

#[test]
fn rejects_repeated_names_at_different_revisions() {
    let first = member("duplicated.ics", "\"first\"");
    let second = member(first.name, "\"second\"");

    let both_revisions = [first, second];
    assert!(verify(&both_revisions, &both_revisions, &[]).is_err());
    assert!(verify(&both_revisions, &[], &both_revisions).is_err());
    assert!(verify(&both_revisions, &[first], &[second]).is_err());
    assert!(verify(&[first], &both_revisions, &[]).is_err());
    assert!(verify(&[first], &[], &both_revisions).is_err());
    assert!(verify(&[first], &[first], &[second]).is_err());
}

#[test]
fn accepts_canonical_direct_member_names_and_strong_etags_at_the_bounds() {
    let longest_name = format!("{}%C3%A9", "n".repeat(506));
    let longest_etag = format!("\"{}\"", "x".repeat(510));
    let short = member("n", "\"\"");
    let long = member(&longest_name, &longest_etag);
    let pchars = member("Aa0-._~!$&'()*+,;=:@.ics", "\"!#~\\,\"");
    let escaped = member("caf%C3%A9%20%5B%E2%82%AC%5D%F0%9F%93%85.ics", "\"escaped\"");
    let membership = verify(
        &[short, long, pchars, escaped],
        &[long, pchars],
        &[short, escaped],
    )
    .expect("canonical names and strong ETags at both bounds");

    assert_eq!(membership.len(), 4);
    for row in [long, pchars] {
        assert_eq!(
            membership.component(row.name, row.etag),
            Some(Component::Appointment)
        );
    }
    for row in [short, escaped] {
        assert_eq!(
            membership.component(row.name, row.etag),
            Some(Component::Task)
        );
    }
}

#[test]
fn rejects_noncanonical_or_nondirect_names_even_when_rows_agree() {
    let overlong_name = format!("{}%C3%A9", "n".repeat(507));
    for name in [
        "",
        ".",
        "..",
        "/member.ics",
        "child/member.ics",
        "child\\member.ics",
        "member.ics?query",
        "member.ics#fragment",
        "raw space.ics",
        "café.ics",
        "raw\u{7f}.ics",
        "raw\0.ics",
        "bad%",
        "bad%A",
        "bad%G0.ics",
        "caf%C3%a9.ics",
        "%41.ics",
        "escaped%3A.ics",
        "%2E%2E",
        "child%2Fmember.ics",
        "child%5Cmember.ics",
        "nested%252Fmember.ics",
        "member.ics%3Fquery",
        "member.ics%23fragment",
        "encoded%00.ics",
        "encoded%1F.ics",
        "encoded%7F.ics",
        "invalid%FF.ics",
        "truncated%C3.ics",
        "surrogate%ED%A0%80.ics",
        &overlong_name,
    ] {
        let row = member(name, "\"current\"");
        assert!(verify(&[row], &[row], &[]).is_err(), "accepted {name:?}");
    }
}

#[test]
fn rejects_etags_outside_the_strong_quoted_ascii_grammar() {
    let overlong_etag = format!("\"{}\"", "x".repeat(511));
    for etag in [
        "",
        "bare",
        "\"",
        "\"missing-end",
        "W/\"weak\"",
        " \"leading\"",
        "\"trailing\" ",
        "\"sp ace\"",
        "\"ta\tb\"",
        "\"new\nline\"",
        "\"nul\0\"",
        "\"delete\u{7f}\"",
        "\"café\"",
        "\"inner\"quote\"",
        "\"escaped\\\"quote\"",
        &overlong_etag,
    ] {
        let row = member("calendar-member.ics", etag);
        assert!(verify(&[row], &[], &[row]).is_err(), "accepted {etag:?}");
    }
}

#[test]
fn admits_512_members_of_each_component_and_refuses_513_in_either() {
    let names: Vec<_> = (0..1025)
        .map(|index| format!("calendar-{index}.ics"))
        .collect();
    let inventory: Vec<_> = names
        .iter()
        .map(|name| member(name, "\"current\""))
        .collect();
    let appointments = &inventory[..512];
    let tasks = &inventory[512..1024];
    let membership = verify(&inventory[..1024], appointments, tasks).expect("512 rows per report");

    assert_eq!(membership.len(), 1024);
    for row in appointments {
        assert_eq!(
            membership.component(row.name, row.etag),
            Some(Component::Appointment)
        );
    }
    for row in tasks {
        assert_eq!(
            membership.component(row.name, row.etag),
            Some(Component::Task)
        );
    }

    let overlong_report = &inventory[..513];
    assert!(verify(overlong_report, overlong_report, &[]).is_err());
    assert!(verify(overlong_report, &[], overlong_report).is_err());
    assert!(verify(&inventory, appointments, &inventory[512..]).is_err());
}

#[test]
fn refusals_omit_member_names_and_revisions_from_debug_and_display() {
    let current = member(
        "fictional-inventory-marker.ics",
        "\"fictional-current-marker\"",
    );
    let stale = member(current.name, "\"fictional-stale-marker\"");
    let malformed = member("fictional-invalid-marker?.ics", current.etag);

    for (inventory, appointments) in [([current], [stale]), ([malformed], [malformed])] {
        let Err(error) = verify(&inventory, &appointments, &[]) else {
            panic!("membership must be rejected");
        };
        for rendered in [format!("{error:?}"), format!("{error}")] {
            for identifier in [
                "fictional-inventory-marker",
                "fictional-current-marker",
                "fictional-stale-marker",
                "fictional-invalid-marker",
            ] {
                assert!(
                    !rendered.contains(identifier),
                    "error disclosed a member identifier"
                );
            }
        }
    }
}
