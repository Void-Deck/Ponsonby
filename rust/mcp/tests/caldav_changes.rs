// SPDX-License-Identifier: AGPL-3.0-only

use ponsonby_mcp::caldav::{
    CalendarChange, CalendarObservation, CalendarSnapshot, VerifiedInventory,
    evaluate_event_only_inventory, evaluate_inventory,
};
use ponsonby_mcp::calendar_membership::Component;

const ORIGIN: &str = "https://reader.imap.test:9443";
const MAILBOX: &str = "fixture-owner@example.invalid";
const COLLECTION: &str = "combined-fixture";
const GENERATION: [u8; 32] = [87; 32];
const SCOPE: Scope<'static> = Scope {
    origin: ORIGIN,
    mailbox: MAILBOX,
    collection: COLLECTION,
};

type Member<'a> = (&'a str, &'a str);

#[test]
fn first_observation_is_baseline_and_equivalent_reports_stay_quiet() {
    let first = combined(
        SCOPE,
        &[("z.ics", "z-1"), ("Appointment;.ics", "a-1")],
        &[("caf%C3%A9.ics", "task-1")],
    );
    let second = combined(
        SCOPE,
        &[("%41ppointment%3B.ics", "a-1"), ("z.ics", "z-1")],
        &[("caf%c3%a9.ics", "task-2")],
    );
    let first = snapshot(&first, Component::Appointment);
    let second = snapshot(&second, Component::Appointment);
    assert_eq!(first.changes_since(None), CalendarObservation::Baseline);
    assert_eq!(
        second.changes_since(Some(&first)),
        CalendarObservation::Changes(vec![])
    );
}

#[test]
fn combined_reports_classify_additions_revisions_and_losses_by_canonical_name() {
    let before = combined(
        SCOPE,
        &[
            ("z-unchanged.ics", "z-1"),
            ("d-gone.ics", "d-1"),
            ("b-revised.ics", "b-1"),
        ],
        &[("old-task.ics", "task-1")],
    );
    let after = combined(
        SCOPE,
        &[
            ("z-unchanged.ics", "z-1"),
            ("%62-revised.ics", "b-2"),
            ("%41dded%3B.ics", "a-1"),
        ],
        &[("new-task.ics", "task-2")],
    );
    let previous = snapshot(&before, Component::Appointment);
    let current = snapshot(&after, Component::Appointment);
    assert_eq!(
        current.changes_since(Some(&previous)),
        CalendarObservation::Changes(vec![
            CalendarChange::Added {
                member: "Added;.ics"
            },
            CalendarChange::Revised {
                member: "b-revised.ics"
            },
            CalendarChange::NoLongerListed {
                member: "d-gone.ics"
            },
        ])
    );
    let previous = snapshot(&before, Component::Task);
    let current = snapshot(&after, Component::Task);
    assert_eq!(
        current.changes_since(Some(&previous)),
        CalendarObservation::Changes(vec![
            CalendarChange::Added {
                member: "new-task.ics"
            },
            CalendarChange::NoLongerListed {
                member: "old-task.ics"
            },
        ])
    );
}

#[test]
fn component_reclassification_counts_as_loss_and_addition_even_with_equal_etags() {
    let before = combined(SCOPE, &[("entry.ics", "same-revision")], &[]);
    let after = combined(SCOPE, &[], &[("entry.ics", "same-revision")]);
    let previous = snapshot(&before, Component::Appointment);
    let current = snapshot(&after, Component::Appointment);
    assert_eq!(
        current.changes_since(Some(&previous)),
        CalendarObservation::Changes(vec![CalendarChange::NoLongerListed {
            member: "entry.ics",
        }])
    );
    let previous = snapshot(&before, Component::Task);
    let current = snapshot(&after, Component::Task);
    assert_eq!(
        current.changes_since(Some(&previous)),
        CalendarObservation::Changes(vec![CalendarChange::Added {
            member: "entry.ics"
        }])
    );
}

#[test]
fn each_scope_dimension_independently_restarts_baseline() {
    let rows = &[("entry.ics", "old-revision")];
    let inventory = combined(SCOPE, rows, &[]);
    let previous = snapshot(&inventory, Component::Appointment);
    let revised_rows = &[("entry.ics", "new-revision")];
    for (label, scope) in [
        (
            "origin",
            Scope {
                origin: "https://reader.imap.test:9444",
                ..SCOPE
            },
        ),
        (
            "mailbox case",
            Scope {
                mailbox: "Fixture-owner@example.invalid",
                ..SCOPE
            },
        ),
        (
            "collection",
            Scope {
                collection: "second-fixture",
                ..SCOPE
            },
        ),
    ] {
        let inventory = combined(scope, revised_rows, &[]);
        let current = snapshot(&inventory, Component::Appointment);
        assert_eq!(
            current.changes_since(Some(&previous)),
            CalendarObservation::Baseline,
            "{label}"
        );
    }

    let inventory = combined(SCOPE, revised_rows, &[]);
    let task = snapshot(&inventory, Component::Task);
    assert_eq!(
        task.changes_since(Some(&previous)),
        CalendarObservation::Baseline
    );

    let new_generation = inventory
        .monitoring_snapshot(Component::Appointment, [88; 32])
        .expect("new generation snapshot");
    assert_eq!(
        new_generation.changes_since(Some(&previous)),
        CalendarObservation::Baseline
    );
}

#[test]
fn only_complete_consistent_mixed_inventory_can_produce_a_snapshot() {
    let original = combined(
        SCOPE,
        &[("entry.ics", "prior-event-revision")],
        &[("task.ics", "prior-task-revision")],
    );
    let baseline = snapshot(&original, Component::Appointment);
    let valid_appointments = SCOPE.report(&[("entry.ics", "prior-event-revision")], false);
    let valid_tasks = SCOPE.report(&[("task.ics", "prior-task-revision")], false);
    let valid_inventory = SCOPE.report(
        &[
            ("entry.ics", "prior-event-revision"),
            ("task.ics", "prior-task-revision"),
        ],
        true,
    );
    let omitted = SCOPE.report(&[], false);
    let overlap = SCOPE.report(
        &[
            ("task.ics", "prior-task-revision"),
            ("entry.ics", "prior-event-revision"),
        ],
        false,
    );
    let contradictory = SCOPE.report(
        &[
            ("entry.ics", "other-event-revision"),
            ("task.ics", "prior-task-revision"),
        ],
        true,
    );
    let missing_parent = SCOPE.report(
        &[
            ("entry.ics", "prior-event-revision"),
            ("task.ics", "prior-task-revision"),
        ],
        false,
    );
    let truncated = &valid_inventory[..valid_inventory.len() - 4];

    for (label, appointments, tasks, inventory) in [
        (
            "missing partition row",
            omitted.as_str(),
            valid_tasks.as_str(),
            valid_inventory.as_str(),
        ),
        (
            "overlapping partitions",
            valid_appointments.as_str(),
            overlap.as_str(),
            valid_inventory.as_str(),
        ),
        (
            "contradictory revision",
            valid_appointments.as_str(),
            valid_tasks.as_str(),
            contradictory.as_str(),
        ),
        (
            "missing parent",
            valid_appointments.as_str(),
            valid_tasks.as_str(),
            missing_parent.as_str(),
        ),
        (
            "truncated inventory",
            valid_appointments.as_str(),
            valid_tasks.as_str(),
            truncated,
        ),
    ] {
        assert!(
            SCOPE.evaluate(appointments, tasks, inventory).is_err(),
            "accepted {label}"
        );
    }

    let empty = combined(SCOPE, &[], &[]);
    let current = snapshot(&empty, Component::Appointment);
    assert_eq!(
        current.changes_since(Some(&baseline)),
        CalendarObservation::Changes(vec![CalendarChange::NoLongerListed {
            member: "entry.ics",
        }])
    );
}

#[test]
fn event_only_inventory_is_appointment_only_and_does_not_continue_a_mixed_baseline() {
    let rows = &[("entry.ics", "prior-event-revision")];
    let mixed = combined(SCOPE, rows, &[]);
    let mixed_baseline = snapshot(&mixed, Component::Appointment);
    let events = event_only(rows);
    assert!(
        events
            .monitoring_snapshot(Component::Task, GENERATION)
            .is_none()
    );
    let event_baseline = snapshot(&events, Component::Appointment);
    assert_eq!(
        event_baseline.changes_since(Some(&mixed_baseline)),
        CalendarObservation::Baseline
    );
    assert_eq!(
        mixed_baseline.changes_since(Some(&event_baseline)),
        CalendarObservation::Baseline
    );

    let revised = event_only(&[("entry.ics", "new-event-revision")]);
    let current = snapshot(&revised, Component::Appointment);
    assert_eq!(
        current.changes_since(Some(&event_baseline)),
        CalendarObservation::Changes(vec![CalendarChange::Revised {
            member: "entry.ics"
        }])
    );

    let appointments = SCOPE.report(rows, false);
    let inventory = SCOPE.report(
        &[
            ("entry.ics", "prior-event-revision"),
            ("extra.ics", "extra-revision"),
        ],
        true,
    );
    assert!(
        evaluate_event_only_inventory(
            ORIGIN,
            MAILBOX,
            COLLECTION,
            appointments.as_bytes(),
            inventory.as_bytes(),
        )
        .is_err(),
        "event-only verification accepted an uncategorized member"
    );
}

#[test]
fn debug_output_redacts_canonical_member_names_and_revisions() {
    let old = combined(
        SCOPE,
        &[("fictional-removal.ics", "private-old-revision")],
        &[],
    );
    let current = combined(
        SCOPE,
        &[("fictional-addition.ics", "private-new-revision")],
        &[],
    );
    let previous = snapshot(&old, Component::Appointment);
    let current = snapshot(&current, Component::Appointment);
    let observation = current.changes_since(Some(&previous));
    let CalendarObservation::Changes(ref changes) = observation else {
        panic!("expected changes for privacy check");
    };
    assert_eq!(changes.len(), 2);
    for debug in [format!("{observation:?}"), format!("{changes:?}")] {
        for private in [
            "fictional-removal",
            "fictional-addition",
            "private-old-revision",
            "private-new-revision",
        ] {
            assert!(!debug.contains(private), "Debug exposed calendar metadata");
        }
    }
}

fn snapshot(inventory: &VerifiedInventory, component: Component) -> CalendarSnapshot {
    inventory
        .monitoring_snapshot(component, GENERATION)
        .expect("monitored component")
}

fn combined(
    scope: Scope<'_>,
    appointments: &[Member<'_>],
    tasks: &[Member<'_>],
) -> VerifiedInventory {
    let inventory: Vec<_> = tasks.iter().chain(appointments).copied().collect();
    let inventory = scope.report(&inventory, true);
    let appointments = scope.report(appointments, false);
    let tasks = scope.report(tasks, false);
    scope
        .evaluate(&appointments, &tasks, &inventory)
        .expect("complete consistent mixed inventory")
}

fn event_only(appointments: &[Member<'_>]) -> VerifiedInventory {
    let inventory = SCOPE.report(appointments, true);
    let appointments = SCOPE.report(appointments, false);
    evaluate_event_only_inventory(
        ORIGIN,
        MAILBOX,
        COLLECTION,
        appointments.as_bytes(),
        inventory.as_bytes(),
    )
    .expect("complete consistent event-only inventory")
}

#[derive(Clone, Copy)]
struct Scope<'a> {
    origin: &'a str,
    mailbox: &'a str,
    collection: &'a str,
}

impl Scope<'_> {
    fn evaluate(
        self,
        appointments: &str,
        tasks: &str,
        inventory: &str,
    ) -> Result<VerifiedInventory, ponsonby_mcp::calendar_membership::InvalidMembership> {
        evaluate_inventory(
            self.origin,
            self.mailbox,
            self.collection,
            appointments.as_bytes(),
            tasks.as_bytes(),
            inventory.as_bytes(),
        )
    }

    fn report(self, rows: &[Member<'_>], include_parent: bool) -> String {
        let mailbox = self.mailbox.replace('@', "%40");
        let base = format!("/SOGo/dav/{mailbox}/Calendar/{}/", self.collection);
        let mut responses = String::new();
        if include_parent {
            responses.push_str(&row(
                &base,
                "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype>",
            ));
        }
        for (name, etag) in rows {
            responses.push_str(&row(
                &format!("{base}{name}"),
                &format!("<d:getetag>&quot;{etag}&quot;</d:getetag>"),
            ));
        }
        format!(
            "<d:multistatus xmlns:d='DAV:' xmlns:c='urn:ietf:params:xml:ns:caldav'>{responses}</d:multistatus>"
        )
    }
}

fn row(href: &str, properties: &str) -> String {
    format!(
        "<d:response><d:href>{href}</d:href><d:propstat><d:prop>{properties}</d:prop>\
         <d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
    )
}
