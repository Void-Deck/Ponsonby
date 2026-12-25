// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ponsonby_mcp::caldav::{CalendarObservation, DiscoveryPolicy, VerifiedInventory};
use ponsonby_mcp::calendar_membership::{Component, InvalidMembership};
use rustls::{RootCertStore, ServerConfig};

use super::event_only_report::{FIRST_NAME, event_snapshot, parse_event_fixture};
use super::inventory_transport::{
    AuthorizationChange, Exchange, Request, home_with, scripted_peer_for_collection, xml_exchange,
};
use super::transport::{
    AUTHORIZATION, IO_LIMIT, account, fixtures, listener, no_connection_after, response,
};
use super::{
    BIND, EVENT_COMPONENTS, HOME, NAMED_EVENTS, ORIGIN, READ_POLICY, SOURCE_ABSENT, USERNAME,
    candidate, multistatus, row,
};

const DISPLAY_NAME: &str = "Fictional legacy events";

fn private_events() -> String {
    candidate(NAMED_EVENTS, DISPLAY_NAME).replace(BIND, "")
}

fn event_only_script() -> Vec<Exchange> {
    let home = home_with(&private_events());
    let [events, inventory] = event_snapshot();
    vec![
        xml_exchange(Request::Home, &home),
        xml_exchange(Request::EventReport, &events),
        xml_exchange(Request::Inventory, &inventory),
        xml_exchange(Request::Home, &home),
    ]
}

fn event_only_inventory_script() -> Vec<Exchange> {
    let home = home_with(&private_events());
    let collection = format!("{HOME}{NAMED_EVENTS}/");
    let parent = row(
        &collection,
        "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype>",
        "",
    );
    let event = row(
        &format!("{collection}{FIRST_NAME}"),
        "<d:getetag>&quot;monitor-revision&quot;</d:getetag>",
        "",
    );
    let appointments = multistatus(&[&event]);
    let inventory = multistatus(&[&event, &parent]);
    vec![
        xml_exchange(Request::Home, &home),
        xml_exchange(Request::Appointments, &appointments),
        xml_exchange(Request::Inventory, &inventory),
        xml_exchange(Request::Home, &home),
    ]
}

async fn read_event_only_inventory(
    tls: &Arc<ServerConfig>,
    roots: &RootCertStore,
    script: Vec<Exchange>,
    withdraw_at: Option<usize>,
) -> Result<VerifiedInventory, InvalidMembership> {
    let (listener, current, peer) = scripted_peer_for_collection(
        tls,
        NAMED_EVENTS,
        script,
        withdraw_at.map(AuthorizationChange::WithdrawBeforeResponse),
    );
    let account = account(roots, listener.local_addr().expect("socket address").port());
    let result = tokio::time::timeout(
        IO_LIMIT,
        account.event_only_inventory(READ_POLICY, NAMED_EVENTS, || current.load(Ordering::SeqCst)),
    )
    .await;
    peer.join().expect("complete event-only metadata exchange");
    no_connection_after(&listener);
    result.expect("bounded event-only inventory")
}

#[tokio::test(flavor = "current_thread")]
async fn monitors_event_only_appointments_with_etags_and_no_task_or_content_read() {
    let (tls, roots, _) = fixtures();
    let verified = read_event_only_inventory(&tls, &roots, event_only_inventory_script(), None)
        .await
        .expect("verified event-only inventory");
    assert_eq!(
        verified.component(FIRST_NAME, "\"monitor-revision\""),
        Some(Component::Appointment)
    );
    let generation = [73; 32];
    let snapshot = verified
        .monitoring_snapshot(Component::Appointment, generation)
        .expect("appointment monitoring");
    assert_eq!(snapshot.changes_since(None), CalendarObservation::Baseline);
    assert!(
        verified
            .monitoring_snapshot(Component::Task, generation)
            .is_none(),
        "an event-only observation offered a task snapshot"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn withdrawal_during_event_only_monitoring_stops_reads_and_withholds_inventory() {
    let (tls, roots, _) = fixtures();
    for withdraw_at in [2, 4] {
        let mut script = event_only_inventory_script();
        script.truncate(withdraw_at);
        let result = read_event_only_inventory(&tls, &roots, script, Some(withdraw_at)).await;
        assert!(
            result.is_err(),
            "released inventory after withdrawal at exchange {withdraw_at}"
        );
    }
}

async fn read_events<T>(
    tls: &Arc<ServerConfig>,
    roots: &RootCertStore,
    script: Vec<Exchange>,
    authorization_change: Option<AuthorizationChange>,
    mut parse: impl FnMut(&AtomicBool, &str, &str, &str) -> Option<T>,
) -> Result<Vec<T>, InvalidMembership> {
    let (listener, current, peer) =
        scripted_peer_for_collection(tls, NAMED_EVENTS, script, authorization_change);
    let account = account(roots, listener.local_addr().expect("socket address").port());
    let result = tokio::time::timeout(
        IO_LIMIT,
        account.event_only_report(
            READ_POLICY,
            NAMED_EVENTS,
            || current.load(Ordering::SeqCst),
            |name, etag, body| parse(&current, name, etag, body),
        ),
    )
    .await;
    peer.join()
        .expect("complete event-only DAV request sequence");
    no_connection_after(&listener);
    result.expect("bounded event-only DAV report")
}

#[tokio::test(flavor = "current_thread")]
async fn reads_a_private_event_only_calendar_with_one_vevent_report_and_no_task_query() {
    let (tls, roots, _) = fixtures();
    let mut events = read_events(
        &tls,
        &roots,
        event_only_script(),
        None,
        |_, name, etag, body| parse_event_fixture(name, etag, body),
    )
    .await
    .expect("valid private event-only DAV evidence");
    events.sort_unstable();
    assert_eq!(events, [FIRST_NAME, "second.ics"]);
}

#[tokio::test(flavor = "current_thread")]
async fn refuses_missing_history_configured_combined_ids_and_withdrawn_authority_before_io() {
    let (_, roots, _) = fixtures();
    let listener = listener();
    let account = account(
        &roots,
        listener.local_addr().expect("socket address").port(),
    );
    let no_history = DiscoveryPolicy {
        unrestricted_history: false,
        ..READ_POLICY
    };
    for (policy, current) in [
        (no_history, true),
        (READ_POLICY, false),
        (
            DiscoveryPolicy {
                confirmed_combined: Some(NAMED_EVENTS),
                ..READ_POLICY
            },
            true,
        ),
        (
            DiscoveryPolicy {
                confirmed_combined: Some("unrelated-combined"),
                ..READ_POLICY
            },
            true,
        ),
    ] {
        let result = tokio::time::timeout(
            IO_LIMIT,
            account.event_only_report::<()>(
                policy,
                NAMED_EVENTS,
                || current,
                |_, _, _| panic!("missing prerequisites permitted an event parser call"),
            ),
        )
        .await;
        assert!(matches!(result, Ok(Err(_))));
        no_connection_after(&listener);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn requires_exact_event_only_private_eligibility_on_both_home_checks() {
    let (tls, roots, _) = fixtures();
    let events = private_events();
    let cases = [
        (
            "same native ID allows tasks",
            events.replace(
                EVENT_COMPONENTS,
                "<c:comp name='VEVENT'/><c:comp name='VTODO'/>",
            ),
        ),
        (
            "same display name belongs to a different native ID",
            candidate("replacement", DISPLAY_NAME),
        ),
        (
            "same native ID exposes public availability",
            events.replace("<c:transparent/>", "<c:opaque/>"),
        ),
        (
            "same native ID lacks subscription evidence",
            events.replace(SOURCE_ABSENT, ""),
        ),
    ];
    for (case, calendar) in cases {
        let home = home_with(&calendar);
        for opening in [true, false] {
            let mut script = event_only_script();
            if opening {
                script.truncate(1);
            }
            *script.last_mut().expect("opening or closing home check") =
                xml_exchange(Request::Home, &home);
            let result = read_events::<()>(&tls, &roots, script, None, |_, _, _, _| {
                panic!("unverified privacy reached the parser for {case}");
            })
            .await;
            assert!(result.is_err(), "{case} at opening check={opening}");
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn does_not_follow_a_redirect_from_the_event_report() {
    let (tls, roots, _) = fixtures();
    let mut script = event_only_script();
    script.truncate(2);
    script[1] = Exchange {
        request: Request::EventReport,
        response: response("307 Temporary Redirect", "Location: /elsewhere\r\n", ""),
    };
    let result = read_events::<()>(&tls, &roots, script, None, |_, _, _, _| {
        panic!("an event parser call followed a provider redirect");
    })
    .await;
    assert!(result.is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn withdrawing_authority_at_any_exchange_prevents_all_parser_calls() {
    let (tls, roots, _) = fixtures();
    for completed in 1..=event_only_script().len() {
        let mut script = event_only_script();
        script.truncate(completed);
        let result = read_events::<()>(
            &tls,
            &roots,
            script,
            Some(AuthorizationChange::WithdrawBeforeResponse(completed)),
            |_, _, _, _| panic!("authority lost at exchange {completed} still reached the parser"),
        )
        .await;
        assert!(result.is_err(), "withdrew during exchange {completed}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn withdrawing_authority_inside_the_parser_blocks_further_parsing_and_delivery() {
    let (tls, roots, _) = fixtures();
    for withdraw_at in [1, 2] {
        let mut parsed = 0;
        let result = read_events(
            &tls,
            &roots,
            event_only_script(),
            None,
            |current, name, etag, body| {
                assert!(current.load(Ordering::SeqCst));
                let event = parse_event_fixture(name, etag, body)?;
                parsed += 1;
                if parsed == withdraw_at {
                    current.store(false, Ordering::SeqCst);
                }
                Some(event)
            },
        )
        .await;
        assert_eq!(parsed, withdraw_at);
        assert!(
            result.is_err(),
            "released an event after parser withdrew authority"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn withdrawing_authority_during_tls_prevents_any_authenticated_http_payload() {
    let (tls, roots, _) = fixtures();
    for exchange in 1..=event_only_script().len() {
        for current in [true, false] {
            let result = read_events(
                &tls,
                &roots,
                event_only_script(),
                Some(AuthorizationChange::AfterClientHello { exchange, current }),
                |_, name, etag, body| {
                    assert!(current, "withdrawn authority reached the event parser");
                    parse_event_fixture(name, etag, body)
                },
            )
            .await;
            if current {
                let mut events = result.expect("allowed report through the same TLS checkpoint");
                events.sort_unstable();
                assert_eq!(events, [FIRST_NAME, "second.ics"]);
            } else {
                let error = result.expect_err("withdrawal must withhold the report");
                for rendered in [error.to_string(), format!("{error:?}")] {
                    for private in [ORIGIN, USERNAME, NAMED_EVENTS, DISPLAY_NAME, AUTHORIZATION] {
                        assert!(
                            !rendered.contains(private),
                            "disclosed private DAV evidence"
                        );
                    }
                }
            }
        }
    }
}
