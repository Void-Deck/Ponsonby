// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;
use std::sync::atomic::Ordering;

use ponsonby_mcp::caldav::{CalDavAccount, DiscoveryPolicy};
use ponsonby_mcp::calendar_membership::InvalidMembership;
use rustls::{RootCertStore, ServerConfig};

use super::READ_POLICY;
use super::event_report::{CALENDAR, complete_event_snapshot};
use super::inventory::{APPOINTMENT, APPOINTMENT_ETAG, COLLECTION};
use super::inventory_transport::{
    Exchange, Request, exchanges, home_with, mixed_calendar, scripted_peer, xml_exchange,
};
use super::transport::{IO_LIMIT, account, fixtures, listener, no_connection_after, response};

const COMBINED_POLICY: DiscoveryPolicy<'static> = DiscoveryPolicy {
    confirmed_combined: Some(COLLECTION),
    ..READ_POLICY
};

fn event_script() -> Vec<Exchange> {
    let mut script = exchanges();
    let [events, _, _] = complete_event_snapshot();
    script[1] = xml_exchange(Request::EventReport, &events);
    script
}

async fn read_events<T>(
    tls: &Arc<ServerConfig>,
    roots: &RootCertStore,
    script: Vec<Exchange>,
    withdraw_after: Option<usize>,
    mut parse: impl FnMut(&str, &str, &str) -> Option<T>,
    withdraw_in_parser: bool,
) -> Result<Vec<T>, InvalidMembership> {
    let (listener, current, peer) = scripted_peer(tls, script, withdraw_after);
    let account = account(roots, listener.local_addr().expect("socket address").port());
    let result = tokio::time::timeout(
        IO_LIMIT,
        account.event_report(
            COMBINED_POLICY,
            COLLECTION,
            || current.load(Ordering::SeqCst),
            |name, etag, data| {
                let parsed = parse(name, etag, data);
                if withdraw_in_parser {
                    current.store(false, Ordering::SeqCst);
                }
                parsed
            },
        ),
    )
    .await;
    peer.join().expect("complete DAV request sequence");
    no_connection_after(&listener);
    result.expect("complete the event report without further connections")
}

#[tokio::test(flavor = "current_thread")]
async fn only_the_event_report_requests_data_and_passes_one_verified_event_to_the_parser() {
    let (tls, roots, _) = fixtures();
    let mut calls = 0;
    let result = read_events(
        &tls,
        &roots,
        event_script(),
        None,
        |name, etag, body| {
            calls += 1;
            assert_eq!(
                (name, etag, body),
                (APPOINTMENT, APPOINTMENT_ETAG, CALENDAR)
            );
            Some(17)
        },
        false,
    )
    .await;
    assert_eq!(calls, 1);
    assert!(matches!(result, Ok(values) if values == [17]));
}

#[tokio::test(flavor = "current_thread")]
async fn refuses_event_reads_without_confirmed_eligibility_history_and_current_authority() {
    let (_, roots, _) = fixtures();
    let listener = listener();
    let port = listener.local_addr().expect("socket address").port();
    let account = account(&roots, port);
    for (policy, collection, current) in [
        (READ_POLICY, COLLECTION, true),
        (COMBINED_POLICY, "another-collection", true),
        (
            DiscoveryPolicy {
                unrestricted_history: false,
                ..COMBINED_POLICY
            },
            COLLECTION,
            true,
        ),
        (COMBINED_POLICY, COLLECTION, false),
    ] {
        let result = tokio::time::timeout(
            IO_LIMIT,
            account.event_report::<()>(
                policy,
                collection,
                || current,
                |_, _, _| panic!("event parser called without authorization"),
            ),
        )
        .await;
        assert!(matches!(result, Ok(Err(_))));
        no_connection_after(&listener);
    }

    let master = CalDavAccount {
        username: "fixture-owner@example.invalid*fixture-master",
        ..account
    };
    let result = tokio::time::timeout(
        IO_LIMIT,
        master.event_report::<()>(
            COMBINED_POLICY,
            COLLECTION,
            || true,
            |_, _, _| panic!("event parser called for a master login"),
        ),
    )
    .await;
    assert!(matches!(result, Ok(Err(_))));
    no_connection_after(&listener);
}

#[tokio::test(flavor = "current_thread")]
async fn authority_withdrawal_during_each_exchange_prevents_all_parser_calls() {
    let (tls, roots, _) = fixtures();
    for completed in 1..=5 {
        let mut script = event_script();
        script.truncate(completed);
        let result = read_events::<()>(
            &tls,
            &roots,
            script,
            Some(completed),
            |_, _, _| {
                panic!("event parser called after authority withdrawal");
            },
            false,
        )
        .await;
        assert!(
            result.is_err(),
            "lost authority during exchange {completed}"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn changed_provider_privacy_blocks_the_parser_even_after_event_data_arrives() {
    let (tls, roots, _) = fixtures();
    let published = mixed_calendar().replace("<c:transparent/>", "<c:opaque/>");
    let home = home_with(&published);
    for index in [0, 4] {
        let mut script = event_script();
        script.truncate(index + 1);
        script[index] = xml_exchange(Request::Home, &home);
        let result = read_events::<()>(
            &tls,
            &roots,
            script,
            None,
            |_, _, _| {
                panic!("event parser called for a nonprivate calendar");
            },
            false,
        )
        .await;
        assert!(result.is_err());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn does_not_follow_an_event_report_redirect_or_attempt_another_request() {
    let (tls, roots, _) = fixtures();
    let mut script = event_script();
    script.truncate(2);
    script[1] = Exchange {
        request: Request::EventReport,
        response: response("307 Temporary Redirect", "Location: /elsewhere\r\n", ""),
    };
    let result = read_events::<()>(
        &tls,
        &roots,
        script,
        None,
        |_, _, _| {
            panic!("event parser called after a provider redirect");
        },
        false,
    )
    .await;
    assert!(result.is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn successful_parse_does_not_return_if_authority_was_withdrawn_during_processing() {
    let (tls, roots, _) = fixtures();
    let mut calls = 0;
    let result = read_events(
        &tls,
        &roots,
        event_script(),
        None,
        |_, _, _| {
            calls += 1;
            Some(17)
        },
        true,
    )
    .await;
    assert_eq!(calls, 1);
    assert!(result.is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn search_adapter_projects_only_the_verified_collection_and_checks_current_authority() {
    use ponsonby_mcp::event_calendar::{EventAccess, EventDetails, EventOccurrence};
    use ponsonby_mcp::universal_search::{CalendarGrant, CalendarRequest};

    let (tls, roots, _) = fixtures();
    for (location, withdraw, overflow) in [
        (false, false, false),
        (true, false, false),
        (true, true, false),
        (true, false, true),
    ] {
        let (listener, current, peer) = scripted_peer(&tls, event_script(), None);
        let account = account(
            &roots,
            listener.local_addr().expect("socket address").port(),
        );
        let request = CalendarRequest {
            calendar: CalendarGrant {
                collection: COLLECTION,
                zone: "Asia/Kathmandu",
                location,
            },
            start_ms: 0,
            end_ms: 10_000,
        };
        let mut expanded = 0;
        let mut identified = 0;
        let result = tokio::time::timeout(
            IO_LIMIT,
            request.read(
                &account,
                COMBINED_POLICY,
                || current.load(Ordering::SeqCst),
                |data, access, zone| {
                    expanded += 1;
                    assert_eq!(data, CALENDAR);
                    assert_eq!(zone, "Asia/Kathmandu");
                    if location {
                        assert!(matches!(access, EventAccess::DetailsWithLocation));
                    } else {
                        assert!(matches!(access, EventAccess::Details));
                    }
                    let quantity = if overflow { 4097 } else { 2 };
                    let events = (0..quantity)
                        .map(|index| EventOccurrence {
                            start_ms: index,
                            end_ms: index + 1000,
                            busy: true,
                            all_day: false,
                            details: Some(EventDetails {
                                title: "Synthetic appointment".into(),
                                location: location.then(|| "Synthetic room".into()),
                            }),
                        })
                        .collect();
                    Some(("fixture-event@example.invalid".into(), events))
                },
                |name, etag, uid, event| {
                    identified += 1;
                    assert_eq!(
                        (name, etag, uid),
                        (
                            APPOINTMENT,
                            APPOINTMENT_ETAG,
                            "fixture-event@example.invalid"
                        )
                    );
                    if withdraw {
                        current.store(false, Ordering::SeqCst);
                    }
                    Some((
                        format!("event-{}", event.start_ms),
                        format!("revision-{}", event.start_ms),
                    ))
                },
            ),
        )
        .await
        .expect("bounded verified DAV read");
        peer.join().expect("complete scripted DAV request sequence");
        no_connection_after(&listener);
        assert_eq!(expanded, 1);
        if withdraw || overflow {
            assert!(result.is_none(), "unsafe DAV projection was released");
        } else {
            let matches = result.expect("complete current DAV evidence");
            assert_eq!(identified, 2);
            assert_eq!(matches.len(), 2);
            assert_eq!(matches[0].reference, "event-0");
            assert_eq!(matches[1].revision, "revision-1");
            assert_eq!(
                matches[0]
                    .event
                    .details
                    .as_ref()
                    .expect("event details")
                    .location
                    .as_deref(),
                location.then_some("Synthetic room")
            );
        }
    }
}
