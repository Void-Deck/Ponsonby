// SPDX-License-Identifier: AGPL-3.0-only

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use ponsonby_mcp::caldav::{CalDavAccount, DiscoveryPolicy, ManagedTask};
use ponsonby_mcp::calendar_membership::InvalidMembership;
use roxmltree::{Document, Node};
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};

use super::inventory::{COLLECTION, TASK, TASK_ETAG, collection_path};
use super::inventory_transport::{home_with, mixed_calendar};
use super::task_report::{CALENDAR, UID, target, task_reports};
use super::transport::{
    AUTHORIZATION, IO_LIMIT, accept_tls, account, fixtures, listener, no_connection_after, response,
};
use super::{HOME, READ_POLICY, candidate, multistatus};

const DAV: &str = "DAV:";
const CALDAV: &str = "urn:ietf:params:xml:ns:caldav";
const POLICY: DiscoveryPolicy<'static> = DiscoveryPolicy {
    confirmed_combined: Some(COLLECTION),
    ..READ_POLICY
};

#[derive(Clone, Copy)]
enum Request {
    Home,
    TaskMembership,
    TaskContent,
}

struct Exchange {
    request: Request,
    response: String,
}

fn xml_exchange(request: Request, xml: &str) -> Exchange {
    Exchange {
        request,
        response: response(
            "207 Multi-Status",
            "Content-Type: application/xml; charset=UTF-8\r\n",
            xml,
        ),
    }
}

fn script() -> Vec<Exchange> {
    let home = home_with(&mixed_calendar());
    let [membership, matches] = task_reports();
    vec![
        xml_exchange(Request::Home, &home),
        xml_exchange(Request::TaskMembership, &membership),
        xml_exchange(Request::TaskContent, &matches),
        xml_exchange(Request::Home, &home),
    ]
}

fn children<'a, 'input>(parent: Node<'a, 'input>) -> Vec<Node<'a, 'input>> {
    parent.children().filter(Node::is_element).collect()
}

fn verify_query(xml: &str, request: Request) {
    let document = Document::parse(xml).expect("well-formed CalDAV request");
    let root = document.root_element();
    assert!(!document.descendants().any(|node| {
        node.is_element()
            && matches!(
                node.tag_name().name(),
                "allprop" | "propname" | "time-range" | "expand" | "limit-recurrence-set"
            )
    }));
    let fields = children(root);
    if matches!(request, Request::Home) {
        assert!(root.has_tag_name((DAV, "propfind")));
        let [properties] = fields.as_slice() else {
            panic!("expected a DAV home property list");
        };
        assert!(properties.has_tag_name((DAV, "prop")));
        assert!(!document.descendants().any(|node| {
            node.is_element()
                && matches!(
                    node.tag_name().name(),
                    "calendar-data" | "getetag" | "filter"
                )
        }));
        for tag in [
            (DAV, "acl"),
            (CALDAV, "supported-calendar-component-set"),
            (CALDAV, "schedule-calendar-transp"),
        ] {
            assert!(properties.children().any(|node| node.has_tag_name(tag)));
        }
        return;
    }

    assert!(root.has_tag_name((CALDAV, "calendar-query")));
    let [properties, filter] = fields.as_slice() else {
        panic!("expected a CalDAV property list and component filter");
    };
    let has_content = matches!(request, Request::TaskContent);
    assert!(properties.has_tag_name((DAV, "prop")));
    let requested = children(*properties);
    let etags = requested
        .iter()
        .filter(|node| node.has_tag_name((DAV, "getetag")));
    assert_eq!(etags.count(), 1);
    assert_eq!(requested.len(), if has_content { 2 } else { 1 });
    if has_content {
        let data = requested
            .iter()
            .find(|node| node.has_tag_name((CALDAV, "calendar-data")))
            .expect("the exact request must ask for calendar data");
        assert!(
            children(*data).is_empty(),
            "calendar data must not be projected"
        );
        assert!(
            !data
                .children()
                .any(|node| node.is_text()
                    && node.text().is_some_and(|text| !text.trim().is_empty()))
        );
    }
    assert!(filter.has_tag_name((CALDAV, "filter")));
    let calendars = children(*filter);
    let [calendar] = calendars.as_slice() else {
        panic!("expected exactly one VCALENDAR filter");
    };
    assert!(calendar.has_tag_name((CALDAV, "comp-filter")));
    assert_eq!(calendar.attribute("name"), Some("VCALENDAR"));
    let components = children(*calendar);
    let [component] = components.as_slice() else {
        panic!("expected exactly one VTODO filter");
    };
    assert!(component.has_tag_name((CALDAV, "comp-filter")));
    assert_eq!(component.attribute("name"), Some("VTODO"));
    let task_filters = children(*component);
    if has_content {
        let [property] = task_filters.as_slice() else {
            panic!("expected only the generated UID filter");
        };
        assert!(property.has_tag_name((CALDAV, "prop-filter")));
        assert_eq!(property.attribute("name"), Some("UID"));
        let comparators = children(*property);
        let [comparison] = comparators.as_slice() else {
            panic!("expected one UID comparison");
        };
        assert!(comparison.has_tag_name((CALDAV, "text-match")));
        assert_eq!(comparison.attribute("collation"), Some("i;octet"));
        assert!(matches!(
            comparison.attribute("negate-condition"),
            None | Some("no")
        ));
        assert!(children(*comparison).is_empty());
        assert_eq!(comparison.text(), Some(UID));
    } else {
        assert!(
            task_filters.is_empty(),
            "membership must cover all VTODO members"
        );
    }
}

fn verify_request(
    stream: &mut BufReader<StreamOwned<ServerConnection, TcpStream>>,
    request: Request,
) {
    let collection = collection_path();
    let (method, path) = match request {
        Request::Home => ("PROPFIND", HOME),
        Request::TaskMembership | Request::TaskContent => ("REPORT", collection.as_str()),
    };
    let mut line = String::new();
    stream.read_line(&mut line).expect("read DAV request line");
    assert!(line.split_ascii_whitespace().eq([method, path, "HTTP/1.1"]));
    assert!(stream.get_ref().conn.server_name() == Some("reader.imap.test"));
    let mut host = None;
    let mut depth = None;
    let mut authorization = None;
    let mut length = None;
    for _ in 0..32 {
        line.clear();
        stream.read_line(&mut line).expect("read DAV header");
        if line == "\r\n" {
            break;
        }
        let (name, value) = line.split_once(':').expect("well-formed DAV header");
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "host" => assert!(host.replace(value == "reader.imap.test:9443").is_none()),
            "depth" => assert!(depth.replace(value == "1").is_none()),
            "authorization" => assert!(authorization.replace(value == AUTHORIZATION).is_none()),
            "content-length" => assert!(length.replace(value.parse::<usize>().ok()).is_none()),
            _ => {}
        }
    }
    assert!(
        line == "\r\n" && host == Some(true) && depth == Some(true) && authorization == Some(true)
    );
    let length = length.flatten().expect("expected a DAV request length");
    assert!((1..4096).contains(&length));
    let mut body = vec![0; length];
    stream
        .read_exact(&mut body)
        .expect("complete DAV request body");
    verify_query(
        std::str::from_utf8(&body).expect("UTF-8 DAV request"),
        request,
    );
}

async fn read_task<T>(
    tls: &Arc<ServerConfig>,
    roots: &RootCertStore,
    script: Vec<Exchange>,
    withdraw_after: Option<usize>,
    withdraw_in_parser: bool,
    parse: impl FnOnce(&str, &str, &str) -> Option<(String, T)>,
) -> Result<T, InvalidMembership> {
    let listener = listener();
    let peer_listener = listener.try_clone().expect("duplicate private listener");
    let tls = Arc::clone(tls);
    let current = Arc::new(AtomicBool::new(true));
    let provider_current = Arc::clone(&current);
    let peer = thread::spawn(move || {
        for (index, exchange) in script.into_iter().enumerate() {
            let mut stream = BufReader::new(accept_tls(&peer_listener, Arc::clone(&tls)));
            verify_request(&mut stream, exchange.request);
            if withdraw_after == Some(index + 1) {
                provider_current.store(false, Ordering::SeqCst);
            }
            let mut stream = stream.into_inner();
            if stream.write_all(exchange.response.as_bytes()).is_ok() {
                stream.conn.send_close_notify();
                let _ = stream.flush();
            }
        }
    });
    let account = account(roots, listener.local_addr().expect("socket address").port());
    let result = tokio::time::timeout(
        IO_LIMIT,
        account.task_report(
            POLICY,
            COLLECTION,
            target(),
            || current.load(Ordering::SeqCst),
            |name, etag, body| {
                let value = parse(name, etag, body);
                if withdraw_in_parser {
                    current.store(false, Ordering::SeqCst);
                }
                value
            },
        ),
    )
    .await;
    peer.join().expect("complete DAV request sequence");
    no_connection_after(&listener);
    result.expect("task report must finish without further requests")
}

#[tokio::test(flavor = "current_thread")]
async fn task_reports_request_only_current_membership_then_exact_uid_content() {
    let (tls, roots, _) = fixtures();
    let mut calls = 0;
    let result = read_task(&tls, &roots, script(), None, false, |name, etag, body| {
        calls += 1;
        assert_eq!((name, etag, body), (TASK, TASK_ETAG, CALENDAR));
        Some((UID.to_owned(), 83))
    })
    .await;
    assert_eq!(calls, 1);
    assert!(matches!(result, Ok(83)));
}

#[tokio::test(flavor = "current_thread")]
async fn invalid_input_or_ineligible_policy_fails_before_networking() {
    let (_, roots, _) = fixtures();
    let listener = listener();
    let account = account(
        &roots,
        listener.local_addr().expect("socket address").port(),
    );
    for (policy, collection, task, current) in [
        (READ_POLICY, COLLECTION, target(), true),
        (POLICY, "elsewhere", target(), true),
        (
            DiscoveryPolicy {
                unrestricted_history: false,
                ..POLICY
            },
            COLLECTION,
            target(),
            true,
        ),
        (POLICY, COLLECTION, target(), false),
        (
            POLICY,
            COLLECTION,
            ManagedTask {
                name: "../task.ics",
                uid: UID,
            },
            true,
        ),
        (
            POLICY,
            COLLECTION,
            ManagedTask {
                name: TASK,
                uid: &UID[..42],
            },
            true,
        ),
    ] {
        let result = tokio::time::timeout(
            IO_LIMIT,
            account.task_report::<()>(
                policy,
                collection,
                task,
                || current,
                |_, _, _| panic!("parser called without current authority and a valid target"),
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
        master.task_report::<()>(
            POLICY,
            COLLECTION,
            target(),
            || true,
            |_, _, _| panic!("parser called for a master login"),
        ),
    )
    .await;
    assert!(matches!(result, Ok(Err(_))));
    no_connection_after(&listener);
}

#[tokio::test(flavor = "current_thread")]
async fn missing_task_membership_never_requests_content() {
    let (tls, roots, _) = fixtures();
    let mut exchanges = script();
    exchanges.truncate(2);
    exchanges[1] = xml_exchange(Request::TaskMembership, &multistatus(&[]));
    let result = read_task::<()>(&tls, &roots, exchanges, None, false, |_, _, _| {
        panic!("an absent VTODO member cannot reach the parser")
    })
    .await;
    assert!(result.is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn withdrawn_authority_during_each_exchange_prevents_next_request_and_parsing() {
    let (tls, roots, _) = fixtures();
    for completed in 1..=4 {
        let mut exchanges = script();
        exchanges.truncate(completed);
        let result = read_task::<()>(
            &tls,
            &roots,
            exchanges,
            Some(completed),
            false,
            |_, _, _| panic!("task parser called after authority was withdrawn"),
        )
        .await;
        assert!(result.is_err(), "withdrawal during exchange {completed}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn verifies_mixed_collection_privacy_before_requests_and_after_content() {
    let (tls, roots, _) = fixtures();
    let shared = mixed_calendar().replace("<c:transparent/>", "<c:opaque/>");
    let event_only = candidate(COLLECTION, "Fictional event-only calendar");
    for (index, calendar) in [(0, event_only), (0, shared.clone()), (3, shared)] {
        let mut exchanges = script();
        exchanges.truncate(index + 1);
        exchanges[index] = xml_exchange(Request::Home, &home_with(&calendar));
        let result = read_task::<()>(&tls, &roots, exchanges, None, false, |_, _, _| {
            panic!("task parser called without confirmed, current privacy")
        })
        .await;
        assert!(result.is_err());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn refuses_redirects_without_following_them_or_switching_to_get() {
    let (tls, roots, _) = fixtures();
    let mut exchanges = script();
    exchanges.truncate(3);
    exchanges[2].response = response(
        "307 Temporary Redirect",
        "Location: /other/task.ics\r\n",
        "",
    );
    let result = read_task::<()>(&tls, &roots, exchanges, None, false, |_, _, _| {
        panic!("task parser called after a provider redirect")
    })
    .await;
    assert!(result.is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn successful_projection_is_discarded_if_authority_changes_during_parsing() {
    let (tls, roots, _) = fixtures();
    let mut calls = 0;
    let result = read_task(&tls, &roots, script(), None, true, |_, _, _| {
        calls += 1;
        Some((UID.to_owned(), 83))
    })
    .await;
    assert_eq!(calls, 1);
    assert!(result.is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn unauthenticated_tls_peer_never_receives_dav_requests_or_credentials() {
    let (untrusted, _, _) = fixtures();
    let (_, unrelated_roots, _) = fixtures();
    let listener = listener();
    let account = account(
        &unrelated_roots,
        listener.local_addr().expect("socket address").port(),
    );
    let peer_listener = listener.try_clone().expect("duplicate private listener");
    let peer = thread::spawn(move || {
        let mut stream = accept_tls(&peer_listener, untrusted);
        assert!(!matches!(stream.read(&mut [0]), Ok(1..)));
    });
    let result = tokio::time::timeout(
        IO_LIMIT,
        account.task_report::<()>(
            POLICY,
            COLLECTION,
            target(),
            || true,
            |_, _, _| panic!("task parser called for an unauthenticated TLS peer"),
        ),
    )
    .await;
    peer.join()
        .expect("untrusted handshake must disclose no DAV data");
    assert!(matches!(result, Ok(Err(_))));
    no_connection_after(&listener);
}
