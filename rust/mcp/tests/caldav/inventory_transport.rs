// SPDX-License-Identifier: AGPL-3.0-only

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use ponsonby_mcp::caldav::{CalDavAccount, DiscoveryPolicy, VerifiedInventory};
use ponsonby_mcp::calendar_membership::{Component, InvalidMembership};
use roxmltree::{Document, Node};
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};

use super::inventory::{
    APPOINTMENT, APPOINTMENT_ETAG, COLLECTION, TASK, TASK_ETAG, complete_snapshot,
};
use super::transport::{
    AUTHORIZATION, IO_LIMIT, accept_tls, account, fixtures, listener, no_connection_after, response,
};
use super::{EVENT_COMPONENTS, HOME, READ_POLICY, candidate, home_row, multistatus};

const DAV: &str = "DAV:";
const CALDAV: &str = "urn:ietf:params:xml:ns:caldav";
const COMBINED_POLICY: DiscoveryPolicy<'static> = DiscoveryPolicy {
    confirmed_combined: Some(COLLECTION),
    ..READ_POLICY
};

#[derive(Clone, Copy)]
pub(super) enum Request {
    Home,
    Appointments,
    EventReport,
    Tasks,
    Inventory,
}

pub(super) struct Exchange {
    pub(super) request: Request,
    pub(super) response: String,
}

pub(super) fn xml_exchange(request: Request, xml: &str) -> Exchange {
    Exchange {
        request,
        response: response(
            "207 Multi-Status",
            "Content-Type: application/xml; charset=UTF-8\r\n",
            xml,
        ),
    }
}

pub(super) fn mixed_calendar() -> String {
    candidate(COLLECTION, "Fictional calendar inventory").replace(
        EVENT_COMPONENTS,
        "<c:comp name='VEVENT'/><c:comp name='VTODO'/>",
    )
}

pub(super) fn home_with(calendar: &str) -> String {
    multistatus(&[&home_row(), calendar])
}

pub(super) fn exchanges() -> Vec<Exchange> {
    let home = home_with(&mixed_calendar());
    let [appointments, tasks, inventory] = complete_snapshot();
    vec![
        xml_exchange(Request::Home, &home),
        xml_exchange(Request::Appointments, &appointments),
        xml_exchange(Request::Tasks, &tasks),
        xml_exchange(Request::Inventory, &inventory),
        xml_exchange(Request::Home, &home),
    ]
}

fn children<'a, 'input>(node: Node<'a, 'input>) -> Vec<Node<'a, 'input>> {
    node.children().filter(Node::is_element).collect()
}

fn assert_only_etag(prop: Node<'_, '_>) {
    let fields = children(prop);
    assert!(prop.has_tag_name((DAV, "prop")));
    assert!(
        matches!(fields.as_slice(), [etag] if etag.has_tag_name((DAV, "getetag")) && children(*etag).is_empty())
    );
}

fn assert_event_properties(prop: Node<'_, '_>) {
    assert!(prop.has_tag_name((DAV, "prop")));
    let fields = children(prop);
    assert_eq!(
        fields.len(),
        2,
        "event query must request exactly two properties"
    );
    for tag in [(DAV, "getetag"), (CALDAV, "calendar-data")] {
        let mut matches = fields.iter().filter(|node| node.has_tag_name(tag));
        let property = matches.next().expect("expected event REPORT property");
        assert!(matches.next().is_none());
        assert!(
            children(*property).is_empty(),
            "expected full calendar data without projection"
        );
        assert!(
            !property
                .children()
                .any(|node| node.is_text()
                    && node.text().is_some_and(|text| !text.trim().is_empty()))
        );
    }
}

fn verify_query(xml: &str, request: Request) {
    let document = Document::parse(xml).expect("well-formed DAV request metadata");
    let root = document.root_element();
    let fields = children(root);
    let forbidden = document.descendants().any(|node| {
        node.is_element()
            && (matches!(node.tag_name().name(), "allprop" | "propname")
                || (node.tag_name().name() == "calendar-data"
                    && !matches!(request, Request::EventReport)))
    });
    assert!(!forbidden, "metadata probe requested broader data");
    match request {
        Request::Home => {
            assert!(root.has_tag_name((DAV, "propfind")));
            let [properties] = fields.as_slice() else {
                panic!("expected a DAV home property list");
            };
            assert!(properties.has_tag_name((DAV, "prop")));
            for (namespace, name) in [
                (DAV, "acl"),
                (CALDAV, "supported-calendar-component-set"),
                (CALDAV, "schedule-calendar-transp"),
            ] {
                assert!(
                    properties
                        .children()
                        .any(|node| node.has_tag_name((namespace, name))),
                    "home recheck must request current eligibility and privacy metadata"
                );
            }
        }
        Request::Inventory => {
            assert!(root.has_tag_name((DAV, "propfind")));
            let [properties] = fields.as_slice() else {
                panic!("expected an independent DAV inventory property list");
            };
            assert_only_etag(*properties);
        }
        Request::Appointments | Request::EventReport | Request::Tasks => {
            assert!(root.has_tag_name((CALDAV, "calendar-query")));
            let [properties, filter] = fields.as_slice() else {
                panic!("expected a CalDAV metadata property list and filter");
            };
            if matches!(request, Request::EventReport) {
                assert_event_properties(*properties);
            } else {
                assert_only_etag(*properties);
            }
            assert!(filter.has_tag_name((CALDAV, "filter")));
            let calendars = children(*filter);
            let [calendar] = calendars.as_slice() else {
                panic!("expected one VCALENDAR filter");
            };
            assert!(calendar.has_tag_name((CALDAV, "comp-filter")));
            assert_eq!(calendar.attribute("name"), Some("VCALENDAR"));
            let components = children(*calendar);
            let [component] = components.as_slice() else {
                panic!("expected one native component filter");
            };
            let expected = if matches!(request, Request::Appointments | Request::EventReport) {
                "VEVENT"
            } else {
                "VTODO"
            };
            assert!(component.has_tag_name((CALDAV, "comp-filter")));
            assert_eq!(component.attribute("name"), Some(expected));
            assert!(
                children(*component).is_empty(),
                "membership must cover all revisions"
            );
        }
    }
}

fn verify_request(
    stream: &mut BufReader<StreamOwned<ServerConnection, TcpStream>>,
    request: Request,
    collection: &str,
) {
    let path = format!("{HOME}{collection}/");
    let (method, path) = match request {
        Request::Home => ("PROPFIND", HOME),
        Request::Inventory => ("PROPFIND", path.as_str()),
        Request::Appointments | Request::EventReport | Request::Tasks => ("REPORT", path.as_str()),
    };
    let mut line = String::new();
    stream
        .read_line(&mut line)
        .expect("bounded DAV request line");
    assert!(line.split_ascii_whitespace().eq([method, path, "HTTP/1.1"]));
    assert!(stream.get_ref().conn.server_name() == Some("reader.imap.test"));
    let mut host = None;
    let mut depth = None;
    let mut authorization = None;
    let mut length = None;
    for _ in 0..32 {
        line.clear();
        stream
            .read_line(&mut line)
            .expect("bounded DAV request header");
        if line == "\r\n" {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            panic!("expected a DAV request header");
        };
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
    let length = length.flatten().expect("expected a known request length");
    assert!((1..4096).contains(&length));
    let mut xml = vec![0; length];
    stream
        .read_exact(&mut xml)
        .expect("complete DAV metadata request");
    verify_query(
        std::str::from_utf8(&xml).expect("UTF-8 DAV request"),
        request,
    );
}

fn receive_client_hello(stream: &mut StreamOwned<ServerConnection, TcpStream>) {
    while !stream.conn.wants_write() {
        let bytes = stream
            .conn
            .read_tls(&mut stream.sock)
            .expect("read the client's TLS handshake");
        assert_ne!(bytes, 0, "peer closed before supplying a TLS ClientHello");
        stream
            .conn
            .process_new_packets()
            .expect("valid TLS ClientHello");
    }
}

fn assert_no_http_payload(stream: &mut StreamOwned<ServerConnection, TcpStream>) {
    match stream.read(&mut [0]) {
        Ok(0) => {}
        Ok(_) => panic!("withdrawn authority sent application data"),
        Err(error) => assert!(
            matches!(
                error.kind(),
                ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
            ),
            "client did not close the connection after withdrawal: {error:?}"
        ),
    }
}

#[derive(PartialEq, Eq)]
pub(super) enum AuthorizationChange {
    WithdrawBeforeResponse(usize),
    AfterClientHello { exchange: usize, current: bool },
}

pub(super) fn scripted_peer(
    tls: &Arc<ServerConfig>,
    script: Vec<Exchange>,
    withdraw_after: Option<usize>,
) -> (TcpListener, Arc<AtomicBool>, thread::JoinHandle<()>) {
    scripted_peer_for_collection(
        tls,
        COLLECTION,
        script,
        withdraw_after.map(AuthorizationChange::WithdrawBeforeResponse),
    )
}

pub(super) fn scripted_peer_for_collection(
    tls: &Arc<ServerConfig>,
    collection: &'static str,
    script: Vec<Exchange>,
    authorization_change: Option<AuthorizationChange>,
) -> (TcpListener, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = listener();
    let peer_listener = listener.try_clone().expect("duplicate private listener");
    let tls = Arc::clone(tls);
    let current = Arc::new(AtomicBool::new(true));
    let provider_current = Arc::clone(&current);
    let peer = thread::spawn(move || {
        for (index, exchange) in script.into_iter().enumerate() {
            let mut stream = accept_tls(&peer_listener, Arc::clone(&tls));
            if let Some(AuthorizationChange::AfterClientHello {
                exchange: target,
                current,
            }) = authorization_change.as_ref()
                && *target == index + 1
            {
                // Reading ClientHello without flushing the server reply holds the handshake open.
                receive_client_hello(&mut stream);
                provider_current.store(*current, Ordering::SeqCst);
                if !*current {
                    assert_no_http_payload(&mut stream);
                    break;
                }
            }
            let mut stream = BufReader::new(stream);
            verify_request(&mut stream, exchange.request, collection);
            if authorization_change == Some(AuthorizationChange::WithdrawBeforeResponse(index + 1))
            {
                provider_current.store(false, Ordering::SeqCst);
            }
            let mut stream = stream.into_inner();
            if stream.write_all(exchange.response.as_bytes()).is_ok() {
                stream.conn.send_close_notify();
                let _ = stream.flush();
            }
        }
    });
    (listener, current, peer)
}

async fn run_script(
    tls: &Arc<ServerConfig>,
    roots: &RootCertStore,
    script: Vec<Exchange>,
    withdraw_after: Option<usize>,
) -> Result<VerifiedInventory, InvalidMembership> {
    let (listener, current, peer) = scripted_peer(tls, script, withdraw_after);
    let account = account(roots, listener.local_addr().expect("socket address").port());
    let result = tokio::time::timeout(
        IO_LIMIT,
        account.inventory(COMBINED_POLICY, COLLECTION, || {
            current.load(Ordering::SeqCst)
        }),
    )
    .await;
    peer.join().expect("complete DAV request sequence");
    no_connection_after(&listener);
    result.expect("complete the inventory exchange without further connections")
}

#[tokio::test(flavor = "current_thread")]
async fn requires_confirmed_combined_identity_history_and_current_authority_before_connecting() {
    let (_, roots, _) = fixtures();
    let listener = listener();
    let port = listener.local_addr().expect("socket address").port();
    let account = account(&roots, port);
    for (policy, requested, current) in [
        (READ_POLICY, COLLECTION, true),
        (COMBINED_POLICY, "other-collection", true),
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
        let result =
            tokio::time::timeout(IO_LIMIT, account.inventory(policy, requested, || current)).await;
        assert!(matches!(result, Ok(Err(_))));
        no_connection_after(&listener);
    }
    let master = CalDavAccount {
        username: "fixture-owner@example.invalid*fixture-master",
        ..account
    };
    let result = tokio::time::timeout(
        IO_LIMIT,
        master.inventory(COMBINED_POLICY, COLLECTION, || true),
    )
    .await;
    assert!(matches!(result, Ok(Err(_))));
    no_connection_after(&listener);
}

#[tokio::test(flavor = "current_thread")]
async fn verifies_two_exact_member_revisions_over_tls_with_only_the_required_metadata() {
    let (tls, roots, _) = fixtures();
    let snapshot = run_script(&tls, &roots, exchanges(), None)
        .await
        .unwrap_or_else(|_| panic!("verified private metadata must establish membership"));
    assert_eq!(
        snapshot.component(APPOINTMENT, APPOINTMENT_ETAG),
        Some(Component::Appointment)
    );
    assert_eq!(snapshot.component(TASK, TASK_ETAG), Some(Component::Task));
    assert_eq!(snapshot.component(TASK, "\"stale\""), None);
}

#[tokio::test(flavor = "current_thread")]
async fn withdrawal_during_any_exchange_stops_before_the_next_request_or_delivery() {
    let (tls, roots, _) = fixtures();
    for completed in 1..=5 {
        let mut script = exchanges();
        script.truncate(completed);
        let result = run_script(&tls, &roots, script, Some(completed)).await;
        assert!(
            result.is_err(),
            "lost authority during exchange {completed}"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn an_event_only_or_nonprivate_calendar_refuses_before_querying_members() {
    let (tls, roots, _) = fixtures();
    let event_only = candidate(COLLECTION, "Fictional event-only calendar");
    let published = mixed_calendar().replace("<c:transparent/>", "<c:opaque/>");
    for calendar in [event_only, published] {
        let result = run_script(
            &tls,
            &roots,
            vec![xml_exchange(Request::Home, &home_with(&calendar))],
            None,
        )
        .await;
        assert!(result.is_err());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn requires_privacy_again_after_all_membership_requests() {
    let (tls, roots, _) = fixtures();
    let published = mixed_calendar().replace("<c:transparent/>", "<c:opaque/>");
    let mut script = exchanges();
    script[4] = xml_exchange(Request::Home, &home_with(&published));
    assert!(run_script(&tls, &roots, script, None).await.is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn redirects_never_trigger_an_additional_dav_request() {
    let (tls, roots, _) = fixtures();
    let mut script = exchanges();
    script.truncate(2);
    script[1] = Exchange {
        request: Request::Appointments,
        response: response("307 Temporary Redirect", "Location: /elsewhere\r\n", ""),
    };
    assert!(run_script(&tls, &roots, script, None).await.is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn untrusted_tls_never_receives_a_request_or_mailbox_credentials() {
    let (tls, _, _) = fixtures();
    let (_, unrelated_roots, _) = fixtures();
    let listener = listener();
    let port = listener.local_addr().expect("socket address").port();
    let account = account(&unrelated_roots, port);
    let peer_listener = listener.try_clone().expect("duplicate private listener");
    let peer = thread::spawn(move || {
        let mut stream = accept_tls(&peer_listener, tls);
        assert!(
            !matches!(stream.read(&mut [0]), Ok(1..)),
            "sent DAV application data before authenticating TLS"
        );
    });
    let result = tokio::time::timeout(
        IO_LIMIT,
        account.inventory(COMBINED_POLICY, COLLECTION, || true),
    )
    .await;
    peer.join()
        .expect("untrusted handshake must end without a DAV request");
    assert!(matches!(result, Ok(Err(_))));
    no_connection_after(&listener);
}
