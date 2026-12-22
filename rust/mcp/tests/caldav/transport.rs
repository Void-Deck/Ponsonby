// SPDX-License-Identifier: AGPL-3.0-only

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use ponsonby_mcp::caldav::{CalDavAccount, DiscoveryPolicy};
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};

use super::{
    HOME, NAMED_EVENTS, ORIGIN, READ_POLICY, USERNAME, assert_choice, candidate, home_row,
    multistatus,
};

#[path = "../imap/tls.rs"]
mod tls;

const PASSWORD: &str = "synthetic-dav-password";
pub(super) const AUTHORIZATION: &str =
    "Basic Zml4dHVyZS1vd25lckBleGFtcGxlLmludmFsaWQ6c3ludGhldGljLWRhdi1wYXNzd29yZA==";
pub(super) const IO_LIMIT: Duration = Duration::from_secs(3);
const RESPONSE_TYPE: &str = "Content-Type: application/xml; charset=UTF-8\r\n";

pub(super) fn fixtures() -> (Arc<ServerConfig>, RootCertStore, String) {
    let (server, roots, _, _) = tls::material();
    let xml = multistatus(&[
        &home_row(),
        &candidate(NAMED_EVENTS, "Fictional TLS control"),
    ]);
    (server, roots, xml)
}

pub(super) fn account(roots: &RootCertStore, port: u16) -> CalDavAccount<'_> {
    CalDavAccount {
        origin: ORIGIN,
        port,
        roots,
        username: USERNAME,
        password: PASSWORD,
    }
}

pub(super) fn listener() -> TcpListener {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind private DAV fixture");
    listener
        .set_nonblocking(true)
        .expect("set private accept timeout mode");
    listener
}

pub(super) fn no_connection_after(listener: &TcpListener) {
    assert!(matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
}

fn listen_once(
    listener: &TcpListener,
    server: Arc<ServerConfig>,
    response: String,
    before_response: impl FnOnce() + Send + 'static,
) -> thread::JoinHandle<()> {
    let listener = listener
        .try_clone()
        .expect("duplicate private DAV listener");
    thread::spawn(move || {
        let mut stream = BufReader::new(accept_tls(&listener, server));
        verify_request(&mut stream);
        before_response();
        let mut stream = stream.into_inner();
        // Refusals can close the connection as soon as a response header fails.
        // Acceptance tests still require the complete parsed response.
        if stream.write_all(response.as_bytes()).is_ok() {
            stream.conn.send_close_notify();
            let _ = stream.flush();
        }
    })
}

pub(super) fn accept_tls(
    listener: &TcpListener,
    server: Arc<ServerConfig>,
) -> StreamOwned<ServerConnection, TcpStream> {
    let expires = Instant::now() + IO_LIMIT;
    let socket = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < expires => {
                thread::sleep(Duration::from_millis(2));
            }
            _ => panic!("expected the DAV client to connect"),
        }
    };
    socket
        .set_nonblocking(false)
        .expect("use bounded blocking I/O on the accepted socket");
    socket
        .set_read_timeout(Some(IO_LIMIT))
        .expect("bound fixture read");
    socket
        .set_write_timeout(Some(IO_LIMIT))
        .expect("bound fixture write");
    let connection = ServerConnection::new(server).expect("configure DAV TLS fixture");
    StreamOwned::new(connection, socket)
}

fn verify_request(stream: &mut BufReader<StreamOwned<ServerConnection, TcpStream>>) {
    let mut line = String::new();
    stream.read_line(&mut line).expect("read DAV request line");
    let parts = line.split_ascii_whitespace().collect::<Vec<_>>();
    assert!(matches!(parts.as_slice(), ["PROPFIND", HOME, "HTTP/1.1"]));
    assert!(stream.get_ref().conn.server_name() == Some(tls::SERVER_NAME));

    let mut host = None;
    let mut depth = None;
    let mut authorization = None;
    let mut content_length = None;
    for _ in 0..32 {
        line.clear();
        stream
            .read_line(&mut line)
            .expect("read DAV request header");
        if line == "\r\n" {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            panic!("malformed DAV request header");
        };
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "host" => assert!(host.replace(value == "reader.imap.test:9443").is_none()),
            "depth" => assert!(depth.replace(value == "1").is_none()),
            "authorization" => assert!(authorization.replace(value == AUTHORIZATION).is_none()),
            "content-length" => assert!(
                content_length
                    .replace(value.parse::<usize>().ok())
                    .is_none()
            ),
            _ => {}
        }
    }
    assert!(
        line == "\r\n" && host == Some(true) && depth == Some(true) && authorization == Some(true)
    );
    let length = content_length
        .flatten()
        .expect("expected a bounded request body");
    assert!((1..4096).contains(&length));
    let mut xml = vec![0; length];
    stream
        .read_exact(&mut xml)
        .expect("read complete picker request");
    let xml = std::str::from_utf8(&xml).expect("UTF-8 picker request");
    assert!(xml.contains("propfind") && xml.contains("supported-calendar-component-set"));
    assert!(xml.contains("calendar-show-alarms") && xml.contains("schedule-calendar-transp"));
    assert!(xml.contains("current-user-principal") && xml.contains("current-user-privilege-set"));
    assert!(xml.contains("http://calendarserver.org/ns/") && xml.contains("source"));
    for forbidden in ["allprop", "propname", "calendar-data", "getetag"] {
        assert!(
            !xml.contains(forbidden),
            "picker requested unrelated properties"
        );
    }
}

pub(super) fn response(status: &str, headers: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[tokio::test(flavor = "current_thread")]
async fn discovery_uses_verified_loopback_tls_and_rechecks_revocation_at_delivery() {
    let (server, roots, xml) = fixtures();
    for revoked in [false, true] {
        let listener = listener();
        let account = account(
            &roots,
            listener.local_addr().expect("fixture address").port(),
        );
        let current = Arc::new(AtomicBool::new(true));
        let provider_current = Arc::clone(&current);
        let peer = listen_once(
            &listener,
            Arc::clone(&server),
            response(
                "207 Multi-Status",
                "Content-Type: text/xml\r\nContent-Encoding: identity\r\n",
                &xml,
            ),
            move || provider_current.store(!revoked, Ordering::SeqCst),
        );
        let result = account
            .discover(READ_POLICY, || current.load(Ordering::SeqCst))
            .await;
        peer.join().expect("DAV fixture completed");
        no_connection_after(&listener);
        if revoked {
            assert!(
                result.is_err(),
                "sent picker choices after authority was withdrawn"
            );
        } else {
            let home = result.expect("trusted peer supplied private picker metadata");
            assert_choice(&home, NAMED_EVENTS, "Fictional TLS control", false);
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn unavailable_authority_or_history_makes_no_connection() {
    let (_, roots, _, _) = tls::material();
    let listener = listener();
    let account = account(
        &roots,
        listener.local_addr().expect("fixture address").port(),
    );
    for (policy, current) in [
        (READ_POLICY, false),
        (
            DiscoveryPolicy {
                unrestricted_history: false,
                ..READ_POLICY
            },
            true,
        ),
    ] {
        let consulted = AtomicBool::new(false);
        let result = tokio::time::timeout(
            IO_LIMIT,
            account.discover(policy, || {
                consulted.store(true, Ordering::SeqCst);
                current
            }),
        )
        .await;
        assert!(
            matches!(result, Ok(Err(_))),
            "unavailable permission should refuse before connecting"
        );
        no_connection_after(&listener);
        if !current {
            assert!(
                consulted.load(Ordering::SeqCst),
                "withdrawn authority must be checked"
            );
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn refuses_non_direct_mailbox_logins_before_connecting() {
    let (_, roots, _, _) = tls::material();
    let listener = listener();
    let port = listener.local_addr().expect("fixture address").port();
    for (case, username) in [
        ("leading whitespace", format!(" {USERNAME}")),
        ("trailing whitespace", format!("{USERNAME} ")),
        (
            "master login separator",
            format!("{USERNAME}*fixture-master@example.invalid"),
        ),
    ] {
        let account = CalDavAccount {
            username: &username,
            ..account(&roots, port)
        };
        let result = tokio::time::timeout(IO_LIMIT, account.discover(READ_POLICY, || true)).await;
        assert!(matches!(result, Ok(Err(_))), "accepted {case}");
        no_connection_after(&listener);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn tls_name_or_authority_mismatch_never_sends_a_dav_request() {
    let (server, roots, _) = fixtures();
    let (_, unrelated_roots, _, _) = tls::material();
    for (origin, roots) in [
        ("https://unrelated.invalid:9443", &roots),
        (ORIGIN, &unrelated_roots),
    ] {
        let listener = listener();
        let socket = listener
            .try_clone()
            .expect("duplicate private DAV listener");
        let server = Arc::clone(&server);
        let peer = thread::spawn(move || {
            let mut stream = accept_tls(&socket, server);
            let read = stream.read(&mut [0]);
            assert!(
                !matches!(read, Ok(1..)),
                "sent application data before verifying TLS"
            );
        });
        let account = CalDavAccount {
            origin,
            ..account(
                roots,
                listener.local_addr().expect("fixture address").port(),
            )
        };
        let result = tokio::time::timeout(IO_LIMIT, account.discover(READ_POLICY, || true)).await;
        peer.join().expect("DAV fixture rejected the handshake");
        let Ok(Err(error)) = result else {
            panic!("TLS mismatch must refuse discovery");
        };
        assert!(!error.to_string().contains(PASSWORD));
        assert!(!format!("{error:?}").contains(USERNAME));
        no_connection_after(&listener);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn rejects_unsafe_http_framing_media_and_size_after_a_single_request() {
    let (server, roots, xml) = fixtures();
    let cases = [
        (
            "redirect",
            response("302 Found", "Location: /elsewhere\r\n", &xml),
        ),
        (
            "access denied",
            response("403 Forbidden", RESPONSE_TYPE, &xml),
        ),
        ("wrong status", response("200 OK", RESPONSE_TYPE, &xml)),
        (
            "wrong media type",
            response("207 Multi-Status", "Content-Type: text/html\r\n", &xml),
        ),
        (
            "wrong charset",
            response(
                "207 Multi-Status",
                "Content-Type: text/xml; charset=iso-8859-1\r\n",
                &xml,
            ),
        ),
        (
            "duplicate media type",
            response("207 Multi-Status", &RESPONSE_TYPE.repeat(2), &xml),
        ),
        (
            "content encoding",
            response(
                "207 Multi-Status",
                &format!("{RESPONSE_TYPE}Content-Encoding: gzip\r\n"),
                &xml,
            ),
        ),
        (
            "duplicate encoding",
            response(
                "207 Multi-Status",
                &format!(
                    "{RESPONSE_TYPE}Content-Encoding: identity\r\nContent-Encoding: identity\r\n"
                ),
                &xml,
            ),
        ),
        (
            "truncated framing",
            format!(
                "HTTP/1.1 207 Multi-Status\r\n{RESPONSE_TYPE}Content-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                xml.len() + 5
            ),
        ),
        (
            "oversized decoded body",
            format!(
                "HTTP/1.1 207 Multi-Status\r\n{RESPONSE_TYPE}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                2_097_153,
                " ".repeat(2_097_153)
            ),
        ),
    ];
    for (case, wire) in cases {
        let listener = listener();
        let account = account(
            &roots,
            listener.local_addr().expect("fixture address").port(),
        );
        let peer = listen_once(&listener, Arc::clone(&server), wire, || {});
        let result = tokio::time::timeout(IO_LIMIT, account.discover(READ_POLICY, || true)).await;
        peer.join().expect("DAV fixture completed");
        assert!(matches!(result, Ok(Err(_))), "{case}");
        no_connection_after(&listener);
    }
}
