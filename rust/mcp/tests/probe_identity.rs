// SPDX-License-Identifier: AGPL-3.0-only

#![cfg(unix)]
#![forbid(unsafe_code)]

#[path = "probe_identity/peer.rs"]
mod peer;
#[path = "probe_identity/process.rs"]
mod process;

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use peer::{Endpoint, Peer, Reply};
use process::check_probe;
use tokio::time::timeout;

const RESOURCE: &str = "https://mcp.identity.example.test/mcp";
const ISSUER: &str = "https://issuer.identity.example.test";
const MAILBOX: &str = "fixture@identity.example.test";
const CREDENTIAL: &str = "fictional-identity-credential";
const CANONICAL: &[u8] = br#"{"resource":"https://mcp.identity.example.test/mcp","authorization_servers":["https://issuer.identity.example.test"]}"#;
const BODY_LIMIT: usize = 8_192;
const JSON_TYPE: &str = "Content-Type: application/json";
const CHUNKED_HEADERS: &[&str] = &[JSON_TYPE, "Transfer-Encoding: chunked"];

struct Workspace(PathBuf);

impl Workspace {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let tmp = fs::canonicalize("/tmp").expect("resolve the Unix temporary directory");
        loop {
            let number = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = tmp.join(format!("ponsonby-id-{}-{number}", std::process::id()));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("create the private test directory: {error}"),
            }
        }
    }

    fn socket(&self) -> PathBuf {
        self.0.join("probe.sock")
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let removed = fs::remove_dir_all(&self.0);
        if !std::thread::panicking() {
            removed.expect("remove the private test directory");
        }
    }
}

fn socket_args(path: &Path) -> [&str; 2] {
    [
        "--socket",
        path.to_str().expect("UTF-8 fixture socket path"),
    ]
}

fn identity_body(resource: &str, issuer: &str) -> String {
    format!(r#"{{"resource":"{resource}","authorization_servers":["{issuer}"]}}"#)
}

fn response(status: &str, headers: &[&str], body: impl AsRef<[u8]>) -> Vec<u8> {
    let mut wire = format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\n{}\r\n\r\n",
        headers.join("\r\n")
    )
    .into_bytes();
    wire.extend_from_slice(body.as_ref());
    wire
}

fn json_response(body: impl AsRef<[u8]>, media_type: &str) -> Vec<u8> {
    let body = body.as_ref();
    response(
        "200 OK",
        &[
            &format!("Content-Type: {media_type}"),
            &format!("Content-Length: {}", body.len()),
        ],
        body,
    )
}

fn json(body: impl AsRef<[u8]>) -> Vec<u8> {
    json_response(body, "application/json")
}

fn chunk(body: &[u8]) -> Vec<u8> {
    let mut wire = format!("{:x}\r\n", body.len()).into_bytes();
    wire.extend_from_slice(body);
    wire.extend_from_slice(b"\r\n");
    wire
}

fn chunked_response(body: &[u8]) -> Vec<u8> {
    let chunks = [
        chunk(&body[..100]),
        chunk(&body[100..4_200]),
        chunk(&body[4_200..]),
        b"0\r\n\r\n".to_vec(),
    ];
    response("200 OK", CHUNKED_HEADERS, chunks.concat())
}

fn fixed_size_body(bytes: usize) -> String {
    let prefix = format!(r#" {{ "ignored": "{MAILBOX} "#);
    let canonical = str::from_utf8(CANONICAL).expect("canonical fixture is UTF-8");
    let suffix = format!(r#"", {}"#, &canonical[1..]);
    let padding = bytes - prefix.len() - suffix.len();
    let body = prefix + &"é".repeat(padding / 2) + &"x".repeat(padding % 2) + &suffix;
    assert_eq!(
        body.len(),
        bytes,
        "fixture must have the specified UTF-8 byte count"
    );
    body
}

async fn check_unix_reply(label: &str, wire: Vec<u8>, expected: Option<&[u8]>) {
    let root = Workspace::new();
    let socket = root.socket();
    let peer = Peer::start(Endpoint::Unix(&socket), vec![Reply::Complete(wire)]).await;
    check_probe(label, &root.0, &socket_args(&socket), expected, None).await;
    peer.assert_anonymous_requests(label, 1);
    peer.close().await;
}

#[tokio::test]
async fn fixed_ipv4_loopback_never_follows_redirects() {
    timeout(Duration::from_secs(10), async {
        let root = Workspace::new();
        let metadata = format!(
            r#"{{"issuer":"{ISSUER}","authorization_servers":["{ISSUER}"],"operator":"{MAILBOX}","token":"{CREDENTIAL}","resource":"{RESOURCE}"}}"#
        );
        let success = json_response(metadata, "application/json; charset=UTF-8");
        let redirect = response(
            "302 Found",
            &[
                "Location: /secondary",
                JSON_TYPE,
                &format!("Content-Length: {}", CANONICAL.len()),
            ],
            CANONICAL,
        );
        let peer = Peer::start(
            Endpoint::Proxy,
            vec![
                Reply::Complete(success.clone()),
                Reply::Complete(redirect),
                Reply::Complete(success),
            ],
        )
        .await;
        check_probe("fixed port", &root.0, &["--proxy"], Some(CANONICAL), None).await;
        peer.assert_anonymous_requests("fixed port", 1);
        check_probe("redirect", &root.0, &["--proxy"], None, None).await;
        peer.assert_anonymous_requests("redirect must not cause a second request", 2);
        check_probe("extra proxy argument", &root.0, &["--proxy", "unexpected"], None, None).await;
        peer.assert_anonymous_requests("extra arguments must not reach the proxy", 2);
        peer.close().await;
    })
    .await
    .expect("fixed loopback cases exceeded 10 seconds");
}

#[tokio::test]
async fn unix_socket_accepts_distinct_origins_with_nondefault_ports() {
    let expected = identity_body(
        "https://routes.identity.example.test:8443/mcp",
        "https://routes.identity.example.test:9443",
    );
    check_unix_reply(
        "distinct nondefault ports",
        json(&expected),
        Some(expected.as_bytes()),
    )
    .await;
}

#[tokio::test]
async fn exactly_one_supported_endpoint_and_absolute_unix_path() {
    timeout(Duration::from_secs(15), async {
        let root = Workspace::new();
        let socket = root.socket();
        let path = socket_args(&socket)[1];
        let invalid: &[(&str, &[&str])] = &[
            ("no endpoint", &[]),
            ("missing socket path", &["--socket"]),
            ("relative socket path", &["--socket", "probe.sock"]),
            ("extra Unix argument", &["--socket", path, "unexpected"]),
            ("unknown endpoint option", &["--transport", path]),
        ];
        let peer = Peer::start(
            Endpoint::Unix(&socket),
            vec![Reply::Complete(json(CANONICAL))],
        )
        .await;
        for (label, args) in invalid {
            check_probe(label, &root.0, args, None, None).await;
        }
        peer.assert_anonymous_requests("invalid arguments must not reach the Unix listener", 0);
        peer.close().await;

        check_probe(
            "missing Unix socket",
            &root.0,
            &socket_args(&socket),
            None,
            None,
        )
        .await;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&socket)
            .expect("create regular file at the socket path")
            .write_all(CREDENTIAL.as_bytes())
            .expect("write the synthetic credential");
        check_probe(
            "regular file in place of socket",
            &root.0,
            &socket_args(&socket),
            None,
            None,
        )
        .await;
    })
    .await
    .expect("endpoint argument cases exceeded 15 seconds");
}

#[tokio::test]
async fn fixed_and_chunked_bodies_have_an_inclusive_byte_limit() {
    let at_limit = fixed_size_body(BODY_LIMIT);
    let over_limit = fixed_size_body(BODY_LIMIT + 1);
    check_unix_reply("fixed 8192", json(&at_limit), Some(CANONICAL)).await;
    check_unix_reply("fixed 8193", json(&over_limit), None).await;
    check_unix_reply(
        "chunked 8192",
        chunked_response(at_limit.as_bytes()),
        Some(CANONICAL),
    )
    .await;
    check_unix_reply(
        "chunked 8193",
        chunked_response(over_limit.as_bytes()),
        None,
    )
    .await;
}

#[tokio::test]
async fn only_supported_unambiguous_chunked_framing() {
    let complete = [chunk(CANONICAL), b"0\r\n\r\n".to_vec()].concat();
    check_unix_reply(
        "supported chunked framing control",
        response("200 OK", CHUNKED_HEADERS, &complete),
        Some(CANONICAL),
    )
    .await;
    check_unix_reply(
        "chunked framing with Content-Length",
        response(
            "200 OK",
            &[
                JSON_TYPE,
                CHUNKED_HEADERS[1],
                &format!("Content-Length: {}", CANONICAL.len()),
            ],
            &complete,
        ),
        None,
    )
    .await;
    check_unix_reply(
        "unknown coding before chunked",
        response(
            "200 OK",
            &[JSON_TYPE, "Transfer-Encoding: unknown, chunked"],
            &complete,
        ),
        None,
    )
    .await;
}

#[tokio::test]
async fn valid_identity_cannot_be_reported_to_read_only_stdout() {
    timeout(Duration::from_secs(10), async {
        let root = Workspace::new();
        let socket = root.socket();
        let stdout_path = root.0.join("stdout");
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&stdout_path)
            .expect("create the empty stdout fixture");

        let wire = json(CANONICAL);
        let peer = Peer::start(
            Endpoint::Unix(&socket),
            vec![Reply::Complete(wire.clone()), Reply::Complete(wire)],
        )
        .await;
        let args = socket_args(&socket);
        check_probe(
            "writable stdout control",
            &root.0,
            &args,
            Some(CANONICAL),
            None,
        )
        .await;
        peer.assert_anonymous_requests("writable stdout control", 1);

        // The open descriptor is read-only, even for a privileged test runner.
        let read_only = File::open(&stdout_path).expect("open the stdout fixture read-only");
        let witness = read_only
            .try_clone()
            .expect("retain a read-only descriptor");
        check_probe("read-only stdout", &root.0, &args, None, Some(read_only)).await;
        assert_eq!(
            witness
                .metadata()
                .expect("stat the stdout descriptor")
                .len(),
            0
        );
        peer.assert_anonymous_requests("the read-only stdout probe still requests identity", 2);
        peer.close().await;
    })
    .await
    .expect("stdout cases exceeded 10 seconds");
}

#[tokio::test]
async fn invalid_http_metadata_and_incomplete_framing() {
    timeout(Duration::from_secs(30), async {
        let length = format!("Content-Length: {}", CANONICAL.len());
        let long_length = format!("Content-Length: {}", CANONICAL.len() + 1);
        let cases = [
            (
                "authentication challenge",
                response(
                    "401 Unauthorized",
                    &[
                        JSON_TYPE,
                        &length,
                        &format!(r#"WWW-Authenticate: Basic realm="{MAILBOX}""#),
                    ],
                    CANONICAL,
                ),
            ),
            (
                "other success status",
                response("201 Created", &[JSON_TYPE, &length], CANONICAL),
            ),
            (
                "missing content type",
                response("200 OK", &[&length], CANONICAL),
            ),
            (
                "different media type",
                json_response(CANONICAL, "text/plain"),
            ),
            (
                "non-UTF-8 charset",
                json_response(CANONICAL, "application/json; charset=iso-8859-1"),
            ),
            (
                "unrecognized content encoding",
                response(
                    "200 OK",
                    &[JSON_TYPE, &length, "Content-Encoding: unknown"],
                    CANONICAL,
                ),
            ),
            (
                "conflicting content lengths",
                response("200 OK", &[JSON_TYPE, &length, &long_length], CANONICAL),
            ),
            (
                "truncated fixed-length body",
                response("200 OK", &[JSON_TYPE, &long_length], CANONICAL),
            ),
            (
                "invalid chunk size",
                response(
                    "200 OK",
                    CHUNKED_HEADERS,
                    [b"xyz\r\n".as_slice(), CANONICAL, b"\r\n0\r\n\r\n"].concat(),
                ),
            ),
            (
                "missing terminal chunk",
                response("200 OK", CHUNKED_HEADERS, chunk(CANONICAL)),
            ),
        ];
        for (label, wire) in cases {
            check_unix_reply(label, wire, None).await;
        }
    })
    .await
    .expect("HTTP metadata cases exceeded 30 seconds");
}

#[tokio::test]
async fn invalid_json_and_duplicate_identity_fields() {
    timeout(Duration::from_secs(30), async {
        let valid = str::from_utf8(CANONICAL).expect("canonical fixture is UTF-8");
        let cases: [(&str, Vec<u8>); 14] = [
            ("incomplete object", CANONICAL[..CANONICAL.len() - 1].to_vec()),
            ("trailing second JSON value", format!("{valid} {{}}").into_bytes()),
            (
                "invalid UTF-8 in unrelated metadata",
                [b"{\"unrelated\":\"\xff\",".as_slice(), &CANONICAL[1..]].concat(),
            ),
            ("object under array root", format!("[{valid}]").into_bytes()),
            (
                "valid identity values under positional array root",
                format!(r#"["{RESOURCE}",["{ISSUER}"]]"#).into_bytes(),
            ),
            ("absent resource", format!(r#"{{"authorization_servers":["{ISSUER}"]}}"#).into_bytes()),
            ("absent authorization servers", format!(r#"{{"resource":"{RESOURCE}"}}"#).into_bytes()),
            (
                "resource is not a string",
                format!(r#"{{"resource":{{"url":"{RESOURCE}"}},"authorization_servers":["{ISSUER}"]}}"#).into_bytes(),
            ),
            (
                "issuers are not an array",
                format!(r#"{{"resource":"{RESOURCE}","authorization_servers":"{ISSUER}"}}"#).into_bytes(),
            ),
            (
                "issuer item is not a string",
                format!(r#"{{"resource":"{RESOURCE}","authorization_servers":[42]}}"#).into_bytes(),
            ),
            (
                "empty issuer array",
                format!(r#"{{"resource":"{RESOURCE}","authorization_servers":[]}}"#).into_bytes(),
            ),
            (
                "multiple issuers",
                format!(
                    r#"{{"resource":"{RESOURCE}","authorization_servers":["{ISSUER}","https://second.identity.example.test"]}}"#
                ).into_bytes(),
            ),
            (
                "duplicate resource with JSON escape",
                format!(r#"{{"resourc\u0065":"{RESOURCE}",{}"#, &valid[1..]).into_bytes(),
            ),
            (
                "duplicate authorization servers",
                format!(r#"{{"authorization_servers":["{ISSUER}"],{}"#, &valid[1..]).into_bytes(),
            ),
        ];
        for (label, body) in cases {
            check_unix_reply(label, json(body), None).await;
        }
    })
    .await
    .expect("JSON metadata cases exceeded 30 seconds");
}

#[tokio::test]
async fn urls_outside_canonical_direct_profile() {
    timeout(Duration::from_secs(30), async {
        let cases: &[(&str, &str, &str)] = &[
            (
                "insecure resource scheme",
                "http://mcp.identity.example.test/mcp",
                ISSUER,
            ),
            (
                "uppercase resource host",
                "https://MCP.identity.example.test/mcp",
                ISSUER,
            ),
            (
                "explicit default port",
                "https://mcp.identity.example.test:443/mcp",
                ISSUER,
            ),
            (
                "normalized resource path",
                "https://mcp.identity.example.test/dir/../mcp",
                ISSUER,
            ),
            (
                "resource path other than MCP",
                "https://mcp.identity.example.test/tunnel-id",
                ISSUER,
            ),
            (
                "resource credentials",
                &format!("https://fixture:{CREDENTIAL}@mcp.identity.example.test/mcp"),
                ISSUER,
            ),
            (
                "resource query",
                &format!("{RESOURCE}?fixture={CREDENTIAL}"),
                ISSUER,
            ),
            ("resource fragment", &format!("{RESOURCE}#fixture"), ISSUER),
            (
                "non-ASCII resource",
                "https://mcp-é.identity.example.test/mcp",
                ISSUER,
            ),
            (
                "oversized resource URL",
                &format!(
                    "https://{}example.test/mcp",
                    ("a".repeat(63) + ".").repeat(17)
                ),
                ISSUER,
            ),
            (
                "insecure issuer scheme",
                RESOURCE,
                "http://issuer.identity.example.test",
            ),
            ("issuer trailing slash", RESOURCE, &format!("{ISSUER}/")),
            (
                "issuer with nonempty path",
                RESOURCE,
                &format!("{ISSUER}/sign-in"),
            ),
            (
                "issuer credentials",
                RESOURCE,
                &format!("https://fixture:{CREDENTIAL}@issuer.identity.example.test"),
            ),
            (
                "issuer query",
                RESOURCE,
                &format!("{ISSUER}?fixture={CREDENTIAL}"),
            ),
            ("issuer fragment", RESOURCE, &format!("{ISSUER}#fixture")),
            (
                "oversized issuer URL",
                RESOURCE,
                &format!("https://{}example.test", ("b".repeat(63) + ".").repeat(17)),
            ),
            (
                "resource and issuer share one origin",
                RESOURCE,
                "https://mcp.identity.example.test",
            ),
            (
                "same explicit nondefault port",
                "https://mcp.identity.example.test:8443/mcp",
                "https://mcp.identity.example.test:8443",
            ),
        ];
        for (label, resource, issuer) in cases {
            check_unix_reply(label, json(identity_body(resource, issuer)), None).await;
        }
    })
    .await
    .expect("direct profile cases exceeded 30 seconds");
}

#[tokio::test]
async fn body_progress_does_not_renew_total_deadline() {
    timeout(Duration::from_secs(10), async {
        let root = Workspace::new();
        let socket = root.socket();
        let initial = response("200 OK", CHUNKED_HEADERS, chunk(CANONICAL));
        let peer = Peer::start(Endpoint::Unix(&socket), vec![Reply::Drip(initial)]).await;

        check_probe(
            "never-ending chunked response",
            &root.0,
            &socket_args(&socket),
            None,
            None,
        )
        .await;
        peer.assert_anonymous_requests("one request before the deadline", 1);
        assert!(
            peer.progress_chunks() >= 2,
            "the peer must make progress before rejection"
        );
        peer.close().await;
    })
    .await
    .expect("body deadline case exceeded 10 seconds");
}
