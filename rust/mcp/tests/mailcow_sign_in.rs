// SPDX-License-Identifier: AGPL-3.0-only

#![cfg(unix)]

#[path = "mailcow_sign_in/relay.rs"]
mod relay;
#[path = "imap/tls.rs"]
mod tls;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ponsonby_mcp::authorization::mailcow::{MailcowSignIn, MailcowUnavailable};
use relay::{Exchange, Relay, Request, bounded, expect_tls_refusal, roots};
use rustls::RootCertStore;
use std::error::Error as _;
use std::net::TcpListener;
use std::pin::pin;
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::timeout;

const MAILCOW: &str = "https://reader.imap.test:9443";
const AUTHORITY: &str = "reader.imap.test:9443";
const ISSUER: &str = "https://issuer.example.test:8443";
const CLIENT_ID: &str = "fixture+oauth";
const CLIENT_SECRET: &str = "fixture:plus+percent%é";
const MAILBOX: &str = "holder.k@example.test";
const CODE: &str = "fixture-code+=&%/?";
const ACCESS_TOKEN: &str = "fixture.bearer_~+/-42==";
const DIAGNOSTIC: &str = "fixture-provider-private-detail";
const TOKEN_JSON: &[u8] =
    br#"{"token_type":"bEaReR","access_token":"fixture.bearer_~+/-42==","expires_in":300}"#;
const PROFILE_JSON: &[u8] = br#"{"success":true,"active":"1","username":"HOLDER.K@EXAMPLE.test","email":"holder.k@EXAMPLE.TEST","unrelated":{"ignored":true}}"#;

fn sign_in(port: u16, roots: &RootCertStore) -> MailcowSignIn<'_> {
    MailcowSignIn {
        origin: MAILCOW,
        port,
        roots,
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET,
        issuer: ISSUER,
        mailbox: MAILBOX,
    }
}

fn verifier() -> String {
    URL_SAFE_NO_PAD.encode([0xfe_u8; 32])
}

fn check_token_request(request: &Request) {
    assert_eq!(request.method, "POST");
    assert_eq!(request.path, "/oauth/token");
    assert_eq!(request.header("host"), Some(AUTHORITY));
    assert_eq!(request.header("accept"), Some("application/json"));
    assert_eq!(
        request.header("content-type"),
        Some("application/x-www-form-urlencoded")
    );
    let length = request.body.len().to_string();
    assert_eq!(request.header("content-length"), Some(length.as_str()));
    let basic = format!(
        "Basic {}",
        STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"))
    );
    assert!(
        request.header("authorization") == Some(basic.as_str()),
        "token request must use Basic with the raw UTF-8 client pair"
    );
    let mut form: Vec<_> = form_urlencoded::parse(&request.body).collect();
    form.sort_unstable();
    let proof = verifier();
    let callback = format!("{ISSUER}/callback");
    let expected = [
        ("code", CODE),
        ("code_verifier", proof.as_str()),
        ("grant_type", "authorization_code"),
        ("redirect_uri", callback.as_str()),
    ];
    assert!(
        form.iter()
            .map(|(key, value)| (key.as_ref(), value.as_ref()))
            .eq(expected),
        "token request must have exactly the four grant fields"
    );
}

fn check_profile_request(request: &Request) {
    assert_eq!(request.method, "GET");
    assert_eq!(request.path, "/oauth/profile");
    assert_eq!(request.header("host"), Some(AUTHORITY));
    assert_eq!(request.header("accept"), Some("application/json"));
    let bearer = format!("Bearer {ACCESS_TOKEN}");
    assert!(
        request.header("authorization") == Some(bearer.as_str()),
        "profile request must carry only the validated bearer credential"
    );
    assert!(request.body.is_empty(), "profile request must be bodyless");
}

fn open_profile(listener: &TcpListener) -> Exchange {
    let token = Exchange::accept(listener, tls::SERVER_NAME);
    check_token_request(&token.request);
    token.reply(&json(TOKEN_JSON));
    let profile = Exchange::accept(listener, tls::SERVER_NAME);
    check_profile_request(&profile.request);
    profile
}

fn response(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

fn json(body: &[u8]) -> Vec<u8> {
    response("200 OK", "Content-Type: application/json\r\n", body)
}

fn chunked(body: &[u8], headers: &str, trailers: &str) -> Vec<u8> {
    let mut bytes = format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\
         Content-Type: Application/JSON; charset=utf-8\r\n{headers}\r\n"
    )
    .into_bytes();
    for part in body.chunks(4096) {
        let length = format!("{:x}\r\n", part.len());
        bytes.extend_from_slice(length.as_bytes());
        bytes.extend_from_slice(part);
        bytes.extend_from_slice(b"\r\n");
    }
    bytes.extend_from_slice(format!("0\r\n{trailers}\r\n").as_bytes());
    bytes
}

fn length_before_chunking() -> Vec<u8> {
    let mut profile = chunked(PROFILE_JSON, "", "");
    let after_status = b"HTTP/1.1 200 OK\r\n".len();
    let rest = profile.split_off(after_status);
    let length = format!("Content-Length: {}\r\n", PROFILE_JSON.len());
    profile.extend(length.bytes());
    profile.extend(rest);
    profile
}

async fn exchange(responses: Vec<Vec<u8>>) -> Result<bool, MailcowUnavailable> {
    let relay = Relay::new();
    let server = relay.serve(move |listener| {
        for (index, response) in responses.into_iter().enumerate() {
            let exchange = Exchange::accept(&listener, tls::SERVER_NAME);
            if index == 0 {
                check_token_request(&exchange.request);
            } else {
                check_profile_request(&exchange.request);
            }
            exchange.reply(&response);
        }
    });
    let read = sign_in(relay.port(), roots());
    let result = bounded(read.matches_holder(CODE, &verifier())).await;
    relay.finish(server).await;
    result
}

fn assert_unavailable(result: Result<bool, MailcowUnavailable>, case: &str) {
    let error = result.expect_err(case);
    assert!(error.source().is_none(), "{case}: exposed a cause");
    let report = format!("{error:?} {error}");
    for private in [CLIENT_SECRET, CODE, ACCESS_TOKEN, MAILBOX, DIAGNOSTIC] {
        assert!(!report.contains(private), "{case}: exposed private data");
    }
}

#[tokio::test]
async fn exchanges_exact_grant_and_profile_requests_and_accepts_the_chunked_limit() {
    let mut profile = b"\xef\xbb\xbf".to_vec();
    profile.extend_from_slice(PROFILE_JSON);
    profile.resize(16_384, b' ');
    let result = exchange(vec![json(TOKEN_JSON), chunked(&profile, "", "")]).await;
    assert!(result.expect("verified holder"));
}

#[tokio::test]
async fn a_complete_profile_must_match_both_mailbox_fields_and_be_active() {
    for (case, profile, expected) in [
        (
            "boolean active",
            r#"{"success":true,"active":true,"username":"holder.k@example.test","email":"holder.k@example.test"}"#,
            true,
        ),
        (
            "numeric active",
            r#"{"success":true,"active":1,"username":"holder.k@example.test","email":"holder.k@example.test"}"#,
            true,
        ),
        (
            "out-of-range numeric active",
            r#"{"success":true,"active":1e400,"username":"holder.k@example.test","email":"holder.k@example.test"}"#,
            false,
        ),
        (
            "false success",
            r#"{"success":false,"active":true,"username":"holder.k@example.test","email":"holder.k@example.test"}"#,
            false,
        ),
        (
            "nonboolean success",
            r#"{"success":1,"active":true,"username":"holder.k@example.test","email":"holder.k@example.test"}"#,
            false,
        ),
        (
            "inactive administrator",
            r#"{"success":true,"active":0,"username":"holder.k@example.test","email":"holder.k@example.test","role":"admin"}"#,
            false,
        ),
        (
            "email differs",
            r#"{"success":true,"active":true,"username":"holder.k@example.test","email":"another@example.test"}"#,
            false,
        ),
        (
            "username differs under ASCII case folding",
            r#"{"success":true,"active":true,"username":"HOLDER.K@example.test","email":"holder.k@example.test"}"#,
            false,
        ),
        (
            "missing email",
            r#"{"success":true,"active":true,"username":"holder.k@example.test"}"#,
            false,
        ),
    ] {
        let result = exchange(vec![json(TOKEN_JSON), json(profile.as_bytes())]).await;
        assert_eq!(result.expect(case), expected, "{case}");
    }
}

#[tokio::test]
async fn refuses_invalid_token_responses_without_profile_redirect_or_retry() {
    let overlong_token = format!(
        r#"{{"token_type":"bearer","access_token":"{}"}}"#,
        "a".repeat(2049)
    );
    let diagnostic_body = format!(
        r#"{{"token_type":"Bearer","access_token":"{ACCESS_TOKEN}","detail":"{DIAGNOSTIC}"}}"#
    );
    for (case, token) in [
        (
            "wrong token type",
            json(br#"{"token_type":"Basic","access_token":"fixture"}"#),
        ),
        (
            "access token contains a space",
            json(br#"{"token_type":"Bearer","access_token":"fixture suffix"}"#),
        ),
        (
            "access token padding is excessive",
            json(br#"{"token_type":"Bearer","access_token":"fixture==="}"#),
        ),
        ("access token is too long", json(overlong_token.as_bytes())),
        (
            "duplicate access token",
            json(br#"{"token_type":"Bearer","access_token":"alternate","access_token":"fixture"}"#),
        ),
        ("non-object JSON", json(br#"["Bearer","fixture"]"#)),
        (
            "server error",
            response(
                "503 Service Unavailable",
                "Content-Type: application/json\r\n",
                diagnostic_body.as_bytes(),
            ),
        ),
        (
            "redirect",
            response(
                "307 Temporary Redirect",
                "Content-Type: application/json\r\nLocation: /oauth/token\r\n",
                TOKEN_JSON,
            ),
        ),
    ] {
        assert_unavailable(exchange(vec![token]).await, case);
    }
}

#[tokio::test]
async fn requires_valid_utf8_even_inside_ignored_response_fields() {
    let with_provider_note = |body: &[u8], note: &[u8]| {
        let mut object = body
            .strip_suffix(b"}")
            .expect("fixture is a JSON object")
            .to_vec();
        object.extend_from_slice(b",\"provider_note\":\"");
        object.extend_from_slice(note);
        object.extend_from_slice(b"\"}");
        json(&object)
    };
    let valid_note = "Réception".as_bytes();
    let invalid_note = b"R\xc3\xffception";
    let valid_token = with_provider_note(TOKEN_JSON, valid_note);
    assert!(
        exchange(vec![
            valid_token.clone(),
            with_provider_note(PROFILE_JSON, valid_note),
        ])
        .await
        .expect("valid UTF-8 in ignored provider fields")
    );
    assert_unavailable(
        exchange(vec![with_provider_note(TOKEN_JSON, invalid_note)]).await,
        "invalid UTF-8 inside an ignored token field",
    );
    assert_unavailable(
        exchange(vec![
            valid_token,
            with_provider_note(PROFILE_JSON, invalid_note),
        ])
        .await,
        "invalid UTF-8 inside an ignored profile field",
    );
}

#[tokio::test]
async fn refuses_malformed_profile_media_framing_and_documents() {
    let mut overflow = PROFILE_JSON.to_vec();
    overflow.resize(16_385, b' ');
    let mut invalid_utf8 = PROFILE_JSON.to_vec();
    invalid_utf8.insert(0, 0xff);
    let mut extra_object = PROFILE_JSON.to_vec();
    extra_object.extend_from_slice(b" {}");
    let length = format!("Content-Length: {}\r\n", PROFILE_JSON.len());
    let oversized_head = format!(
        "Content-Type: application/json\r\nX-Padding: {}\r\n",
        "x".repeat(16_384)
    );
    for (case, profile) in [
        ("overflow across chunks", chunked(&overflow, "", "")),
        ("chunked with a Content-Length header", chunked(PROFILE_JSON, &length, "")),
        ("Content-Length before Transfer-Encoding", length_before_chunking()),
        ("oversized response head", response("200 OK", &oversized_head, PROFILE_JSON)),
        ("chunked with a trailer", chunked(PROFILE_JSON, "", "X-Fixture: value\r\n")),
        (
            "non-JSON media type",
            response("200 OK", "Content-Type: text/plain\r\n", PROFILE_JSON),
        ),
        (
            "duplicate media type",
            response("200 OK", "Content-Type: application/json\r\nContent-Type: application/json\r\n", PROFILE_JSON),
        ),
        (
            "explicit identity coding",
            response("200 OK", "Content-Type: application/json\r\nContent-Encoding: identity\r\n", PROFILE_JSON),
        ),
        (
            "unsupported content coding",
            response("200 OK", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", PROFILE_JSON),
        ),
        (
            "profile redirect",
            response("307 Temporary Redirect", "Content-Type: application/json\r\nLocation: /oauth/profile\r\n", PROFILE_JSON),
        ),
        ("invalid UTF-8", json(&invalid_utf8)),
        ("two JSON objects", json(&extra_object)),
        (
            "duplicate email",
            json(br#"{"success":true,"active":true,"username":"holder.k@example.test","email":"another@example.test","email":"holder.k@example.test"}"#),
        ),
        (
            "malformed numeric active",
            json(br#"{"success":true,"active":1e+,"username":"holder.k@example.test","email":"holder.k@example.test"}"#),
        ),
        (
            "duplicate username after out-of-range numeric active",
            json(br#"{"success":true,"active":1e400,"username":"holder.k@example.test","email":"holder.k@example.test","username":"holder.k@example.test"}"#),
        ),
    ] {
        assert_unavailable(exchange(vec![json(TOKEN_JSON), profile]).await, case);
    }
}

#[tokio::test]
async fn checks_the_whole_response_head_when_a_framing_header_is_split() {
    let length = format!("Content-Length: {}\r\n", PROFILE_JSON.len());
    let cases = [
        (
            "valid split chunked response",
            chunked(PROFILE_JSON, "", ""),
            &b"Transfer-En"[..],
            true,
        ),
        (
            "split Content-Length after Transfer-Encoding",
            chunked(PROFILE_JSON, &length, ""),
            &b"Content-Len"[..],
            false,
        ),
        (
            "split Transfer-Encoding after Content-Length",
            length_before_chunking(),
            &b"Transfer-En"[..],
            false,
        ),
    ];
    for (case, mut first, marker, valid) in cases {
        let split = first
            .windows(marker.len())
            .position(|window| window == marker)
            .expect("fragment marker in the HTTP response head")
            + marker.len();
        let second = first.split_off(split);
        let relay = Relay::new();
        let (sent, ready) = oneshot::channel();
        let (continue_response, send_rest) = oneshot::channel();
        let server = relay.serve(move |listener| {
            let mut profile = open_profile(&listener);
            profile.write(&first);
            sent.send(()).expect("report incomplete response head");
            send_rest.blocking_recv().expect("release rest of response");
            profile.reply(&second);
        });
        let read = sign_in(relay.port(), roots());
        let proof = verifier();
        let mut pending = pin!(read.matches_holder(CODE, &proof));
        tokio::select! {
            reached = bounded(ready) => reached.expect("first fragment was sent"),
            _ = &mut pending => panic!("{case}: resolved before the first fragment"),
        }
        // Keep the remainder off the wire while the client polls the incomplete head.
        assert!(
            timeout(Duration::from_millis(100), &mut pending)
                .await
                .is_err(),
            "{case}"
        );
        continue_response.send(()).expect("release second fragment");
        let result = bounded(&mut pending).await;
        relay.finish(server).await;
        if valid {
            assert!(result.expect(case), "{case}");
        } else {
            assert_unavailable(result, case);
        }
    }
}

#[tokio::test]
async fn refuses_provisional_responses_even_when_a_valid_final_head_follows() {
    let mut provisional_token = b"HTTP/1.1 100 Continue\r\n\r\n".to_vec();
    provisional_token.extend(json(TOKEN_JSON));
    assert_unavailable(
        exchange(vec![provisional_token]).await,
        "100 before a valid token response",
    );

    let mut provisional_profile =
        b"HTTP/1.1 103 Early Hints\r\nLink: </fixture.css>; rel=preload; as=style\r\n\r\n".to_vec();
    provisional_profile.extend(json(PROFILE_JSON));
    assert_unavailable(
        exchange(vec![json(TOKEN_JSON), provisional_profile]).await,
        "103 before a matching profile response",
    );
}

#[tokio::test]
async fn refuses_invalid_configuration_and_callback_values_before_connecting() {
    let relay = Relay::new();
    let valid = || sign_in(relay.port(), roots());
    let proof = verifier();
    for origin in [
        "",
        "http://reader.imap.test:9443",
        "https://fixture@reader.imap.test:9443",
        "https://reader.imap.test:9443/oauth",
        "https://reader.imap.test:9443?fixture",
        "https://reader.imap.test:9443#fixture",
    ] {
        let read = MailcowSignIn { origin, ..valid() };
        assert_unavailable(bounded(read.matches_holder(CODE, &proof)).await, origin);
        relay.assert_no_connection();
    }
    for (case, read) in [
        (
            "same issuer and origin",
            MailcowSignIn {
                issuer: MAILCOW,
                ..valid()
            },
        ),
        (
            "issuer with a trailing slash",
            MailcowSignIn {
                issuer: "https://issuer.example.test:8443/",
                ..valid()
            },
        ),
        (
            "empty mailbox",
            MailcowSignIn {
                mailbox: "",
                ..valid()
            },
        ),
        (
            "empty client ID",
            MailcowSignIn {
                client_id: "",
                ..valid()
            },
        ),
        (
            "colon in client ID",
            MailcowSignIn {
                client_id: "fixture:id",
                ..valid()
            },
        ),
        (
            "empty client secret",
            MailcowSignIn {
                client_secret: "",
                ..valid()
            },
        ),
        (
            "control in client secret",
            MailcowSignIn {
                client_secret: "fixture\r\nA: B",
                ..valid()
            },
        ),
        ("zero relay port", MailcowSignIn { port: 0, ..valid() }),
    ] {
        assert_unavailable(bounded(read.matches_holder(CODE, &proof)).await, case);
        relay.assert_no_connection();
    }
    let long_code = "a".repeat(1025);
    let padded = format!("{proof}=");
    let mut alternate = proof.clone();
    // The final sextet has two unused bits for 32 input bytes.
    assert_eq!(alternate.pop(), Some('4'));
    alternate.push('5');
    for (case, code, proof) in [
        ("empty code", "", proof.as_str()),
        ("space in code", "fixture code", proof.as_str()),
        ("non-ASCII code", "fixture-é", proof.as_str()),
        ("overlong code", long_code.as_str(), proof.as_str()),
        ("padded verifier", CODE, padded.as_str()),
        ("noncanonical verifier tail", CODE, alternate.as_str()),
        ("short verifier", CODE, "short"),
    ] {
        assert_unavailable(bounded(valid().matches_holder(code, proof)).await, case);
        relay.assert_no_connection();
    }
}

#[tokio::test]
async fn verifies_both_name_and_configured_trust_before_sending_credentials() {
    let empty_roots = RootCertStore::empty();
    for (case, origin, server_name, roots) in [
        (
            "untrusted authority",
            MAILCOW,
            tls::SERVER_NAME,
            &empty_roots,
        ),
        (
            "wrong certificate name",
            "https://other.example.test:9443",
            "other.example.test",
            roots(),
        ),
    ] {
        let relay = Relay::new();
        let server = relay.serve(move |listener| expect_tls_refusal(&listener, server_name));
        let read = MailcowSignIn {
            origin,
            ..sign_in(relay.port(), roots)
        };
        assert_unavailable(bounded(read.matches_holder(CODE, &verifier())).await, case);
        relay.finish(server).await;
    }
}

fn stalled_profile(relay: &Relay) -> (JoinHandle<()>, oneshot::Receiver<()>) {
    let (sent, ready) = oneshot::channel();
    let server = relay.serve(move |listener| {
        let mut profile = open_profile(&listener);
        let mut partial = json(PROFILE_JSON);
        partial.pop().expect("profile ends with the closing brace");
        profile.write(&partial);
        sent.send(()).expect("report partial profile");
        profile.expect_client_closed();
    });
    (server, ready)
}

#[tokio::test]
async fn a_stalled_profile_times_out_without_retry_and_closes_the_connection() {
    let relay = Relay::new();
    let (server, ready) = stalled_profile(&relay);
    let read = sign_in(relay.port(), roots());
    let proof = verifier();
    let mut pending = pin!(read.matches_holder(CODE, &proof));
    tokio::select! {
        reached = bounded(ready) => reached.expect("partial profile was sent"),
        _ = &mut pending => panic!("sign-in ended before the stalled profile"),
    }
    assert!(
        timeout(Duration::from_millis(250), &mut pending)
            .await
            .is_err(),
        "sign-in resolved before a partial profile could finish"
    );
    let result = timeout(Duration::from_secs(8), &mut pending)
        .await
        .expect("the five-second profile request deadline did not fire");
    assert_unavailable(result, "profile response stalled mid-body");
    relay.finish(server).await;
}

#[tokio::test]
async fn cancelling_a_profile_request_closes_the_connection_without_retry() {
    let relay = Relay::new();
    let (server, ready) = stalled_profile(&relay);
    let read = sign_in(relay.port(), roots());
    let proof = verifier();
    {
        let mut pending = pin!(read.matches_holder(CODE, &proof));
        tokio::select! {
            reached = bounded(ready) => reached.expect("partial profile was sent"),
            _ = &mut pending => panic!("sign-in ended before cancellation"),
        }
    }
    timeout(Duration::from_secs(3), relay.finish(server))
        .await
        .expect("cancelled sign-in retained its relay connection");
}
