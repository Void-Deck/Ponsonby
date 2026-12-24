// SPDX-License-Identifier: AGPL-3.0-only

use super::{ResponseBody, Webhook, WebhookRequest, is_public_ip, post_http};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, body::Bytes};
use ring::hmac;
use rustls::RootCertStore;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream, duplex};
use tokio::sync::oneshot;
use tokio::time::timeout;

const SIGNING_KEY: &[u8] = b"\xfb\xffsynthetic-signing-fixture";
const SUBSCRIPTION: &str = "sub_wire_fixture";
const CALLBACK: &str = "https://fixture.chatgpt.com/mcp/events%2Ftest?slot=fixture%2B1";
const TARGET: &str = "/mcp/events%2Ftest?slot=fixture%2B1";
const RECEIPT: &str = "9e454c8bae5b4f48b75d16abf5be18a2";

fn webhook_for(url: &str, secret: &str) -> Option<Webhook> {
    Webhook::new(url, secret, SUBSCRIPTION, Arc::new(RootCertStore::empty()))
}

fn encoded_secret(key: &[u8]) -> String {
    format!("whsec_{}", STANDARD.encode(key))
}

fn webhook() -> Webhook {
    webhook_for(CALLBACK, &encoded_secret(SIGNING_KEY)).expect("trusted fixture callback")
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn only_header<'a>(request: &'a WebhookRequest, name: &str) -> &'a str {
    let values = request.headers().get_all(name);
    let mut values = values.iter();
    let value = values.next().expect(name).to_str().expect(name);
    assert!(values.next().is_none(), "duplicate {name}");
    value
}

async fn signed_json(request: WebhookRequest, started: u64) -> (String, Value) {
    assert_eq!(request.method(), Method::POST);
    assert_eq!(request.uri().to_string(), TARGET);
    assert_eq!(only_header(&request, "host"), "fixture.chatgpt.com");
    assert_eq!(only_header(&request, "content-type"), "application/json");
    assert_eq!(only_header(&request, "x-mcp-subscription-id"), SUBSCRIPTION);

    let id = only_header(&request, "webhook-id").to_owned();
    assert!(!id.trim().is_empty(), "missing webhook identity");
    let timestamp = only_header(&request, "webhook-timestamp").to_owned();
    assert!(timestamp.bytes().all(|byte| byte.is_ascii_digit()));
    let signed_at: u64 = timestamp.parse().expect("Unix timestamp in seconds");
    assert!(
        (started..=unix_seconds()).contains(&signed_at),
        "stale signing time"
    );
    let signature = only_header(&request, "webhook-signature")
        .strip_prefix("v1,")
        .expect("Standard Webhooks signature version");
    let signature = STANDARD.decode(signature).expect("base64 signature");

    let body = request.into_body().collect().await.unwrap().to_bytes();
    // Standard Webhooks signs the received bytes, including their original JSON encoding.
    let signed = [
        id.as_bytes(),
        b".",
        timestamp.as_bytes(),
        b".",
        body.as_ref(),
    ]
    .concat();
    let key = hmac::Key::new(hmac::HMAC_SHA256, SIGNING_KEY);
    hmac::verify(&key, &signed, &signature).expect("valid HMAC on exact POST body");
    (
        id,
        serde_json::from_slice(&body).expect("JSON webhook body"),
    )
}

#[test]
fn callback_requires_a_trusted_https_origin_and_default_port() {
    let secret = encoded_secret(SIGNING_KEY);
    for url in [
        "https://chatgpt.com/",
        "https://openai.com/",
        "https://events.fixture.openai.com:443/callback",
        CALLBACK,
    ] {
        assert!(webhook_for(url, &secret).is_some(), "rejected {url:?}");
    }
    for url in [
        "/callback",
        "http://chatgpt.com/callback",
        "https:chatgpt.com/callback",
        "https://chatgpt.com:8443/callback",
        "https://user:pass@chatgpt.com/",
        "https://@chatgpt.com/",
        "https://chatgpt.com/#",
        "https://chatgpt.com/#ignored",
        "https://chatgpt.com.example.invalid/",
        "https://notopenai.com/",
        "https://chatgpt.com@callback.example.invalid/",
        "https://chatgpt.com./",
        "https://.chatgpt.com/",
        "https://foo..chatgpt.com/",
        "https://%63hatgpt.com/",
        "https://chatgpt.com\\callback",
        "https://chatgpt.com\t/",
        "https://1.1.1.1/",
        "https://127.0.0.1/",
        "https://[2606:4700:4700::1111]/",
        "https://[::1]/",
    ] {
        assert!(webhook_for(url, &secret).is_none(), "accepted {url:?}");
    }
}

#[test]
fn signing_secret_requires_prefix_standard_base64_and_inclusive_key_bounds() {
    for length in [24, 64] {
        let secret = encoded_secret(&vec![0xfb; length]);
        assert!(
            webhook_for(CALLBACK, &secret).is_some(),
            "rejected {length} bytes"
        );
    }
    for length in [0, 23, 65] {
        let secret = encoded_secret(&vec![0xfb; length]);
        assert!(
            webhook_for(CALLBACK, &secret).is_none(),
            "accepted {length} bytes"
        );
    }
    assert!(webhook_for(CALLBACK, &STANDARD.encode(SIGNING_KEY)).is_none());
    assert!(webhook_for(CALLBACK, "whsec_invalid!").is_none());
}

#[test]
fn callback_connections_exclude_nonpublic_addresses() {
    for address in ["1.1.1.1", "2606:4700:4700::1111"] {
        assert!(is_public_ip(address.parse().unwrap()), "rejected {address}");
    }
    for address in [
        "0.0.0.0",
        "10.0.0.1",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "192.0.0.1",
        "192.0.2.1",
        "192.168.0.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:192.0.2.1",
        "64:ff9b::a00:1",
        "2001::1",
        "2001:db8::1",
        "2002::1",
        "3fff::1",
        "fc00::1",
        "fe80::1",
        "ff02::1",
    ] {
        assert!(
            !is_public_ip(address.parse().unwrap()),
            "accepted {address}"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn verification_requires_the_fresh_signed_challenge_echo() {
    let webhook = webhook();
    let started = unix_seconds();
    let mut first_verification = None;
    assert!(
        webhook
            .verify_with(async |request| {
                let (id, body) = signed_json(request, started).await;
                let challenge = body["challenge"].as_str().expect("challenge string");
                assert!(!challenge.is_empty());
                assert_eq!(
                    body,
                    json!({"type": "verification", "challenge": challenge})
                );
                first_verification = Some((id, challenge.to_owned()));
                Some(serde_json::to_vec(&json!({"challenge": challenge})).unwrap())
            })
            .await
    );

    let (first_id, first_challenge) = first_verification.expect("performed verification");
    assert!(
        !webhook
            .verify_with(async |request| {
                let (id, body) = signed_json(request, started).await;
                let challenge = body["challenge"].as_str().expect("challenge string");
                assert_ne!(id, first_id);
                assert_ne!(challenge, first_challenge);
                Some(serde_json::to_vec(&json!({"challenge": first_challenge})).unwrap())
            })
            .await
    );
}

#[tokio::test(flavor = "current_thread")]
async fn verification_rejects_missing_or_malformed_echoes() {
    let webhook = webhook();
    for response in [
        None,
        Some(b"{}".as_slice()),
        Some(br#"{"challenge":42}"#.as_slice()),
        Some(br#"{"challenge":"truncated"#.as_slice()),
    ] {
        let mut posted = false;
        assert!(
            !webhook
                .verify_with(async |_| {
                    posted = true;
                    response.map(<[u8]>::to_vec)
                })
                .await
        );
        assert!(posted, "the response must reach the verification parser");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn delivery_signs_the_minimal_event_and_propagates_transport_failure() {
    let webhook = webhook();
    let started = unix_seconds();
    assert!(
        webhook
            .deliver_with(RECEIPT, async |request| {
                let (id, body) = signed_json(request, started).await;
                let timestamp = body["timestamp"].as_str().expect("event occurrence time");
                let occurred_at = chrono::DateTime::parse_from_rfc3339(timestamp)
                    .expect("timestamp with timezone")
                    .timestamp();
                let occurred_at = u64::try_from(occurred_at).expect("event time since epoch");
                assert!((started..=unix_seconds()).contains(&occurred_at));
                assert_eq!(
                    body,
                    json!({
                        "eventId": id,
                        "name": "ponsonby.test",
                        "timestamp": timestamp,
                        "data": {"receipt": RECEIPT},
                        "cursor": null
                    })
                );
                Some(())
            })
            .await
    );

    let mut posted = false;
    assert!(
        !webhook
            .deliver_with(RECEIPT, async |_| {
                posted = true;
                None
            })
            .await
    );
    assert!(posted, "the delivery must reach the transport");
}

const HTTP_TIMEOUT: Duration = Duration::from_secs(3);
const REQUEST_BODY: &str = "{}";

fn http_request() -> WebhookRequest {
    Request::post(TARGET)
        .header("host", "fixture.chatgpt.com")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from_static(REQUEST_BODY.as_bytes())))
        .unwrap()
}

async fn read_http_request(peer: &mut DuplexStream) {
    let mut request = BufReader::new(peer);
    let mut line = String::new();
    request.read_line(&mut line).await.unwrap();
    assert_eq!(line, format!("POST {TARGET} HTTP/1.1\r\n"));
    loop {
        line.clear();
        assert!(request.read_line(&mut line).await.unwrap() > 0);
        if line == "\r\n" {
            break;
        }
    }
    let mut body = [0; REQUEST_BODY.len()];
    request.read_exact(&mut body).await.unwrap();
    assert_eq!(body, REQUEST_BODY.as_bytes());
}

async fn exchange(response: &[u8], response_body: ResponseBody) -> Option<Vec<u8>> {
    let (client, mut peer) = duplex(16 * 1024);
    let receiver = async {
        read_http_request(&mut peer).await;
        peer.write_all(response).await.unwrap();
        peer.shutdown().await.unwrap();
    };
    let (result, ()) = timeout(HTTP_TIMEOUT, async {
        tokio::join!(post_http(client, http_request(), response_body), receiver)
    })
    .await
    .expect("in-memory HTTP exchange completed");
    result
}

#[tokio::test(flavor = "current_thread")]
async fn http_rejects_redirects_and_other_non_success_statuses() {
    let redirect = b"HTTP/1.1 302 Found\r\nlocation: https://openai.com/other\r\n\
                     content-length: 2\r\n\r\n{}";
    for body_policy in [ResponseBody::Challenge, ResponseBody::Ignore] {
        assert!(exchange(redirect, body_policy).await.is_none());
    }
    assert!(
        exchange(
            b"HTTP/1.1 403 Forbidden\r\ncontent-length: 2\r\n\r\n{}",
            ResponseBody::Challenge,
        )
        .await
        .is_none()
    );
}

#[tokio::test(flavor = "current_thread")]
async fn http_limits_complete_challenge_bodies_in_both_http_framings() {
    let boundary = vec![b'x'; 4096];
    let mut response = b"HTTP/1.1 200 OK\r\ncontent-length: 4096\r\n\r\n".to_vec();
    response.extend_from_slice(&boundary);
    assert_eq!(
        exchange(&response, ResponseBody::Challenge)
            .await
            .as_deref(),
        Some(boundary.as_slice())
    );

    let mut response = b"HTTP/1.1 200 OK\r\ncontent-length: 4097\r\n\r\n".to_vec();
    response.extend_from_slice(&boundary);
    response.push(b'x');
    assert!(exchange(&response, ResponseBody::Challenge).await.is_none());

    let mut chunked = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n1000\r\n".to_vec();
    chunked.extend_from_slice(&boundary);
    let mut response = chunked.clone();
    response.extend_from_slice(b"\r\n0\r\n\r\n");
    assert_eq!(
        exchange(&response, ResponseBody::Challenge)
            .await
            .as_deref(),
        Some(boundary.as_slice())
    );

    let mut response = chunked;
    response.extend_from_slice(b"\r\n1\r\nx\r\n0\r\n\r\n");
    assert!(exchange(&response, ResponseBody::Challenge).await.is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn http_does_not_accept_a_truncated_success_body_as_the_challenge() {
    assert!(
        exchange(
            b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\n{}",
            ResponseBody::Challenge,
        )
        .await
        .is_none()
    );
}

#[tokio::test(flavor = "current_thread")]
async fn http_delivery_acknowledges_success_without_waiting_for_the_untrusted_body() {
    let (client, mut peer) = duplex(16 * 1024);
    let (finished, completed) = oneshot::channel();
    let sender = async {
        let result = post_http(client, http_request(), ResponseBody::Ignore).await;
        finished.send(()).unwrap();
        result
    };
    let receiver = async {
        read_http_request(&mut peer).await;
        peer.write_all(b"HTTP/1.1 202 Accepted\r\ncontent-length: 10000\r\n\r\n")
            .await
            .unwrap();
        // Hold the connection open with no body bytes until the sender returns.
        completed.await.unwrap();
        drop(peer);
    };
    let (result, ()) = timeout(HTTP_TIMEOUT, async { tokio::join!(sender, receiver) })
        .await
        .expect("delivery completed at response headers");
    assert_eq!(result, Some(Vec::new()));
}
