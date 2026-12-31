// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::Duration;

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use ring::digest::{SHA256, digest};
use scraper::{Html, Selector};
use serde_json::json;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpStream;
use tokio::task::LocalSet;
use tokio::time::timeout;

use super::browser::{
    SCOPE, STATE, approve, browser_cookie, exchange, form, redirect, verified_profile,
};
use super::browser_fixture::{
    BrowserFixture, CLIENT, ISSUER, MAILBOX, MAILCOW, REDIRECT, RESOURCE,
};
use super::client::{CLIENT_CAPABILITIES, Response, receive, rpc};

const TARGET: &str = "/authorize?view=passkey-test";
const V2_CARD_URI: &str = "ui://ponsonby/client-capabilities-v2.html";
const V2_CARD_SHA256: [u8; 32] = [
    0x3d, 0xa3, 0xf0, 0x1b, 0xf7, 0xb4, 0x7b, 0xf9, 0x68, 0x9b, 0x14, 0xd7, 0x20, 0x85, 0x28, 0x86,
    0x16, 0x89, 0xaf, 0x20, 0xca, 0x62, 0x4f, 0xa0, 0x34, 0x11, 0x91, 0x7f, 0x45, 0x00, 0x18, 0xbb,
];

#[tokio::test(flavor = "current_thread")]
async fn issuer_serves_the_same_passive_passkey_test_with_or_without_cookies() {
    LocalSet::new()
        .run_until(async {
            let fixture = BrowserFixture::launch().await;
            let host = issuer_host();
            let anonymous = request(fixture.issuer, "GET", host, TARGET, "", "").await;
            let with_cookie = request(
                fixture.issuer,
                "GET",
                host,
                TARGET,
                "Cookie: __Host-ponsonby-signin-fictional=fictional-browser-cookie\r\n",
                "",
            )
            .await;

            for page in [&anonymous, &with_cookie] {
                assert_eq!(page.status, 200);
                assert_no_browser_transaction(page);
                assert!(
                    page.header("content-type")
                        .is_some_and(|value| { value.split(';').next() == Some("text/html") })
                );
                assert_eq!(page.header("cache-control"), Some("no-store"));
                assert_eq!(page.header("referrer-policy"), Some("no-referrer"));
                assert_eq!(page.header("x-content-type-options"), Some("nosniff"));
                assert_eq!(page.header("x-frame-options"), Some("DENY"));
                assert_credential_policy(page);
                assert_page_contract(page);
            }
            assert_eq!(with_cookie.body, anonymous.body);
            fixture.assert_no_imap();
            fixture.mailcow.assert_no_connection();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn passkey_test_refuses_other_routes_and_requests_that_carry_data() {
    LocalSet::new()
        .run_until(async {
            let fixture = BrowserFixture::launch().await;
            let host = issuer_host();
            for (method, authority, target, framing, body) in [
                ("GET", "wrong.example.test", TARGET, "", ""),
                ("GET", host, "/authorize/?view=passkey-test", "", ""),
                ("GET", host, "/authorize/extra?view=passkey-test", "", ""),
                (
                    "GET",
                    host,
                    "/authorize?view=passkey-test&view=passkey-test",
                    "",
                    "",
                ),
                (
                    "GET",
                    host,
                    "/authorize?view=passkey-test&state=fictional-input",
                    "",
                    "",
                ),
                (
                    "GET",
                    host,
                    "/authorize?view=passkey-test&body=fictional-input",
                    "",
                    "",
                ),
                ("GET", host, "/authorize?view=passkey%2dtest", "", ""),
                (
                    "GET",
                    host,
                    TARGET,
                    "Content-Length: 15\r\n",
                    "fictional-input",
                ),
                ("POST", host, TARGET, "Content-Length: 0\r\n", ""),
                ("PUT", host, TARGET, "Content-Length: 0\r\n", ""),
                ("DELETE", host, TARGET, "Content-Length: 0\r\n", ""),
            ] {
                let reply = request(fixture.issuer, method, authority, target, framing, body).await;
                assert!(
                    (400..500).contains(&reply.status),
                    "{method} {authority}{target} must be refused, received {}",
                    reply.status
                );
                assert_no_browser_transaction(&reply);
                let text = std::str::from_utf8(&reply.body).expect("UTF-8 refusal");
                assert!(!text.contains("Approve test email"));
                assert!(!text.contains("fictional-input"));
            }

            let reply = request(fixture.mcp, "GET", host, TARGET, "", "").await;
            assert!((400..500).contains(&reply.status), "not an MCP route");
            assert_no_browser_transaction(&reply);
            fixture.assert_no_imap();
            fixture.mailcow.assert_no_connection();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn passkey_test_refuses_to_start_even_an_otherwise_valid_oauth_sign_in() {
    LocalSet::new()
        .run_until(async {
            let fixture = BrowserFixture::launch().await;
            let verifier = URL_SAFE_NO_PAD.encode([83; 32]);
            let challenge = URL_SAFE_NO_PAD.encode(digest(&SHA256, verifier.as_bytes()));
            let oauth = form(&[
                ("response_type", "code"),
                ("client_id", CLIENT),
                ("redirect_uri", REDIRECT),
                ("resource", RESOURCE),
                ("scope", SCOPE),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
                ("state", STATE),
            ]);
            let (first, remaining) = oauth.split_once('&').expect("multiple OAuth parameters");
            let host = issuer_host();
            for view in [
                "view=passkey-test",
                "v%69ew=passkey-test",
                "view=passkey%2Dtest",
                "v%69ew=%70asskey-test",
            ] {
                for query in [
                    format!("{view}&{oauth}"),
                    format!("{first}&{view}&{remaining}"),
                    format!("{oauth}&{view}"),
                ] {
                    let path = format!("/authorize?{query}");
                    let reply = request(fixture.issuer, "GET", host, &path, "", "").await;
                    assert!(
                        (400..500).contains(&reply.status),
                        "{view} mixed with valid OAuth must be refused locally, received {}",
                        reply.status
                    );
                    assert_no_browser_transaction(&reply);
                    fixture.mailcow.assert_no_connection();
                    fixture.assert_no_imap();
                }
            }

            let path = format!("/authorize?{oauth}");
            let sign_in = request(fixture.issuer, "GET", host, &path, "", "").await;
            let location = redirect(&sign_in);
            assert_eq!(location.origin().ascii_serialization(), MAILCOW);
            assert_eq!(location.path(), "/oauth/authorize");
            assert!(browser_cookie(&sign_in).starts_with("__Host-ponsonby-signin-"));
            fixture.mailcow.assert_no_connection();
            fixture.assert_no_imap();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn authenticated_capabilities_offer_the_same_relative_browser_route_without_private_data() {
    LocalSet::new()
        .run_until(async {
            let fixture = BrowserFixture::launch().await;
            let bearer = fixture_bearer(&fixture).await;
            let access = bearer.strip_prefix("Bearer ").expect("fixture credential");

            let plain = receive(
                rpc(
                    fixture.mcp,
                    Some(&bearer),
                    "tools/call",
                    Some(json!({"name": CLIENT_CAPABILITIES})),
                )
                .await,
            )
            .await
            .rpc_result();
            let with_metadata = receive(
                rpc(
                    fixture.mcp,
                    Some(&bearer),
                    "tools/call",
                    Some(json!({
                        "name": CLIENT_CAPABILITIES,
                        "arguments": {},
                        "_meta": {"example.invalid/proof": "fictional-metadata-secret"}
                    })),
                )
                .await,
            )
            .await
            .rpc_result();
            assert_eq!(with_metadata, plain);
            let content = &plain["content"][0];
            assert_eq!(content["type"], "text");
            let instruction = content["text"].as_str().expect("static instruction");
            assert!(instruction.contains(TARGET));
            assert!(instruction.to_ascii_lowercase().contains("sign-in"));
            for private in [
                "https://",
                "http://",
                MAILBOX,
                MAILCOW,
                RESOURCE,
                access,
                "fictional-metadata-secret",
            ] {
                assert!(
                    !instruction.contains(private),
                    "instruction exposed a fixture value"
                );
            }
            read_v2_card(fixture.mcp, &bearer).await;
            fixture.assert_no_imap();
            fixture.mailcow.assert_no_connection();
        })
        .await;
}

async fn fixture_bearer(fixture: &BrowserFixture) -> String {
    let (review, _) = verified_profile(fixture, 81, MAILBOX).await;
    let code = approve(fixture.issuer, &review, false).await;
    let tokens = exchange(fixture.issuer, &code, &review.verifier).await;
    assert_eq!(tokens.status, 200);
    let tokens = tokens.json();
    let access = tokens["access_token"].as_str().expect("fixture credential");
    format!("Bearer {access}")
}

async fn read_v2_card(port: u16, bearer: &str) -> String {
    let resource = receive(
        rpc(
            port,
            Some(bearer),
            "resources/read",
            Some(json!({"uri": V2_CARD_URI})),
        )
        .await,
    )
    .await
    .rpc_result();
    let contents = resource["contents"].as_array().expect("resource contents");
    assert_eq!(contents.len(), 1);
    assert_eq!(contents[0]["uri"], V2_CARD_URI);
    assert_eq!(contents[0]["mimeType"], "text/html;profile=mcp-app");
    let html = contents[0]["text"].as_str().expect("v2 card HTML");
    assert_eq!(
        digest(&SHA256, html.as_bytes()).as_ref(),
        &V2_CARD_SHA256,
        "authenticated resource serves the original v2 card bytes"
    );
    html.to_owned()
}

fn issuer_host() -> &'static str {
    ISSUER
        .strip_prefix("https://")
        .expect("fixture HTTPS issuer")
}

async fn request(
    port: u16,
    method: &str,
    host: &str,
    target: &str,
    headers: &str,
    body: &str,
) -> Response {
    // The normal client supplies a loopback Host. This boundary needs control of
    // the authority and body framing to distinguish the issuer from other routes.
    let socket = timeout(Duration::from_secs(5), async {
        let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .expect("connect to the loopback fixture");
        let request = format!(
            "{method} {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{headers}\r\n{body}"
        );
        socket
            .write_all(request.as_bytes())
            .await
            .expect("write fixture request");
        socket
    })
    .await
    .expect("send fixture request within the I/O bound");
    receive(socket).await
}

fn assert_no_browser_transaction(reply: &Response) {
    assert!(reply.header("location").is_none());
    assert!(reply.header("set-cookie").is_none());
}

fn assert_credential_policy(reply: &Response) {
    let policy = reply
        .header("permissions-policy")
        .expect("credential policy");
    let mut credentials: Vec<_> = policy
        .split(',')
        .map(str::trim)
        .filter(|directive| directive.starts_with("publickey-credentials-"))
        .collect();
    credentials.sort_unstable();
    assert_eq!(
        credentials,
        [
            "publickey-credentials-create=(self)",
            "publickey-credentials-get=(self)"
        ]
    );
}

fn assert_page_contract(reply: &Response) {
    let html = std::str::from_utf8(&reply.body).expect("UTF-8 passkey test");
    let document = Html::parse_document(html);
    let policy = reply
        .header("content-security-policy")
        .expect("document CSP");
    let mut directives: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for directive in policy.split(';') {
        let mut words = directive.split_ascii_whitespace();
        if let Some(name) = words.next() {
            assert!(
                directives.insert(name, words.collect()).is_none(),
                "duplicate CSP directive {name}"
            );
        }
    }
    for name in ["default-src", "base-uri", "form-action", "frame-ancestors"] {
        assert_eq!(directives[name], ["'none'"], "{name}");
    }
    for (tag, directive) in [("script", "script-src"), ("style", "style-src")] {
        let selector = Selector::parse(tag).expect("static element selector");
        let mut hashes: Vec<_> = document
            .select(&selector)
            .map(|element| {
                assert!(element.value().attr("src").is_none());
                let text = element.text().collect::<String>();
                format!(
                    "'sha256-{}'",
                    STANDARD.encode(digest(&SHA256, text.as_bytes()))
                )
            })
            .collect();
        assert!(!hashes.is_empty(), "expected hash-pinned {tag}");
        hashes.sort_unstable();
        hashes.dedup();
        let mut allowed = directives[directive].clone();
        allowed.sort_unstable();
        assert_eq!(
            allowed, hashes,
            "{directive} must allow only the served blocks"
        );
    }
    for (name, values) in &directives {
        if name.ends_with("-src") && !matches!(*name, "script-src" | "style-src") {
            assert_eq!(values, &["'none'"], "{name}");
        }
    }
    let passive = Selector::parse(
        "form, iframe, object, embed, input, textarea, a[href], meta[http-equiv=refresh]",
    )
    .expect("external input, navigation and submission selector");
    assert!(document.select(&passive).next().is_none());

    let body = Selector::parse("body").expect("document body selector");
    let body = document.select(&body).next().expect("passkey test body");
    let excluded =
        Selector::parse("script, style, template, [hidden]").expect("invisible selector");
    let invisible: Vec<_> = body.select(&excluded).map(|element| element.id()).collect();
    let visible = body
        .descendants()
        .filter(|node| {
            !node
                .ancestors()
                .any(|ancestor| invisible.contains(&ancestor.id()))
        })
        .filter_map(|node| node.value().as_text().map(|text| &**text))
        .collect::<Vec<_>>()
        .join(" ");
    let visible = visible.split_whitespace().collect::<Vec<_>>().join(" ");
    for label in [
        "robin@example.invalid",
        "sam@example.invalid",
        "Saturday at the marina",
        "Meet me by the blue sailboat at ten.",
        "Ponsonby",
    ] {
        assert!(
            visible.contains(label),
            "missing visible passkey test text: {label}"
        );
    }
    let visible = visible.to_ascii_lowercase();
    assert!(visible.contains("no email") || visible.contains("no mail"));
    assert!(visible.contains("delete") || visible.contains("remove"));
    assert!(visible.contains("test passkey"));
}

// Local Chromium uses the fixture response without connecting to a Ponsonby deployment.
// Set PONSONBY_PASSKEY_CAPTURE to an existing private output directory.
#[tokio::test(flavor = "current_thread")]
#[ignore = "test-only fixture capture for the offline Chromium rehearsal"]
async fn capture_browser_passkey_response() {
    LocalSet::new()
        .run_until(async {
            let directory = std::path::PathBuf::from(
                std::env::var_os("PONSONBY_PASSKEY_CAPTURE").expect("capture directory"),
            );
            let fixture = BrowserFixture::launch().await;
            let page = request(fixture.issuer, "GET", issuer_host(), TARGET, "", "").await;
            assert_eq!(page.status, 200);
            assert_no_browser_transaction(&page);
            let names = [
                "cache-control",
                "content-security-policy",
                "content-type",
                "cross-origin-embedder-policy",
                "cross-origin-opener-policy",
                "cross-origin-resource-policy",
                "permissions-policy",
                "referrer-policy",
                "x-content-type-options",
                "x-frame-options",
            ];
            let headers: Vec<_> = names
                .iter()
                .flat_map(|name| {
                    page.headers(name)
                        .map(move |value| json!({"name": name, "value": value}))
                })
                .collect();
            let bearer = fixture_bearer(&fixture).await;
            let card = read_v2_card(fixture.mcp, &bearer).await;
            fixture.mailcow.assert_no_connection();
            fixture.assert_no_imap();
            let files = [
                ("response.html", page.body),
                (
                    "headers.json",
                    serde_json::to_vec(&headers).expect("encode fixture headers"),
                ),
                ("card.html", card.into_bytes()),
            ];
            use std::io::Write as _;
            for (name, bytes) in files {
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(directory.join(name))
                    .expect("create new fixture file")
                    .write_all(&bytes)
                    .expect("write fixture file");
            }
        })
        .await;
}
