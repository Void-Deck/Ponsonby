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
use super::client::{CLIENT_CAPABILITIES, Response, receive, rpc, send};

const TARGET: &str = "/authorize?view=passkey-test";
const RELATED_ORIGINS: &str = "/.well-known/webauthn";
pub(super) const CARD_URI: &str = "ui://ponsonby/client-capabilities-v7.html";
const WIDGET_ORIGIN: &str =
    "https://mcp-endpoint-30393706bcee2d33c92320f6edcb845b.web-sandbox.oaiusercontent.com";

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
async fn browser_related_origins_are_disabled_without_the_exact_operator_opt_in() {
    LocalSet::new()
        .run_until(async {
            let wrong_widget =
                "https://mcp-endpoint-00000000000000000000000000000000.web-sandbox.oaiusercontent.com";
            let default = BrowserFixture::launch().await;
            let wrong = BrowserFixture::launch_with_chat_passkey_origin(wrong_widget).await;
            for fixture in [&default, &wrong] {
                let reply = request(fixture.issuer, "GET", issuer_host(), RELATED_ORIGINS, "", "").await;
                assert_related_origins_refused(&reply);
                fixture.assert_no_imap();
                fixture.mailcow.assert_no_connection();
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn related_origins_publish_only_the_exact_widget_on_the_issuer() {
    LocalSet::new()
        .run_until(async {
            let fixture = BrowserFixture::launch_with_chat_passkey_origin(WIDGET_ORIGIN).await;
            assert_related_origins_enabled(&fixture).await;
            let host = issuer_host();
            for (method, authority, target, framing, body) in [
                ("GET", "wrong.example.test", RELATED_ORIGINS, "", ""),
                ("GET", host, "/.well-known/webauthn?fictional=input", "", ""),
                ("POST", host, RELATED_ORIGINS, "Content-Length: 0\r\n", ""),
                (
                    "GET",
                    host,
                    RELATED_ORIGINS,
                    "Content-Length: 15\r\n",
                    "fictional-input",
                ),
            ] {
                let reply = request(fixture.issuer, method, authority, target, framing, body).await;
                assert_related_origins_refused(&reply);
            }

            let resource = url::Url::parse(RESOURCE).expect("valid fixture resource");
            let resource_host = resource.host_str().expect("fixture resource authority");
            for host in [host, resource_host] {
                let reply = request(fixture.mcp, "GET", host, RELATED_ORIGINS, "", "").await;
                assert_related_origins_refused(&reply);
            }
            fixture.assert_no_imap();
            fixture.mailcow.assert_no_connection();
        })
        .await;
}

async fn assert_related_origins_enabled(fixture: &BrowserFixture) {
    let reply = request(
        fixture.issuer,
        "GET",
        issuer_host(),
        RELATED_ORIGINS,
        "",
        "",
    )
    .await;
    assert_eq!(reply.status, 200);
    assert_no_browser_transaction(&reply);
    assert_eq!(reply.header("cache-control"), Some("no-store"));
    assert!(
        reply
            .header("content-type")
            .is_some_and(|value| { value.split(';').next() == Some("application/json") })
    );
    assert_eq!(reply.json(), json!({"origins": [WIDGET_ORIGIN]}));
}

#[track_caller]
fn assert_related_origins_refused(reply: &Response) {
    assert!(
        (400..500).contains(&reply.status),
        "related origins must be refused, received {}",
        reply.status
    );
    assert_no_browser_transaction(reply);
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
            let card = read_card(fixture.mcp, &bearer).await;
            assert_eq!(
                card,
                read_card_with_forwarding_headers(fixture.mcp, &bearer).await
            );
            for private in [
                MAILBOX,
                MAILCOW,
                RESOURCE,
                access,
                "fictional-proxy.example.test",
            ] {
                assert!(
                    !card.contains(private),
                    "card exposed a private fixture value"
                );
            }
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

async fn read_card(port: u16, bearer: &str) -> String {
    let resource = receive(
        rpc(
            port,
            Some(bearer),
            "resources/read",
            Some(json!({"uri": CARD_URI})),
        )
        .await,
    )
    .await
    .rpc_result();
    let contents = resource["contents"].as_array().expect("resource contents");
    assert_eq!(contents.len(), 1);
    assert_eq!(contents[0]["uri"], CARD_URI);
    assert_eq!(contents[0]["mimeType"], "text/html;profile=mcp-app");
    let html = contents[0]["text"].as_str().expect("v7 card HTML");
    assert_installation_card(html);
    html.to_owned()
}

async fn read_card_with_forwarding_headers(port: u16, bearer: &str) -> String {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "resources/read",
        "params": {
            "uri": CARD_URI,
            "_meta": {"example.invalid/issuer": "https://fictional-proxy.example.test"}
        },
    });
    let headers = [
        ("Content-Type", "application/json"),
        ("Accept", "application/json, text/event-stream"),
        ("MCP-Protocol-Version", "2025-11-25"),
        ("Authorization", bearer),
        ("Forwarded", "host=fictional-proxy.example.test;proto=http"),
        ("X-Forwarded-Host", "fictional-proxy.example.test"),
        ("X-Forwarded-Proto", "http"),
    ];
    let response = receive(send(port, "POST", "/mcp", &headers, body.to_string().as_bytes()).await)
        .await
        .rpc_result();
    response["contents"][0]["text"]
        .as_str()
        .expect("v7 card HTML with forwarding headers")
        .to_owned()
}

pub(super) fn assert_installation_card(html: &str) {
    let document = Html::parse_document(html);
    let links = Selector::parse("a[href]").expect("card link selector");
    let mut links = document.select(&links);
    let standalone = links.next().expect("standalone walkthrough link");
    assert!(
        links.next().is_none(),
        "standalone walkthrough is the only linked navigation"
    );
    let standalone = standalone.value();
    let entry = format!("{ISSUER}{TARGET}");
    assert_eq!(standalone.attr("id"), Some("standalone"));
    assert_eq!(standalone.attr("href"), Some(entry.as_str()));
    assert_eq!(standalone.attr("target"), Some("_blank"));
    assert!(standalone.attr("ping").is_none());
    let mut relations: Vec<_> = standalone
        .attr("rel")
        .expect("link relationship")
        .split_ascii_whitespace()
        .collect();
    relations.sort_unstable();
    assert_eq!(relations, ["noopener", "noreferrer"]);
    assert!(
        html.contains(WIDGET_ORIGIN),
        "card includes the configured widget origin"
    );

    for selector in [
        "textarea#website-details, input#website-details",
        "button#verify-website",
    ] {
        let selector = Selector::parse(selector).expect("private paste control selector");
        assert_eq!(
            document.select(&selector).count(),
            1,
            "missing or duplicate paste control"
        );
    }
    let status = Selector::parse("#rehearsal-status").expect("rehearsal status selector");
    assert_eq!(
        document.select(&status).count(),
        1,
        "rehearsal status region"
    );
    let network = Selector::parse(
        "form, iframe, object, embed, script[src], link[href], img[src], meta[http-equiv=refresh]",
    )
    .expect("external load, submission or redirect selector");
    assert!(document.select(&network).next().is_none());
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
        "form, iframe, object, embed, input, textarea:not(#test-details[readonly]), a[href], meta[http-equiv=refresh]",
    )
    .expect("external input, navigation and submission selector");
    assert!(document.select(&passive).next().is_none());

    let details = Selector::parse("#test-details").expect("website details selector");
    assert_eq!(document.select(&details).count(), 1);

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
            let fixture = BrowserFixture::launch_with_chat_passkey_origin(WIDGET_ORIGIN).await;
            assert_related_origins_enabled(&fixture).await;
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
            let card = read_card(fixture.mcp, &bearer).await;
            fixture.mailcow.assert_no_connection();
            fixture.assert_no_imap();
            let disabled_fixture = BrowserFixture::launch().await;
            let related_origins = request(
                disabled_fixture.issuer,
                "GET",
                issuer_host(),
                RELATED_ORIGINS,
                "",
                "",
            )
            .await;
            assert_related_origins_refused(&related_origins);
            let disabled_bearer = fixture_bearer(&disabled_fixture).await;
            let disabled_card = read_card(disabled_fixture.mcp, &disabled_bearer).await;
            disabled_fixture.mailcow.assert_no_connection();
            disabled_fixture.assert_no_imap();

            let files = [
                ("response.html", page.body),
                (
                    "headers.json",
                    serde_json::to_vec(&headers).expect("encode fixture headers"),
                ),
                ("card.html", card.into_bytes()),
                ("card-off.html", disabled_card.into_bytes()),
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
