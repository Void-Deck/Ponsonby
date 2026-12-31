// SPDX-License-Identifier: AGPL-3.0-only

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use scraper::{Html, Selector};
use serde_json::Value;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::task::LocalSet;
use tokio::time::sleep;
use url::Url;

use super::browser_fixture::{
    BrowserFixture, CLIENT, IMAP_PASSWORD, ISSUER, MAILBOX, MAILCOW, REDIRECT, RESOURCE, SECRET,
    SUBJECT, UPSTREAM_CLIENT, UPSTREAM_SECRET, basic,
};
use super::client::{Response, assert_tool_catalog, discover, receive, rpc, send};
use super::relay::Exchange;
use super::tls;

#[path = "holder_journey.rs"]
mod holder_journey;
#[path = "imap_boundary.rs"]
mod imap_boundary;

pub(super) const FORM_TYPE: (&str, &str) = ("Content-Type", "application/x-www-form-urlencoded");
pub(super) const SCOPE: &str = "ponsonby.inbox.interactive offline_access";
pub(super) const STATE: &str = "fictional client state + review";

#[tokio::test(flavor = "current_thread")]
async fn browser_consent_and_exchange_scope_tools_to_the_new_session() {
    LocalSet::new()
        .run_until(async {
            let mut fixture = BrowserFixture::launch().await;
            let unbound = begin(fixture.issuer, &URL_SAFE_NO_PAD.encode([13; 32]), SCOPE).await;
            let refused = get(
                fixture.issuer,
                &format!(
                    "/callback?{}",
                    form(&[
                        ("state", &unbound.state),
                        ("code", "fictional-unbound-code")
                    ])
                ),
                &[],
            )
            .await;
            assert!(
                (400..600).contains(&refused.status),
                "callback without browser binding must fail locally"
            );
            assert!(refused.header("location").is_none());
            fixture.mailcow.assert_no_connection();

            let original = login(&fixture, 14).await;
            let original_code = approve(fixture.issuer, &original, false).await;
            let baseline =
                bearer(exchange(fixture.issuer, &original_code, &original.verifier).await);
            assert_tools(fixture.mcp, &baseline, false).await;

            let pending = login(&fixture, 15).await;
            let approved_code = approve(fixture.issuer, &pending, true).await;
            assert_tools(fixture.mcp, &baseline, false).await;
            assert_eq!(
                receive(rpc(fixture.mcp, None, "tools/list", None).await)
                    .await
                    .status,
                401
            );

            fixture.restart().await;
            let wrong_verifier = URL_SAFE_NO_PAD.encode([16; 32]);
            assert_rejected(exchange(fixture.issuer, &approved_code, &wrong_verifier).await);
            assert_tools(fixture.mcp, &baseline, false).await;
            let updated = bearer(exchange(fixture.issuer, &approved_code, &pending.verifier).await);
            assert_tools(fixture.mcp, &updated, true).await;
            assert_tools(fixture.mcp, &baseline, false).await;

            assert_rejected(exchange(fixture.issuer, &approved_code, &pending.verifier).await);
            assert_eq!(
                receive(rpc(fixture.mcp, Some(&updated), "tools/list", None).await)
                    .await
                    .status,
                401
            );
            assert_tools(fixture.mcp, &baseline, false).await;
            fixture.assert_no_imap();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn disconnected_refresh_keeps_the_original_credential_when_commit_was_blocked() {
    LocalSet::new()
        .run_until(async {
            let fixture = BrowserFixture::launch().await;
            let review = login(&fixture, 31).await;
            let code = approve(fixture.issuer, &review, false).await;
            let issued = exchange(fixture.issuer, &code, &review.verifier).await;
            let token = issued.json();
            let refresh = token["refresh_token"]
                .as_str()
                .expect("session's original refresh credential");
            assert_tools(fixture.mcp, &bearer(issued), false).await;
            let fields = [("grant_type", "refresh_token"), ("refresh_token", refresh)];

            let reader = fixture.hold_ledger_reader();
            let interrupted = issuer_request(fixture.issuer, "/token", &fields).await;
            reader.reached_write().await;
            drop(interrupted);
            // Let HTTP observe EOF while the independent reader still prevents commit.
            sleep(Duration::from_millis(75)).await;
            reader.finish().await;

            let renewed = receive(issuer_request(fixture.issuer, "/token", &fields).await).await;
            assert_eq!(
                renewed.status, 200,
                "disconnect before commit must leave the original refresh credential usable"
            );
            assert!(
                renewed.json()["refresh_token"]
                    .as_str()
                    .is_some_and(|value| value != refresh),
                "a later successful refresh must issue a successor"
            );
            assert_tools(fixture.mcp, &bearer(renewed), false).await;
            fixture.assert_no_imap();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn disconnected_code_exchange_keeps_the_uncommitted_code_usable() {
    LocalSet::new()
        .run_until(async {
            let fixture = BrowserFixture::launch().await;
            let review = login(&fixture, 32).await;
            let code = approve(fixture.issuer, &review, true).await;

            let reader = fixture.hold_ledger_reader();
            let interrupted = exchange_request(fixture.issuer, &code, &review.verifier).await;
            reader.reached_write().await;
            drop(interrupted);
            sleep(Duration::from_millis(75)).await;
            reader.finish().await;

            let recovered = exchange(fixture.issuer, &code, &review.verifier).await;
            assert_eq!(
                recovered.status, 200,
                "disconnect must not consume an authorization code before commit"
            );
            assert_tools(fixture.mcp, &bearer(recovered), true).await;
            fixture.assert_no_imap();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn accepted_revocation_finishes_after_disconnect_while_commit_is_blocked() {
    LocalSet::new()
        .run_until(async {
            let fixture = BrowserFixture::launch().await;
            let first = login(&fixture, 33).await;
            let target_code = approve(fixture.issuer, &first, false).await;
            let target = exchange(fixture.issuer, &target_code, &first.verifier).await;
            let token = target.json();
            let refresh = token["refresh_token"]
                .as_str()
                .expect("target session's refresh credential");
            let target = bearer(target);
            assert_tools(fixture.mcp, &target, false).await;
            let second = login(&fixture, 34).await;
            let control_code = approve(fixture.issuer, &second, false).await;
            let control = bearer(exchange(fixture.issuer, &control_code, &second.verifier).await);

            let reader = fixture.hold_ledger_reader();
            let revoke = issuer_request(
                fixture.issuer,
                "/revoke",
                &[("token", refresh), ("token_type_hint", "refresh_token")],
            )
            .await;
            reader.reached_write().await;
            drop(revoke);
            sleep(Duration::from_millis(75)).await;
            reader.finish().await;

            assert_eq!(
                receive(rpc(fixture.mcp, Some(&target), "tools/list", None).await)
                    .await
                    .status,
                401,
                "an accepted revocation must remove the target session after EOF"
            );
            assert_tools(fixture.mcp, &control, false).await;
            fixture.assert_no_imap();
        })
        .await;
}

struct Pending {
    state: String,
    challenge: String,
    cookie: String,
}

pub(super) struct Review {
    pub(super) state: String,
    pub(super) csrf: String,
    pub(super) cookie: String,
    pub(super) verifier: String,
}

async fn begin(issuer: u16, verifier: &str, scope: &str) -> Pending {
    let downstream = challenge(verifier);
    let query = form(&[
        ("response_type", "code"),
        ("client_id", CLIENT),
        ("redirect_uri", REDIRECT),
        ("resource", RESOURCE),
        ("scope", scope),
        ("code_challenge", &downstream),
        ("code_challenge_method", "S256"),
        ("state", STATE),
    ]);
    let reply = get(issuer, &format!("/authorize?{query}"), &[]).await;
    let location = redirect(&reply);
    assert_eq!(location.origin().ascii_serialization(), MAILCOW);
    assert_eq!(location.path(), "/oauth/authorize");
    assert_eq!(parameter(&location, "response_type"), "code");
    assert_eq!(parameter(&location, "scope"), "profile");
    assert_eq!(parameter(&location, "client_id"), UPSTREAM_CLIENT);
    assert_eq!(
        parameter(&location, "redirect_uri"),
        format!("{ISSUER}/callback")
    );
    assert_eq!(parameter(&location, "code_challenge_method"), "S256");
    let state = parameter(&location, "state");
    let challenge = parameter(&location, "code_challenge");
    assert!(
        state != STATE && challenge != downstream,
        "the upstream transaction uses its own proof"
    );
    let cookie = browser_cookie(&reply);
    assert!(cookie.starts_with(&format!("__Host-ponsonby-signin-{state}=")));
    assert_private_cache(&reply);
    Pending {
        state,
        challenge,
        cookie,
    }
}

async fn login(fixture: &BrowserFixture, proof_byte: u8) -> Review {
    let (review, document) = verified_profile(fixture, proof_byte, MAILBOX).await;
    let marking = Selector::parse("input[type=checkbox][name=inboxReadState]:not([disabled])")
        .expect("fixture marking checkbox selector");
    let mut controls = document.select(&marking);
    let control = controls
        .next()
        .expect("compatible holder review must offer the operator-approved marking control");
    assert!(controls.next().is_none());
    assert!(
        control.value().attr("checked").is_none(),
        "ungranted marking starts unchecked"
    );
    review
}

pub(super) struct ProviderCallback {
    pub(super) reply: Response,
    pending: Pending,
    verifier: String,
    upstream_code: String,
    upstream_token: String,
}

pub(super) async fn callback_with_profile(
    fixture: &BrowserFixture,
    proof_byte: u8,
    principal: Value,
) -> ProviderCallback {
    callback_with_scope(fixture, proof_byte, principal, SCOPE).await
}

async fn callback_with_scope(
    fixture: &BrowserFixture,
    proof_byte: u8,
    principal: Value,
    scope: &str,
) -> ProviderCallback {
    let verifier = URL_SAFE_NO_PAD.encode([proof_byte; 32]);
    let pending = begin(fixture.issuer, &verifier, scope).await;
    let upstream_code = format!("fictional-upstream-code-{proof_byte}");
    let upstream_token = format!("fictional-provider-access-token-{proof_byte}");
    let peer = serve_provider_profile(
        fixture,
        &pending.challenge,
        &upstream_code,
        &upstream_token,
        move || provider_json(&principal),
    );
    let query = form(&[("state", &pending.state), ("code", &upstream_code)]);
    let reply = get(
        fixture.issuer,
        &format!("/callback?{query}"),
        &[("Cookie", &pending.cookie)],
    )
    .await;
    fixture.mailcow.finish(peer).await;
    ProviderCallback {
        reply,
        pending,
        verifier,
        upstream_code,
        upstream_token,
    }
}

pub(super) fn serve_provider_profile(
    fixture: &BrowserFixture,
    presented_challenge: &str,
    expected_code: &str,
    issued_token: &str,
    profile_reply: impl FnOnce() -> Vec<u8> + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    let presented_challenge = presented_challenge.to_owned();
    let expected_code = expected_code.to_owned();
    let issued_token = issued_token.to_owned();
    fixture.mailcow.serve(move |listener| {
        let token = Exchange::accept(&listener, tls::SERVER_NAME);
        assert_eq!(token.request.method, "POST");
        assert_eq!(token.request.path, "/oauth/token");
        assert!(
            token.request.header("authorization") == Some(&basic(UPSTREAM_CLIENT, UPSTREAM_SECRET))
        );
        let values: std::collections::BTreeMap<_, _> = form_urlencoded::parse(&token.request.body)
            .into_owned()
            .collect();
        let proof = values.get("code_verifier").expect("upstream PKCE verifier");
        assert!(
            challenge(proof) == presented_challenge,
            "token request must prove the upstream challenge"
        );
        assert_eq!(
            values.get("grant_type").map(String::as_str),
            Some("authorization_code")
        );
        assert_eq!(
            values.get("redirect_uri").map(String::as_str),
            Some(format!("{ISSUER}/callback").as_str())
        );
        assert!(values.get("code") == Some(&expected_code));
        token.reply(&provider_json(&serde_json::json!({
            "token_type": "Bearer", "access_token": issued_token,
        })));

        let profile = Exchange::accept(&listener, tls::SERVER_NAME);
        assert_eq!(profile.request.method, "GET");
        assert_eq!(profile.request.path, "/oauth/profile");
        assert!(
            profile.request.header("authorization")
                == Some(format!("Bearer {issued_token}").as_str())
        );
        assert!(profile.request.body.is_empty());
        profile.reply(&profile_reply());
    })
}

pub(super) async fn verified_profile(
    fixture: &BrowserFixture,
    proof_byte: u8,
    mailbox: &str,
) -> (Review, Html) {
    verified_profile_with_scope(fixture, proof_byte, mailbox, SCOPE).await
}

pub(super) async fn verified_profile_with_scope(
    fixture: &BrowserFixture,
    proof_byte: u8,
    mailbox: &str,
    scope: &str,
) -> (Review, Html) {
    verified_profile_review(fixture, proof_byte, mailbox, scope, |html| {
        html.contains(mailbox)
    })
    .await
}

pub(super) async fn verified_profile_matching_display(
    fixture: &BrowserFixture,
    proof_byte: u8,
    mailbox: &str,
    mailbox_is_visible: impl FnOnce(&str) -> bool,
) -> (Review, Html) {
    verified_profile_review(fixture, proof_byte, mailbox, SCOPE, mailbox_is_visible).await
}

async fn verified_profile_review(
    fixture: &BrowserFixture,
    proof_byte: u8,
    mailbox: &str,
    scope: &str,
    mailbox_is_visible: impl FnOnce(&str) -> bool,
) -> (Review, Html) {
    let ProviderCallback {
        reply,
        pending,
        verifier,
        upstream_code,
        upstream_token,
    } = callback_with_scope(
        fixture,
        proof_byte,
        serde_json::json!({"success": true, "active": true, "username": mailbox, "email": mailbox}),
        scope,
    )
    .await;
    assert_eq!(reply.status, 200, "verified holder receives a consent form");
    assert!(reply.header("location").is_none());
    assert!(
        reply
            .header("content-type")
            .is_some_and(|value| value.starts_with("text/html"))
    );
    assert_eq!(reply.header("referrer-policy"), Some("strict-origin"));
    assert_private_cache(&reply);

    let html = std::str::from_utf8(&reply.body).expect("consent document text");
    assert!(html.contains(CLIENT) && mailbox_is_visible(html) && html.contains("INBOX"));
    for private in [
        &upstream_token,
        &upstream_code,
        &verifier,
        SECRET,
        UPSTREAM_SECRET,
        IMAP_PASSWORD,
    ] {
        assert!(!html.contains(private), "consent exposed a fixture secret");
    }
    let document = Html::parse_document(html);
    let state = field(&document, "state");
    let csrf = field(&document, "csrf");
    let cookie = browser_cookie(&reply);
    assert!(
        cookie != pending.cookie,
        "the verified holder must receive new browser proof"
    );
    assert!(cookie.starts_with(&format!("__Host-ponsonby-signin-{state}=")));
    (
        Review {
            state,
            csrf,
            cookie,
            verifier,
        },
        document,
    )
}

pub(super) async fn approve(issuer: u16, review: &Review, allow_marking: bool) -> String {
    let mut fields = vec![
        ("decision", "allow"),
        ("state", review.state.as_str()),
        ("csrf", review.csrf.as_str()),
    ];
    if allow_marking {
        fields.push(("inboxReadState", "on"));
    }
    let reply = post(
        issuer,
        "/authorize",
        &[FORM_TYPE, ("Origin", ISSUER), ("Cookie", &review.cookie)],
        &fields,
    )
    .await;
    let location = redirect(&reply);
    let registered = Url::parse(REDIRECT).expect("fixture callback URL");
    assert_eq!(location.origin(), registered.origin());
    assert_eq!(location.path(), registered.path());
    assert_eq!(parameter(&location, "context"), "fictional");
    assert_eq!(parameter(&location, "state"), STATE);
    assert!(!location.query_pairs().any(|(name, _)| name == "error"));
    assert_private_cache(&reply);
    parameter(&location, "code")
}

pub(super) async fn exchange(issuer: u16, code: &str, verifier: &str) -> Response {
    receive(exchange_request(issuer, code, verifier).await).await
}

async fn exchange_request(issuer: u16, code: &str, verifier: &str) -> TcpStream {
    issuer_request(
        issuer,
        "/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("code_verifier", verifier),
            ("redirect_uri", REDIRECT),
        ],
    )
    .await
}

pub(super) async fn issuer_request(issuer: u16, path: &str, fields: &[(&str, &str)]) -> TcpStream {
    send(
        issuer,
        "POST",
        path,
        &[FORM_TYPE, ("Authorization", &basic(CLIENT, SECRET))],
        form(fields).as_bytes(),
    )
    .await
}

fn bearer(reply: Response) -> String {
    assert_eq!(reply.status, 200, "approved authorization-code exchange");
    assert_private_cache(&reply);
    let token = reply.json();
    assert!(
        token["token_type"]
            .as_str()
            .is_some_and(|kind| kind.eq_ignore_ascii_case("bearer"))
    );
    assert_eq!(token["scope"], SCOPE);
    assert!(
        (1..=600).contains(
            &token["expires_in"]
                .as_u64()
                .expect("bound on access lifetime")
        )
    );
    assert!(
        token["refresh_token"]
            .as_str()
            .is_some_and(|value| !value.is_empty())
    );
    let access = token["access_token"]
        .as_str()
        .expect("issued access credential");
    let claims = access.split('.').nth(1).expect("signed credential claims");
    let claims = URL_SAFE_NO_PAD
        .decode(claims)
        .expect("encoded credential claims");
    let raw = std::str::from_utf8(&claims).expect("UTF-8 credential claims");
    assert!(
        !raw.contains(MAILBOX),
        "issued access credential disclosed the private login"
    );
    let claims: Value = serde_json::from_str(raw).expect("JSON credential claims");
    assert_eq!(claims["sub"], SUBJECT);
    assert_eq!(claims["aud"], RESOURCE);
    assert_eq!(claims["iss"], ISSUER);
    assert_eq!(claims["client_id"], CLIENT);
    format!("Bearer {access}")
}

pub(super) fn assert_rejected(reply: Response) {
    assert_eq!(reply.status, 400);
    assert_private_cache(&reply);
    let result = reply.json();
    assert_eq!(result["error"], "invalid_grant");
    assert!(result.get("access_token").is_none());
    assert!(result.get("refresh_token").is_none());
}

async fn assert_tools(port: u16, bearer: &str, marking: bool) {
    let tools = discover(port, bearer).await;
    let expected = if marking {
        vec!["get_message", "list_messages", "set_read_state"]
    } else {
        vec!["get_message", "list_messages"]
    };
    assert_tool_catalog(&tools, &expected);
}

pub(super) fn redirect(reply: &Response) -> Url {
    assert_eq!(reply.status, 302);
    Url::parse(reply.header("location").expect("browser redirect location"))
        .expect("valid browser redirect")
}

pub(super) fn parameter(location: &Url, name: &str) -> String {
    let mut values = location
        .query_pairs()
        .filter_map(|(key, value)| (key == name).then_some(value));
    let Some(value) = values.next() else {
        panic!("missing OAuth parameter {name}");
    };
    assert!(
        !value.is_empty() && values.next().is_none(),
        "one nonempty OAuth parameter"
    );
    value.into_owned()
}

fn field(document: &Html, name: &str) -> String {
    let selector =
        Selector::parse(&format!("input[type=hidden][name={name}]")).expect("fixture selector");
    let mut found = document.select(&selector);
    let value = found
        .next()
        .expect("hidden consent field")
        .value()
        .attr("value")
        .expect("hidden field value");
    assert!(found.next().is_none() && !value.is_empty());
    value.to_owned()
}

pub(super) fn browser_cookie(reply: &Response) -> String {
    let mut active = reply.headers("set-cookie").filter(|cookie| {
        !cookie
            .split(';')
            .any(|attribute| attribute.trim().eq_ignore_ascii_case("max-age=0"))
    });
    let cookie = active.next().expect("fresh browser cookie");
    assert!(active.next().is_none(), "only one fresh transaction cookie");
    let (pair, attributes) = cookie.split_once(';').expect("cookie pair and attributes");
    let flags: Vec<_> = attributes
        .split(';')
        .map(|attribute| attribute.trim().to_ascii_lowercase())
        .collect();
    for flag in ["path=/", "secure", "httponly", "samesite=lax"] {
        assert!(
            flags.iter().any(|attribute| attribute == flag),
            "required cookie attribute {flag}"
        );
    }
    assert!(
        flags
            .iter()
            .all(|attribute| !attribute.starts_with("domain="))
    );
    pair.to_owned()
}

pub(super) fn assert_private_cache(reply: &Response) {
    assert_eq!(reply.header("cache-control"), Some("no-store"));
    assert_eq!(reply.header("pragma"), Some("no-cache"));
}

fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(ring::digest::digest(
        &ring::digest::SHA256,
        verifier.as_bytes(),
    ))
}

pub(super) fn form(fields: &[(&str, &str)]) -> String {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields)
        .finish()
}

pub(super) async fn get(port: u16, path: &str, headers: &[(&str, &str)]) -> Response {
    receive(send(port, "GET", path, headers, &[]).await).await
}

pub(super) async fn post(
    port: u16,
    path: &str,
    headers: &[(&str, &str)],
    fields: &[(&str, &str)],
) -> Response {
    receive(send(port, "POST", path, headers, form(fields).as_bytes()).await).await
}

pub(super) fn provider_json(value: &Value) -> Vec<u8> {
    let body = value.to_string();
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len(),
    ).into_bytes()
}
