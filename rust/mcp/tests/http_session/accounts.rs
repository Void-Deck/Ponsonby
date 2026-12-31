// SPDX-License-Identifier: AGPL-3.0-only

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use scraper::{Html, Selector};
use serde_json::{Value, json};
use tokio::task::LocalSet;
use url::Url;

use super::account_imap::{ALICE, Account, BOB, Exchange, with_imap};
use super::browser::{
    FORM_TYPE, Review, SCOPE, STATE, assert_private_cache, assert_rejected, callback_with_profile,
    exchange, issuer_request, parameter, post, redirect, verified_profile,
};
use super::browser_fixture::{BrowserFixture, ISSUER, REDIRECT};
use super::client::{Response, assert_tool_catalog, call, discover, receive, rpc};

#[path = "client_capabilities.rs"]
mod client_capabilities;
#[path = "connections.rs"]
mod connections;
#[path = "interactive_renewal.rs"]
mod interactive_renewal;
#[path = "journeys.rs"]
mod journeys;
#[path = "migration.rs"]
mod migration;

const LISTING: &[&str] = &["list_messages"];
const BODY: &[&str] = &["get_message"];
const LISTING_AND_BODY: &[&str] = &["get_message", "list_messages"];
const ALICE_REPLACEMENT: Account = Account {
    password: "replacement-credential-alice-fictional",
    ..ALICE
};

#[tokio::test(flavor = "current_thread")]
async fn shared_installation_keeps_two_mailboxes_independent_through_restart_refresh_and_revoke() {
    LocalSet::new()
        .run_until(async {
            let mut fixture = BrowserFixture::launch_shared().await;
            let alice_review = review(&fixture, ALICE, 80, PasswordEntry::FirstConnection).await;
            let bob_review = review(&fixture, BOB, 81, PasswordEntry::FirstConnection).await;
            fixture.assert_no_imap();

            // Leave both browsers at review, then finish in the opposite order.
            let bob_code = approve(&fixture, BOB, &bob_review, BODY, Some(BOB.password)).await;
            let alice_code = approve(
                &fixture,
                ALICE,
                &alice_review,
                LISTING,
                Some(ALICE.password),
            )
            .await;
            assert_rejected(exchange(fixture.issuer, &alice_code, &bob_review.verifier).await);
            let (alice, bob) = tokio::join!(
                exchange(fixture.issuer, &alice_code, &alice_review.verifier),
                exchange(fixture.issuer, &bob_code, &bob_review.verifier),
            );
            let (alice, bob) = (Session::issued(alice), Session::issued(bob));
            tokio::join!(
                assert_tools(&fixture, &alice, LISTING),
                assert_tools(&fixture, &bob, BODY),
            );
            let alice_reference = list(&fixture, &alice, ALICE).await;
            assert_unavailable(open(&fixture, &alice, &alice_reference).await);
            assert_unavailable(open(&fixture, &bob, &alice_reference).await);
            fixture.assert_no_imap();

            fixture.restart().await;
            assert_tools(&fixture, &alice, LISTING).await;
            assert_tools(&fixture, &bob, BODY).await;
            let (alice, bob) = tokio::join!(refresh(&fixture, &alice), refresh(&fixture, &bob));
            let (alice, bob) = (Session::issued(alice), Session::issued(bob));
            assert_tools(&fixture, &alice, LISTING).await;
            assert_tools(&fixture, &bob, BODY).await;
            list(&fixture, &alice, ALICE).await;

            let alice_current = reconnect(&fixture, ALICE, 82).await;
            assert_tools(&fixture, &bob, BODY).await;
            let bob_current = reconnect(&fixture, BOB, 83).await;
            assert_tools(&fixture, &alice_current, LISTING_AND_BODY).await;
            assert_tools(&fixture, &bob_current, LISTING_AND_BODY).await;
            let alice_reference = list(&fixture, &alice_current, ALICE).await;
            let bob_reference = list(&fixture, &bob_current, BOB).await;
            assert_ne!(
                alice_reference, bob_reference,
                "references bind the mailbox even with colliding IMAP identities"
            );
            assert_body(&fixture, &alice_current, ALICE, &alice_reference).await;
            assert_body(&fixture, &bob_current, BOB, &bob_reference).await;
            assert_unavailable(open(&fixture, &alice_current, &bob_reference).await);
            assert_unavailable(open(&fixture, &bob_current, &alice_reference).await);
            fixture.assert_no_imap();

            let (alice_refreshed, bob_refreshed) = tokio::join!(
                refresh(&fixture, &alice_current),
                refresh(&fixture, &bob_current),
            );
            let (alice_refreshed, bob_refreshed) = (
                Session::issued(alice_refreshed),
                Session::issued(bob_refreshed),
            );
            assert_revoked(&fixture, &alice_current).await;
            assert_revoked(&fixture, &bob_current).await;
            assert_tools(&fixture, &alice_refreshed, LISTING_AND_BODY).await;
            assert_tools(&fixture, &bob_refreshed, LISTING_AND_BODY).await;
            assert_body(&fixture, &alice_refreshed, ALICE, &alice_reference).await;
            assert_body(&fixture, &bob_refreshed, BOB, &bob_reference).await;
            assert_unavailable(open(&fixture, &alice_refreshed, &bob_reference).await);
            assert_unavailable(open(&fixture, &bob_refreshed, &alice_reference).await);

            // Use two families per account to exercise both revocation directions with live controls.
            revoke(&fixture, &alice_refreshed).await;
            assert_revoked(&fixture, &alice_refreshed).await;
            assert_rejected(refresh(&fixture, &alice_refreshed).await);
            assert_body(&fixture, &bob_refreshed, BOB, &bob_reference).await;

            revoke(&fixture, &bob_refreshed).await;
            assert_revoked(&fixture, &bob_refreshed).await;
            assert_rejected(refresh(&fixture, &bob_refreshed).await);
            assert_tools(&fixture, &alice, LISTING).await;
            list(&fixture, &alice, ALICE).await;
            fixture.assert_no_imap();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn shared_consent_rejects_mismatched_browser_proof_and_unverified_password() {
    LocalSet::new()
        .run_until(async {
            let fixture = BrowserFixture::launch_shared().await;
            let alice_review = review(&fixture, ALICE, 84, PasswordEntry::FirstConnection).await;
            let bob_review = review(&fixture, BOB, 85, PasswordEntry::FirstConnection).await;
            let wrong_cookie = submit(
                fixture.issuer,
                &alice_review,
                &bob_review.cookie,
                LISTING,
                Some(ALICE.password),
            )
            .await;
            assert_no_code(&wrong_cookie);
            fixture.assert_no_imap();

            let wrong_csrf = Review {
                csrf: bob_review.csrf.clone(),
                ..review(&fixture, ALICE, 89, PasswordEntry::FirstConnection).await
            };
            let wrong_proof = submit(
                fixture.issuer,
                &wrong_csrf,
                &wrong_csrf.cookie,
                LISTING,
                Some(ALICE.password),
            )
            .await;
            assert_no_code(&wrong_proof);
            fixture.assert_no_imap();

            let no_password = review(&fixture, ALICE, 86, PasswordEntry::FirstConnection).await;
            let without_credential = submit(
                fixture.issuer,
                &no_password,
                &no_password.cookie,
                LISTING,
                None,
            )
            .await;
            assert_no_code(&without_credential);
            fixture.assert_no_imap();

            let wrong_password = review(&fixture, ALICE, 87, PasswordEntry::FirstConnection).await;
            let refused = with_imap(
                &fixture,
                ALICE,
                Exchange::Credential {
                    password: BOB.password,
                    accepted: false,
                },
                submit(
                    fixture.issuer,
                    &wrong_password,
                    &wrong_password.cookie,
                    LISTING,
                    Some(BOB.password),
                ),
            )
            .await;
            assert_eq!(refused.status, 400);
            assert_no_code(&refused);

            let no_grant = review(&fixture, ALICE, 88, PasswordEntry::FirstConnection).await;
            let refused = submit(
                fixture.issuer,
                &no_grant,
                &no_grant.cookie,
                &[],
                Some(ALICE.password),
            )
            .await;
            assert_eq!(refused.status, 400);
            assert_no_code(&refused);
            fixture.assert_no_imap();

            let forged = review(&fixture, ALICE, 90, PasswordEntry::FirstConnection).await;
            let mut fields = allow_fields(&forged, LISTING, Some(ALICE.password));
            fields.push(("mailbox", BOB.mailbox));
            let refused = post_review(fixture.issuer, &forged.cookie, &fields).await;
            assert_eq!(refused.status, 400);
            assert_no_code(&refused);
            fixture.assert_no_imap();

            let declined = review(&fixture, ALICE, 91, PasswordEntry::FirstConnection).await;
            let refusal = post_review(
                fixture.issuer,
                &declined.cookie,
                &[
                    ("decision", "deny"),
                    ("state", &declined.state),
                    ("csrf", &declined.csrf),
                ],
            )
            .await;
            let callback = redirect(&refusal);
            assert_eq!(parameter(&callback, "error"), "access_denied");
            assert_eq!(parameter(&callback, "state"), STATE);
            assert_no_code(&refusal);
            let replay = submit(
                fixture.issuer,
                &declined,
                &declined.cookie,
                LISTING,
                Some(ALICE.password),
            )
            .await;
            assert_no_code(&replay);
            fixture.assert_no_imap();

            let bob_code = approve(&fixture, BOB, &bob_review, LISTING, Some(BOB.password)).await;
            let session =
                Session::issued(exchange(fixture.issuer, &bob_code, &bob_review.verifier).await);
            list(&fixture, &session, BOB).await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn verified_password_replacement_rotates_only_its_account() {
    LocalSet::new()
        .run_until(async {
            let fixture = BrowserFixture::launch_shared().await;
            let alice =
                connect_with_password(&fixture, ALICE, 92, PasswordEntry::FirstConnection).await;
            let bob =
                connect_with_password(&fixture, BOB, 93, PasswordEntry::FirstConnection).await;
            let alice_reference = list(&fixture, &alice, ALICE).await;
            let bob_reference = list(&fixture, &bob, BOB).await;
            assert_body(&fixture, &alice, ALICE, &alice_reference).await;
            assert_body(&fixture, &bob, BOB, &bob_reference).await;

            let alice_pending = review(&fixture, ALICE, 94, PasswordEntry::Reconnect).await;
            let alice_code = approve(&fixture, ALICE, &alice_pending, LISTING_AND_BODY, None).await;
            let bob_pending = review(&fixture, BOB, 95, PasswordEntry::Reconnect).await;
            let bob_code = approve(&fixture, BOB, &bob_pending, LISTING_AND_BODY, None).await;

            let replaced =
                connect_with_password(&fixture, ALICE_REPLACEMENT, 96, PasswordEntry::Reconnect)
                    .await;
            assert_ne!(
                alice.subject, replaced.subject,
                "replacement rotates that account's subject"
            );
            assert_revoked(&fixture, &alice).await;
            assert_rejected(refresh(&fixture, &alice).await);
            assert_rejected(exchange(fixture.issuer, &alice_code, &alice_pending.verifier).await);
            assert_unavailable(open(&fixture, &replaced, &alice_reference).await);
            fixture.assert_no_imap();

            let bob_reconnected =
                Session::issued(exchange(fixture.issuer, &bob_code, &bob_pending.verifier).await);
            assert_eq!(bob.subject, bob_reconnected.subject);
            assert_body(&fixture, &bob, BOB, &bob_reference).await;
            assert_body(&fixture, &bob_reconnected, BOB, &bob_reference).await;
            let new_reference = list(&fixture, &replaced, ALICE_REPLACEMENT).await;
            assert_body(&fixture, &replaced, ALICE_REPLACEMENT, &new_reference).await;

            // Explicitly resubmitting the same verified credential still rotates its account.
            let repeated =
                connect_with_password(&fixture, ALICE_REPLACEMENT, 97, PasswordEntry::Reconnect)
                    .await;
            assert_ne!(replaced.subject, repeated.subject);
            assert_revoked(&fixture, &replaced).await;
            assert_rejected(refresh(&fixture, &replaced).await);
            assert_unavailable(open(&fixture, &repeated, &new_reference).await);
            fixture.assert_no_imap();
            let current_reference = list(&fixture, &repeated, ALICE_REPLACEMENT).await;
            assert_body(&fixture, &repeated, ALICE_REPLACEMENT, &current_reference).await;
            assert_body(&fixture, &bob_reconnected, BOB, &bob_reference).await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn shared_consent_refuses_ineligible_mailcow_profiles_before_imap() {
    LocalSet::new()
        .run_until(async {
            let fixture = BrowserFixture::launch_shared().await;
            let excluded = "alice-fixture*delegate@example.test";
            let consent_control = Selector::parse("input[name=csrf], input[name=password]").expect("consent selector");
            for (proof, username, email, active) in [
                (98, excluded, excluded, true),
                (99, ALICE.mailbox, BOB.mailbox, true),
                (100, ALICE.mailbox, ALICE.mailbox, false),
            ] {
                let callback = callback_with_profile(
                    &fixture,
                    proof,
                    json!({"success": true, "active": active, "username": username, "email": email}),
                ).await;
                assert_no_code(&callback.reply);
                let document = Html::parse_document(&String::from_utf8_lossy(&callback.reply.body));
                assert!(document.select(&consent_control).next().is_none(), "ineligible profiles cannot reach consent");
                fixture.assert_no_imap();
            }

            let active = connect_with_password(&fixture, ALICE, 101, PasswordEntry::FirstConnection).await;
            list(&fixture, &active, ALICE).await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn offline_withdrawal_revokes_both_sessions_and_retains_verified_account_credentials() {
    LocalSet::new()
        .run_until(async {
            let mut fixture = BrowserFixture::launch_shared().await;
            let alice =
                connect_with_password(&fixture, ALICE, 102, PasswordEntry::FirstConnection).await;
            let bob =
                connect_with_password(&fixture, BOB, 103, PasswordEntry::FirstConnection).await;
            assert_tools(&fixture, &alice, LISTING_AND_BODY).await;
            assert_tools(&fixture, &bob, LISTING_AND_BODY).await;

            fixture.withdraw_offline().await;
            assert_revoked(&fixture, &alice).await;
            assert_revoked(&fixture, &bob).await;
            assert_rejected(refresh(&fixture, &alice).await);
            assert_rejected(refresh(&fixture, &bob).await);
            fixture.assert_no_imap();

            fixture.restart().await;
            let alice_reconnected = reconnect(&fixture, ALICE, 104).await;
            let bob_reconnected = reconnect(&fixture, BOB, 105).await;
            assert_revoked(&fixture, &alice).await;
            assert_revoked(&fixture, &bob).await;
            let alice_reference = list(&fixture, &alice_reconnected, ALICE).await;
            let bob_reference = list(&fixture, &bob_reconnected, BOB).await;
            assert_body(&fixture, &alice_reconnected, ALICE, &alice_reference).await;
            assert_body(&fixture, &bob_reconnected, BOB, &bob_reference).await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn access_token_revocation_preserves_refresh_and_the_other_account() {
    LocalSet::new()
        .run_until(async {
            let fixture = BrowserFixture::launch_shared().await;
            let alice_review = review(&fixture, ALICE, 106, PasswordEntry::FirstConnection).await;
            let alice_code = approve(
                &fixture,
                ALICE,
                &alice_review,
                LISTING,
                Some(ALICE.password),
            )
            .await;
            let alice = Session::issued(
                exchange(fixture.issuer, &alice_code, &alice_review.verifier).await,
            );
            let bob =
                connect_with_password(&fixture, BOB, 107, PasswordEntry::FirstConnection).await;
            assert_tools(&fixture, &alice, LISTING).await;
            let bob_reference = list(&fixture, &bob, BOB).await;
            assert_body(&fixture, &bob, BOB, &bob_reference).await;

            let access = alice
                .bearer
                .strip_prefix("Bearer ")
                .expect("access credential");
            let revoked = receive(
                issuer_request(
                    fixture.issuer,
                    "/revoke",
                    &[("token", access), ("token_type_hint", "access_token")],
                )
                .await,
            )
            .await;
            assert_eq!(revoked.status, 200);
            assert_revoked(&fixture, &alice).await;
            assert_tools(&fixture, &bob, LISTING_AND_BODY).await;
            assert_body(&fixture, &bob, BOB, &bob_reference).await;

            let refreshed = Session::issued(refresh(&fixture, &alice).await);
            assert_eq!(refreshed.subject, alice.subject);
            assert_tools(&fixture, &refreshed, LISTING).await;
            list(&fixture, &refreshed, ALICE).await;
            assert_revoked(&fixture, &alice).await;
        })
        .await;
}

struct Session {
    bearer: String,
    refresh: String,
    subject: String,
}

impl Session {
    fn issued(reply: Response) -> Self {
        assert_eq!(reply.status, 200, "completed account authorization");
        assert_private_cache(&reply);
        assert_no_passwords(&String::from_utf8_lossy(&reply.body));
        let token = reply.json();
        assert_eq!(token["scope"], SCOPE);
        assert!(
            token["token_type"]
                .as_str()
                .is_some_and(|kind| kind.eq_ignore_ascii_case("bearer"))
        );
        let access = token["access_token"].as_str().expect("access token");
        let claims = access.split('.').nth(1).expect("signed credential claims");
        let claims = URL_SAFE_NO_PAD.decode(claims).expect("base64url claims");
        let claims = std::str::from_utf8(&claims).expect("UTF-8 claims");
        assert_no_passwords(claims);
        let claims: Value = serde_json::from_str(claims).expect("JSON credential claims");
        let subject = claims["sub"].as_str().expect("account subject");
        assert!(!subject.is_empty());
        let refresh = token["refresh_token"].as_str().expect("refresh token");
        assert!(!refresh.is_empty());
        Self {
            bearer: format!("Bearer {access}"),
            refresh: refresh.to_owned(),
            subject: subject.to_owned(),
        }
    }
}

enum PasswordEntry {
    FirstConnection,
    Reconnect,
}

async fn review(
    fixture: &BrowserFixture,
    account: Account,
    proof: u8,
    entry: PasswordEntry,
) -> Review {
    let (review, document) = verified_profile(fixture, proof, account.mailbox).await;
    assert_no_passwords(&document.html());
    let displayed_account =
        Selector::parse("input[name=mailbox], input[name=email], input[name=username]")
            .expect("address selector");
    let mut read_only_value = false;
    for element in document.select(&displayed_account) {
        let field = element.value();
        assert!(
            field.attr("readonly").is_some() || field.attr("disabled").is_some(),
            "the verified mailbox is read-only"
        );
        read_only_value |= field.attr("value") == Some(account.mailbox);
    }
    assert!(
        read_only_value
            || document
                .root_element()
                .text()
                .any(|text| text.contains(account.mailbox)),
        "the verified mailbox is visible during consent"
    );
    let password = Selector::parse("input[name=password][type=password]:not([disabled])")
        .expect("password selector");
    match entry {
        PasswordEntry::FirstConnection => assert_eq!(document.select(&password).count(), 1),
        PasswordEntry::Reconnect => assert!(
            document
                .select(&password)
                .all(|field| field.value().attr("required").is_none())
        ),
    }
    for name in ["listing", "body"] {
        let selector = Selector::parse(&format!(
            "input[name={name}][type=checkbox][value=on]:not([disabled])"
        ))
        .expect("permission selector");
        assert_eq!(
            document.select(&selector).count(),
            1,
            "independent INBOX consent checkbox: {name}"
        );
    }
    review
}

async fn submit(
    issuer: u16,
    review: &Review,
    cookie: &str,
    tools: &[&str],
    password: Option<&str>,
) -> Response {
    post_review(issuer, cookie, &allow_fields(review, tools, password)).await
}

fn allow_fields<'a>(
    review: &'a Review,
    tools: &[&str],
    password: Option<&'a str>,
) -> Vec<(&'static str, &'a str)> {
    let mut fields = vec![
        ("decision", "allow"),
        ("state", review.state.as_str()),
        ("csrf", review.csrf.as_str()),
    ];
    if tools.contains(&"list_messages") {
        fields.push(("listing", "on"));
    }
    if tools.contains(&"get_message") {
        fields.push(("body", "on"));
    }
    if let Some(password) = password {
        fields.push(("password", password));
    }
    fields
}

async fn post_review(issuer: u16, cookie: &str, fields: &[(&str, &str)]) -> Response {
    post(
        issuer,
        "/authorize",
        &[FORM_TYPE, ("Origin", ISSUER), ("Cookie", cookie)],
        fields,
    )
    .await
}

async fn approve(
    fixture: &BrowserFixture,
    account: Account,
    review: &Review,
    tools: &[&str],
    password: Option<&'static str>,
) -> String {
    let fields = allow_fields(review, tools, password);
    approve_fields(fixture, account, review, &fields).await
}

async fn approve_fields(
    fixture: &BrowserFixture,
    account: Account,
    review: &Review,
    fields: &[(&str, &str)],
) -> String {
    let response = with_imap(
        fixture,
        account,
        Exchange::Credential {
            password: account.password,
            accepted: true,
        },
        post_review(fixture.issuer, &review.cookie, fields),
    )
    .await;
    assert_private_cache(&response);
    let location = redirect(&response);
    let registered = Url::parse(REDIRECT).expect("registered callback");
    assert_eq!(location.origin(), registered.origin());
    assert_eq!(location.path(), registered.path());
    assert_no_passwords(location.as_str());
    assert_eq!(parameter(&location, "state"), STATE);
    assert_eq!(parameter(&location, "context"), "fictional");
    assert!(!location.query_pairs().any(|(name, _)| name == "error"));
    parameter(&location, "code")
}

async fn reconnect(fixture: &BrowserFixture, account: Account, proof: u8) -> Session {
    let review = review(fixture, account, proof, PasswordEntry::Reconnect).await;
    let code = approve(fixture, account, &review, LISTING_AND_BODY, None).await;
    Session::issued(exchange(fixture.issuer, &code, &review.verifier).await)
}

async fn connect_with_password(
    fixture: &BrowserFixture,
    account: Account,
    proof: u8,
    entry: PasswordEntry,
) -> Session {
    let replacing = matches!(&entry, PasswordEntry::Reconnect);
    let review = review(fixture, account, proof, entry).await;
    let mut fields = allow_fields(&review, LISTING_AND_BODY, Some(account.password));
    if replacing {
        fields.push(("replacePassword", "on"));
    }
    let code = approve_fields(fixture, account, &review, &fields).await;
    Session::issued(exchange(fixture.issuer, &code, &review.verifier).await)
}

fn assert_no_code(response: &Response) {
    assert_no_passwords(&String::from_utf8_lossy(&response.body));
    if let Some(location) = response.header("location") {
        let location = Url::parse(location).expect("browser refusal redirect");
        assert_no_passwords(location.as_str());
        assert!(!location.query_pairs().any(|(name, _)| name == "code"));
    } else {
        assert!(
            (200..500).contains(&response.status),
            "refused consent returns a browser response"
        );
    }
}

fn assert_no_passwords(text: &str) {
    assert!(
        [ALICE.password, BOB.password, ALICE_REPLACEMENT.password]
            .into_iter()
            .all(|password| !text.contains(password)),
        "no browser, token or MCP reply discloses an IMAP app password"
    );
}

async fn assert_tools(fixture: &BrowserFixture, session: &Session, expected: &[&str]) {
    assert_tool_catalog(&discover(fixture.mcp, &session.bearer).await, expected);
}

async fn list(fixture: &BrowserFixture, session: &Session, account: Account) -> String {
    let request = async {
        receive(
            call(
                fixture.mcp,
                &session.bearer,
                "list_messages",
                json!({"limit": 1}),
            )
            .await,
        )
        .await
    };
    let response = with_imap(fixture, account, Exchange::Listing, request).await;
    let wire = String::from_utf8_lossy(&response.body);
    assert_no_passwords(&wire);
    assert!(
        !wire.contains(ALICE.body) && !wire.contains(BOB.body),
        "listing only returns metadata"
    );
    let result = response.tool_result();
    let page = result["messages"]
        .as_array()
        .expect("authorized INBOX page");
    assert_eq!(page.len(), 1);
    assert_eq!(page[0]["subject"], account.subject);
    let reference = page[0]["reference"]
        .as_str()
        .expect("opaque inbox reference");
    assert!(!reference.is_empty());
    reference.to_owned()
}

async fn open(fixture: &BrowserFixture, session: &Session, reference: &str) -> Response {
    receive(
        call(
            fixture.mcp,
            &session.bearer,
            "get_message",
            json!({"reference": reference}),
        )
        .await,
    )
    .await
}

async fn assert_body(
    fixture: &BrowserFixture,
    session: &Session,
    account: Account,
    reference: &str,
) {
    let response = with_imap(
        fixture,
        account,
        Exchange::Body,
        open(fixture, session, reference),
    )
    .await;
    assert_eq!(
        response.rpc_result(),
        json!({"content": [{"type": "text", "text": account.body}]})
    );
}

fn assert_unavailable(response: Response) {
    assert_eq!(
        response.rpc_result(),
        json!({"isError": true, "content": [{"type": "text", "text": "Message unavailable."}]})
    );
}

async fn refresh(fixture: &BrowserFixture, session: &Session) -> Response {
    receive(
        issuer_request(
            fixture.issuer,
            "/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &session.refresh),
            ],
        )
        .await,
    )
    .await
}

async fn revoke(fixture: &BrowserFixture, session: &Session) {
    let reply = receive(
        issuer_request(
            fixture.issuer,
            "/revoke",
            &[
                ("token", &session.refresh),
                ("token_type_hint", "refresh_token"),
            ],
        )
        .await,
    )
    .await;
    assert_eq!(reply.status, 200);
}

async fn assert_revoked(fixture: &BrowserFixture, session: &Session) {
    assert_eq!(
        receive(rpc(fixture.mcp, Some(&session.bearer), "tools/list", None).await)
            .await
            .status,
        401
    );
}
