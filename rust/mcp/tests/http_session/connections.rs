// SPDX-License-Identifier: AGPL-3.0-only

use std::future::Future;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use scraper::{ElementRef, Html, Selector};
use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::sync::oneshot;
use tokio::task::LocalSet;
use tokio::time::timeout;
use url::Url;

use crate::browser::{
    FORM_TYPE, approve as approve_holder, assert_private_cache, assert_rejected, browser_cookie,
    exchange, form, get, parameter, post, provider_json, redirect, serve_provider_profile,
    verified_profile, verified_profile_with_scope,
};
use crate::browser_fixture::{
    BrowserFixture, IMAP_PASSWORD, ISSUER, MAILBOX, MAILCOW, REDIRECT, SECRET, SUBJECT,
    UPSTREAM_CLIENT, UPSTREAM_SECRET,
};
use crate::client::{Response, assert_tool_catalog, discover, receive, rpc, send};

use super::{
    ALICE, BOB, LISTING, PasswordEntry, Session, approve, assert_revoked, assert_tools,
    connect_with_password, reconnect, refresh, revoke,
};

const CONNECTIONS: &str = "/authorize?view=connections";
const CONTROLS_COOKIE: &str = "__Host-ponsonby-controls";
const UPSTREAM_CODE: &str = "fictional-connections-upstream-code";
const UPSTREAM_TOKEN: &str = "fictional-connections-profile-token";
const EPOCH: i64 = 1_800_000_000;
const SIGN_IN_LIFETIME: i64 = 5 * 60;

#[tokio::test(flavor = "current_thread")]
async fn connections_counts_current_sessions_for_the_verified_mailbox_only() {
    static NOW: AtomicI64 = AtomicI64::new(EPOCH);
    LocalSet::new()
        .run_until(async {
            let mut fixture =
                BrowserFixture::launch_with_clock(|| Some(NOW.load(Ordering::SeqCst))).await;
            let (review, consent) = verified_profile(&fixture, 151, MAILBOX).await;
            let links = Selector::parse("a").expect("consent page links");
            let mut connections = consent
                .select(&links)
                .filter(|link| text(*link) == "Check your existing connections");
            let link = connections
                .next()
                .expect("connection overview link during consent");
            assert!(connections.next().is_none());
            let href = link
                .value()
                .attr("href")
                .expect("clickable connection overview");
            assert_eq!(href, CONNECTIONS);
            assert_eq!(link.value().attr("target"), Some("_blank"));

            let start = get(fixture.issuer, href, &[("Cookie", &review.cookie)]).await;
            let proof = browser_proof(&start);
            let (consent_cookie_name, _) = review.cookie.split_once('=').expect("consent cookie");
            assert_ne!(
                proof.cookie_name(),
                consent_cookie_name,
                "preserve the original tab's proof"
            );
            let response = complete(&fixture, &proof, MAILBOX).await;
            assert_overview(&response, &proof, MAILBOX, 0, 0, &[]);

            let connections_page = private_document(&response);
            let mut test_links = connections_page
                .select(&links)
                .filter(|link| link.value().attr("href") == Some("/authorize?view=passkey-test"));
            let test_link = test_links.next().expect("public passkey test link");
            assert!(test_links.next().is_none());
            assert_eq!(test_link.value().attr("target"), Some("_blank"));
            let rel = test_link.value().attr("rel").unwrap_or_default();
            let no_referrer = rel
                .split_ascii_whitespace()
                .any(|word| word == "noreferrer");
            let no_opener = rel.split_ascii_whitespace().any(|word| word == "noopener");
            assert!(
                no_referrer
                    || (no_opener
                        && test_link.value().attr("referrerpolicy") == Some("no-referrer")),
                "opening the test must expose neither the original tab nor its URL"
            );

            let code = approve_holder(fixture.issuer, &review, true).await;
            let holder = Session::issued(exchange(fixture.issuer, &code, &review.verifier).await);
            fixture
                .enable_multi_mailbox(MAILBOX)
                .await
                .expect("upgrade while preserving the original holder's sessions");
            let bob =
                connect_with_password(&fixture, BOB, 152, PasswordEntry::FirstConnection).await;
            let (review, _) = verified_profile_with_scope(
                &fixture,
                153,
                BOB.mailbox,
                "ponsonby.inbox.interactive",
            )
            .await;
            let code = approve(&fixture, BOB, &review, LISTING, None).await;
            let reply = exchange(fixture.issuer, &code, &review.verifier).await;
            assert_eq!(reply.status, 200, "issue a short session without renewal");
            let token = reply.json();
            assert!(token.get("refresh_token").is_none());
            let short_access = token["access_token"].as_str().expect("short access token");
            let short_bearer = format!("Bearer {short_access}");
            let expires_after = token["expires_in"].as_i64().expect("short access lifetime");
            assert!(expires_after > 0);
            let secrets = [
                holder
                    .bearer
                    .strip_prefix("Bearer ")
                    .expect("holder access token"),
                holder.refresh.as_str(),
                bob.bearer
                    .strip_prefix("Bearer ")
                    .expect("added access token"),
                bob.refresh.as_str(),
                bob.subject.as_str(),
                short_access,
                code.as_str(),
            ];

            overview(&fixture, MAILBOX, 1, 1, &secrets).await;
            overview(&fixture, BOB.mailbox, 2, 1, &secrets).await;
            assert_tools(&fixture, &bob, &["get_message", "list_messages"]).await;
            assert_tool_catalog(&discover(fixture.mcp, &short_bearer).await, LISTING);

            NOW.store(EPOCH + expires_after, Ordering::SeqCst);
            let expired =
                receive(rpc(fixture.mcp, Some(&short_bearer), "tools/list", None).await).await;
            assert_eq!(expired.status, 401);
            overview(&fixture, BOB.mailbox, 1, 1, &secrets).await;
            overview(&fixture, MAILBOX, 1, 1, &secrets).await;
            assert_eq!(refresh(&fixture, &holder).await.status, 200);
            assert_eq!(refresh(&fixture, &bob).await.status, 200);
            fixture.assert_no_imap();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn connections_starts_only_for_the_exact_issuer_get() {
    LocalSet::new()
        .run_until(async {
            let fixture = BrowserFixture::launch().await;
            for path in [
                "/authorize?view",
                "/authorize?view=Connections",
                "/authorize?view=connections&view=connections",
                "/authorize?view=connections&email=bob-fixture%40example.test",
                "/authorize?view=connections&subject=opaque-fictional-browser-holder",
            ] {
                assert_no_sign_in(&get(fixture.issuer, path, &[]).await);
            }
            assert_no_sign_in(&get(fixture.mcp, CONNECTIONS, &[]).await);
            assert_no_sign_in(
                &post(
                    fixture.issuer,
                    CONNECTIONS,
                    &[FORM_TYPE],
                    &[("view", "connections")],
                )
                .await,
            );
            let mut with_body = send(
                fixture.issuer,
                "GET",
                CONNECTIONS,
                &[("Content-Length", "1")],
                &[],
            )
            .await;
            timeout(Duration::from_secs(4), with_body.write_all(b"x"))
                .await
                .expect("bound the fixture's one-byte GET body")
                .expect("send the GET body");
            assert_no_sign_in(&receive(with_body).await);
            fixture.mailcow.assert_no_connection();
            fixture.assert_no_imap();
            overview(&fixture, MAILBOX, 0, 0, &[]).await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn connections_rejects_missing_mismatched_and_replayed_browser_proof() {
    LocalSet::new()
        .run_until(async {
            let fixture = BrowserFixture::launch().await;
            let first = begin(&fixture).await;
            let second = begin(&fixture).await;
            assert_ne!(first.state, second.state);
            assert_ne!(first.challenge, second.challenge);
            assert_ne!(first.cookie, second.cookie);
            let missing_cookie = begin(&fixture).await;
            let missing_state = begin(&fixture).await;
            let altered_cookie = begin(&fixture).await;
            let wrong_cookie = format!("{}=fictional-wrong-cookie", altered_cookie.cookie_name());
            for (state, cookie) in [
                (Some(second.state.as_str()), Some(first.cookie.as_str())),
                (Some(missing_cookie.state.as_str()), None),
                (None, Some(missing_state.cookie.as_str())),
                (
                    Some(altered_cookie.state.as_str()),
                    Some(wrong_cookie.as_str()),
                ),
            ] {
                let reply = callback(&fixture, state, cookie, ("code", UPSTREAM_CODE)).await;
                assert_local_refusal(&reply);
                fixture.mailcow.assert_no_connection();
            }

            let signed_in = begin(&fixture).await;
            let reply = complete(&fixture, &signed_in, MAILBOX).await;
            assert_overview(&reply, &signed_in, MAILBOX, 0, 0, &[]);
            assert_consumed(&fixture, &signed_in).await;
            fixture.assert_no_imap();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn connections_consumes_browser_proof_on_denial_provider_failure_and_expiry() {
    static NOW: AtomicI64 = AtomicI64::new(EPOCH);
    LocalSet::new()
        .run_until(async {
            let fixture =
                BrowserFixture::launch_with_clock(|| Some(NOW.load(Ordering::SeqCst))).await;
            let denied = begin(&fixture).await;
            let reply = callback(
                &fixture,
                Some(&denied.state),
                Some(&denied.cookie),
                ("error", "access_denied"),
            )
            .await;
            assert_local_refusal(&reply);
            assert_consumed(&fixture, &denied).await;

            for provider_reply in [
                provider_json(&json!({"success":true,"active":false,"username":MAILBOX,"email":MAILBOX})),
                provider_json(&json!({"success":true,"active":true,"username":MAILBOX,"email":BOB.mailbox})),
                b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".to_vec(),
            ] {
                let pending = begin(&fixture).await;
                let peer = serve_provider_profile(
                    &fixture,
                    &pending.challenge,
                    UPSTREAM_CODE,
                    UPSTREAM_TOKEN,
                    move || provider_reply,
                );
                assert_local_refusal(&return_with_code(&fixture, &pending).await);
                fixture.mailcow.finish(peer).await;
                assert_consumed(&fixture, &pending).await;
            }

            let stale = begin(&fixture).await;
            NOW.store(EPOCH + SIGN_IN_LIFETIME + 1, Ordering::SeqCst);
            assert_consumed(&fixture, &stale).await;
            overview(&fixture, MAILBOX, 0, 0, &[]).await;
            fixture.assert_no_imap();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn connections_withdrawal_invalidates_pending_sign_in_and_saved_sessions() {
    LocalSet::new()
        .run_until(async {
            let fixture = BrowserFixture::launch().await;
            let (review, _) = verified_profile(&fixture, 154, MAILBOX).await;
            let code = approve_holder(fixture.issuer, &review, false).await;
            let original = Session::issued(exchange(fixture.issuer, &code, &review.verifier).await);
            overview(&fixture, MAILBOX, 1, 1, &[]).await;

            let pending = begin(&fixture).await;
            let response =
                complete_after_profile_starts(&fixture, &pending, fixture.withdraw_offline()).await;
            assert_local_refusal(&response);
            assert_consumed(&fixture, &pending).await;
            assert_rejected(refresh(&fixture, &original).await);
            overview(&fixture, MAILBOX, 0, 0, &[]).await;
            fixture.assert_no_imap();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn connections_rechecks_expiry_after_the_provider_replies() {
    static NOW: AtomicI64 = AtomicI64::new(EPOCH);
    LocalSet::new()
        .run_until(async {
            let fixture =
                BrowserFixture::launch_with_clock(|| Some(NOW.load(Ordering::SeqCst))).await;
            let pending = begin(&fixture).await;
            let response = complete_after_profile_starts(&fixture, &pending, async {
                NOW.store(EPOCH + SIGN_IN_LIFETIME + 1, Ordering::SeqCst);
            })
            .await;
            assert_local_refusal(&response);
            assert_consumed(&fixture, &pending).await;
            overview(&fixture, MAILBOX, 0, 0, &[]).await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn connections_limits_pending_logins_without_blocking_assistant_consent() {
    static NOW: AtomicI64 = AtomicI64::new(EPOCH);
    LocalSet::new()
        .run_until(async {
            let fixture =
                BrowserFixture::launch_with_clock(|| Some(NOW.load(Ordering::SeqCst))).await;
            for _ in 0..32 {
                begin(&fixture).await;
            }
            assert_local_refusal(&get(fixture.issuer, CONNECTIONS, &[]).await);
            fixture.mailcow.assert_no_connection();

            let (review, _) = verified_profile(&fixture, 155, MAILBOX).await;
            let code = approve_holder(fixture.issuer, &review, false).await;
            let session = Session::issued(exchange(fixture.issuer, &code, &review.verifier).await);
            assert_tools(&fixture, &session, &["get_message", "list_messages"]).await;

            NOW.store(EPOCH + SIGN_IN_LIFETIME + 1, Ordering::SeqCst);
            overview(&fixture, MAILBOX, 1, 1, &[]).await;
        })
        .await;
}

struct BrowserProof {
    state: String,
    challenge: String,
    cookie: String,
}

impl BrowserProof {
    fn cookie_name(&self) -> &str {
        self.cookie.split_once('=').expect("proof cookie pair").0
    }
}

async fn begin(fixture: &BrowserFixture) -> BrowserProof {
    browser_proof(&get(fixture.issuer, CONNECTIONS, &[]).await)
}

fn browser_proof(reply: &Response) -> BrowserProof {
    let location = redirect(reply);
    assert_eq!(location.origin().ascii_serialization(), MAILCOW);
    assert_eq!(location.path(), "/oauth/authorize");
    assert_eq!(parameter(&location, "client_id"), UPSTREAM_CLIENT);
    assert_eq!(parameter(&location, "scope"), "profile");
    assert_eq!(parameter(&location, "response_type"), "code");
    assert_eq!(
        parameter(&location, "redirect_uri"),
        format!("{ISSUER}/callback")
    );
    assert_eq!(parameter(&location, "code_challenge_method"), "S256");
    assert_private_cache(reply);
    BrowserProof {
        state: parameter(&location, "state"),
        challenge: parameter(&location, "code_challenge"),
        cookie: browser_cookie(reply),
    }
}

async fn callback(
    fixture: &BrowserFixture,
    state: Option<&str>,
    cookie: Option<&str>,
    result: (&str, &str),
) -> Response {
    let mut fields = vec![result];
    if let Some(state) = state {
        fields.push(("state", state));
    }
    let headers: Vec<_> = cookie
        .into_iter()
        .map(|cookie| ("Cookie", cookie))
        .collect();
    get(
        fixture.issuer,
        &format!("/callback?{}", form(&fields)),
        &headers,
    )
    .await
}

async fn return_with_code(fixture: &BrowserFixture, proof: &BrowserProof) -> Response {
    callback(
        fixture,
        Some(&proof.state),
        Some(&proof.cookie),
        ("code", UPSTREAM_CODE),
    )
    .await
}

fn active_profile(mailbox: &str) -> Vec<u8> {
    provider_json(&json!({"success": true, "active": true, "username": mailbox, "email": mailbox}))
}

async fn complete(
    fixture: &BrowserFixture,
    proof: &BrowserProof,
    mailbox: &'static str,
) -> Response {
    let peer = serve_provider_profile(
        fixture,
        &proof.challenge,
        UPSTREAM_CODE,
        UPSTREAM_TOKEN,
        move || active_profile(mailbox),
    );
    let reply = return_with_code(fixture, proof).await;
    fixture.mailcow.finish(peer).await;
    reply
}

async fn complete_after_profile_starts(
    fixture: &BrowserFixture,
    pending: &BrowserProof,
    change: impl Future<Output = ()>,
) -> Response {
    let (profile_started, started) = oneshot::channel();
    let (release, withheld) = mpsc::channel();
    let peer = serve_provider_profile(
        fixture,
        &pending.challenge,
        UPSTREAM_CODE,
        UPSTREAM_TOKEN,
        move || {
            profile_started.send(()).expect("observe profile exchange");
            withheld
                .recv_timeout(Duration::from_secs(4))
                .expect("release the synthetic profile reply");
            active_profile(MAILBOX)
        },
    );
    let query = form(&[("state", &pending.state), ("code", UPSTREAM_CODE)]);
    let callback = send(
        fixture.issuer,
        "GET",
        &format!("/callback?{query}"),
        &[("Cookie", &pending.cookie)],
        &[],
    )
    .await;
    timeout(Duration::from_secs(4), started)
        .await
        .expect("reach profile request before changing sign-in eligibility")
        .expect("receive the synthetic profile witness");
    change.await;
    release.send(()).expect("release profile");
    let response = receive(callback).await;
    fixture.mailcow.finish(peer).await;
    response
}

async fn overview(
    fixture: &BrowserFixture,
    mailbox: &'static str,
    unexpired: u32,
    renewable: u32,
    secrets: &[&str],
) {
    let proof = begin(fixture).await;
    let reply = complete(fixture, &proof, mailbox).await;
    assert_overview(&reply, &proof, mailbox, unexpired, renewable, secrets);
    fixture.assert_no_imap();
}

fn assert_overview(
    reply: &Response,
    proof: &BrowserProof,
    mailbox: &str,
    unexpired: u32,
    renewable: u32,
    secrets: &[&str],
) {
    assert_eq!(reply.status, 200);
    assert!(reply.header("location").is_none());
    assert!(
        reply
            .header("content-type")
            .is_some_and(|value| value.starts_with("text/html"))
    );
    assert_private_cache(reply);
    assert!(
        reply
            .header("content-security-policy")
            .is_some_and(|value| !value.is_empty())
    );
    let mut login_cookies = reply.headers("set-cookie").filter(|cookie| {
        cookie
            .split_once('=')
            .is_some_and(|(name, _)| name != CONTROLS_COOKIE)
    });
    let cleared = login_cookies
        .next()
        .expect("clear the browser proof cookie");
    assert_eq!(
        cleared.split_once('=').expect("cleared proof cookie").0,
        proof.cookie_name()
    );
    assert!(has_cookie_attribute(cleared, "max-age=0"));
    assert!(
        login_cookies.next().is_none(),
        "the overview must not leave another login cookie"
    );
    if unexpired == 0 {
        assert!(
            controls_header(reply).is_none(),
            "an empty overview must have no controls cookie"
        );
    } else {
        active_controls_cookie(reply, SIGN_IN_LIFETIME);
    }

    let document = private_document(reply);
    let headings = Selector::parse("h1, h2, h3, h4, h5, h6").expect("HTML headings");
    assert!(
        document
            .select(&headings)
            .any(|heading| text(heading) == "Your connections")
    );
    let body = text(document.root_element());
    assert!(
        body.contains(mailbox),
        "the page identifies the authenticated mailbox"
    );
    assert!(
        [MAILBOX, ALICE.mailbox, BOB.mailbox]
            .into_iter()
            .filter(|address| *address != mailbox)
            .all(|address| !body.contains(address)),
        "the page must not disclose another mailbox"
    );
    let counters = Selector::parse("dt").expect("description terms");
    for (label, expected) in [
        ("Unexpired sessions", unexpired),
        ("With renewal", renewable),
    ] {
        let mut terms = document
            .select(&counters)
            .filter(|term| text(*term) == label);
        let term = terms.next().expect("connection count label");
        assert!(terms.next().is_none());
        let count = term
            .next_siblings()
            .find_map(ElementRef::wrap)
            .expect("count beside label");
        assert_eq!(count.value().name(), "dd");
        assert_eq!(text(count), expected.to_string());
    }
    let html = std::str::from_utf8(&reply.body).expect("valid HTML text");
    assert!(
        secrets.iter().all(|secret| !html.contains(secret)),
        "no assistant credentials or account subjects"
    );
}

fn assert_no_sign_in(reply: &Response) {
    if let Some(location) = reply.header("location") {
        assert!(
            !Url::parse(location).is_ok_and(|url| url.origin().ascii_serialization() == MAILCOW),
            "an ineligible request must not redirect to Mailcow"
        );
    }
    assert!(!String::from_utf8_lossy(&reply.body).contains("Your connections"));
    assert!(reply.headers("set-cookie").next().is_none());
}

fn assert_local_refusal(reply: &Response) {
    assert!(matches!(reply.status, 200 | 400..=599));
    assert!(
        reply.header("location").is_none(),
        "sign-in refusal stays local"
    );
    assert!(!text(private_document(reply).root_element()).contains("Your connections"));
}

async fn assert_consumed(fixture: &BrowserFixture, proof: &BrowserProof) {
    assert_local_refusal(&return_with_code(fixture, proof).await);
    fixture.mailcow.assert_no_connection();
}

fn private_document(reply: &Response) -> Html {
    let html = std::str::from_utf8(&reply.body).expect("UTF-8 browser response");
    for secret in [
        UPSTREAM_CODE,
        UPSTREAM_TOKEN,
        SECRET,
        UPSTREAM_SECRET,
        SUBJECT,
        REDIRECT,
        IMAP_PASSWORD,
        ALICE.password,
        BOB.password,
        ALICE.body,
        BOB.body,
    ] {
        assert!(
            !html.contains(secret),
            "browser response disclosed private data"
        );
    }
    let document = Html::parse_document(html);
    let consent = Selector::parse(
        "input[name=csrf], input[name=password], input[name=decision], form[action='/authorize']",
    )
    .expect("assistant consent controls");
    assert!(
        document.select(&consent).next().is_none(),
        "no assistant consent form"
    );
    document
}

fn text(element: ElementRef<'_>) -> String {
    element.text().collect::<String>().trim().to_owned()
}

#[tokio::test(flavor = "current_thread")]
async fn connections_revokes_only_the_reviewed_connection_for_the_verified_mailbox() {
    static NOW: AtomicI64 = AtomicI64::new(EPOCH);
    LocalSet::new()
        .run_until(async {
            let mut fixture =
                BrowserFixture::launch_with_clock(|| Some(NOW.load(Ordering::SeqCst))).await;
            let holder = approve_original_holder(&fixture).await;
            fixture
                .enable_multi_mailbox(MAILBOX)
                .await
                .expect("preserve the original holder's sessions when adding a mailbox");
            let (review, _) = verified_profile_with_scope(
                &fixture,
                162,
                BOB.mailbox,
                "ponsonby.inbox.interactive",
            )
            .await;
            let code = approve(&fixture, BOB, &review, LISTING, Some(BOB.password)).await;
            let token = exchange(fixture.issuer, &code, &review.verifier).await;
            assert_eq!(token.status, 200);
            let token = token.json();
            assert!(token.get("refresh_token").is_none());
            let short_access = token["access_token"].as_str().expect("short access token");
            let short_bearer = format!("Bearer {short_access}");
            NOW.store(EPOCH + 10, Ordering::SeqCst);
            let bob = reconnect(&fixture, BOB, 161).await;
            NOW.store(EPOCH + 20, Ordering::SeqCst);
            let (review, _) = verified_profile(&fixture, 163, BOB.mailbox).await;
            let code = approve(&fixture, BOB, &review, LISTING, None).await;
            let removable =
                Session::issued(exchange(fixture.issuer, &code, &review.verifier).await);

            let holder_secrets = session_secrets(&holder);
            let bob_secrets = session_secrets(&bob);
            let removable_secrets = session_secrets(&removable);
            let secrets = [
                holder_secrets.as_slice(),
                bob_secrets.as_slice(),
                removable_secrets.as_slice(),
                &[short_access],
            ]
            .concat();
            let holder_overview = manage_overview(&fixture, MAILBOX, 1, 1, &secrets).await;
            let holder_cookie = active_controls_cookie(&holder_overview, SIGN_IN_LIFETIME);
            let holder_document = private_document(&holder_overview);
            let holder_entries = connection_articles(&holder_document, 1);
            let holder_form = rendered_action(holder_entries[0], "review");
            assert_saved_permissions(
                holder_entries[0],
                &[
                    "List inbox messages",
                    "Open messages",
                    "Mark messages read or unread",
                ],
            );

            let bob_overview = manage_overview(&fixture, BOB.mailbox, 3, 2, &secrets).await;
            let bob_cookie = active_controls_cookie(&bob_overview, SIGN_IN_LIFETIME);
            let bob_document = private_document(&bob_overview);
            let bob_entries = connection_articles(&bob_document, 3);
            let [latest, renewable, short] = bob_entries.as_slice() else {
                panic!("three live connections are listed");
            };
            let (latest, renewable, short) = (*latest, *renewable, *short);
            assert_saved_permissions(latest, &["List inbox messages", "Open messages off"]);
            assert!(article_term(latest, "Renewal").starts_with("On"));
            assert!(article_term(renewable, "Renewal").starts_with("On"));
            assert_eq!(article_term(short, "Renewal"), "Off");
            assert_saved_permissions(renewable, &["List inbox messages", "Open messages"]);
            assert_saved_permissions(short, &["List inbox messages", "Open messages off"]);
            assert_ne!(
                rendered_action(short, "review").value("choice"),
                rendered_action(renewable, "review").value("choice"),
                "each connection needs a distinct rendered choice"
            );
            assert_notifications_unapproved(renewable);
            let bob_form = rendered_action(renewable, "review");

            let mut borrowed_choice = bob_form.clone();
            borrowed_choice.set("choice", holder_form.value("choice"));
            assert_control_refused(
                &borrowed_choice.submit(&fixture, &bob_cookie).await,
                &secrets,
            );

            let confirmation = bob_form.submit(&fixture, &bob_cookie).await;
            let reviewed = confirmation_document(&confirmation, BOB.mailbox, &secrets);
            assert!(
                article_term(reviewed.root_element(), "Renewal").starts_with("On"),
                "review describes the selected renewable connection"
            );
            assert_saved_permissions(
                reviewed.root_element(),
                &["List inbox messages", "Open messages"],
            );
            assert_notifications_unapproved(reviewed.root_element());
            let confirmation_cookie = active_controls_cookie(&confirmation, SIGN_IN_LIFETIME);
            assert!(
                confirmation_cookie != bob_cookie,
                "review must rotate the browser controls cookie"
            );
            let disconnect = rendered_action(reviewed.root_element(), "disconnect");
            rendered_action(reviewed.root_element(), "close");

            assert_tools(
                &fixture,
                &holder,
                &["get_message", "list_messages", "set_read_state"],
            )
            .await;
            assert_tools(&fixture, &bob, &["get_message", "list_messages"]).await;
            assert_tool_catalog(&discover(fixture.mcp, &short_bearer).await, LISTING);

            for invalid_cookie in [&bob_cookie, &holder_cookie] {
                let refusal = disconnect.submit(&fixture, invalid_cookie).await;
                assert_control_refused(&refusal, &secrets);
            }
            let replayed_review = bob_form.submit(&fixture, &bob_cookie).await;
            assert_control_refused(&replayed_review, &secrets);
            assert_tools(&fixture, &bob, &["get_message", "list_messages"]).await;

            revoke(&fixture, &removable).await;
            assert_revoked(&fixture, &removable).await;
            let reordered = manage_overview(&fixture, BOB.mailbox, 2, 1, &secrets).await;
            let reordered = private_document(&reordered);
            let reordered_entries = connection_articles(&reordered, 2);
            assert_saved_permissions(
                reordered_entries[0],
                &["List inbox messages", "Open messages"],
            );
            assert_eq!(article_term(reordered_entries[1], "Renewal"), "Off");
            assert_tools(&fixture, &bob, &["get_message", "list_messages"]).await;

            let (first, second) = tokio::join!(
                disconnect.submit(&fixture, &confirmation_cookie),
                disconnect.submit(&fixture, &confirmation_cookie),
            );
            let (receipt, replay) = if first.status == 200 {
                (&first, &second)
            } else {
                (&second, &first)
            };
            assert_control_receipt(receipt, "Connection disconnected", &secrets);
            assert_control_refused(replay, &secrets);
            assert_revoked(&fixture, &bob).await;
            assert_rejected(refresh(&fixture, &bob).await);
            assert_tool_catalog(&discover(fixture.mcp, &short_bearer).await, LISTING);

            let renewed_holder = Session::issued(refresh(&fixture, &holder).await);
            assert_tools(
                &fixture,
                &renewed_holder,
                &["get_message", "list_messages", "set_read_state"],
            )
            .await;
            overview(&fixture, BOB.mailbox, 1, 0, &secrets).await;
            overview(&fixture, MAILBOX, 1, 1, &secrets).await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn connections_rejects_invalid_posts_and_sign_out_consumes_only_browser_controls() {
    LocalSet::new()
        .run_until(async {
            let fixture = BrowserFixture::launch().await;
            let holder = approve_original_holder(&fixture).await;
            let secrets = session_secrets(&holder);
            let overview = manage_overview(&fixture, MAILBOX, 1, 1, &secrets).await;
            let cookie = active_controls_cookie(&overview, SIGN_IN_LIFETIME);
            let document = private_document(&overview);
            let articles = connection_articles(&document, 1);
            let review = rendered_action(articles[0], "review");
            let close = rendered_action(document.root_element(), "close");
            assert_ne!(review.value("action"), close.value("action"));
            let wrong_cookie = format!("{CONTROLS_COOKIE}=fictional-unissued-controls");
            for headers in [
                vec![FORM_TYPE, ("Origin", ISSUER)],
                vec![FORM_TYPE, ("Cookie", cookie.as_str())],
                vec![
                    FORM_TYPE,
                    ("Cookie", &cookie),
                    ("Origin", "https://other.example.test"),
                ],
                vec![
                    FORM_TYPE,
                    ("Cookie", &cookie),
                    ("Origin", ISSUER),
                    ("Origin", ISSUER),
                ],
                vec![FORM_TYPE, ("Cookie", &wrong_cookie), ("Origin", ISSUER)],
            ] {
                let reply = review.submit_with_headers(&fixture, &headers).await;
                assert_control_refused(&reply, &secrets);
            }

            for name in ["view", "check", "choice", "action"] {
                let mut missing = review.clone();
                missing.fields.retain(|(key, _)| key != name);
                assert_control_refused(&missing.submit(&fixture, &cookie).await, &secrets);
                let mut duplicate = review.clone();
                duplicate
                    .fields
                    .push((name.to_owned(), review.value(name).to_owned()));
                assert_control_refused(&duplicate.submit(&fixture, &cookie).await, &secrets);
            }
            let mut wrong_view = review.clone();
            wrong_view.set("view", "connections");
            assert_control_refused(&wrong_view.submit(&fixture, &cookie).await, &secrets);
            let mut unchecked = review.clone();
            unchecked.set("check", "fictional-wrong-check");
            assert_control_refused(&unchecked.submit(&fixture, &cookie).await, &secrets);
            let mut unsupported = review.clone();
            unsupported
                .fields
                .push(("extra".to_owned(), "unexpected".to_owned()));
            assert_control_refused(&unsupported.submit(&fixture, &cookie).await, &secrets);
            let mut unreviewed = review.clone();
            unreviewed.fields.retain(|(key, _)| key != "choice");
            unreviewed.set("action", "disconnect");
            assert_control_refused(&unreviewed.submit(&fixture, &cookie).await, &secrets);

            let receipt = close.submit(&fixture, &cookie).await;
            assert_control_receipt(&receipt, "Signed out of Ponsonby", &secrets);
            assert_control_refused(&close.submit(&fixture, &cookie).await, &secrets);
            assert_control_refused(&review.submit(&fixture, &cookie).await, &secrets);

            let following = manage_overview(&fixture, MAILBOX, 1, 1, &secrets).await;
            let following_cookie = active_controls_cookie(&following, SIGN_IN_LIFETIME);
            assert_control_refused(&review.submit(&fixture, &following_cookie).await, &secrets);
            let following = private_document(&following);
            let following_entries = connection_articles(&following, 1);
            let confirmation = rendered_action(following_entries[0], "review")
                .submit(&fixture, &following_cookie)
                .await;
            let confirmation_cookie = active_controls_cookie(&confirmation, SIGN_IN_LIFETIME);
            let confirmed = confirmation_document(&confirmation, MAILBOX, &secrets);
            let cancel = rendered_action(confirmed.root_element(), "close");
            let disconnect = rendered_action(confirmed.root_element(), "disconnect");
            let receipt = cancel.submit(&fixture, &confirmation_cookie).await;
            assert_control_receipt(&receipt, "Signed out of Ponsonby", &secrets);
            assert_control_refused(
                &disconnect.submit(&fixture, &confirmation_cookie).await,
                &secrets,
            );
            assert_tools(
                &fixture,
                &holder,
                &["get_message", "list_messages", "set_read_state"],
            )
            .await;
            let renewed = Session::issued(refresh(&fixture, &holder).await);
            assert_tools(
                &fixture,
                &renewed,
                &["get_message", "list_messages", "set_read_state"],
            )
            .await;
            fixture.assert_no_imap();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn connections_controls_expire_and_refuse_a_session_withdrawn_since_review() {
    static NOW: AtomicI64 = AtomicI64::new(EPOCH);
    LocalSet::new()
        .run_until(async {
            let fixture =
                BrowserFixture::launch_with_clock(|| Some(NOW.load(Ordering::SeqCst))).await;
            let holder = approve_original_holder(&fixture).await;
            let secrets = session_secrets(&holder);

            let pending = begin(&fixture).await;
            let elapsed = SIGN_IN_LIFETIME - 30;
            NOW.store(EPOCH + elapsed, Ordering::SeqCst);
            let overview = complete(&fixture, &pending, MAILBOX).await;
            assert_overview(&overview, &pending, MAILBOX, 1, 1, &secrets);
            let cookie = active_controls_cookie(&overview, 30);
            let document = private_document(&overview);
            let articles = connection_articles(&document, 1);
            let confirmation = rendered_action(articles[0], "review")
                .submit(&fixture, &cookie)
                .await;
            let rotated = active_controls_cookie(&confirmation, 30);
            let confirmed = confirmation_document(&confirmation, MAILBOX, &secrets);
            let disconnect = rendered_action(confirmed.root_element(), "disconnect");
            NOW.store(EPOCH + SIGN_IN_LIFETIME + 1, Ordering::SeqCst);
            assert_control_refused(&disconnect.submit(&fixture, &rotated).await, &secrets);
            assert_tools(
                &fixture,
                &holder,
                &["get_message", "list_messages", "set_read_state"],
            )
            .await;

            let next = manage_overview(&fixture, MAILBOX, 1, 1, &secrets).await;
            let cookie = active_controls_cookie(&next, SIGN_IN_LIFETIME);
            let next = private_document(&next);
            let articles = connection_articles(&next, 1);
            let confirmation = rendered_action(articles[0], "review")
                .submit(&fixture, &cookie)
                .await;
            let rotated = active_controls_cookie(&confirmation, SIGN_IN_LIFETIME);
            let confirmed = confirmation_document(&confirmation, MAILBOX, &secrets);
            let disconnect = rendered_action(confirmed.root_element(), "disconnect");

            revoke(&fixture, &holder).await;
            assert_revoked(&fixture, &holder).await;
            assert_control_refused(&disconnect.submit(&fixture, &rotated).await, &secrets);
            assert_rejected(refresh(&fixture, &holder).await);
            manage_overview(&fixture, MAILBOX, 0, 0, &secrets).await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn connections_refuses_review_and_close_when_login_expires_in_flight() {
    static CLOCK: ConnectionClock = ConnectionClock::new();
    LocalSet::new()
        .run_until(async {
            let fixture = BrowserFixture::launch_with_clock(|| Some(CLOCK.sample())).await;
            let mut holder = approve_original_holder(&fixture).await;
            let tools = &["get_message", "list_messages", "set_read_state"];

            for action in ["review", "close"] {
                let login_deadline = CLOCK.now() + SIGN_IN_LIFETIME;
                let secrets = session_secrets(&holder);
                let page = manage_overview(&fixture, MAILBOX, 1, 1, &secrets).await;
                let cookie = active_controls_cookie(&page, SIGN_IN_LIFETIME);
                let document = private_document(&page);
                let review = rendered_action(connection_articles(&document, 1)[0], "review");
                let (form, cookie) = if action == "review" {
                    (review, cookie)
                } else {
                    let confirmation = review.submit(&fixture, &cookie).await;
                    let document = confirmation_document(&confirmation, MAILBOX, &secrets);
                    (
                        rendered_action(document.root_element(), "close"),
                        active_controls_cookie(&confirmation, SIGN_IN_LIFETIME),
                    )
                };
                let response = CLOCK
                    .submit_across_expiry(&fixture, &form, &cookie, login_deadline)
                    .await;
                assert_control_refused(&response, &secrets);
                assert_tools(&fixture, &holder, tools).await;
                holder = Session::issued(refresh(&fixture, &holder).await);
                assert_tools(&fixture, &holder, tools).await;
            }
            fixture.assert_no_imap();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn connections_refuses_review_when_the_selected_session_expires_in_flight() {
    static CLOCK: ConnectionClock = ConnectionClock::new();
    LocalSet::new()
        .run_until(async {
            let mut fixture = BrowserFixture::launch_with_clock(|| Some(CLOCK.sample())).await;
            approve_original_holder(&fixture).await;
            fixture
                .enable_multi_mailbox(MAILBOX)
                .await
                .expect("fixture supports independent mailbox approvals");
            let surviving =
                connect_with_password(&fixture, BOB, 172, PasswordEntry::FirstConnection).await;
            let (review, _) = verified_profile_with_scope(
                &fixture,
                173,
                BOB.mailbox,
                "ponsonby.inbox.interactive",
            )
            .await;
            let code = approve(&fixture, BOB, &review, LISTING, None).await;
            let issued_at = CLOCK.now();
            let reply = exchange(fixture.issuer, &code, &review.verifier).await;
            assert_eq!(reply.status, 200);
            let token = reply.json();
            assert!(token.get("refresh_token").is_none());
            let access = token["access_token"].as_str().expect("short access token");
            let bearer = format!("Bearer {access}");
            let expires_in = token["expires_in"].as_i64().expect("short access lifetime");
            assert!(expires_in > 0);
            let deadline = issued_at + expires_in;

            CLOCK.advance_to(deadline - 1);
            assert_tool_catalog(&discover(fixture.mcp, &bearer).await, LISTING);
            let surviving = Session::issued(refresh(&fixture, &surviving).await);
            let mut secrets = session_secrets(&surviving).to_vec();
            secrets.push(access);
            let page = manage_overview(&fixture, BOB.mailbox, 2, 1, &secrets).await;
            let cookie = active_controls_cookie(&page, SIGN_IN_LIFETIME);
            let document = private_document(&page);
            let short = connection_articles(&document, 2)
                .into_iter()
                .find(|article| article_term(*article, "Renewal") == "Off")
                .expect("the short connection is present before expiry");
            let form = rendered_action(short, "review");
            let response = CLOCK
                .submit_across_expiry(&fixture, &form, &cookie, deadline)
                .await;
            assert_control_refused(&response, &secrets);
            assert_eq!(
                receive(rpc(fixture.mcp, Some(&bearer), "tools/list", None).await)
                    .await
                    .status,
                401
            );
            overview(&fixture, BOB.mailbox, 1, 1, &secrets).await;
            let tools = &["get_message", "list_messages"];
            assert_tools(&fixture, &surviving, tools).await;
            let renewed = Session::issued(refresh(&fixture, &surviving).await);
            assert_tools(&fixture, &renewed, tools).await;
            fixture.assert_no_imap();
        })
        .await;
}

struct ConnectionClock {
    now: AtomicI64,
    after_sample: AtomicI64,
}

impl ConnectionClock {
    const fn new() -> Self {
        Self {
            now: AtomicI64::new(EPOCH),
            after_sample: AtomicI64::new(EPOCH),
        }
    }

    fn now(&self) -> i64 {
        self.now.load(Ordering::SeqCst)
    }

    fn advance_to(&self, timestamp: i64) {
        assert!(self.now.fetch_max(timestamp, Ordering::SeqCst) <= timestamp);
    }

    fn sample(&self) -> i64 {
        self.now
            .fetch_max(self.after_sample.load(Ordering::SeqCst), Ordering::SeqCst)
    }

    async fn submit_across_expiry(
        &self,
        fixture: &BrowserFixture,
        form: &RenderedAction,
        cookie: &str,
        deadline: i64,
    ) -> Response {
        self.advance_to(deadline - 1);
        // The submission sees one live time sample. Any later sample sees the expired view or session.
        self.after_sample.store(deadline + 1, Ordering::SeqCst);
        let response = form.submit(fixture, cookie).await;
        assert_eq!(self.now(), deadline + 1, "the submission sampled the clock");
        response
    }
}

async fn approve_original_holder(fixture: &BrowserFixture) -> Session {
    let (review, _) = verified_profile(fixture, 160, MAILBOX).await;
    let code = approve_holder(fixture.issuer, &review, true).await;
    Session::issued(exchange(fixture.issuer, &code, &review.verifier).await)
}

fn session_secrets(session: &Session) -> [&str; 3] {
    [
        session
            .bearer
            .strip_prefix("Bearer ")
            .expect("access token"),
        &session.refresh,
        &session.subject,
    ]
}

async fn manage_overview(
    fixture: &BrowserFixture,
    mailbox: &'static str,
    unexpired: u32,
    renewable: u32,
    secrets: &[&str],
) -> Response {
    let proof = begin(fixture).await;
    let reply = complete(fixture, &proof, mailbox).await;
    assert_overview(&reply, &proof, mailbox, unexpired, renewable, secrets);
    fixture.assert_no_imap();
    reply
}

fn controls_header(reply: &Response) -> Option<&str> {
    let mut headers = reply.headers("set-cookie").filter(|header| {
        header
            .split_once('=')
            .is_some_and(|(name, _)| name == CONTROLS_COOKIE)
    });
    let header = headers.next();
    assert!(headers.next().is_none(), "one controls cookie per response");
    header
}

fn has_cookie_attribute(header: &str, name: &str) -> bool {
    header
        .split(';')
        .skip(1)
        .any(|part| part.trim().eq_ignore_ascii_case(name))
}

fn active_controls_cookie(reply: &Response, maximum_lifetime: i64) -> String {
    let header = controls_header(reply).expect("a nonempty overview or review sets controls");
    let (pair, attributes) = header
        .split_once(';')
        .expect("control cookie with attributes");
    let (_, value) = pair.split_once('=').expect("control cookie pair");
    assert!(!value.is_empty());
    for attribute in ["secure", "httponly", "samesite=strict", "path=/"] {
        assert!(
            has_cookie_attribute(header, attribute),
            "missing cookie attribute {attribute}"
        );
    }
    let flags: Vec<_> = attributes
        .split(';')
        .map(|attribute| attribute.trim().to_ascii_lowercase())
        .collect();
    assert!(flags.iter().all(|flag| !flag.starts_with("domain=")));
    let mut ages = flags
        .iter()
        .filter_map(|flag| flag.strip_prefix("max-age="));
    let lifetime = ages
        .next()
        .expect("explicit bounded controls lifetime")
        .parse::<i64>()
        .expect("integer controls lifetime");
    assert!(ages.next().is_none());
    assert!((1..=maximum_lifetime).contains(&lifetime));
    pair.to_owned()
}

fn connection_articles(document: &Html, count: usize) -> Vec<ElementRef<'_>> {
    let article = Selector::parse("article").expect("connection articles");
    let heading = Selector::parse("h1, h2, h3, h4, h5, h6").expect("headings");
    let articles: Vec<_> = document.select(&article).collect();
    assert_eq!(articles.len(), count);
    for article in &articles {
        assert!(
            article
                .select(&heading)
                .any(|element| !text(element).is_empty())
        );
        let content = text(*article);
        for label in ["List inbox messages", "Open messages", "Renewal"] {
            assert!(content.contains(label), "missing connection detail {label}");
        }
    }
    articles
}

fn article_term(article: ElementRef<'_>, label: &str) -> String {
    let terms = Selector::parse("dt").expect("description terms");
    let mut terms = article.select(&terms).filter(|term| text(*term) == label);
    let term = terms.next().expect("connection detail exists");
    assert!(terms.next().is_none());
    let value = term
        .next_siblings()
        .find_map(ElementRef::wrap)
        .expect("connection detail value");
    assert_eq!(value.value().name(), "dd");
    text(value)
}

fn saved_permissions(article: ElementRef<'_>) -> Vec<String> {
    article_term(article, "Saved permissions")
        .split('·')
        .map(|permission| permission.trim().to_owned())
        .collect()
}

fn assert_saved_permissions(article: ElementRef<'_>, expected: &[&str]) {
    let choices = saved_permissions(article);
    let mut expected_grants: Vec<_> = expected
        .iter()
        .copied()
        .filter(|permission| !permission.ends_with(" off"))
        .collect();
    let mut grants: Vec<_> = choices
        .iter()
        .map(String::as_str)
        .filter(|permission| !permission.ends_with(" off"))
        .collect();
    expected_grants.sort_unstable();
    grants.sort_unstable();
    assert_eq!(grants, expected_grants, "exact set of granted permissions");
    for permission in expected
        .iter()
        .filter(|permission| permission.ends_with(" off"))
    {
        assert!(
            choices.iter().any(|choice| choice == *permission),
            "missing disabled permission {permission}"
        );
    }
}

fn assert_notifications_unapproved(article: ElementRef<'_>) {
    let shown = text(article);
    for label in [
        "New mail",
        "Task changes",
        "Appointment changes",
        "Appointment reminders",
        "Permission off",
        "No subscription",
    ] {
        assert!(shown.contains(label), "missing notification detail {label}");
    }
}

fn confirmation_document(reply: &Response, mailbox: &str, secrets: &[&str]) -> Html {
    let document = control_document(reply, secrets);
    let headings = Selector::parse("h1").expect("confirmation heading");
    assert!(
        document
            .select(&headings)
            .any(|element| text(element) == "Disconnect this connection?")
    );
    let shown = text(document.root_element());
    assert!(
        shown.contains(mailbox),
        "confirmation identifies the verified mailbox"
    );
    for other in [MAILBOX, ALICE.mailbox, BOB.mailbox] {
        if other != mailbox {
            assert!(
                !shown.contains(other),
                "confirmation exposed a different mailbox"
            );
        }
    }
    document
}

fn control_document(reply: &Response, secrets: &[&str]) -> Html {
    assert_eq!(reply.status, 200);
    assert!(
        reply.header("location").is_none(),
        "controls stay on the issuer"
    );
    assert!(
        reply
            .header("content-type")
            .is_some_and(|value| value.starts_with("text/html"))
    );
    assert_private_cache(reply);
    assert_no_session_secrets(reply, secrets);
    private_document(reply)
}

fn assert_control_receipt(reply: &Response, heading: &str, secrets: &[&str]) {
    let document = control_document(reply, secrets);
    let headings = Selector::parse("h1").expect("receipt heading");
    assert!(
        document
            .select(&headings)
            .any(|element| text(element) == heading)
    );
    let cleared = controls_header(reply).expect("receipt clears browser controls");
    assert!(has_cookie_attribute(cleared, "max-age=0"));
}

fn assert_control_refused(reply: &Response, secrets: &[&str]) {
    assert!(
        (400..500).contains(&reply.status),
        "expected the issuer to refuse invalid controls, got {}",
        reply.status
    );
    assert!(
        reply.header("location").is_none(),
        "control refusals stay on the issuer"
    );
    assert_no_session_secrets(reply, secrets);
}

fn assert_no_session_secrets(reply: &Response, secrets: &[&str]) {
    let body = std::str::from_utf8(&reply.body).expect("UTF-8 controls response");
    assert!(
        secrets.iter().all(|secret| !body.contains(secret)),
        "controls disclosed an assistant credential or subject"
    );
}

#[derive(Clone)]
struct RenderedAction {
    path: String,
    fields: Vec<(String, String)>,
}

impl RenderedAction {
    fn value(&self, name: &str) -> &str {
        self.fields
            .iter()
            .find(|(key, _)| key == name)
            .expect("rendered form includes this field")
            .1
            .as_str()
    }

    fn set(&mut self, name: &str, value: &str) {
        self.fields
            .iter_mut()
            .find(|(key, _)| key == name)
            .expect("rendered form includes the changed field")
            .1 = value.to_owned();
    }

    async fn submit(&self, fixture: &BrowserFixture, cookie: &str) -> Response {
        self.submit_with_headers(
            fixture,
            &[FORM_TYPE, ("Cookie", cookie), ("Origin", ISSUER)],
        )
        .await
    }

    async fn submit_with_headers(
        &self,
        fixture: &BrowserFixture,
        headers: &[(&str, &str)],
    ) -> Response {
        let fields: Vec<_> = self
            .fields
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        post(fixture.issuer, &self.path, headers, &fields).await
    }
}

fn rendered_action(section: ElementRef<'_>, action: &str) -> RenderedAction {
    let forms = Selector::parse("form").expect("HTML forms");
    let actions = if action == "close" {
        "button[name=action], input[type=hidden][name=action]"
    } else {
        "button[name=action]"
    };
    let actions = Selector::parse(actions).expect("form action controls");
    let hidden = Selector::parse("input[type=hidden]").expect("hidden fields");
    let mut matches = section.select(&forms).filter_map(|form| {
        let mut controls = form
            .select(&actions)
            .filter(|control| control.value().attr("value") == Some(action));
        let control = controls.next()?;
        assert!(controls.next().is_none(), "one control per action");
        Some((form, control))
    });
    let (form, control) = matches.next().expect("rendered control action");
    assert!(
        matches.next().is_none(),
        "one form for each action in this section"
    );
    let path = form.value().attr("action").expect("local form target");
    assert_eq!(path, CONNECTIONS);
    assert!(
        form.value()
            .attr("method")
            .is_some_and(|method| method.eq_ignore_ascii_case("post"))
    );
    assert_eq!(
        form.value().attr("enctype").unwrap_or(FORM_TYPE.1),
        FORM_TYPE.1
    );
    let mut fields: Vec<_> = form
        .select(&hidden)
        .map(|input| {
            let name = input.value().attr("name").expect("hidden field name");
            let value = input.value().attr("value").expect("hidden field value");
            assert!(!value.is_empty(), "empty hidden field {name}");
            (name.to_owned(), value.to_owned())
        })
        .collect();
    if control.value().name() == "button" {
        let value = control.value().attr("value").expect("submit action value");
        fields.push(("action".to_owned(), value.to_owned()));
    }
    fields.sort_unstable_by(|first, second| first.0.cmp(&second.0));
    let expected_fields: &[_] = if action == "review" {
        &["action", "check", "choice", "view"]
    } else {
        &["action", "check", "view"]
    };
    assert_eq!(
        fields
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        expected_fields
    );
    RenderedAction {
        path: path.to_owned(),
        fields,
    }
}
