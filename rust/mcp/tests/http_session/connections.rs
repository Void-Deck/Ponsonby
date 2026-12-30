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
use crate::client::{Response, discover, receive, rpc, send, tool_names};

use super::{
    ALICE, BOB, LISTING, PasswordEntry, Session, approve, assert_tools, connect_with_password,
    refresh,
};

const CONNECTIONS: &str = "/authorize?view=connections";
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
            assert_eq!(
                tool_names(&discover(fixture.mcp, &short_bearer).await),
                LISTING
            );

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
    let mut cookies = reply.headers("set-cookie");
    let cleared = cookies.next().expect("clear the browser proof cookie");
    assert_eq!(
        cleared.split_once('=').expect("cleared proof cookie").0,
        proof.cookie_name()
    );
    assert!(
        cleared
            .split(';')
            .any(|flag| flag.trim().eq_ignore_ascii_case("max-age=0"))
    );
    assert!(
        cookies.next().is_none(),
        "the overview must not leave a login cookie"
    );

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
