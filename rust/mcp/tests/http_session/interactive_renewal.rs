// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::atomic::{AtomicI64, Ordering};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use scraper::{ElementRef, Html, Selector};
use serde_json::Value;
use tokio::task::LocalSet;

use crate::account_imap::{Account, BOB, Exchange, with_imap, with_optional_imap};
use crate::browser::{
    Review, SCOPE, approve as approve_holder, assert_private_cache, assert_rejected, exchange,
    issuer_request, parameter, redirect, verified_profile, verified_profile_with_scope,
};
use crate::browser_fixture::{BrowserFixture, IMAP_PASSWORD, MAILBOX, SUBJECT};
use crate::client::{Response, assert_tool_catalog, discover, receive, rpc};

use super::{
    LISTING_AND_BODY, Session, allow_fields, assert_body, assert_no_code, assert_no_passwords,
    assert_revoked, assert_tools, assert_unavailable, list, open, post_review, refresh, revoke,
};

#[path = "inactivity.rs"]
mod inactivity;

const INTERACTIVE: &str = "ponsonby.inbox.interactive";
const METADATA: &str = "\"https://reader.example.test/.well-known/oauth-protected-resource/mcp\"";
const EPOCH: i64 = 1_800_000_000;
const ACCESS_SECONDS: i64 = 600;
const RENEWAL_SECONDS: i64 = 30 * 24 * 60 * 60;
const HOLDER: Account = Account {
    mailbox: MAILBOX,
    password: IMAP_PASSWORD,
    subject: "Fictional redwood survey",
    body: "The enrolled holder's fictional redwood survey is complete.",
};
const HOLDER_TOOLS: &[&str] = &["get_message", "list_messages", "set_read_state"];

#[derive(Clone, Copy)]
enum Mailbox {
    Enrolled,
    Added,
}

impl Mailbox {
    fn account(self) -> Account {
        match self {
            Self::Enrolled => HOLDER,
            Self::Added => BOB,
        }
    }

    fn fields<'a>(
        self,
        review: &'a Review,
        password: Option<&'static str>,
    ) -> Vec<(&'static str, &'a str)> {
        let mut fields = allow_fields(review, LISTING_AND_BODY, password);
        if matches!(self, Self::Enrolled) {
            fields.push(("inboxChoices", "explicit"));
            fields.push(("inboxReadState", "on"));
        }
        fields
    }
}

#[tokio::test(flavor = "current_thread")]
async fn journey_interactive_renewal_keeps_migrated_and_added_mailboxes_isolated() {
    static TIME: AtomicI64 = AtomicI64::new(EPOCH);
    LocalSet::new()
        .run_until(async {
            let mut fixture = migrated_multi_mailbox(|| Some(TIME.load(Ordering::SeqCst))).await;
            let holder_review = interactive_review(&fixture, Mailbox::Enrolled, 120, false).await;
            let holder_code = approve(&fixture, Mailbox::Enrolled, &holder_review, true).await;
            let holder = exchange_renewable(&fixture, &holder_review, &holder_code).await;

            let duplicate = interactive_review(&fixture, Mailbox::Added, 124, false).await;
            let mut fields = Mailbox::Added.fields(&duplicate, Some(BOB.password));
            fields.extend([("renew", "on"), ("renew", "on")]);
            let denied = with_optional_imap(
                &fixture,
                BOB,
                Exchange::Credential {
                    password: BOB.password,
                    accepted: true,
                },
                post_review(fixture.issuer, &duplicate.cookie, &fields),
            )
            .await;
            assert_no_code(&denied);

            let bob_review = interactive_review(&fixture, Mailbox::Added, 121, false).await;
            let bob_code = approve(&fixture, Mailbox::Added, &bob_review, true).await;
            let bob = exchange_renewable(&fixture, &bob_review, &bob_code).await;
            assert_eq!(holder.subject, SUBJECT);
            assert_ne!(holder.subject, bob.subject);
            assert!(holder.refresh != bob.refresh, "distinct refresh families");

            for (mailbox, proof) in [(Mailbox::Enrolled, 122), (Mailbox::Added, 123)] {
                interactive_review(&fixture, mailbox, proof, true).await;
            }

            TIME.store(EPOCH + ACCESS_SECONDS - 1, Ordering::SeqCst);
            assert_tools(&fixture, &holder, HOLDER_TOOLS).await;
            assert_tools(&fixture, &bob, LISTING_AND_BODY).await;
            let holder_reference = list(&fixture, &holder, HOLDER).await;
            let bob_reference = list(&fixture, &bob, BOB).await;
            assert_ne!(holder_reference, bob_reference);

            TIME.store(EPOCH + ACCESS_SECONDS, Ordering::SeqCst);
            fixture.restart().await;
            assert_challenge(&fixture, None).await;
            assert_challenge(&fixture, Some(&holder.bearer)).await;
            assert_challenge(&fixture, Some(&bob.bearer)).await;

            TIME.store(EPOCH + ACCESS_SECONDS + 1, Ordering::SeqCst);
            assert_challenge(&fixture, Some(&holder.bearer)).await;
            assert_challenge(&fixture, Some(&bob.bearer)).await;
            assert_wrong_signature_gets_ordinary_challenge(&fixture, &holder.bearer).await;
            interactive_review(&fixture, Mailbox::Enrolled, 125, true).await;
            interactive_review(&fixture, Mailbox::Added, 126, true).await;
            assert_challenge(&fixture, None).await;
            for session in [&holder, &bob] {
                let wider = receive(
                    issuer_request(
                        fixture.issuer,
                        "/token",
                        &[
                            ("grant_type", "refresh_token"),
                            ("refresh_token", &session.refresh),
                            ("scope", SCOPE),
                        ],
                    )
                    .await,
                )
                .await;
                assert_eq!(wider.status, 400);
                assert_no_tokens(&wider);
            }

            let holder_renewed = rotate(&fixture, &holder).await;
            assert_tools(&fixture, &holder_renewed, HOLDER_TOOLS).await;
            let bob_renewed = rotate(&fixture, &bob).await;
            assert_tools(&fixture, &bob_renewed, LISTING_AND_BODY).await;
            assert_body(&fixture, &holder_renewed, HOLDER, &holder_reference).await;
            assert_body(&fixture, &bob_renewed, BOB, &bob_reference).await;
            assert_unavailable(open(&fixture, &holder_renewed, &bob_reference).await);
            assert_unavailable(open(&fixture, &bob_renewed, &holder_reference).await);
            fixture.assert_no_imap();

            assert_rejected(refresh(&fixture, &holder).await);
            assert_revoked(&fixture, &holder_renewed).await;
            assert_rejected(refresh(&fixture, &holder_renewed).await);
            interactive_review(&fixture, Mailbox::Enrolled, 127, false).await;
            interactive_review(&fixture, Mailbox::Added, 128, true).await;
            assert_body(&fixture, &bob_renewed, BOB, &bob_reference).await;
            let bob_latest = rotate(&fixture, &bob_renewed).await;
            assert_body(&fixture, &bob_latest, BOB, &bob_reference).await;
            revoke(&fixture, &bob_latest).await;
            assert_revoked(&fixture, &bob_latest).await;
            assert_rejected(refresh(&fixture, &bob_latest).await);
            interactive_review(&fixture, Mailbox::Added, 129, false).await;
            fixture.assert_no_imap();
            fixture.stop().await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn journey_interactive_renewal_is_opt_in_and_idle_sessions_expire_from_consent() {
    const BOB_APPROVAL: i64 = 10;
    const EXCHANGE_DELAY: i64 = 3;
    static TIME: AtomicI64 = AtomicI64::new(EPOCH);
    LocalSet::new()
        .run_until(async {
            let mut fixture = migrated_multi_mailbox(|| Some(TIME.load(Ordering::SeqCst))).await;
            let holder_review = interactive_review(&fixture, Mailbox::Enrolled, 130, false).await;
            let holder_code = approve(&fixture, Mailbox::Enrolled, &holder_review, true).await;
            TIME.store(EPOCH + EXCHANGE_DELAY, Ordering::SeqCst);
            let holder = exchange_renewable(&fixture, &holder_review, &holder_code).await;

            TIME.store(EPOCH + BOB_APPROVAL, Ordering::SeqCst);
            let bob_review = interactive_review(&fixture, Mailbox::Added, 131, false).await;
            let bob_code = approve(&fixture, Mailbox::Added, &bob_review, true).await;
            TIME.store(EPOCH + BOB_APPROVAL + EXCHANGE_DELAY, Ordering::SeqCst);
            let bob = exchange_renewable(&fixture, &bob_review, &bob_code).await;

            let holder_deadline = EPOCH + RENEWAL_SECONDS;
            TIME.store(holder_deadline - 1, Ordering::SeqCst);
            let holder_renewed = rotate(&fixture, &holder).await;
            assert_tools(&fixture, &holder_renewed, HOLDER_TOOLS).await;
            TIME.store(holder_deadline, Ordering::SeqCst);
            fixture.restart().await;
            assert_rejected(refresh(&fixture, &holder_renewed).await);

            let bob_deadline = holder_deadline + BOB_APPROVAL;
            TIME.store(bob_deadline - 1, Ordering::SeqCst);
            let bob_renewed = rotate(&fixture, &bob).await;
            assert_tools(&fixture, &bob_renewed, LISTING_AND_BODY).await;
            TIME.store(bob_deadline, Ordering::SeqCst);
            assert_rejected(refresh(&fixture, &bob_renewed).await);

            for (proof, values) in [
                (132, &[""][..]),
                (133, &["off"][..]),
                (134, &["ON"][..]),
                (135, &["on", "on"][..]),
                (136, &["on", "off"][..]),
            ] {
                let review = interactive_review(&fixture, Mailbox::Enrolled, proof, true).await;
                let mut fields = Mailbox::Enrolled.fields(&review, None);
                fields.extend(values.iter().map(|value| ("renew", *value)));
                assert_no_code(&post_review(fixture.issuer, &review.cookie, &fields).await);
                fixture.assert_no_imap();
            }

            let mut short_bearers = Vec::new();
            for (mailbox, proof, tools) in [
                (Mailbox::Enrolled, 137, HOLDER_TOOLS),
                (Mailbox::Added, 138, LISTING_AND_BODY),
            ] {
                let review = interactive_review(&fixture, mailbox, proof, true).await;
                let fields = mailbox.fields(&review, None);
                let code = approve_fields(&fixture, mailbox.account(), &review, &fields).await;
                let reply = exchange(fixture.issuer, &code, &review.verifier).await;
                let (bearer, _) = interactive_access(&reply);
                assert!(reply.json().get("refresh_token").is_none());
                let available = discover(fixture.mcp, &bearer).await;
                assert_tool_catalog(&available, tools);
                short_bearers.push(bearer);
            }

            TIME.store(bob_deadline + ACCESS_SECONDS - 1, Ordering::SeqCst);
            for (bearer, tools) in short_bearers.iter().zip([HOLDER_TOOLS, LISTING_AND_BODY]) {
                let available = discover(fixture.mcp, bearer).await;
                assert_tool_catalog(&available, tools);
            }
            TIME.store(bob_deadline + ACCESS_SECONDS, Ordering::SeqCst);
            for bearer in &short_bearers {
                assert_challenge(&fixture, Some(bearer)).await;
            }
            interactive_review(&fixture, Mailbox::Enrolled, 139, false).await;
            interactive_review(&fixture, Mailbox::Added, 140, false).await;
            fixture.assert_no_imap();
            fixture.stop().await;
        })
        .await;
}

async fn migrated_multi_mailbox(clock: fn() -> Option<i64>) -> BrowserFixture {
    let mut fixture = BrowserFixture::launch_with_clock(clock).await;
    let (review, _) = verified_profile(&fixture, 119, MAILBOX).await;
    let code = approve_holder(fixture.issuer, &review, true).await;
    let single_mailbox_session =
        Session::issued(exchange(fixture.issuer, &code, &review.verifier).await);
    fixture
        .enable_multi_mailbox(MAILBOX)
        .await
        .expect("migrate the enrolled mailbox and existing dual-scope session");
    let renewed_after_migration = Session::issued(refresh(&fixture, &single_mailbox_session).await);
    assert!(renewed_after_migration.refresh != single_mailbox_session.refresh);
    assert_tools(&fixture, &renewed_after_migration, HOLDER_TOOLS).await;
    fixture.assert_no_imap();
    fixture
}

async fn interactive_review(
    fixture: &BrowserFixture,
    mailbox: Mailbox,
    proof: u8,
    expected_renewal: bool,
) -> Review {
    let (review, document) =
        verified_profile_with_scope(fixture, proof, mailbox.account().mailbox, INTERACTIVE).await;
    let renewal = Selector::parse("[name=renew]").expect("renewal selector");
    let mut controls = document.select(&renewal);
    let control = controls.next().expect("interactive review offers renewal");
    assert!(controls.next().is_none(), "one renewal control");
    let field = control.value();
    assert_eq!(field.name(), "input");
    assert_eq!(field.attr("type"), Some("checkbox"));
    assert_eq!(field.attr("value"), Some("on"));
    assert!(field.attr("disabled").is_none());
    assert_eq!(
        field.attr("checked").is_some(),
        expected_renewal,
        "review must reflect the last successfully exchanged renewal choice for the mailbox",
    );
    let label = Selector::parse("label").expect("label selector");
    assert!(
        document.select(&label).any(|label| {
            let refers_to_field = field
                .id()
                .is_some_and(|id| label.value().attr("for") == Some(id));
            let wraps_field = label.select(&renewal).next().is_some();
            (refers_to_field || wraps_field)
                && visible_text(label).contains("Keep this mailbox connected")
        }),
        "the checkbox must have the connection label"
    );
    assert!(
        visible_text(document.root_element()).contains("10 minutes"),
        "disclose the short lifetime"
    );
    assert_inactivity_disclosure(&document);
    review
}

fn assert_inactivity_disclosure(document: &Html) {
    assert!(
        visible_text(document.root_element()).contains("30 days without a successful tool call"),
        "disclose the event and period that determine when renewal ends"
    );
}

fn visible_text(element: ElementRef<'_>) -> String {
    element
        .text()
        .flat_map(str::split_whitespace)
        .collect::<Vec<_>>()
        .join(" ")
}

async fn approve(
    fixture: &BrowserFixture,
    mailbox: Mailbox,
    review: &Review,
    renew: bool,
) -> String {
    let password = match mailbox {
        Mailbox::Enrolled => None,
        Mailbox::Added => Some(BOB.password),
    };
    let mut fields = mailbox.fields(review, password);
    if renew {
        fields.push(("renew", "on"));
    }
    approve_fields(fixture, mailbox.account(), review, &fields).await
}

async fn approve_fields(
    fixture: &BrowserFixture,
    account: Account,
    review: &Review,
    fields: &[(&str, &str)],
) -> String {
    let reply = with_imap(
        fixture,
        account,
        Exchange::Credential {
            password: account.password,
            accepted: true,
        },
        post_review(fixture.issuer, &review.cookie, fields),
    )
    .await;
    assert_private_cache(&reply);
    let location = redirect(&reply);
    assert!(!location.query_pairs().any(|(name, _)| name == "error"));
    parameter(&location, "code")
}

async fn exchange_renewable(fixture: &BrowserFixture, review: &Review, code: &str) -> Session {
    // The browser exchange helper deliberately omits the token request's scope parameter.
    renewable_session(exchange(fixture.issuer, code, &review.verifier).await)
}

fn interactive_access(reply: &Response) -> (String, String) {
    assert_eq!(reply.status, 200, "completed interactive authorization");
    assert_private_cache(reply);
    assert_no_passwords(&String::from_utf8_lossy(&reply.body));
    let token = reply.json();
    assert_eq!(token["scope"], INTERACTIVE);
    assert!(
        token["token_type"]
            .as_str()
            .is_some_and(|kind| kind.eq_ignore_ascii_case("bearer"))
    );
    let access = token["access_token"].as_str().expect("access token");
    let encoded = access.split('.').nth(1).expect("signed credential claims");
    let claims = URL_SAFE_NO_PAD.decode(encoded).expect("base64url claims");
    let claims = std::str::from_utf8(&claims).expect("UTF-8 claims");
    assert_no_passwords(claims);
    let claims: Value = serde_json::from_str(claims).expect("JSON credential claims");
    assert_eq!(claims["scope"], INTERACTIVE);
    let subject = claims["sub"].as_str().expect("account subject");
    assert!(!subject.is_empty());
    (format!("Bearer {access}"), subject.to_owned())
}

fn renewable_session(reply: Response) -> Session {
    let (bearer, subject) = interactive_access(&reply);
    let token = reply.json();
    let refresh = token["refresh_token"].as_str().expect("refresh token");
    assert!(!refresh.is_empty());
    Session {
        bearer,
        refresh: refresh.to_owned(),
        subject,
    }
}

async fn rotate(fixture: &BrowserFixture, current: &Session) -> Session {
    let renewed = renewable_session(refresh(fixture, current).await);
    assert!(
        renewed.refresh != current.refresh,
        "rotate the refresh token"
    );
    assert_eq!(renewed.subject, current.subject);
    renewed
}

fn assert_no_tokens(reply: &Response) {
    assert_private_cache(reply);
    let body = reply.json();
    assert!(body.get("access_token").is_none());
    assert!(body.get("refresh_token").is_none());
}

async fn assert_challenge(fixture: &BrowserFixture, expired_bearer: Option<&str>) {
    let reply = receive(rpc(fixture.mcp, expired_bearer, "tools/list", None).await).await;
    assert_eq!(reply.status, 401);
    let header = reply.header("www-authenticate").expect("bearer challenge");
    let (scheme, parameters) = header.split_once(' ').expect("challenge parameters");
    assert!(scheme.eq_ignore_ascii_case("bearer"));
    let values = |name| {
        parameters
            .split(',')
            .filter_map(|parameter| parameter.split_once('='))
            .filter_map(|(key, value)| (key.trim() == name).then_some(value.trim()))
            .collect::<Vec<_>>()
    };
    assert_eq!(values("resource_metadata"), [METADATA]);
    match expired_bearer {
        Some(_) => assert_eq!(values("error"), ["\"invalid_token\""]),
        None => assert!(values("error").is_empty()),
    }
}

async fn assert_wrong_signature_gets_ordinary_challenge(fixture: &BrowserFixture, bearer: &str) {
    let (prefix, signature) = bearer.rsplit_once('.').expect("signed credential");
    let (first, rest) = signature.split_at(1);
    let replacement = if first == "A" { "B" } else { "A" };
    let wrong_signature = format!("{prefix}.{replacement}{rest}");
    let denied = receive(rpc(fixture.mcp, Some(&wrong_signature), "tools/list", None).await).await;
    let anonymous = receive(rpc(fixture.mcp, None, "tools/list", None).await).await;
    assert_eq!(denied.status, 401);
    assert_eq!(
        denied.header("www-authenticate").expect("bearer challenge"),
        anonymous
            .header("www-authenticate")
            .expect("anonymous challenge"),
    );
}
