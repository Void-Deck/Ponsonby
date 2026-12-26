// SPDX-License-Identifier: AGPL-3.0-only

use scraper::{Html, Selector};
use serde_json::json;
use tokio::task::LocalSet;

use crate::account_imap::{Account, BOB, Exchange, with_imap};
use crate::browser::{
    Review, approve as approve_holder, assert_rejected, callback_with_profile, exchange,
    issuer_request, verified_profile_matching_display,
};
use crate::browser_fixture::{BrowserFixture, IMAP_PASSWORD, MAILBOX, SUBJECT};
use crate::client::{Response, call, receive};

use super::{
    LISTING, LISTING_AND_BODY, PasswordEntry, Session, approve, assert_body, assert_no_code,
    assert_revoked, assert_tools, assert_unavailable, list, open, reconnect, refresh, review,
    revoke, submit,
};

const HOLDER: Account = Account {
    mailbox: MAILBOX,
    password: IMAP_PASSWORD,
    subject: "Fictional redwood survey",
    body: "The enrolled holder's fictional redwood survey is complete.",
};
const HOLDER_TOOLS: &[&str] = &["get_message", "list_messages", "set_read_state"];

#[tokio::test(flavor = "current_thread")]
async fn upgraded_installation_keeps_holder_sessions_and_isolates_new_accounts() {
    LocalSet::new()
        .run_until(async {
            let mut fixture = BrowserFixture::launch().await;
            let original_review = holder_review(&fixture, 110, MAILBOX).await;
            let original = connect_holder(&fixture, &original_review).await;
            let original_reference = list(&fixture, &original, HOLDER).await;
            assert_holder_access(&fixture, &original, &original_reference).await;

            fixture
                .enable_multi_mailbox(MAILBOX)
                .await
                .expect("upgrade stopped installation");
            assert_holder_access(&fixture, &original, &original_reference).await;
            list(&fixture, &original, HOLDER).await;
            let marked = with_imap(
                &fixture,
                HOLDER,
                Exchange::MarkRead,
                mark_read(&fixture, &original, &original_reference),
            )
            .await;
            assert_eq!(marked.tool_result(), json!({"read": true}));

            let holder_browser = holder_review(&fixture, 111, MAILBOX).await;
            let bob_review = review(&fixture, BOB, 112, PasswordEntry::FirstConnection).await;
            let mixed_proof = submit(
                fixture.issuer,
                &bob_review,
                &holder_browser.cookie,
                LISTING,
                Some(BOB.password),
            )
            .await;
            assert_no_code(&mixed_proof);
            fixture.assert_no_imap();
            let without_proof = review(&fixture, BOB, 113, PasswordEntry::FirstConnection).await;
            let refused = submit(
                fixture.issuer,
                &without_proof,
                &without_proof.cookie,
                LISTING,
                None,
            )
            .await;
            assert_no_code(&refused);
            fixture.assert_no_imap();

            let bob_review = review(&fixture, BOB, 118, PasswordEntry::FirstConnection).await;
            let bob_code = approve(&fixture, BOB, &bob_review, LISTING, Some(BOB.password)).await;
            assert_rejected(exchange(fixture.issuer, &bob_code, &holder_browser.verifier).await);
            let bob_list_only =
                Session::issued(exchange(fixture.issuer, &bob_code, &bob_review.verifier).await);
            assert_ne!(bob_list_only.subject, SUBJECT);
            assert_tools(&fixture, &bob_list_only, LISTING).await;
            let bob_reference = list(&fixture, &bob_list_only, BOB).await;
            assert_ne!(
                original_reference, bob_reference,
                "references distinguish colliding IMAP IDs"
            );
            assert_unavailable(open(&fixture, &bob_list_only, &bob_reference).await);
            fixture.assert_no_imap();

            fixture.restart().await;
            assert_holder_access(&fixture, &original, &original_reference).await;
            assert_tools(&fixture, &bob_list_only, LISTING).await;
            list(&fixture, &bob_list_only, BOB).await;
            let bob_reconnected = reconnect(&fixture, BOB, 114).await;
            assert_eq!(bob_reconnected.subject, bob_list_only.subject);
            assert_tools(&fixture, &bob_reconnected, LISTING_AND_BODY).await;
            assert_body(&fixture, &bob_reconnected, BOB, &bob_reference).await;
            assert_unavailable(open(&fixture, &original, &bob_reference).await);
            assert_unavailable(open(&fixture, &bob_reconnected, &original_reference).await);
            for reference in [&bob_reference, &original_reference] {
                let denied = mark_read(&fixture, &bob_reconnected, reference).await;
                assert_eq!(denied.status, 200);
                let denial = denied.json();
                assert!(denial["result"]["isError"] == true || denial["error"].is_object());
                fixture.assert_no_imap();
            }

            let holder_refreshed = Session::issued(refresh(&fixture, &original).await);
            let bob_refreshed = Session::issued(refresh(&fixture, &bob_reconnected).await);
            assert_holder_access(&fixture, &original, &original_reference).await;
            let original_access = original
                .bearer
                .strip_prefix("Bearer ")
                .expect("access credential");
            let revoked = receive(
                issuer_request(
                    fixture.issuer,
                    "/revoke",
                    &[
                        ("token", original_access),
                        ("token_type_hint", "access_token"),
                    ],
                )
                .await,
            )
            .await;
            assert_eq!(revoked.status, 200);
            assert_revoked(&fixture, &original).await;
            assert_revoked(&fixture, &bob_reconnected).await;
            assert_eq!(bob_refreshed.subject, bob_list_only.subject);
            assert_holder_access(&fixture, &holder_refreshed, &original_reference).await;
            assert_tools(&fixture, &bob_refreshed, LISTING_AND_BODY).await;
            assert_body(&fixture, &bob_refreshed, BOB, &bob_reference).await;

            revoke(&fixture, &bob_refreshed).await;
            assert_revoked(&fixture, &bob_refreshed).await;
            assert_rejected(refresh(&fixture, &bob_refreshed).await);
            assert_holder_access(&fixture, &holder_refreshed, &original_reference).await;

            fixture
                .enable_multi_mailbox(MAILBOX)
                .await
                .expect("reapply upgrade without replacing state");
            assert_holder_access(&fixture, &holder_refreshed, &original_reference).await;
            assert_tools(&fixture, &bob_list_only, LISTING).await;
            list(&fixture, &bob_list_only, BOB).await;
            assert_revoked(&fixture, &original).await;
            assert_revoked(&fixture, &bob_refreshed).await;

            // Explicit holder consent transfers marking to the newly consented session.
            let mixed_case_holder = MAILBOX.to_ascii_uppercase();
            let holder_review = holder_review(&fixture, 117, &mixed_case_holder).await;
            let holder_code = with_imap(
                &fixture,
                HOLDER,
                Exchange::Credential {
                    password: HOLDER.password,
                    accepted: true,
                },
                approve_holder(fixture.issuer, &holder_review, true),
            )
            .await;
            let holder_reconnected = Session::issued(
                exchange(fixture.issuer, &holder_code, &holder_review.verifier).await,
            );
            assert_holder_access(&fixture, &holder_reconnected, &original_reference).await;
            assert_tools(&fixture, &holder_refreshed, LISTING_AND_BODY).await;
            assert_body(&fixture, &holder_refreshed, HOLDER, &original_reference).await;

            revoke(&fixture, &holder_reconnected).await;
            assert_revoked(&fixture, &holder_reconnected).await;
            assert_rejected(refresh(&fixture, &holder_reconnected).await);
            assert_tools(&fixture, &bob_list_only, LISTING).await;
            list(&fixture, &bob_list_only, BOB).await;
            fixture.assert_no_imap();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn wrong_enrolled_mailbox_cannot_enable_multi_mailbox_or_change_existing_access() {
    LocalSet::new()
        .run_until(async {
            let mut fixture = BrowserFixture::launch().await;
            let original_review = holder_review(&fixture, 115, MAILBOX).await;
            let original = connect_holder(&fixture, &original_review).await;
            let reference = list(&fixture, &original, HOLDER).await;
            assert_holder_access(&fixture, &original, &reference).await;

            assert!(fixture.enable_multi_mailbox(BOB.mailbox).await.is_err());
            let callback = callback_with_profile(
                &fixture,
                116,
                json!({"success": true, "active": true, "username": BOB.mailbox, "email": BOB.mailbox}),
            )
            .await;
            assert_no_code(&callback.reply);
            let document = Html::parse_document(&String::from_utf8_lossy(&callback.reply.body));
            let controls = Selector::parse("input[name=csrf], input[name=password]").unwrap();
            assert!(document.select(&controls).next().is_none());
            fixture.assert_no_imap();
            assert_holder_access(&fixture, &original, &reference).await;
            let refreshed = Session::issued(refresh(&fixture, &original).await);
            assert_holder_access(&fixture, &refreshed, &reference).await;
        })
        .await;
}

async fn holder_review(fixture: &BrowserFixture, proof: u8, profile: &str) -> Review {
    let (review, document) = verified_profile_matching_display(fixture, proof, profile, |html| {
        html.to_ascii_lowercase().contains(MAILBOX)
    })
    .await;
    let marking = Selector::parse("input[type=checkbox][name=inboxReadState]:not([disabled])")
        .expect("holder read-state control");
    assert_eq!(document.select(&marking).count(), 1);
    let required_password = Selector::parse("input[type=password][required]:not([disabled])")
        .expect("required password control");
    assert!(document.select(&required_password).next().is_none());
    review
}

async fn connect_holder(fixture: &BrowserFixture, review: &Review) -> Session {
    let code = approve_holder(fixture.issuer, review, true).await;
    let session = Session::issued(exchange(fixture.issuer, &code, &review.verifier).await);
    assert_eq!(session.subject, SUBJECT);
    fixture.assert_no_imap();
    session
}

async fn assert_holder_access(fixture: &BrowserFixture, session: &Session, reference: &str) {
    assert_eq!(session.subject, SUBJECT);
    assert_tools(fixture, session, HOLDER_TOOLS).await;
    assert_body(fixture, session, HOLDER, reference).await;
}

async fn mark_read(fixture: &BrowserFixture, session: &Session, reference: &str) -> Response {
    receive(
        call(
            fixture.mcp,
            &session.bearer,
            "set_read_state",
            json!({"reference": reference, "read": true}),
        )
        .await,
    )
    .await
}
