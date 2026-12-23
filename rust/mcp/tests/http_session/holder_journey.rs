// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use std::sync::atomic::{AtomicI64, Ordering};

#[tokio::test(flavor = "current_thread")]
async fn enrolled_holder_reconnects_with_saved_marking_and_renews_until_approval_deadline() {
    const START: i64 = 1_800_000_000;
    const ACCESS_LIFETIME: i64 = 10 * 60;
    const RENEWAL_LIFETIME: i64 = 30 * 24 * 60 * 60;
    static NOW: AtomicI64 = AtomicI64::new(START);

    LocalSet::new()
        .run_until(async {
            let mut fixture =
                BrowserFixture::launch_with_clock(|| Some(NOW.load(Ordering::Relaxed))).await;
            let (first_review, _) = verified_profile(&fixture, 71, MAILBOX).await;
            let first_code = approve(fixture.issuer, &first_review, true).await;
            let first_bearer =
                bearer(exchange(fixture.issuer, &first_code, &first_review.verifier).await);
            assert_tools(fixture.mcp, &first_bearer, true).await;

            NOW.store(START + ACCESS_LIFETIME - 1, Ordering::Relaxed);
            assert_tools(fixture.mcp, &first_bearer, true).await;
            NOW.store(START + ACCESS_LIFETIME, Ordering::Relaxed);
            let expired =
                receive(rpc(fixture.mcp, Some(&first_bearer), "tools/list", None).await).await;
            assert_eq!(
                expired.status, 401,
                "original access token must expire after ten minutes"
            );

            fixture.restart().await;
            let (reconnect_review, document) = verified_profile(&fixture, 72, MAILBOX).await;
            let marking_selector = Selector::parse("input[type='checkbox'][name='inboxReadState']")
                .expect("valid inbox read status checkbox selector");
            let mut marking_controls = document.select(&marking_selector);
            let marking_control = marking_controls.next().expect("inbox read status checkbox");
            assert!(
                marking_controls.next().is_none(),
                "expected one read status checkbox"
            );
            let allow_marking = marking_control.value().attr("checked").is_some();
            assert!(
                allow_marking,
                "reconnect should suggest the holder's approved read status choice"
            );

            let approved_at = START + ACCESS_LIFETIME;
            let reconnect_code = approve(fixture.issuer, &reconnect_review, allow_marking).await;
            // A later exchange must not move the renewal deadline.
            NOW.store(approved_at + 4, Ordering::Relaxed);
            let reconnected =
                exchange(fixture.issuer, &reconnect_code, &reconnect_review.verifier).await;
            let initial_refresh_token = refresh_token(&reconnected);
            assert_tools(fixture.mcp, &bearer(reconnected), true).await;

            let renewal_deadline = approved_at + RENEWAL_LIFETIME;
            NOW.store(renewal_deadline - 1, Ordering::Relaxed);
            let renewed = renew(fixture.issuer, &initial_refresh_token).await;
            let replacement_refresh_token = refresh_token(&renewed);
            assert!(
                replacement_refresh_token != initial_refresh_token,
                "renewal should rotate the refresh token"
            );
            assert_tools(fixture.mcp, &bearer(renewed), true).await;

            NOW.store(renewal_deadline, Ordering::Relaxed);
            assert_rejected(renew(fixture.issuer, &replacement_refresh_token).await);
            fixture.assert_no_imap();
        })
        .await;
}

fn refresh_token(reply: &Response) -> String {
    assert_eq!(reply.status, 200, "expected a successful token response");
    let token = reply.json();
    let refresh_token = token
        .get("refresh_token")
        .and_then(Value::as_str)
        .expect("expected a refresh token");
    assert!(!refresh_token.is_empty(), "refresh token should be present");
    refresh_token.to_owned()
}

async fn renew(issuer: u16, refresh_token: &str) -> Response {
    receive(
        issuer_request(
            issuer,
            "/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token),
            ],
        )
        .await,
    )
    .await
}
