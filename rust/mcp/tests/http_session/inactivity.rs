// SPDX-License-Identifier: AGPL-3.0-only

use serde_json::json;

use crate::client::call;

use super::{
    ACCESS_SECONDS, BOB, BrowserFixture, EPOCH, Exchange, HOLDER, HOLDER_TOOLS, LISTING_AND_BODY,
    LocalSet, Mailbox, RENEWAL_SECONDS, Session, approve, assert_body,
    assert_inactivity_disclosure, assert_rejected, assert_tools, assert_unavailable, exchange,
    interactive_review, list, open, receive, refresh, renewable_session, rpc, verified_profile,
    with_imap,
};
use std::sync::atomic::{AtomicI64, Ordering};

const DAY: i64 = 24 * 60 * 60;

#[derive(Clone, Copy)]
enum RenewalApproval {
    Checked,
    OfflineScope,
}

impl RenewalApproval {
    async fn issue(
        self,
        fixture: &BrowserFixture,
        mailbox: Mailbox,
        proof: u8,
        previously_selected: bool,
    ) -> Session {
        let (review, code) = match self {
            Self::Checked => {
                let review = interactive_review(fixture, mailbox, proof, previously_selected).await;
                let code = approve(fixture, mailbox, &review, true).await;
                (review, code)
            }
            Self::OfflineScope => {
                let (review, document) =
                    verified_profile(fixture, proof, mailbox.account().mailbox).await;
                assert_inactivity_disclosure(&document);
                let code = approve(fixture, mailbox, &review, false).await;
                (review, code)
            }
        };
        self.session(exchange(fixture.issuer, &code, &review.verifier).await)
    }

    fn session(self, reply: crate::client::Response) -> Session {
        let expires = reply.json()["expires_in"]
            .as_i64()
            .expect("token response gives its access lifetime");
        assert!((1..=ACCESS_SECONDS).contains(&expires));
        match self {
            Self::Checked => renewable_session(reply),
            Self::OfflineScope => Session::issued(reply),
        }
    }

    async fn renew(self, fixture: &BrowserFixture, prior: &Session) -> Session {
        let reply = refresh(fixture, prior).await;
        assert_eq!(reply.status, 200, "refresh within the inactivity window");
        let next = self.session(reply);
        assert_eq!(next.subject, prior.subject);
        assert!(next.refresh != prior.refresh, "refresh rotates its token");
        next
    }
}

#[tokio::test(flavor = "current_thread")]
async fn journey_checked_approvals_renew_only_the_session_that_successfully_calls_a_tool() {
    static TIME: AtomicI64 = AtomicI64::new(EPOCH);
    LocalSet::new()
        .run_until(rolling_inactivity(RenewalApproval::Checked, &TIME, || {
            Some(TIME.load(Ordering::SeqCst))
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn journey_offline_scope_approvals_renew_only_the_session_that_successfully_calls_a_tool() {
    static TIME: AtomicI64 = AtomicI64::new(EPOCH);
    LocalSet::new()
        .run_until(rolling_inactivity(
            RenewalApproval::OfflineScope,
            &TIME,
            || Some(TIME.load(Ordering::SeqCst)),
        ))
        .await;
}

async fn rolling_inactivity(
    approval: RenewalApproval,
    time: &AtomicI64,
    clock: fn() -> Option<i64>,
) {
    let at = |tick| time.store(EPOCH + tick, Ordering::SeqCst);
    at(0);
    let mut fixture = super::migrated_multi_mailbox(clock).await;
    let idle = approval
        .issue(&fixture, Mailbox::Enrolled, 140, false)
        .await;
    assert_tools(&fixture, &idle, HOLDER_TOOLS).await;
    // Marking transfers to the latest enrolled-holder approval. Both retain read access.
    let holder = approval.issue(&fixture, Mailbox::Enrolled, 141, true).await;
    assert_eq!(holder.subject, idle.subject);
    assert!(
        holder.refresh != idle.refresh,
        "two sessions for one mailbox"
    );

    let added_approval = 10;
    at(added_approval);
    let added = approval.issue(&fixture, Mailbox::Added, 142, false).await;
    assert_ne!(holder.subject, added.subject);

    let added_first_call = 10 * DAY;
    at(added_first_call);
    let added = approval.renew(&fixture, &added).await;
    let added_reference = list(&fixture, &added, BOB).await;

    let holder_first_call = RENEWAL_SECONDS - 1;
    at(holder_first_call);
    let holder = approval.renew(&fixture, &holder).await;
    let holder_reference = list(&fixture, &holder, HOLDER).await;
    let idle = approval.renew(&fixture, &idle).await;
    exercise_inactive_session(&fixture, &idle, &added_reference).await;

    at(RENEWAL_SECONDS);
    fixture.restart().await;
    assert_rejected(refresh(&fixture, &idle).await);
    assert_call_rejected(&fixture, &idle).await;
    assert_rejected(refresh(&fixture, &idle).await);
    let holder = approval.renew(&fixture, &holder).await;
    assert_tools(&fixture, &holder, HOLDER_TOOLS).await;

    at(added_approval + RENEWAL_SECONDS);
    let added = approval.renew(&fixture, &added).await;
    assert_tools(&fixture, &added, LISTING_AND_BODY).await;

    let added_second_call = RENEWAL_SECONDS + 5 * DAY;
    at(added_second_call - 30);
    let added = approval.renew(&fixture, &added).await;
    at(added_second_call);
    assert_body(&fixture, &added, BOB, &added_reference).await;

    let holder_second_call = RENEWAL_SECONDS + 8 * DAY;
    let holder_access_issued = holder_second_call - 30;
    at(holder_access_issued);
    let holder = approval.renew(&fixture, &holder).await;
    at(holder_second_call);
    assert_body(&fixture, &holder, HOLDER, &holder_reference).await;
    at(holder_access_issued + ACCESS_SECONDS - 1);
    assert_tools(&fixture, &holder, HOLDER_TOOLS).await;
    at(holder_access_issued + ACCESS_SECONDS);
    assert_call_rejected(&fixture, &holder).await;

    // The second use must move each original inactivity deadline again.
    at(added_first_call + RENEWAL_SECONDS);
    let added = approval.renew(&fixture, &added).await;
    at(holder_first_call + RENEWAL_SECONDS);
    let holder = approval.renew(&fixture, &holder).await;

    let added_deadline = added_second_call + RENEWAL_SECONDS;
    at(added_deadline - 1);
    let added = approval.renew(&fixture, &added).await;
    assert_tools(&fixture, &added, LISTING_AND_BODY).await;
    at(added_deadline);
    assert_rejected(refresh(&fixture, &added).await);
    assert_call_rejected(&fixture, &added).await;

    let holder_deadline = holder_second_call + RENEWAL_SECONDS;
    at(holder_deadline - 1);
    let holder = approval.renew(&fixture, &holder).await;
    assert_tools(&fixture, &holder, HOLDER_TOOLS).await;
    at(holder_deadline);
    assert_rejected(refresh(&fixture, &holder).await);
    assert_call_rejected(&fixture, &holder).await;
    fixture.assert_no_imap();
    fixture.stop().await;
}

async fn exercise_inactive_session(
    fixture: &BrowserFixture,
    idle: &Session,
    other_reference: &str,
) {
    assert_tools(fixture, idle, LISTING_AND_BODY).await;
    let init = receive(
        rpc(
            fixture.mcp,
            Some(&idle.bearer),
            "initialize",
            Some(json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "Inactivity fixture", "version": "1"},
            })),
        )
        .await,
    )
    .await;
    assert_eq!(init.rpc_result()["protocolVersion"], "2025-11-25");
    // The outcome of the ping itself belongs to the protocol suite.
    let _ = receive(rpc(fixture.mcp, Some(&idle.bearer), "ping", None).await).await;

    let malformed = receive(
        call(
            fixture.mcp,
            &idle.bearer,
            "list_messages",
            json!({"limit": "invalid"}),
        )
        .await,
    )
    .await;
    assert_eq!(malformed.status, 200);
    assert_eq!(malformed.json()["error"]["code"], -32602);
    assert_unavailable(open(fixture, idle, other_reference).await);
    let unavailable_records = [
        (
            "get_task",
            json!({"listRef": format!("L{:041}A", 1), "reference": format!("R{:041}A", 2)}),
            "Task unavailable.",
        ),
        (
            "get_draft",
            json!({"reference": "Missing_Fictional_42"}),
            "Draft unavailable.",
        ),
    ];
    for (tool, arguments, message) in unavailable_records {
        let reply = receive(call(fixture.mcp, &idle.bearer, tool, arguments).await).await;
        assert_ne!(reply.rpc_result()["isError"], true);
        assert_eq!(
            reply.tool_result(),
            json!({"status": "unavailable", "message": message})
        );
    }
    // This window begins one second after the fixture's idle-session request time.
    let availability = receive(
        call(
            fixture.mcp,
            &idle.bearer,
            "check_calendar_availability",
            json!({"start": "2027-02-14T08:00:00Z", "end": "2027-02-14T09:00:00Z"}),
        )
        .await,
    )
    .await;
    assert_eq!(availability.tool_result(), json!({"status": "unknown"}));
    fixture.assert_no_imap();

    let failed_read = with_imap(
        fixture,
        HOLDER,
        Exchange::Credential {
            password: HOLDER.password,
            accepted: false,
        },
        async {
            receive(
                call(
                    fixture.mcp,
                    &idle.bearer,
                    "list_messages",
                    json!({"limit": 1}),
                )
                .await,
            )
            .await
        },
    )
    .await;
    assert_eq!(
        failed_read.rpc_result(),
        json!({"isError": true, "content": [{"type": "text", "text": "Inbox unavailable."}]}),
    );
}

async fn assert_call_rejected(fixture: &BrowserFixture, session: &Session) {
    let response = receive(
        call(
            fixture.mcp,
            &session.bearer,
            "list_messages",
            json!({"limit": 1}),
        )
        .await,
    )
    .await;
    assert_eq!(response.status, 401);
    fixture.assert_no_imap();
}
