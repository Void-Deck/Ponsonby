// SPDX-License-Identifier: AGPL-3.0-only

#![cfg(unix)]

#[path = "http_session/account_imap.rs"]
mod account_imap;
#[path = "http_session/accounts.rs"]
mod accounts;
#[path = "http_session/browser.rs"]
mod browser;
#[path = "http_session/browser_fixture.rs"]
mod browser_fixture;
#[path = "http_session/client.rs"]
mod client;
#[path = "http_work_deadline/dav.rs"]
mod dav;
#[path = "http_work_deadline/enrollment.rs"]
#[allow(
    dead_code,
    reason = "the independent seed includes offline revocation credentials"
)]
mod enrollment;
#[path = "http_session/passkey_enrollment.rs"]
mod passkey_enrollment;
#[path = "http_session/passkey_test.rs"]
mod passkey_test;
#[path = "mailcow_sign_in/relay.rs"]
#[allow(
    dead_code,
    reason = "the sign-in relay also supplies separate transport failure cases"
)]
mod relay;
#[path = "simulation/scheduler/queue.rs"]
mod scheduler;
#[path = "http_session/task_delete.rs"]
mod task_delete;
#[path = "http_session/tls.rs"]
mod tls;
#[path = "imap/tls.rs"]
#[allow(
    dead_code,
    reason = "the shared relay needs both CA PEM and TLS configuration"
)]
mod tls_material;

use serde_json::{Value, json};
use tokio::task::LocalSet;

use client::{Response, assert_tool_catalog, call, discover, receive, rpc};
use dav::{DavPeer, Exchange};
use enrollment::Seed;

const TASK_AND_AVAILABILITY_TOOLS: [&str; 5] = [
    "check_calendar_availability",
    "get_task",
    "list_task_lists",
    "list_tasks",
    "search_tasks",
];

#[tokio::test(flavor = "current_thread")]
async fn overlapping_task_list_and_search_preserve_the_approved_task_identity() {
    LocalSet::new()
        .run_until(async {
            let seed = Seed::load();
            let peer = DavPeer::start(seed.task_name(), seed.task_uid()).await;
            let reader = seed.launch(&peer).await;
            let current = &reader.second.bearer;
            let earlier = &reader.first.bearer;

            assert_eq!(
                receive(rpc(reader.mcp, None, "tools/list", None).await)
                    .await
                    .status,
                401
            );
            assert_tool_catalog(&discover(reader.mcp, earlier).await, &[]);
            assert_task_discovery(&discover(reader.mcp, current).await);

            let lists = receive(call(reader.mcp, current, "list_task_lists", json!({})).await)
                .await
                .tool_result();
            assert_eq!(lists["status"], "listed");
            let lists = lists["lists"].as_array().expect("task list page");
            assert_eq!(lists.len(), 1);
            assert_eq!(lists[0]["displayName"], "Fixture notebook");
            let list_ref = opaque(&lists[0]["listRef"]);

            // A cached create call must be refused before any provider authorization check.
            let upstream = peer.hold(Exchange::Home);
            let create = json!({
                "listRef": list_ref,
                "requestId": "a362ed8a-5b4d-4b11-9316-ec1cce0d7d6c",
                "title": "Fictional unapproved task",
            });
            let denied = receive(call(reader.mcp, current, "create_task", create).await).await;
            assert_eq!(denied.tool_result(), json!({"status": "unavailable"}));
            upstream.release();

            for list_starts_first in [true, false] {
                let list = ("list_tasks", json!({"listRef": list_ref}));
                let search = (
                    "search_tasks",
                    json!({"listRef": list_ref, "field": "title", "query": "mosaic"}),
                );
                let (first, second) = if list_starts_first {
                    (list, search)
                } else {
                    (search, list)
                };

                let mut held = peer.hold(Exchange::TaskContent);
                let first_reply = call(reader.mcp, current, first.0, first.1).await;
                held.reached().await;
                let mut second_content = peer.hold(Exchange::TaskContent);
                let second_reply = call(reader.mcp, current, second.0, second.1).await;
                assert_task_discovery(&discover(reader.mcp, current).await);
                held.release();
                second_content.reached().await;
                second_content.release();

                let (first_reply, second_reply) =
                    tokio::join!(receive(first_reply), receive(second_reply));
                let (list_reply, search_reply) = if list_starts_first {
                    (first_reply, second_reply)
                } else {
                    (second_reply, first_reply)
                };
                let listed = single_task(list_reply);
                let searched = single_task(search_reply);
                let reference = opaque(&listed["reference"]);
                assert_eq!(searched["reference"], reference);
                assert_eq!(searched["listRef"], list_ref);

                let args = json!({"listRef": list_ref, "reference": reference});
                let unapproved = receive(call(reader.mcp, earlier, "get_task", args.clone()).await)
                    .await
                    .tool_result();
                assert_eq!(
                    unapproved,
                    json!({"status": "unavailable", "message": "Task unavailable."})
                );
                let opened =
                    receive(call(reader.mcp, current, "get_task", args.clone()).await).await;
                assert_private_projection(&opened);
                let opened = opened.tool_result();
                assert_eq!(opened["status"], "found");
                assert_eq!(opened["task"]["reference"], reference);
                assert_eq!(opened["task"]["title"], dav::TITLE);
                assert_eq!(opened["task"]["status"], "open");
                let reopened = receive(call(reader.mcp, current, "get_task", args).await).await;
                assert_private_projection(&reopened);
                let reopened = reopened.tool_result();
                assert_eq!(reopened["status"], "found");
                assert_eq!(reopened["task"], opened["task"]);
                assert_eq!(reopened["changedFields"], json!([]));
            }

            let wrong_field =
                json!({"listRef": list_ref, "field": "title", "query": "synthetic description"});
            let empty = receive(call(reader.mcp, current, "search_tasks", wrong_field).await).await;
            assert_private_projection(&empty);
            let empty = empty.tool_result();
            assert_eq!(empty["status"], "listed");
            assert_eq!(empty["tasks"], json!([]));
        })
        .await;
}

fn opaque(value: &Value) -> &str {
    let value = value.as_str().expect("opaque reference");
    assert!(!value.is_empty());
    value
}

fn assert_task_discovery(tools: &[Value]) {
    assert_tool_catalog(tools, &TASK_AND_AVAILABILITY_TOOLS);
    for tool in tools {
        assert_eq!(tool["annotations"]["readOnlyHint"], true);
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
    }
}

fn single_task(reply: Response) -> Value {
    assert_private_projection(&reply);
    let page = reply.tool_result();
    assert_eq!(page["status"], "listed");
    assert!(
        page.get("nextCursor").is_none(),
        "one task fits on one page"
    );
    let tasks = page["tasks"].as_array().expect("task page");
    assert_eq!(tasks.len(), 1);
    assert_eq!(tasks[0]["title"], dav::TITLE);
    assert_eq!(tasks[0]["status"], "open");
    tasks[0].clone()
}

fn assert_private_projection(reply: &Response) {
    let body = std::str::from_utf8(&reply.body).expect("UTF-8 MCP reply");
    for private in [dav::DESCRIPTION, dav::COLLECTION, dav::MAILBOX] {
        assert!(
            !body.contains(private),
            "MCP reply exposed private DAV data"
        );
    }
}
