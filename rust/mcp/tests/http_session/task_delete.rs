// SPDX-License-Identifier: AGPL-3.0-only

use std::time::Duration;

use serde_json::json;
use tokio::task::LocalSet;
use tokio::time::{sleep, timeout};

use super::client::{call, discover, receive, tool_names};
use super::dav::{DavPeer, Exchange, TITLE};
use super::enrollment::Seed;

const SETTLEMENT_LIMIT: Duration = Duration::from_secs(5);

#[tokio::test(flavor = "current_thread")]
async fn dispatched_task_deletion_finishes_acknowledgment_and_absence_check_after_disconnect() {
    LocalSet::new()
        .run_until(async {
            let seed = Seed::from_json(include_str!("task_delete_seed.json"));
            let peer = DavPeer::with_deletion(seed.task_name(), seed.task_uid()).await;
            let reader = seed.launch(&peer).await;
            let bearer = &reader.second.bearer;
            let tools = discover(reader.mcp, bearer).await;
            let tools = tool_names(&tools);
            assert!(tools.contains(&"delete_task"));
            assert!(!tools.contains(&"delete_calendar_event"));

            let lists = receive(call(reader.mcp, bearer, "list_task_lists", json!({})).await)
                .await
                .tool_result();
            assert_eq!(lists["status"], "listed");
            let list_ref = lists["lists"][0]["listRef"]
                .as_str()
                .expect("current list reference");
            let list_args = json!({"listRef": list_ref});
            let listed = receive(call(reader.mcp, bearer, "list_tasks", list_args.clone()).await)
                .await
                .tool_result();
            assert_eq!(listed["status"], "listed");
            let tasks = listed["tasks"].as_array().expect("task array");
            assert_eq!(tasks.len(), 1);
            let task = &tasks[0];
            assert_eq!(task["title"], TITLE);
            let reference = task["reference"].as_str().expect("managed task reference");
            let revision = task["revision"].as_str().expect("reviewed task revision");
            let args = json!({"listRef": list_ref, "reference": reference, "revision": revision});

            let mut dispatched = peer.hold(Exchange::Delete);
            let pending = call(reader.mcp, bearer, "delete_task", args.clone()).await;
            dispatched.reached().await;
            assert_eq!(
                peer.deletions(),
                1,
                "one conditional delete reached the provider"
            );
            let mut absence = peer.hold(Exchange::TaskAbsence);
            drop(pending);
            // Keep the remote acknowledgment blocked until the client socket has closed.
            sleep(Duration::from_millis(75)).await;
            dispatched.release();
            absence.reached().await;
            absence.release();

            // The absence reply can precede the end of the calendar mutation.
            // Discover the list without observing or reconciling any task members.
            let settled = timeout(SETTLEMENT_LIMIT, async {
                loop {
                    let result =
                        receive(call(reader.mcp, bearer, "list_task_lists", json!({})).await)
                            .await
                            .tool_result();
                    if result != json!({"status": "unavailable"}) {
                        break result;
                    }
                }
            })
            .await
            .expect("list discovery becomes available after the disconnected delete settles");
            assert_eq!(
                settled, lists,
                "the same list remains available after deletion"
            );
            let listed = receive(call(reader.mcp, bearer, "list_tasks", list_args).await)
                .await
                .tool_result();
            assert_eq!(listed, json!({"status": "listed", "tasks": []}));
            let reopen = json!({"listRef": list_ref, "reference": reference});
            let opened = receive(call(reader.mcp, bearer, "get_task", reopen).await)
                .await
                .tool_result();
            assert_eq!(
                opened,
                json!({"status": "unavailable", "message": "Task unavailable."})
            );
            let replay = receive(call(reader.mcp, bearer, "delete_task", args).await).await;
            assert_eq!(
                replay.status, 200,
                "stale replay should return a scoped tool result"
            );
            assert_eq!(
                peer.deletions(),
                1,
                "the same reviewed revision cannot issue another DELETE"
            );
        })
        .await;
}
