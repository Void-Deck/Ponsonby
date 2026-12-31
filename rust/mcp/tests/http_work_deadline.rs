// SPDX-License-Identifier: AGPL-3.0-only

#![cfg(unix)]

#[path = "http_work_deadline/dav.rs"]
mod dav;
#[path = "http_work_deadline/enrollment.rs"]
mod enrollment;
#[path = "imap/tls.rs"]
#[allow(
    dead_code,
    reason = "this fixture uses the CA PEM for the public HTTP launcher"
)]
mod tls_material;

use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::LocalSet;
use tokio::time::{Instant, sleep_until, timeout, timeout_at};

use dav::{DavPeer, Exchange, TITLE};
use enrollment::{Enrollment, Seed};

const STEP_LIMIT: Duration = Duration::from_secs(4);
const PROVIDER_DELAY: Duration = Duration::from_secs(11);
const DEADLINE: Duration = Duration::from_secs(30);
const SCHEDULING_MARGIN: Duration = Duration::from_secs(2);
const MAX_REPLY: u64 = 65_536;

struct Response {
    status: u16,
    body: Vec<u8>,
}

impl Response {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("valid HTTP fixture JSON reply")
    }

    fn rpc_result(&self) -> Value {
        assert_eq!(self.status, 200);
        let envelope = self.json();
        assert_eq!(envelope["jsonrpc"], "2.0");
        assert_eq!(envelope["id"], 1);
        assert!(!envelope["result"].is_null());
        envelope["result"].clone()
    }

    fn tool_result(&self) -> Value {
        let result = self.rpc_result();
        assert!(result.get("structuredContent").is_none());
        let items = result["content"].as_array().expect("MCP result content");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["type"], "text");
        serde_json::from_str(items[0]["text"].as_str().expect("MCP text result"))
            .expect("well-formed task result")
    }
}

async fn post(
    port: u16,
    path: &str,
    authorization: &str,
    content_type: &str,
    body: &[u8],
) -> TcpStream {
    timeout(STEP_LIMIT, async {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .expect("connect to the private HTTP listener");
        let headers = format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\
             Authorization: {authorization}\r\nContent-Type: {content_type}\r\n\
             Accept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2025-11-25\r\n\
             Content-Length: {}\r\n\r\n",
            body.len(),
        );
        stream.write_all(headers.as_bytes()).await.unwrap();
        stream.write_all(body).await.unwrap();
        stream
    })
    .await
    .expect("send complete HTTP fixture request")
}

async fn rpc(port: u16, bearer: &str, method: &str, params: Option<Value>) -> TcpStream {
    let mut document = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
    });
    if let Some(params) = params {
        document["params"] = params;
    }
    let body = serde_json::to_vec(&document).unwrap();
    post(port, "/mcp", bearer, "application/json", &body).await
}

async fn call(port: u16, bearer: &str, tool: &str, arguments: Value) -> TcpStream {
    let params = json!({"name": tool, "arguments": arguments});
    rpc(port, bearer, "tools/call", Some(params)).await
}

async fn response(stream: TcpStream) -> Option<Response> {
    let mut wire = Vec::new();
    if let Err(error) = stream.take(MAX_REPLY + 1).read_to_end(&mut wire).await {
        assert!(
            wire.is_empty() && error.kind() == ErrorKind::ConnectionReset,
            "unexpected HTTP fixture read error: {:?}",
            error.kind(),
        );
    }
    if wire.is_empty() {
        return None;
    }
    assert!(
        u64::try_from(wire.len()).unwrap() <= MAX_REPLY,
        "bounded HTTP fixture reply"
    );
    let offset = wire
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .expect("complete HTTP response headers");
    let headers = std::str::from_utf8(&wire[..offset]).expect("HTTP header text");
    let status = headers
        .split_ascii_whitespace()
        .nth(1)
        .expect("HTTP response status")
        .parse()
        .expect("numeric HTTP response status");
    let body = wire[offset + 4..].to_vec();
    if let Some(length) = headers.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse::<usize>().expect("HTTP response length"))
    }) {
        assert_eq!(body.len(), length, "complete HTTP response body");
    }
    Some(Response { status, body })
}

async fn quick_response(stream: TcpStream) -> Response {
    timeout(STEP_LIMIT, response(stream))
        .await
        .expect("complete prompt HTTP response")
        .expect("HTTP listener provided a response")
}

fn assert_no_task_data(reply: Option<Response>) {
    if let Some(reply) = reply {
        match reply.status {
            200 => assert_eq!(reply.tool_result(), json!({"status": "unavailable"})),
            408 => {
                let body = String::from_utf8_lossy(&reply.body);
                for private in [
                    TITLE,
                    dav::DESCRIPTION,
                    dav::COLLECTION,
                    dav::MAILBOX,
                    "\"tasks\"",
                    "\"reference\"",
                    "\"nextCursor\"",
                ] {
                    assert!(
                        !body.contains(private),
                        "deadline reply disclosed task evidence"
                    );
                }
            }
            status => panic!("unexpected HTTP status {status} for an expired request"),
        }
    }
}

fn assert_listed_task(reply: Response) {
    let structured = reply.tool_result();
    assert_eq!(structured["status"], "listed");
    let tasks = structured["tasks"].as_array().expect("task page list");
    assert_eq!(tasks.len(), 1, "the fixture has one current managed task");
    assert_eq!(tasks[0]["title"], TITLE);
    assert_eq!(tasks[0]["status"], "open");
    assert!(!String::from_utf8_lossy(&reply.body).contains(dav::DESCRIPTION));
}

async fn assert_earlier_session(enrollment: &Enrollment) {
    // Both exchanges kept mail off. The earlier bearer still authenticates,
    // but only the latest exchanged calendar decision can reveal tasks.
    let earlier = &enrollment.first.bearer;
    let discovery = rpc(enrollment.mcp, earlier, "tools/list", None).await;
    let catalog = quick_response(discovery).await.rpc_result();
    let tools = catalog["tools"].as_array().expect("installed tool catalog");
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0]["name"], "check_client_capabilities");
    let refused = call(enrollment.mcp, earlier, "list_task_lists", json!({})).await;
    assert_eq!(
        quick_response(refused).await.tool_result(),
        json!({"status": "unavailable"})
    );
}

async fn start() -> (DavPeer, Enrollment, Value, Value) {
    let setup = Seed::load();
    let peer = DavPeer::start(setup.task_name(), setup.task_uid()).await;
    let enrollment = setup.launch(&peer).await;
    assert_earlier_session(&enrollment).await;
    let lists = quick_response(
        call(
            enrollment.mcp,
            &enrollment.second.bearer,
            "list_task_lists",
            json!({}),
        )
        .await,
    )
    .await
    .tool_result();
    assert_eq!(lists["status"], "listed");
    let list_ref = lists["lists"][0]["listRef"]
        .as_str()
        .expect("authorized list reference");
    let list = json!({"listRef": list_ref});
    let search = json!({"listRef": list_ref, "query": "mosaic", "field": "title"});
    for (tool, args) in [("list_tasks", &list), ("search_tasks", &search)] {
        let socket = call(
            enrollment.mcp,
            &enrollment.second.bearer,
            tool,
            args.clone(),
        )
        .await;
        assert_listed_task(quick_response(socket).await);
    }
    (peer, enrollment, list, search)
}

#[tokio::test(flavor = "current_thread")]
async fn queued_task_search_expires_while_the_last_provider_response_is_held() {
    LocalSet::new()
        .run_until(async {
            let (peer, enrollment, list, search) = start().await;
            let mut owner_content = peer.hold(Exchange::TaskContent);
            let owner = call(
                enrollment.mcp,
                &enrollment.second.bearer,
                "list_tasks",
                list.clone(),
            )
            .await;
            owner_content.reached().await;
            // Finish content before parking the listing at its disclosure-time
            // membership check. The next membership wait belongs to search.
            let mut owner_gate = peer.hold(Exchange::TaskMembership);
            owner_content.release();
            owner_gate.reached().await;

            let mut membership = peer.hold(Exchange::TaskMembership);
            let mut late_content = peer.hold(Exchange::TaskContent);
            let queued_at = Instant::now();
            let queued = call(
                enrollment.mcp,
                &enrollment.second.bearer,
                "search_tasks",
                search,
            )
            .await;
            let queued = tokio::spawn(async move { (response(queued).await, Instant::now()) });
            sleep_until(queued_at + PROVIDER_DELAY).await;
            owner_gate.release();
            assert_listed_task(quick_response(owner).await);

            let membership_at = membership.reached().await;
            sleep_until(membership_at + PROVIDER_DELAY).await;
            membership.release();
            let final_exchange_at = late_content.reached().await;
            let latest = queued_at + DEADLINE + SCHEDULING_MARGIN;
            let (expired, finished_at) = timeout_at(latest, queued)
                .await
                .expect("queue and DAV waits must fit the original HTTP work deadline")
                .expect("read the search completion");
            assert!(
                finished_at >= queued_at + DEADLINE - SCHEDULING_MARGIN,
                "search failed before exercising its end-to-end deadline",
            );
            assert!(
                finished_at < final_exchange_at + Duration::from_secs(15),
                "search exhausted a new provider timeout",
            );
            assert_no_task_data(expired);

            let fresh = call(
                enrollment.mcp,
                &enrollment.second.bearer,
                "list_tasks",
                list,
            )
            .await;
            assert_listed_task(quick_response(fresh).await);
            late_content.release();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn issuer_withdrawal_withholds_a_pending_task_read_and_preserves_the_other_session() {
    LocalSet::new()
        .run_until(async {
            let (peer, enrollment, list, _) = start().await;
            let mut held = peer.hold(Exchange::TaskContent);
            let pending = call(
                enrollment.mcp,
                &enrollment.second.bearer,
                "list_tasks",
                list.clone(),
            )
            .await;
            held.reached().await;
            let form = format!(
                "token={}&token_type_hint=refresh_token",
                enrollment.second.refresh
            );
            let revoke = post(
                enrollment.issuer,
                "/revoke",
                &enrollment.basic,
                "application/x-www-form-urlencoded",
                form.as_bytes(),
            )
            .await;
            let revoked = quick_response(revoke).await;
            assert_eq!(revoked.status, 200);
            assert!(revoked.body.is_empty());
            let withdrawn = call(
                enrollment.mcp,
                &enrollment.second.bearer,
                "list_tasks",
                list,
            )
            .await;
            assert_eq!(quick_response(withdrawn).await.status, 401);
            held.release();
            assert_eq!(
                quick_response(pending).await.tool_result(),
                json!({"status": "unavailable"})
            );
            assert_earlier_session(&enrollment).await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn closing_an_inflight_task_request_releases_capacity_for_a_fresh_read() {
    LocalSet::new()
        .run_until(async {
            let (peer, enrollment, list, search) = start().await;
            let mut held = peer.hold(Exchange::TaskContent);
            let cancelled = call(
                enrollment.mcp,
                &enrollment.second.bearer,
                "list_tasks",
                list,
            )
            .await;
            held.reached().await;
            drop(cancelled);

            let fresh = call(
                enrollment.mcp,
                &enrollment.second.bearer,
                "search_tasks",
                search,
            )
            .await;
            assert_listed_task(quick_response(fresh).await);
            held.release();
        })
        .await;
}
