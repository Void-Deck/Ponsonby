// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::atomic::{AtomicI64, Ordering};

use scraper::{Html, Selector};
use serde_json::{Value, json};
use tokio::task::LocalSet;

use crate::account_imap::Account;
use crate::browser::exchange;
use crate::browser_fixture::{
    BrowserFixture, CLIENT, ISSUER, MAILCOW, REDIRECT, RESOURCE, SECRET, UPSTREAM_SECRET,
};
use crate::client::{
    CLIENT_CAPABILITIES, Response, assert_tool_catalog, call, discover, receive, rpc, send,
};
use crate::dav::{self, DavPeer};
use crate::enrollment::Seed;
use crate::passkey_test::{CARD_URI, assert_installation_card};

use super::{ALICE, BOB, LISTING, PasswordEntry, Session, approve, assert_tools, review, revoke};

const RETIRED_V1_URI: &str = "ui://ponsonby/client-capabilities-v1.html";
const RETIRED_V2_URI: &str = "ui://ponsonby/client-capabilities-v2.html";
const RETIRED_V3_URI: &str = "ui://ponsonby/client-capabilities-v3.html";
const RETIRED_V4_URI: &str = "ui://ponsonby/client-capabilities-v4.html";
const RETIRED_V5_URI: &str = "ui://ponsonby/client-capabilities-v5.html";
const RETIRED_V6_URI: &str = "ui://ponsonby/client-capabilities-v6.html";
const CARD_TYPE: &str = "text/html;profile=mcp-app";
const CARD_HEADING: &str = "Can this chat use passkeys?";
const ROWS: [&str; 4] = [
    "Secure context",
    "Passkey API",
    "Passkey verification",
    "Passkey registration",
];

const TEST_EMAIL: [&str; 4] = [
    "robin@example.invalid",
    "sam@example.invalid",
    "Saturday at the marina",
    "Meet me by the blue sailboat at ten.",
];

#[tokio::test(flavor = "current_thread")]
async fn list_only_session_discovers_and_reads_the_static_capabilities_card() {
    LocalSet::new()
        .run_until(async {
            let fixture = BrowserFixture::launch_shared().await;
            let (holder, _) = list_only_session(&fixture, ALICE, 188).await;
            let port = fixture.mcp;
            let bearer = &holder.bearer;

            let initialize = json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "Fictional card client", "version": "1"},
            });
            let initialized =
                receive(rpc(port, Some(bearer), "initialize", Some(initialize)).await).await;
            assert_private_values_absent(&initialized, &holder);
            let reply = initialized.rpc_result();
            assert_eq!(reply["protocolVersion"], "2025-11-25");
            assert!(reply["capabilities"]["tools"].is_object());
            assert!(reply["capabilities"]["resources"].is_object());

            let tools = discover(port, bearer).await;
            assert_tool_catalog(&tools, LISTING);
            let check = tools
                .iter()
                .find(|tool| tool["name"] == CLIENT_CAPABILITIES)
                .expect("capabilities tool descriptor");
            assert_eq!(check["annotations"]["readOnlyHint"], true);
            assert_eq!(check["annotations"]["idempotentHint"], true);
            assert_eq!(check["annotations"]["destructiveHint"], false);
            assert_eq!(check["annotations"]["openWorldHint"], false);
            assert_eq!(check["inputSchema"]["type"], "object");
            assert_eq!(check["inputSchema"]["additionalProperties"], false);
            assert!(
                check["inputSchema"]
                    .get("properties")
                    .is_none_or(|value| *value == json!({}))
            );
            assert!(
                check["inputSchema"]
                    .get("required")
                    .is_none_or(|value| *value == json!([]))
            );
            assert_eq!(check["_meta"]["ui"]["resourceUri"], CARD_URI);
            assert_eq!(check["_meta"]["openai/outputTemplate"], CARD_URI);

            let metadata = json!({
                "progressToken": -2,
                "io.modelcontextprotocol/related-task": {
                    "taskId": "fictional-task",
                    "example.invalid/context": {"samples": [1, 2]},
                },
                "example.invalid/meta": {"items": [{"name": "fictional", "count": 1}]},
                "example.invalid/rehearsal": {
                    "decision": "approve",
                    "proof": "fictional-assistant-proof",
                },
            });
            for params in [
                None,
                Some(json!({})),
                Some(json!({"_meta": {}})),
                Some(json!({"_meta": metadata.clone()})),
            ] {
                let listing =
                    receive(rpc(port, Some(bearer), "resources/list", params.clone()).await).await;
                assert_private_values_absent(&listing, &holder);
                let listing = listing.rpc_result();
                let resources = listing["resources"].as_array().expect("resource list");
                assert_eq!(resources.len(), 1);
                assert_eq!(resources[0]["uri"], CARD_URI);
                assert_eq!(resources[0]["mimeType"], CARD_TYPE);
                assert!(listing.get("nextCursor").is_none());
                let templates =
                    receive(rpc(port, Some(bearer), "resources/templates/list", params).await)
                        .await;
                assert_private_values_absent(&templates, &holder);
                let templates = templates.rpc_result();
                assert_eq!(templates["resourceTemplates"], json!([]));
                assert!(templates.get("nextCursor").is_none());
            }

            let page = receive(
                rpc(
                    port,
                    Some(bearer),
                    "resources/read",
                    Some(json!({"uri": CARD_URI})),
                )
                .await,
            )
            .await;
            assert_private_values_absent(&page, &holder);
            let card = page.rpc_result();
            assert_card(&card);
            let read_with_metadata = receive(
                rpc(
                    port,
                    Some(bearer),
                    "resources/read",
                    Some(json!({"uri": CARD_URI, "_meta": metadata.clone()})),
                )
                .await,
            )
            .await;
            assert_eq!(read_with_metadata.rpc_result(), card);

            for retired_uri in [
                RETIRED_V1_URI,
                RETIRED_V2_URI,
                RETIRED_V3_URI,
                RETIRED_V4_URI,
                RETIRED_V5_URI,
                RETIRED_V6_URI,
            ] {
                let retired = receive(
                    rpc(
                        port,
                        Some(bearer),
                        "resources/read",
                        Some(json!({"uri": retired_uri})),
                    )
                    .await,
                )
                .await;
                assert_rejection(&retired, &format!("retired capabilities URI {retired_uri}"));
                assert_private_values_absent(&retired, &holder);
            }

            let omitted = receive(
                rpc(
                    port,
                    Some(bearer),
                    "tools/call",
                    Some(json!({"name": CLIENT_CAPABILITIES})),
                )
                .await,
            )
            .await;
            let empty = receive(call(port, bearer, CLIENT_CAPABILITIES, json!({})).await).await;
            assert_private_values_absent(&omitted, &holder);
            assert_private_values_absent(&empty, &holder);
            let result = omitted.rpc_result();
            assert_static_instruction(&result);
            assert_eq!(empty.rpc_result(), result);
            let call_with_metadata = receive(
                rpc(
                    port,
                    Some(bearer),
                    "tools/call",
                    Some(json!({"name": CLIENT_CAPABILITIES, "arguments": {}, "_meta": metadata})),
                )
                .await,
            )
            .await;
            assert_eq!(call_with_metadata.rpc_result(), result);
            fixture.assert_no_imap();
            fixture.mailcow.assert_no_connection();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn installed_capabilities_reject_malformed_calls_and_forged_send_requests() {
    LocalSet::new()
        .run_until(async {
            let fixture = BrowserFixture::launch_shared().await;
            let (holder, _) = list_only_session(&fixture, ALICE, 189).await;
            let port = fixture.mcp;
            let bearer = &holder.bearer;
            assert_tools(&fixture, &holder, LISTING).await;

            for (method, params) in [
                ("tools/call", json!({"name": CLIENT_CAPABILITIES, "arguments": null})),
                ("tools/call", json!({"name": CLIENT_CAPABILITIES, "arguments": []})),
                ("tools/call", json!({"name": CLIENT_CAPABILITIES, "arguments": false})),
                ("tools/call", json!({"name": CLIENT_CAPABILITIES, "arguments": ""})),
                ("tools/call", json!({"name": CLIENT_CAPABILITIES, "arguments": {"uri": CARD_URI}})),
                ("tools/call", json!({"name": CLIENT_CAPABILITIES, "arguments": {"permissions": ["send"]}})),
                ("tools/call", json!({"name": CLIENT_CAPABILITIES, "uri": CARD_URI})),
                ("tools/call", json!({
                    "name": CLIENT_CAPABILITIES,
                    "arguments": {"proof": "fictional-assistant-proof"}
                })),
                ("tools/call", json!({
                    "name": CLIENT_CAPABILITIES,
                    "decision": "approve"
                })),
                ("resources/list", json!({"cursor": "fictional-page"})),
                ("resources/list", json!(null)),
                ("resources/templates/list", json!({"cursor": "fictional-page"})),
                ("resources/templates/list", json!([])),
                ("resources/read", json!({"uri": format!("{CARD_URI}?preview=true")})),
                ("resources/read", json!({"uri": format!("{CARD_URI}#preview")})),
                ("resources/read", json!({"uri": "ui://ponsonby/send-review-v1.html"})),
                ("resources/read", json!({"uri": false})),
                ("resources/read", json!({"uri": CARD_URI, "cursor": "fictional-page"})),
                ("resources/read", json!({})),
            ] {
                let reply = receive(rpc(port, Some(bearer), method, Some(params.clone())).await).await;
                assert_rejection(&reply, &format!("{method} {params}"));
                assert_private_values_absent(&reply, &holder);
            }

            for (protocol, request) in [
                ("2099-01-01", r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"check_client_capabilities"}}"#),
                ("2025-11-25", r#"{"jsonrpc":"1.0","id":7,"method":"tools/call","params":{"name":"check_client_capabilities"}}"#),
                ("2025-11-25", r#"[{"jsonrpc":"2.0","id":7,"method":"resources/list"}]"#),
                ("2025-11-25", r#"{"jsonrpc":"2.0","id":null,"method":"tools/call","params":{"name":"check_client_capabilities"}}"#),
                ("2025-11-25", r#"{"jsonrpc":"2.0","id":true,"method":"resources/list"}"#),
                ("2025-11-25", r#"{"jsonrpc":"2.0","id":9007199254740992,"method":"resources/templates/list"}"#),
                ("2025-11-25", r#"{"jsonrpc":"2.0","method":"resources/list"}"#),
                ("2025-11-25", r#"{"jsonrpc":"2.0","id":7,"id":7,"method":"resources/list"}"#),
                ("2025-11-25", r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"check_client_capabilities","arguments":{},"arguments":{}}}"#),
                ("2025-11-25", r#"{"jsonrpc":"2.0","id":7,"method":"resources/read","params":{"uri":"ui://ponsonby/client-capabilities-v7.html","uri":"ui://ponsonby/client-capabilities-v7.html"}}"#),
            ] {
                let reply = receive_raw(port, bearer, protocol, request).await;
                assert_rejection(&reply, request);
            }

            assert_duplicate_metadata_rejected(port, bearer).await;
            assert_no_installed_send(port, bearer).await;
            assert_tools(&fixture, &holder, LISTING).await;
            fixture.assert_no_imap();
            fixture.mailcow.assert_no_connection();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn capabilities_and_its_resource_require_a_current_session() {
    const EPOCH: i64 = 1_800_000_000;
    static TIME: AtomicI64 = AtomicI64::new(EPOCH);

    LocalSet::new()
        .run_until(async {
            let fixture =
                BrowserFixture::launch_shared_with_clock(|| Some(TIME.load(Ordering::SeqCst)))
                    .await;
            let (revoked, _) = list_only_session(&fixture, ALICE, 190).await;
            let (expiring, expires_in) = list_only_session(&fixture, BOB, 191).await;
            let port = fixture.mcp;

            assert_tools(&fixture, &revoked, LISTING).await;
            assert_tools(&fixture, &expiring, LISTING).await;
            revoke(&fixture, &revoked).await;
            assert_unauthenticated(port, Some(&revoked.bearer)).await;
            assert_unauthenticated(port, None).await;

            TIME.store(EPOCH + expires_in - 1, Ordering::SeqCst);
            let active =
                receive(call(port, &expiring.bearer, CLIENT_CAPABILITIES, json!({})).await)
                    .await
                    .rpc_result();
            assert_static_instruction(&active);
            TIME.store(EPOCH + expires_in, Ordering::SeqCst);
            assert_unauthenticated(port, Some(&expiring.bearer)).await;
            fixture.assert_no_imap();
            fixture.mailcow.assert_no_connection();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn capabilities_and_send_refusals_do_not_contact_configured_dav() {
    LocalSet::new()
        .run_until(async {
            let seed = Seed::load();
            let peer = DavPeer::start(seed.task_name(), seed.task_uid()).await;
            let reader = seed.launch(&peer).await;
            let bearer = &reader.second.bearer;

            let listed = receive(call(reader.mcp, bearer, "list_task_lists", json!({})).await)
                .await
                .tool_result();
            assert_eq!(listed["status"], "listed");
            let before = peer.connections();
            assert!(before > 0, "approved task listing reaches the DAV witness");

            let check =
                receive(call(reader.mcp, bearer, CLIENT_CAPABILITIES, json!({})).await).await;
            let page = receive(
                rpc(
                    reader.mcp,
                    Some(bearer),
                    "resources/read",
                    Some(json!({"uri": CARD_URI})),
                )
                .await,
            )
            .await;
            assert_static_instruction(&check.rpc_result());
            assert_card(&page.rpc_result());
            assert_no_installed_send(reader.mcp, bearer).await;
            assert_eq!(
                peer.connections(),
                before,
                "capabilities and refusals open no DAV connection"
            );
            for reply in [check, page] {
                let text = std::str::from_utf8(&reply.body).expect("MCP response text");
                for value in [dav::MAILBOX, dav::COLLECTION, dav::TITLE, dav::DESCRIPTION] {
                    assert!(!text.contains(value), "MCP response exposed DAV data");
                }
            }
        })
        .await;
}

async fn list_only_session(
    fixture: &BrowserFixture,
    account: Account,
    proof: u8,
) -> (Session, i64) {
    let review = review(fixture, account, proof, PasswordEntry::FirstConnection).await;
    let code = approve(fixture, account, &review, LISTING, Some(account.password)).await;
    let issued = exchange(fixture.issuer, &code, &review.verifier).await;
    let expires_in = issued.json()["expires_in"]
        .as_i64()
        .expect("access lifetime");
    assert!(expires_in > 0);
    (Session::issued(issued), expires_in)
}

fn assert_card(page: &Value) {
    let contents = page["contents"].as_array().expect("resource contents");
    assert_eq!(contents.len(), 1);
    let content = &contents[0];
    assert_eq!(content["uri"], CARD_URI);
    assert_eq!(content["mimeType"], CARD_TYPE);
    let csp = content["_meta"]["ui"]["csp"]
        .as_object()
        .expect("resource CSP");
    for name in [
        "connectDomains",
        "resourceDomains",
        "frameDomains",
        "baseUriDomains",
    ] {
        assert!(
            csp.get(name).is_none_or(|domains| *domains == json!([])),
            "{name}"
        );
    }

    let raw = content["text"].as_str().expect("static card HTML");
    assert_installation_card(raw);
    let card = Html::parse_document(raw);
    let heading = Selector::parse("h1, h2, h3, [role=heading]").expect("heading selector");
    let head = card
        .select(&heading)
        .next()
        .expect("passkey capability headline");
    assert_eq!(head.text().collect::<String>().trim(), CARD_HEADING);
    let body = Selector::parse("body").expect("body selector");
    let body = card.select(&body).next().expect("card body");
    let script_and_style = Selector::parse("script, style, template").expect("nonvisual markup");
    let hidden: Vec<_> = body
        .select(&script_and_style)
        .map(|element| element.id())
        .collect();
    let visible = body
        .descendants()
        .filter(|node| {
            !node
                .ancestors()
                .any(|ancestor| hidden.contains(&ancestor.id()))
        })
        .filter_map(|node| node.value().as_text().map(|text| &**text))
        .collect::<Vec<_>>()
        .join(" ");
    let visible = visible.split_whitespace().collect::<Vec<_>>().join(" ");
    for label in ROWS {
        assert!(visible.contains(label), "card must show the {label} row");
    }
    for label in ["Create test passkey", "Approve test email"] {
        assert!(visible.contains(label), "card must offer {label}");
    }
    for value in TEST_EMAIL {
        assert!(
            visible.contains(value),
            "card must show the fictional email"
        );
    }
}

fn assert_static_instruction(result: &Value) {
    assert!(result.get("structuredContent").is_none());
    assert!(result.get("isError").is_none_or(|error| *error == false));
    let items = result["content"].as_array().expect("instruction content");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["type"], "text");
    assert_eq!(items[0].as_object().expect("text item").len(), 2);
    let instruction = items[0]["text"].as_str().expect("instruction text");
    assert!(instruction.contains("The card does not send the result to the assistant."));
    assert!(!instruction.contains("Only the user can see the result."));
    assert!(instruction.contains("No passkey was requested."));
    let words = instruction.to_ascii_lowercase();
    assert!(words.contains("headline"));
    assert!(instruction.contains("/authorize?view=passkey-test"));
    assert!(
        !instruction.contains(ISSUER),
        "tool instructions must stay installation-independent"
    );
    assert!(words.contains("rows"));
    assert!(
        !words.contains("passkeys work") && !words.contains("the frame permits"),
        "the text leaves the client's observation to the card"
    );
}

fn assert_private_values_absent(reply: &Response, holder: &Session) {
    let text = std::str::from_utf8(&reply.body).expect("MCP response text");
    for value in [
        ALICE.mailbox,
        ALICE.subject,
        ALICE.body,
        ALICE.password,
        MAILCOW,
        CLIENT,
        SECRET,
        UPSTREAM_SECRET,
        RESOURCE,
        REDIRECT,
        holder.subject.as_str(),
        holder.bearer.strip_prefix("Bearer ").expect("access token"),
        holder.refresh.as_str(),
    ] {
        assert!(
            !text.contains(value),
            "MCP response exposed a private fixture value"
        );
    }
}

async fn assert_duplicate_metadata_rejected(port: u16, bearer: &str) {
    let requests = [
        (
            "tools/call",
            r#""name":"check_client_capabilities","arguments":{},"#,
        ),
        ("resources/list", ""),
        ("resources/templates/list", ""),
        (
            "resources/read",
            r#""uri":"ui://ponsonby/client-capabilities-v7.html","#,
        ),
    ];
    // Build from raw JSON so the client cannot collapse repeated keys before sending.
    let duplicates = [
        ("repeated _meta", r#""_meta":{},"_meta":{}"#),
        (
            "repeated progressToken",
            r#""_meta":{"progressToken":true,"progressToken":-2}"#,
        ),
        (
            "repeated extension key",
            r#""_meta":{"example.invalid/meta":1,"example.invalid/meta":2}"#,
        ),
        (
            "repeated related-task key",
            r#""_meta":{"io.modelcontextprotocol/related-task":{"taskId":1,"taskId":"fictional-task"}}"#,
        ),
        (
            "repeated key in an array item",
            r#""_meta":{"example.invalid/meta":{"items":[{"name":"first","name":"last"}]}}"#,
        ),
    ];
    for (method, required) in requests {
        for (case, metadata) in duplicates {
            let request = format!(
                r#"{{"jsonrpc":"2.0","id":7,"method":"{method}","params":{{{required}{metadata}}}}}"#
            );
            let reply = receive_raw(port, bearer, "2025-11-25", &request).await;
            assert_rejection(&reply, &format!("{method}, {case}"));
        }
    }
}

async fn receive_raw(port: u16, bearer: &str, protocol: &str, request: &str) -> Response {
    let headers = [
        ("Content-Type", "application/json"),
        ("Accept", "application/json, text/event-stream"),
        ("MCP-Protocol-Version", protocol),
        ("Authorization", bearer),
    ];
    receive(send(port, "POST", "/mcp", &headers, request.as_bytes()).await).await
}

fn assert_rejection(reply: &Response, case: &str) {
    match reply.status {
        400 | 401 => {}
        200 => {
            let envelope = reply.json();
            assert_eq!(envelope["jsonrpc"], "2.0", "{case}");
            assert!(envelope["error"].is_object(), "{case}");
            assert!(envelope.get("result").is_none(), "{case}");
        }
        status => panic!("{case}: expected a refusal, got HTTP {status}"),
    }
}

async fn assert_no_installed_send(port: u16, bearer: &str) {
    let request = json!({
        "reference": "fictional-draft",
        "expectedRevision": "fictional-revision",
    });
    let decision = json!({
        "decision": "approve",
        "nonce": "fictional-unissued-nonce",
        "credentialId": "ZmljdGlvbmFs",
        "authenticatorData": "ZmljdGlvbmFs",
        "clientDataJSON": "ZmljdGlvbmFs",
        "signature": "ZmljdGlvbmFs",
        "userHandle": "ZmljdGlvbmFs",
    });

    for (name, args) in [
        ("request_send_draft", request),
        ("decide_send_draft", decision),
    ] {
        let mut forged = args.clone();
        forged["consent"] = json!(true);
        forged["serverEvidence"] = json!({"verified": true, "deliveryReady": true});
        forged["message"] = json!({
            "from": TEST_EMAIL[0],
            "to": TEST_EMAIL[1],
            "subject": TEST_EMAIL[2],
            "body": TEST_EMAIL[3],
        });
        for submitted in [args, forged] {
            let reply = receive(call(port, bearer, name, submitted).await).await;
            assert_eq!(
                reply.status, 400,
                "{name} is unavailable through installed MCP"
            );
        }
    }
}

async fn assert_unauthenticated(port: u16, bearer: Option<&str>) {
    for (method, params) in [
        ("tools/list", None),
        ("tools/call", Some(json!({"name": CLIENT_CAPABILITIES}))),
        ("resources/list", None),
        ("resources/templates/list", None),
        ("resources/read", Some(json!({"uri": CARD_URI}))),
    ] {
        let reply = receive(rpc(port, bearer, method, params).await).await;
        assert_eq!(reply.status, 401, "{method} requires current approval");
    }
}
