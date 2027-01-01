// SPDX-License-Identifier: AGPL-3.0-only

use super::{
    BCC, CC, DRAFT_KEY, GRANT, HOLDER, MAIL_FROM_ACCEPTED, NOW, OTHER_HOLDER, PARENT_MESSAGE_ID,
    SECRET, SENDER, SMTP_BUDGET, Snapshot, TO, TemporaryDirectory, WATCHDOG, assert_no_connection,
    assert_state, chat, chat_journey, endpoint, idle_listener, peer, review, through_data,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hyper::header::{HOST, ORIGIN};
use hyper::{Request, Response, StatusCode};
use ponsonby_mcp::http::send_review::{PendingReview, ReviewLogin, ReviewOutcome, ReviewSite};
use ponsonby_mcp::outbox::approval::chat::{CardAccess, Passkey};
use ponsonby_mcp::outbox::approval::{
    ApprovalLedger, ApprovalState, Cancellation, SavedDraft, SmtpCredential, SubmissionOutcome,
};
use ponsonby_mcp::outbox::{Draft, encode, marker_key, message_id, revision};
use ring::digest::{SHA256, digest};
use ring::signature::{EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::time::timeout;

const ISSUER: &str = "https://login.example.test";
const ISSUER_HOST: &str = "login.example.test";
const RESOURCE: &str = "https://reader.example.test/mcp";
const WIDGET: &str =
    "https://mcp-endpoint-30393706bcee2d33c92320f6edcb845b.web-sandbox.oaiusercontent.com";
const CHATGPT: &str = "https://chatgpt.com";
const CARD_URI: &str = "ui://ponsonby/send-review-v2.html";
const BROWSER_SECRET: [u8; 32] = [0x91; 32];
const WEBSITE_PASSKEY: Passkey<'static> = Passkey {
    origin: ISSUER,
    ..chat::PASSKEY
};

fn site(widget: Option<&str>) -> ReviewSite {
    ReviewSite::new(ISSUER, RESOURCE, widget).expect("canonical fixture installation")
}

fn access<'a>(draft: &'a Snapshot, key: &'a EcdsaKeyPair) -> CardAccess<'a> {
    CardAccess {
        passkey: WEBSITE_PASSKEY,
        ..chat::access(draft, key)
    }
}

fn login(key: &EcdsaKeyPair) -> ReviewLogin<'_> {
    ReviewLogin {
        holder_id: HOLDER,
        browser_secret: &BROWSER_SECRET,
        origin: ISSUER,
        paired_key: key.public_key().as_ref(),
        passkey: WEBSITE_PASSKEY,
        now: NOW,
    }
}

fn request(
    site: &ReviewSite,
    ledger: &mut ApprovalLedger,
    draft: &Snapshot,
    key: &EcdsaKeyPair,
) -> (PendingReview, Value) {
    let saved = draft.saved();
    site.request(
        ledger,
        access(draft, key),
        &chat::request_arguments(draft),
        || Some(draft.fresh(&saved)),
    )
    .expect("paired holder can request the exact saved draft")
}

fn html(resource: &Value) -> &str {
    let contents = resource["contents"]
        .as_array()
        .expect("MCP resource contents");
    assert_eq!(contents.len(), 1);
    assert_eq!(contents[0]["uri"], CARD_URI);
    assert_eq!(contents[0]["mimeType"], "text/html;profile=mcp-app");
    contents[0]["text"].as_str().expect("HTML approval card")
}

fn nonce(result: &Value) -> String {
    let private: Value = serde_json::from_str(chat::review_text(result)).unwrap();
    let locator = private["nonce"].as_str().expect("private review locator");
    assert_eq!(locator.len(), 64);
    assert!(
        locator
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    );
    locator.to_owned()
}

fn inline_client(decision: &str, raw_review: &str) -> Value {
    let bytes = format!("ponsonby/chat-send/v1\n{decision}\n{raw_review}");
    json!({
        "type": "webauthn.get",
        "challenge": URL_SAFE_NO_PAD.encode(digest(&SHA256, bytes.as_bytes())),
        "origin": WIDGET,
        "crossOrigin": true,
        "topOrigin": CHATGPT,
    })
}

fn inline_assertion(
    key: &EcdsaKeyPair,
    decision: &str,
    result: &Value,
    client: &Value,
    rp_id: &str,
) -> Value {
    chat::sign_assertion(
        key,
        decision,
        &nonce(result),
        &serde_json::to_vec(client).unwrap(),
        &chat::authenticator_data(rp_id, 0x05, 0),
    )
}

fn inline_send(key: &EcdsaKeyPair, result: &Value) -> Vec<u8> {
    let client = inline_client("send", chat::review_text(result));
    serde_json::to_vec(&inline_assertion(key, "send", result, &client, ISSUER_HOST)).unwrap()
}

fn browser_send(
    response: &Response<String>,
    ledger: &ApprovalLedger,
    pending: &PendingReview,
    draft: &Snapshot,
    key: &EcdsaKeyPair,
) -> Request<Vec<u8>> {
    let proof = review::proof(response.body());
    let stamp = draft.review(ledger, pending.id());
    let bytes = format!(
        "ponsonby/browser-send/v1\nsend\n{proof}\n{}",
        stamp.as_str()
    );
    let client = json!({
        "type": "webauthn.get",
        "challenge": URL_SAFE_NO_PAD.encode(digest(&SHA256, bytes.as_bytes())),
        "origin": ISSUER,
        "crossOrigin": false,
    });
    let assertion = chat::sign_assertion(
        key,
        "send",
        proof,
        &serde_json::to_vec(&client).unwrap(),
        &chat::authenticator_data(ISSUER_HOST, 0x05, 0),
    );
    let assertion = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&assertion).unwrap());
    let mut request = review::form(format!(
        "proof={proof}&decision=send&confirm=yes&assertion={assertion}"
    ));
    request
        .headers_mut()
        .insert(HOST, ISSUER_HOST.parse().unwrap());
    request
        .headers_mut()
        .insert(ORIGIN, ISSUER.parse().unwrap());
    request
}

#[test]
fn site_accepts_only_canonical_https_installation_origins() {
    for issuer in [
        "http://login.example.test",
        "https://login.example.test/",
        "https://login.example.test/account",
        "https://login.example.test?x=1",
        "https://login.example.test#form",
        "https://user@login.example.test",
        "https://127.0.0.1",
        "https://[::1]",
        "https://LOGIN.example.test",
    ] {
        assert!(
            ReviewSite::new(issuer, RESOURCE, None).is_err(),
            "issuer: {issuer}"
        );
    }
    for resource in [
        "http://reader.example.test/mcp",
        "https://reader.example.test",
        "https://reader.example.test/mcp/",
        "https://reader.example.test/%6dcp",
        "https://reader.example.test/replace/../mcp",
        "https://reader.example.test/mcp?different=1",
        "https://reader.example.test/mcp#different",
        "https://user@reader.example.test/mcp",
        "https://127.0.0.1/mcp",
        "https://READER.example.test/mcp",
    ] {
        assert!(
            ReviewSite::new(ISSUER, resource, None).is_err(),
            "resource: {resource}"
        );
    }
    let site = site(Some(WIDGET));
    for uri in [
        "ui://ponsonby/send-review-v1.html",
        "ui://ponsonby/send-review-v2.html?other=1",
    ] {
        assert!(site.resource(uri).is_none(), "resource URI: {uri}");
    }
    let resource = site.resource(CARD_URI).unwrap();
    assert!(html(&resource).contains(ISSUER));
    assert!(html(&resource).contains(WIDGET));
}

#[test]
fn discovery_and_requests_keep_saved_content_and_locator_private() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let key = chat::holder_key();
    let (draft, expected) = chat_journey::fixture_mail("standard");
    let eligible = access(&draft, &key);
    let site = site(Some(WIDGET));
    let static_resource = site.resource(CARD_URI).unwrap();
    let tools = site.tools(eligible);
    let legacy = ponsonby_mcp::outbox::approval::chat::tools(chat::access(&draft, &key));
    assert_eq!(tools.len(), 2);
    for name in ["request_send_draft", "decide_send_draft"] {
        let describe = |tool: &&Value| tool["name"] == name;
        let tool = tools.iter().find(describe).expect("v2 tool descriptor");
        let old = legacy
            .iter()
            .find(describe)
            .expect("legacy tool descriptor");
        assert_eq!(tool["inputSchema"], old["inputSchema"], "{name}");
        assert_eq!(
            tool["_meta"]["ui"]["visibility"], old["_meta"]["ui"]["visibility"],
            "{name}"
        );
        if name == "request_send_draft" {
            assert_eq!(tool["_meta"]["ui"]["resourceUri"], CARD_URI);
        }
    }
    let arguments = chat::request_arguments(&draft);
    for ineligible in [
        CardAccess {
            enabled: false,
            ..eligible
        },
        CardAccess {
            paired_key: &[],
            ..eligible
        },
        CardAccess {
            passkey: chat::PASSKEY,
            ..eligible
        },
        CardAccess {
            passkey: Passkey {
                top_origin: Some(CHATGPT),
                ..WEBSITE_PASSKEY
            },
            ..eligible
        },
    ] {
        assert!(site.tools(ineligible).is_empty());
        let saved = draft.saved();
        assert!(
            site.request(&mut ledger, ineligible, &arguments, || Some(
                draft.fresh(&saved)
            ))
            .is_err()
        );
    }

    let (pending, mut result) = request(&site, &mut ledger, &draft, &key);
    let locator = nonce(&result);
    let raw = chat::review_text(&result);
    let private: Value = serde_json::from_str(raw).unwrap();
    for field in ["from", "to", "cc", "bcc", "subject", "reply"] {
        assert_eq!(private[field], expected[field], "{field}");
    }
    let body = private["body"].as_str().unwrap().replace("\r\n", "\n");
    assert_eq!(
        body.strip_suffix('\n').unwrap_or(&body),
        expected["body"].as_str().unwrap()
    );
    assert_eq!(private["rpId"], ISSUER_HOST);
    let credential_id = URL_SAFE_NO_PAD.encode(WEBSITE_PASSKEY.credential_id);
    assert_eq!(private["credentialId"], credential_id);
    assert!(!raw.contains("/send-review"));
    result.as_object_mut().unwrap().remove("_meta");
    let model = result.to_string();
    let descriptors = serde_json::to_string(&tools).unwrap();
    for output in [&model, &descriptors, html(&static_resource)] {
        for private_value in [
            SENDER,
            TO[0],
            TO[1],
            CC,
            BCC[0],
            BCC[1],
            PARENT_MESSAGE_ID,
            expected["subject"].as_str().unwrap(),
            "Fictional review body",
            &locator,
            &credential_id,
            pending.id().as_str(),
            &draft.reference.revision,
        ] {
            assert!(
                !output.contains(private_value),
                "private review values must stay in component metadata"
            );
        }
    }
    assert_eq!(site.resource(CARD_URI).unwrap(), static_resource);
    assert_state(&ledger, pending.id(), ApprovalState::Pending);
}

#[tokio::test]
async fn absent_or_mismatched_inline_opt_in_keeps_only_the_browser_route() {
    let approved = site(Some(WIDGET));
    let key = chat::holder_key();
    let listener = idle_listener();
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    let transport = Some((&destination, &credential));
    let slash = format!("{WIDGET}/");
    for widget in [None, Some(CHATGPT), Some(slash.as_str())] {
        let database = TemporaryDirectory::new();
        let mut ledger = database.ledger();
        let draft = Snapshot::new("browser-only", "Fictional browser-only review");
        let saved = draft.saved();
        let off = site(widget);
        let (pending, result) = request(&off, &mut ledger, &draft, &key);
        let proof = inline_send(&key, &result);
        assert!(
            pending
                .decide(
                    &mut ledger,
                    &approved,
                    access(&draft, &key),
                    &proof,
                    || Some(draft.fresh(&saved)),
                    transport
                )
                .await
                .is_err(),
            "later enabling inline cannot change an existing review"
        );
        assert_no_connection(&listener);
        assert_state(&ledger, pending.id(), ApprovalState::Pending);
        let (_, response) = pending
            .open_browser(&ledger, &nonce(&result), login(&key), || {
                Some(draft.fresh(&saved))
            })
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_state(&ledger, pending.id(), ApprovalState::Pending);
        assert_no_connection(&listener);
    }
}

#[tokio::test]
async fn inline_decision_requires_exact_signed_cross_origin_website_assertion() {
    const OTHER_WIDGET: &str =
        "https://mcp-endpoint-3b9aec9896328bba3bde0fac56510296.web-sandbox.oaiusercontent.com";
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let key = chat::holder_key();
    let other_key = chat::holder_key();
    let draft = Snapshot::new("inline-context", "Fictional inline context review");
    let saved = draft.saved();
    let approved = site(Some(WIDGET));
    let (pending, result) = request(&approved, &mut ledger, &draft, &key);
    let raw = chat::review_text(&result);
    let client = inline_client("send", raw);
    let valid = inline_assertion(&key, "send", &result, &client, ISSUER_HOST);
    let listener = idle_listener();
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    let transport = Some((&destination, &credential));
    let eligible = access(&draft, &key);
    let mut invalid = Vec::new();
    for (case, field, value) in [
        ("wrong widget", "origin", json!(OTHER_WIDGET)),
        ("website origin in inline proof", "origin", json!(ISSUER)),
        (
            "native host",
            "topOrigin",
            json!("https://skybridge.oaistatic.com"),
        ),
        ("same-as-card host", "topOrigin", json!(WIDGET)),
        (
            "host suffix",
            "topOrigin",
            json!("https://chatgpt.com.example.test"),
        ),
        ("same origin", "crossOrigin", json!(false)),
        (
            "cross-origin value has wrong type",
            "crossOrigin",
            json!("true"),
        ),
    ] {
        let mut substituted = client.clone();
        substituted[field] = value;
        invalid.push((
            case,
            inline_assertion(&key, "send", &result, &substituted, ISSUER_HOST),
        ));
    }
    for (case, field) in [
        ("missing crossOrigin", "crossOrigin"),
        ("missing topOrigin", "topOrigin"),
    ] {
        let mut incomplete = client.clone();
        incomplete.as_object_mut().unwrap().remove(field);
        invalid.push((
            case,
            inline_assertion(&key, "send", &result, &incomplete, ISSUER_HOST),
        ));
    }
    invalid.push((
        "sandbox relying party",
        inline_assertion(
            &key,
            "send",
            &result,
            &client,
            WIDGET.strip_prefix("https://").unwrap(),
        ),
    ));
    invalid.push((
        "different signing key",
        inline_assertion(&other_key, "send", &result, &client, ISSUER_HOST),
    ));
    let substituted_review =
        raw.replace("Fictional inline context review", "A substituted subject");
    assert_ne!(substituted_review, raw);
    let substituted_client = inline_client("send", &substituted_review);
    invalid.push((
        "substituted draft",
        inline_assertion(&key, "send", &result, &substituted_client, ISSUER_HOST),
    ));
    for (case, field) in [
        ("wrong credential", "credentialId"),
        ("wrong user handle", "userHandle"),
        ("unsigned proof", "signature"),
    ] {
        let mut substituted = valid.clone();
        substituted[field] = json!(URL_SAFE_NO_PAD.encode(b"fictional replacement bytes"));
        invalid.push((case, substituted));
    }
    let mut unsigned = valid.clone();
    unsigned.as_object_mut().unwrap().remove("signature");
    invalid.push(("missing signature", unsigned));
    for (case, assertion) in invalid {
        let proof = serde_json::to_vec(&assertion).unwrap();
        assert!(
            pending
                .decide(
                    &mut ledger,
                    &approved,
                    eligible,
                    &proof,
                    || Some(draft.fresh(&saved)),
                    transport
                )
                .await
                .is_err(),
            "accepted {case}"
        );
        assert_no_connection(&listener);
        assert_state(&ledger, pending.id(), ApprovalState::Pending);
    }

    let off = site(None);
    let valid = serde_json::to_vec(&valid).unwrap();
    assert!(
        pending
            .decide(
                &mut ledger,
                &off,
                eligible,
                &valid,
                || Some(draft.fresh(&saved)),
                transport
            )
            .await
            .is_err(),
        "current opt-in was withdrawn"
    );
    let alternate = ReviewSite::new(
        ISSUER,
        "https://another-reader.example.test/mcp",
        Some(OTHER_WIDGET),
    )
    .unwrap();
    let mut alternate_client = client;
    alternate_client["origin"] = json!(OTHER_WIDGET);
    let alternate_proof = serde_json::to_vec(&inline_assertion(
        &key,
        "send",
        &result,
        &alternate_client,
        ISSUER_HOST,
    ))
    .unwrap();
    assert!(
        pending
            .decide(
                &mut ledger,
                &alternate,
                eligible,
                &alternate_proof,
                || Some(draft.fresh(&saved)),
                transport
            )
            .await
            .is_err(),
        "pending review must remain bound to the originally reviewed site"
    );
    for current in [
        CardAccess {
            enabled: false,
            ..eligible
        },
        CardAccess {
            session_id: "fictional-new-session",
            ..eligible
        },
        CardAccess {
            paired_key: other_key.public_key().as_ref(),
            ..eligible
        },
    ] {
        assert!(
            pending
                .decide(
                    &mut ledger,
                    &approved,
                    current,
                    &valid,
                    || Some(draft.fresh(&saved)),
                    transport
                )
                .await
                .is_err()
        );
        assert_no_connection(&listener);
        assert_state(&ledger, pending.id(), ApprovalState::Pending);
    }
    assert_no_connection(&listener);
}

#[test]
#[ignore = "exports the fictional v2 approval card and result for the controlled browser suite"]
fn capture_send_review_assets() {
    let directory = PathBuf::from(
        std::env::var_os("PONSONBY_REVIEW_CAPTURE").expect("set the fixture output directory"),
    );
    let state = fs::symlink_metadata(&directory).expect("local fixture output directory");
    assert!(state.is_dir() && state.permissions().mode() & 0o077 == 0);
    for (filename, widget) in [("card.html", Some(WIDGET)), ("off.html", None)] {
        let resource = site(widget).resource(CARD_URI).expect("v2 card resource");
        chat_journey::publish(&directory, filename, html(&resource).as_bytes());
    }

    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let (draft, _) = chat_journey::fixture_mail("standard");
    let (_, result) = request(
        &site(Some(WIDGET)),
        &mut ledger,
        &draft,
        &chat::holder_key(),
    );
    chat_journey::publish(
        &directory,
        "result.json",
        &serde_json::to_vec(&result).unwrap(),
    );
}

#[tokio::test]
async fn both_paths_send_the_exact_saved_message_with_one_shared_claim() {
    let site = site(Some(WIDGET));
    let key = chat::holder_key();
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    let replay_listener = idle_listener();
    let replay_destination = endpoint(replay_listener.local_addr().unwrap().port(), SMTP_BUDGET);
    let replay_transport = Some((&replay_destination, &credential));
    for browser_first in [false, true] {
        let database = TemporaryDirectory::new();
        let mut inline_ledger = database.ledger();
        let mut browser_ledger = database.reopen();
        let (draft, _) = chat_journey::fixture_mail("standard");
        let saved = draft.saved();
        let fresh = || Some(draft.fresh(&saved));
        let (pending, result) = request(&site, &mut inline_ledger, &draft, &key);
        let locator = nonce(&result);
        let (browser, response) = pending
            .open_browser(&browser_ledger, &locator, login(&key), fresh)
            .unwrap();
        let browser_proof = browser_send(&response, &browser_ledger, &pending, &draft, &key);
        let (replay_view, replay_response) = pending
            .open_browser(&browser_ledger, &locator, login(&key), fresh)
            .unwrap();
        assert_ne!(
            review::proof(response.body()),
            review::proof(replay_response.body())
        );
        let replay_proof = browser_send(&replay_response, &browser_ledger, &pending, &draft, &key);
        let inline_proof = inline_send(&key, &result);
        let (received_data, wait_for_data) = oneshot::channel();
        let mut steps = through_data(&draft, MAIL_FROM_ACCEPTED);
        steps.extend([
            peer::Step::Signal(received_data),
            peer::Step::Reply(b"250 accepted exact fictional message\r\n"),
            peer::Step::CloseWithin(Duration::from_secs(2)),
        ]);
        let (port, sink) = peer::start(steps).await;
        let destination = endpoint(port, SMTP_BUDGET);
        let transport = Some((&destination, &credential));
        if browser_first {
            let decision = browser.decide(
                &mut browser_ledger,
                login(&key),
                &browser_proof,
                fresh,
                transport,
            );
            tokio::pin!(decision);
            tokio::select! {
                biased;
                reached = timeout(WATCHDOG, wait_for_data) => reached.unwrap().unwrap(),
                _ = &mut decision => panic!("browser completed before the fixture received DATA"),
            }
            assert!(
                timeout(
                    WATCHDOG,
                    pending.decide(
                        &mut inline_ledger,
                        &site,
                        access(&draft, &key),
                        &inline_proof,
                        fresh,
                        replay_transport
                    )
                )
                .await
                .unwrap()
                .is_err()
            );
            assert_eq!(
                timeout(WATCHDOG, decision).await.unwrap(),
                Ok(ReviewOutcome::Submitted(SubmissionOutcome::Accepted))
            );
        } else {
            let decision = pending.decide(
                &mut inline_ledger,
                &site,
                access(&draft, &key),
                &inline_proof,
                fresh,
                transport,
            );
            tokio::pin!(decision);
            tokio::select! {
                biased;
                reached = timeout(WATCHDOG, wait_for_data) => reached.unwrap().unwrap(),
                _ = &mut decision => panic!("inline completed before the fixture received DATA"),
            }
            assert!(
                timeout(
                    WATCHDOG,
                    browser.decide(
                        &mut browser_ledger,
                        login(&key),
                        &browser_proof,
                        fresh,
                        replay_transport
                    )
                )
                .await
                .unwrap()
                .is_err()
            );
            let result = timeout(WATCHDOG, decision).await.unwrap().unwrap();
            chat::assert_status(&result, "accepted");
        }
        peer::finish(sink).await;
        drop(inline_ledger);
        drop(browser_ledger);
        let mut ledger = database.reopen();
        assert_state(&ledger, pending.id(), ApprovalState::Accepted);
        assert!(
            pending
                .open_browser(&ledger, &locator, login(&key), fresh)
                .is_err()
        );
        assert!(
            pending
                .decide(
                    &mut ledger,
                    &site,
                    access(&draft, &key),
                    &inline_proof,
                    fresh,
                    replay_transport
                )
                .await
                .is_err()
        );
        assert!(
            replay_view
                .decide(
                    &mut ledger,
                    login(&key),
                    &replay_proof,
                    fresh,
                    replay_transport
                )
                .await
                .is_err()
        );
        assert_no_connection(&replay_listener);
    }
}

#[tokio::test]
async fn stale_snapshot_authority_and_original_deadline_block_each_path() {
    let site = site(Some(WIDGET));
    let key = chat::holder_key();
    let listener = idle_listener();
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    let transport = Some((&destination, &credential));
    for browser_decision in [false, true] {
        for case in ["edited", "renewed", "expired"] {
            let database = TemporaryDirectory::new();
            let mut ledger = database.ledger();
            let draft = Snapshot::new("stale-review", "Exact saved text");
            let edited = Snapshot::new("stale-review", "Changed saved text");
            let saved = draft.saved();
            let edited_saved = edited.saved();
            let (pending, result) = request(&site, &mut ledger, &draft, &key);
            let locator = nonce(&result);
            let (browser, response) = pending
                .open_browser(&ledger, &locator, login(&key), || Some(draft.fresh(&saved)))
                .unwrap();
            let browser_proof = browser_send(&response, &ledger, &pending, &draft, &key);
            let now = if case == "expired" { NOW + 301 } else { NOW };
            let stale = || {
                let mut fresh = draft.fresh(&saved);
                match case {
                    "edited" => fresh.saved = &edited_saved,
                    "renewed" => {
                        fresh.grant_revision =
                            "b7ef2931b7ef2931b7ef2931b7ef2931b7ef2931b7ef2931b7ef2931b7ef2931";
                        assert_ne!(fresh.grant_revision, GRANT);
                    }
                    "expired" => fresh.now = now,
                    _ => unreachable!(),
                }
                Some(fresh)
            };
            let current_login = || ReviewLogin { now, ..login(&key) };
            if browser_decision {
                assert!(
                    browser
                        .decide(
                            &mut ledger,
                            current_login(),
                            &browser_proof,
                            stale,
                            transport
                        )
                        .await
                        .is_err(),
                    "browser approved {case}"
                );
            } else {
                let current_access = CardAccess {
                    now,
                    ..access(&draft, &key)
                };
                let proof = inline_send(&key, &result);
                assert!(
                    pending
                        .decide(&mut ledger, &site, current_access, &proof, stale, transport)
                        .await
                        .is_err(),
                    "inline approved {case}"
                );
            }
            assert!(
                pending
                    .open_browser(&ledger, &locator, current_login(), stale)
                    .is_err(),
                "browser opened {case}"
            );
            assert_no_connection(&listener);
        }
    }
}

#[tokio::test]
async fn browser_locator_requires_the_paired_holder_and_cannot_approve() {
    const OTHER_SENDER: &str = "other-holder@smtp-fixture.example";
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let primary_key = chat::holder_key();
    let other_key = chat::holder_key();
    let primary = Snapshot::new("primary-holder", "First fictional mailbox message");
    let primary_saved = primary.saved();
    let site = site(Some(WIDGET));
    let (pending, result) = request(&site, &mut ledger, &primary, &primary_key);
    let locator = nonce(&result);

    let mut other = Snapshot::new("second-holder", "Other fictional mailbox message");
    other.scope.owner_id = OTHER_HOLDER.to_owned();
    other.scope.connection_id = "fictional-second-connection".to_owned();
    other.scope.mailbox_id = "fictional-second-mailbox".to_owned();
    other.message_id = message_id(
        &marker_key(&DRAFT_KEY),
        &other.scope,
        &other.reference.request_id,
    )
    .unwrap();
    other.source = encode(
        OTHER_SENDER,
        &other.message_id,
        &Draft {
            subject: "Other fictional mailbox message".to_owned(),
            body: "Distinct content for the second mailbox.".to_owned(),
            to: TO.map(str::to_owned).to_vec(),
            cc: vec![CC.to_owned()],
            bcc: BCC.map(str::to_owned).to_vec(),
        },
    )
    .unwrap();
    other.reference.revision = revision(&other.source);
    let other_saved = SavedDraft::new(
        &other.reference.request_id,
        &other.reference,
        OTHER_SENDER,
        &other.message_id,
        &other.source,
    )
    .unwrap();
    let other_passkey = Passkey {
        credential_id: b"fictional-second-website-credential",
        user_handle: b"fictional-second-user-handle",
        ..WEBSITE_PASSKEY
    };
    let other_access = CardAccess {
        holder_id: OTHER_HOLDER,
        session_id: "fictional-second-session",
        passkey: other_passkey,
        ..access(&other, &other_key)
    };
    let other_fresh = || {
        let mut fresh = other.fresh(&other_saved);
        fresh.session_id = other_access.session_id;
        Some(fresh)
    };
    let (other_pending, other_result) = site
        .request(
            &mut ledger,
            other_access,
            &chat::request_arguments(&other),
            other_fresh,
        )
        .unwrap();
    let other_locator = nonce(&other_result);
    assert_ne!(locator, other_locator);
    let other_login = || ReviewLogin {
        holder_id: OTHER_HOLDER,
        passkey: other_passkey,
        ..login(&other_key)
    };
    let (_, own_page) = other_pending
        .open_browser(&ledger, &other_locator, other_login(), other_fresh)
        .unwrap();
    assert!(own_page.body().contains(OTHER_SENDER));
    assert!(own_page.body().contains("Other fictional mailbox message"));
    assert!(!own_page.body().contains("First fictional mailbox message"));

    let fragment = format!("#{locator}");
    let full_url = format!("{ISSUER}/send-review#{locator}");
    for submitted in ["", &locator[..63], &fragment, &full_url, &other_locator] {
        assert!(
            pending
                .open_browser(&ledger, submitted, login(&primary_key), || Some(
                    primary.fresh(&primary_saved)
                ))
                .is_err()
        );
    }
    let replacement_origin = "https://foreign.example.test";
    for holder in [
        other_login(),
        ReviewLogin {
            browser_secret: &[0; 32],
            ..login(&primary_key)
        },
        ReviewLogin {
            origin: replacement_origin,
            passkey: Passkey {
                origin: replacement_origin,
                ..WEBSITE_PASSKEY
            },
            ..login(&primary_key)
        },
        ReviewLogin {
            paired_key: other_key.public_key().as_ref(),
            ..login(&primary_key)
        },
        ReviewLogin {
            passkey: other_passkey,
            ..login(&primary_key)
        },
    ] {
        assert!(
            pending
                .open_browser(&ledger, &locator, holder, || Some(
                    primary.fresh(&primary_saved)
                ))
                .is_err()
        );
    }
    assert!(
        pending
            .open_browser(&ledger, &locator, login(&primary_key), other_fresh)
            .is_err()
    );
    assert!(
        other_pending
            .open_browser(&ledger, &other_locator, login(&primary_key), other_fresh)
            .is_err()
    );
    assert_state(&ledger, pending.id(), ApprovalState::Pending);
    assert_eq!(
        ledger.status(other_pending.id(), OTHER_HOLDER, NOW),
        Ok(ApprovalState::Pending)
    );

    let (browser, response) = pending
        .open_browser(&ledger, &locator, login(&primary_key), || {
            Some(primary.fresh(&primary_saved))
        })
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.body().contains("First fictional mailbox message"));
    assert!(!response.body().contains("Other fictional mailbox message"));
    assert!(response.body().contains(BCC[0]));
    let (wrong_holder_view, wrong_holder_response) = pending
        .open_browser(&ledger, &locator, login(&primary_key), || {
            Some(primary.fresh(&primary_saved))
        })
        .unwrap();
    let (withdrawn_view, withdrawn_response) = pending
        .open_browser(&ledger, &locator, login(&primary_key), || {
            Some(primary.fresh(&primary_saved))
        })
        .unwrap();
    let proof = review::proof(response.body());
    let wrong_holder_proof = review::proof(wrong_holder_response.body());
    let withdrawn_proof = review::proof(withdrawn_response.body());
    assert_ne!(proof, wrong_holder_proof);
    assert_ne!(proof, withdrawn_proof);
    assert_ne!(wrong_holder_proof, withdrawn_proof);
    let wrong_holder_request = browser_send(
        &wrong_holder_response,
        &ledger,
        &pending,
        &primary,
        &primary_key,
    );
    let withdrawn_request = browser_send(
        &withdrawn_response,
        &ledger,
        &pending,
        &primary,
        &primary_key,
    );
    assert_state(&ledger, pending.id(), ApprovalState::Pending);
    let listener = idle_listener();
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    let transport = Some((&destination, &credential));
    let mut unsigned = browser_send(&response, &ledger, &pending, &primary, &primary_key);
    *unsigned.body_mut() = format!("proof={proof}&decision=send&confirm=yes").into_bytes();
    assert!(
        browser
            .decide(
                &mut ledger,
                login(&primary_key),
                &unsigned,
                || Some(primary.fresh(&primary_saved)),
                transport
            )
            .await
            .is_err()
    );
    assert!(
        wrong_holder_view
            .decide(
                &mut ledger,
                other_login(),
                &wrong_holder_request,
                || Some(primary.fresh(&primary_saved)),
                transport
            )
            .await
            .is_err()
    );
    assert_state(&ledger, pending.id(), ApprovalState::Pending);
    ledger
        .cancel(pending.id(), HOLDER, NOW, Cancellation::Withdraw)
        .unwrap();
    assert!(
        pending
            .open_browser(&ledger, &locator, login(&primary_key), || Some(
                primary.fresh(&primary_saved)
            ))
            .is_err()
    );
    assert!(
        withdrawn_view
            .decide(
                &mut ledger,
                login(&primary_key),
                &withdrawn_request,
                || Some(primary.fresh(&primary_saved)),
                transport
            )
            .await
            .is_err()
    );
    let inline = inline_send(&primary_key, &result);
    assert!(
        pending
            .decide(
                &mut ledger,
                &site,
                access(&primary, &primary_key),
                &inline,
                || Some(primary.fresh(&primary_saved)),
                transport
            )
            .await
            .is_err()
    );
    assert_state(&ledger, pending.id(), ApprovalState::Withdrawn);
    assert_eq!(
        ledger.status(other_pending.id(), OTHER_HOLDER, NOW),
        Ok(ApprovalState::Pending)
    );
    assert_no_connection(&listener);
}
