// SPDX-License-Identifier: AGPL-3.0-only

use super::{
    BCC, CC, ENROLLMENT, GRANT, HOLDER, MAIL_FROM_ACCEPTED, NOW, OTHER_HOLDER, PARENT_MESSAGE_ID,
    SECRET, SENDER, SMTP_BUDGET, Snapshot, TO, TemporaryDirectory, WATCHDOG, assert_no_connection,
    assert_state, endpoint, idle_listener, peer, through_data,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hyper::Request;
use ponsonby_mcp::http::send_review::{ReviewLogin, SendReview};
use ponsonby_mcp::outbox::approval::chat::{CardAccess, ChatReview, Passkey, resource, tools};
use ponsonby_mcp::outbox::approval::{ApprovalLedger, ApprovalState, Cancellation, SmtpCredential};
use ponsonby_mcp::outbox::{Draft, encode, revision};
use ring::digest::{SHA256, digest};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};
use std::cell::Cell;
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::time::timeout;

const REVIEW_URI: &str = "ui://ponsonby/send-review-v1.html";
const REVIEW_KEY: &str = "ponsonby/review";
const SESSION: &str = "fictional-smtp-session";
const SUBJECT: &str = "Fictional chat-only subject";
const BODY: &str = "Fictional SMTP fixture body.\nBcc: literal body text.";

const ORIGIN: &str = "https://review.example.test";
const RP_ID: &str = "review.example.test";
const TOP_ORIGIN: &str = "https://embed.example.test";
const CREDENTIAL_ID: &[u8] = b"\xff\xfbfictional-credential";
const USER_HANDLE: &[u8] = b"\xa5\xfffictional-user-handle";
const PRESENT: u8 = 0x01;
const VERIFIED: u8 = 0x04;
const BACKUP_ELIGIBLE: u8 = 0x08;
const BACKED_UP: u8 = 0x10;

const PASSKEY: Passkey<'static> = Passkey {
    credential_id: CREDENTIAL_ID,
    user_handle: USER_HANDLE,
    origin: ORIGIN,
    top_origin: None,
    backup_eligible: false,
};

fn holder_key() -> EcdsaKeyPair {
    let rng = SystemRandom::new();
    let private_key = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, private_key.as_ref(), &rng).unwrap()
}

fn access<'a>(snapshot: &'a Snapshot, paired_key: &'a EcdsaKeyPair) -> CardAccess<'a> {
    CardAccess {
        holder_id: HOLDER,
        connection_id: &snapshot.scope.connection_id,
        session_id: SESSION,
        paired_key: paired_key.public_key().as_ref(),
        passkey: PASSKEY,
        enabled: true,
        now: NOW,
    }
}

fn request_arguments(snapshot: &Snapshot) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "reference": snapshot.reference.request_id,
        "expectedRevision": snapshot.reference.revision,
    }))
    .unwrap()
}

fn request(
    ledger: &mut ApprovalLedger,
    snapshot: &Snapshot,
    paired_key: &EcdsaKeyPair,
) -> (ChatReview, Value) {
    let saved = snapshot.saved();
    ChatReview::request(
        ledger,
        access(snapshot, paired_key),
        &request_arguments(snapshot),
        || Some(snapshot.fresh(&saved)),
    )
    .expect("eligible fixture can request chat review")
}

fn review_text(result: &Value) -> &str {
    result["_meta"][REVIEW_KEY]
        .as_str()
        .expect("review metadata is the exact JSON string to sign")
}

fn nonce(review: &str) -> String {
    let review: Value = serde_json::from_str(review).unwrap();
    let nonce = review["nonce"].as_str().expect("review contains a nonce");
    assert_eq!(nonce.len(), 64);
    assert!(
        nonce
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    );
    nonce.to_owned()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn client_data(decision: &str, raw_review: &str) -> Value {
    let bytes = format!("ponsonby/chat-send/v1\n{decision}\n{raw_review}");
    json!({
        "type": "webauthn.get",
        "challenge": URL_SAFE_NO_PAD.encode(digest(&SHA256, bytes.as_bytes())),
        "origin": ORIGIN,
    })
}

fn authenticator_data(rp_id: &str, flags: u8, counter: u32) -> Vec<u8> {
    let mut data = digest(&SHA256, rp_id.as_bytes()).as_ref().to_vec();
    data.push(flags);
    data.extend_from_slice(&counter.to_be_bytes());
    data
}

fn assertion(
    paired_key: &EcdsaKeyPair,
    decision: &str,
    raw_review: &str,
    client_json: &[u8],
    auth_data: &[u8],
) -> Value {
    let mut signed_bytes = auth_data.to_vec();
    signed_bytes.extend_from_slice(digest(&SHA256, client_json).as_ref());
    let signature = paired_key
        .sign(&SystemRandom::new(), &signed_bytes)
        .unwrap();
    json!({
        "nonce": nonce(raw_review),
        "decision": decision,
        "credentialId": URL_SAFE_NO_PAD.encode(CREDENTIAL_ID),
        "userHandle": URL_SAFE_NO_PAD.encode(USER_HANDLE),
        "authenticatorData": URL_SAFE_NO_PAD.encode(auth_data),
        "clientDataJSON": URL_SAFE_NO_PAD.encode(client_json),
        "signature": URL_SAFE_NO_PAD.encode(signature.as_ref()),
    })
}

fn valid_assertion(paired_key: &EcdsaKeyPair, decision: &str, raw_review: &str) -> Value {
    let client = to_bytes(&client_data(decision, raw_review));
    let data = authenticator_data(RP_ID, PRESENT | VERIFIED, 0);
    assertion(paired_key, decision, raw_review, &client, &data)
}

fn to_bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

fn signed_decision(paired_key: &EcdsaKeyPair, decision: &str, review: &str) -> Vec<u8> {
    to_bytes(&valid_assertion(paired_key, decision, review))
}

fn response_text(result: &Value) -> &str {
    let content = result["content"].as_array().expect("MCP text response");
    assert_eq!(content.len(), 1);
    assert_eq!(content[0]["type"], "text");
    content[0]["text"].as_str().expect("MCP status text")
}

fn assert_status(result: &Value, expected: &str) {
    let message = response_text(result);
    assert!(
        message
            .split(|character: char| !character.is_ascii_alphabetic())
            .any(|word| { word.eq_ignore_ascii_case(expected) }),
        "MCP status must report {expected}"
    );
    assert!(
        !message
            .split(|character: char| !character.is_ascii_alphabetic())
            .any(|word| { word.eq_ignore_ascii_case("delivered") }),
        "SMTP acceptance or refusal must not be reported as final delivery"
    );
}

fn assert_private_values_absent(serialized: &str, snapshot: &Snapshot, nonce: &str) {
    for private in [
        HOLDER,
        SESSION,
        ENROLLMENT,
        GRANT,
        SECRET,
        nonce,
        &snapshot.scope.connection_id,
        &snapshot.scope.mailbox_id,
        &snapshot.scope.folder,
        &snapshot.reference.request_id,
        &snapshot.reference.revision,
        &snapshot.message_id,
        "X-Ponsonby-Reply",
    ] {
        assert!(
            !serialized.contains(private),
            "output contains private approval material"
        );
    }
}

fn assert_mail_absent(serialized: &str) {
    for private in [
        SENDER,
        TO[0],
        TO[1],
        CC,
        BCC[0],
        BCC[1],
        SUBJECT,
        PARENT_MESSAGE_ID,
        "Fictional SMTP fixture body.",
        "Bcc: literal body text.",
    ] {
        assert!(
            !serialized.contains(private),
            "model output contains a reviewed message field"
        );
    }
}

#[test]
fn chat_request_shows_complete_review_only_in_app_metadata() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let paired_key = holder_key();
    let mut reply = Snapshot::new("chat-preview-reply", SUBJECT).reply();
    let references = format!("References: <first@example.invalid>\r\n {PARENT_MESSAGE_ID}\r\n");
    reply.source = std::str::from_utf8(&reply.source)
        .unwrap()
        .replace(&format!("References: {PARENT_MESSAGE_ID}\r\n"), &references)
        .into_bytes();
    reply.reference.revision = revision(&reply.source);
    let (card, mut result) = request(&mut ledger, &reply, &paired_key);
    let text = review_text(&result).to_owned();
    let review_nonce = nonce(&text);
    let review: Value = serde_json::from_str(&text).unwrap();
    let device = hex(paired_key.public_key().as_ref());
    assert_eq!(review["device"], device);
    let credential_id = URL_SAFE_NO_PAD.encode(CREDENTIAL_ID);
    assert_eq!(review["credentialId"], credential_id);
    assert_eq!(review["rpId"], RP_ID);
    assert!(review.get("userHandle").is_none());
    assert!(!text.contains(&URL_SAFE_NO_PAD.encode(USER_HANDLE)));
    assert_eq!(review["from"], SENDER);
    assert_eq!(review["to"], json!(TO));
    assert_eq!(review["cc"], json!([CC]));
    assert_eq!(review["bcc"], json!(BCC));
    assert_eq!(review["subject"], SUBJECT);
    let reviewed_body = review["body"].as_str().unwrap().replace("\r\n", "\n");
    assert_eq!(
        reviewed_body.strip_suffix('\n').unwrap_or(&reviewed_body),
        BODY
    );
    assert_eq!(
        review["reply"],
        json!({
            "mode": "reply",
            "inReplyTo": PARENT_MESSAGE_ID,
            "references": ["<first@example.invalid>", PARENT_MESSAGE_ID],
        })
    );
    assert_private_values_absent(&text, &reply, card.id().as_str());
    assert!(!response_text(&result).is_empty());
    result.as_object_mut().unwrap().remove("_meta");
    let model_output = result.to_string();
    assert_mail_absent(&model_output);
    assert_private_values_absent(&model_output, &reply, &review_nonce);
    assert!(!model_output.contains(card.id().as_str()));
    assert!(!model_output.contains(REVIEW_KEY));
    assert!(!model_output.contains(&device));
    assert!(!model_output.contains(&credential_id));
    assert!(!model_output.contains(&URL_SAFE_NO_PAD.encode(USER_HANDLE)));

    let other = Snapshot::new("chat-preview-new", SUBJECT);
    let (_, other_result) = request(&mut ledger, &other, &paired_key);
    let other_review = review_text(&other_result);
    assert_ne!(review_nonce, nonce(other_review));
    let other_review: Value = serde_json::from_str(other_review).unwrap();
    assert!(other_review.get("reply").is_some_and(Value::is_null));
    assert_state(&ledger, card.id(), ApprovalState::Pending);
}

#[test]
fn tool_discovery_and_static_resource_keep_authority_out_of_the_model_schema() {
    let paired_key = holder_key();
    let snapshot = Snapshot::new("chat-tools", SUBJECT);
    let eligible = access(&snapshot, &paired_key);
    for denied in [
        CardAccess {
            enabled: false,
            ..eligible
        },
        CardAccess {
            paired_key: &[],
            ..eligible
        },
        CardAccess {
            paired_key: &[0x02; 65],
            ..eligible
        },
    ] {
        assert!(tools(denied).is_empty());
    }
    for malformed in [
        Passkey {
            credential_id: &[],
            ..PASSKEY
        },
        Passkey {
            credential_id: &[0xff; 1024],
            ..PASSKEY
        },
        Passkey {
            user_handle: &[],
            ..PASSKEY
        },
        Passkey {
            user_handle: &[0xff; 65],
            ..PASSKEY
        },
        Passkey {
            origin: "http://review.example.test",
            ..PASSKEY
        },
        Passkey {
            origin: "https://review.example.test/",
            ..PASSKEY
        },
        Passkey {
            origin: "https://127.0.0.1",
            ..PASSKEY
        },
        Passkey {
            top_origin: Some(ORIGIN),
            ..PASSKEY
        },
    ] {
        assert!(
            tools(CardAccess {
                passkey: malformed,
                ..eligible
            })
            .is_empty()
        );
    }
    let descriptors = tools(eligible);
    assert_eq!(descriptors.len(), 2);
    let ask = descriptors
        .iter()
        .find(|tool| tool["name"] == "request_send_draft")
        .unwrap();
    let decide = descriptors
        .iter()
        .find(|tool| tool["name"] == "decide_send_draft")
        .unwrap();
    assert_eq!(ask["_meta"]["ui"]["resourceUri"], REVIEW_URI);
    assert!(
        ask["_meta"]["ui"]["visibility"]
            .as_array()
            .is_none_or(|roles| roles.contains(&json!("model")))
    );
    assert_eq!(decide["_meta"]["ui"]["visibility"], json!(["app"]));
    for (descriptor, expected) in [
        (ask, &["expectedRevision", "reference"][..]),
        (
            decide,
            &[
                "authenticatorData",
                "clientDataJSON",
                "credentialId",
                "decision",
                "nonce",
                "signature",
                "userHandle",
            ][..],
        ),
    ] {
        let properties = descriptor["inputSchema"]["properties"]
            .as_object()
            .expect("tool argument schema");
        assert_eq!(properties.len(), expected.len());
        for field in expected {
            assert!(properties.contains_key(*field), "tool must declare {field}");
        }
    }
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let (card, result) = request(&mut ledger, &snapshot, &paired_key);
    let review_nonce = nonce(review_text(&result));
    assert_state(&ledger, card.id(), ApprovalState::Pending);

    assert!(resource("ui://ponsonby/send-review-v1.html?preview=true").is_none());
    let static_resource = resource(REVIEW_URI).expect("registered app resource");
    let content = static_resource["contents"]
        .as_array()
        .expect("MCP resource contents");
    assert_eq!(content.len(), 1);
    assert_eq!(content[0]["uri"], REVIEW_URI);
    assert_eq!(content[0]["mimeType"], "text/html;profile=mcp-app");
    let html = content[0]["text"].as_str().expect("static HTML app");
    assert!(!html.trim().is_empty());
    assert_mail_absent(html);
    assert_private_values_absent(html, &snapshot, &review_nonce);
    assert!(
        !html.contains(card.id().as_str()),
        "static resource contains a pending approval identifier"
    );
}

#[test]
fn request_rejects_malformed_noncurrent_and_unsafe_input_before_creating_a_card() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let paired_key = holder_key();
    let snapshot = Snapshot::new("chat-request-validation", SUBJECT);
    let saved = snapshot.saved();
    let eligible = access(&snapshot, &paired_key);
    let valid = request_arguments(&snapshot);
    let root = &snapshot.reference.request_id;
    let version = &snapshot.reference.revision;
    let duplicate =
        format!(r#"{{"reference":"{root}","reference":"{root}","expectedRevision":"{version}"}}"#);
    let mut oversized = valid.clone();
    oversized.resize(1025, b' ');
    let malformed = [
        (
            "unknown message field",
            json!({"reference": root, "expectedRevision": version, "body":"unreviewed"})
                .to_string()
                .into_bytes(),
        ),
        ("duplicate field", duplicate.into_bytes()),
        (
            "positional array",
            json!([root, version]).to_string().into_bytes(),
        ),
        ("oversized input", oversized),
        (
            "wrong type",
            json!({"reference": 1, "expectedRevision": version})
                .to_string()
                .into_bytes(),
        ),
        (
            "wrong root",
            json!({"reference": "not-the-saved-root", "expectedRevision": version})
                .to_string()
                .into_bytes(),
        ),
        (
            "stale revision",
            json!({"reference": root, "expectedRevision": "a".repeat(64)})
                .to_string()
                .into_bytes(),
        ),
        ("invalid UTF-8", vec![0xff]),
    ];
    for (case, arguments) in malformed {
        assert!(
            ChatReview::request(&mut ledger, eligible, &arguments, || Some(
                snapshot.fresh(&saved)
            ))
            .is_err(),
            "accepted {case}"
        );
    }
    for denied in [
        CardAccess {
            enabled: false,
            ..eligible
        },
        CardAccess {
            paired_key: &[],
            ..eligible
        },
        CardAccess {
            session_id: "fictional-other-session",
            ..eligible
        },
        CardAccess {
            connection_id: "fictional-other-connection",
            ..eligible
        },
        CardAccess {
            holder_id: OTHER_HOLDER,
            ..eligible
        },
    ] {
        assert!(
            ChatReview::request(&mut ledger, denied, &valid, || Some(snapshot.fresh(&saved)))
                .is_err()
        );
    }
    assert!(ChatReview::request(&mut ledger, eligible, &valid, || None).is_err());
    let (card, _) = request(&mut ledger, &snapshot, &paired_key);
    assert!(
        ChatReview::request(&mut ledger, eligible, &valid, || Some(
            snapshot.fresh(&saved)
        ))
        .is_err()
    );
    assert_state(&ledger, card.id(), ApprovalState::Pending);

    let mut unsafe_text = Snapshot::new("chat-bidi-draft", SUBJECT);
    let draft = Draft {
        subject: SUBJECT.to_owned(),
        body: "A fictional message with a bidi override \u{202e} in its body.".to_owned(),
        to: TO.map(str::to_owned).to_vec(),
        cc: vec![CC.to_owned()],
        bcc: BCC.map(str::to_owned).to_vec(),
    };
    unsafe_text.source = encode(SENDER, &unsafe_text.message_id, &draft)
        .expect("fixture serializes plain-text bidi control");
    unsafe_text.reference.revision = revision(&unsafe_text.source);
    let saved = unsafe_text.saved();
    assert!(
        ChatReview::request(
            &mut ledger,
            access(&unsafe_text, &paired_key),
            &request_arguments(&unsafe_text),
            || { Some(unsafe_text.fresh(&saved)) }
        )
        .is_err(),
        "unsafe display text must not become an approvable card"
    );
}

#[tokio::test]
async fn direct_model_calls_with_the_entire_card_cannot_forge_or_repurpose_a_decision() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let rng = SystemRandom::new();
    let key_bytes = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let paired_key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, key_bytes.as_ref(), &rng)
            .unwrap();
    let attacker_key = holder_key();
    let snapshot = Snapshot::new("chat-target", SUBJECT);
    let other = Snapshot::new("chat-different-review", SUBJECT);
    let (card, result) = request(&mut ledger, &snapshot, &paired_key);
    let (_, other_result) = request(&mut ledger, &other, &paired_key);
    let raw = review_text(&result);
    let current_nonce = nonce(raw);
    let owner_send = valid_assertion(&paired_key, "send", raw);
    let tampered = raw.replace(SUBJECT, "Text not shown in this review");
    assert_ne!(tampered, raw);
    let mut replay = valid_assertion(&paired_key, "send", review_text(&other_result));
    replay["nonce"] = json!(current_nonce);
    let mut swapped = valid_assertion(&paired_key, "decline", raw);
    swapped["decision"] = json!("send");
    let mut padded_signature = owner_send.clone();
    padded_signature["signature"] =
        json!(format!("{}=", owner_send["signature"].as_str().unwrap()));
    let mut foreign_key = owner_send.clone();
    foreign_key["pairedKey"] = json!(attacker_key.public_key().as_ref());
    let mut invalid_signature = owner_send.clone();
    invalid_signature["signature"] = json!(URL_SAFE_NO_PAD.encode([0; 64]));
    let with_duplicate_decision =
        format!(r#"{{"decision":"send",{}"#, &owner_send.to_string()[1..]);
    let mut oversized = to_bytes(&owner_send);
    oversized.resize(8193, b' ');
    let old_signer = EcdsaKeyPair::from_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        key_bytes.as_ref(),
        &rng,
    )
    .unwrap();
    let raw_signed_bytes = format!("ponsonby/chat-send/v1\nsend\n{raw}");
    let old_signature = old_signer
        .sign(&SystemRandom::new(), raw_signed_bytes.as_bytes())
        .unwrap();
    let attacks = [
        (
            "no holder assertion",
            to_bytes(&json!({"nonce":current_nonce, "decision":"send"})),
        ),
        ("invented signature", to_bytes(&invalid_signature)),
        (
            "legacy approval shape",
            to_bytes(
                &json!({"nonce":current_nonce, "decision":"send", "signature":hex(old_signature.as_ref())}),
            ),
        ),
        (
            "unpaired signing key",
            signed_decision(&attacker_key, "send", raw),
        ),
        (
            "changed message signed by attacker",
            signed_decision(&attacker_key, "send", &tampered),
        ),
        (
            "positional array",
            to_bytes(&json!([current_nonce, "send", owner_send])),
        ),
        ("different review with current nonce", to_bytes(&replay)),
        (
            "changed signed message",
            signed_decision(&paired_key, "send", &tampered),
        ),
        ("swapped decline to send", to_bytes(&swapped)),
        ("noncanonical signature", to_bytes(&padded_signature)),
        (
            "unrecognized decision",
            signed_decision(&paired_key, "approve", raw),
        ),
        ("caller-supplied key", to_bytes(&foreign_key)),
        (
            "duplicate decision field",
            with_duplicate_decision.into_bytes(),
        ),
        ("oversized input", oversized),
        ("malformed input", vec![0xff]),
    ];
    let saved = snapshot.saved();
    let eligible = access(&snapshot, &paired_key);
    let listener = idle_listener();
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    for (case, attack) in attacks {
        assert!(
            timeout(
                WATCHDOG,
                card.decide(
                    &mut ledger,
                    eligible,
                    &attack,
                    || Some(snapshot.fresh(&saved)),
                    Some((&destination, &credential))
                )
            )
            .await
            .expect("direct model call completed")
            .is_err(),
            "allowed {case}"
        );
        assert_no_connection(&listener);
        assert_state(&ledger, card.id(), ApprovalState::Pending);
    }

    let decline = signed_decision(&paired_key, "decline", raw);
    for unauthorized in [
        CardAccess {
            holder_id: OTHER_HOLDER,
            ..eligible
        },
        CardAccess {
            session_id: "fictional-other-session",
            ..eligible
        },
        CardAccess {
            connection_id: "fictional-other-connection",
            ..eligible
        },
        CardAccess {
            paired_key: attacker_key.public_key().as_ref(),
            ..eligible
        },
        CardAccess {
            paired_key: &[],
            ..eligible
        },
        CardAccess {
            enabled: false,
            ..eligible
        },
    ] {
        assert!(
            timeout(
                WATCHDOG,
                card.decide(
                    &mut ledger,
                    unauthorized,
                    &decline,
                    || {
                        let mut fresh = snapshot.fresh(&saved);
                        fresh.now = unauthorized.now;
                        Some(fresh)
                    },
                    Some((&destination, &credential))
                )
            )
            .await
            .expect("invalid holder proof completed")
            .is_err()
        );
        assert_no_connection(&listener);
        assert_state(&ledger, card.id(), ApprovalState::Pending);
    }

    for changed in [
        Passkey {
            credential_id: b"changed-credential",
            ..PASSKEY
        },
        Passkey {
            user_handle: b"changed-user-handle",
            ..PASSKEY
        },
        Passkey {
            origin: "https://alternate.example.test",
            ..PASSKEY
        },
        Passkey {
            top_origin: Some(TOP_ORIGIN),
            ..PASSKEY
        },
        Passkey {
            backup_eligible: true,
            ..PASSKEY
        },
    ] {
        let changed_access = CardAccess {
            passkey: changed,
            ..eligible
        };
        assert!(
            timeout(
                WATCHDOG,
                card.decide(
                    &mut ledger,
                    changed_access,
                    &decline,
                    || Some(snapshot.fresh(&saved)),
                    Some((&destination, &credential))
                )
            )
            .await
            .expect("changed pairing decision completed")
            .is_err()
        );
        assert_no_connection(&listener);
        assert_state(&ledger, card.id(), ApprovalState::Pending);
    }

    let declined = card
        .decide(
            &mut ledger,
            eligible,
            &decline,
            || Some(snapshot.fresh(&saved)),
            Some((&destination, &credential)),
        )
        .await
        .expect("the valid holder can still decline");
    assert_status(&declined, "declined");
    assert_mail_absent(&declined.to_string());
    assert_no_connection(&listener);
    drop(ledger);
    let mut ledger = database.reopen();
    assert_state(&ledger, card.id(), ApprovalState::Declined);
    assert!(
        card.decide(
            &mut ledger,
            eligible,
            &decline,
            || Some(snapshot.fresh(&saved)),
            None
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn a_fresh_assertion_requires_presence_verification_and_exact_webauthn_binding() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let paired_key = holder_key();
    let snapshot = Snapshot::new("chat-webauthn-binding", SUBJECT);
    let saved = snapshot.saved();
    let eligible = access(&snapshot, &paired_key);
    let (card, result) = request(&mut ledger, &snapshot, &paired_key);
    let raw = review_text(&result);
    let listener = idle_listener();
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    let verified = PRESENT | VERIFIED;

    for decision in ["send", "decline"] {
        let client = client_data(decision, raw);
        let original_client = to_bytes(&client);
        let auth_data = authenticator_data(RP_ID, verified, 0);
        let mut cases = Vec::new();
        for (case, rp, flags, counter) in [
            ("no user verification", RP_ID, PRESENT, 0),
            ("no user presence", RP_ID, VERIFIED, 0),
            ("wrong relying party", "foreign.example.test", verified, 0),
            (
                "backup state without eligibility",
                RP_ID,
                verified | BACKED_UP,
                0,
            ),
            (
                "mismatched backup eligibility",
                RP_ID,
                verified | BACKUP_ELIGIBLE,
                0,
            ),
            ("unexpected attestation flag", RP_ID, verified | 0x40, 0),
            ("unexpected extensions flag", RP_ID, verified | 0x80, 0),
            ("reserved flag", RP_ID, verified | 0x02, 0),
            ("nonzero counter", RP_ID, verified, 1),
        ] {
            cases.push((
                case,
                assertion(
                    &paired_key,
                    decision,
                    raw,
                    &original_client,
                    &authenticator_data(rp, flags, counter),
                ),
            ));
        }
        let mut extra_auth_bytes = auth_data.clone();
        extra_auth_bytes.push(0);
        cases.push((
            "extra authenticator bytes",
            assertion(
                &paired_key,
                decision,
                raw,
                &original_client,
                &extra_auth_bytes,
            ),
        ));
        for (case, field, value) in [
            ("wrong ceremony", "type", json!("webauthn.create")),
            (
                "wrong challenge",
                "challenge",
                json!(URL_SAFE_NO_PAD.encode([0x31; 32])),
            ),
            (
                "wrong app origin",
                "origin",
                json!("https://foreign.example.test"),
            ),
            ("unexpected embedding", "crossOrigin", json!(true)),
            ("unexpected top origin", "topOrigin", json!(TOP_ORIGIN)),
            ("present null top origin", "topOrigin", Value::Null),
        ] {
            let mut wrong_client = client.clone();
            wrong_client[field] = value;
            cases.push((
                case,
                assertion(
                    &paired_key,
                    decision,
                    raw,
                    &to_bytes(&wrong_client),
                    &auth_data,
                ),
            ));
        }
        let mut too_large = original_client.clone();
        too_large.resize(2049, b' ');
        cases.push((
            "oversized client data",
            assertion(&paired_key, decision, raw, &too_large, &auth_data),
        ));
        let duplicate_client = format!(
            r#"{{"origin":"https://foreign.example.test",{}"#,
            &client.to_string()[1..]
        );
        cases.push((
            "duplicate client origin",
            assertion(
                &paired_key,
                decision,
                raw,
                duplicate_client.as_bytes(),
                &auth_data,
            ),
        ));
        for (case, field, value) in [
            (
                "different credential",
                "credentialId",
                json!(URL_SAFE_NO_PAD.encode(b"different-credential")),
            ),
            (
                "different user handle",
                "userHandle",
                json!(URL_SAFE_NO_PAD.encode(b"different-user")),
            ),
            (
                "noncanonical credential",
                "credentialId",
                json!(format!("{}=", URL_SAFE_NO_PAD.encode(CREDENTIAL_ID))),
            ),
        ] {
            let mut wrong_assertion =
                assertion(&paired_key, decision, raw, &original_client, &auth_data);
            wrong_assertion[field] = value;
            cases.push((case, wrong_assertion));
        }
        for (case, rejected) in cases {
            assert!(
                timeout(
                    WATCHDOG,
                    card.decide(
                        &mut ledger,
                        eligible,
                        &to_bytes(&rejected),
                        || Some(snapshot.fresh(&saved)),
                        Some((&destination, &credential))
                    )
                )
                .await
                .expect("WebAuthn negative completed")
                .is_err(),
                "{decision} allowed {case}"
            );
            assert_no_connection(&listener);
            assert_state(&ledger, card.id(), ApprovalState::Pending);
        }
    }

    let mut extra_client_field = client_data("decline", raw);
    extra_client_field["crossOrigin"] = json!(false);
    extra_client_field["futureClientMember"] = json!({"example": true});
    let mut declined = assertion(
        &paired_key,
        "decline",
        raw,
        &to_bytes(&extra_client_field),
        &authenticator_data(RP_ID, verified, 0),
    );
    declined.as_object_mut().unwrap().remove("userHandle");
    let result = card
        .decide(
            &mut ledger,
            eligible,
            &to_bytes(&declined),
            || Some(snapshot.fresh(&saved)),
            Some((&destination, &credential)),
        )
        .await
        .expect("valid same-origin proof may omit userHandle and include unknown client data");
    assert_status(&result, "declined");
    assert_no_connection(&listener);
    assert_state(&ledger, card.id(), ApprovalState::Declined);
}

#[tokio::test]
async fn an_embedded_passkey_assertion_requires_the_exact_trusted_top_origin() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let paired_key = holder_key();
    let snapshot = Snapshot::new("chat-cross-origin-binding", SUBJECT);
    let saved = snapshot.saved();
    let eligible = CardAccess {
        passkey: Passkey {
            top_origin: Some(TOP_ORIGIN),
            backup_eligible: true,
            ..PASSKEY
        },
        ..access(&snapshot, &paired_key)
    };
    let (card, result) =
        ChatReview::request(&mut ledger, eligible, &request_arguments(&snapshot), || {
            Some(snapshot.fresh(&saved))
        })
        .expect("request with trusted cross-origin embedding");
    let raw = review_text(&result);
    let auth_data = authenticator_data(RP_ID, PRESENT | VERIFIED | BACKUP_ELIGIBLE | BACKED_UP, 0);
    let mut client = client_data("decline", raw);
    client["crossOrigin"] = json!(true);
    let mut different_top = client.clone();
    different_top["topOrigin"] = json!("https://different-top.example.test");
    let mut wrong_cross_origin = client.clone();
    wrong_cross_origin["crossOrigin"] = json!(false);
    wrong_cross_origin["topOrigin"] = json!(TOP_ORIGIN);
    let listener = idle_listener();
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    for rejected_client in [&client, &different_top, &wrong_cross_origin] {
        let rejected = assertion(
            &paired_key,
            "decline",
            raw,
            &to_bytes(rejected_client),
            &auth_data,
        );
        assert!(
            timeout(
                WATCHDOG,
                card.decide(
                    &mut ledger,
                    eligible,
                    &to_bytes(&rejected),
                    || Some(snapshot.fresh(&saved)),
                    Some((&destination, &credential))
                )
            )
            .await
            .expect("embedded negative completed")
            .is_err()
        );
        assert_no_connection(&listener);
        assert_state(&ledger, card.id(), ApprovalState::Pending);
    }
    client["topOrigin"] = json!(TOP_ORIGIN);
    let mut declined = assertion(&paired_key, "decline", raw, &to_bytes(&client), &auth_data);
    declined["userHandle"] = Value::Null;
    let result = card
        .decide(
            &mut ledger,
            eligible,
            &to_bytes(&declined),
            || Some(snapshot.fresh(&saved)),
            Some((&destination, &credential)),
        )
        .await
        .expect("trusted cross-origin binding may pass a null user handle");
    assert_status(&result, "declined");
    assert_no_connection(&listener);
    assert_state(&ledger, card.id(), ApprovalState::Declined);
}

#[tokio::test]
async fn a_signed_decision_at_the_exclusive_deadline_cannot_submit() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let paired_key = holder_key();
    let snapshot = Snapshot::new("chat-expired", SUBJECT);
    let saved = snapshot.saved();
    let (card, result) = request(&mut ledger, &snapshot, &paired_key);
    let send = signed_decision(&paired_key, "send", review_text(&result));
    let expired = CardAccess {
        now: NOW + 300,
        ..access(&snapshot, &paired_key)
    };
    let listener = idle_listener();
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    assert!(
        timeout(
            WATCHDOG,
            card.decide(
                &mut ledger,
                expired,
                &send,
                || {
                    let mut fresh = snapshot.fresh(&saved);
                    fresh.now = expired.now;
                    Some(fresh)
                },
                Some((&destination, &credential))
            )
        )
        .await
        .expect("expired holder proof completed")
        .is_err()
    );
    assert_no_connection(&listener);
}

#[tokio::test]
async fn the_live_claim_refuses_an_edited_draft_changed_grant_or_withdrawn_approval() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let paired_key = holder_key();
    let listener = idle_listener();
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    for case in ["edited-draft", "changed-grant", "withdrawn"] {
        let snapshot = Snapshot::new(case, SUBJECT);
        let saved = snapshot.saved();
        let edited = Snapshot::new(case, "Revised subject requires a new review");
        let edited_saved = edited.saved();
        let (card, result) = request(&mut ledger, &snapshot, &paired_key);
        let send = signed_decision(&paired_key, "send", review_text(&result));
        let eligible = access(&snapshot, &paired_key);
        if case == "withdrawn" {
            ledger
                .cancel(card.id(), HOLDER, NOW, Cancellation::Withdraw)
                .unwrap();
        }
        assert!(
            timeout(
                WATCHDOG,
                card.decide(
                    &mut ledger,
                    eligible,
                    &send,
                    || {
                        if case == "edited-draft" {
                            return Some(edited.fresh(&edited_saved));
                        }
                        let mut fresh = snapshot.fresh(&saved);
                        if case == "changed-grant" {
                            fresh.grant_revision =
                                "d5710d6ad5710d6ad5710d6ad5710d6ad5710d6ad5710d6ad5710d6ad5710d6a";
                        }
                        Some(fresh)
                    },
                    Some((&destination, &credential))
                )
            )
            .await
            .expect("stale authenticated submit completed")
            .is_err(),
            "allowed {case}"
        );
        assert_no_connection(&listener);
        let expected = if case == "withdrawn" {
            ApprovalState::Withdrawn
        } else {
            ApprovalState::Invalidated
        };
        assert_state(&ledger, card.id(), expected);
        assert!(
            timeout(
                WATCHDOG,
                card.decide(
                    &mut ledger,
                    eligible,
                    &send,
                    || Some(snapshot.fresh(&saved)),
                    Some((&destination, &credential))
                )
            )
            .await
            .expect("replay completed")
            .is_err()
        );
        assert_no_connection(&listener);
    }
}

#[tokio::test]
async fn signed_decline_rechecks_live_authority_and_the_exact_draft_before_closing() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let paired_key = holder_key();
    let snapshot = Snapshot::new("chat-decline-live-proof", SUBJECT);
    let saved = snapshot.saved();
    let revised = Snapshot::new("chat-decline-live-proof", "Changed draft subject");
    let revised_saved = revised.saved();
    assert_eq!(snapshot.reference.request_id, revised.reference.request_id);
    assert_ne!(snapshot.reference.revision, revised.reference.revision);
    let (card, result) = request(&mut ledger, &snapshot, &paired_key);
    let decline = signed_decision(&paired_key, "decline", review_text(&result));
    let eligible = access(&snapshot, &paired_key);
    let listener = idle_listener();
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();

    let mut renewed = snapshot.fresh(&saved);
    renewed.grant_revision = "d5710d6ad5710d6ad5710d6ad5710d6ad5710d6ad5710d6ad5710d6ad5710d6a";
    let mut other_holder_scope = Snapshot::new("chat-decline-live-proof", SUBJECT).scope;
    other_holder_scope.owner_id = OTHER_HOLDER.to_owned();
    let mut switched_holder = snapshot.fresh(&saved);
    switched_holder.scope = &other_holder_scope;
    let mut switched_session = snapshot.fresh(&saved);
    switched_session.session_id = "fictional-other-session";
    let mut expired = snapshot.fresh(&saved);
    expired.now = NOW + 300;

    for (case, fresh) in [
        ("missing live proof", None),
        ("renewed grant after withdrawal", Some(renewed)),
        ("different live holder", Some(switched_holder)),
        ("different live session", Some(switched_session)),
        ("live timestamp at expiry", Some(expired)),
        ("edited live draft", Some(revised.fresh(&revised_saved))),
    ] {
        let checked_live = Cell::new(false);
        let outcome = timeout(
            WATCHDOG,
            card.decide(
                &mut ledger,
                eligible,
                &decline,
                || {
                    checked_live.set(true);
                    fresh
                },
                Some((&destination, &credential)),
            ),
        )
        .await
        .expect("signed decline with mismatched evidence completed");
        assert!(
            checked_live.get(),
            "decline skipped the live evidence for {case}"
        );
        assert!(outcome.is_err(), "decline accepted {case}");
        assert_state(&ledger, card.id(), ApprovalState::Pending);
        assert_no_connection(&listener);
    }

    drop(ledger);
    let mut ledger = database.reopen();
    assert_state(&ledger, card.id(), ApprovalState::Pending);
    let checked_live = Cell::new(false);
    let declined = timeout(
        WATCHDOG,
        card.decide(
            &mut ledger,
            eligible,
            &decline,
            || {
                checked_live.set(true);
                Some(snapshot.fresh(&saved))
            },
            Some((&destination, &credential)),
        ),
    )
    .await
    .expect("valid signed decline completed")
    .expect("matching live evidence authorizes decline");
    assert!(checked_live.get());
    assert_status(&declined, "declined");
    assert_no_connection(&listener);
    drop(ledger);
    assert_state(&database.reopen(), card.id(), ApprovalState::Declined);
}

#[tokio::test]
async fn signed_send_submits_only_the_saved_envelope_and_bytes_and_reports_smtp_outcomes() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let paired_key = holder_key();
    let cases: [(&str, Option<&[u8]>, ApprovalState); 3] = [
        (
            "accepted",
            Some(b"250 accepted for queuing\r\n"),
            ApprovalState::Accepted,
        ),
        (
            "rejected",
            Some(b"554 fictional peer-only diagnostic\r\n"),
            ApprovalState::Rejected,
        ),
        ("unknown", None, ApprovalState::OutcomeUnknown),
    ];
    for (status, terminal_reply, state) in cases {
        let snapshot = Snapshot::new(&format!("chat-{status}"), SUBJECT).reply();
        let saved = snapshot.saved();
        let (card, result) = request(&mut ledger, &snapshot, &paired_key);
        let review = review_text(&result);
        let send = signed_decision(&paired_key, "send", review);
        let eligible = CardAccess {
            now: NOW + 299,
            ..access(&snapshot, &paired_key)
        };
        let mut steps = through_data(&snapshot, MAIL_FROM_ACCEPTED);
        if let Some(reply) = terminal_reply {
            steps.extend([
                peer::Step::Reply(reply),
                peer::Step::CloseWithin(Duration::from_secs(2)),
            ]);
        }
        let (port, capture) = peer::start(steps).await;
        let destination = endpoint(port, SMTP_BUDGET);
        let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
        let result = timeout(
            WATCHDOG,
            card.decide(
                &mut ledger,
                eligible,
                &send,
                || {
                    let mut fresh = snapshot.fresh(&saved);
                    fresh.now = eligible.now;
                    Some(fresh)
                },
                Some((&destination, &credential)),
            ),
        )
        .await
        .expect("SMTP exchange completed")
        .expect("valid holder decision reached an SMTP outcome");
        peer::finish(capture).await;
        assert_status(&result, status);
        let output = result.to_string();
        assert_mail_absent(&output);
        assert_private_values_absent(&output, &snapshot, &nonce(review));
        assert!(!output.contains(card.id().as_str()));
        assert!(!output.contains("fictional peer-only diagnostic"));
        drop(ledger);
        ledger = database.reopen();
        assert_state(&ledger, card.id(), state);

        let listener = idle_listener();
        let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
        assert!(
            timeout(
                WATCHDOG,
                card.decide(
                    &mut ledger,
                    eligible,
                    &send,
                    || {
                        let mut fresh = snapshot.fresh(&saved);
                        fresh.now = eligible.now;
                        Some(fresh)
                    },
                    Some((&destination, &credential))
                )
            )
            .await
            .expect("signed replay completed")
            .is_err()
        );
        assert_no_connection(&listener);
    }
}

#[tokio::test]
async fn browser_cannot_submit_the_same_pending_approval_while_chat_awaits_smtp() {
    let database = TemporaryDirectory::new();
    let mut chat_ledger = database.ledger();
    let mut browser_ledger = database.reopen();
    let paired_key = holder_key();
    let snapshot = Snapshot::new("chat-browser-claim", SUBJECT);
    let saved = snapshot.saved();
    let (card, result) = request(&mut chat_ledger, &snapshot, &paired_key);
    let send = signed_decision(&paired_key, "send", review_text(&result));
    let login = || ReviewLogin {
        holder_id: HOLDER,
        browser_secret: &[0x8f; 32],
        origin: "https://chat-fallback.example.invalid",
        now: NOW,
    };
    let (browser, preview) = SendReview::open(&browser_ledger, card.id(), login(), || {
        Some(snapshot.fresh(&saved))
    })
    .expect("open the same pending approval in the browser");
    let proof = browser_proof(preview.body());
    let confirm = Request::post("/send-review")
        .header("Host", "chat-fallback.example.invalid")
        .header("Origin", "https://chat-fallback.example.invalid")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(format!("proof={proof}&decision=send&confirm=yes").into_bytes())
        .unwrap();
    let (received_data, wait_for_data) = oneshot::channel();
    let mut steps = through_data(&snapshot, MAIL_FROM_ACCEPTED);
    steps.extend([
        peer::Step::Signal(received_data),
        peer::Step::CloseWithin(Duration::from_secs(2)),
    ]);
    let (port, capture) = peer::start(steps).await;
    let chat_destination = endpoint(port, SMTP_BUDGET);
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    let listener = idle_listener();
    let browser_destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    {
        let submission = card.decide(
            &mut chat_ledger,
            access(&snapshot, &paired_key),
            &send,
            || Some(snapshot.fresh(&saved)),
            Some((&chat_destination, &credential)),
        );
        tokio::pin!(submission);
        tokio::select! {
            result = &mut submission => panic!("chat settled before the SMTP peer received DATA: {:?}", result.err()),
            ready = timeout(WATCHDOG, wait_for_data) => ready.expect("SMTP peer reached DATA").expect("peer signaled receipt"),
        }
        assert!(
            timeout(
                WATCHDOG,
                browser.decide(
                    &mut browser_ledger,
                    login(),
                    &confirm,
                    || Some(snapshot.fresh(&saved)),
                    Some((&browser_destination, &credential))
                )
            )
            .await
            .expect("overlapping browser decision completed")
            .is_err()
        );
        assert_no_connection(&listener);
        // Keep the simulated server's reply unavailable and abandon the first submit after DATA.
    }
    peer::finish(capture).await;
    drop(chat_ledger);
    drop(browser_ledger);
    let ledger = database.reopen();
    assert_state(&ledger, card.id(), ApprovalState::OutcomeUnknown);
}

fn browser_proof(html: &str) -> &str {
    html.split('<')
        .filter_map(|part| part.split_once('>').map(|(tag, _)| tag))
        .find_map(|tag| {
            let mut fields = tag.split_ascii_whitespace();
            if fields.next()? != "input" {
                return None;
            }
            let mut name = None;
            let mut value = None;
            for field in fields {
                if let Some((attribute, text)) = field.split_once('=') {
                    let text = text.trim_end_matches('/').trim_matches(['\'', '"']);
                    match attribute {
                        "name" => name = Some(text),
                        "value" => value = Some(text),
                        _ => (),
                    }
                }
            }
            (name == Some("proof")).then_some(value).flatten()
        })
        .expect("browser displays its own confirmation proof")
}
