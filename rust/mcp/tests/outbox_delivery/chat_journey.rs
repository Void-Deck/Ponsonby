// SPDX-License-Identifier: AGPL-3.0-only

use super::{
    BCC, CC, HOLDER, MAIL_FROM_ACCEPTED, NOW, PARENT_MESSAGE_ID, SECRET, SENDER, SMTP_BUDGET,
    Snapshot, TO, TemporaryDirectory, WATCHDOG, assert_no_connection, assert_state, endpoint,
    idle_listener, peer, sent, through_data, without_blind_header,
};
use ponsonby_mcp::outbox::approval::chat::{CardAccess, ChatReview, Passkey, resource};
use ponsonby_mcp::outbox::approval::{ApprovalState, SmtpCredential};
use ponsonby_mcp::outbox::{Draft, encode, revision};
use serde_json::{Value, json};
use std::fs;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::time::{sleep, timeout};

#[tokio::test]
#[ignore = "requires the local browser host and two manual trusted clicks"]
async fn sandboxed_card_requires_a_verified_passkey() {
    let state_path = PathBuf::from(std::env::var_os("PONSONBY_CHAT_JOURNEY_DIR").unwrap());
    let state = fs::symlink_metadata(&state_path).expect("local fixture state directory");
    assert!(state.is_dir() && state.permissions().mode() & 0o077 == 0);
    let pair = wait_for_json(&state_path, "pair.json", Duration::from_secs(180)).await;
    let device = pair["device"].as_str().expect("fictional paired device");
    let paired_key = public_key(device);
    let expected_decision = pair["decision"]
        .as_str()
        .expect("choose send or decline in the host");
    assert!(matches!(expected_decision, "send" | "decline"));
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let message_case = pair["message"].as_str().expect("fixture message variant");
    let sent_copy = pair["sentCopy"]
        .as_bool()
        .expect("Sent copy fixture choice");
    let (snapshot, mut expected_mail) = fixture_mail(message_case);
    let imap_listener = idle_listener();
    let imap_account = sent::account(imap_listener.local_addr().unwrap());
    let sent_folder = sent::sent_scope(&snapshot);
    let sent_authority = sent::Authority::active();
    let saved = snapshot.saved();
    let saved = if sent_copy {
        expected_mail["sentFolder"] = json!(sent_folder.folder);
        saved
            .with_sent_copy(sent::copy(&sent_folder, &imap_account, &sent_authority))
            .expect("fictional private Sent grant")
    } else {
        saved
    };
    let access = CardAccess {
        holder_id: HOLDER,
        connection_id: &snapshot.scope.connection_id,
        session_id: "fictional-smtp-session",
        paired_key: &paired_key,
        passkey: Passkey {
            credential_id: b"\xff\xfbfictional-journey-credential",
            user_handle: b"\xa5\xfffictional-journey-user-handle",
            origin: "https://review.example.test",
            top_origin: None,
            backup_eligible: false,
        },
        enabled: true,
        now: NOW,
    };
    let request = serde_json::to_vec(&json!({
        "reference": snapshot.reference.request_id,
        "expectedRevision": snapshot.reference.revision,
    }))
    .unwrap();
    let (review, requested) = ChatReview::request(&mut ledger, access, &request, || {
        Some(snapshot.fresh(&saved))
    })
    .expect("production adapter prepared a review");
    let review_text = requested["_meta"]["ponsonby/review"].as_str().unwrap();
    let fields: Value = serde_json::from_str(review_text).unwrap();
    assert_eq!(fields["device"], device);
    assert_eq!(fields.get("sentFolder"), expected_mail.get("sentFolder"));
    for field in ["from", "to", "cc", "bcc", "reply"] {
        assert!(
            fields[field] == expected_mail[field],
            "review changed the fixture {field}"
        );
    }
    for field in ["subject", "body"] {
        let reviewed = fields[field].as_str().expect("reviewed message field");
        let expected = expected_mail[field]
            .as_str()
            .expect("fixture message field");
        assert!(
            normalize_lines(reviewed) == expected,
            "review changed the fixture {field}"
        );
    }

    let unsigned_call = serde_json::to_vec(&json!({
        "decision": expected_decision, "nonce": fields["nonce"], "signature": "0".repeat(128),
    }))
    .unwrap();
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    let listener = idle_listener();
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    assert!(
        timeout(
            WATCHDOG,
            review.decide(
                &mut ledger,
                access,
                &unsigned_call,
                || Some(snapshot.fresh(&saved)),
                Some((&destination, &credential)),
            ),
        )
        .await
        .expect("direct model decision completed")
        .is_err()
    );
    assert_no_connection(&listener);
    assert_no_connection(&imap_listener);
    assert_state(&ledger, review.id(), ApprovalState::Pending);

    let resource = resource("ui://ponsonby/send-review-v1.html").expect("production card resource");
    let html = resource["contents"][0]["text"].as_str().unwrap();
    publish(&state_path, "card.html", html.as_bytes());
    publish(
        &state_path,
        "expected.json",
        &serde_json::to_vec(&expected_mail).unwrap(),
    );
    publish(
        &state_path,
        "review.json",
        &serde_json::to_vec(&requested).unwrap(),
    );
    let decision = wait_for_json(&state_path, "decision.json", Duration::from_secs(180)).await;
    assert_eq!(
        decision["verifiedClick"], true,
        "a synthetic click or rejected verification must not emit a decision"
    );
    let rejected = wait_for_json(&state_path, "rejection.json", WATCHDOG).await;
    assert_eq!(
        rejected,
        json!({"trustedClick": true, "verificationRejected": true})
    );
    let displayed = wait_for_json(&state_path, "display.json", WATCHDOG).await;
    assert_eq!(displayed, json!({"mailFieldsMatch": true}));
    assert_eq!(decision["arguments"]["decision"], expected_decision);
    let arguments = serde_json::to_vec(&decision["arguments"]).unwrap();

    let (status, state) = if expected_decision == "send" {
        ("accepted", ApprovalState::Accepted)
    } else {
        ("declined", ApprovalState::Declined)
    };
    assert_no_connection(&imap_listener);
    let outcome = if expected_decision == "send" {
        let imap = sent_copy
            .then(|| sent::expect_saved_copy(imap_listener.try_clone().unwrap(), &snapshot));
        let mut smtp = through_data(&snapshot, MAIL_FROM_ACCEPTED);
        smtp.extend([
            peer::Step::Reply(b"250 accepted fictional message\r\n"),
            peer::Step::CloseWithin(Duration::from_secs(2)),
        ]);
        let (port, capture) = peer::start(smtp).await;
        let destination = endpoint(port, SMTP_BUDGET);
        let outcome = timeout(
            WATCHDOG,
            review.decide(
                &mut ledger,
                access,
                &arguments,
                || Some(snapshot.fresh(&saved)),
                Some((&destination, &credential)),
            ),
        )
        .await
        .expect("verified browser decision completed")
        .expect("passkey verified the exact displayed fictional message");
        peer::finish(capture).await;
        if let Some(imap) = imap {
            imap.join()
                .expect("Sent copy peer observed the saved message");
        }
        outcome
    } else {
        let outcome = timeout(
            WATCHDOG,
            review.decide(
                &mut ledger,
                access,
                &arguments,
                || Some(snapshot.fresh(&saved)),
                Some((&destination, &credential)),
            ),
        )
        .await
        .expect("verified browser decline completed")
        .expect("passkey verified the exact displayed decline");
        assert_no_connection(&listener);
        outcome
    };
    assert_no_connection(&imap_listener);
    let text = outcome["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_ascii_lowercase();
    assert!(text.contains(status));
    assert!(!text.contains("delivered"));
    if sent_copy && expected_decision == "send" {
        assert!(
            text.split(['.', ';', '!', '?']).any(|clause| {
                let failure = clause
                    .split_whitespace()
                    .any(|word| matches!(word, "no" | "not" | "never" | "unknown" | "unconfirmed"));
                clause.contains("copy")
                    && (clause.contains("saved") || clause.contains("filed"))
                    && !failure
            }),
            "the card outcome must report the successful copy separately from SMTP acceptance"
        );
        assert!(!outcome.to_string().contains(&sent_folder.folder));
    }
    drop(ledger);
    assert_state(&database.reopen(), review.id(), state);
    publish(
        &state_path,
        "result.json",
        &serde_json::to_vec(&outcome).unwrap(),
    );
    let terminal = wait_for_json(&state_path, "terminal.json", WATCHDOG + WATCHDOG).await;
    assert_eq!(terminal, json!({"statusMatches": true}));
}

pub(super) fn fixture_mail(message_case: &str) -> (Snapshot, Value) {
    const REFERENCES: [&str; 3] = [
        "<first@example.invalid>",
        "<second@example.invalid>",
        PARENT_MESSAGE_ID,
    ];
    const BODY: &str = "Fictional review body with <literal tags> & notes.\n\nSecond line with two  spaces and a\ttab.\nBcc: literal body text.";
    let (subject, body) = match message_case {
        "standard" => ("Mail <review> & confirmation", BODY),
        "whitespace" => ("   ", BODY),
        "empty" => ("", ""),
        _ => panic!("unknown fictional message variant"),
    };
    let mut snapshot = Snapshot::new("chat-journey", "Initial fictional message");
    let draft = Draft {
        subject: subject.to_owned(),
        body: body.to_owned(),
        to: TO.map(str::to_owned).to_vec(),
        cc: vec![CC.to_owned()],
        bcc: BCC.map(str::to_owned).to_vec(),
    };
    snapshot.source =
        encode(SENDER, &snapshot.message_id, &draft).expect("encode fictional message variant");
    snapshot.wire_data = without_blind_header(&snapshot.source);
    snapshot.reference.revision = revision(&snapshot.source);
    let mut snapshot = snapshot.reply();
    let parent_reference = format!("References: {PARENT_MESSAGE_ID}\r\n");
    let thread_references = format!("References: {}\r\n", REFERENCES.join("\r\n "));
    for message in [&mut snapshot.source, &mut snapshot.wire_data] {
        let text = std::str::from_utf8(message).expect("fixture message is UTF-8");
        assert_eq!(text.matches(&parent_reference).count(), 1);
        *message = text
            .replacen(&parent_reference, &thread_references, 1)
            .into_bytes();
    }
    snapshot.reference.revision = revision(&snapshot.source);
    let expected_mail = json!({
        "from": SENDER,
        "to": TO,
        "cc": [CC],
        "bcc": BCC,
        "subject": subject,
        "body": body,
        "reply": {"mode": "reply", "inReplyTo": PARENT_MESSAGE_ID, "references": REFERENCES},
    });
    (snapshot, expected_mail)
}

fn normalize_lines(text: &str) -> String {
    text.replace("\r\n", "\n")
}

fn public_key(device: &str) -> Vec<u8> {
    assert_eq!(device.len(), 130);
    assert!(device.starts_with("04"));
    assert!(
        device
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    );
    (0..device.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&device[index..index + 2], 16).unwrap())
        .collect()
}

pub(super) fn publish(directory: &Path, filename: &str, bytes: &[u8]) {
    let destination = directory.join(filename);
    let staging = destination.with_extension("staging");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staging)
        .expect("create local output");
    file.write_all(bytes).expect("write local output");
    drop(file);
    fs::hard_link(&staging, destination).expect("publish new local output");
    fs::remove_file(&staging).expect("remove local output staging file");
}

async fn wait_for_json(directory: &Path, filename: &str, budget: Duration) -> Value {
    timeout(budget, async {
        loop {
            match fs::read(directory.join(filename)) {
                Ok(bytes) => {
                    break serde_json::from_slice(&bytes).expect("complete local fixture input");
                }
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    sleep(Duration::from_millis(100)).await
                }
                Err(error) => panic!("local fixture input {filename}: {error}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("local fixture did not receive {filename}"))
}
