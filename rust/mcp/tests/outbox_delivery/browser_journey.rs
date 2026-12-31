// SPDX-License-Identifier: AGPL-3.0-only

use super::{
    BCC, CC, HOLDER, MAIL_FROM_ACCEPTED, NOW, PARENT_MESSAGE_ID, SECRET, SENDER, SMTP_BUDGET,
    Snapshot, TO, TemporaryDirectory, WATCHDOG, assert_no_connection, assert_state, endpoint,
    idle_listener, peer, through_data, without_blind_header,
};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hyper::header::{CONTENT_TYPE, HOST, ORIGIN};
use hyper::{Request, StatusCode};
use ponsonby_mcp::http::send_review::{ReviewLogin, ReviewOutcome, SendReview};
use ponsonby_mcp::outbox::approval::chat::Passkey;
use ponsonby_mcp::outbox::approval::{ApprovalState, SmtpCredential, SubmissionOutcome};
use ponsonby_mcp::outbox::{Draft, encode};
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::time::{sleep, timeout};

const LOGIN_DOMAIN: &str = "login.example.test";
const CREDENTIAL: &[u8] = b"\xfffictional-browser-review-credential";
const USER_HANDLE: &[u8] = b"\xaf-fictional-browser-review-holder";
const BROWSER_SECRET: [u8; 32] = [0xa1; 32];
const NOTE: &str = "Fictional browser notes <show as text> & preserve spacing.\n\nTwo  spaces and a\ttab.\nBcc: literal body text.";
const WAIT: Duration = Duration::from_secs(45);

#[tokio::test]
#[ignore = "requires tests/send_review_browser.mjs and a disposable Chromium profile"]
async fn browser_passkey_journey() {
    let directory = PathBuf::from(std::env::var_os("PONSONBY_BROWSER_JOURNEY_DIR").unwrap());
    let metadata = fs::symlink_metadata(&directory).expect("private journey directory");
    assert!(metadata.is_dir() && metadata.permissions().mode() & 0o077 == 0);

    let pairing = await_json(&directory, "pair.json").await;
    let port = u16::try_from(pairing["port"].as_u64().unwrap()).unwrap();
    assert!(port > 1024);
    let authority = format!("{LOGIN_DOMAIN}:{port}");
    let origin = format!("https://{authority}");
    let paired_key = URL_SAFE_NO_PAD
        .decode(pairing["key"].as_str().unwrap())
        .expect("valid local paired key encoding");
    assert_eq!(paired_key.len(), 65);
    assert_eq!(paired_key[0], 4);
    let login = || ReviewLogin {
        holder_id: HOLDER,
        browser_secret: &BROWSER_SECRET,
        origin: &origin,
        paired_key: &paired_key,
        passkey: Passkey {
            credential_id: CREDENTIAL,
            user_handle: USER_HANDLE,
            origin: &origin,
            top_origin: None,
            backup_eligible: false,
        },
        now: NOW,
    };

    for (decision, subject, expected_outcome, expected_state) in [
        (
            "send",
            "Browser review <example> & notes",
            ReviewOutcome::Submitted(SubmissionOutcome::Accepted),
            ApprovalState::Accepted,
        ),
        (
            "decline",
            "",
            ReviewOutcome::Declined,
            ApprovalState::Declined,
        ),
    ] {
        let mut snapshot = Snapshot::new(decision, subject);
        let draft = Draft {
            subject: subject.to_owned(),
            body: NOTE.to_owned(),
            to: TO.map(str::to_owned).to_vec(),
            cc: vec![CC.to_owned()],
            bcc: BCC.map(str::to_owned).to_vec(),
        };
        snapshot.source = encode(SENDER, &snapshot.message_id, &draft).unwrap();
        snapshot.wire_data = without_blind_header(&snapshot.source);
        let snapshot = snapshot.reply();
        let saved = snapshot.saved();
        let database = TemporaryDirectory::new();
        let mut ledger = database.ledger();
        let id = snapshot.request(&mut ledger).unwrap();
        let (review, response) =
            SendReview::open(&ledger, &id, login(), || Some(snapshot.fresh(&saved)))
                .expect("production component renders the pending fictional draft");
        assert_eq!(response.status(), StatusCode::OK);
        assert_state(&ledger, &id, ApprovalState::Pending);

        let headers: Vec<_> = response
            .headers()
            .iter()
            .map(|(name, value)| (name.as_str(), value.to_str().unwrap()))
            .collect();
        let addresses = [vec![SENDER], TO.to_vec(), vec![CC], BCC.to_vec()].concat();
        publish_json(
            &directory,
            &format!("{decision}-page.json"),
            &json!({
                "headers": headers,
                "html": response.body(),
                "expected": {
                    "credential": URL_SAFE_NO_PAD.encode(CREDENTIAL),
                    "userHandle": URL_SAFE_NO_PAD.encode(USER_HANDLE),
                    "subject": subject,
                    "body": NOTE,
                    "addresses": addresses,
                    "parent": PARENT_MESSAGE_ID,
                }
            }),
        );
        let browser_post = await_json(&directory, &format!("{decision}-post.json")).await;
        assert_eq!(browser_post["method"], "POST");
        assert_eq!(browser_post["path"], "/send-review");
        let body = STANDARD
            .decode(browser_post["body"].as_str().unwrap())
            .expect("unchanged browser form bytes transported in base64");
        assert!(!body.is_empty() && body.len() <= 8192);
        let headers: Vec<(String, String)> =
            serde_json::from_value(browser_post["headers"].clone()).unwrap();
        let mut request = Request::builder().method("POST").uri("/send-review");
        for (name, value) in headers {
            request = request.header(name.as_str(), value.as_str());
        }
        let request = request.body(body).unwrap();
        assert_eq!(request.headers()[HOST], authority.as_str());
        assert_eq!(request.headers()[ORIGIN], origin.as_str());
        assert_eq!(
            request.headers()[CONTENT_TYPE],
            "application/x-www-form-urlencoded"
        );

        let declined_listener = idle_listener();
        let (port, smtp_peer) = if decision == "send" {
            let mut steps = through_data(&snapshot, MAIL_FROM_ACCEPTED);
            steps.extend([
                peer::Step::Reply(b"250 accepted fictional message\r\n"),
                peer::Step::CloseWithin(Duration::from_secs(2)),
            ]);
            let (port, peer) = peer::start(steps).await;
            (port, Some(peer))
        } else {
            (declined_listener.local_addr().unwrap().port(), None)
        };
        let destination = endpoint(port, SMTP_BUDGET);
        let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
        let outcome = timeout(
            WATCHDOG,
            review.decide(
                &mut ledger,
                login(),
                &request,
                || Some(snapshot.fresh(&saved)),
                Some((&destination, &credential)),
            ),
        )
        .await
        .expect("browser decision completed");
        assert_eq!(outcome, Ok(expected_outcome));

        if let Some(smtp_peer) = smtp_peer {
            peer::finish(smtp_peer).await;
        }
        assert_no_connection(&declined_listener);
        drop(ledger);
        assert_state(&database.reopen(), &id, expected_state);
        publish_json(
            &directory,
            &format!("{decision}-result.json"),
            &json!({"decision": decision}),
        );
    }
}

fn publish_json(directory: &Path, name: &str, value: &Value) {
    let staging = directory.join(format!(".{name}"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staging)
        .expect("create private fixture output");
    file.write_all(&serde_json::to_vec(value).unwrap()).unwrap();
    drop(file);
    fs::rename(staging, directory.join(name)).expect("publish complete fixture output");
}

async fn await_json(directory: &Path, name: &str) -> Value {
    timeout(WAIT, async {
        loop {
            match fs::read(directory.join(name)) {
                Ok(bytes) => {
                    return serde_json::from_slice(&bytes).expect("complete fixture input");
                }
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    sleep(Duration::from_millis(40)).await;
                }
                Err(error) => panic!("read local fixture input {name}: {error}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("local browser did not produce {name}"))
}
