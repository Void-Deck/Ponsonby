// SPDX-License-Identifier: AGPL-3.0-only
#![cfg(unix)]

#[path = "outbox_delivery/browser_journey.rs"]
mod browser_journey;
#[path = "outbox_delivery/chat.rs"]
mod chat;
#[path = "outbox_delivery/chat_journey.rs"]
mod chat_journey;
#[path = "outbox_delivery/entry.rs"]
mod entry;
#[path = "outbox_delivery/greeting_probe.rs"]
mod greeting_probe;
#[path = "imap/tls.rs"]
mod imap_tls;
#[path = "outbox_delivery/mailcow_link.rs"]
mod mailcow_link;
#[path = "outbox_delivery/peer.rs"]
mod peer;
#[path = "outbox_delivery/review.rs"]
mod review;
#[path = "outbox_delivery/sent.rs"]
mod sent;

#[path = "outbox_delivery/recovery.rs"]
mod recovery;
#[path = "support/approval_recovery.rs"]
mod recovery_fixture;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ponsonby_mcp::outbox::approval::{
    ApprovalError, ApprovalId, ApprovalLedger, ApprovalState, Cancellation, FreshDraft,
    ReviewStamp, SavedDraft, SmtpAccess, SmtpCredential, SmtpEndpoint, SubmissionOutcome,
};
use ponsonby_mcp::outbox::{
    Draft, Reference, Scope, encode, marker_key, message_id, operation_id, revision,
};
use rusqlite::Connection;
use rustls::RootCertStore;
use std::fs;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, TcpListener as StdListener};
use std::num::NonZeroU32;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use peer::{HOST, Step, WATCHDOG};

const LEDGER_KEY: [u8; 32] = [0x25; 32];
const DRAFT_KEY: [u8; 32] = [0x48; 32];
const HOLDER: &str = "fictional-smtp-holder";
const OTHER_HOLDER: &str = "fictional-other-holder";
const ENROLLMENT: &str = "5678abcd5678abcd5678abcd5678abcd";
const GRANT: &str = "ab1379d0ab1379d0ab1379d0ab1379d0ab1379d0ab1379d0ab1379d0ab1379d0";
const NOW: i64 = 1_900_000_004;
const EXPIRES: i64 = NOW + 60;
const SENDER: &str = "sender@smtp-fixture.example";
const TO: [&str; 2] = ["first@smtp-fixture.example", "second@smtp-fixture.example"];
const CC: &str = "copy@smtp-fixture.example";
const BCC: [&str; 2] = [
    "blind-copy-one-with-a-long-local-part@smtp-fixture.example",
    "blind-copy-two-with-a-long-local-part@smtp-fixture.example",
];
const SECRET: &str = "fictional-delivery-secret";
const SMTP_BUDGET: Duration = Duration::from_secs(3);
const PARENT_MESSAGE_ID: &str = "<parent@example.invalid>";
const MAIL_FROM_ACCEPTED: &[u8] = b"250 sender OK\r\n";
const REPLY_BYTE_LIMIT: usize = 8192;

struct TemporaryDirectory(PathBuf);

impl TemporaryDirectory {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "ponsonby-smtp-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("create SMTP fixture directory: {error}"),
            }
        }
    }

    fn ledger(&self) -> ApprovalLedger {
        ApprovalLedger::initialize(self.connection(), &LEDGER_KEY).unwrap()
    }

    fn reopen(&self) -> ApprovalLedger {
        ApprovalLedger::open(self.connection(), &LEDGER_KEY).unwrap()
    }

    fn connection(&self) -> Connection {
        Connection::open(self.0.join("approvals.sqlite")).unwrap()
    }
}

impl Drop for TemporaryDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Snapshot {
    scope: Scope,
    reference: Reference,
    message_id: String,
    source: Vec<u8>,
    wire_data: Vec<u8>,
}

impl Snapshot {
    fn new(request_key: &str, subject: &str) -> Self {
        let scope = Scope {
            owner_id: HOLDER.to_owned(),
            connection_id: "fictional-smtp-connection".to_owned(),
            mailbox_id: "fictional-smtp-mailbox".to_owned(),
            folder: "Private-SMTP-Drafts".to_owned(),
            uid_validity: NonZeroU32::new(31).unwrap(),
        };
        let request_id = operation_id(&DRAFT_KEY, ENROLLMENT, request_key).unwrap();
        let message_id = message_id(&marker_key(&DRAFT_KEY), &scope, &request_id).unwrap();
        let draft = Draft {
            subject: subject.to_owned(),
            body: "Fictional SMTP fixture body.\nBcc: literal body text.".to_owned(),
            to: TO.map(str::to_owned).to_vec(),
            cc: vec![CC.to_owned()],
            bcc: BCC.map(str::to_owned).to_vec(),
        };
        let source = encode(SENDER, &message_id, &draft).unwrap();
        let wire_data = without_blind_header(&source);
        let reference = Reference {
            request_id,
            uid: NonZeroU32::new(82).unwrap(),
            revision: revision(&source),
        };
        Self {
            scope,
            reference,
            message_id,
            source,
            wire_data,
        }
    }

    fn reply(mut self) -> Self {
        const REPLY_MARKER: &str = concat!(
            "X-Ponsonby-Reply: reply ",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n",
        );
        let thread_headers =
            format!("In-Reply-To: {PARENT_MESSAGE_ID}\r\nReferences: {PARENT_MESSAGE_ID}\r\n");
        insert_before_subject(&mut self.source, &format!("{thread_headers}{REPLY_MARKER}"));
        insert_before_subject(&mut self.wire_data, &thread_headers);
        self.reference.revision = revision(&self.source);
        self
    }

    fn saved(&self) -> SavedDraft<'_> {
        SavedDraft::new(
            &self.reference.request_id,
            &self.reference,
            SENDER,
            &self.message_id,
            &self.source,
        )
        .expect("admit the synthetic persisted draft snapshot")
    }

    fn fresh<'a>(&'a self, saved: &'a SavedDraft<'a>) -> FreshDraft<'a> {
        FreshDraft {
            scope: &self.scope,
            session_id: "fictional-smtp-session",
            enrollment_id: ENROLLMENT,
            grant_revision: GRANT,
            saved,
            now: NOW,
        }
    }

    fn request(&self, ledger: &mut ApprovalLedger) -> Result<ApprovalId, ApprovalError> {
        let saved = self.saved();
        ledger.request(&self.reference.revision, EXPIRES, || {
            Some(self.fresh(&saved))
        })
    }

    fn review(&self, ledger: &ApprovalLedger, id: &ApprovalId) -> ReviewStamp {
        let saved = self.saved();
        ledger
            .review(id, HOLDER, || Some(self.fresh(&saved)))
            .unwrap()
    }

    async fn submit(
        &self,
        ledger: &mut ApprovalLedger,
        id: &ApprovalId,
        review: &ReviewStamp,
        endpoint: &SmtpEndpoint,
    ) -> Result<SubmissionOutcome, ApprovalError> {
        let saved = self.saved();
        let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
        timeout(
            WATCHDOG,
            ledger.submit_approved(
                id,
                HOLDER,
                review,
                || Some(self.fresh(&saved)),
                endpoint,
                &credential,
            ),
        )
        .await
        .expect("submission completed before fixture watchdog")
    }
}

fn without_blind_header(source: &[u8]) -> Vec<u8> {
    let rendered = std::str::from_utf8(source).unwrap();
    let (header_block, _) = rendered
        .split_once("\r\n\r\n")
        .expect("saved draft has CRLF header framing");
    let start = header_block.find("\r\nBcc:").expect("canonical Bcc field") + 2;
    let bcc_and_following = &rendered[start..];
    let end = bcc_and_following
        .match_indices("\r\n")
        .map(|(newline, _)| newline + 2)
        .find(|&next| !matches!(bcc_and_following.as_bytes().get(next), Some(b' ' | b'\t')))
        .expect("Bcc header ends before the message body");
    let bcc = &bcc_and_following[..end];
    for address in BCC {
        assert!(
            bcc.contains(address),
            "Bcc header contains the approved recipient"
        );
    }
    [&source[..start], &source[start + end..]].concat()
}

fn insert_before_subject(message: &mut Vec<u8>, headers: &str) {
    let subject = message
        .windows(b"\r\nSubject:".len())
        .position(|bytes| bytes == b"\r\nSubject:")
        .expect("saved draft identifies its subject")
        + 2;
    drop(message.splice(subject..subject, headers.bytes()));
}

fn endpoint(port: u16, budget: Duration) -> SmtpEndpoint {
    SmtpEndpoint::new(HOST, port, &peer::tls_material().1, budget).unwrap()
}

fn greeting() -> Vec<Step> {
    vec![Step::Reply(b"220 localhost fixture\r\n"), Step::Ehlo]
}

fn auth_response() -> String {
    STANDARD.encode(format!("\0{SENDER}\0{SECRET}"))
}

fn through_authentication() -> Vec<Step> {
    let mut steps = greeting();
    steps.extend([
        Step::Reply(b"250-localhost\r\n250-AUTH LOGIN PLAIN\r\n250 SIZE 65536\r\n"),
        Step::command(b"AUTH PLAIN\r\n".to_vec()),
        Step::Reply(b"334 \r\n"),
        Step::command(format!("{}\r\n", auth_response())),
    ]);
    steps
}

fn through_mail_from_command() -> Vec<Step> {
    let mut steps = through_authentication();
    steps.extend([
        Step::Reply(b"235 authenticated\r\n"),
        Step::command(format!("MAIL FROM:<{SENDER}>\r\n")),
    ]);
    steps
}

fn through_data_command(mail_from_reply: &'static [u8]) -> Vec<Step> {
    let mut steps = through_mail_from_command();
    steps.push(Step::Reply(mail_from_reply));
    for (recipient, reply) in [
        (TO[0], b"250 recipient OK\r\n".as_slice()),
        (TO[1], b"251 recipient OK\r\n"),
        (CC, b"252 recipient OK\r\n"),
        (BCC[0], b"250 recipient OK\r\n"),
        (BCC[1], b"250 recipient OK\r\n"),
    ] {
        steps.push(Step::command(format!("RCPT TO:<{recipient}>\r\n")));
        steps.push(Step::Reply(reply));
    }
    steps.push(Step::command(b"DATA\r\n".to_vec()));
    steps
}

fn through_data(snapshot: &Snapshot, mail_from_reply: &'static [u8]) -> Vec<Step> {
    let mut steps = through_data_command(mail_from_reply);
    steps.extend([
        Step::Reply(b"354 submit the message\r\n"),
        Step::Data(snapshot.wire_data.clone()),
    ]);
    steps
}

fn assert_state(ledger: &ApprovalLedger, id: &ApprovalId, state: ApprovalState) {
    assert_eq!(ledger.status(id, HOLDER, NOW), Ok(state));
}

fn idle_listener() -> StdListener {
    let listener = StdListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    listener
}

fn assert_no_connection(listener: &StdListener) {
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        ErrorKind::WouldBlock,
        "failed admission must open no connection"
    );
}

async fn assert_replay_closed(
    snapshot: &Snapshot,
    ledger: &mut ApprovalLedger,
    id: &ApprovalId,
    review: &ReviewStamp,
) {
    let listener = idle_listener();
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    assert_eq!(
        snapshot.submit(ledger, id, review, &destination).await,
        Err(ApprovalError::Closed)
    );
    assert_no_connection(&listener);
}

#[test]
fn endpoint_and_smtp_credentials_require_explicit_valid_inputs() {
    let roots = &peer::tls_material().1;
    assert!(SmtpEndpoint::new(HOST, 465, roots, Duration::from_secs(60)).is_some());
    for host in ["", "smtp://localhost", "127.0.0.1", "local host"] {
        assert!(
            SmtpEndpoint::new(host, 465, roots, SMTP_BUDGET).is_none(),
            "{host:?}"
        );
    }
    assert!(SmtpEndpoint::new(HOST, 0, roots, SMTP_BUDGET).is_none());
    assert!(SmtpEndpoint::new(HOST, 465, &RootCertStore::empty(), SMTP_BUDGET).is_none());
    for budget in [
        Duration::ZERO,
        Duration::from_secs(60) + Duration::from_nanos(1),
    ] {
        assert!(SmtpEndpoint::new(HOST, 465, roots, budget).is_none());
    }

    assert!(SmtpCredential::new(SENDER, "é").is_some());
    assert!(SmtpCredential::new(SENDER, &"é".repeat(512)).is_some());
    for secret in [
        "",
        "broken\0secret",
        "line\r\nfeed",
        "delete\u{7f}",
        &"é".repeat(513),
    ] {
        assert!(SmtpCredential::new(SENDER, secret).is_none());
    }
    for mailbox in [
        "not-an-address",
        "<sender@smtp-fixture.example>",
        "Display <sender@smtp-fixture.example>",
    ] {
        assert!(SmtpCredential::new(mailbox, SECRET).is_none(), "{mailbox}");
    }
}

#[tokio::test]
async fn access_check_uses_loopback_and_classifies_auth_without_sending_an_envelope() {
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    let (server, roots, _, _) = imap_tls::material();
    let cases: [(&[u8], SmtpAccess); 4] = [
        (b"235 authenticated\r\n", SmtpAccess::Authenticated),
        (
            b"535 fictional peer-only diagnostic\r\n",
            SmtpAccess::CredentialRejected,
        ),
        (b"454 temporarily unavailable\r\n", SmtpAccess::Unavailable),
        (b"5350 invalid refusal\r\n", SmtpAccess::Unavailable),
    ];
    for (reply, expected) in cases {
        let mut steps = through_authentication();
        steps.extend([
            Step::Reply(reply),
            Step::CloseWithin(Duration::from_secs(2)),
        ]);
        let (port, peer) = peer::start_with_server(steps, &server).await;
        // The fixture DNS name identifies the TLS server on the IPv4 loopback bridge.
        let destination =
            SmtpEndpoint::new(imap_tls::SERVER_NAME, port, &roots, SMTP_BUDGET).unwrap();
        let access = timeout(WATCHDOG, destination.check_access(&credential))
            .await
            .expect("access check completed before fixture watchdog");

        assert_eq!(access, expected);
        peer::finish(peer).await;
    }
}

#[tokio::test]
async fn access_check_auth_wait_uses_the_remaining_connection_budget() {
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    let mut steps = through_authentication();
    steps.insert(0, Step::Pause(Duration::from_millis(1250)));
    steps.push(Step::CloseWithin(Duration::from_millis(1950)));
    let (port, peer) = peer::start(steps).await;
    let destination = endpoint(port, Duration::from_millis(2500));
    let access = timeout(WATCHDOG, destination.check_access(&credential))
        .await
        .expect("access check completed before fixture watchdog");

    assert_eq!(access, SmtpAccess::Unavailable);
    peer::finish(peer).await;
}

async fn assert_smtp_acceptance(
    snapshot: &Snapshot,
    ledger: &mut ApprovalLedger,
    id: &ApprovalId,
    review: &ReviewStamp,
) {
    let mut steps = through_data(snapshot, MAIL_FROM_ACCEPTED);
    steps.extend([
        Step::Reply(b"250-accepted\r\n250 queued\r\n"),
        Step::CloseWithin(Duration::from_secs(2)),
    ]);
    let (port, peer) = peer::start(steps).await;

    assert_eq!(
        snapshot
            .submit(ledger, id, review, &endpoint(port, SMTP_BUDGET))
            .await,
        Ok(SubmissionOutcome::Accepted)
    );
    peer::finish(peer).await;
}

#[tokio::test]
async fn accepted_data_uses_the_reviewed_envelope_and_exact_wire_bytes() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let snapshot = Snapshot::new("exact-message", "Fictional SMTP test");
    let id = snapshot.request(&mut ledger).unwrap();
    let review = snapshot.review(&ledger, &id);
    assert_smtp_acceptance(&snapshot, &mut ledger, &id, &review).await;
    drop(ledger);
    let mut ledger = database.reopen();
    assert_state(&ledger, &id, ApprovalState::Accepted);
    assert_replay_closed(&snapshot, &mut ledger, &id, &review).await;
    assert_eq!(
        snapshot.request(&mut ledger),
        Err(ApprovalError::AlreadyRequested)
    );
}

#[tokio::test]
async fn approved_reply_preserves_thread_headers_and_omits_the_internal_marker() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let snapshot = Snapshot::new("saved-reply", "Re: Fictional thread").reply();
    let id = snapshot.request(&mut ledger).unwrap();
    let saved = snapshot.saved();
    let review = ledger
        .review(&id, HOLDER, || {
            let fresh = snapshot.fresh(&saved);
            assert_eq!(
                fresh.saved.reply().unwrap().in_reply_to(),
                PARENT_MESSAGE_ID
            );
            Some(fresh)
        })
        .unwrap();

    assert_smtp_acceptance(&snapshot, &mut ledger, &id, &review).await;
    assert_state(&ledger, &id, ApprovalState::Accepted);
}

#[test]
fn matching_revision_does_not_admit_a_noncanonical_saved_message() {
    let snapshot = Snapshot::new("noncanonical-source", "Only admit managed bytes");
    assert!(snapshot.saved().reply().is_none());
    let mut source = snapshot.source.clone();
    insert_before_subject(
        &mut source,
        "X-Fixture-Extra: outside the managed format\r\n",
    );
    let reference = Reference {
        request_id: snapshot.reference.request_id.clone(),
        uid: snapshot.reference.uid,
        revision: revision(&source),
    };

    assert!(
        SavedDraft::new(
            &reference.request_id,
            &reference,
            SENDER,
            &snapshot.message_id,
            &source,
        )
        .is_none()
    );
}

#[tokio::test]
async fn nonapproved_holder_and_wrong_proof_do_not_read_freshness_or_open_smtp() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let snapshot = Snapshot::new("owner", "Reviewed message");
    let id = snapshot.request(&mut ledger).unwrap();
    let review = snapshot.review(&ledger, &id);
    let other = Snapshot::new("other-stamp", "Another fictional message");
    let other_id = other.request(&mut ledger).unwrap();
    let other_review = other.review(&ledger, &other_id);
    let listener = idle_listener();
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();

    for (holder, stamp) in [(OTHER_HOLDER, &review), (HOLDER, &other_review)] {
        assert_eq!(
            ledger
                .submit_approved(
                    &id,
                    holder,
                    stamp,
                    || panic!("freshness is private until holder and proof match"),
                    &destination,
                    &credential,
                )
                .await,
            Err(ApprovalError::Denied)
        );
        assert_no_connection(&listener);
        assert_state(&ledger, &id, ApprovalState::Pending);
    }
}

#[tokio::test]
async fn withdrawn_or_stale_authority_cannot_create_an_smtp_connection() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let listener = idle_listener();
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    for (case, state) in [
        ("withdrawn-request", ApprovalState::Withdrawn),
        ("missing-authority", ApprovalState::Invalidated),
        ("edited-draft", ApprovalState::Invalidated),
    ] {
        let old = Snapshot::new(case, "Reviewed message");
        let id = old.request(&mut ledger).unwrap();
        let review = old.review(&ledger, &id);
        let edited = Snapshot::new(case, "Edited message");
        let edited_saved = edited.saved();
        if state == ApprovalState::Withdrawn {
            ledger
                .cancel(&id, HOLDER, NOW, Cancellation::Withdraw)
                .unwrap();
        }
        let freshness = || match case {
            "edited-draft" => Some(edited.fresh(&edited_saved)),
            "missing-authority" => None,
            _ => panic!("closed requests must not consult evidence"),
        };
        let expected_error = if state == ApprovalState::Withdrawn {
            ApprovalError::Closed
        } else {
            ApprovalError::Changed
        };
        assert_eq!(
            ledger
                .submit_approved(&id, HOLDER, &review, freshness, &destination, &credential)
                .await,
            Err(expected_error),
            "{case}"
        );
        assert_no_connection(&listener);
        assert_state(&ledger, &id, state);
        assert_replay_closed(&old, &mut ledger, &id, &review).await;
    }
}

#[tokio::test]
async fn mismatched_smtp_mailbox_consumes_the_claim_without_network_access() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let snapshot = Snapshot::new("smtp-identity", "Reviewed sender");
    let saved = snapshot.saved();
    let id = snapshot.request(&mut ledger).unwrap();
    let review = snapshot.review(&ledger, &id);
    let listener = idle_listener();
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    let credential = SmtpCredential::new("other@smtp-fixture.example", SECRET).unwrap();
    assert_eq!(
        ledger
            .submit_approved(
                &id,
                HOLDER,
                &review,
                || Some(snapshot.fresh(&saved)),
                &destination,
                &credential,
            )
            .await,
        Ok(SubmissionOutcome::Rejected)
    );
    assert_no_connection(&listener);
    drop(ledger);
    let mut ledger = database.reopen();
    assert_state(&ledger, &id, ApprovalState::Rejected);
    assert_replay_closed(&snapshot, &mut ledger, &id, &review).await;
    assert_ne!(snapshot.request(&mut ledger).unwrap(), id);
}

#[tokio::test]
async fn plaintext_peer_sees_only_a_tls_handshake_and_no_smtp_credentials() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let snapshot = Snapshot::new("plaintext", "TLS required");
    let id = snapshot.request(&mut ledger).unwrap();
    let review = snapshot.review(&ledger, &id);
    let listener = peer::listen().await;
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    let peer = tokio::spawn(async move {
        timeout(WATCHDOG, async {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream
                .write_all(b"220 plaintext SMTP trap\r\n")
                .await
                .unwrap();
            let mut received = Vec::new();
            let result = stream.read_to_end(&mut received).await;
            if let Err(error) = result {
                assert_eq!(error.kind(), ErrorKind::ConnectionReset);
            }
            assert!(
                received.starts_with(&[0x16, 0x03]),
                "the first client bytes must be a TLS handshake"
            );
            for forbidden in ["EHLO", "AUTH", SENDER, SECRET, &auth_response()] {
                assert!(
                    !received
                        .windows(forbidden.len())
                        .any(|bytes| bytes == forbidden.as_bytes()),
                    "plaintext peer received SMTP data"
                );
            }
            assert_no_connection(&listener.into_std().unwrap());
        })
        .await
        .expect("plaintext peer completed before fixture watchdog");
    });

    assert_eq!(
        snapshot
            .submit(&mut ledger, &id, &review, &destination)
            .await,
        Ok(SubmissionOutcome::Rejected)
    );
    peer.await.unwrap();
    assert_state(&ledger, &id, ApprovalState::Rejected);
}

#[tokio::test]
async fn invalid_certificate_chain_and_wrong_dns_name_fail_closed() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let (localhost, _) = peer::tls_material();
    let (other_dns, other_roots, _, _) = imap_tls::material();
    assert_ne!(HOST, imap_tls::SERVER_NAME);
    for (case, server, roots) in [
        ("untrusted-chain", localhost, &other_roots),
        ("wrong-dns-name", &other_dns, &other_roots),
    ] {
        let snapshot = Snapshot::new(case, "Peer identity must verify");
        let id = snapshot.request(&mut ledger).unwrap();
        let review = snapshot.review(&ledger, &id);
        let listener = peer::listen().await;
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(server.clone());
        let peer = tokio::spawn(async move {
            timeout(WATCHDOG, async {
                let (stream, _) = listener.accept().await.unwrap();
                assert!(acceptor.accept(stream).await.is_err(), "{case}");
                assert_no_connection(&listener.into_std().unwrap());
            })
            .await
            .expect("failed TLS handshake completed");
        });
        let destination = SmtpEndpoint::new(HOST, port, roots, SMTP_BUDGET).unwrap();

        assert_eq!(
            snapshot
                .submit(&mut ledger, &id, &review, &destination)
                .await,
            Ok(SubmissionOutcome::Rejected),
            "{case}"
        );
        peer.await.unwrap();
        assert_state(&ledger, &id, ApprovalState::Rejected);
    }
}

#[tokio::test]
async fn unsafe_or_refused_smtp_replies_stop_before_data() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let mut no_plain = greeting();
    no_plain.push(Step::Reply(
        b"250-localhost\r\n250 AUTH LOGIN PLAIN-OTHER\r\n",
    ));
    let mut fake_capability = greeting();
    fake_capability.push(Step::Reply(b"250 AUTH PLAIN\r\n"));
    let mut malformed = greeting();
    malformed.push(Step::Reply(
        b"250-AUTH PLAIN\r\n251 inconsistent reply code\r\n",
    ));
    let mut unexpected_challenge = greeting();
    unexpected_challenge.extend([
        Step::Reply(b"250-localhost\r\n250 AUTH PLAIN\r\n"),
        Step::command(b"AUTH PLAIN\r\n".to_vec()),
        Step::Reply(b"334 bm9uZW1wdHk=\r\n"),
    ]);
    let mut denied_auth = through_authentication();
    denied_auth.push(Step::Reply(b"535 fictional peer-only diagnostic\r\n"));
    let mut denied_recipient = through_authentication();
    denied_recipient.extend([
        Step::Reply(b"235 authenticated\r\n"),
        Step::command(format!("MAIL FROM:<{SENDER}>\r\n")),
        Step::Reply(b"250 sender OK\r\n"),
        Step::command(format!("RCPT TO:<{}>\r\n", TO[0])),
        Step::Reply(b"250 recipient OK\r\n"),
        Step::command(format!("RCPT TO:<{}>\r\n", TO[1])),
        Step::Reply(b"550 fictional peer-only diagnostic\r\n"),
    ]);

    for (case, mut steps) in [
        ("auth-plain-absent", no_plain),
        ("single-line-fake-capability", fake_capability),
        ("malformed-ehlo", malformed),
        ("nonempty-challenge", unexpected_challenge),
        ("authentication-denied", denied_auth),
        ("later-recipient-denied", denied_recipient),
    ] {
        let snapshot = Snapshot::new(case, "No SMTP DATA allowed");
        let id = snapshot.request(&mut ledger).unwrap();
        let review = snapshot.review(&ledger, &id);
        steps.push(Step::CloseWithin(Duration::from_secs(2)));
        let (port, peer) = peer::start(steps).await;
        let destination = endpoint(port, SMTP_BUDGET);

        assert_eq!(
            snapshot
                .submit(&mut ledger, &id, &review, &destination)
                .await,
            Ok(SubmissionOutcome::Rejected),
            "{case}"
        );
        peer::finish(peer).await;
        assert_state(&ledger, &id, ApprovalState::Rejected);
    }
}

#[tokio::test]
async fn buffered_premature_acceptance_stops_submission_before_message_bytes() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let snapshot = Snapshot::new("premature-receipt", "Do not send after a premature reply");
    let id = snapshot.request(&mut ledger).unwrap();
    let review = snapshot.review(&ledger, &id);
    let mut steps = through_data_command(MAIL_FROM_ACCEPTED);
    steps.extend([
        Step::Reply(b"354 submit the message\r\n250 premature receipt\r\n"),
        Step::CloseWithin(Duration::from_secs(2)),
    ]);
    let (port, peer) = peer::start(steps).await;

    assert_eq!(
        snapshot
            .submit(&mut ledger, &id, &review, &endpoint(port, SMTP_BUDGET))
            .await,
        Ok(SubmissionOutcome::Rejected)
    );
    peer::finish(peer).await;
    assert_state(&ledger, &id, ApprovalState::Rejected);
}

fn maximum_reply_with_surplus() -> &'static [u8] {
    static REPLY: OnceLock<Vec<u8>> = OnceLock::new();
    REPLY.get_or_init(|| {
        let text = "x".repeat(512 - "250-\r\n".len());
        let continuing_lines = format!("250-{text}\r\n").repeat(15);
        let terminal_line = format!("250 {text}\r\n");
        let mut reply = format!("{continuing_lines}{terminal_line}").into_bytes();
        assert_eq!(reply.len(), REPLY_BYTE_LIMIT);
        reply.extend_from_slice(b"550 unsolicited second status\r\n");
        reply
    })
}

#[tokio::test]
async fn maximum_size_mail_reply_allows_the_valid_block_and_refuses_buffered_surplus() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let buffered_reply = maximum_reply_with_surplus();
    let valid_block = &buffered_reply[..REPLY_BYTE_LIMIT];
    for (case, outcome, state) in [
        (
            "maximum-valid-reply",
            SubmissionOutcome::Accepted,
            ApprovalState::Accepted,
        ),
        (
            "maximum-with-surplus",
            SubmissionOutcome::Rejected,
            ApprovalState::Rejected,
        ),
    ] {
        let snapshot = Snapshot::new(case, "Maximum SMTP reply test");
        let id = snapshot.request(&mut ledger).unwrap();
        let review = snapshot.review(&ledger, &id);
        let mut steps = if outcome == SubmissionOutcome::Accepted {
            let mut steps = through_data(&snapshot, valid_block);
            steps.push(Step::Reply(valid_block));
            steps
        } else {
            let mut steps = through_mail_from_command();
            steps.push(Step::Reply(buffered_reply));
            steps
        };
        steps.push(Step::CloseWithin(Duration::from_secs(2)));
        let (port, peer) = peer::start(steps).await;

        assert_eq!(
            snapshot
                .submit(&mut ledger, &id, &review, &endpoint(port, SMTP_BUDGET))
                .await,
            Ok(outcome),
            "{case}"
        );
        peer::finish(peer).await;
        assert_state(&ledger, &id, state);
    }
}

#[tokio::test]
async fn only_definite_post_data_rejection_permits_another_approval_after_reopen() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let cases: [(&str, Option<&[u8]>, SubmissionOutcome, ApprovalState); 9] = [
        (
            "temporary-refusal",
            Some(b"451 try later\r\n"),
            SubmissionOutcome::Rejected,
            ApprovalState::Rejected,
        ),
        (
            "permanent-refusal",
            Some(b"554 refused\r\n"),
            SubmissionOutcome::Rejected,
            ApprovalState::Rejected,
        ),
        (
            "wrong-success-code",
            Some(b"251 unexpected\r\n"),
            SubmissionOutcome::Unknown,
            ApprovalState::OutcomeUnknown,
        ),
        (
            "malformed-acceptance",
            Some(b"2500 broken\r\n"),
            SubmissionOutcome::Unknown,
            ApprovalState::OutcomeUnknown,
        ),
        (
            "invalid-refusal",
            Some(b"550-refusal starts\r\n250 inconsistent reply code\r\n"),
            SubmissionOutcome::Unknown,
            ApprovalState::OutcomeUnknown,
        ),
        (
            "buffered-second-status",
            Some(b"250 queued\r\n550 unexpected second status\r\n"),
            SubmissionOutcome::Unknown,
            ApprovalState::OutcomeUnknown,
        ),
        (
            "maximum-reply-with-buffered-second-status",
            Some(maximum_reply_with_surplus()),
            SubmissionOutcome::Unknown,
            ApprovalState::OutcomeUnknown,
        ),
        (
            "invalid-second-status-digit",
            Some(b"590 invalid reply code\r\n"),
            SubmissionOutcome::Unknown,
            ApprovalState::OutcomeUnknown,
        ),
        (
            "disconnect",
            None,
            SubmissionOutcome::Unknown,
            ApprovalState::OutcomeUnknown,
        ),
    ];
    for (case, reply, outcome, state) in cases {
        let snapshot = Snapshot::new(case, "Provider accepted or refused DATA");
        let id = snapshot.request(&mut ledger).unwrap();
        let review = snapshot.review(&ledger, &id);
        let mut steps = through_data(&snapshot, MAIL_FROM_ACCEPTED);
        if let Some(reply) = reply {
            steps.extend([
                Step::Reply(reply),
                Step::CloseWithin(Duration::from_secs(2)),
            ]);
        }
        let (port, peer) = peer::start(steps).await;
        assert_eq!(
            snapshot
                .submit(&mut ledger, &id, &review, &endpoint(port, SMTP_BUDGET))
                .await,
            Ok(outcome),
            "{case}"
        );
        peer::finish(peer).await;
        drop(ledger);
        ledger = database.reopen();
        assert_state(&ledger, &id, state);
        assert_replay_closed(&snapshot, &mut ledger, &id, &review).await;
        let replacement = snapshot.request(&mut ledger);
        if outcome == SubmissionOutcome::Rejected {
            assert_ne!(replacement.unwrap(), id);
        } else {
            assert_eq!(replacement, Err(ApprovalError::AlreadyRequested));
        }
    }
}

#[tokio::test]
async fn time_spent_before_data_counts_against_the_same_submission_budget() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let snapshot = Snapshot::new("total-timeout", "Never acknowledge DATA");
    let id = snapshot.request(&mut ledger).unwrap();
    let review = snapshot.review(&ledger, &id);
    let mut steps = through_data(&snapshot, MAIL_FROM_ACCEPTED);
    // Leave enough time to finish the exchange, while making a fresh timeout for the final reply detectable.
    steps.insert(0, Step::Pause(Duration::from_millis(1250)));
    steps.push(Step::CloseWithin(Duration::from_millis(1950)));
    let (port, peer) = peer::start(steps).await;
    let destination = endpoint(port, Duration::from_millis(2500));

    assert_eq!(
        snapshot
            .submit(&mut ledger, &id, &review, &destination)
            .await,
        Ok(SubmissionOutcome::Unknown)
    );
    peer::finish(peer).await;
    drop(ledger);
    let mut ledger = database.reopen();
    assert_state(&ledger, &id, ApprovalState::OutcomeUnknown);
    assert_replay_closed(&snapshot, &mut ledger, &id, &review).await;
}

#[tokio::test]
async fn abandoning_submission_after_data_leaves_a_consumed_claim_on_disk() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let snapshot = Snapshot::new("interrupted", "No retry after lost process state");
    let id = snapshot.request(&mut ledger).unwrap();
    let review = snapshot.review(&ledger, &id);
    let (received_data, wait_for_data) = oneshot::channel();
    let mut steps = through_data(&snapshot, MAIL_FROM_ACCEPTED);
    steps.extend([
        Step::Signal(received_data),
        Step::CloseWithin(Duration::from_secs(2)),
    ]);
    let (port, peer) = peer::start(steps).await;
    let destination = endpoint(port, SMTP_BUDGET);

    {
        let submission = snapshot.submit(&mut ledger, &id, &review, &destination);
        tokio::select! {
            result = submission => panic!("submission settled before the peer replied: {result:?}"),
            result = timeout(WATCHDOG, wait_for_data) => {
                result.expect("peer received DATA").expect("peer notified test");
            }
        }
    }
    peer::finish(peer).await;
    drop(ledger);
    let mut ledger = database.reopen();
    assert_state(&ledger, &id, ApprovalState::OutcomeUnknown);
    assert_replay_closed(&snapshot, &mut ledger, &id, &review).await;
    assert_eq!(
        snapshot.request(&mut ledger),
        Err(ApprovalError::AlreadyRequested)
    );
}
