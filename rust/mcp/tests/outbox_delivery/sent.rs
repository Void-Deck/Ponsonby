// SPDX-License-Identifier: AGPL-3.0-only

#[path = "sent/imap_peer.rs"]
mod imap_peer;

use super::{
    ApprovalError, ApprovalId, ApprovalLedger, ApprovalState, BCC, EXPIRES, GRANT, HOLDER,
    MAIL_FROM_ACCEPTED, NOW, OTHER_HOLDER, SECRET, SENDER, SMTP_BUDGET, Scope, SmtpCredential,
    SmtpEndpoint, Snapshot, SubmissionOutcome, TemporaryDirectory, WATCHDOG, assert_no_connection,
    assert_state, chat, endpoint, idle_listener, peer, review, through_data,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use imap_peer::{AcceptedOnDisk, PASSWORD, Response};
use ponsonby_mcp::http::send_review::{ReviewOutcome, SendReview};
use ponsonby_mcp::imap::ImapAccount;
use ponsonby_mcp::outbox::approval::chat::ChatReview;
use ponsonby_mcp::outbox::approval::{
    FreshDraft, ReviewStamp, SavedDraft, SentAuthority, SentCopy, SentStatus,
};
use ring::digest::{SHA256, digest};
use serde_json::{Value, json};
use std::net::{SocketAddr, TcpListener};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::Duration;
use tokio::time::timeout;

const FOLDER: &str = "Private Sent";
const VALIDITY: u32 = 47;
const PROVIDER_ID: &str = "F-approved";
const RENEWED_GRANT: &str = "bfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbf";

pub(super) struct Authority {
    active: AtomicBool,
    withdraw_at_enqueue: bool,
    append_command_seen: Option<Arc<AtomicBool>>,
}

impl Authority {
    pub(super) fn active() -> Self {
        Self::for_response(Response::Saved)
    }

    fn for_response(response: Response) -> Self {
        Self {
            active: AtomicBool::new(true),
            withdraw_at_enqueue: response == Response::WithdrawnAtWrite,
            append_command_seen: (response == Response::WithdrawnAfterCommand)
                .then(|| Arc::new(AtomicBool::new(false))),
        }
    }
}

impl SentAuthority for Authority {
    fn current(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }

    fn enqueue(&self, write: Box<dyn FnOnce() -> Option<()> + '_>) -> Option<()> {
        if self.withdraw_at_enqueue
            || self
                .append_command_seen
                .as_ref()
                .is_some_and(|seen| seen.load(Ordering::SeqCst))
        {
            self.active.store(false, Ordering::SeqCst);
        }
        self.current().then(write).flatten()
    }
}

pub(super) fn sent_scope(snapshot: &Snapshot) -> Scope {
    Scope {
        owner_id: snapshot.scope.owner_id.clone(),
        connection_id: snapshot.scope.connection_id.clone(),
        mailbox_id: snapshot.scope.mailbox_id.clone(),
        folder: FOLDER.to_owned(),
        uid_validity: NonZeroU32::new(VALIDITY).unwrap(),
    }
}

pub(super) fn account(address: SocketAddr) -> ImapAccount<'static> {
    ImapAccount {
        address,
        server_name: peer::HOST,
        roots: &peer::tls_material().1,
        username: SENDER,
        password: PASSWORD,
    }
}

pub(super) fn copy<'a>(
    destination: &'a Scope,
    account: &'a ImapAccount<'a>,
    authority: &'a Authority,
) -> SentCopy<'a> {
    SentCopy {
        destination,
        provider_id: None,
        grant_revision: GRANT,
        account,
        authority,
    }
}

fn request(
    snapshot: &Snapshot,
    saved: &SavedDraft<'_>,
    ledger: &mut ApprovalLedger,
) -> Result<ApprovalId, ApprovalError> {
    ledger.request(&snapshot.reference.revision, EXPIRES, || {
        Some(snapshot.fresh(saved))
    })
}

fn review_stamp(
    snapshot: &Snapshot,
    saved: &SavedDraft<'_>,
    ledger: &ApprovalLedger,
    id: &ApprovalId,
) -> Result<ReviewStamp, ApprovalError> {
    ledger.review(id, HOLDER, || Some(snapshot.fresh(saved)))
}

async fn submit<'a>(
    ledger: &mut ApprovalLedger,
    id: &ApprovalId,
    stamp: &ReviewStamp,
    fresh: impl FnOnce() -> Option<FreshDraft<'a>>,
    destination: &SmtpEndpoint,
) -> Result<SubmissionOutcome, ApprovalError> {
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    timeout(
        WATCHDOG,
        ledger.submit_approved(id, HOLDER, stamp, fresh, destination, &credential),
    )
    .await
    .expect("covered SMTP submission completed")
}

fn expected_copy(snapshot: &Snapshot) -> Vec<u8> {
    // The only private field to remove from the saved reply is its exact marker.
    let source = std::str::from_utf8(&snapshot.source).unwrap();
    let (headers, _) = source.split_once("\r\n\r\n").unwrap();
    for recipient in BCC {
        assert!(headers.contains(recipient), "fixture contains private Bcc");
    }
    let start = headers
        .find("X-Ponsonby-Reply: ")
        .expect("saved reply marker");
    let length = headers[start..].find("\r\n").unwrap() + 2;
    let end = start + length;
    [&snapshot.source[..start], &snapshot.source[end..]].concat()
}

pub(super) fn expect_saved_copy(
    listener: TcpListener,
    snapshot: &Snapshot,
) -> JoinHandle<TcpListener> {
    imap_peer::start_on(
        listener,
        expected_copy(snapshot),
        Response::Saved,
        None,
        None,
    )
}

fn accepted_smtp(snapshot: &Snapshot) -> Vec<peer::Step> {
    let mut smtp = through_data(snapshot, MAIL_FROM_ACCEPTED);
    smtp.extend([
        peer::Step::Reply(b"250 accepted for queuing\r\n"),
        peer::Step::CloseWithin(Duration::from_secs(4)),
    ]);
    smtp
}

fn assert_redacted(result: &str, folder: &str) {
    for private in [
        folder,
        PASSWORD,
        SECRET,
        SENDER,
        BCC[0],
        "Fictional SMTP fixture body.",
    ] {
        assert!(
            !result.contains(private),
            "submission result contains private data"
        );
    }
}

#[tokio::test]
async fn sent_copy_begins_after_durable_acceptance_and_never_resubmits() {
    for (case, response, expected) in [
        ("sent-saved", Response::Saved, SentStatus::Saved),
        (
            "sent-no-receipt",
            Response::MissingReceipt,
            SentStatus::Unknown,
        ),
        (
            "sent-wrong-receipt",
            Response::WrongReceiptValidity,
            SentStatus::Unknown,
        ),
        (
            "sent-interrupted",
            Response::Interrupted,
            SentStatus::Unknown,
        ),
        (
            "sent-no-role",
            Response::MissingSentRole,
            SentStatus::NotSaved,
        ),
        (
            "sent-refused-before-literal",
            Response::RefusedBeforeContinuation,
            SentStatus::NotSaved,
        ),
        (
            "sent-unsolicited-after-continuation",
            Response::UnsolicitedAfterContinuation,
            SentStatus::NotSaved,
        ),
        (
            "sent-partial-after-continuation",
            Response::PartialAfterContinuation,
            SentStatus::NotSaved,
        ),
        (
            "sent-withdrawn-after-command",
            Response::WithdrawnAfterCommand,
            SentStatus::NotSaved,
        ),
    ] {
        let database = TemporaryDirectory::new();
        let mut ledger = database.ledger();
        let snapshot = Snapshot::new(case, "Fictional Sent copy").reply();
        let destination = sent_scope(&snapshot);
        let authority = Authority::for_response(response);
        let approval = Arc::new(OnceLock::new());
        let acceptance = AcceptedOnDisk {
            database: database.0.join("approvals.sqlite"),
            id: Arc::clone(&approval),
        };
        let (address, imap) = imap_peer::start(
            expected_copy(&snapshot),
            response,
            Some(acceptance),
            authority.append_command_seen.clone(),
        );
        let account = account(address);
        let saved = snapshot
            .saved()
            .with_sent_copy(copy(&destination, &account, &authority))
            .unwrap();
        assert!(
            approval
                .set(request(&snapshot, &saved, &mut ledger).unwrap())
                .is_ok(),
            "one approval"
        );
        let id = approval.get().unwrap();
        let stamp = review_stamp(&snapshot, &saved, &ledger, id).unwrap();
        let (port, smtp) = peer::start(accepted_smtp(&snapshot)).await;

        let outcome = submit(
            &mut ledger,
            id,
            &stamp,
            || Some(snapshot.fresh(&saved)),
            &endpoint(port, SMTP_BUDGET),
        )
        .await;
        assert_eq!(
            outcome,
            Ok(SubmissionOutcome::AcceptedWithCopy(expected)),
            "{case}"
        );
        assert_redacted(&format!("{outcome:?}"), &destination.folder);
        peer::finish(smtp).await;
        let imap_listener = imap.join().expect("Sent fixture completed");
        assert_no_connection(&imap_listener);

        drop(ledger);
        let mut ledger = database.reopen();
        assert_state(&ledger, id, ApprovalState::Accepted);
        let without_copy = snapshot.saved();
        let valid_saved = if response == Response::WithdrawnAfterCommand {
            &without_copy
        } else {
            &saved
        };
        assert_eq!(
            request(&snapshot, valid_saved, &mut ledger),
            Err(ApprovalError::AlreadyRequested)
        );
        let replay = idle_listener();
        let endpoint = endpoint(replay.local_addr().unwrap().port(), SMTP_BUDGET);
        assert_eq!(
            submit(
                &mut ledger,
                id,
                &stamp,
                || Some(snapshot.fresh(valid_saved)),
                &endpoint
            )
            .await,
            Err(ApprovalError::Closed)
        );
        assert_no_connection(&replay);
        assert_no_connection(&imap_listener);
    }
}

#[tokio::test]
async fn live_folder_proof_and_the_grant_at_enqueue_gate_the_write() {
    for (case, response) in [
        ("missing-uidplus", Response::MissingUidPlus),
        ("shared-namespace", Response::SharedNamespace),
        ("shared-acl", Response::SharedAcl),
        ("missing-insert", Response::MissingInsertRight),
        ("new-validity", Response::ChangedUidValidity),
        ("new-provider-id", Response::ChangedProviderId),
        ("grant-withdrawn-at-write", Response::WithdrawnAtWrite),
    ] {
        let database = TemporaryDirectory::new();
        let mut ledger = database.ledger();
        let snapshot = Snapshot::new(case, "Fictional Sent gate");
        let destination = sent_scope(&snapshot);
        let authority = Authority::for_response(response);
        let (address, imap) = imap_peer::start(snapshot.source.clone(), response, None, None);
        let account = account(address);
        let mut grant = copy(&destination, &account, &authority);
        if response == Response::ChangedProviderId {
            grant.provider_id = Some(PROVIDER_ID);
        }
        let saved = snapshot.saved().with_sent_copy(grant).unwrap();
        let id = request(&snapshot, &saved, &mut ledger).unwrap();
        let stamp = review_stamp(&snapshot, &saved, &ledger, &id).unwrap();
        let (port, smtp) = peer::start(accepted_smtp(&snapshot)).await;

        assert_eq!(
            submit(
                &mut ledger,
                &id,
                &stamp,
                || Some(snapshot.fresh(&saved)),
                &endpoint(port, SMTP_BUDGET)
            )
            .await,
            Ok(SubmissionOutcome::AcceptedWithCopy(SentStatus::NotSaved)),
            "{case}"
        );
        peer::finish(smtp).await;
        assert_no_connection(&imap.join().expect("Sent fixture completed"));
        assert_state(&database.reopen(), &id, ApprovalState::Accepted);
    }
}

#[tokio::test]
async fn without_definitive_smtp_acceptance_the_sent_copy_is_never_attempted() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let listener = idle_listener();
    let account = account(listener.local_addr().unwrap());
    let authority = Authority::for_response(Response::Saved);
    for (case, reply, expected, state) in [
        (
            "smtp-rejection-with-copy",
            Some(b"554 fictional final rejection\r\n".as_slice()),
            SubmissionOutcome::Rejected,
            ApprovalState::Rejected,
        ),
        (
            "smtp-disconnect-with-copy",
            None,
            SubmissionOutcome::Unknown,
            ApprovalState::OutcomeUnknown,
        ),
    ] {
        let snapshot = Snapshot::new(case, "No Sent copy before acceptance");
        let destination = sent_scope(&snapshot);
        let saved = snapshot
            .saved()
            .with_sent_copy(copy(&destination, &account, &authority))
            .unwrap();
        let id = request(&snapshot, &saved, &mut ledger).unwrap();
        let stamp = review_stamp(&snapshot, &saved, &ledger, &id).unwrap();
        let mut steps = through_data(&snapshot, MAIL_FROM_ACCEPTED);
        if let Some(reply) = reply {
            steps.extend([
                peer::Step::Reply(reply),
                peer::Step::CloseWithin(Duration::from_secs(2)),
            ]);
        }
        let (port, smtp) = peer::start(steps).await;
        assert_eq!(
            submit(
                &mut ledger,
                &id,
                &stamp,
                || Some(snapshot.fresh(&saved)),
                &endpoint(port, SMTP_BUDGET)
            )
            .await,
            Ok(expected),
            "{case}"
        );
        peer::finish(smtp).await;
        assert_no_connection(&listener);
        assert_state(&ledger, &id, state);
    }
}

#[tokio::test]
async fn changing_any_reviewed_sent_choice_requires_a_new_review() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let smtp = idle_listener();
    let imap = idle_listener();
    let endpoint = endpoint(smtp.local_addr().unwrap().port(), SMTP_BUDGET);
    let account = account(imap.local_addr().unwrap());
    let authority = Authority::for_response(Response::Saved);
    for case in [
        "folder",
        "uidvalidity",
        "provider",
        "grant-revision",
        "opt-in",
        "opt-out",
    ] {
        let snapshot = Snapshot::new(
            &format!("changed-sent-{case}"),
            "Review the complete choice",
        );
        let original = sent_scope(&snapshot);
        let mut changed = sent_scope(&snapshot);
        match case {
            "folder" => changed.folder = "Other Private Sent".to_owned(),
            "uidvalidity" => changed.uid_validity = NonZeroU32::new(VALIDITY + 1).unwrap(),
            _ => (),
        }
        let mut grant = copy(&original, &account, &authority);
        grant.provider_id = Some(PROVIDER_ID);
        let reviewed = if case == "opt-in" {
            snapshot.saved()
        } else {
            snapshot.saved().with_sent_copy(grant).unwrap()
        };
        let mut grant = copy(&changed, &account, &authority);
        grant.provider_id = if case == "provider" {
            Some("F-different")
        } else {
            Some(PROVIDER_ID)
        };
        if case == "grant-revision" {
            grant.grant_revision = RENEWED_GRANT;
        }
        let fresh = if case == "opt-out" {
            snapshot.saved()
        } else {
            snapshot.saved().with_sent_copy(grant).unwrap()
        };
        let id = request(&snapshot, &reviewed, &mut ledger).unwrap();
        let stamp = review_stamp(&snapshot, &reviewed, &ledger, &id).unwrap();

        assert!(
            submit(
                &mut ledger,
                &id,
                &stamp,
                || {
                    let mut evidence = snapshot.fresh(&fresh);
                    if case == "grant-revision" {
                        evidence.grant_revision = RENEWED_GRANT;
                    }
                    Some(evidence)
                },
                &endpoint
            )
            .await
            .is_err(),
            "{case} changes the reviewed Sent choice"
        );
        assert_no_connection(&smtp);
        assert_no_connection(&imap);
    }
}

#[tokio::test]
async fn invalid_or_cross_account_sent_grants_cannot_authorize_delivery() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let smtp = idle_listener();
    let imap = idle_listener();
    let endpoint = endpoint(smtp.local_addr().unwrap().port(), SMTP_BUDGET);
    let authority = Authority::for_response(Response::Saved);
    for case in [
        "holder",
        "mailbox",
        "connection",
        "grant",
        "inbox",
        "draft-folder",
        "unbound-owner",
        "empty-provider",
        "login",
    ] {
        let snapshot = Snapshot::new(
            &format!("invalid-sent-{case}"),
            "Private Sent grant required",
        );
        let mut scope = sent_scope(&snapshot);
        let mut account = account(imap.local_addr().unwrap());
        match case {
            "holder" => scope.owner_id = OTHER_HOLDER.to_owned(),
            "mailbox" => scope.mailbox_id = "different-mailbox".to_owned(),
            "connection" => scope.connection_id = "different-connection".to_owned(),
            "inbox" => scope.folder = "iNbOx".to_owned(),
            "draft-folder" => scope.folder.clone_from(&snapshot.scope.folder),
            "unbound-owner" => scope.owner_id.clear(),
            "login" => account.username = "someone-else@fixture.example",
            _ => (),
        }
        let mut grant = copy(&scope, &account, &authority);
        if case == "grant" {
            grant.grant_revision = RENEWED_GRANT;
        }
        if case == "empty-provider" {
            grant.provider_id = Some("");
        }
        // These bindings may be refused at construction or at authenticated approval.
        if let Some(saved) = snapshot.saved().with_sent_copy(grant)
            && let Ok(id) = request(&snapshot, &saved, &mut ledger)
            && let Ok(stamp) = review_stamp(&snapshot, &saved, &ledger, &id)
        {
            assert!(
                submit(
                    &mut ledger,
                    &id,
                    &stamp,
                    || Some(snapshot.fresh(&saved)),
                    &endpoint
                )
                .await
                .is_err(),
                "{case}"
            );
        }
        assert_no_connection(&smtp);
        assert_no_connection(&imap);
    }
}

#[tokio::test]
async fn opted_in_chat_requires_a_signature_that_can_bind_the_private_sent_choice() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let snapshot = Snapshot::new("chat-with-sent", "Fictional chat approval").reply();
    let (address, imap) = imap_peer::start(expected_copy(&snapshot), Response::Saved, None, None);
    let account = account(address);
    let destination = sent_scope(&snapshot);
    let authority = Authority::for_response(Response::Saved);
    let saved = snapshot
        .saved()
        .with_sent_copy(copy(&destination, &account, &authority))
        .unwrap();
    let paired_key = chat::holder_key();
    let access = chat::access(&snapshot, &paired_key);
    let (card, mut result) = ChatReview::request(
        &mut ledger,
        access,
        &chat::request_arguments(&snapshot),
        || Some(snapshot.fresh(&saved)),
    )
    .unwrap();
    let raw = chat::review_text(&result).to_owned();
    let value: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(value["sentFolder"], destination.folder);
    result.as_object_mut().unwrap().remove("_meta");
    assert_redacted(&result.to_string(), &destination.folder);

    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    let idle = idle_listener();
    let idle_smtp = endpoint(idle.local_addr().unwrap().port(), SMTP_BUDGET);
    let old_client = chat::signed_decision(&paired_key, "send", &raw);
    assert!(
        timeout(
            WATCHDOG,
            card.decide(
                &mut ledger,
                access,
                &old_client,
                || Some(snapshot.fresh(&saved)),
                Some((&idle_smtp, &credential)),
            ),
        )
        .await
        .unwrap()
        .is_err(),
        "an old signature domain cannot approve an undisplayed Sent choice"
    );
    assert_no_connection(&idle);
    assert_state(&ledger, card.id(), ApprovalState::Pending);

    let challenge = format!("ponsonby/chat-send/v2\nsend\n{raw}");
    let client = serde_json::to_vec(&json!({
        "type": "webauthn.get",
        "challenge": URL_SAFE_NO_PAD.encode(digest(&SHA256, challenge.as_bytes())),
        "origin": chat::PASSKEY.origin,
    }))
    .unwrap();
    let assertion = chat::sign_assertion(
        &paired_key,
        "send",
        value["nonce"].as_str().unwrap(),
        &client,
        &chat::authenticator_data("review.example.test", 0x05, 0),
    );
    let (port, smtp) = peer::start(accepted_smtp(&snapshot)).await;
    let smtp_destination = endpoint(port, SMTP_BUDGET);
    let result = timeout(
        WATCHDOG,
        card.decide(
            &mut ledger,
            access,
            &serde_json::to_vec(&assertion).unwrap(),
            || Some(snapshot.fresh(&saved)),
            Some((&smtp_destination, &credential)),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    chat::assert_status(&result, "accepted");
    assert_redacted(&result.to_string(), &destination.folder);
    peer::finish(smtp).await;
    assert_no_connection(&imap.join().expect("Sent fixture completed"));
    assert_state(&database.reopen(), card.id(), ApprovalState::Accepted);
}

#[tokio::test]
async fn signed_browser_review_displays_the_destination_and_reports_the_copy_outcome() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let snapshot = Snapshot::new("browser-with-sent", "Fictional browser approval").reply();
    let (address, imap) = imap_peer::start(expected_copy(&snapshot), Response::Saved, None, None);
    let account = account(address);
    let destination = sent_scope(&snapshot);
    let authority = Authority::for_response(Response::Saved);
    let saved = snapshot
        .saved()
        .with_sent_copy(copy(&destination, &account, &authority))
        .unwrap();
    let id = request(&snapshot, &saved, &mut ledger).unwrap();
    let stamp = review_stamp(&snapshot, &saved, &ledger, &id).unwrap();
    let (view, page) = SendReview::open(&ledger, &id, review::login(NOW), || {
        Some(snapshot.fresh(&saved))
    })
    .unwrap();
    assert!(
        page.body().contains(&destination.folder),
        "holder preview shows the exact Sent folder"
    );
    let proof = review::BrowserProof::read(page.body(), stamp);

    let (port, smtp) = peer::start(accepted_smtp(&snapshot)).await;
    let smtp_destination = endpoint(port, SMTP_BUDGET);
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    let result = timeout(
        WATCHDOG,
        view.decide(
            &mut ledger,
            review::login(NOW),
            &proof.confirmed(),
            || Some(snapshot.fresh(&saved)),
            Some((&smtp_destination, &credential)),
        ),
    )
    .await
    .unwrap();
    assert_eq!(
        result,
        Ok(ReviewOutcome::Submitted(
            SubmissionOutcome::AcceptedWithCopy(SentStatus::Saved)
        ))
    );
    assert_redacted(&format!("{result:?}"), &destination.folder);
    peer::finish(smtp).await;
    assert_no_connection(&imap.join().expect("Sent fixture completed"));
    assert_state(&database.reopen(), &id, ApprovalState::Accepted);
}

#[tokio::test]
async fn decline_expiry_and_missing_proof_with_sent_enabled_do_not_connect() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let smtp = idle_listener();
    let imap = idle_listener();
    let endpoint = endpoint(smtp.local_addr().unwrap().port(), SMTP_BUDGET);
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    let account = account(imap.local_addr().unwrap());
    let authority = Authority::for_response(Response::Saved);
    for case in ["declined", "expired", "unsigned"] {
        let snapshot = Snapshot::new(
            &format!("sent-{case}"),
            "Only a current signed send may deliver",
        );
        let destination = sent_scope(&snapshot);
        let saved = snapshot
            .saved()
            .with_sent_copy(copy(&destination, &account, &authority))
            .unwrap();
        let id = request(&snapshot, &saved, &mut ledger).unwrap();
        let stamp = review_stamp(&snapshot, &saved, &ledger, &id).unwrap();
        let (view, page) = SendReview::open(&ledger, &id, review::login(NOW), || {
            Some(snapshot.fresh(&saved))
        })
        .unwrap();
        let proof = review::BrowserProof::read(page.body(), stamp);
        let request = match case {
            "declined" => proof.decline(),
            "unsigned" => review::form(format!("proof={}&decision=send&confirm=yes", proof.value)),
            _ => proof.confirmed(),
        };
        let now = if case == "expired" { EXPIRES } else { NOW };
        let result = timeout(
            WATCHDOG,
            view.decide(
                &mut ledger,
                review::login(now),
                &request,
                || {
                    let mut fresh = snapshot.fresh(&saved);
                    fresh.now = now;
                    Some(fresh)
                },
                Some((&endpoint, &credential)),
            ),
        )
        .await
        .unwrap();
        if case == "declined" {
            assert_eq!(result, Ok(ReviewOutcome::Declined));
            assert_state(&ledger, &id, ApprovalState::Declined);
        } else {
            assert!(result.is_err(), "{case} cannot approve sending");
        }
        assert_no_connection(&smtp);
        assert_no_connection(&imap);
    }
}

#[tokio::test]
async fn restoring_preclaim_state_cannot_repeat_a_refused_or_uncertain_sent_copy() {
    use super::recovery_fixture::{
        RecoveryDirectories, assert_unavailable, copy_contents, private_directory,
    };
    use ponsonby_mcp::outbox::approval::ApprovalStorage;

    for (case, response, expected) in [
        (
            "refused-sent-copy",
            Response::RefusedBeforeContinuation,
            SentStatus::NotSaved,
        ),
        (
            "uncertain-sent-copy",
            Response::Interrupted,
            SentStatus::Unknown,
        ),
    ] {
        let directory = TemporaryDirectory::new();
        let paths = RecoveryDirectories::new(&directory.0);
        paths.initialize();

        let snapshot = Snapshot::new(case, "Fictional Sent recovery").reply();
        let destination = sent_scope(&snapshot);
        let authority = Authority::active();
        let imap_listener = idle_listener();
        let account = account(imap_listener.local_addr().unwrap());
        let saved = snapshot
            .saved()
            .with_sent_copy(copy(&destination, &account, &authority))
            .expect("supply the fictional holder-approved Sent folder");
        let mut storage = paths.open();
        let pending = request(&snapshot, &saved, storage.ledger()).expect("request before backup");
        storage
            .shutdown()
            .expect("stop before backing up pending approval");
        let stale = private_directory(&paths.root, "stale");
        copy_contents(&paths.state, &stale);

        let mut storage = paths.open();
        assert_state(storage.ledger(), &pending, ApprovalState::Invalidated);
        let id = request(&snapshot, &saved, storage.ledger()).expect("obtain a fresh approval");
        let stamp = review_stamp(&snapshot, &saved, storage.ledger(), &id)
            .expect("review the exact message and Sent destination");
        let imap = imap_peer::start_on(
            imap_listener,
            expected_copy(&snapshot),
            response,
            None,
            None,
        );
        let (port, smtp) = peer::start(accepted_smtp(&snapshot)).await;
        assert_eq!(
            submit(
                storage.ledger(),
                &id,
                &stamp,
                || Some(snapshot.fresh(&saved)),
                &endpoint(port, SMTP_BUDGET),
            )
            .await,
            Ok(SubmissionOutcome::AcceptedWithCopy(expected)),
        );
        peer::finish(smtp).await;
        let imap_listener = imap
            .join()
            .expect("the Sent peer observed the original attempt");
        assert_no_connection(&imap_listener);
        storage
            .shutdown()
            .expect("checkpoint SMTP acceptance after the Sent attempt");

        assert_unavailable(
            ApprovalStorage::open(&stale, &paths.anchor, paths.owner),
            "restoring a preclaim backup after a Sent attempt",
        );
        let replacement = private_directory(&paths.root, "replacement");
        copy_contents(&paths.state, &replacement);
        let mut storage = ApprovalStorage::open(&replacement, &paths.anchor, paths.owner)
            .expect("resume the exact checkpoint with the current independent anchor");
        assert_state(storage.ledger(), &id, ApprovalState::Accepted);
        assert_eq!(
            request(&snapshot, &saved, storage.ledger()),
            Err(ApprovalError::AlreadyRequested)
        );
        let replay_smtp = idle_listener();
        assert_eq!(
            submit(
                storage.ledger(),
                &id,
                &stamp,
                || Some(snapshot.fresh(&saved)),
                &endpoint(replay_smtp.local_addr().unwrap().port(), SMTP_BUDGET),
            )
            .await,
            Err(ApprovalError::Closed),
        );
        assert_no_connection(&replay_smtp);
        assert_no_connection(&imap_listener);
        storage
            .shutdown()
            .expect("checkpoint after verifying the restored state");
    }
}
