// SPDX-License-Identifier: AGPL-3.0-only
#![cfg(unix)]

use std::fs;
use std::num::NonZeroU32;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::Barrier;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use ponsonby_mcp::outbox::approval::{
    ApprovalError, ApprovalId, ApprovalLedger, ApprovalState, Cancellation, FreshDraft,
    ReviewStamp, SavedDraft, Submission, SubmissionOutcome,
};
use ponsonby_mcp::outbox::{
    Draft, Reference, Scope, encode, marker_key, message_id, operation_id, revision,
};
use rusqlite::Connection;

const LEDGER_KEY: [u8; 32] = [0x67; 32];
const DRAFT_KEY: [u8; 32] = [0x38; 32];
const HOLDER: &str = "fictional-mailcow-holder";
const OTHER_HOLDER: &str = "fictional-second-holder";
const SESSION: &str = "fictional-approval-session";
const ENROLLMENT: &str = "5678abcd5678abcd5678abcd5678abcd";
const GRANT: &str = "ab1379d0ab1379d0ab1379d0ab1379d0ab1379d0ab1379d0ab1379d0ab1379d0";
const SENDER: &str = "sender@approval-fixture.example";
const CREATED: i64 = 1_900_000_000;
const EXPIRES: i64 = CREATED + 60;

struct Database {
    directory: PathBuf,
}

impl Database {
    fn new() -> Self {
        static NEXT_DIRECTORY: AtomicUsize = AtomicUsize::new(0);
        loop {
            let directory = std::env::temp_dir().join(format!(
                "ponsonby-outbox-approval-{}-{}",
                std::process::id(),
                NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::DirBuilder::new().mode(0o700).create(&directory) {
                Ok(()) => return Self { directory },
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("create approval fixture directory: {error}"),
            }
        }
    }

    fn connection(&self) -> Connection {
        let connection = Connection::open(self.directory.join("approvals.sqlite")).unwrap();
        connection.busy_timeout(Duration::from_secs(5)).unwrap();
        connection
    }

    fn initialize(&self) -> ApprovalLedger {
        ApprovalLedger::initialize(self.connection(), &LEDGER_KEY).unwrap()
    }

    fn open(&self) -> ApprovalLedger {
        ApprovalLedger::open(self.connection(), &LEDGER_KEY).unwrap()
    }

    fn assert_absent(&self, secrets: &[&str]) {
        for entry in fs::read_dir(&self.directory).unwrap() {
            let bytes = fs::read(entry.unwrap().path()).unwrap();
            for (index, secret) in secrets.iter().enumerate() {
                assert!(
                    !bytes
                        .windows(secret.len())
                        .any(|window| window == secret.as_bytes()),
                    "synthetic private value {index} appeared in SQLite storage"
                );
            }
        }
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn mailbox_scope() -> Scope {
    Scope {
        owner_id: HOLDER.to_owned(),
        connection_id: "fictional-approval-connection".to_owned(),
        mailbox_id: "fictional-approval-mailbox".to_owned(),
        folder: "Private-Drafts-Fixture".to_owned(),
        uid_validity: NonZeroU32::new(83).unwrap(),
    }
}

fn draft() -> Draft {
    Draft {
        subject: "Fictional outbox approval subject".to_owned(),
        body: "Fictional outbox approval body".to_owned(),
        to: vec![
            "first-to@approval-fixture.example".to_owned(),
            "second-to@approval-fixture.example".to_owned(),
        ],
        cc: vec!["carbon-copy@approval-fixture.example".to_owned()],
        bcc: vec!["blind-copy@approval-fixture.example".to_owned()],
    }
}

struct MailSnapshot {
    scope: Scope,
    root: String,
    reference: Reference,
    message_id: String,
    source: Vec<u8>,
}

impl MailSnapshot {
    fn new(request_key: &str, draft: &Draft) -> Self {
        Self::with_scope(request_key, draft, mailbox_scope())
    }

    fn with_scope(request_key: &str, draft: &Draft, scope: Scope) -> Self {
        let root = operation_id(&DRAFT_KEY, ENROLLMENT, request_key).unwrap();
        let message_id = message_id(&marker_key(&DRAFT_KEY), &scope, &root).unwrap();
        let source = encode(SENDER, &message_id, draft).unwrap();
        let reference = Reference {
            request_id: root.clone(),
            uid: NonZeroU32::new(17).unwrap(),
            revision: revision(&source),
        };
        Self {
            scope,
            root,
            reference,
            message_id,
            source,
        }
    }

    fn saved(&self) -> SavedDraft<'_> {
        SavedDraft::new(
            &self.root,
            &self.reference,
            SENDER,
            &self.message_id,
            &self.source,
        )
        .unwrap()
    }

    fn fresh<'a>(&'a self, saved: &'a SavedDraft<'a>, now: i64) -> FreshDraft<'a> {
        FreshDraft {
            scope: &self.scope,
            session_id: SESSION,
            enrollment_id: ENROLLMENT,
            grant_revision: GRANT,
            saved,
            now,
        }
    }

    fn request(&self, ledger: &mut ApprovalLedger, now: i64, expires_at: i64) -> ApprovalId {
        let saved = self.saved();
        ledger
            .request(&self.reference.revision, expires_at, || {
                Some(self.fresh(&saved, now))
            })
            .unwrap()
    }

    fn review(&self, ledger: &ApprovalLedger, id: &ApprovalId, now: i64) -> ReviewStamp {
        let saved = self.saved();
        ledger
            .review(id, HOLDER, || Some(self.fresh(&saved, now)))
            .unwrap()
    }
    fn claim(
        &self,
        ledger: &mut ApprovalLedger,
        id: &ApprovalId,
        review: &ReviewStamp,
        now: i64,
    ) -> Result<Submission, ApprovalError> {
        let saved = self.saved();
        ledger.begin_submission(id, HOLDER, review, || Some(self.fresh(&saved, now)))
    }
}

#[test]
fn only_the_authenticated_holder_can_view_or_claim_each_request() {
    let database = Database::new();
    let mut ledger = database.initialize();
    let first = MailSnapshot::new("first-draft", &draft());
    let second = MailSnapshot::new("second-draft", &draft());
    let first_id = first.request(&mut ledger, CREATED, EXPIRES);
    let second_id = second.request(&mut ledger, CREATED, EXPIRES);
    let review = first.review(&ledger, &first_id, CREATED);
    let other_review = second.review(&ledger, &second_id, CREATED);
    let mut other_scope = mailbox_scope();
    other_scope.owner_id = OTHER_HOLDER.to_owned();
    other_scope.mailbox_id = "fictional-second-mailbox".to_owned();
    let other_mailbox = MailSnapshot::with_scope("other-mailbox-draft", &draft(), other_scope);
    let other_id = other_mailbox.request(&mut ledger, CREATED, EXPIRES);
    let unknown = ApprovalId::parse(&"f".repeat(64)).unwrap();
    let saved = first.saved();

    assert_eq!(
        ledger.status(&unknown, HOLDER, CREATED),
        Err(ApprovalError::Denied)
    );
    assert_eq!(
        ledger.status(&first_id, OTHER_HOLDER, CREATED),
        Err(ApprovalError::Denied)
    );
    assert_eq!(
        ledger.review(&first_id, OTHER_HOLDER, || Some(
            first.fresh(&saved, CREATED)
        )),
        Err(ApprovalError::Denied)
    );
    assert_eq!(
        ledger.cancel(&first_id, OTHER_HOLDER, CREATED, Cancellation::Decline),
        Err(ApprovalError::Denied)
    );
    assert_eq!(
        ledger
            .begin_submission(&first_id, OTHER_HOLDER, &review, || Some(
                first.fresh(&saved, CREATED)
            ))
            .unwrap_err(),
        ApprovalError::Denied
    );
    assert_eq!(
        first
            .claim(&mut ledger, &first_id, &other_review, CREATED)
            .unwrap_err(),
        ApprovalError::Denied
    );
    assert_eq!(
        ledger.status(&first_id, HOLDER, CREATED),
        Ok(ApprovalState::Pending)
    );

    assert_eq!(
        ledger.status(&other_id, OTHER_HOLDER, CREATED),
        Ok(ApprovalState::Pending)
    );
    assert_eq!(
        ledger.status(&other_id, HOLDER, CREATED),
        Err(ApprovalError::Denied)
    );
    let submission = first
        .claim(&mut ledger, &first_id, &review, CREATED)
        .unwrap();
    ledger
        .finish(submission, SubmissionOutcome::Accepted)
        .unwrap();
    assert_eq!(
        ledger.status(&first_id, HOLDER, CREATED),
        Ok(ApprovalState::Accepted)
    );
    assert_eq!(
        ledger.status(&second_id, HOLDER, CREATED),
        Ok(ApprovalState::Pending)
    );
}

#[test]
fn request_requires_exact_saved_revision_live_evidence_and_future_expiry() {
    let database = Database::new();
    let mut ledger = database.initialize();
    let snapshot = MailSnapshot::new("unsaved-edit", &draft());
    let saved = snapshot.saved();
    let different_revision = revision(b"fictional unsaved revision");
    assert!(
        ledger
            .request(&different_revision, EXPIRES, || Some(
                snapshot.fresh(&saved, CREATED)
            ))
            .is_err()
    );
    assert!(
        ledger
            .request(&snapshot.reference.revision, EXPIRES, || None)
            .is_err()
    );
    assert!(
        ledger
            .request(&snapshot.reference.revision, CREATED, || Some(
                snapshot.fresh(&saved, CREATED)
            ))
            .is_err()
    );
    let id = snapshot.request(&mut ledger, CREATED, EXPIRES);
    assert_eq!(
        ledger.status(&id, HOLDER, CREATED),
        Ok(ApprovalState::Pending)
    );
}

#[test]
fn each_recipient_list_and_its_order_bind_review_and_submission() {
    let database = Database::new();
    let mut ledger = database.initialize();
    for (case, edit) in [
        (
            "to",
            (|draft: &mut Draft| draft.to[0] = "new-to@approval-fixture.example".to_owned())
                as fn(&mut Draft),
        ),
        ("cc", |draft: &mut Draft| {
            draft.cc[0] = "new-cc@approval-fixture.example".to_owned()
        }),
        ("bcc", |draft: &mut Draft| {
            draft.bcc[0] = "new-bcc@approval-fixture.example".to_owned()
        }),
        ("order", |draft: &mut Draft| draft.to.swap(0, 1)),
        ("visibility", |draft: &mut Draft| {
            draft.cc.append(&mut draft.bcc)
        }),
    ] {
        let original = MailSnapshot::new(case, &draft());
        let id = original.request(&mut ledger, CREATED, EXPIRES);
        let review = original.review(&ledger, &id, CREATED);
        let mut edited_draft = draft();
        edit(&mut edited_draft);
        let edited = MailSnapshot::new(case, &edited_draft);
        let changed = edited.saved();

        assert_eq!(
            ledger.review(&id, HOLDER, || Some(edited.fresh(&changed, CREATED + 1))),
            Err(ApprovalError::Changed),
            "changed recipient snapshot: {case}"
        );
        assert_eq!(
            ledger.status(&id, HOLDER, CREATED + 1),
            Ok(ApprovalState::Pending)
        );
        assert_eq!(
            ledger
                .begin_submission(&id, HOLDER, &review, || Some(
                    edited.fresh(&changed, CREATED + 1)
                ))
                .unwrap_err(),
            ApprovalError::Changed,
            "changed recipient snapshot: {case}"
        );
        ledger = database.open();
        assert_eq!(
            ledger.status(&id, HOLDER, CREATED + 2),
            Ok(ApprovalState::Invalidated)
        );
        assert_eq!(
            original
                .claim(&mut ledger, &id, &review, CREATED + 2)
                .unwrap_err(),
            ApprovalError::Closed
        );
    }
}

#[test]
fn review_binds_grant_identity_and_managed_draft_coordinates() {
    let database = Database::new();
    let mut ledger = database.initialize();
    let other_enrollment = "12345678123456781234567812345678";
    let other_grant = "bcd24273".repeat(8);
    for case in [
        "holder",
        "session",
        "connection",
        "mailbox",
        "folder",
        "folder-epoch",
        "enrollment",
        "grant",
        "root",
        "uid",
    ] {
        let snapshot = MailSnapshot::new(case, &draft());
        let id = snapshot.request(&mut ledger, CREATED, EXPIRES);
        let review = snapshot.review(&ledger, &id, CREATED);
        let mut changed = MailSnapshot::new(case, &draft());
        match case {
            "holder" => changed.scope.owner_id = OTHER_HOLDER.to_owned(),
            "connection" => changed.scope.connection_id = "other-connection".to_owned(),
            "mailbox" => changed.scope.mailbox_id = "other-mailbox".to_owned(),
            "folder" => changed.scope.folder = "Other-Private-Drafts".to_owned(),
            "folder-epoch" => changed.scope.uid_validity = NonZeroU32::new(84).unwrap(),
            "root" => changed.root = operation_id(&DRAFT_KEY, ENROLLMENT, "other-root").unwrap(),
            "uid" => changed.reference.uid = NonZeroU32::new(18).unwrap(),
            _ => {}
        }
        let saved = changed.saved();
        let mut fresh = changed.fresh(&saved, CREATED + 1);
        match case {
            "session" => fresh.session_id = "other-session",
            "enrollment" => fresh.enrollment_id = other_enrollment,
            "grant" => fresh.grant_revision = &other_grant,
            _ => {}
        }
        assert_eq!(
            ledger
                .begin_submission(&id, HOLDER, &review, || Some(fresh))
                .unwrap_err(),
            ApprovalError::Changed,
            "changed current authority or draft coordinate: {case}"
        );
        assert_eq!(
            ledger.status(&id, HOLDER, CREATED + 1),
            Ok(ApprovalState::Invalidated)
        );
    }
}

#[test]
fn missing_authority_invalidates_even_when_status_observed_expiry() {
    for (observed_at, observed_state) in [
        (CREATED + 1, ApprovalState::Pending),
        (EXPIRES, ApprovalState::Expired),
    ] {
        let database = Database::new();
        let mut ledger = database.initialize();
        let snapshot = MailSnapshot::new("withdrawn-authority", &draft());
        let id = snapshot.request(&mut ledger, CREATED, EXPIRES);
        let review = snapshot.review(&ledger, &id, CREATED);

        assert_eq!(
            ledger.review(&id, HOLDER, || None),
            Err(ApprovalError::Changed)
        );
        assert_eq!(ledger.status(&id, HOLDER, observed_at), Ok(observed_state));
        assert_eq!(
            ledger
                .begin_submission(&id, HOLDER, &review, || None)
                .unwrap_err(),
            ApprovalError::Changed
        );
        drop(ledger);
        let mut ledger = database.open();
        assert_eq!(
            ledger.status(&id, HOLDER, observed_at + 1),
            Ok(ApprovalState::Invalidated)
        );
        assert_eq!(
            snapshot
                .claim(&mut ledger, &id, &review, observed_at + 1)
                .unwrap_err(),
            ApprovalError::Closed
        );
    }
}

#[test]
fn decline_and_withdraw_close_each_id_without_using_its_review_for_a_new_request() {
    let database = Database::new();
    let mut ledger = database.initialize();
    for (case, action, state) in [
        ("decline", Cancellation::Decline, ApprovalState::Declined),
        ("withdraw", Cancellation::Withdraw, ApprovalState::Withdrawn),
    ] {
        let snapshot = MailSnapshot::new(case, &draft());
        let id = snapshot.request(&mut ledger, CREATED, EXPIRES);
        let review = snapshot.review(&ledger, &id, CREATED);
        ledger.cancel(&id, HOLDER, CREATED + 1, action).unwrap();
        assert_eq!(ledger.status(&id, HOLDER, CREATED + 1), Ok(state));
        assert_eq!(
            snapshot
                .claim(&mut ledger, &id, &review, CREATED + 1)
                .unwrap_err(),
            ApprovalError::Closed
        );
        let replacement = snapshot.request(&mut ledger, CREATED + 2, EXPIRES);
        assert_ne!(replacement, id);
        assert_eq!(
            snapshot
                .claim(&mut ledger, &replacement, &review, CREATED + 2)
                .unwrap_err(),
            ApprovalError::Denied
        );
        assert_eq!(
            ledger.status(&replacement, HOLDER, CREATED + 2),
            Ok(ApprovalState::Pending)
        );
    }
}

#[test]
fn creation_and_exclusive_expiry_bound_approval() {
    let database = Database::new();
    let mut ledger = database.initialize();
    let snapshot = MailSnapshot::new("time-window", &draft());
    let id = snapshot.request(&mut ledger, CREATED, EXPIRES);
    let saved = snapshot.saved();

    assert!(
        ledger
            .review(&id, HOLDER, || Some(snapshot.fresh(&saved, CREATED - 1)))
            .is_err()
    );
    assert!(
        ledger
            .cancel(&id, HOLDER, CREATED - 1, Cancellation::Withdraw)
            .is_err()
    );
    let review = snapshot.review(&ledger, &id, CREATED);
    assert!(
        snapshot
            .claim(&mut ledger, &id, &review, CREATED - 1)
            .is_err()
    );
    snapshot.review(&ledger, &id, EXPIRES - 1);
    assert_eq!(
        ledger.status(&id, HOLDER, EXPIRES),
        Ok(ApprovalState::Expired)
    );
    assert_eq!(
        ledger.review(&id, HOLDER, || Some(snapshot.fresh(&saved, EXPIRES))),
        Err(ApprovalError::Closed)
    );
    assert_eq!(
        snapshot
            .claim(&mut ledger, &id, &review, EXPIRES)
            .unwrap_err(),
        ApprovalError::Closed
    );
    let replacement = snapshot.request(&mut ledger, EXPIRES, EXPIRES + 60);
    assert_ne!(replacement, id);
    assert_eq!(
        ledger.status(&id, HOLDER, EXPIRES),
        Ok(ApprovalState::Expired)
    );
}

#[test]
fn simultaneous_claims_get_one_token_total() {
    let database = Database::new();
    let mut ledger = database.initialize();
    let snapshot = MailSnapshot::new("concurrent-approval", &draft());
    let id = snapshot.request(&mut ledger, CREATED, EXPIRES);
    let review = snapshot.review(&ledger, &id, CREATED);
    let barrier = Barrier::new(2);
    let first_connection = database.connection();
    let second_connection = database.connection();
    let attempt = |connection| {
        let approvals = ApprovalLedger::open(connection, &LEDGER_KEY);
        barrier.wait();
        snapshot
            .claim(&mut approvals.unwrap(), &id, &review, CREATED + 1)
            .map(drop)
    };
    let (first, second) = thread::scope(|threads| {
        let first = threads.spawn(|| attempt(first_connection));
        let second = threads.spawn(|| attempt(second_connection));
        (first.join().unwrap(), second.join().unwrap())
    });
    assert_ne!(first.is_ok(), second.is_ok());
    assert_eq!(
        ledger.status(&id, HOLDER, CREATED + 2),
        Ok(ApprovalState::OutcomeUnknown)
    );
}

#[test]
fn withdrawal_and_claim_cannot_both_commit() {
    let database = Database::new();
    let mut ledger = database.initialize();
    let snapshot = MailSnapshot::new("concurrent-withdrawal", &draft());
    let id = snapshot.request(&mut ledger, CREATED, EXPIRES);
    let review = snapshot.review(&ledger, &id, CREATED);
    let barrier = Barrier::new(2);
    let claim_connection = database.connection();
    let withdrawal_connection = database.connection();
    let (claim, withdrawal) = thread::scope(|threads| {
        let claim = threads.spawn(|| {
            let approvals = ApprovalLedger::open(claim_connection, &LEDGER_KEY);
            barrier.wait();
            snapshot
                .claim(&mut approvals.unwrap(), &id, &review, CREATED + 1)
                .map(drop)
        });
        let withdrawal = threads.spawn(|| {
            let approvals = ApprovalLedger::open(withdrawal_connection, &LEDGER_KEY);
            barrier.wait();
            approvals
                .unwrap()
                .cancel(&id, HOLDER, CREATED + 1, Cancellation::Withdraw)
        });
        (claim.join().unwrap(), withdrawal.join().unwrap())
    });
    assert_ne!(claim.is_ok(), withdrawal.is_ok());
    let expected = if claim.is_ok() {
        ApprovalState::OutcomeUnknown
    } else {
        ApprovalState::Withdrawn
    };
    assert_eq!(ledger.status(&id, HOLDER, CREATED + 2), Ok(expected));
}

#[test]
fn a_lost_claim_survives_restart_and_blocks_a_new_session_and_revision_at_that_root() {
    let database = Database::new();
    let mut ledger = database.initialize();
    let snapshot = MailSnapshot::new("abandoned-submission", &draft());
    let id = snapshot.request(&mut ledger, CREATED, EXPIRES);
    let review = snapshot.review(&ledger, &id, CREATED);
    let mut edited_draft = draft();
    edited_draft.body.push_str(" with a fictional edit");
    let edited = MailSnapshot::new("abandoned-submission", &edited_draft);
    let edited_saved = edited.saved();

    let duplicate = |now| {
        let mut fresh = edited.fresh(&edited_saved, now);
        fresh.session_id = "fictional-new-session";
        fresh.grant_revision = "4ab8c9014ab8c9014ab8c9014ab8c9014ab8c9014ab8c9014ab8c9014ab8c901";
        Some(fresh)
    };
    assert_eq!(
        ledger.request(&edited.reference.revision, EXPIRES, || duplicate(
            CREATED + 1
        )),
        Err(ApprovalError::AlreadyRequested)
    );
    {
        let _lost = snapshot
            .claim(&mut ledger, &id, &review, CREATED + 2)
            .unwrap();
        assert_eq!(
            ledger.status(&id, HOLDER, CREATED + 2),
            Ok(ApprovalState::OutcomeUnknown)
        );
    }
    drop(ledger);
    assert!(ApprovalLedger::open(database.connection(), &[0x69; 32]).is_err());
    let mut ledger = database.open();

    assert_eq!(
        ledger.status(&id, HOLDER, EXPIRES),
        Ok(ApprovalState::OutcomeUnknown)
    );
    assert_eq!(
        snapshot
            .claim(&mut ledger, &id, &review, EXPIRES)
            .unwrap_err(),
        ApprovalError::Closed
    );
    assert_eq!(
        ledger.request(&edited.reference.revision, EXPIRES + 60, || duplicate(
            EXPIRES
        )),
        Err(ApprovalError::AlreadyRequested)
    );
}

#[test]
fn settlement_distinguishes_definite_rejection_from_acceptance_and_ambiguity() {
    let database = Database::new();
    let mut ledger = database.initialize();
    for (case, outcome, state) in [
        (
            "accepted",
            SubmissionOutcome::Accepted,
            ApprovalState::Accepted,
        ),
        (
            "rejected",
            SubmissionOutcome::Rejected,
            ApprovalState::Rejected,
        ),
        (
            "unknown",
            SubmissionOutcome::Unknown,
            ApprovalState::OutcomeUnknown,
        ),
    ] {
        let snapshot = MailSnapshot::new(case, &draft());
        let id = snapshot.request(&mut ledger, CREATED, EXPIRES);
        let review = snapshot.review(&ledger, &id, CREATED);
        let saved = snapshot.saved();
        let submission = snapshot
            .claim(&mut ledger, &id, &review, CREATED + 1)
            .unwrap();
        ledger.finish(submission, outcome).unwrap();
        ledger = database.open();
        assert_eq!(ledger.status(&id, HOLDER, CREATED + 2), Ok(state));
        assert_eq!(
            snapshot
                .claim(&mut ledger, &id, &review, CREATED + 2)
                .unwrap_err(),
            ApprovalError::Closed
        );
        let replacement = ledger.request(&snapshot.reference.revision, EXPIRES, || {
            Some(snapshot.fresh(&saved, CREATED + 2))
        });
        if state == ApprovalState::Rejected {
            assert_ne!(replacement.unwrap(), id);
        } else {
            assert_eq!(replacement, Err(ApprovalError::AlreadyRequested));
        }
    }
}

#[test]
fn sqlite_storage_and_debug_output_keep_private_values_out_of_cleartext() {
    let database = Database::new();
    let mut ledger = database.initialize();
    let draft = draft();
    let snapshot = MailSnapshot::new("private-approval", &draft);
    let id = snapshot.request(&mut ledger, CREATED, EXPIRES);
    let review = snapshot.review(&ledger, &id, CREATED);
    let secrets = [
        id.as_str(),
        review.as_str(),
        HOLDER,
        SESSION,
        ENROLLMENT,
        GRANT,
        SENDER,
        &snapshot.scope.connection_id,
        &snapshot.scope.mailbox_id,
        &snapshot.scope.folder,
        &snapshot.root,
        &snapshot.message_id,
        &snapshot.reference.revision,
        &draft.subject,
        &draft.body,
        &draft.to[0],
        &draft.to[1],
        &draft.cc[0],
        &draft.bcc[0],
    ];
    database.assert_absent(&secrets);
    let submission = snapshot
        .claim(&mut ledger, &id, &review, CREATED + 1)
        .unwrap();
    let debug = format!("{id:?} {review:?} {submission:?}");
    for (index, secret) in secrets.iter().enumerate() {
        assert!(
            !debug.contains(*secret),
            "synthetic private value {index} appeared in Debug"
        );
    }
    ledger
        .finish(submission, SubmissionOutcome::Unknown)
        .unwrap();
    drop(ledger);
    database.assert_absent(&secrets);
}

#[test]
fn saved_snapshot_rejects_invalid_identity_revision_and_message_shape() {
    let snapshot = MailSnapshot::new("snapshot-admission", &draft());
    let saved = snapshot.saved();
    assert_eq!(saved.sender(), SENDER);
    assert_eq!(saved.draft().bcc, draft().bcc);

    let other = MailSnapshot::new("different-message", &draft());
    let invalid_request = Reference {
        request_id: "invalid request".to_owned(),
        uid: snapshot.reference.uid,
        revision: snapshot.reference.revision.clone(),
    };
    let wrong_revision = Reference {
        request_id: snapshot.reference.request_id.clone(),
        uid: snapshot.reference.uid,
        revision: other.reference.revision,
    };
    for (case, root, reference, sender, marker) in [
        (
            "malformed root",
            "invalid root",
            &snapshot.reference,
            SENDER,
            snapshot.message_id.as_str(),
        ),
        (
            "malformed request identifier",
            snapshot.root.as_str(),
            &invalid_request,
            SENDER,
            snapshot.message_id.as_str(),
        ),
        (
            "wrong revision",
            snapshot.root.as_str(),
            &wrong_revision,
            SENDER,
            snapshot.message_id.as_str(),
        ),
        (
            "wrong sender",
            snapshot.root.as_str(),
            &snapshot.reference,
            "other-sender@approval-fixture.example",
            snapshot.message_id.as_str(),
        ),
        (
            "wrong marker",
            snapshot.root.as_str(),
            &snapshot.reference,
            SENDER,
            other.message_id.as_str(),
        ),
    ] {
        assert!(
            SavedDraft::new(root, reference, sender, marker, &snapshot.source).is_none(),
            "admitted a saved draft with {case}"
        );
    }

    let source = std::str::from_utf8(&snapshot.source).unwrap();
    let (headers, body) = source
        .split_once("\r\n\r\n")
        .or_else(|| source.split_once("\n\n"))
        .unwrap();
    let without_headers = |names: &[&str]| {
        headers
            .lines()
            .filter(|header| {
                let name = header.split_once(':').map_or("", |(name, _)| name);
                !names
                    .iter()
                    .any(|excluded| name.eq_ignore_ascii_case(excluded))
            })
            .collect::<Vec<_>>()
            .join("\r\n")
    };
    let no_recipients = without_headers(&["To", "Cc", "Bcc"]);
    let attachment_headers =
        without_headers(&["MIME-Version", "Content-Type", "Content-Transfer-Encoding"]);
    let attachment = format!(
        "{attachment_headers}\r\nMIME-Version: 1.0\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=fictional.bin\r\nContent-Transfer-Encoding: base64\r\n\r\nZmljdGlvbmFs\r\n"
    );
    for (case, source) in [
        ("no recipients", format!("{no_recipients}\r\n\r\n{body}")),
        ("an attachment", attachment),
    ] {
        let source = source.as_bytes();
        let reference = Reference {
            request_id: snapshot.reference.request_id.clone(),
            uid: snapshot.reference.uid,
            revision: revision(source),
        };
        assert!(
            SavedDraft::new(
                &snapshot.root,
                &reference,
                SENDER,
                &snapshot.message_id,
                source
            )
            .is_none(),
            "admitted a saved draft with {case}"
        );
    }
}

#[test]
fn saved_snapshot_rejects_canonical_forward_with_recipients() {
    let draft = draft();
    let snapshot = MailSnapshot::new("forward-admission", &draft);
    let saved = snapshot.saved();
    assert_eq!(saved.draft().to, draft.to);
    assert_eq!(saved.draft().cc, draft.cc);
    assert_eq!(saved.draft().bcc, draft.bcc);

    let source = std::str::from_utf8(&snapshot.source).unwrap();
    let (preceding_headers, subject_and_body) = source
        .split_once("\r\nSubject: ")
        .expect("canonical fixture places Subject after recipients");
    let lineage = "a".repeat(64);
    let forward_source = format!(
        "{preceding_headers}\r\nX-Ponsonby-Forward: {lineage}\r\nSubject: {subject_and_body}"
    );
    let forward_source = forward_source.as_bytes();
    let reference = Reference {
        request_id: snapshot.reference.request_id.clone(),
        uid: snapshot.reference.uid,
        revision: revision(forward_source),
    };
    assert!(
        SavedDraft::new(
            &snapshot.root,
            &reference,
            SENDER,
            &snapshot.message_id,
            forward_source
        )
        .is_none(),
        "admitted a canonical forward to send approval"
    );
}

fn existing_approval_table(connection: &Connection) -> String {
    let name: String = connection
        .query_row(
            "SELECT name FROM main.sqlite_schema
             WHERE type = 'table' AND name NOT GLOB 'sqlite_*'
             ORDER BY name LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    format!("\"{}\"", name.replace('"', "\"\""))
}

#[test]
fn opening_refuses_unexpected_objects_or_altered_tables_at_the_same_version() {
    for add_object in [true, false] {
        let database = Database::new();
        drop(database.initialize());
        drop(database.open());

        let connection = database.connection();
        let version: i64 = connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        let schema_change = if add_object {
            "CREATE TABLE fixture_extra_table (fixture_column TEXT)".to_owned()
        } else {
            let table = existing_approval_table(&connection);
            format!("ALTER TABLE {table} ADD COLUMN fixture_extra_column TEXT")
        };
        connection.execute(&schema_change, []).unwrap();
        let unchanged_version: i64 = connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(unchanged_version, version);

        assert!(
            ApprovalLedger::open(connection, &LEDGER_KEY).is_err(),
            "opening accepted changed schema with add_object={add_object}"
        );
    }
}

#[test]
fn opening_refuses_a_temp_shadow_or_an_extra_attached_database() {
    let database = Database::new();
    drop(database.initialize());

    let connection = database.connection();
    let table = existing_approval_table(&connection);
    connection
        .execute(
            &format!("CREATE TEMP TABLE {table} (fixture_column TEXT)"),
            [],
        )
        .unwrap();
    assert!(ApprovalLedger::open(connection, &LEDGER_KEY).is_err());

    let connection = database.connection();
    connection
        .execute("ATTACH DATABASE ':memory:' AS fixture_attachment", [])
        .unwrap();
    assert!(ApprovalLedger::open(connection, &LEDGER_KEY).is_err());

    drop(database.open());
}

#[test]
fn an_open_connection_cannot_request_or_claim_after_external_schema_change() {
    let database = Database::new();
    let mut claim_ledger = database.initialize();
    let pending = MailSnapshot::new("schema-change-pending", &draft());
    let id = pending.request(&mut claim_ledger, CREATED, EXPIRES);
    let review = pending.review(&claim_ledger, &id, CREATED);
    let mut request_ledger = database.open();
    let candidate = MailSnapshot::new("schema-change-candidate", &draft());
    let saved = candidate.saved();

    let editor = database.connection();
    editor
        .execute("CREATE TABLE fixture_extra_table (fixture_column TEXT)", [])
        .unwrap();
    assert!(
        request_ledger
            .request(&candidate.reference.revision, EXPIRES, || {
                Some(candidate.fresh(&saved, CREATED + 1))
            })
            .is_err()
    );
    assert!(
        pending
            .claim(&mut claim_ledger, &id, &review, CREATED + 1)
            .is_err()
    );
    drop(request_ledger);
    drop(claim_ledger);

    editor
        .execute("DROP TABLE fixture_extra_table", [])
        .unwrap();
    let mut ledger = database.open();
    assert_eq!(
        ledger.status(&id, HOLDER, CREATED + 2),
        Ok(ApprovalState::Pending)
    );
    candidate.request(&mut ledger, CREATED + 2, EXPIRES);
}

#[test]
fn failed_settlement_keeps_the_claim_unknown_after_a_clean_reopen() {
    let database = Database::new();
    let mut ledger = database.initialize();
    let snapshot = MailSnapshot::new("failed-settlement", &draft());
    let id = snapshot.request(&mut ledger, CREATED, EXPIRES);
    let review = snapshot.review(&ledger, &id, CREATED);
    let submission = snapshot
        .claim(&mut ledger, &id, &review, CREATED + 1)
        .unwrap();

    let editor = database.connection();
    editor
        .execute("CREATE TABLE fixture_extra_table (fixture_column TEXT)", [])
        .unwrap();
    assert!(
        ledger
            .finish(submission, SubmissionOutcome::Accepted)
            .is_err()
    );
    drop(ledger);

    editor
        .execute("DROP TABLE fixture_extra_table", [])
        .unwrap();
    let mut ledger = database.open();
    assert_eq!(
        ledger.status(&id, HOLDER, CREATED + 2),
        Ok(ApprovalState::OutcomeUnknown)
    );
    assert_eq!(
        snapshot
            .claim(&mut ledger, &id, &review, CREATED + 2)
            .unwrap_err(),
        ApprovalError::Closed
    );
    let saved = snapshot.saved();
    assert_eq!(
        ledger.request(&snapshot.reference.revision, EXPIRES, || {
            Some(snapshot.fresh(&saved, CREATED + 2))
        }),
        Err(ApprovalError::AlreadyRequested)
    );
}
