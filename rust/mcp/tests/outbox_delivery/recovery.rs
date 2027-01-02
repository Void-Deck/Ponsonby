// SPDX-License-Identifier: AGPL-3.0-only

#[path = "recovery/encrypted.rs"]
mod encrypted;
#[allow(dead_code)]
#[path = "../passkey_enrollment/fixture.rs"]
mod passkey_fixture;

use super::recovery_fixture::{
    RecoveryDirectories, assert_unavailable, copy_contents, private_directory,
};
use super::{
    ApprovalError, ApprovalState, EXPIRES, HOLDER, MAIL_FROM_ACCEPTED, NOW, SMTP_BUDGET, Snapshot,
    Step, SubmissionOutcome, TemporaryDirectory, assert_replay_closed, assert_state, endpoint,
    peer, through_data,
};
use ponsonby_mcp::outbox::approval::ApprovalStorage;
use std::fs;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _, symlink};
use std::time::Duration;

const REGRANTED: &str = "6d4b8c916d4b8c916d4b8c916d4b8c916d4b8c916d4b8c916d4b8c916d4b8c91";

#[tokio::test]
async fn preclaim_snapshot_cannot_resend_after_smtp_acceptance() {
    assert_delivery_cannot_be_replayed(
        Some(b"250 synthetic peer queued the message\r\n"),
        SubmissionOutcome::Accepted,
        ApprovalState::Accepted,
    )
    .await;
}

#[tokio::test]
async fn preclaim_snapshot_cannot_resend_when_the_final_reply_was_lost() {
    assert_delivery_cannot_be_replayed(
        None,
        SubmissionOutcome::Unknown,
        ApprovalState::OutcomeUnknown,
    )
    .await;
}

async fn assert_delivery_cannot_be_replayed(
    reply: Option<&'static [u8]>,
    expected_outcome: SubmissionOutcome,
    expected_state: ApprovalState,
) {
    let directory = TemporaryDirectory::new();
    let paths = RecoveryDirectories::new(&directory.0);
    paths.initialize();

    let mut storage = paths.open();
    let draft_key = "claimed-after-the-backup";
    let draft = Snapshot::new(draft_key, "Fictional approval recovery");
    let pending = draft
        .request(storage.ledger())
        .expect("request approval before backup");
    let old_review = draft.review(storage.ledger(), &pending);
    assert_state(storage.ledger(), &pending, ApprovalState::Pending);
    storage
        .shutdown()
        .expect("stop before copying the preclaim snapshot");
    let stale = private_directory(&paths.root, "preclaim-snapshot");
    copy_contents(&paths.state, &stale);

    let mut storage = paths.open();
    assert_state(storage.ledger(), &pending, ApprovalState::Invalidated);
    assert_replay_closed(&draft, storage.ledger(), &pending, &old_review).await;

    let id = draft
        .request(storage.ledger())
        .expect("a fresh review can approve the unsent draft");
    assert_ne!(id, pending);
    let review = draft.review(storage.ledger(), &id);
    let mut steps = through_data(&draft, MAIL_FROM_ACCEPTED);
    if let Some(reply) = reply {
        steps.extend([
            Step::Reply(reply),
            Step::CloseWithin(Duration::from_secs(2)),
        ]);
    }
    let (port, peer) = peer::start(steps).await;
    assert_eq!(
        draft
            .submit(storage.ledger(), &id, &review, &endpoint(port, SMTP_BUDGET))
            .await,
        Ok(expected_outcome)
    );
    peer::finish(peer).await;
    assert_state(storage.ledger(), &id, expected_state);
    let holder_key = passkey_fixture::Credential::new([153, 154, 155, 156]);
    passkey_fixture::enroll(storage.passkeys(), passkey_fixture::owner_a, &holder_key);
    storage
        .shutdown()
        .expect("checkpoint the claim after SMTP settles");

    let latest = paths.root.join("latest-state");
    fs::rename(&paths.state, &latest).expect("preserve the current stopped state for recovery");
    let original_host = private_directory(&paths.root, "state");
    copy_contents(&stale, &original_host);
    assert_unavailable(
        ApprovalStorage::open(&original_host, &paths.anchor, paths.owner),
        "restoring the preclaim state on the original host",
    );

    let replacement_host = private_directory(&paths.root, "replacement-host");
    let stale_state = private_directory(&replacement_host, "stale");
    copy_contents(&stale, &stale_state);
    assert_unavailable(
        ApprovalStorage::open(&stale_state, &paths.anchor, paths.owner),
        "restoring the preclaim state on a replacement host",
    );

    assert!(
        fs::read(stale.join("holder-passkeys")).expect("read preclaim pairings")
            != fs::read(latest.join("holder-passkeys")).expect("read current pairings"),
        "the mixed fixture must contain a pairing record newer than its ledger"
    );
    let mixed = private_directory(&replacement_host, "mixed");
    copy_contents(&latest, &mixed);
    fs::copy(
        stale.join("approvals.sqlite"),
        mixed.join("approvals.sqlite"),
    )
    .expect("restore only the private preclaim ledger");
    assert_unavailable(
        ApprovalStorage::open(&mixed, &paths.anchor, paths.owner),
        "mixing the preclaim ledger with current pairings",
    );

    let recovered = private_directory(&replacement_host, "state");
    copy_contents(&latest, &recovered);
    let missing_anchor = replacement_host.join("unavailable-anchor");
    assert_unavailable(
        ApprovalStorage::open(&recovered, &missing_anchor, paths.owner),
        "losing the original anchor even with a current snapshot",
    );

    let mut recovered = ApprovalStorage::open(&recovered, &paths.anchor, paths.owner)
        .expect("the exact stopped snapshot opens against the original current anchor");
    assert_state(recovered.ledger(), &id, expected_state);
    assert_state(recovered.ledger(), &pending, ApprovalState::Invalidated);
    assert_replay_closed(&draft, recovered.ledger(), &pending, &old_review).await;
    assert_replay_closed(&draft, recovered.ledger(), &id, &review).await;

    let edited = Snapshot::new(draft_key, "Fictional edit after regrant");
    assert_eq!(edited.reference.request_id, draft.reference.request_id);
    assert_ne!(edited.reference.revision, draft.reference.revision);
    let saved = edited.saved();
    assert_eq!(
        recovered
            .ledger()
            .request(&edited.reference.revision, EXPIRES, || {
                let mut fresh = edited.fresh(&saved);
                fresh.session_id = "fictional-replacement-session";
                fresh.grant_revision = REGRANTED;
                Some(fresh)
            }),
        Err(ApprovalError::AlreadyRequested),
        "a fresh grant and draft edit cannot make a claimed root eligible again"
    );
    Snapshot::new("unclaimed-after-recovery", "Fictional unclaimed draft")
        .request(recovered.ledger())
        .expect("the restored service can request approval for a different unsent draft");
    recovered
        .shutdown()
        .expect("checkpoint the recovered service");
}

#[tokio::test]
async fn an_unsettled_claim_survives_stopped_recovery_and_a_new_grant() {
    let directory = TemporaryDirectory::new();
    let paths = RecoveryDirectories::new(&directory.0);
    paths.initialize();

    let mut storage = paths.open();
    let draft_key = "unsettled-before-shutdown";
    let draft = Snapshot::new(draft_key, "Fictional unsettled submission");
    let id = draft
        .request(storage.ledger())
        .expect("request approval for the draft");
    let review = draft.review(storage.ledger(), &id);
    let saved = draft.saved();
    {
        let _submission = storage
            .ledger()
            .begin_submission(&id, HOLDER, &review, || Some(draft.fresh(&saved)))
            .expect("commit the claim before a submission result is known");
    }
    assert_state(storage.ledger(), &id, ApprovalState::OutcomeUnknown);
    storage.shutdown().expect("checkpoint the unsettled claim");

    let restored = private_directory(&paths.root, "restored-state");
    copy_contents(&paths.state, &restored);
    let mut recovered = ApprovalStorage::open(&restored, &paths.anchor, paths.owner)
        .expect("open the exact stopped snapshot against the live anchor");
    assert_state(recovered.ledger(), &id, ApprovalState::OutcomeUnknown);

    let edited = Snapshot::new(draft_key, "Fictional edit after renewed grant");
    assert_eq!(edited.reference.request_id, draft.reference.request_id);
    assert_ne!(edited.reference.revision, draft.reference.revision);
    let edited_saved = edited.saved();
    assert_eq!(
        recovered
            .ledger()
            .request(&edited.reference.revision, EXPIRES, || {
                let mut fresh = edited.fresh(&edited_saved);
                fresh.session_id = "fictional-replacement-session";
                fresh.grant_revision = REGRANTED;
                Some(fresh)
            }),
        Err(ApprovalError::AlreadyRequested),
        "regrant cannot reopen a root whose submission outcome is unknown"
    );
    assert!(matches!(
        recovered
            .ledger()
            .begin_submission(&id, HOLDER, &review, || {
                let mut fresh = draft.fresh(&saved);
                fresh.session_id = "fictional-replacement-session";
                fresh.grant_revision = REGRANTED;
                Some(fresh)
            }),
        Err(ApprovalError::Closed)
    ));
    assert_replay_closed(&draft, recovered.ledger(), &id, &review).await;
    assert_state(recovered.ledger(), &id, ApprovalState::OutcomeUnknown);
    recovered.shutdown().expect("stop the recovered service");
}

#[test]
fn failed_shutdown_cannot_be_recovered_by_returning_a_missing_state_file() {
    let directory = TemporaryDirectory::new();
    let paths = RecoveryDirectories::new(&directory.0);
    paths.initialize();

    let storage = paths.open();
    let pairing_file = paths.state.join("holder-passkeys");
    let displaced = paths.root.join("displaced-pairings");
    fs::rename(&pairing_file, &displaced).expect("simulate a missing state file at shutdown");
    assert!(
        storage.shutdown().is_err(),
        "an incomplete state cannot produce a stopped checkpoint"
    );
    assert!(
        !pairing_file.exists(),
        "the failed shutdown must not recreate the missing pairing record"
    );

    fs::rename(&displaced, &pairing_file).expect("return the original pairing file offline");
    assert_unavailable(
        ApprovalStorage::open(&paths.state, &paths.anchor, paths.owner),
        "restoring the missing file after a failed shutdown",
    );
}

#[test]
fn an_active_or_interrupted_service_cannot_be_opened_again() {
    let directory = TemporaryDirectory::new();
    let paths = RecoveryDirectories::new(&directory.0);
    paths.initialize();

    let storage = paths.open();
    assert_unavailable(
        ApprovalStorage::open(&paths.state, &paths.anchor, paths.owner),
        "a second open while the service is active",
    );
    storage
        .shutdown()
        .expect("explicit shutdown makes the state resumable");

    let interrupted = paths.open();
    drop(interrupted);
    assert_unavailable(
        ApprovalStorage::open(&paths.state, &paths.anchor, paths.owner),
        "dropping the service without a checkpoint",
    );
    assert_unavailable(
        ApprovalStorage::open(&paths.state, &paths.anchor, paths.owner),
        "attempting another open after the interrupted service was rejected",
    );
}

#[test]
fn missing_storage_halves_and_stale_anchor_are_not_repaired() {
    let directory = TemporaryDirectory::new();
    let paths = RecoveryDirectories::new(&directory.0);
    paths.initialize();
    let stale_anchor = private_directory(&paths.root, "stale-anchor");
    copy_contents(&paths.anchor, &stale_anchor);

    let mut current = paths.open();
    let draft = Snapshot::new("change-the-checkpoint", "Fictional approval");
    let id = draft
        .request(current.ledger())
        .expect("change the approval state");
    assert_state(current.ledger(), &id, ApprovalState::Pending);
    current
        .shutdown()
        .expect("record current state before tests");

    assert_unavailable(
        ApprovalStorage::open(&paths.state, &stale_anchor, paths.owner),
        "presenting a stale anchor with current state",
    );

    let state_only = private_directory(&paths.root, "state-only");
    copy_contents(&paths.state, &state_only);
    let no_proof = private_directory(&paths.root, "empty-anchor");
    assert_unavailable(
        ApprovalStorage::open(&state_only, &no_proof, paths.owner),
        "losing only the anchor",
    );
    assert!(ApprovalStorage::initialize(&state_only, &no_proof, paths.owner).is_err());
    assert!(fs::read_dir(&no_proof).unwrap().next().is_none());

    let no_state = private_directory(&paths.root, "empty-state");
    assert_unavailable(
        ApprovalStorage::open(&no_state, &paths.anchor, paths.owner),
        "losing only the state",
    );
    assert!(ApprovalStorage::initialize(&no_state, &paths.anchor, paths.owner).is_err());
    assert!(fs::read_dir(&no_state).unwrap().next().is_none());

    let mut current = paths.open();
    assert_eq!(
        current.ledger().status(&id, super::HOLDER, NOW),
        Ok(ApprovalState::Invalidated)
    );
    current
        .shutdown()
        .expect("the current pair was left usable");
}

#[test]
fn approval_storage_rejects_unsafe_paths_and_sqlite_sidecars() {
    let directory = TemporaryDirectory::new();
    let paths = RecoveryDirectories::new(&directory.0);
    paths.initialize();
    paths
        .open()
        .shutdown()
        .expect("stop before altering file metadata");

    let linked_state = paths.root.join("linked-state");
    symlink(&paths.state, &linked_state).expect("create an unsafe state alias");
    assert_unavailable(
        ApprovalStorage::open(&linked_state, &paths.anchor, paths.owner),
        "a symlink in place of the state directory",
    );
    let linked_anchor = paths.root.join("linked-anchor");
    symlink(&paths.anchor, &linked_anchor).expect("create an unsafe anchor alias");
    assert_unavailable(
        ApprovalStorage::open(&paths.state, &linked_anchor, paths.owner),
        "a symlink in place of the anchor directory",
    );

    let database = paths.state.join("approvals.sqlite");
    let metadata = fs::symlink_metadata(&database).expect("inspect the approval database");
    assert_eq!(metadata.mode() & 0o777, 0o600);
    assert_eq!(metadata.nlink(), 1);
    fs::set_permissions(&database, fs::Permissions::from_mode(0o640))
        .expect("make the approval database accessible to its group");
    assert_unavailable(
        ApprovalStorage::open(&paths.state, &paths.anchor, paths.owner),
        "a database with group access",
    );
    fs::set_permissions(&database, fs::Permissions::from_mode(0o600))
        .expect("return the database to private mode");

    let second_link = paths.root.join("additional-database-link");
    fs::hard_link(&database, &second_link).expect("make a second link to the database");
    assert_unavailable(
        ApprovalStorage::open(&paths.state, &paths.anchor, paths.owner),
        "a database with multiple hard links",
    );
    fs::remove_file(&second_link).expect("remove the test hard link");

    for name in [
        "approvals.sqlite-journal",
        "approvals.sqlite-wal",
        "approvals.sqlite-shm",
    ] {
        let sidecar = paths.state.join(name);
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&sidecar)
            .expect("create an unexpected SQLite sidecar");
        assert_unavailable(
            ApprovalStorage::open(&paths.state, &paths.anchor, paths.owner),
            name,
        );
        fs::remove_file(&sidecar).expect("the refused open left the sidecar untouched");
    }

    paths
        .open()
        .shutdown()
        .expect("open after removing the unsafe test inputs");
}
