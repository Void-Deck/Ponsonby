// SPDX-License-Identifier: AGPL-3.0-only

#[path = "outbox/compatibility.rs"]
mod compatibility;
#[path = "outbox/peer.rs"]
mod peer;

use std::cell::Cell;

use ponsonby_mcp::outbox::{
    Authority, ClaimOutcome, Draft, MAX_MESSAGE_BYTES, SaveOutcome, Selection, operation_id,
};

use peer::{AppendReceipt, Ledger, MailboxCall, RecordingMailbox, core, draft, uid};

const ROOT: &str = "draft-root-001";
const EDIT: &str = "draft-edit-001";
const ANOTHER: &str = "draft-root-002";

fn saved(outcome: SaveOutcome) -> (String, String) {
    match outcome {
        SaveOutcome::Saved {
            reference,
            revision,
        } => (reference, revision),
        SaveOutcome::Conflict => panic!("save conflicted"),
        SaveOutcome::Unknown => panic!("save outcome was unknown"),
        SaveOutcome::Unavailable => panic!("save was unavailable"),
    }
}

fn assert_draft(actual: &Draft, expected: &Draft) {
    assert_eq!(actual.subject, expected.subject);
    assert_eq!(actual.body, expected.body);
    assert_eq!(actual.to, expected.to);
    assert_eq!(actual.cc, expected.cc);
    assert_eq!(actual.bcc, expected.bcc);
}

#[test]
fn original_handle_reopens_the_latest_version_and_preserves_previous_native_messages() {
    let ledger = Ledger::new();
    let mut mailbox = RecordingMailbox::new();
    let first = draft("First draft");
    let (reference, original_revision) =
        saved(core(&ledger).save(&mut mailbox, ROOT, &first, None, None));
    let original = mailbox.drafts[&uid(51)].clone();

    let mut second = draft("Revised draft");
    second.body = "New draft café 🦉\n".into();
    second.bcc.clear();
    let (edit_reference, edited_revision) = saved(core(&ledger).save(
        &mut mailbox,
        EDIT,
        &second,
        Some(&reference),
        Some(&original_revision),
    ));
    assert_eq!(edit_reference, reference);
    assert_ne!(edited_revision, original_revision);
    assert_eq!(mailbox.appends, 2);
    assert_eq!(mailbox.drafts[&uid(51)], original);
    assert_ne!(mailbox.drafts[&uid(52)].source, original.source);
    assert_eq!(mailbox.drafts[&uid(52)].flags, ["\\Draft"]);

    let reopened = core(&ledger)
        .open(&mut mailbox, &reference)
        .expect("original reference reopens the latest confirmed version");
    assert_eq!(reopened.revision, edited_revision);
    assert_draft(&reopened.draft, &second);
    assert_eq!(mailbox.drafts[&uid(51)], original);
    assert_eq!(mailbox.appends, 2);
}

#[test]
fn retries_recover_their_own_revision_without_appending_or_reverting_the_head() {
    let ledger = Ledger::new();
    let mut mailbox = RecordingMailbox::new();
    let initial = draft("Initial");
    let revised = draft("Revised");
    let (reference, first_revision) =
        saved(core(&ledger).save(&mut mailbox, ROOT, &initial, None, None));
    let (edit_reference, revised_revision) = saved(core(&ledger).save(
        &mut mailbox,
        EDIT,
        &revised,
        Some(&reference),
        Some(&first_revision),
    ));

    assert_eq!(
        saved(core(&ledger).save(&mut mailbox, ROOT, &initial, None, None)),
        (reference.clone(), first_revision.clone())
    );
    assert_eq!(
        saved(core(&ledger).save(
            &mut mailbox,
            EDIT,
            &revised,
            Some(&reference),
            Some(&first_revision),
        )),
        (edit_reference, revised_revision.clone())
    );
    let reopened = core(&ledger).open(&mut mailbox, &reference).unwrap();
    assert_eq!(reopened.revision, revised_revision);
    assert_draft(&reopened.draft, &revised);
    assert_eq!(mailbox.appends, 2);
    assert_eq!(ledger.record_count(), 2);
}

#[test]
fn changed_content_on_a_reused_request_and_stale_new_edits_conflict() {
    let ledger = Ledger::new();
    let mut mailbox = RecordingMailbox::new();
    let first = draft("First");
    let second = draft("Second");
    let (reference, prior_revision) =
        saved(core(&ledger).save(&mut mailbox, ROOT, &first, None, None));
    assert!(matches!(
        core(&ledger).save(&mut mailbox, ROOT, &second, None, None),
        SaveOutcome::Conflict
    ));
    saved(core(&ledger).save(
        &mut mailbox,
        EDIT,
        &second,
        Some(&reference),
        Some(&prior_revision),
    ));
    assert!(matches!(
        core(&ledger).save(
            &mut mailbox,
            "draft-stale-001",
            &draft("Stale"),
            Some(&reference),
            Some(&prior_revision),
        ),
        SaveOutcome::Conflict
    ));
    assert_eq!(mailbox.appends, 2);
    assert_eq!(ledger.record_count(), 2);
}

#[test]
fn reusing_an_edit_request_cannot_change_its_root_or_predecessor() {
    let ledger = Ledger::new();
    let mut mailbox = RecordingMailbox::new();
    let original = draft("Original");
    let edited = draft("Edit first");
    let (first_root, first_revision) =
        saved(core(&ledger).save(&mut mailbox, ROOT, &original, None, None));
    let (second_root, second_revision) =
        saved(core(&ledger).save(&mut mailbox, ANOTHER, &original, None, None));
    assert_ne!(first_root, second_root);
    let (_, latest_revision) = saved(core(&ledger).save(
        &mut mailbox,
        EDIT,
        &edited,
        Some(&first_root),
        Some(&first_revision),
    ));

    for (root, predecessor) in [
        (Some(second_root.as_str()), Some(second_revision.as_str())),
        (Some(first_root.as_str()), Some(latest_revision.as_str())),
        (None, None),
    ] {
        assert!(matches!(
            core(&ledger).save(&mut mailbox, EDIT, &edited, root, predecessor),
            SaveOutcome::Conflict
        ));
    }
    assert_eq!(mailbox.appends, 3);
    assert_eq!(ledger.record_count(), 3);
    assert_draft(
        &core(&ledger)
            .open(&mut mailbox, &second_root)
            .unwrap()
            .draft,
        &original,
    );
}

#[test]
fn missing_appenduid_stays_unknown_after_retry_despite_an_exact_copy() {
    let ledger = Ledger::new();
    let mut mailbox = RecordingMailbox::new();
    mailbox.append_receipt = AppendReceipt::Lost;
    let value = draft("Stored before the APPEND reply was lost");
    assert!(matches!(
        core(&ledger).save(&mut mailbox, ROOT, &value, None, None),
        SaveOutcome::Unknown
    ));
    assert_eq!(mailbox.drafts.len(), 1);
    assert!(matches!(
        core(&ledger).reconcile(&mut mailbox, ROOT),
        SaveOutcome::Unknown
    ));
    assert!(matches!(
        core(&ledger).save(&mut mailbox, ROOT, &value, None, None),
        SaveOutcome::Unknown
    ));
    assert!(matches!(
        core(&ledger).save(&mut mailbox, ROOT, &draft("Different"), None, None),
        SaveOutcome::Conflict
    ));
    assert_eq!(mailbox.appends, 1);
    assert_eq!(ledger.record_count(), 1);
    assert_eq!(ledger.confirmations.get(), 0);
}

#[test]
fn uncertain_successor_blocks_reopen_and_a_second_append_to_the_predecessor() {
    let ledger = Ledger::new();
    let mut mailbox = RecordingMailbox::new();
    let (reference, first_revision) =
        saved(core(&ledger).save(&mut mailbox, ROOT, &draft("First"), None, None));
    mailbox.append_receipt = AppendReceipt::Lost;
    let successor = draft("Uncertain successor");
    assert!(matches!(
        core(&ledger).save(
            &mut mailbox,
            EDIT,
            &successor,
            Some(&reference),
            Some(&first_revision),
        ),
        SaveOutcome::Unknown
    ));
    assert!(core(&ledger).open(&mut mailbox, &reference).is_none());
    assert!(matches!(
        core(&ledger).save(
            &mut mailbox,
            EDIT,
            &successor,
            Some(&reference),
            Some(&first_revision),
        ),
        SaveOutcome::Unknown
    ));
    assert!(!matches!(
        core(&ledger).save(
            &mut mailbox,
            "draft-competing-edit",
            &draft("Competing successor"),
            Some(&reference),
            Some(&first_revision),
        ),
        SaveOutcome::Saved { .. }
    ));
    assert_eq!(mailbox.appends, 2);
    assert_eq!(ledger.record_count(), 2);
}

#[test]
fn restart_reconciles_a_recorded_uid_using_read_side_evidence() {
    let ledger = Ledger::new();
    let mut mailbox = RecordingMailbox::new();
    let original = draft("First");
    let edit = draft("Edit whose UID was recorded");
    let (reference, first_revision) =
        saved(core(&ledger).save(&mut mailbox, ROOT, &original, None, None));
    ledger.remember_uid_without_confirming.set(true);
    assert!(matches!(
        core(&ledger).save(
            &mut mailbox,
            EDIT,
            &edit,
            Some(&reference),
            Some(&first_revision),
        ),
        SaveOutcome::Unknown
    ));
    assert!(core(&ledger).open(&mut mailbox, &reference).is_none());

    ledger.remember_uid_without_confirming.set(false);
    mailbox.events.clear();
    let (recovered_reference, recovered_revision) =
        saved(core(&ledger).reconcile(&mut mailbox, EDIT));
    assert_eq!(recovered_reference, reference);
    assert_ne!(recovered_revision, first_revision);
    assert!(!mailbox.events.is_empty());
    assert!(mailbox.events.iter().all(|event| *event == "read select"));
    assert_eq!(mailbox.appends, 2);
    let reopened = core(&ledger).open(&mut mailbox, &reference).unwrap();
    assert_eq!(reopened.revision, recovered_revision);
    assert_draft(&reopened.draft, &edit);
}

#[test]
fn a_recorded_uid_does_not_confirm_a_replaced_message_or_a_copy_under_another_uid() {
    let ledger = Ledger::new();
    let mut mailbox = RecordingMailbox::new();
    ledger.remember_uid_without_confirming.set(true);
    let original = draft("Original whose UID is retained");
    assert!(matches!(
        core(&ledger).save(&mut mailbox, ROOT, &original, None, None),
        SaveOutcome::Unknown
    ));
    ledger.remember_uid_without_confirming.set(false);
    saved(core(&ledger).save(
        &mut mailbox,
        ANOTHER,
        &draft("Different native bytes"),
        None,
        None,
    ));
    let exact_copy = mailbox.drafts[&uid(51)].clone();
    let replacement = mailbox.drafts[&uid(52)].clone();
    mailbox.drafts.insert(uid(51), replacement);
    mailbox.drafts.insert(uid(70), exact_copy);
    assert!(!matches!(
        core(&ledger).reconcile(&mut mailbox, ROOT),
        SaveOutcome::Saved { .. }
    ));
    assert_eq!(mailbox.appends, 2);
    assert_eq!(ledger.confirmations.get(), 2);
}

#[test]
fn an_append_receipt_from_another_uidvalidity_never_confirms() {
    let ledger = Ledger::new();
    let mut mailbox = RecordingMailbox::new();
    mailbox.append_receipt = AppendReceipt::WrongUidValidity;
    let value = draft("Folder changed during APPEND");
    assert!(matches!(
        core(&ledger).save(&mut mailbox, ROOT, &value, None, None),
        SaveOutcome::Unknown
    ));
    assert!(matches!(
        core(&ledger).reconcile(&mut mailbox, ROOT),
        SaveOutcome::Unknown
    ));
    assert_eq!(mailbox.appends, 1);
    assert_eq!(ledger.confirmations.get(), 0);
}

#[test]
fn an_uncertain_ledger_claim_never_starts_append() {
    let ledger = Ledger::new();
    let mut mailbox = RecordingMailbox::new();
    ledger.next_claim.set(Some(ClaimOutcome::Unknown));
    assert!(matches!(
        core(&ledger).save(&mut mailbox, ROOT, &draft("Candidate"), None, None),
        SaveOutcome::Unknown
    ));
    assert_eq!(mailbox.appends, 0);
    assert_eq!(ledger.confirmations.get(), 0);
}

#[test]
fn a_read_only_grant_cannot_save_and_a_write_only_grant_cannot_open() {
    let ledger = Ledger::new();
    let mut mailbox = RecordingMailbox::new();
    let (reference, _) =
        saved(core(&ledger).save(&mut mailbox, ROOT, &draft("Authorized"), None, None));
    ledger.change_grant(|grant| grant.write_drafts = false);
    assert!(core(&ledger).open(&mut mailbox, &reference).is_some());
    assert!(!matches!(
        core(&ledger).save(&mut mailbox, ANOTHER, &draft("Read only"), None, None),
        SaveOutcome::Saved { .. }
    ));
    assert_eq!(mailbox.appends, 1);

    ledger.change_grant(|grant| {
        grant.read_drafts = false;
        grant.write_drafts = true;
    });
    mailbox.events.clear();
    assert!(core(&ledger).open(&mut mailbox, &reference).is_none());
    assert!(mailbox.events.is_empty());
}

#[test]
fn renewal_during_folder_selection_refuses_write_and_during_body_read_refuses_disclosure() {
    let ledger = Ledger::new();
    let mut mailbox = RecordingMailbox::new();
    let (reference, _) =
        saved(core(&ledger).save(&mut mailbox, ROOT, &draft("Authorized"), None, None));
    mailbox.on_select = Some(Box::new(|| {
        ledger.change_grant(|grant| grant.revision = "renewed-during-selection".into());
    }));
    assert!(!matches!(
        core(&ledger).save(&mut mailbox, ANOTHER, &draft("Raced renewal"), None, None),
        SaveOutcome::Saved { .. }
    ));
    assert_eq!(mailbox.appends, 1);
    assert_eq!(ledger.record_count(), 1);

    mailbox.on_body = Some(Box::new(|| {
        ledger.change_grant(|grant| grant.revision = "renewed-during-read".into());
    }));
    assert!(core(&ledger).open(&mut mailbox, &reference).is_none());
    assert!(
        mailbox.on_body.is_none(),
        "revocation happened at body read"
    );
    assert_eq!(mailbox.appends, 1);
}

#[test]
fn substituted_folder_identity_and_unqualified_uidplus_prevent_writes() {
    let ledger = Ledger::new();
    let mut mailbox = RecordingMailbox::new();
    let (reference, _) =
        saved(core(&ledger).save(&mut mailbox, ROOT, &draft("Authorized"), None, None));

    mailbox.selected_scope.uid_validity = uid(99999);
    let old_header_reads = mailbox.header_reads;
    assert!(core(&ledger).open(&mut mailbox, &reference).is_none());
    assert!(!matches!(
        core(&ledger).save(&mut mailbox, ANOTHER, &draft("Wrong selection"), None, None),
        SaveOutcome::Saved { .. }
    ));
    assert_eq!(mailbox.header_reads, old_header_reads);
    assert_eq!(ledger.record_count(), 1);

    mailbox.selected_scope = peer::scope();
    mailbox.uidplus = false;
    assert!(!matches!(
        core(&ledger).save(&mut mailbox, ANOTHER, &draft("No UIDPLUS"), None, None),
        SaveOutcome::Saved { .. }
    ));
    assert_eq!(mailbox.appends, 1);
    assert_eq!(ledger.record_count(), 1);
}

#[test]
fn different_enrollment_or_mailbox_grant_cannot_use_original_handle() {
    let ledger = Ledger::new();
    let mut mailbox = RecordingMailbox::new();
    let (reference, _) =
        saved(core(&ledger).save(&mut mailbox, ROOT, &draft("Authorized"), None, None));
    mailbox.events.clear();

    ledger.change_grant(|grant| grant.enrollment_id = "ffffffffffffffffffffffffffffffff".into());
    assert!(core(&ledger).open(&mut mailbox, &reference).is_none());
    ledger.change_grant(|grant| {
        grant.enrollment_id = peer::ENROLLMENT.into();
        grant.scope.mailbox_id = "another@example.invalid".into();
    });
    assert!(core(&ledger).open(&mut mailbox, &reference).is_none());
    assert!(!matches!(
        core(&ledger).save(&mut mailbox, ANOTHER, &draft("Wrong mailbox"), None, None),
        SaveOutcome::Saved { .. }
    ));
    assert_eq!(mailbox.appends, 1);
    assert!(mailbox.events.is_empty());
}

#[test]
fn reopening_requires_the_draft_flag_exact_uid_bounded_size_and_initial_text_origin() {
    let ledger = Ledger::new();
    let mut mailbox = RecordingMailbox::new();
    let (reference, _) =
        saved(core(&ledger).save(&mut mailbox, ROOT, &draft("Authorized"), None, None));
    let original = mailbox.drafts[&uid(51)].clone();
    mailbox.drafts.get_mut(&uid(51)).unwrap().flags = vec!["\\Seen".into()];
    assert!(core(&ledger).open(&mut mailbox, &reference).is_none());
    mailbox.drafts.insert(uid(51), original);
    mailbox.header_uid = Some(uid(52));
    assert!(core(&ledger).open(&mut mailbox, &reference).is_none());
    mailbox.header_uid = None;
    mailbox.body_uid = Some(uid(52));
    assert!(core(&ledger).open(&mut mailbox, &reference).is_none());
    mailbox.body_uid = None;
    mailbox.body_origin = 1;
    assert!(core(&ledger).open(&mut mailbox, &reference).is_none());
    mailbox.body_origin = 0;
    mailbox.declared_size = Some(MAX_MESSAGE_BYTES + 1);
    let body_reads = mailbox.body_reads;
    assert!(core(&ledger).open(&mut mailbox, &reference).is_none());
    assert_eq!(mailbox.body_reads, body_reads);
    mailbox.declared_size = None;
    assert!(core(&ledger).open(&mut mailbox, &reference).is_some());
    assert!(mailbox.last_body_limit.unwrap() <= MAX_MESSAGE_BYTES + 1);
}

#[test]
fn malformed_handle_and_unrecorded_native_copy_do_not_disclose_a_draft() {
    let ledger = Ledger::new();
    let mut mailbox = RecordingMailbox::new();
    let (reference, _) =
        saved(core(&ledger).save(&mut mailbox, ROOT, &draft("Authorized"), None, None));
    assert!(
        core(&ledger)
            .open(&mut mailbox, &format!("{reference}!"))
            .is_none()
    );
    let native_copy = mailbox.drafts.remove(&uid(51)).unwrap();
    mailbox.drafts.insert(uid(70), native_copy);
    assert!(core(&ledger).open(&mut mailbox, &reference).is_none());
    assert_eq!(mailbox.appends, 1);
}

#[test]
fn malformed_compositions_or_edit_pairs_never_claim_or_append() {
    let ledger = Ledger::new();
    let mut mailbox = RecordingMailbox::new();
    let invalid_subject = draft("Subject\r\nBcc: hidden@example.invalid");
    let mut invalid_recipient = draft("Recipient separator");
    invalid_recipient.to = vec!["name@example.invalid, extra@example.invalid".into()];
    let mut oversized_body = draft("Too many UTF-8 bytes");
    oversized_body.body = "é".repeat(16_385);
    for composition in [invalid_subject, invalid_recipient, oversized_body] {
        assert!(!matches!(
            core(&ledger).save(&mut mailbox, ROOT, &composition, None, None),
            SaveOutcome::Saved { .. }
        ));
    }
    assert_eq!(mailbox.appends, 0);
    assert_eq!(ledger.record_count(), 0);

    let valid = draft("Valid");
    let (reference, revision) = saved(core(&ledger).save(&mut mailbox, ROOT, &valid, None, None));
    for (handle, predecessor) in [
        (Some(reference.as_str()), None),
        (None, Some(revision.as_str())),
    ] {
        assert!(!matches!(
            core(&ledger).save(&mut mailbox, EDIT, &valid, handle, predecessor),
            SaveOutcome::Saved { .. }
        ));
    }
    assert_eq!(mailbox.appends, 1);
    assert_eq!(ledger.record_count(), 1);
}

#[test]
fn an_edit_cannot_append_over_changed_bytes_at_the_same_native_uid() {
    let ledger = Ledger::new();
    let mut mailbox = RecordingMailbox::new();
    let (reference, prior_revision) =
        saved(core(&ledger).save(&mut mailbox, ROOT, &draft("Original"), None, None));
    let original = mailbox.drafts[&uid(51)].clone();
    let source = &mut mailbox.drafts.get_mut(&uid(51)).unwrap().source;
    let body_start = source
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .unwrap()
        + 4;
    assert_eq!(source[body_start], b'Z');
    source[body_start] = b'Y';

    assert!(core(&ledger).open(&mut mailbox, &reference).is_none());
    assert!(!matches!(
        core(&ledger).save(
            &mut mailbox,
            EDIT,
            &draft("Attempt after native change"),
            Some(&reference),
            Some(&prior_revision),
        ),
        SaveOutcome::Saved { .. }
    ));
    assert_eq!(mailbox.appends, 1);
    assert_eq!(ledger.record_count(), 1);

    mailbox.drafts.insert(uid(51), original);
    assert!(core(&ledger).open(&mut mailbox, &reference).is_some());
}

#[test]
fn a_valid_appenduid_still_settles_after_grant_withdrawal_without_disclosing_the_draft() {
    let ledger = Ledger::new();
    let mut mailbox = RecordingMailbox::new();
    let (reference, first_revision) =
        saved(core(&ledger).save(&mut mailbox, ROOT, &draft("First"), None, None));
    let edit = draft("Stored before withdrawal reached the caller");
    mailbox.on_append = Some(Box::new(|| {
        ledger.change_grant(|grant| {
            grant.revision = "withdrawn".into();
            grant.read_drafts = false;
            grant.write_drafts = false;
        });
    }));

    assert!(!matches!(
        core(&ledger).save(
            &mut mailbox,
            EDIT,
            &edit,
            Some(&reference),
            Some(&first_revision),
        ),
        SaveOutcome::Saved { .. }
    ));
    assert!(mailbox.on_append.is_none());
    assert_eq!(mailbox.appends, 2);
    assert_eq!(ledger.confirmations.get(), 2, "settle the acquired edit");
    assert!(core(&ledger).open(&mut mailbox, &reference).is_none());
    assert!(!matches!(
        core(&ledger).reconcile(&mut mailbox, EDIT),
        SaveOutcome::Saved { .. }
    ));

    ledger.change_grant(|grant| {
        grant.revision = "resumed".into();
        grant.read_drafts = true;
        grant.write_drafts = true;
    });
    let reopened = core(&ledger)
        .open(&mut mailbox, &reference)
        .expect("the receipt already settled the new head");
    assert_draft(&reopened.draft, &edit);
    assert_ne!(reopened.revision, first_revision);
    assert_eq!(
        saved(core(&ledger).reconcile(&mut mailbox, EDIT)),
        (reference, reopened.revision)
    );
    assert_eq!(mailbox.appends, 2);
}

#[test]
fn a_qualified_edit_has_no_provider_round_trip_between_its_predecessor_read_and_append() {
    let ledger = Ledger::new();
    let mut mailbox = RecordingMailbox::new();
    let (reference, first_revision) =
        saved(core(&ledger).save(&mut mailbox, ROOT, &draft("First"), None, None));
    mailbox.calls.clear();

    saved(core(&ledger).save(
        &mut mailbox,
        EDIT,
        &draft("Second"),
        Some(&reference),
        Some(&first_revision),
    ));
    let append = mailbox
        .calls
        .iter()
        .position(|call| *call == MailboxCall::Append)
        .expect("qualified edit appends");
    assert_eq!(
        mailbox.calls.get(
            append
                .checked_sub(1)
                .expect("predecessor is read before append")
        ),
        Some(&MailboxCall::Text(uid(51)))
    );
    assert_eq!(mailbox.appends, 2);
}

#[test]
fn an_edit_cannot_append_if_predecessor_text_loses_selection_identity_or_uidplus() {
    let mut moved = peer::scope();
    moved.folder = "Bob/Unrelated".into();
    let mut rebuilt = peer::scope();
    rebuilt.uid_validity = uid(2346);
    for (reason, scope, uidplus) in [
        ("different folder", moved, true),
        ("different UIDVALIDITY", rebuilt, true),
        ("missing UIDPLUS", peer::scope(), false),
    ] {
        let ledger = Ledger::new();
        let mut mailbox = RecordingMailbox::new();
        let (reference, first_revision) =
            saved(core(&ledger).save(&mut mailbox, ROOT, &draft("First"), None, None));
        mailbox.selection_after_body = Some(Selection { scope, uidplus });

        let outcome = core(&ledger).save(
            &mut mailbox,
            EDIT,
            &draft("Edit after a selection change"),
            Some(&reference),
            Some(&first_revision),
        );
        assert!(mailbox.selection_after_body.is_none(), "injected {reason}");
        assert!(!matches!(outcome, SaveOutcome::Saved { .. }), "{reason}");
        assert_eq!(mailbox.appends, 1, "{reason}");
        assert_eq!(ledger.record_count(), 1, "{reason}");
    }
}

#[test]
fn open_checks_text_selection_identity_without_requiring_uidplus() {
    let ledger = Ledger::new();
    let mut mailbox = RecordingMailbox::new();
    let original = draft("First");
    let (reference, first_revision) =
        saved(core(&ledger).save(&mut mailbox, ROOT, &original, None, None));

    let mut rebuilt = peer::scope();
    rebuilt.uid_validity = uid(2346);
    mailbox.selection_after_body = Some(Selection {
        scope: rebuilt,
        uidplus: true,
    });
    assert!(core(&ledger).open(&mut mailbox, &reference).is_none());
    assert!(mailbox.selection_after_body.is_none());

    mailbox.selected_scope = peer::scope();
    mailbox.uidplus = false;
    let opened = core(&ledger)
        .open(&mut mailbox, &reference)
        .expect("matching selection without UIDPLUS permits read");
    assert_eq!(opened.revision, first_revision);
    assert_draft(&opened.draft, &original);
    assert_eq!(mailbox.appends, 1);
}

#[test]
fn reconcile_checks_text_selection_identity_without_requiring_uidplus() {
    let ledger = Ledger::new();
    let mut mailbox = RecordingMailbox::new();
    ledger.remember_uid_without_confirming.set(true);
    assert!(matches!(
        core(&ledger).save(&mut mailbox, ROOT, &draft("Receipt recorded"), None, None),
        SaveOutcome::Unknown
    ));
    ledger.remember_uid_without_confirming.set(false);
    let before_confirmation = ledger.confirmations.get();

    let mut moved = peer::scope();
    moved.folder = "Bob/Unrelated".into();
    mailbox.selection_after_body = Some(Selection {
        scope: moved,
        uidplus: true,
    });
    assert!(!matches!(
        core(&ledger).reconcile(&mut mailbox, ROOT),
        SaveOutcome::Saved { .. }
    ));
    assert!(mailbox.selection_after_body.is_none());
    assert_eq!(ledger.confirmations.get(), before_confirmation);

    mailbox.selected_scope = peer::scope();
    mailbox.uidplus = false;
    let (reference, _) = saved(core(&ledger).reconcile(&mut mailbox, ROOT));
    assert!(core(&ledger).open(&mut mailbox, &reference).is_some());
    assert_eq!(mailbox.appends, 1);
}

#[test]
fn post_reservation_predecessor_mismatch_leaves_an_unknown_successor_without_append() {
    let mut rebuilt = peer::scope();
    rebuilt.uid_validity = uid(2346);
    for (reason, scope, uidplus) in [
        ("different UIDVALIDITY", rebuilt, true),
        ("missing UIDPLUS", peer::scope(), false),
    ] {
        let ledger = Ledger::new();
        let pre_reservation_reads = Cell::new(0);
        let post_reservation_reads = Cell::new(0);
        let change_after_reservation = || {
            if ledger.record_count() == 1 {
                pre_reservation_reads.set(pre_reservation_reads.get() + 1);
                false
            } else {
                post_reservation_reads.set(post_reservation_reads.get() + 1);
                true
            }
        };
        let mut mailbox = RecordingMailbox::new();
        let (reference, first_revision) =
            saved(core(&ledger).save(&mut mailbox, ROOT, &draft("First"), None, None));
        let confirmations = ledger.confirmations.get();
        let edit = draft("Reserved successor");
        mailbox.selection_after_body = Some(Selection { scope, uidplus });
        mailbox.when_selection_changes = Some(&change_after_reservation);

        assert!(
            matches!(
                core(&ledger).save(
                    &mut mailbox,
                    EDIT,
                    &edit,
                    Some(&reference),
                    Some(&first_revision),
                ),
                SaveOutcome::Unknown
            ),
            "{reason}"
        );
        assert!(pre_reservation_reads.get() >= 1, "{reason}");
        assert_eq!(post_reservation_reads.get(), 1, "{reason}");
        assert!(mailbox.selection_after_body.is_none(), "{reason}");
        assert_eq!(ledger.record_count(), 2, "{reason}");
        assert_eq!(mailbox.appends, 1, "{reason}");

        let grant = ledger.current_grant().unwrap();
        let edit_operation = operation_id(&peer::KEY, peer::ENROLLMENT, EDIT).unwrap();
        let root_operation = operation_id(&peer::KEY, peer::ENROLLMENT, ROOT).unwrap();
        let pending = ledger
            .find(&grant, &edit_operation)
            .expect("reserved successor retained");
        assert_eq!(pending.root_request_id, root_operation);
        assert_eq!(pending.uid, None);

        mailbox.selected_scope = peer::scope();
        mailbox.uidplus = true;
        assert!(core(&ledger).open(&mut mailbox, &reference).is_none());
        assert!(matches!(
            core(&ledger).save(
                &mut mailbox,
                EDIT,
                &edit,
                Some(&reference),
                Some(&first_revision),
            ),
            SaveOutcome::Unknown
        ));
        assert!(matches!(
            core(&ledger).reconcile(&mut mailbox, EDIT),
            SaveOutcome::Unknown
        ));
        assert_eq!(ledger.confirmations.get(), confirmations, "{reason}");
        assert_eq!(ledger.record_count(), 2, "{reason}");
        assert_eq!(mailbox.appends, 1, "{reason}");
    }
}
