// SPDX-License-Identifier: AGPL-3.0-only

#[allow(dead_code)]
#[path = "outbox/peer.rs"]
mod peer;

use peer::{AppendReceipt, ENROLLMENT, FROM, KEY, Ledger, RecordingMailbox, core, draft, scope};
use ponsonby_mcp::outbox::{Outbox, ReplyMode, SaveOutcome};

const ORIGINAL: &str = "mailbox/item:opaque-421";
const PARENT: &str = "<parent@example.invalid>";
const ORIGIN_HEADERS: &[u8] = concat!(
    "From: \"Original Author\" <author@example.invalid>\r\n",
    "Reply-To: Reply Desk <desk@example.invalid>\r\n",
    "To: Sender <SENDER@example.invalid>, First <first@example.invalid>, Desk <DESK@example.invalid>\r\n",
    "Cc: FIRST@example.invalid, observer@example.invalid, sender@example.invalid\r\n",
    "Bcc: hidden@example.invalid\r\n",
    "Subject: =?UTF-8?Q?Planning_=E2=98=80?=\r\n",
    "Message-ID: <parent@example.invalid>\r\n",
    "In-Reply-To: <ignored@example.invalid>\r\n",
    "References: <root@example.invalid>\r\n",
    "\t<previous@example.invalid>\r\n",
    "\r\n",
)
.as_bytes();

#[test]
fn reply_and_reply_all_propose_only_their_visible_recipients() {
    let lease = Ledger::new();
    let outbox = core(&lease);

    let reply = outbox
        .prepare_reply(ReplyMode::Reply, ORIGINAL, ORIGIN_HEADERS)
        .expect("compose the reply");
    assert_eq!(reply.draft.to, ["desk@example.invalid"]);
    assert!(reply.draft.cc.is_empty());
    assert!(reply.draft.bcc.is_empty());
    assert_eq!(reply.draft.subject, "Re: Planning ☀");
    assert!(reply.draft.body.is_empty());

    let all = outbox
        .prepare_reply(ReplyMode::ReplyAll, ORIGINAL, ORIGIN_HEADERS)
        .expect("compose the reply all");
    assert_eq!(
        all.draft.to,
        ["desk@example.invalid", "first@example.invalid"]
    );
    assert_eq!(all.draft.cc, ["observer@example.invalid"]);
    assert!(all.draft.bcc.is_empty());
}

#[test]
fn edited_recipients_and_thread_survive_native_append_and_verified_reopen() {
    let lease = Ledger::new();
    let outbox = core(&lease);
    let mut mailbox = RecordingMailbox::new();
    let mut reply = outbox
        .prepare_reply(ReplyMode::ReplyAll, ORIGINAL, ORIGIN_HEADERS)
        .expect("compose the reply all");
    reply.draft.to = vec!["Lead@example.invalid".into(), "lead@example.invalid".into()];
    reply.draft.cc = vec!["LEAD@example.invalid".into(), "note@example.invalid".into()];
    reply.draft.bcc = vec![
        "NOTE@example.invalid".into(),
        "quiet@example.invalid".into(),
    ];
    reply.draft.subject = "Adjusted plan".into();
    reply.draft.body = "Reviewed, unsent text.".into();

    let (reference, revision) = saved(outbox.save_reply(&mut mailbox, "save", &reply, None, None));
    let native = mailbox.drafts.values().next().expect("native draft");
    assert_eq!(native.flags, ["\\Draft"]);
    let source = std::str::from_utf8(&native.source).expect("fixture uses a UTF-8 MIME source");
    let (headers, _) = source.split_once("\r\n\r\n").expect("MIME header block");
    assert_eq!(header_values(headers, "In-Reply-To"), [PARENT]);
    assert_eq!(
        header_values(headers, "References"),
        ["<root@example.invalid> <previous@example.invalid> <parent@example.invalid>"]
    );
    assert!(!headers.contains(ORIGINAL));

    let opened = outbox
        .open(&mut mailbox, &reference)
        .expect("verified reply");
    assert_eq!(opened.revision, revision);
    assert_eq!(opened.draft.subject, "Adjusted plan");
    assert_eq!(opened.draft.body, "Reviewed, unsent text.");
    assert_eq!(opened.draft.to, ["Lead@example.invalid"]);
    assert_eq!(opened.draft.cc, ["note@example.invalid"]);
    assert_eq!(opened.draft.bcc, ["quiet@example.invalid"]);
    let thread = opened.reply.expect("reply context");
    assert_eq!(thread.mode(), ReplyMode::ReplyAll);
    assert_eq!(thread.in_reply_to(), PARENT);
    assert_eq!(
        thread.references(),
        [
            "<root@example.invalid>",
            "<previous@example.invalid>",
            PARENT
        ]
    );

    let mut cleared = outbox
        .prepare_reply(ReplyMode::ReplyAll, ORIGINAL, ORIGIN_HEADERS)
        .expect("prepare another version from the same source");
    cleared.draft.to.clear();
    cleared.draft.cc.clear();
    cleared.draft.bcc.clear();
    let (cleared_reference, cleared_revision) = saved(outbox.save_reply(
        &mut mailbox,
        "clear",
        &cleared,
        Some(&reference),
        Some(&revision),
    ));
    assert_ne!(cleared_revision, revision);
    let opened = outbox
        .open(&mut mailbox, &cleared_reference)
        .expect("verified revision");
    assert_eq!(opened.revision, cleared_revision);
    assert!(opened.draft.to.is_empty());
    assert!(opened.draft.cc.is_empty());
    assert!(opened.draft.bcc.is_empty());
    assert_eq!(opened.reply.expect("thread survives").in_reply_to(), PARENT);

    assert!(matches!(
        outbox.save_reply(
            &mut mailbox,
            "stale",
            &reply,
            Some(&reference),
            Some(&revision),
        ),
        SaveOutcome::Conflict
    ));
    assert_eq!(mailbox.appends, 2);
}

#[test]
fn missing_reply_to_and_references_fall_back_to_from_and_in_reply_to() {
    let lease = Ledger::new();
    let outbox = core(&lease);
    let mut mailbox = RecordingMailbox::new();
    let headers = b"From: author@example.invalid\r\n\
        Subject: Re: Planning\r\n\
        Message-ID: <parent@example.invalid>\r\n\
        In-Reply-To: <previous@example.invalid>\r\n\r\n";

    let reply = outbox
        .prepare_reply(ReplyMode::Reply, ORIGINAL, headers)
        .expect("compose the reply");
    assert_eq!(reply.draft.to, ["author@example.invalid"]);
    assert_eq!(reply.draft.subject, "Re: Planning");
    let (reference, _) = saved(outbox.save_reply(&mut mailbox, "save", &reply, None, None));
    let opened = outbox
        .open(&mut mailbox, &reference)
        .expect("verified reply");
    let thread = opened.reply.expect("reply context");
    assert_eq!(thread.mode(), ReplyMode::Reply);
    assert_eq!(thread.in_reply_to(), PARENT);
    assert_eq!(thread.references(), ["<previous@example.invalid>", PARENT]);
}

#[test]
fn references_take_precedence_over_multiple_valid_in_reply_to_ids() {
    let lease = Ledger::new();
    let outbox = core(&lease);
    let mut mailbox = RecordingMailbox::new();
    let headers = b"From: author@example.invalid\r\n\
        Message-ID: <parent@example.invalid>\r\n\
        In-Reply-To: <unused-first@example.invalid> <unused-second@example.invalid>\r\n\
        References: <root@example.invalid> <previous@example.invalid>\r\n\r\n";

    let reply = outbox
        .prepare_reply(ReplyMode::Reply, ORIGINAL, headers)
        .expect("compose using the References chain");
    saved(outbox.save_reply(&mut mailbox, "save", &reply, None, None));

    let native = mailbox.drafts.values().next().expect("native draft");
    let source = std::str::from_utf8(&native.source).expect("fixture uses a UTF-8 MIME source");
    let (headers, _) = source.split_once("\r\n\r\n").expect("MIME header block");
    assert_eq!(header_values(headers, "In-Reply-To"), [PARENT]);
    assert_eq!(
        header_values(headers, "References"),
        ["<root@example.invalid> <previous@example.invalid> <parent@example.invalid>"]
    );
}

#[test]
fn a_valid_message_id_can_use_a_long_atom_and_underscores() {
    let lease = Ledger::new();
    let outbox = core(&lease);
    let mut mailbox = RecordingMailbox::new();
    let message_id = format!("<{}@original_archive.example.invalid>", "x".repeat(65));
    let headers = format!("From: author@example.invalid\r\nMessage-ID: {message_id}\r\n\r\n");
    let reply = outbox
        .prepare_reply(ReplyMode::Reply, ORIGINAL, headers.as_bytes())
        .expect("valid Message-ID with RFC 5322 dot-atom syntax");
    let (reference, _) = saved(outbox.save_reply(&mut mailbox, "save", &reply, None, None));
    let opened = outbox
        .open(&mut mailbox, &reference)
        .expect("verified reply");
    let thread = opened.reply.expect("reply context");
    assert_eq!(thread.in_reply_to(), message_id.as_str());
    assert_eq!(thread.references(), &[message_id]);
}

#[test]
fn reply_and_standalone_versions_cannot_be_reassociated() {
    let lease = Ledger::new();
    let outbox = core(&lease);
    let mut mailbox = RecordingMailbox::new();
    let plain = draft("Standalone");
    let (plain_reference, plain_revision) =
        saved(outbox.save(&mut mailbox, "plain", &plain, None, None));
    let plain_opened = outbox
        .open(&mut mailbox, &plain_reference)
        .expect("standalone draft remains compatible");
    assert!(plain_opened.reply.is_none());

    let reply = outbox
        .prepare_reply(ReplyMode::Reply, ORIGINAL, ORIGIN_HEADERS)
        .expect("compose the reply");
    let (reference, revision) = saved(outbox.save_reply(&mut mailbox, "reply", &reply, None, None));

    assert!(!matches!(
        outbox.save_reply(
            &mut mailbox,
            "convert-to-reply",
            &reply,
            Some(&plain_reference),
            Some(&plain_revision),
        ),
        SaveOutcome::Saved { .. }
    ));
    assert!(!matches!(
        outbox.save(
            &mut mailbox,
            "convert-to-standalone",
            &plain,
            Some(&reference),
            Some(&revision),
        ),
        SaveOutcome::Saved { .. }
    ));

    let changed_headers = String::from_utf8_lossy(ORIGIN_HEADERS)
        .replace("<root@example.invalid>", "<different-root@example.invalid>");
    for (key, mode, original, headers) in [
        (
            "change-original",
            ReplyMode::Reply,
            "another/opaque",
            ORIGIN_HEADERS,
        ),
        ("change-mode", ReplyMode::ReplyAll, ORIGINAL, ORIGIN_HEADERS),
        (
            "change-thread",
            ReplyMode::Reply,
            ORIGINAL,
            changed_headers.as_bytes(),
        ),
    ] {
        let candidate = outbox
            .prepare_reply(mode, original, headers)
            .expect("alternative valid composition");
        assert!(
            !matches!(
                outbox.save_reply(
                    &mut mailbox,
                    key,
                    &candidate,
                    Some(&reference),
                    Some(&revision)
                ),
                SaveOutcome::Saved { .. }
            ),
            "{key} must be refused"
        );
    }
    assert_eq!(mailbox.appends, 2);
    let opened = outbox
        .open(&mut mailbox, &reference)
        .expect("original reply remains");
    assert_eq!(opened.revision, revision);
}

#[test]
fn a_prepared_reply_cannot_cross_connection_scopes() {
    let lease = Ledger::new();
    let outbox = core(&lease);
    let other_lease = Ledger::new();
    let mut other_scope = scope();
    other_scope.connection_id = "other-fixture-connection".into();
    other_lease.change_grant(|grant| grant.scope.connection_id = other_scope.connection_id.clone());
    let other = Outbox::new(
        other_scope,
        FROM.into(),
        KEY,
        ENROLLMENT.into(),
        &other_lease,
    )
    .expect("second connection");
    let foreign = other
        .prepare_reply(ReplyMode::Reply, ORIGINAL, ORIGIN_HEADERS)
        .expect("same message prepared in another connection");

    let mut mailbox = RecordingMailbox::new();
    let local = outbox
        .prepare_reply(ReplyMode::Reply, ORIGINAL, ORIGIN_HEADERS)
        .expect("compose in the destination connection");
    let (reference, revision) = saved(outbox.save_reply(&mut mailbox, "local", &local, None, None));
    assert!(!matches!(
        outbox.save_reply(&mut mailbox, "foreign-new", &foreign, None, None),
        SaveOutcome::Saved { .. }
    ));
    assert!(!matches!(
        outbox.save_reply(
            &mut mailbox,
            "foreign-edit",
            &foreign,
            Some(&reference),
            Some(&revision),
        ),
        SaveOutcome::Saved { .. }
    ));
    assert_eq!(mailbox.appends, 1);
}

#[test]
fn a_prepared_reply_requires_the_same_outbox_key_even_with_the_same_scope() {
    let lease = Ledger::new();
    let outbox = core(&lease);
    let other = Outbox::new(scope(), FROM.into(), [0x24; 32], ENROLLMENT.into(), &lease)
        .expect("same sender, scope and enrollment with a different key");
    let foreign = other
        .prepare_reply(ReplyMode::Reply, ORIGINAL, ORIGIN_HEADERS)
        .expect("compose under the other key");
    let mut mailbox = RecordingMailbox::new();

    assert!(!matches!(
        outbox.save_reply(&mut mailbox, "foreign-key", &foreign, None, None),
        SaveOutcome::Saved { .. }
    ));
    assert_eq!(mailbox.appends, 0);

    let local = outbox
        .prepare_reply(ReplyMode::Reply, ORIGINAL, ORIGIN_HEADERS)
        .expect("compose under the destination key");
    saved(outbox.save_reply(&mut mailbox, "local-key", &local, None, None));
    assert_eq!(mailbox.appends, 1);
}

#[test]
fn write_and_read_authority_are_independent_for_replies() {
    let lease = Ledger::new();
    let outbox = core(&lease);
    let mut mailbox = RecordingMailbox::new();
    let reply = outbox
        .prepare_reply(ReplyMode::Reply, ORIGINAL, ORIGIN_HEADERS)
        .expect("compose before changing authority");

    lease.change_grant(|grant| grant.read_drafts = false);
    let (reference, _) = saved(outbox.save_reply(&mut mailbox, "save", &reply, None, None));
    let header_reads = mailbox.header_reads;
    assert!(outbox.open(&mut mailbox, &reference).is_none());
    assert_eq!(mailbox.header_reads, header_reads);

    lease.change_grant(|grant| {
        grant.read_drafts = true;
        grant.write_drafts = false;
    });
    let opened = outbox
        .open(&mut mailbox, &reference)
        .expect("read still granted");
    assert_eq!(opened.reply.expect("reply context").in_reply_to(), PARENT);
    assert!(matches!(
        outbox.save_reply(&mut mailbox, "denied", &reply, None, None),
        SaveOutcome::Unavailable
    ));
    assert_eq!(mailbox.appends, 1);
}

#[test]
fn replay_and_conflicting_edits_do_not_repeat_append() {
    let lease = Ledger::new();
    let outbox = core(&lease);
    let mut mailbox = RecordingMailbox::new();
    let mut reply = outbox
        .prepare_reply(ReplyMode::Reply, ORIGINAL, ORIGIN_HEADERS)
        .expect("compose the reply");

    let first = saved(outbox.save_reply(&mut mailbox, "same-key", &reply, None, None));
    assert_eq!(
        saved(outbox.save_reply(&mut mailbox, "same-key", &reply, None, None)),
        first
    );
    reply.draft.body = "A different unsent draft.".into();
    assert!(matches!(
        outbox.save_reply(&mut mailbox, "same-key", &reply, None, None),
        SaveOutcome::Conflict
    ));
    assert_eq!(mailbox.appends, 1);
}

#[test]
fn a_lost_append_acknowledgement_cannot_cause_a_second_append() {
    let lease = Ledger::new();
    let outbox = core(&lease);
    let mut mailbox = RecordingMailbox::new();
    let reply = outbox
        .prepare_reply(ReplyMode::Reply, ORIGINAL, ORIGIN_HEADERS)
        .expect("compose the reply");
    mailbox.append_receipt = AppendReceipt::Lost;
    assert!(matches!(
        outbox.save_reply(&mut mailbox, "uncertain", &reply, None, None),
        SaveOutcome::Unknown
    ));
    assert_eq!(mailbox.appends, 1);

    mailbox.append_receipt = AppendReceipt::Matched;
    assert!(matches!(
        outbox.save_reply(&mut mailbox, "uncertain", &reply, None, None),
        SaveOutcome::Unknown
    ));
    assert_eq!(mailbox.appends, 1);
    assert_eq!(mailbox.drafts.len(), 1);
}

#[test]
fn malformed_originals_fail_without_falling_back_to_another_identity() {
    let lease = Ledger::new();
    let outbox = core(&lease);
    let invalid_headers: &[(&str, &[u8])] = &[
        ("missing From", b"Message-ID: <p@example.invalid>\r\n\r\n"),
        ("missing Message-ID", b"From: a@example.invalid\r\n\r\n"),
        ("malformed Message-ID", b"From: a@example.invalid\r\nMessage-ID: arbitrary\r\n\r\n"),
        ("duplicate Message-ID", b"From: a@example.invalid\r\nMessage-ID: <p@example.invalid>\r\nmessage-id: <q@example.invalid>\r\n\r\n"),
        ("duplicate From", b"From: a@example.invalid\r\nFrom: b@example.invalid\r\nMessage-ID: <p@example.invalid>\r\n\r\n"),
        ("invalid Reply-To", b"From: a@example.invalid\r\nMessage-ID: <p@example.invalid>\r\nReply-To: bad-address\r\n\r\n"),
        ("duplicate Reply-To", b"From: a@example.invalid\r\nMessage-ID: <p@example.invalid>\r\nReply-To: b@example.invalid\r\nReply-To: c@example.invalid\r\n\r\n"),
        ("stray semicolon after From", b"From: Author <a@example.invalid>;\r\nMessage-ID: <p@example.invalid>\r\n\r\n"),
        ("stray semicolon after Reply-To", b"From: a@example.invalid\r\nMessage-ID: <p@example.invalid>\r\nReply-To: Desk <b@example.invalid>;\r\n\r\n"),
        ("group recipient", b"From: a@example.invalid\r\nMessage-ID: <p@example.invalid>\r\nTo: Team: b@example.invalid;\r\n\r\n"),
        ("malformed References", b"From: a@example.invalid\r\nMessage-ID: <p@example.invalid>\r\nReferences: <good@example.invalid> arbitrary\r\n\r\n"),
        ("malformed In-Reply-To alongside valid References", b"From: a@example.invalid\r\nMessage-ID: <p@example.invalid>\r\nIn-Reply-To: <q@example.invalid> <missing-at>\r\nReferences: <good@example.invalid>\r\n\r\n"),
        ("multiple In-Reply-To pointers", b"From: a@example.invalid\r\nMessage-ID: <p@example.invalid>\r\nIn-Reply-To: <q@example.invalid> <r@example.invalid>\r\n\r\n"),
        ("bare LF", b"From: a@example.invalid\nCc: injected@example.invalid\r\nMessage-ID: <p@example.invalid>\r\n\r\n"),
        ("missing header terminator", b"From: a@example.invalid\r\nMessage-ID: <p@example.invalid>\r\n"),
        ("trailing body", b"From: a@example.invalid\r\nMessage-ID: <p@example.invalid>\r\n\r\nbody"),
    ];
    for &(case, headers) in invalid_headers {
        assert!(
            outbox
                .prepare_reply(ReplyMode::ReplyAll, ORIGINAL, headers)
                .is_none(),
            "must refuse {case}"
        );
    }

    let oversized_identity = "a".repeat(1025);
    for value in ["", "an identity", "opaque\nnext", "☀", &oversized_identity] {
        assert!(
            outbox
                .prepare_reply(ReplyMode::Reply, value, ORIGIN_HEADERS)
                .is_none(),
            "must refuse an invalid opaque identity"
        );
    }
    let oversized_headers = format!(
        "From: a@example.invalid\r\nMessage-ID: <p@example.invalid>\r\nX-Note: {}\r\n\r\n",
        "a".repeat(16 * 1024)
    );
    assert!(
        outbox
            .prepare_reply(ReplyMode::Reply, ORIGINAL, oversized_headers.as_bytes())
            .is_none()
    );
}

#[test]
fn edited_addresses_must_be_valid_bare_addresses_before_append() {
    let lease = Ledger::new();
    let outbox = core(&lease);
    let mut mailbox = RecordingMailbox::new();

    for (request, address) in [
        ("bad-mailbox", "broken"),
        ("display-name", "Desk <desk@example.invalid>"),
        (
            "newline",
            "desk@example.invalid\r\nCc: other@example.invalid",
        ),
    ] {
        let mut reply = outbox
            .prepare_reply(ReplyMode::Reply, ORIGINAL, ORIGIN_HEADERS)
            .expect("compose the reply");
        reply.draft.bcc.push(address.into());
        assert!(!matches!(
            outbox.save_reply(&mut mailbox, request, &reply, None, None),
            SaveOutcome::Saved { .. }
        ));
    }
    assert_eq!(mailbox.appends, 0);
}

fn saved(outcome: SaveOutcome) -> (String, String) {
    match outcome {
        SaveOutcome::Saved {
            reference,
            revision,
        } => (reference, revision),
        SaveOutcome::Conflict => panic!("expected saved draft, received conflict"),
        SaveOutcome::Unknown => panic!("expected saved draft, received unknown"),
        SaveOutcome::Unavailable => panic!("expected saved draft, received unavailable"),
    }
}

fn header_values(headers: &str, name: &str) -> Vec<String> {
    headers
        .replace("\r\n ", " ")
        .replace("\r\n\t", " ")
        .split("\r\n")
        .filter_map(|line| line.split_once(':'))
        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.split_ascii_whitespace().collect::<Vec<_>>().join(" "))
        .collect()
}
