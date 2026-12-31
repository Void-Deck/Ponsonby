// SPDX-License-Identifier: AGPL-3.0-only

#[allow(dead_code)]
#[path = "outbox/peer.rs"]
mod peer;

use peer::{AppendReceipt, ENROLLMENT, FROM, KEY, Ledger, RecordingMailbox, draft, scope, uid};
use ponsonby_mcp::outbox::discovery::{
    DiscoveryError, DraftCandidate, DraftHead, DraftMetadata, DraftPage, DraftPageRequest,
};
use ponsonby_mcp::outbox::{
    Access, AppendUid, Authority, Claim, ClaimOutcome, DraftHeaders, DraftText, Grant, Mailbox,
    Outbox, Reference, SaveOutcome, Scope, Selection, operation_id,
};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    num::NonZeroU32,
};

const NOW: i64 = 1_900_000_000;
type Uid = NonZeroU32;

struct Settled {
    root_id: String,
    reference: String,
}

struct DiscoveryLedger {
    ledger: Ledger,
    discovery_available: Cell<bool>,
    settled: RefCell<BTreeMap<Uid, Settled>>,
    walks: RefCell<Vec<(Option<Uid>, usize)>>,
}

impl DiscoveryLedger {
    fn new() -> Self {
        Self {
            ledger: Ledger::new(),
            discovery_available: Cell::new(true),
            settled: RefCell::new(BTreeMap::new()),
            walks: RefCell::new(Vec::new()),
        }
    }

    fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    fn outbox(&self) -> Outbox<'_> {
        self.outbox_with_key(KEY)
    }

    fn outbox_with_key(&self, key: [u8; 32]) -> Outbox<'_> {
        let grant = self.current_grant().expect("fictional grant");
        Outbox::new(grant.scope, FROM.into(), key, grant.enrollment_id, self)
            .expect("fictional Outbox")
    }

    fn remember(&self, uid: Uid, root_key: &str, reference: &str) {
        let old = self.settled.borrow_mut().insert(
            uid,
            Settled {
                root_id: operation_id(&KEY, ENROLLMENT, root_key).unwrap(),
                reference: reference.into(),
            },
        );
        assert!(old.is_none());
    }
}

impl Authority for DiscoveryLedger {
    fn current_grant(&self) -> Option<Grant> {
        self.ledger().current_grant()
    }

    fn claim(
        &self,
        grant: &Grant,
        request_id: &str,
        revision: &str,
        previous: Option<&Reference>,
    ) -> ClaimOutcome {
        self.ledger().claim(grant, request_id, revision, previous)
    }

    fn find(&self, grant: &Grant, request_id: &str) -> Option<Claim> {
        self.ledger().find(grant, request_id)
    }

    fn confirm(&self, grant: &Grant, reference: &Reference) -> bool {
        self.ledger().confirm(grant, reference)
    }

    fn head(&self, grant: &Grant, root_request_id: &str) -> Option<Reference> {
        self.ledger().head(grant, root_request_id)
    }

    fn confirmed_revision(
        &self,
        grant: &Grant,
        root_request_id: &str,
        revision: &str,
    ) -> Option<Reference> {
        self.ledger()
            .confirmed_revision(grant, root_request_id, revision)
    }

    fn discovery_heads(
        &self,
        grant: &Grant,
        before: Option<Uid>,
        limit: usize,
    ) -> Option<Vec<DraftCandidate>> {
        self.walks.borrow_mut().push((before, limit));
        assert!(limit <= 33, "ledger walk exceeded the candidate bound");
        if !self.discovery_available.get() {
            return None;
        }
        let settled = self.settled.borrow();
        Some(
            settled
                .iter()
                .rev()
                .filter(|(uid, _)| before.is_none_or(|position| **uid < position))
                .take(limit)
                .enumerate()
                .map(|(position, (&uid, entry))| {
                    let current = if position < limit.saturating_sub(1) {
                        self.head(grant, &entry.root_id)
                            .filter(|head| head.uid == uid)
                            .map(|head| DraftHead {
                                root_reference: entry.reference.clone(),
                                head,
                            })
                    } else {
                        None
                    };
                    DraftCandidate { uid, current }
                })
                .collect(),
        )
    }
}

struct DiscoveryMailbox<'a> {
    recording: RecordingMailbox<'a>,
    selections: usize,
    selections_at_last_metadata: usize,
    metadata_reads: Vec<Uid>,
    overrides: BTreeMap<Uid, Option<DraftMetadata>>,
    on_metadata: Option<Box<dyn FnOnce() + 'a>>,
    uid_validity_after_metadata: Option<Uid>,
}

impl DiscoveryMailbox<'_> {
    fn new() -> Self {
        Self {
            recording: RecordingMailbox::new(),
            selections: 0,
            selections_at_last_metadata: 0,
            metadata_reads: Vec::new(),
            overrides: BTreeMap::new(),
            on_metadata: None,
            uid_validity_after_metadata: None,
        }
    }

    fn assert_discovery_only_since(&self, previous_call_count: usize) {
        assert!(
            self.recording.calls[previous_call_count..].is_empty(),
            "discovery must not read full headers or text, select for writing, or append"
        );
    }

    fn marker_line(&self, at: Uid) -> &str {
        std::str::from_utf8(&self.recording.drafts[&at].source)
            .unwrap()
            .lines()
            .find(|line| line.to_ascii_lowercase().starts_with("message-id:"))
            .expect("save writes a managed marker")
    }

    fn set_subject_header(&mut self, at: Uid, field: &str) {
        let headers = format!("{}\r\n{field}\r\n", self.marker_line(at)).into_bytes();
        self.overrides.insert(
            at,
            Some(DraftMetadata::Found {
                uid: at,
                flags: vec!["\\Draft".into()],
                headers,
            }),
        );
    }
}

impl Mailbox for DiscoveryMailbox<'_> {
    fn select(&mut self, requested: &Scope, access: Access) -> Option<Selection> {
        if matches!(access, Access::Write) {
            return self.recording.select(requested, access);
        }
        self.selections += 1;
        let Scope {
            owner_id,
            connection_id,
            mailbox_id,
            folder,
            uid_validity,
        } = &self.recording.selected_scope;
        Some(Selection {
            scope: Scope {
                owner_id: owner_id.clone(),
                connection_id: connection_id.clone(),
                mailbox_id: mailbox_id.clone(),
                folder: folder.clone(),
                uid_validity: *uid_validity,
            },
            uidplus: true,
        })
    }

    fn headers(&mut self, uid: Uid) -> Option<DraftHeaders> {
        self.recording.headers(uid)
    }

    fn text(&mut self, uid: Uid, limit: usize) -> Option<DraftText> {
        self.recording.text(uid, limit)
    }

    fn append_draft(&mut self, source: &[u8]) -> Option<AppendUid> {
        self.recording.append_draft(source)
    }

    fn discovery_metadata(&mut self, uid: Uid) -> Option<DraftMetadata> {
        self.metadata_reads.push(uid);
        self.selections_at_last_metadata = self.selections;
        if let Some(change) = self.on_metadata.take() {
            change();
        }
        if let Some(changed_uid_validity) = self.uid_validity_after_metadata.take() {
            self.recording.selected_scope.uid_validity = changed_uid_validity;
        }
        if let Some(response) = self.overrides.remove(&uid) {
            return response;
        }
        let Some(native) = self.recording.drafts.get(&uid) else {
            return Some(DraftMetadata::Missing);
        };
        let source = std::str::from_utf8(&native.source).expect("fictional MIME is UTF-8");
        let (header_block, _) = source
            .split_once("\r\n\r\n")
            .expect("saved MIME header block");
        let mut fields = String::new();
        let mut wanted = false;
        for line in header_block.split("\r\n") {
            if !line.starts_with([' ', '\t']) {
                wanted = ["subject:", "message-id:"]
                    .iter()
                    .any(|prefix| line.to_ascii_lowercase().starts_with(prefix));
            }
            if wanted {
                fields.push_str(line);
                fields.push_str("\r\n");
            }
        }
        fields.push_str("\r\n");
        Some(DraftMetadata::Found {
            uid,
            flags: native.flags.clone(),
            headers: fields.into_bytes(),
        })
    }
}

fn request<'a>(
    subject: Option<&'a str>,
    limit: Option<usize>,
    cursor: Option<&'a str>,
) -> DraftPageRequest<'a> {
    DraftPageRequest {
        subject,
        limit,
        cursor,
    }
}

fn unfiltered() -> DraftPageRequest<'static> {
    request(None, None, None)
}

fn expect_error(actual: Result<DraftPage, DiscoveryError>, expected: DiscoveryError) {
    assert_eq!(actual.err(), Some(expected));
}

fn saved(outcome: SaveOutcome) -> (String, String) {
    match outcome {
        SaveOutcome::Saved {
            reference,
            revision,
        } => (reference, revision),
        _ => panic!("settle synthetic draft"),
    }
}

fn create(
    authority: &DiscoveryLedger,
    mailbox: &mut DiscoveryMailbox<'_>,
    root_key: &str,
    subject: &str,
) -> (String, String, Uid) {
    let (reference, revision) =
        saved(
            authority
                .outbox()
                .save(mailbox, root_key, &draft(subject), None, None),
        );
    let at = *mailbox.recording.drafts.last_key_value().unwrap().0;
    authority.remember(at, root_key, &reference);
    (reference, revision, at)
}

#[test]
fn only_current_roots_with_exact_metadata_are_discovered_and_their_reference_reopens() {
    let authority = DiscoveryLedger::new();
    let mut mailbox = DiscoveryMailbox::new();
    let (root, revision, earlier_uid) = create(&authority, &mut mailbox, "external1", "Earlier");
    let (same_root, settled_revision) = saved(authority.outbox().save(
        &mut mailbox,
        "edit-external1",
        &draft("Current"),
        Some(&root),
        Some(&revision),
    ));
    assert!(same_root == root);
    let head = uid(earlier_uid.get() + 1);
    authority.remember(head, "external1", &root);

    let (hidden, hidden_revision, _) = create(&authority, &mut mailbox, "pending-root", "Hidden");
    mailbox.recording.append_receipt = AppendReceipt::Lost;
    assert!(matches!(
        authority.outbox().save(
            &mut mailbox,
            "pending-edit",
            &draft("Unsettled"),
            Some(&hidden),
            Some(&hidden_revision),
        ),
        SaveOutcome::Unknown
    ));
    mailbox.recording.append_receipt = AppendReceipt::Matched;

    let (_, _, deleted) = create(&authority, &mut mailbox, "deleted", "Deleted");
    mailbox
        .recording
        .drafts
        .get_mut(&deleted)
        .unwrap()
        .flags
        .push("\\Deleted".into());
    let (_, _, vanished) = create(&authority, &mut mailbox, "vanished", "Vanished");
    mailbox.recording.drafts.remove(&vanished);
    let (_, _, unflagged) = create(&authority, &mut mailbox, "unflagged", "Unflagged");
    mailbox.recording.drafts.get_mut(&unflagged).unwrap().flags = vec!["\\Seen".into()];
    let (_, _, duplicate) = create(&authority, &mut mailbox, "wrong-marker", "Wrong marker");
    let copy = mailbox.recording.drafts[&head].clone();
    mailbox.recording.drafts.insert(duplicate, copy.clone());
    let (another, _, latest) = create(&authority, &mut mailbox, "latest", "Latest");
    mailbox.recording.drafts.insert(uid(latest.get() + 1), copy);

    let before = mailbox.recording.drafts.clone();
    let original_call_count = mailbox.recording.calls.len();
    let page = authority
        .outbox()
        .discover(&mut mailbox, unfiltered(), NOW)
        .expect("eligible roots and omissions");
    assert_eq!(page.drafts.len(), 2);
    assert!(page.drafts[0].reference == another);
    assert!(page.drafts[1].reference == root);
    assert_eq!(page.drafts[0].subject.as_deref(), Some("Latest"));
    assert_eq!(page.drafts[1].subject.as_deref(), Some("Current"));
    assert!(page.next_cursor.is_none());
    assert_eq!(
        mailbox.metadata_reads,
        [latest, duplicate, unflagged, vanished, deleted, head]
    );
    assert!(mailbox.recording.drafts == before);
    mailbox.assert_discovery_only_since(original_call_count);

    let opened = authority
        .outbox()
        .open(&mut mailbox, &page.drafts[1].reference)
        .expect("the discovered reference is a normal managed root reference");
    assert!(opened.revision == settled_revision);
    assert_eq!(opened.draft.subject, "Current");
}

#[test]
fn an_empty_filtered_page_advances_past_the_last_examined_candidate() {
    let authority = DiscoveryLedger::new();
    let mut mailbox = DiscoveryMailbox::new();
    let (oldest, _, oldest_uid) = create(&authority, &mut mailbox, "oldest", "Needle [Σ]");
    for item in 1..=32 {
        create(
            &authority,
            &mut mailbox,
            &format!("other-{item}"),
            "Unrelated",
        );
    }
    let initial_call_count = mailbox.recording.calls.len();
    let first = authority
        .outbox()
        .discover(
            &mut mailbox,
            request(Some("  NEEDLE [ς]  "), Some(25), None),
            NOW,
        )
        .expect("bounded empty page");
    mailbox.assert_discovery_only_since(initial_call_count);
    assert!(first.drafts.is_empty());
    assert_eq!(
        mailbox.metadata_reads,
        (oldest_uid.get() + 1..=oldest_uid.get() + 32)
            .rev()
            .map(uid)
            .collect::<Vec<_>>()
    );
    let cursor = first
        .next_cursor
        .expect("the unexamined candidate has a continuation");
    let encoded = cursor.strip_prefix("drafts1.").expect("versioned cursor");
    assert_eq!(encoded.len(), 54);
    assert!(
        encoded
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    );

    let (_, _, newer) = create(&authority, &mut mailbox, "new-root", "Needle [σ]");
    let later_call_count = mailbox.recording.calls.len();
    mailbox.metadata_reads.clear();
    let resumed = authority
        .outbox()
        .discover(
            &mut mailbox,
            request(Some("  NEEDLE [ς]  "), Some(25), Some(&cursor)),
            NOW + 1,
        )
        .expect("resume with same scope and persisted key");
    assert_eq!(resumed.drafts.len(), 1);
    assert!(resumed.drafts[0].reference == oldest);
    assert_eq!(mailbox.metadata_reads, [oldest_uid]);
    assert!(resumed.next_cursor.is_none());
    assert!(
        authority
            .walks
            .borrow()
            .iter()
            .any(|(before, _)| *before == Some(uid(oldest_uid.get() + 1)))
    );

    mailbox.metadata_reads.clear();
    let restarted = authority
        .outbox()
        .discover(
            &mut mailbox,
            request(Some("NEEDLE [ς]"), Some(1), None),
            NOW + 2,
        )
        .expect("new scan");
    assert_eq!(restarted.drafts[0].subject.as_deref(), Some("Needle [σ]"));
    assert_eq!(mailbox.metadata_reads.first(), Some(&newer));
    mailbox.assert_discovery_only_since(later_call_count);
}

#[test]
fn cursor_checks_authentication_expiry_query_limit_and_every_live_scope_binding() {
    let authority = DiscoveryLedger::new();
    let mut mailbox = DiscoveryMailbox::new();
    create(&authority, &mut mailbox, "first", "Match first");
    create(&authority, &mut mailbox, "second", "Match second");
    let cursor = authority
        .outbox()
        .discover(&mut mailbox, request(Some("Match"), Some(1), None), NOW)
        .expect("first result")
        .next_cursor
        .expect("second candidate remains");

    let mut changed = cursor.as_bytes().to_vec();
    let first_encoded = "drafts1.".len();
    changed[first_encoded] = if changed[first_encoded] == b'A' {
        b'B'
    } else {
        b'A'
    };
    let tampered = String::from_utf8(changed).unwrap();
    for (subject, limit, cursor, now) in [
        ("Match", 1, tampered.as_str(), NOW),
        ("changed", 1, cursor.as_str(), NOW),
        ("Match", 2, cursor.as_str(), NOW),
        ("Match", 1, cursor.as_str(), NOW + 900),
    ] {
        expect_error(
            authority.outbox().discover(
                &mut mailbox,
                request(Some(subject), Some(limit), Some(cursor)),
                now,
            ),
            DiscoveryError::Restart,
        );
    }
    expect_error(
        authority.outbox_with_key([0x77; 32]).discover(
            &mut mailbox,
            request(Some("Match"), Some(1), Some(&cursor)),
            NOW,
        ),
        DiscoveryError::Restart,
    );

    let mutations: [fn(&mut Grant); 7] = [
        |grant| grant.revision = "other-revision".into(),
        |grant| grant.scope.owner_id = "other-owner".into(),
        |grant| grant.scope.connection_id = "other-connection".into(),
        |grant| grant.enrollment_id = "fedcba9876543210fedcba9876543210".into(),
        |grant| grant.scope.mailbox_id = "other@example.invalid".into(),
        |grant| grant.scope.folder = "Private/Other".into(),
        |grant| grant.scope.uid_validity = uid(997),
    ];
    for mutate in mutations {
        authority.ledger().change_grant(mutate);
        let grant = authority.current_grant().unwrap();
        mailbox.recording.selected_scope = grant.scope;
        expect_error(
            authority.outbox().discover(
                &mut mailbox,
                request(Some("Match"), Some(1), Some(&cursor)),
                NOW + 1,
            ),
            DiscoveryError::Restart,
        );
        authority.ledger().change_grant(|grant| {
            grant.scope = scope();
            grant.enrollment_id = ENROLLMENT.into();
            grant.revision = "lease-a".into();
        });
        mailbox.recording.selected_scope = scope();
    }
    let last_instant = authority
        .outbox()
        .discover(
            &mut mailbox,
            request(Some("Match"), Some(1), Some(&cursor)),
            NOW + 899,
        )
        .expect("unchanged binding before expiry");
    assert_eq!(
        last_instant.drafts[0].subject.as_deref(),
        Some("Match first")
    );
}

#[test]
fn input_errors_and_missing_authority_do_not_read_the_provider() {
    let authority = DiscoveryLedger::new();
    let mut mailbox = DiscoveryMailbox::new();
    let too_long = "ê".repeat(129);
    for invalid in [
        request(Some("   "), None, None),
        request(Some(&too_long), None, None),
        request(Some("two\nlines"), None, None),
        request(Some("one\u{202e}two"), None, None),
        request(None, Some(0), None),
        request(None, Some(26), None),
        request(None, None, Some("drafts1.short")),
    ] {
        expect_error(
            authority.outbox().discover(&mut mailbox, invalid, NOW),
            DiscoveryError::InvalidArguments,
        );
    }
    authority
        .ledger()
        .change_grant(|grant| grant.read_drafts = false);
    expect_error(
        authority.outbox().discover(&mut mailbox, unfiltered(), NOW),
        DiscoveryError::Unavailable,
    );
    assert_eq!(mailbox.selections, 0);
    assert!(mailbox.metadata_reads.is_empty());
    assert!(authority.walks.borrow().is_empty());

    authority
        .ledger()
        .change_grant(|grant| grant.read_drafts = true);
    authority.discovery_available.set(false);
    expect_error(
        authority.outbox().discover(&mut mailbox, unfiltered(), NOW),
        DiscoveryError::Unavailable,
    );
    assert!(mailbox.metadata_reads.is_empty());
}

#[test]
fn display_subjects_are_decoded_cleaned_bounded_and_filtered_literally() {
    let authority = DiscoveryLedger::new();
    let mut mailbox = DiscoveryMailbox::new();
    let (_, _, missing) = create(&authority, &mut mailbox, "missing", "Unused");
    mailbox.set_subject_header(missing, "");
    let (_, _, long) = create(&authority, &mut mailbox, "long", "Unused");
    mailbox.set_subject_header(long, &format!("Subject: {}\r\n", "x".repeat(540)));
    let (_, _, decoded) = create(&authority, &mut mailbox, "decoded", "Unused");
    mailbox.set_subject_header(
        decoded,
        "Subject: =?UTF-8?Q?Caf=C3=A9_[Plan]=E2=80=AE_Draft=C2=85?=\r\n",
    );
    let (_, _, sharp_s) = create(&authority, &mut mailbox, "sharp-s", "Straße");
    let page = authority
        .outbox()
        .discover(&mut mailbox, unfiltered(), NOW)
        .expect("plain display subjects");
    assert_eq!(
        page.drafts
            .iter()
            .map(|draft| draft.subject.as_deref())
            .collect::<Vec<_>>(),
        [
            Some("Straße"),
            Some("Café [Plan] Draft"),
            Some("x".repeat(512).as_str()),
            None
        ]
    );
    assert_eq!(mailbox.metadata_reads, [sharp_s, decoded, long, missing]);

    // The provider replies identically on the next scan.
    mailbox.set_subject_header(missing, "");
    mailbox.set_subject_header(long, &format!("Subject: {}\r\n", "x".repeat(540)));
    mailbox.set_subject_header(
        decoded,
        "Subject: =?UTF-8?Q?Caf=C3=A9_[Plan]=E2=80=AE_Draft=C2=85?=\r\n",
    );
    let page = authority
        .outbox()
        .discover(&mut mailbox, request(Some("É [pLAN]"), None, None), NOW)
        .expect("literal accented case-insensitive match");
    assert_eq!(page.drafts.len(), 1);
    assert_eq!(page.drafts[0].subject.as_deref(), Some("Café [Plan] Draft"));

    for filter in ["Cafe", "STRASSE", "[Plans]"] {
        mailbox.set_subject_header(missing, "");
        mailbox.set_subject_header(
            decoded,
            "Subject: =?UTF-8?Q?Caf=C3=A9_[Plan]=E2=80=AE_Draft=C2=85?=\r\n",
        );
        let empty = authority
            .outbox()
            .discover(&mut mailbox, request(Some(filter), None, None), NOW)
            .expect("successful empty result");
        assert!(empty.drafts.is_empty());
        assert!(empty.next_cursor.is_none());
    }
}

#[test]
fn the_default_page_returns_ten_and_the_continuation_preserves_order() {
    let authority = DiscoveryLedger::new();
    let mut mailbox = DiscoveryMailbox::new();
    for number in 0..12 {
        let text = format!("Draft {number}");
        create(&authority, &mut mailbox, &format!("draft-{number}"), &text);
    }
    let page = authority
        .outbox()
        .discover(&mut mailbox, unfiltered(), NOW)
        .expect("first page");
    let expected = (2..12)
        .rev()
        .map(|number| format!("Draft {number}"))
        .collect::<Vec<_>>();
    assert_eq!(
        page.drafts
            .iter()
            .map(|row| row.subject.as_deref().unwrap())
            .collect::<Vec<_>>(),
        expected,
    );
    let cursor = page.next_cursor.expect("two more roots");
    let remainder = authority
        .outbox()
        .discover(&mut mailbox, request(None, None, Some(&cursor)), NOW)
        .expect("last page");
    assert_eq!(
        remainder
            .drafts
            .iter()
            .map(|row| row.subject.as_deref().unwrap())
            .collect::<Vec<_>>(),
        ["Draft 1", "Draft 0"]
    );
    assert!(remainder.next_cursor.is_none());
}

#[test]
fn a_provider_failure_after_a_valid_candidate_withholds_the_whole_page() {
    let authority = DiscoveryLedger::new();
    let mut mailbox = DiscoveryMailbox::new();
    let (_, _, older) = create(&authority, &mut mailbox, "older", "Older");
    let (_, _, newer) = create(&authority, &mut mailbox, "newer", "Newer");
    for response in [
        None,
        Some(DraftMetadata::Found {
            uid: newer,
            flags: vec!["\\Draft".into()],
            headers: format!("{}\r\nSubject: Older\r\n\r\n", mailbox.marker_line(older))
                .into_bytes(),
        }),
    ] {
        mailbox.overrides.insert(older, response);
        mailbox.metadata_reads.clear();
        expect_error(
            authority.outbox().discover(&mut mailbox, unfiltered(), NOW),
            DiscoveryError::Unavailable,
        );
        assert_eq!(mailbox.metadata_reads, [newer, older]);
    }
}

#[test]
fn discovery_rejects_wrong_folder_mailbox_and_uidvalidity() {
    let authority = DiscoveryLedger::new();
    let mut mailbox = DiscoveryMailbox::new();
    create(&authority, &mut mailbox, "one", "Private");
    let mutations: [fn(&mut Scope); 3] = [
        |scope| scope.folder = "Other/Drafts".into(),
        |scope| scope.mailbox_id = "other@example.invalid".into(),
        |scope| scope.uid_validity = uid(9876),
    ];
    for mutate in mutations {
        mailbox.recording.selected_scope = scope();
        mutate(&mut mailbox.recording.selected_scope);
        expect_error(
            authority.outbox().discover(&mut mailbox, unfiltered(), NOW),
            DiscoveryError::Unavailable,
        );
        assert!(mailbox.metadata_reads.is_empty());
    }
    mailbox.recording.selected_scope = scope();
    mailbox.uid_validity_after_metadata = Some(uid(9876));
    expect_error(
        authority.outbox().discover(&mut mailbox, unfiltered(), NOW),
        DiscoveryError::Unavailable,
    );
}

#[test]
fn in_flight_grant_loss_and_changed_exact_head_expose_no_page() {
    let authority = DiscoveryLedger::new();
    let mut mailbox = DiscoveryMailbox::new();
    let (_, revision, at) = create(&authority, &mut mailbox, "root", "Original");
    let calls_before_discovery = mailbox.recording.calls.len();
    mailbox.on_metadata = Some(Box::new(|| {
        authority
            .ledger()
            .change_grant(|grant| grant.read_drafts = false);
    }));
    expect_error(
        authority.outbox().discover(&mut mailbox, unfiltered(), NOW),
        DiscoveryError::Unavailable,
    );
    assert_eq!(mailbox.metadata_reads, [at]);
    assert_eq!(
        mailbox.selections, mailbox.selections_at_last_metadata,
        "withdrawal during the last metadata read must prevent any further select"
    );
    mailbox.assert_discovery_only_since(calls_before_discovery);

    authority
        .ledger()
        .change_grant(|grant| grant.read_drafts = true);
    let operation = operation_id(&KEY, ENROLLMENT, "root").unwrap();
    let concurrent_authority = &authority;
    mailbox.on_metadata = Some(Box::new(move || {
        let grant = concurrent_authority.current_grant().unwrap();
        let predecessor = Reference {
            request_id: operation,
            revision,
            uid: at,
        };
        assert!(matches!(
            concurrent_authority.claim(
                &grant,
                "concurrent-revision",
                "fictional-new-revision",
                Some(&predecessor)
            ),
            ClaimOutcome::Acquired,
        ));
        assert!(concurrent_authority.confirm(
            &grant,
            &Reference {
                request_id: "concurrent-revision".into(),
                revision: "fictional-new-revision".into(),
                uid: uid(at.get() + 1),
            }
        ));
    }));
    expect_error(
        authority.outbox().discover(&mut mailbox, unfiltered(), NOW),
        DiscoveryError::Unavailable,
    );
}

#[test]
fn the_entire_metadata_section_is_validated_before_flags_or_marker_can_omit_a_row() {
    let authority = DiscoveryLedger::new();
    let mut mailbox = DiscoveryMailbox::new();
    let (_, _, older) = create(&authority, &mut mailbox, "older-check", "Older");
    let (newer_reference, _, newer) = create(&authority, &mut mailbox, "newer-check", "Newer");
    let marker = mailbox.marker_line(older).to_owned();
    let duplicate = format!("{marker}\r\nMessage-ID: <other@example.invalid>\r\n");
    let paired = format!("{duplicate}Subject: Older\r\n\r\n");

    mailbox.overrides.insert(
        older,
        Some(DraftMetadata::Found {
            uid: older,
            flags: vec!["\\Draft".into()],
            headers: paired.into_bytes(),
        }),
    );
    let page = authority
        .outbox()
        .discover(&mut mailbox, unfiltered(), NOW)
        .expect("a well-formed ambiguous marker only omits the affected row");
    assert_eq!(page.drafts.len(), 1);
    assert!(page.drafts[0].reference == newer_reference);
    assert_eq!(mailbox.metadata_reads, [newer, older]);

    for (headers, flags) in [
        (
            format!("{marker}\r\nSubject: truncated"),
            vec!["\\Draft".into(), "\\Deleted".into()],
        ),
        (
            format!("{duplicate}Subject: Older\r\nFrom: outside@example.invalid\r\n\r\n"),
            vec!["\\Draft".into()],
        ),
    ] {
        mailbox.overrides.insert(
            older,
            Some(DraftMetadata::Found {
                uid: older,
                flags,
                headers: headers.into_bytes(),
            }),
        );
        mailbox.metadata_reads.clear();
        expect_error(
            authority.outbox().discover(&mut mailbox, unfiltered(), NOW),
            DiscoveryError::Unavailable,
        );
        assert_eq!(mailbox.metadata_reads, [newer, older]);
    }
}

#[test]
fn the_lookahead_candidate_uses_no_provider_metadata_until_its_own_page() {
    let authority = DiscoveryLedger::new();
    let mut mailbox = DiscoveryMailbox::new();
    let (_, _, oldest) = create(&authority, &mut mailbox, "lookahead", "Older");
    for index in 0..32 {
        create(
            &authority,
            &mut mailbox,
            &format!("newer-{index}"),
            "No match",
        );
    }
    mailbox.overrides.insert(oldest, None);
    let page = authority
        .outbox()
        .discover(
            &mut mailbox,
            request(Some("Unmatched"), Some(25), None),
            NOW,
        )
        .expect("lookahead failure cannot affect the initial page");
    assert!(page.drafts.is_empty());
    assert_eq!(mailbox.metadata_reads.len(), 32);
    assert!(!mailbox.metadata_reads.contains(&oldest));
    let cursor = page
        .next_cursor
        .expect("lookahead proves there is more work");

    mailbox.metadata_reads.clear();
    expect_error(
        authority.outbox().discover(
            &mut mailbox,
            request(Some("Unmatched"), Some(25), Some(&cursor)),
            NOW,
        ),
        DiscoveryError::Unavailable,
    );
    assert_eq!(mailbox.metadata_reads, [oldest]);
}
