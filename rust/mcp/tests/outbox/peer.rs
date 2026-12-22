// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    num::NonZeroU32,
};

use ponsonby_mcp::outbox::{
    Access, AppendUid, Authority, Claim, ClaimOutcome, Draft, DraftHeaders, DraftText, Grant,
    Mailbox, Outbox, Reference, Scope, Selection,
};

pub(super) const KEY: [u8; 32] = [0x42; 32];
pub(super) const ENROLLMENT: &str = "0123456789abcdef0123456789abcdef";
pub(super) const FROM: &str = "sender@example.invalid";

pub(super) fn uid(number: u32) -> NonZeroU32 {
    NonZeroU32::new(number).expect("fictional UID is nonzero")
}

pub(super) fn scope() -> Scope {
    Scope {
        owner_id: "owner-fixture".into(),
        connection_id: "connection-fixture".into(),
        mailbox_id: "billing@example.invalid".into(),
        folder: "Bob/Outbox".into(),
        uid_validity: uid(2345),
    }
}

fn scope_copy(value: &Scope) -> Scope {
    Scope {
        owner_id: value.owner_id.clone(),
        connection_id: value.connection_id.clone(),
        mailbox_id: value.mailbox_id.clone(),
        folder: value.folder.clone(),
        uid_validity: value.uid_validity,
    }
}

fn same_scope(first: &Scope, second: &Scope) -> bool {
    first.owner_id == second.owner_id
        && first.connection_id == second.connection_id
        && first.mailbox_id == second.mailbox_id
        && first.folder == second.folder
        && first.uid_validity == second.uid_validity
}

pub(super) fn draft(subject: &str) -> Draft {
    Draft {
        subject: subject.into(),
        body: "first\r\nsecond\nthird\rfinal".into(),
        to: vec!["one@example.invalid".into(), "two@example.invalid".into()],
        cc: vec!["copy@example.invalid".into()],
        bcc: vec!["blind@example.invalid".into()],
    }
}

pub(super) fn core(lease: &Ledger) -> Outbox<'_> {
    Outbox::new(scope(), FROM.into(), KEY, ENROLLMENT.into(), lease)
        .expect("valid fictional outbox settings")
}

struct ClaimRecord {
    evidence: Claim,
    predecessor: Option<Reference>,
    confirmed: bool,
}

impl ClaimRecord {
    fn reference(&self, request_id: &str) -> Option<Reference> {
        Some(Reference {
            request_id: request_id.into(),
            revision: self.evidence.revision.clone(),
            uid: self.evidence.uid?,
        })
    }
}

pub(super) struct Ledger {
    grant: RefCell<Grant>,
    requests: RefCell<BTreeMap<String, ClaimRecord>>,
    pub(super) next_claim: Cell<Option<ClaimOutcome>>,
    pub(super) confirmations: Cell<usize>,
    pub(super) remember_uid_without_confirming: Cell<bool>,
}

impl Ledger {
    pub(super) fn new() -> Self {
        Self {
            grant: RefCell::new(Grant {
                scope: scope(),
                enrollment_id: ENROLLMENT.into(),
                revision: "lease-a".into(),
                read_drafts: true,
                write_drafts: true,
            }),
            requests: RefCell::new(BTreeMap::new()),
            next_claim: Cell::new(None),
            confirmations: Cell::new(0),
            remember_uid_without_confirming: Cell::new(false),
        }
    }

    pub(super) fn change_grant(&self, change: impl FnOnce(&mut Grant)) {
        change(&mut self.grant.borrow_mut());
    }

    pub(super) fn remember_original(
        &self,
        operation_id: &str,
        revision: &str,
        uid: Option<NonZeroU32>,
    ) {
        let record = ClaimRecord {
            evidence: Claim {
                root_request_id: operation_id.into(),
                revision: revision.into(),
                uid,
            },
            predecessor: None,
            confirmed: uid.is_some(),
        };
        assert!(
            self.requests
                .borrow_mut()
                .insert(operation_id.into(), record)
                .is_none()
        );
    }

    pub(super) fn record_count(&self) -> usize {
        self.requests.borrow().len()
    }
}

impl Authority for Ledger {
    fn current_grant(&self) -> Option<Grant> {
        let grant = self.grant.borrow();
        Some(Grant {
            scope: scope_copy(&grant.scope),
            enrollment_id: grant.enrollment_id.clone(),
            revision: grant.revision.clone(),
            read_drafts: grant.read_drafts,
            write_drafts: grant.write_drafts,
        })
    }

    fn claim(
        &self,
        grant: &Grant,
        request_id: &str,
        revision: &str,
        previous: Option<&Reference>,
    ) -> ClaimOutcome {
        let live = self.grant.borrow();
        if !live.write_drafts
            || live.revision != grant.revision
            || live.enrollment_id != grant.enrollment_id
            || !same_scope(&live.scope, &grant.scope)
        {
            return ClaimOutcome::Unavailable;
        }
        if let Some(outcome) = self.next_claim.take() {
            return outcome;
        }

        let mut requests = self.requests.borrow_mut();
        if let Some(stored) = requests.get(request_id) {
            return if stored.evidence.revision == revision
                && same_predecessor(stored.predecessor.as_ref(), previous)
            {
                ClaimOutcome::Existing
            } else {
                ClaimOutcome::Conflict
            };
        }

        let root = match previous {
            Some(previous) => {
                let Some(predecessor) = requests.get(&previous.request_id) else {
                    return ClaimOutcome::Conflict;
                };
                let already_reserved = requests
                    .values()
                    .any(|record| same_predecessor(record.predecessor.as_ref(), Some(previous)));
                if !predecessor.confirmed
                    || predecessor.evidence.uid != Some(previous.uid)
                    || predecessor.evidence.revision != previous.revision
                    || already_reserved
                {
                    return ClaimOutcome::Conflict;
                }
                predecessor.evidence.root_request_id.clone()
            }
            None => request_id.into(),
        };
        requests.insert(
            request_id.into(),
            ClaimRecord {
                evidence: Claim {
                    root_request_id: root,
                    revision: revision.into(),
                    uid: None,
                },
                predecessor: previous.map(|value| Reference {
                    request_id: value.request_id.clone(),
                    uid: value.uid,
                    revision: value.revision.clone(),
                }),
                confirmed: false,
            },
        );
        ClaimOutcome::Acquired
    }

    fn find(&self, _grant: &Grant, request_id: &str) -> Option<Claim> {
        let requests = self.requests.borrow();
        let evidence = &requests.get(request_id)?.evidence;
        Some(Claim {
            root_request_id: evidence.root_request_id.clone(),
            revision: evidence.revision.clone(),
            uid: evidence.uid,
        })
    }

    fn confirm(&self, grant: &Grant, reference: &Reference) -> bool {
        self.confirmations.set(self.confirmations.get() + 1);
        // A completed APPEND settles its acquired request even after withdrawal.
        if grant.enrollment_id != ENROLLMENT || !same_scope(&grant.scope, &scope()) {
            return false;
        }
        let mut requests = self.requests.borrow_mut();
        let Some(record) = requests.get_mut(&reference.request_id) else {
            return false;
        };
        if record.evidence.revision != reference.revision
            || record
                .evidence
                .uid
                .is_some_and(|known| known != reference.uid)
        {
            return false;
        }
        record.evidence.uid = Some(reference.uid);
        if self.remember_uid_without_confirming.get() {
            return false;
        }
        record.confirmed = true;
        true
    }

    fn head(&self, _grant: &Grant, root_request_id: &str) -> Option<Reference> {
        let requests = self.requests.borrow();
        let mut request_id = root_request_id;
        loop {
            let record = requests.get(request_id)?;
            let successor = requests.iter().find(|(_, candidate)| {
                candidate
                    .predecessor
                    .as_ref()
                    .is_some_and(|previous| previous.request_id == request_id)
            });
            match successor {
                Some((successor_id, _)) => request_id = successor_id,
                None if record.confirmed => return record.reference(request_id),
                None => return None,
            }
        }
    }

    fn confirmed_revision(
        &self,
        _grant: &Grant,
        root_request_id: &str,
        revision: &str,
    ) -> Option<Reference> {
        let requests = self.requests.borrow();
        let (request_id, record) = requests.iter().find(|(_, record)| {
            record.confirmed
                && record.evidence.root_request_id == root_request_id
                && record.evidence.revision == revision
        })?;
        record.reference(request_id)
    }
}

fn same_predecessor(first: Option<&Reference>, second: Option<&Reference>) -> bool {
    match (first, second) {
        (Some(first), Some(second)) => {
            first.request_id == second.request_id
                && first.uid == second.uid
                && first.revision == second.revision
        }
        (None, None) => true,
        (Some(_), None) | (None, Some(_)) => false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NativeDraft {
    pub(super) source: Vec<u8>,
    pub(super) flags: Vec<String>,
}

#[derive(Clone, Copy)]
pub(super) enum AppendReceipt {
    Matched,
    Lost,
    WrongUidValidity,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum MailboxCall {
    Select,
    Headers(NonZeroU32),
    Text(NonZeroU32),
    Append,
}

pub(super) struct RecordingMailbox<'a> {
    pub(super) drafts: BTreeMap<NonZeroU32, NativeDraft>,
    pub(super) selected_scope: Scope,
    pub(super) uidplus: bool,
    pub(super) append_receipt: AppendReceipt,
    pub(super) appends: usize,
    pub(super) header_reads: usize,
    pub(super) body_reads: usize,
    pub(super) body_origin: usize,
    pub(super) declared_size: Option<usize>,
    pub(super) header_uid: Option<NonZeroU32>,
    pub(super) body_uid: Option<NonZeroU32>,
    pub(super) last_body_limit: Option<usize>,
    pub(super) on_select: Option<Box<dyn FnOnce() + 'a>>,
    pub(super) on_append: Option<Box<dyn FnOnce() + 'a>>,
    pub(super) selection_after_body: Option<Selection>,
    pub(super) when_selection_changes: Option<&'a dyn Fn() -> bool>,
    pub(super) on_body: Option<Box<dyn FnOnce() + 'a>>,
    pub(super) events: Vec<&'static str>,
    pub(super) calls: Vec<MailboxCall>,
    next_uid: u32,
}

impl RecordingMailbox<'_> {
    pub(super) fn new() -> Self {
        Self {
            drafts: BTreeMap::new(),
            selected_scope: scope(),
            uidplus: true,
            append_receipt: AppendReceipt::Matched,
            appends: 0,
            header_reads: 0,
            body_reads: 0,
            body_origin: 0,
            declared_size: None,
            header_uid: None,
            body_uid: None,
            last_body_limit: None,
            on_select: None,
            selection_after_body: None,
            when_selection_changes: None,
            on_body: None,
            on_append: None,
            events: Vec::new(),
            calls: Vec::new(),
            next_uid: 51,
        }
    }
}

impl Mailbox for RecordingMailbox<'_> {
    fn select(&mut self, requested: &Scope, access: Access) -> Option<Selection> {
        assert!(
            same_scope(requested, &scope()),
            "unexpected requested scope"
        );
        self.calls.push(MailboxCall::Select);
        self.events.push(match access {
            Access::Read => "read select",
            Access::Write => "write select",
        });
        if let Some(change) = self.on_select.take() {
            change();
        }
        Some(Selection {
            scope: scope_copy(&self.selected_scope),
            uidplus: self.uidplus,
        })
    }

    fn headers(&mut self, uid: NonZeroU32) -> Option<DraftHeaders> {
        self.calls.push(MailboxCall::Headers(uid));
        self.header_reads += 1;
        let draft = self.drafts.get(&uid)?;
        let (headers, _) = message_sections(&draft.source)?;
        Some(DraftHeaders {
            uid: self.header_uid.unwrap_or(uid),
            flags: draft.flags.clone(),
            size: self.declared_size.unwrap_or(draft.source.len()),
            bytes: headers.to_vec(),
        })
    }

    fn text(&mut self, uid: NonZeroU32, limit: usize) -> Option<DraftText> {
        self.calls.push(MailboxCall::Text(uid));
        self.body_reads += 1;
        self.last_body_limit = Some(limit);
        if let Some(change) = self.on_body.take() {
            change();
        }
        let draft = self.drafts.get(&uid)?;
        let (_, body) = message_sections(&draft.source)?;
        if self.selection_after_body.is_some()
            && self.when_selection_changes.is_none_or(|change| change())
            && let Some(selection) = self.selection_after_body.take()
        {
            self.selected_scope = selection.scope;
            self.uidplus = selection.uidplus;
        }
        Some(DraftText {
            uid: self.body_uid.unwrap_or(uid),
            flags: draft.flags.clone(),
            origin: self.body_origin,
            bytes: body[..limit.min(body.len())].to_vec(),
            selection: Selection {
                scope: scope_copy(&self.selected_scope),
                uidplus: self.uidplus,
            },
        })
    }

    fn append_draft(&mut self, source: &[u8]) -> Option<AppendUid> {
        self.calls.push(MailboxCall::Append);
        self.events.push("append");
        self.appends += 1;
        let new_uid = uid(self.next_uid);
        self.next_uid += 1;
        self.drafts.insert(
            new_uid,
            NativeDraft {
                source: source.to_vec(),
                flags: vec!["\\Draft".into()],
            },
        );
        if let Some(change) = self.on_append.take() {
            change();
        }
        let uid_validity = match self.append_receipt {
            AppendReceipt::Matched => self.selected_scope.uid_validity,
            AppendReceipt::Lost => return None,
            AppendReceipt::WrongUidValidity => uid(99999),
        };
        Some(AppendUid {
            folder: self.selected_scope.folder.clone(),
            uid_validity,
            uid: new_uid,
        })
    }
}

fn message_sections(source: &[u8]) -> Option<(&[u8], &[u8])> {
    let delimiter = b"\r\n\r\n";
    let end_of_headers = source
        .windows(delimiter.len())
        .position(|part| part == delimiter)?;
    Some(source.split_at(end_of_headers + delimiter.len()))
}
