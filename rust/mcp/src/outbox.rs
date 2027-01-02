// SPDX-License-Identifier: AGPL-3.0-only

//! Managed, unsent drafts over a qualified private mailbox and durable claims.

#[cfg(unix)]
pub mod approval;
pub mod discovery;
#[cfg(test)]
mod discovery_tests;
#[cfg(unix)]
pub(crate) mod enrollment;
mod forward;
#[cfg(unix)]
pub(crate) mod ledger;
mod message;
mod reply;

pub(crate) use message::MAX_ORIGINAL_HEADERS;
pub(crate) use reply::ReplyDefaults;
pub use reply::{ReplyContext, ReplyDraft, ReplyMode};

use std::num::NonZeroU32;

enum ReadPurpose {
    Open,
    VerifyWritable,
    Reconcile,
}

use unicode_properties::{GeneralCategoryGroup, UnicodeGeneralCategory};

pub(crate) use message::valid_address;

pub use message::{
    MAX_MESSAGE_BYTES, decode, encode, legacy_revision, marker_key, message_id, operation_id,
    revision,
};

#[derive(Clone, PartialEq, Eq)]
pub struct Scope {
    pub owner_id: String,
    pub connection_id: String,
    pub mailbox_id: String,
    pub folder: String,
    pub uid_validity: NonZeroU32,
}

impl Scope {
    pub(crate) fn is_valid(&self) -> bool {
        let has_identity = [&self.owner_id, &self.connection_id, &self.mailbox_id]
            .iter()
            .all(|identity| !identity.is_empty());
        has_identity && valid_folder(&self.folder)
    }
}

pub(crate) fn valid_folder(folder: &str) -> bool {
    !folder.is_empty()
        && folder.len() <= 255
        && folder == folder.trim()
        && !folder.starts_with('\\')
        && folder.to_uppercase() != "INBOX"
        && !folder.chars().any(|ch| {
            matches!(ch, '%' | '*') || ch.general_category_group() == GeneralCategoryGroup::Other
        })
}

#[derive(Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Draft {
    pub subject: String,
    pub body: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
}

/// Internal coordinates. A public reference is the opaque root operation ID.
#[derive(Clone, PartialEq, Eq)]
pub struct Reference {
    pub request_id: String,
    pub uid: NonZeroU32,
    pub revision: String,
}

impl Reference {
    fn is_valid(&self) -> bool {
        valid_request_id(&self.request_id) && valid_revision(&self.revision)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Grant {
    pub scope: Scope,
    pub enrollment_id: String,
    pub revision: String,
    pub read_drafts: bool,
    pub write_drafts: bool,
}

pub struct Claim {
    pub root_request_id: String,
    pub revision: String,
    pub uid: Option<NonZeroU32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimOutcome {
    Acquired,
    Existing,
    Conflict,
    Unavailable,
    Unknown,
}

/// Implementations bind operations to one live holder and one protected ledger.
/// Acquisition atomically checks that grant, records the operation and reserves
/// the predecessor, if present. An exact replay can return Existing only.
/// Durable claims and their settled UIDs must survive interruptions and restarts.
pub trait Authority {
    fn current_grant(&self) -> Option<Grant>;

    fn claim(
        &self,
        grant: &Grant,
        request_id: &str,
        revision: &str,
        previous: Option<&Reference>,
    ) -> ClaimOutcome;

    fn find(&self, grant: &Grant, request_id: &str) -> Option<Claim>;

    /// Record the APPENDUID from an already committed claim, even after revocation.
    /// A settled UID is immutable. Confirming it again must be idempotent
    /// and must never move a newer head back to this version.
    fn confirm(&self, grant: &Grant, reference: &Reference) -> bool;

    /// A pending head hides all earlier versions until reconciliation.
    fn head(&self, grant: &Grant, root_request_id: &str) -> Option<Reference>;

    /// Read at most `limit` settled candidates in descending UID order,
    /// strictly below `before`. If there are `limit` rows, the last is UID-only
    /// lookahead. A failed or unsupported read returns None.
    fn discovery_heads(
        &self,
        grant: &Grant,
        before: Option<NonZeroU32>,
        limit: usize,
    ) -> Option<Vec<discovery::DraftCandidate>> {
        let _ = (grant, before, limit);
        None
    }

    /// An exact historical predecessor is needed to replay a settled edit.
    fn confirmed_revision(
        &self,
        grant: &Grant,
        root_request_id: &str,
        revision: &str,
    ) -> Option<Reference>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
}

pub struct Selection {
    pub scope: Scope,
    pub uidplus: bool,
}

pub struct DraftHeaders {
    pub uid: NonZeroU32,
    pub flags: Vec<String>,
    pub size: usize,
    pub bytes: Vec<u8>,
}

pub struct DraftText {
    /// Attest the live selection at completion of the TEXT fetch.
    pub selection: Selection,
    pub uid: NonZeroU32,
    pub flags: Vec<String>,
    pub origin: usize,
    pub bytes: Vec<u8>,
}

pub struct AppendUid {
    pub folder: String,
    pub uid_validity: NonZeroU32,
    pub uid: NonZeroU32,
}

/// The transport owns one authenticated IMAPS session, verifies the bound
/// personal non-sending folder and rights, and rejects malformed or ambiguous
/// responses. It never changes a draft's flags or selects a different folder.
pub trait Mailbox {
    /// Verify this scope and the requested rights using a read-only EXAMINE.
    fn select(&mut self, scope: &Scope, access: Access) -> Option<Selection>;

    /// Fetch only the managed draft header fields, SIZE and flags using PEEK.
    fn headers(&mut self, uid: NonZeroU32) -> Option<DraftHeaders>;

    /// Fetch just Subject, Message-ID and flags for the requested UID.
    /// None reports a failed or unsupported operation.
    fn discovery_metadata(&mut self, uid: NonZeroU32) -> Option<discovery::DraftMetadata> {
        let _ = uid;
        None
    }

    /// Fetch the single partial BODY.PEEK[TEXT] literal at origin zero.
    /// Verify selection, effective rights and capabilities at completion
    /// on this connection. Never echo the earlier EXAMINE as evidence.
    fn text(&mut self, uid: NonZeroU32, limit: usize) -> Option<DraftText>;

    /// Append once to the examined folder with \\Draft. Return only a tagged
    /// success containing one APPENDUID. Never retry an interrupted APPEND.
    fn append_draft(&mut self, source: &[u8]) -> Option<AppendUid>;
}

#[derive(PartialEq, Eq)]
enum DraftAssociation {
    Standalone,
    Reply(ReplyContext),
    Forward(String),
}

struct VerifiedDraft {
    draft: Draft,
    association: DraftAssociation,
    #[cfg(feature = "approval-rehearsal")]
    marker: String,
    #[cfg(feature = "approval-rehearsal")]
    source: Vec<u8>,
}

pub struct OpenedDraft {
    pub draft: Draft,
    pub reply: Option<ReplyContext>,
    pub revision: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SaveOutcome {
    Saved { reference: String, revision: String },
    Conflict,
    Unknown,
    Unavailable,
}

pub struct Outbox<'a> {
    scope: Scope,
    from: String,
    key: [u8; 32],
    marker_key: [u8; 32],
    enrollment_id: String,
    authority: &'a dyn Authority,
}

impl<'a> Outbox<'a> {
    /// Bind to one selected Outbox enrollment. The caller supplies its qualified key and sender.
    pub fn new(
        scope: Scope,
        from: String,
        key: [u8; 32],
        enrollment_id: String,
        authority: &'a dyn Authority,
    ) -> Option<Self> {
        if !scope.is_valid() || !message::valid_address(&from) || !valid_enrollment(&enrollment_id)
        {
            return None;
        }
        Some(Self {
            scope,
            from,
            marker_key: marker_key(&key),
            key,
            enrollment_id,
            authority,
        })
    }

    pub fn save(
        &self,
        mailbox: &mut dyn Mailbox,
        request_key: &str,
        draft: &Draft,
        reference: Option<&str>,
        expected_revision: Option<&str>,
    ) -> SaveOutcome {
        self.save_version(
            mailbox,
            request_key,
            draft,
            &DraftAssociation::Standalone,
            reference,
            expected_revision,
        )
    }

    fn save_version(
        &self,
        mailbox: &mut dyn Mailbox,
        request_key: &str,
        draft: &Draft,
        association: &DraftAssociation,
        reference: Option<&str>,
        expected_revision: Option<&str>,
    ) -> SaveOutcome {
        let Some(request_id) = operation_id(&self.key, &self.enrollment_id, request_key) else {
            return SaveOutcome::Unavailable;
        };
        let Some(grant) = self.grant(Access::Write) else {
            return SaveOutcome::Unavailable;
        };
        let (root, previous) = match (reference, expected_revision) {
            (None, None) => (request_id.as_str(), None),
            (Some(root), Some(expected)) => {
                if !valid_request_id(root) {
                    return SaveOutcome::Unavailable;
                }
                if !valid_revision(expected) {
                    return SaveOutcome::Conflict;
                }
                let Some(previous) = self.authority.confirmed_revision(&grant, root, expected)
                else {
                    return self.authorized(&grant, SaveOutcome::Conflict);
                };
                if previous.revision != expected
                    || !previous.is_valid()
                    || previous.request_id == request_id
                {
                    return self.authorized(&grant, SaveOutcome::Conflict);
                }
                (root, Some(previous))
            }
            (None, Some(_)) | (Some(_), None) => return SaveOutcome::Unavailable,
        };
        let Some(marker) = message_id(&self.marker_key, &self.scope, &request_id) else {
            return SaveOutcome::Unavailable;
        };
        let Some(source) = message::encode_version(&self.from, &marker, draft, association) else {
            return SaveOutcome::Unavailable;
        };
        let Some(selected) = self.select(mailbox, Access::Write) else {
            return SaveOutcome::Unavailable;
        };

        if !self.still_authorized(&grant, Access::Write) {
            return SaveOutcome::Unavailable;
        }
        let had_claim = if let Some(previous) = &previous {
            let has_claim = self.authority.find(&grant, &request_id).is_some();
            if !has_claim {
                if !selected.uidplus {
                    return SaveOutcome::Unavailable;
                }
                if self
                    .read_at(mailbox, &grant, ReadPurpose::VerifyWritable, previous)
                    .is_none_or(|draft| &draft.association != association)
                {
                    return self.authorized(&grant, SaveOutcome::Conflict);
                }
            }
            has_claim
        } else {
            if !selected.uidplus {
                return SaveOutcome::Unavailable;
            }
            false
        };

        let requested_revision = revision(&source);
        let outcome =
            self.authority
                .claim(&grant, &request_id, &requested_revision, previous.as_ref());
        let settled = match outcome {
            ClaimOutcome::Acquired => {
                // The reservation blocks another successor, while the second read detects
                // intervening native changes to the exact predecessor.
                if had_claim
                    || previous.as_ref().is_some_and(|previous| {
                        self.read_at(mailbox, &grant, ReadPurpose::VerifyWritable, previous)
                            .is_none_or(|draft| &draft.association != association)
                    })
                {
                    return self.authorized(&grant, SaveOutcome::Unknown);
                }
                self.append_claimed(
                    mailbox,
                    &grant,
                    &request_id,
                    requested_revision,
                    previous.as_ref(),
                    &source,
                )
                .map(|reference| (root.to_owned(), reference))
            }
            ClaimOutcome::Existing => self.read_claim(
                mailbox,
                &grant,
                &request_id,
                Some((root, &requested_revision)),
            ),
            ClaimOutcome::Conflict => {
                // Creates made before the folding change may have the old byte revision.
                // Find can locate the original receipt but cannot authorize a new append.
                if previous.is_some() || !matches!(association, DraftAssociation::Standalone) {
                    return self.authorized(&grant, SaveOutcome::Conflict);
                }
                let legacy = message::revision_in_legacy_format(&self.from, &marker, draft);
                let claim = self.authority.find(&grant, &request_id);
                let Some(claim) = claim.filter(|claim| {
                    claim.root_request_id == root
                        && claim.revision != requested_revision
                        && legacy.as_ref() == Some(&claim.revision)
                }) else {
                    return self.authorized(&grant, SaveOutcome::Conflict);
                };
                self.read_confirmed_claim(mailbox, &grant, &request_id, claim)
            }
            ClaimOutcome::Unavailable => return SaveOutcome::Unavailable,
            ClaimOutcome::Unknown => return self.authorized(&grant, SaveOutcome::Unknown),
        };
        self.save_result(&grant, settled)
    }

    /// Reconcile only an operation's previously recorded APPENDUID.
    pub fn reconcile(&self, mailbox: &mut dyn Mailbox, request_key: &str) -> SaveOutcome {
        let Some(request_id) = operation_id(&self.key, &self.enrollment_id, request_key) else {
            return SaveOutcome::Unavailable;
        };
        let Some(grant) = self.grant(Access::Write) else {
            return SaveOutcome::Unavailable;
        };
        // A receipt check never requests append rights from the provider.
        // The holder still needs authority over the original save.
        let settled = self
            .select(mailbox, Access::Read)
            .and_then(|_| self.read_claim(mailbox, &grant, &request_id, None));
        self.save_result(&grant, settled)
    }

    pub fn open(&self, mailbox: &mut dyn Mailbox, reference: &str) -> Option<OpenedDraft> {
        self.open_with_forward_binding(mailbox, reference)
            .map(|(opened, _)| opened)
    }

    pub(crate) fn open_with_forward_binding(
        &self,
        mailbox: &mut dyn Mailbox,
        reference: &str,
    ) -> Option<(OpenedDraft, Option<String>)> {
        if !valid_request_id(reference) {
            return None;
        }
        let grant = self.grant(Access::Read)?;
        // Resolve the reference within this mailbox before contacting IMAP.
        let head = self.authority.head(&grant, reference)?;
        self.select(mailbox, Access::Read)?;
        let VerifiedDraft {
            draft, association, ..
        } = self.read_at(mailbox, &grant, ReadPurpose::Open, &head)?;
        let (reply, forward_binding) = match association {
            DraftAssociation::Standalone => (None, None),
            DraftAssociation::Reply(reply) => (Some(reply), None),
            DraftAssociation::Forward(binding) => (None, Some(binding)),
        };
        let current = self.authority.head(&grant, reference)?;
        (head == current && self.still_authorized(&grant, Access::Read)).then_some((
            OpenedDraft {
                draft,
                reply,
                revision: head.revision,
            },
            forward_binding,
        ))
    }

    #[cfg(feature = "approval-rehearsal")]
    pub(crate) fn with_saved_draft<T>(
        &self,
        mailbox: &mut dyn Mailbox,
        reference: &str,
        use_draft: impl FnOnce(&Reference, &approval::SavedDraft<'_>) -> Option<T>,
    ) -> Option<T> {
        if !valid_request_id(reference) {
            return None;
        }
        let grant = self
            .grant(Access::Write)
            .filter(|grant| grant.read_drafts)?;
        let head = self.authority.head(&grant, reference)?;
        let verified = self.read_at(mailbox, &grant, ReadPurpose::VerifyWritable, &head)?;
        let saved = approval::SavedDraft::new(
            reference,
            &head,
            &self.from,
            &verified.marker,
            &verified.source,
        )?;
        // This observation carries the source. The caller must lock and recheck
        // the same head and grant before using it as approval evidence.
        use_draft(&head, &saved)
    }

    fn grant(&self, access: Access) -> Option<Grant> {
        let grant = self.authority.current_grant()?;
        let allowed = match access {
            Access::Read => grant.read_drafts,
            Access::Write => grant.write_drafts,
        };
        let same_binding = grant.scope == self.scope && grant.enrollment_id == self.enrollment_id;
        (allowed && same_binding && !grant.revision.is_empty()).then_some(grant)
    }

    fn still_authorized(&self, grant: &Grant, access: Access) -> bool {
        self.grant(access).as_ref() == Some(grant)
    }

    fn select(&self, mailbox: &mut dyn Mailbox, access: Access) -> Option<Selection> {
        mailbox
            .select(&self.scope, access)
            .filter(|selection| selection.scope == self.scope)
    }

    fn read_at(
        &self,
        mailbox: &mut dyn Mailbox,
        grant: &Grant,
        purpose: ReadPurpose,
        reference: &Reference,
    ) -> Option<VerifiedDraft> {
        let access = match purpose {
            ReadPurpose::Open => Access::Read,
            ReadPurpose::VerifyWritable | ReadPurpose::Reconcile => Access::Write,
        };
        if !reference.is_valid() || !self.still_authorized(grant, access) {
            return None;
        }
        let marker = message_id(&self.marker_key, &self.scope, &reference.request_id)?;
        // Verify a writable destination using EXAMINE and PEEK.
        // After the final PEEK, only local checks may precede the handoff or APPEND.
        let requires_writable = matches!(purpose, ReadPurpose::VerifyWritable);
        if requires_writable
            && (!self.select(mailbox, Access::Write)?.uidplus
                || !self.still_authorized(grant, access))
        {
            return None;
        }
        let headers = mailbox.headers(reference.uid)?;
        let is_target = headers.uid == reference.uid && is_unsent(&headers.flags);
        let is_bounded = headers.bytes.len() < headers.size && headers.size <= MAX_MESSAGE_BYTES;
        if !is_target || !is_bounded || !headers.bytes.ends_with(b"\r\n\r\n") {
            return None;
        }
        let body_size = headers.size - headers.bytes.len();
        let mut source = headers.bytes;
        // Canonical headers authorize only the TEXT section of this native draft.
        source.extend_from_slice(b"\r\n");
        message::decode_version(&self.from, &marker, &source)?;
        source.truncate(source.len() - 2);
        if !self.still_authorized(grant, access) {
            return None;
        }
        let body = mailbox.text(reference.uid, body_size + 1)?;
        if body.selection.scope != self.scope
            || (requires_writable && !body.selection.uidplus)
            || body.uid != reference.uid
            || body.origin != 0
            || body.bytes.len() != body_size
            || !is_unsent(&body.flags)
        {
            return None;
        }
        source.extend_from_slice(&body.bytes);
        if revision(&source) != reference.revision {
            return None;
        }
        let (draft, association) = message::decode_version(&self.from, &marker, &source)?;
        if !requires_writable {
            self.select(mailbox, Access::Read)?;
        }
        self.still_authorized(grant, access)
            .then_some(VerifiedDraft {
                draft,
                association,
                #[cfg(feature = "approval-rehearsal")]
                marker,
                #[cfg(feature = "approval-rehearsal")]
                source,
            })
    }

    fn read_claim(
        &self,
        mailbox: &mut dyn Mailbox,
        grant: &Grant,
        request_id: &str,
        expected: Option<(&str, &str)>,
    ) -> Option<(String, Reference)> {
        let claim = self.authority.find(grant, request_id)?;
        if expected.is_some_and(|(root, revision)| {
            claim.root_request_id != root || claim.revision != revision
        }) {
            return None;
        }
        self.read_confirmed_claim(mailbox, grant, request_id, claim)
    }

    fn read_confirmed_claim(
        &self,
        mailbox: &mut dyn Mailbox,
        grant: &Grant,
        request_id: &str,
        claim: Claim,
    ) -> Option<(String, Reference)> {
        if !valid_request_id(&claim.root_request_id) {
            return None;
        }
        let reference = Reference {
            request_id: request_id.to_owned(),
            uid: claim.uid?,
            revision: claim.revision,
        };
        self.read_at(mailbox, grant, ReadPurpose::Reconcile, &reference)?;
        // The previous writer might have persisted the UID but lost its
        // acknowledgement. Finish exactly that claim before reporting saved.
        self.authority
            .confirm(grant, &reference)
            .then_some((claim.root_request_id, reference))
    }

    fn append_claimed(
        &self,
        mailbox: &mut dyn Mailbox,
        grant: &Grant,
        request_id: &str,
        revision: String,
        previous: Option<&Reference>,
        source: &[u8],
    ) -> Option<Reference> {
        if (previous.is_none() && !self.select(mailbox, Access::Write)?.uidplus)
            || !self.still_authorized(grant, Access::Write)
        {
            return None;
        }
        let receipt = mailbox.append_draft(source)?;
        let same_destination =
            receipt.folder == self.scope.folder && receipt.uid_validity == self.scope.uid_validity;
        let valid_successor = previous.is_none_or(|previous| receipt.uid > previous.uid);
        if !same_destination || !valid_successor {
            return None;
        }
        let reference = Reference {
            request_id: request_id.to_owned(),
            uid: receipt.uid,
            revision,
        };
        if !self.authority.confirm(grant, &reference) {
            return None;
        }
        self.read_at(mailbox, grant, ReadPurpose::Reconcile, &reference)?;
        Some(reference)
    }

    fn authorized(&self, grant: &Grant, outcome: SaveOutcome) -> SaveOutcome {
        if self.still_authorized(grant, Access::Write) {
            outcome
        } else {
            SaveOutcome::Unavailable
        }
    }

    fn save_result(&self, grant: &Grant, settled: Option<(String, Reference)>) -> SaveOutcome {
        let result = match settled {
            Some((root, reference)) => SaveOutcome::Saved {
                reference: root,
                revision: reference.revision,
            },
            None => SaveOutcome::Unknown,
        };
        self.authorized(grant, result)
    }
}

fn is_unsent(flags: &[String]) -> bool {
    flags
        .iter()
        .any(|flag| flag.eq_ignore_ascii_case("\\Draft"))
        && !flags
            .iter()
            .any(|flag| flag.eq_ignore_ascii_case("\\Deleted"))
}

pub(crate) fn valid_request_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

pub(crate) fn is_lowercase_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn valid_revision(revision: &str) -> bool {
    is_lowercase_hex(revision, 64)
}

fn valid_enrollment(enrollment_id: &str) -> bool {
    is_lowercase_hex(enrollment_id, 32)
}
