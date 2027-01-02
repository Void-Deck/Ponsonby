// SPDX-License-Identifier: AGPL-3.0-only

//! Approval and submission for one exact saved Outbox draft.

pub mod chat;
mod ledger;
pub(crate) mod passkey;
mod smtp;
mod storage;

pub use crate::imap::sent::{SentAuthority, SentCopy, SentStatus};
pub use ledger::ApprovalLedger;
pub(crate) use smtp::{ClaimedMail, ReviewedCopy};
pub use smtp::{SmtpAccess, SmtpCredential, SmtpEndpoint};
pub use storage::ApprovalStorage;

pub use smtp::SubmissionFailure;
pub(crate) use smtp::SubmissionProbe;

use std::fmt;

use ring::hmac;

use super::{
    Draft, DraftAssociation, Reference, ReplyContext, Scope, is_lowercase_hex, message,
    valid_enrollment, valid_request_id,
};

// Reject hidden control sequences on both human review surfaces.
pub(crate) fn reviewable_text(value: &str) -> bool {
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\r' if chars.peek() == Some(&'\n') => (),
            '\n' | '\t' => (),
            '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}' => return false,
            _ if ch.is_control() => return false,
            _ => (),
        }
    }
    true
}

/// Exact managed Outbox source and its canonical, reviewable contents.
pub struct SavedDraft<'a> {
    root_reference: &'a str,
    reference: &'a Reference,
    sender: &'a str,
    source: &'a [u8],
    draft: Draft,
    reply: Option<ReplyContext>,
    sent: Option<SentCopy<'a>>,
}

impl<'a> SavedDraft<'a> {
    /// The caller must verify the managed head, message marker, selection and draft flags.
    pub fn new(
        root_reference: &'a str,
        reference: &'a Reference,
        sender: &'a str,
        message_id: &'a str,
        source: &'a [u8],
    ) -> Option<Self> {
        if !valid_request_id(root_reference) || !reference.is_valid() {
            return None;
        }
        let (draft, association) = message::decode_version(sender, message_id, source)?;
        let reply = match association {
            DraftAssociation::Standalone => None,
            DraftAssociation::Reply(reply) => Some(reply),
            // A forward's lineage must be part of owner review before it can be sent.
            DraftAssociation::Forward(_) => return None,
        };
        let has_recipients = [&draft.to, &draft.cc, &draft.bcc]
            .iter()
            .any(|addresses| !addresses.is_empty());
        if !has_recipients || message::revision(source) != reference.revision {
            return None;
        }
        Some(Self {
            root_reference,
            reference,
            sender,
            source,
            draft,
            reply,
            sent: None,
        })
    }

    /// Attach an independently granted private copy before the holder reviews the message.
    pub fn with_sent_copy(mut self, copy: SentCopy<'a>) -> Option<Self> {
        if self.sent.is_some() || !copy.valid_for(self.sender) {
            return None;
        }
        self.sent = Some(copy);
        Some(self)
    }

    pub(crate) fn sent_folder(&self) -> Option<&str> {
        self.sent
            .as_ref()
            .map(|copy| copy.destination.folder.as_str())
    }

    pub fn sender(&self) -> &str {
        self.sender
    }

    pub fn draft(&self) -> &Draft {
        &self.draft
    }

    pub fn reply(&self) -> Option<&ReplyContext> {
        self.reply.as_ref()
    }

    pub fn source(&self) -> &'a [u8] {
        self.source
    }
}

/// Evidence from trusted process code after checking live opt-in and freshly reading the head.
pub struct FreshDraft<'a> {
    pub scope: &'a Scope,
    pub session_id: &'a str,
    pub enrollment_id: &'a str,
    /// Live consent generation. Withdrawal or regrant must never make an old value live again.
    pub grant_revision: &'a str,
    pub saved: &'a SavedDraft<'a>,
    /// Unix seconds from a trusted, non-regressing clock.
    pub now: i64,
}

/// Local evidence kept for one claimed SMTP exchange. The provider's
/// draft is also reopened before the first body byte is released.
pub(crate) struct EnvelopeGrant {
    pub(crate) scope: Scope,
    pub(crate) session: String,
    pub(crate) enrollment: String,
    pub(crate) grant_revision: String,
    pub(crate) root: String,
    pub(crate) head: Reference,
}

impl FreshDraft<'_> {
    pub(crate) fn envelope_grant(&self) -> EnvelopeGrant {
        EnvelopeGrant {
            scope: self.scope.clone(),
            session: self.session_id.to_owned(),
            enrollment: self.enrollment_id.to_owned(),
            grant_revision: self.grant_revision.to_owned(),
            root: self.saved.root_reference.to_owned(),
            head: self.saved.reference.clone(),
        }
    }

    fn binding(&self, key: &hmac::Key) -> Option<Binding> {
        let scope = self.scope;
        let identities = [
            scope.owner_id.as_str(),
            scope.connection_id.as_str(),
            scope.mailbox_id.as_str(),
            self.session_id,
            self.grant_revision,
        ];
        let bounded = identities
            .iter()
            .all(|value| (1..=512).contains(&value.len()));
        if !bounded || !scope.is_valid() || !valid_enrollment(self.enrollment_id) {
            return None;
        }

        let saved = self.saved;
        let snapshot = fingerprint(
            key,
            b"snapshot",
            &[
                scope.owner_id.as_bytes(),
                scope.connection_id.as_bytes(),
                scope.mailbox_id.as_bytes(),
                scope.folder.as_bytes(),
                &scope.uid_validity.get().to_be_bytes(),
                self.session_id.as_bytes(),
                self.enrollment_id.as_bytes(),
                self.grant_revision.as_bytes(),
                saved.root_reference.as_bytes(),
                saved.reference.request_id.as_bytes(),
                &saved.reference.uid.get().to_be_bytes(),
                saved.reference.revision.as_bytes(),
                saved.sender.as_bytes(),
                saved.source,
            ],
        );
        // Retain the original snapshot for reviews without filing. Adding,
        // dropping or changing a copy must invalidate a previous approval.
        let snapshot = if let Some(copy) = &saved.sent {
            if !copy.matches(scope, self.grant_revision) {
                return None;
            }
            fingerprint(
                key,
                b"sent-copy",
                &[
                    &snapshot,
                    copy.destination.folder.as_bytes(),
                    &copy.destination.uid_validity.get().to_be_bytes(),
                    copy.provider_id.unwrap_or_default().as_bytes(),
                    copy.account.server_name.as_bytes(),
                    &copy.account.address.port().to_be_bytes(),
                ],
            )
        } else {
            snapshot
        };
        Some(Binding {
            holder: holder_fingerprint(key, &scope.owner_id),
            managed_root: fingerprint(
                key,
                b"managed-root",
                &[scope.mailbox_id.as_bytes(), saved.root_reference.as_bytes()],
            ),
            snapshot,
        })
    }
}

struct Binding {
    holder: [u8; 32],
    managed_root: [u8; 32],
    snapshot: [u8; 32],
}

fn holder_fingerprint(key: &hmac::Key, holder_id: &str) -> [u8; 32] {
    fingerprint(key, b"holder", &[holder_id.as_bytes()])
}

fn fingerprint(key: &hmac::Key, mark: &[u8], fields: &[&[u8]]) -> [u8; 32] {
    let mut digest = hmac::Context::with_key(key);
    digest.update(b"ponsonby/outbox-approval/v1\0");
    digest.update(mark);
    digest.update(b"\0");
    for field in fields {
        digest.update(&(field.len() as u64).to_be_bytes());
        digest.update(field);
    }
    let mut bytes = [0; 32];
    bytes.copy_from_slice(digest.sign().as_ref());
    bytes
}

/// An opaque locator. It conveys no mailbox authority.
#[derive(Clone, PartialEq, Eq)]
pub struct ApprovalId(String);

impl ApprovalId {
    pub fn parse(value: &str) -> Option<Self> {
        is_lowercase_hex(value, 64).then(|| Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ApprovalId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("ApprovalId").finish_non_exhaustive()
    }
}

/// Identifies the reviewed snapshot for one request. The caller still authenticates the holder.
#[derive(Clone, PartialEq, Eq)]
pub struct ReviewStamp(String);

impl ReviewStamp {
    pub fn parse(value: &str) -> Option<Self> {
        is_lowercase_hex(value, 64).then(|| Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ReviewStamp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ReviewStamp")
            .finish_non_exhaustive()
    }
}

/// An irreversible in-process claim that can settle one observed submission outcome.
#[must_use = "dropping the submission leaves its outcome unknown"]
pub struct Submission {
    record: [u8; 32],
}

impl fmt::Debug for Submission {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Submission").finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalState {
    Pending,
    Declined,
    Withdrawn,
    Expired,
    Invalidated,
    Accepted,
    Rejected,
    OutcomeUnknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalError {
    Unavailable,
    Denied,
    Changed,
    Closed,
    AlreadyRequested,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cancellation {
    Decline,
    Withdraw,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmissionOutcome {
    Accepted,
    AcceptedWithCopy(SentStatus),
    Rejected,
    Unknown,
}
