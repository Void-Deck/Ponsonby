// SPDX-License-Identifier: AGPL-3.0-only

//! Bind discovery and a single INBOX read to one authenticated session.
//! The transport authenticates the request before it reaches this module.

use crate::{
    RequestBody,
    discovery::{self, DiscoveryAccess, DiscoveryReply},
    get_message::{self, BodyGrant, InboxAccess},
    imap::{ImapAccount, NativeSection},
    inbox_grants::InboxGrants,
    inbox_reference::InboxScope,
    mail_read::{InboxSection, MessageKey, MessageUnavailable},
    message_body::MessageBody,
};

/// From the authenticated request, never from the tool arguments.
#[derive(PartialEq, Eq)]
pub struct SessionIdentity<'a> {
    pub session_id: &'a str,
    pub inbox: InboxScope<'a>,
}

/// Verified effective authority for one live session. Supply a fresh,
/// nonempty revision for every change to the session, grant or key,
/// including grant renewal, withdrawal and regrant. Never reuse a
/// revision. Another access ID issued alongside a still-valid ID does
/// not replace the grant for the original request.
pub struct SessionGrant<'a> {
    pub identity: SessionIdentity<'a>,
    pub revision: &'a str,
    pub permissions: InboxGrants,
    pub reference_key: &'a [u8; 32],
}

impl SessionGrant<'_> {
    fn resolve(self, reference: &str) -> Option<BodyGrant> {
        self.identity
            .inbox
            .resolve_body(
                self.reference_key,
                reference,
                self.revision,
                self.permissions,
            )
            .ok()
    }
}

pub trait SessionStore {
    /// Look up the current session on every call. Serialize the check and
    /// its synchronous enqueue with revocation. Supply None on expiry,
    /// revocation, a missing record or uncertainty. Never reuse session IDs.
    fn with_current<T>(
        &self,
        session_id: &str,
        check: impl FnOnce(Option<SessionGrant<'_>>) -> T,
    ) -> T;
}

/// The trusted account configuration fixes the mailbox before dispatch.
pub trait InboxProvider {
    type Section: InboxSection;

    fn open_body(
        &self,
        key: MessageKey,
    ) -> Result<(Self::Section, MessageBody), MessageUnavailable>;
}

impl InboxProvider for ImapAccount<'_> {
    type Section = NativeSection;

    fn open_body(
        &self,
        key: MessageKey,
    ) -> Result<(NativeSection, MessageBody), MessageUnavailable> {
        ImapAccount::open_body(self, key)
    }
}

/// Construct from trusted enrollment data for the authenticated mailbox.
/// Both callbacks enqueue synchronously. Do network I/O after they return.
pub struct SessionReader<'a, S, P> {
    pub identity: SessionIdentity<'a>,
    pub store: &'a S,
    pub provider: &'a P,
}

impl<S: SessionStore, P: InboxProvider> SessionReader<'_, S, P> {
    pub fn discover(
        &self,
        body: RequestBody,
        protocol: Option<&str>,
        send: impl FnOnce(DiscoveryReply),
    ) -> Result<(), discovery::InvalidRequest> {
        discovery::handle_discovery(body, protocol, &Access { reader: self }, send)
    }

    pub fn get_message(
        &self,
        body: RequestBody,
        protocol: Option<&str>,
        send: impl FnOnce(Vec<u8>),
    ) -> Result<(), get_message::InvalidRequest> {
        get_message::handle_get_message(body, protocol, &Access { reader: self }, send)
    }
}

// Keep the handler's low-level hooks private. Callers must enter through
// the protocol handlers, not by presenting an arbitrary BodyGrant.
struct Access<'a, S, P> {
    reader: &'a SessionReader<'a, S, P>,
}

impl<S: SessionStore, P> Access<'_, S, P> {
    fn with_grant<T>(&self, check: impl FnOnce(Option<SessionGrant<'_>>) -> T) -> T {
        let expected = &self.reader.identity;
        if expected.session_id.is_empty() || !expected.inbox.has_identifiers() {
            return check(None);
        }
        self.reader
            .store
            .with_current(expected.session_id, |current| {
                check(
                    current
                        .filter(|grant| grant.identity == *expected && !grant.revision.is_empty()),
                )
            })
    }

    fn with_reference<T>(&self, reference: &str, check: impl FnOnce(Option<BodyGrant>) -> T) -> T {
        self.with_grant(|current| check(current.and_then(|grant| grant.resolve(reference))))
    }
}

impl<S: SessionStore, P> DiscoveryAccess for Access<'_, S, P> {
    fn release_tools(&self, enqueue: impl FnOnce(Option<&InboxGrants>)) {
        self.with_grant(|current| enqueue(current.as_ref().map(|grant| &grant.permissions)));
    }
}

impl<S: SessionStore, P: InboxProvider> InboxAccess for Access<'_, S, P> {
    type Section = P::Section;

    fn resolve_body(&self, reference: &str) -> Option<BodyGrant> {
        self.with_reference(reference, |current| current)
    }

    fn open_body(&self, grant: &BodyGrant) -> Option<(Self::Section, MessageBody)> {
        // The handler has just resolved this grant. It checks again before
        // the body PEEK, after the fetch, after decoding and at release.
        self.reader.provider.open_body(grant.key).ok()
    }

    fn release(&self, reference: &str, enqueue: impl FnOnce(Option<BodyGrant>)) {
        self.with_reference(reference, enqueue);
    }
}
