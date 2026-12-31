// SPDX-License-Identifier: AGPL-3.0-only

//! Ponsonby's bundled issuer. Use a single enrolled configuration for
//! the verification key, client, stores and inbox. No remote key discovery.

pub(crate) mod browser;
mod issuer_request;
pub mod mailcow;
mod revocation;
mod signed_access;
mod signing;

pub use browser::{
    AuthorizationError, AuthorizationRequest, BrowserClient, LoginCallback, LoginError, LoginStart,
    MailcowReply, consent,
};
pub use issuer_request::IssuerRequest as RevocationRequest;
pub(crate) use issuer_request::{IssuerRequest, form_fields, is_refresh, owner_consent_fields};
pub use revocation::RevocationReply;
pub(crate) use signed_access::AccessValidity;
pub(crate) use signing::{SigningKey, fresh_id};

use crate::session_ledger::{
    calendar_consent::{CalendarConsent, HolderBinding},
    opaque_id,
};
use crate::stored_session::{Principal, StoredInbox, StoredSession, VerifiedAccess};

pub(crate) const INTERACTIVE: &str = "ponsonby.inbox.interactive";

pub(crate) fn canonical_scope(value: &str) -> Option<&'static str> {
    use crate::session_ledger::OFFLINE;
    match value {
        INTERACTIVE => Some(INTERACTIVE),
        OFFLINE | "offline_access ponsonby.inbox.interactive" => Some(OFFLINE),
        _ => None,
    }
}

/// Trusted sign-in settings. Validate the enrolled RSA key pair at setup.
pub struct Issuer<'a> {
    pub issuer: &'a str,
    pub subject: &'a str,
    pub resource: &'a str,
    pub client_id: &'a str,
    pub public_key_pem: &'a [u8],
}

/// A verified credential, never a cached authorization to disclose mail.
pub struct Access {
    pub(crate) id: String,
    starts: i64,
    expires: i64,
}

impl Access {
    /// Bind to live grants and membership. Keep checking time, provisioning
    /// and cancellation through the synchronous handoff of the response.
    pub fn bind<'a>(
        &'a self,
        inbox: StoredInbox<'a>,
        current_time: &'a dyn Fn() -> Option<i64>,
    ) -> Option<StoredSession<'a>> {
        inbox.bind(self.claims(), current_time)
    }

    pub(crate) fn claims(&self) -> VerifiedAccess<'_> {
        VerifiedAccess {
            access_id: &self.id,
            starts: self.starts,
            expires: self.expires,
        }
    }
}

impl Issuer<'_> {
    /// Accept the complete set of Authorization fields and the current Unix second.
    pub fn verify(&self, authorization: &[&str], now: i64) -> Option<Access> {
        let token = credential(authorization, "Bearer")?;
        self.signed_access(token, now, signed_access::Purpose::Read)
    }

    /// A migrated installation retains the original subject. All other
    /// subjects must match the account stored for that exact access ID.
    pub(crate) fn principal(
        &self,
        sessions: &crate::session_ledger::SessionLedger,
        subject: &str,
    ) -> Option<Principal> {
        if !sessions.mailbox_owners() && !sessions.is_server() && subject == self.subject {
            Some(Principal::Holder)
        } else if sessions.accepts_accounts() {
            Some(Principal::Account)
        } else {
            None
        }
    }

    pub(crate) fn verify_account(
        &self,
        authorization: &[&str],
        now: i64,
    ) -> Option<(String, AccessValidity)> {
        let token = credential(authorization, "Bearer")?;
        self.authenticated_claims(token, now, signed_access::Purpose::Read)
    }

    /// Seed an isolated decision from the authenticated live session and its
    /// exchanged calendar. Supply the trusted enrollment and registration.
    /// This comparison point cannot update either source store or mint access.
    pub fn calendar_consent(
        &self,
        authorization: &[&str],
        inbox: StoredInbox<'_>,
        current_time: &dyn Fn() -> Option<i64>,
        binding: HolderBinding,
    ) -> Option<CalendarConsent> {
        if binding.client_id != self.client_id || binding.resource != self.resource {
            return None;
        }
        self.verify(authorization, current_time()?)?
            .bind(inbox, current_time)?
            .calendar_consent(binding)
    }
}

fn credential<'a>(authorization: &[&'a str], scheme: &str) -> Option<&'a str> {
    let [field] = authorization else { return None };
    if field.len() > crate::MAX_BODY_BYTES {
        return None;
    }
    let (kind, value) = field.split_once(' ')?;
    (kind.eq_ignore_ascii_case(scheme) && !value.is_empty()).then_some(value)
}
