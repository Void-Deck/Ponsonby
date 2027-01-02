// SPDX-License-Identifier: AGPL-3.0-only

//! Hold a pending MCP Apps review separately from the model's tool call.
//! Only a key paired by a separately authenticated holder may decide.
//! No installed connection offers submission until pairing is available.

mod component;

pub use super::passkey::Passkey;
pub use component::{resource, tools};
pub(crate) use component::{review_resource, tools_for};

use super::passkey::{Choice, Registration, Review};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    ApprovalError, ApprovalId, ApprovalLedger, FreshDraft, ReviewStamp, SentStatus, SmtpCredential,
    SmtpEndpoint, SubmissionOutcome, is_lowercase_hex, valid_request_id,
};

pub(crate) const REQUEST_TOOL: &str = "request_send_draft";
pub(crate) const DECISION_TOOL: &str = "decide_send_draft";

pub(crate) const REVIEW_SECONDS: i64 = 300;

/// Trusted, current server evidence. Never deserialize this from tool input.
/// The caller binds pairing to the opted-in connection. Unpairing or replacing
/// a key must revoke the grant generation, including inside the final claim.
#[derive(Clone, Copy)]
pub struct CardAccess<'a> {
    pub holder_id: &'a str,
    pub connection_id: &'a str,
    pub session_id: &'a str,
    pub paired_key: &'a [u8],
    pub passkey: Passkey<'a>,
    pub enabled: bool,
    pub now: i64,
}

impl CardAccess<'_> {
    fn available(self) -> bool {
        self.enabled
            && self.now >= 0
            && self.now.checked_add(REVIEW_SECONDS).is_some()
            && [self.holder_id, self.connection_id, self.session_id]
                .iter()
                .all(|id| (1..=512).contains(&id.len()))
            && self.passkey.has_supported_shape(self.paired_key)
    }

    fn matches(self, live: &FreshDraft<'_>) -> bool {
        live.scope.owner_id == self.holder_id
            && live.scope.connection_id == self.connection_id
            && live.session_id == self.session_id
            && live.now >= self.now
    }
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Request {
    pub(crate) reference: String,
    expected_revision: String,
}

/// Short-lived, non-serializable server state. Discard on expiry or restart.
/// The ledger retains the durable one-shot claim shared with browser review.
pub struct ChatReview {
    id: ApprovalId,
    stamp: ReviewStamp,
    opened: i64,
    holder: String,
    connection: String,
    session: String,
    registration: Registration,
    nonce: String,
    review: String,
    includes_copy: bool,
}

impl ChatReview {
    /// Bind a model request to the live managed root and return the tool result.
    /// The resource is static. Only the private component sees the review data.
    pub fn request<'a>(
        ledger: &mut ApprovalLedger,
        access: CardAccess<'_>,
        arguments: &[u8],
        fresh: impl FnOnce() -> Option<FreshDraft<'a>>,
    ) -> Result<(Self, Value), ApprovalError> {
        Self::request_with_expiry(ledger, access, arguments, None, fresh)
    }

    pub(crate) fn request_with_expiry<'a>(
        ledger: &mut ApprovalLedger,
        access: CardAccess<'_>,
        arguments: &[u8],
        expiry_limit: Option<i64>,
        fresh: impl FnOnce() -> Option<FreshDraft<'a>>,
    ) -> Result<(Self, Value), ApprovalError> {
        if !access.available()
            || arguments.len() > 1024
            || !arguments.trim_ascii_start().starts_with(b"{")
        {
            return Err(ApprovalError::Denied);
        }
        let request: Request =
            serde_json::from_slice(arguments).map_err(|_| ApprovalError::Denied)?;
        if !valid_request_id(&request.reference)
            || !is_lowercase_hex(&request.expected_revision, 64)
        {
            return Err(ApprovalError::Denied);
        }

        let default_expiry = access.now + REVIEW_SECONDS;
        let expires = expiry_limit.map_or(default_expiry, |limit| default_expiry.min(limit));
        if expires <= access.now {
            return Err(ApprovalError::Closed);
        }
        let nonce = component::nonce()?;
        let mut preview = None;
        let id = ledger.request(&request.expected_revision, expires, || {
            let live = fresh()?;
            if !access.matches(&live) || live.saved.root_reference != request.reference {
                return None;
            }
            let review = component::review(live.saved, &nonce, access)?;
            // Keep the very same evidence for ledger.review. A later IMAP read
            // must never replace the displayed bytes under the original stamp.
            preview = Some((review, FreshDraft { ..live }));
            Some(live)
        })?;
        let (review, live) = preview.ok_or(ApprovalError::Unavailable)?;
        let opened = live.now;
        let includes_copy = live.saved.sent_folder().is_some();
        let stamp = ledger.review(&id, access.holder_id, || Some(live))?;
        let result = json!({
            "content": [{"type":"text", "text":"Waiting for the mailbox holder to review this draft. Nothing has been sent."}],
            "_meta": {"ponsonby/review": review}
        });
        Ok((
            Self {
                id,
                stamp,
                opened,
                holder: access.holder_id.to_owned(),
                connection: access.connection_id.to_owned(),
                session: access.session_id.to_owned(),
                registration: Registration::new(access.paired_key, access.passkey),
                nonce,
                review,
                includes_copy,
            },
            result,
        ))
    }

    #[cfg(feature = "approval-rehearsal")]
    pub(crate) fn locator(&self) -> &str {
        &self.nonce
    }

    pub fn id(&self) -> &ApprovalId {
        &self.id
    }

    pub(crate) fn require_chatgpt_card(&mut self, widget: &str) {
        self.registration.require_chatgpt_card(widget);
    }

    /// The browser adapter must check the original holder and live pairing.
    /// The rehearsal exchanges the private locator for a single preview.
    pub(crate) fn resolve_browser_request(
        &self,
        locator: &str,
        holder: &str,
        key: &[u8],
        passkey: Passkey<'_>,
    ) -> Result<&ApprovalId, ApprovalError> {
        if locator != self.nonce
            || holder != self.holder
            || !self.registration.matches(key, passkey)
        {
            return Err(ApprovalError::Denied);
        }
        Ok(&self.id)
    }

    /// Verify the decision even if the caller bypasses host tool visibility.
    /// A nonce alone cannot authorize a decision.
    fn authenticate(
        &self,
        access: CardAccess<'_>,
        arguments: &[u8],
    ) -> Result<Choice, ApprovalError> {
        if !access.available()
            || self.holder != access.holder_id
            || self.connection != access.connection_id
            || self.session != access.session_id
            || !self.registration.matches(access.paired_key, access.passkey)
        {
            return Err(ApprovalError::Denied);
        }
        if access.now < self.opened || access.now - self.opened >= REVIEW_SECONDS {
            return Err(ApprovalError::Closed);
        }
        self.registration.verify(
            &self.nonce,
            Review::Card {
                raw: &self.review,
                includes_copy: self.includes_copy,
            },
            arguments,
        )
    }

    /// Supply the current grant and freshly read draft under the ledger claim.
    pub async fn decide<'a>(
        &self,
        ledger: &mut ApprovalLedger,
        access: CardAccess<'_>,
        arguments: &[u8],
        fresh: impl FnOnce() -> Option<FreshDraft<'a>>,
        transport: Option<(&SmtpEndpoint, &SmtpCredential<'_>)>,
    ) -> Result<Value, ApprovalError> {
        let choice = self.authenticate(access, arguments)?;
        let current = || fresh().filter(|live| access.matches(live));
        let text = match choice {
            Choice::Decline => {
                ledger.decline_reviewed(&self.id, &self.holder, &self.stamp, current)?;
                "Declined. The draft remains in the Outbox."
            }
            Choice::Send => {
                let (endpoint, credential) = transport.ok_or(ApprovalError::Unavailable)?;
                let outcome = ledger
                    .submit_approved(
                        &self.id,
                        &self.holder,
                        &self.stamp,
                        current,
                        endpoint,
                        credential,
                    )
                    .await?;
                match outcome {
                    SubmissionOutcome::Accepted => {
                        "The mail server accepted the message. Final delivery is unconfirmed."
                    }
                    SubmissionOutcome::AcceptedWithCopy(SentStatus::Saved) => {
                        "The mail server accepted the message. A private copy was saved. Final delivery is unconfirmed."
                    }
                    SubmissionOutcome::AcceptedWithCopy(SentStatus::NotSaved) => {
                        "The mail server accepted the message. The copy wasn’t saved. Do not send again."
                    }
                    SubmissionOutcome::AcceptedWithCopy(SentStatus::Unknown) => {
                        "The mail server accepted the message. The copy could not be verified. Do not send again."
                    }
                    SubmissionOutcome::Rejected => {
                        "The mail server rejected the submission. A new review is required."
                    }
                    SubmissionOutcome::Unknown => {
                        "Submission outcome unknown. Do not retry. Check with the mailbox holder."
                    }
                }
            }
        };
        Ok(json!({"content":[{"type":"text","text":text}]}))
    }
}
