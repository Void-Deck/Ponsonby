// SPDX-License-Identifier: AGPL-3.0-only

//! Verify a passkey decision for a single delivery request.
//! Only the isolated rehearsal registers this route in an installed reader.

mod card;
mod document;

pub use card::{PendingReview, ReviewSite};

use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use hyper::{Method, Request, Response, header};
use ring::rand::{self, SystemRandom};
use std::fmt::Write;
use subtle::ConstantTimeEq;

use crate::outbox::approval::{
    ApprovalError, ApprovalId, ApprovalLedger, ClaimedMail, FreshDraft, ReviewStamp, SavedDraft,
    SmtpCredential, SmtpEndpoint, SubmissionOutcome,
    passkey::{Choice, Passkey, Registration, Review},
};

const WINDOW_SECONDS: i64 = 300;
const ACTION: &str = "/send-review";

/// Trusted login and deployment evidence. Never derive the origin from HTTP
/// headers. Rotate the server-only random secret on each browser sign-in.
pub struct ReviewLogin<'a> {
    pub holder_id: &'a str,
    pub browser_secret: &'a [u8; 32],
    pub origin: &'a str,
    pub now: i64,
    /// The caller must authenticate the stored pairing and its binding to
    /// this holder. Supply only a previously validated, uncompressed P-256
    /// public key from that enrollment. Preview checks its encoding shape.
    /// Signature verification at decision checks the actual public point.
    pub paired_key: &'a [u8],
    pub passkey: Passkey<'a>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReviewOutcome {
    Declined,
    Submitted(SubmissionOutcome),
}

/// Keep this short-lived state on the server. It contains no message text.
/// Each copy of the page gets a distinct proof. Only the ledger can claim
/// the underlying request, including across concurrent views and restarts.
pub struct SendReview {
    id: ApprovalId,
    stamp: ReviewStamp,
    holder_id: String,
    browser_secret: [u8; 32],
    origin: String,
    opened: i64,
    proof: String,
    registration: Registration,
}

enum CredentialPrompt {
    Paired,
    #[cfg(feature = "approval-rehearsal")]
    Discoverable,
}

impl SendReview {
    /// Present exactly the snapshot verified by the ledger, without claiming it.
    pub fn open<'a>(
        ledger: &ApprovalLedger,
        id: &ApprovalId,
        login: ReviewLogin<'_>,
        fresh: impl FnOnce() -> Option<FreshDraft<'a>>,
    ) -> Result<(Self, Response<String>), ApprovalError> {
        Self::open_with_prompt(ledger, id, login, fresh, CredentialPrompt::Paired)
    }

    fn open_with_prompt<'a>(
        ledger: &ApprovalLedger,
        id: &ApprovalId,
        login: ReviewLogin<'_>,
        fresh: impl FnOnce() -> Option<FreshDraft<'a>>,
        prompt: CredentialPrompt,
    ) -> Result<(Self, Response<String>), ApprovalError> {
        if login.now < 0
            || login.holder_id.is_empty()
            || login.holder_id.len() > 512
            || login.browser_secret == &[0; 32]
            || login.passkey.origin != login.origin
            || login.passkey.top_origin.is_some()
            || !login.passkey.has_supported_shape(login.paired_key)
        {
            return Err(ApprovalError::Denied);
        }
        let mut shown = None;
        let stamp = ledger.review(id, login.holder_id, || {
            let live = fresh()?;
            if !in_window(login.now, live.now) {
                return None;
            }
            shown = Some((live.saved, live.now));
            Some(live)
        })?;
        let (saved, opened) = shown.ok_or(ApprovalError::Changed)?;
        let random = rand::generate::<[u8; 32]>(&SystemRandom::new())
            .map_err(|_| ApprovalError::Unavailable)?
            .expose();
        let mut proof = String::with_capacity(64);
        for byte in random {
            write!(proof, "{byte:02x}").map_err(|_| ApprovalError::Unavailable)?;
        }
        let credential_id = match prompt {
            CredentialPrompt::Paired => Some(login.passkey.credential_id),
            #[cfg(feature = "approval-rehearsal")]
            CredentialPrompt::Discoverable => None,
        };
        let response = document::render(saved, &proof, &stamp, credential_id)?;
        Ok((
            Self {
                id: id.clone(),
                stamp,
                holder_id: login.holder_id.to_owned(),
                browser_secret: *login.browser_secret,
                origin: login.origin.to_owned(),
                opened,
                proof,
                registration: Registration::new(login.paired_key, login.passkey),
            },
            response,
        ))
    }

    /// The caller authenticates the current browser session before consuming
    /// this view. Recheck the live grant and draft inside the submission claim.
    pub async fn decide<'a>(
        self,
        ledger: &mut ApprovalLedger,
        login: ReviewLogin<'_>,
        request: &Request<Vec<u8>>,
        fresh: impl FnOnce() -> Option<FreshDraft<'a>>,
        transport: Option<(&SmtpEndpoint, &SmtpCredential<'_>)>,
    ) -> Result<ReviewOutcome, ApprovalError> {
        let Some((mail, saved)) = self.claim(ledger, login, request, fresh, transport.is_some())?
        else {
            return Ok(ReviewOutcome::Declined);
        };
        let (endpoint, credential) = transport.ok_or(ApprovalError::Unavailable)?;
        let outcome = ledger
            .deliver_claim(mail, saved, endpoint, credential)
            .await?;
        Ok(ReviewOutcome::Submitted(outcome))
    }

    pub(in crate::http) fn claim<'a>(
        &self,
        ledger: &mut ApprovalLedger,
        login: ReviewLogin<'_>,
        request: &Request<Vec<u8>>,
        fresh: impl FnOnce() -> Option<FreshDraft<'a>>,
        can_submit: bool,
    ) -> Result<Option<(ClaimedMail, &'a SavedDraft<'a>)>, ApprovalError> {
        if self.holder_id != login.holder_id
            || self.origin != login.origin
            || !self.registration.matches(login.paired_key, login.passkey)
            || !bool::from(self.browser_secret.ct_eq(login.browser_secret))
        {
            return Err(ApprovalError::Denied);
        }
        if !in_window(self.opened, login.now) {
            return Err(ApprovalError::Closed);
        }
        let form = decision(request, &self.origin, &self.proof).ok_or(ApprovalError::Denied)?;
        let review = Review::Browser {
            proof: &self.proof,
            stamp: &self.stamp,
        };
        let signed = self
            .registration
            .verify(&self.proof, review, &form.assertion)?;
        if signed != form.choice {
            return Err(ApprovalError::Denied);
        }
        let current =
            || fresh().filter(|live| live.now >= login.now && in_window(self.opened, live.now));
        match signed {
            Choice::Decline => {
                ledger.decline_reviewed(&self.id, login.holder_id, &self.stamp, current)?;
                Ok(None)
            }
            Choice::Send if can_submit => ledger
                .claim_mail(&self.id, login.holder_id, &self.stamp, current)
                .map(Some),
            Choice::Send => Err(ApprovalError::Unavailable),
        }
    }
}

fn in_window(start: i64, now: i64) -> bool {
    now >= start && now - start < WINDOW_SECONDS
}

struct Decision {
    choice: Choice,
    assertion: Vec<u8>,
}

// Only the literal ASCII controls emitted by this form are valid. In
// particular, no recipient, draft reference or replacement text is accepted.
fn decision(request: &Request<Vec<u8>>, origin: &str, proof: &str) -> Option<Decision> {
    let headers = request.headers();
    let exact = |name: header::HeaderName, expected: &str| {
        headers
            .get_all(name)
            .iter()
            .map(|value| value.as_bytes())
            .eq([expected.as_bytes()])
    };
    let body = request.body();
    if request.method() != Method::POST
        || request.uri() != ACTION
        || body.len() > 8192
        || !exact(header::HOST, origin.strip_prefix("https://")?)
        || !exact(header::ORIGIN, origin)
        || !exact(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        || headers.contains_key(header::TRANSFER_ENCODING)
        || (headers.contains_key(header::CONTENT_LENGTH)
            && !exact(header::CONTENT_LENGTH, &body.len().to_string()))
        || (headers.contains_key("sec-fetch-site")
            && !exact(
                header::HeaderName::from_static("sec-fetch-site"),
                "same-origin",
            ))
    {
        return None;
    }
    let mut confirmed = false;
    let mut choice = None;
    let mut provided = None;
    let mut assertion = None;
    for field in std::str::from_utf8(body).ok()?.split('&') {
        match field.split_once('=')? {
            ("assertion", value) if assertion.is_none() => {
                assertion = Some(BASE64_URL_SAFE_NO_PAD.decode(value).ok()?);
            }
            ("proof", value) if provided.is_none() => provided = Some(value),
            ("decision", "send") if choice.is_none() => choice = Some(Choice::Send),
            ("decision", "decline") if choice.is_none() => choice = Some(Choice::Decline),
            ("confirm", "yes") if !confirmed => confirmed = true,
            _ => return None,
        }
    }
    if !bool::from(proof.as_bytes().ct_eq(provided?.as_bytes())) {
        return None;
    }
    let choice = choice?;
    if choice == Choice::Send && !confirmed {
        return None;
    }
    Some(Decision {
        choice,
        assertion: assertion?,
    })
}
