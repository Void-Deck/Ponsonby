// SPDX-License-Identifier: AGPL-3.0-only

//! Review a single delivery request after a separate Mailcow browser sign-in.
//! The installed service does not register this route yet.

mod document;

use hyper::{Method, Request, Response, header};
use ring::rand::{SecureRandom, SystemRandom};
use std::fmt::Write;
use subtle::ConstantTimeEq;

use crate::outbox::approval::{
    ApprovalError, ApprovalId, ApprovalLedger, Cancellation, FreshDraft, ReviewStamp,
    SmtpCredential, SmtpEndpoint, SubmissionOutcome,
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
}

impl SendReview {
    /// Present exactly the snapshot verified by the ledger, without claiming it.
    pub fn open<'a>(
        ledger: &ApprovalLedger,
        id: &ApprovalId,
        login: ReviewLogin<'_>,
        fresh: impl FnOnce() -> Option<FreshDraft<'a>>,
    ) -> Result<(Self, Response<String>), ApprovalError> {
        if login.now < 0
            || login.holder_id.is_empty()
            || login.holder_id.len() > 512
            || login.browser_secret == &[0; 32]
            || !valid_origin(login.origin)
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
        let mut random = [0; 32];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| ApprovalError::Unavailable)?;
        let mut proof = String::with_capacity(64);
        for byte in random {
            write!(proof, "{byte:02x}").map_err(|_| ApprovalError::Unavailable)?;
        }
        let response = document::render(saved, &proof)?;
        Ok((
            Self {
                id: id.clone(),
                stamp,
                holder_id: login.holder_id.to_owned(),
                browser_secret: *login.browser_secret,
                origin: login.origin.to_owned(),
                opened,
                proof,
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
        if self.holder_id != login.holder_id
            || self.origin != login.origin
            || !bool::from(self.browser_secret.ct_eq(login.browser_secret))
        {
            return Err(ApprovalError::Denied);
        }
        if !in_window(self.opened, login.now) {
            return Err(ApprovalError::Closed);
        }
        match decision(request, &self.origin, &self.proof).ok_or(ApprovalError::Denied)? {
            Decision::Decline => {
                ledger.cancel(&self.id, login.holder_id, login.now, Cancellation::Decline)?;
                Ok(ReviewOutcome::Declined)
            }
            Decision::Send => {
                let (endpoint, credential) = transport.ok_or(ApprovalError::Unavailable)?;
                let result = ledger
                    .submit_approved(
                        &self.id,
                        login.holder_id,
                        &self.stamp,
                        || {
                            fresh().filter(|live| {
                                live.now >= login.now && in_window(self.opened, live.now)
                            })
                        },
                        endpoint,
                        credential,
                    )
                    .await?;
                Ok(ReviewOutcome::Submitted(result))
            }
        }
    }
}

fn valid_origin(origin: &str) -> bool {
    origin.len() <= 300
        && url::Url::parse(origin).is_ok_and(|url| {
            url.scheme() == "https"
                && url.has_host()
                && url.origin().ascii_serialization() == origin
        })
}

fn in_window(start: i64, now: i64) -> bool {
    now >= start && now - start < WINDOW_SECONDS
}

enum Decision {
    Decline,
    Send,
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
        || body.len() > 256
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
    for field in std::str::from_utf8(body).ok()?.split('&') {
        match field.split_once('=')? {
            ("proof", value) if provided.is_none() => provided = Some(value),
            ("decision", "send") if choice.is_none() => choice = Some(Decision::Send),
            ("decision", "decline") if choice.is_none() => choice = Some(Decision::Decline),
            ("confirm", "yes") if !confirmed => confirmed = true,
            _ => return None,
        }
    }
    if !bool::from(proof.as_bytes().ct_eq(provided?.as_bytes())) {
        return None;
    }
    match choice? {
        Decision::Send if !confirmed => None,
        decision => Some(decision),
    }
}
