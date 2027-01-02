// SPDX-License-Identifier: AGPL-3.0-only

//! A single-use link can show a draft. Only its enrolled holder can sign.
//! Reopen the exact draft with the original grant on both requests.

use std::sync::{Arc, MutexGuard};

use base64::prelude::{BASE64_URL_SAFE_NO_PAD as URL64, Engine as _};
use http_body_util::Full;
use hyper::{HeaderMap, Method, Request, Response, body::Incoming, header};
use tokio::sync::mpsc::Sender;

use super::super::{
    Endpoint, Failure, Forbidden, Invalid, NotFound, OwnerPasskeys, Reply, Unavailable, check_host,
    collect, cookies, holder_identity, named_cookie, one, random, reply_open, single,
};
use super::{Approvals, Delivery, Pending, Preview, Slot, State, Ticket, landing};
use crate::{
    http::send_review::ReviewLogin,
    outbox::approval::{
        ApprovalError, ClaimedMail, EnvelopeGrant, FreshDraft, Refusal, ReviewedCopy, SentStatus,
        SmtpReceipt,
    },
    request_budget,
    stored_session::{Principal, StoredSearch, VerifiedAccess},
};

const COOKIE: &str = "__Host-ponsonby-review";

struct ReviewPost<'a> {
    approvals: &'a Approvals,
    keys: &'a OwnerPasskeys,
    ticket: Ticket,
    pending: Arc<Pending>,
    form: Request<Vec<u8>>,
    send: &'a Sender<Reply>,
}

struct AuthorizedSend {
    mail: ClaimedMail,
    grant: EnvelopeGrant,
    copy: Option<ReviewedCopy>,
}

enum Reviewed<'a> {
    PreviewSent,
    Declined,
    Claimed(Box<AuthorizedSend>, MutexGuard<'a, State>),
}

impl Endpoint {
    pub(in crate::http) fn review_request(
        &self,
        method: Method,
        headers: HeaderMap,
        body: Incoming,
        send: &Sender<Reply>,
    ) -> Result<(), Failure> {
        let approvals = self.approvals.as_ref().ok_or(NotFound)?;
        let keys = self.owner_passkeys.as_ref().ok_or(NotFound)?;
        let origin = self.config.issuer.as_str();
        check_host(&headers, origin)?;
        if method == Method::GET {
            return send
                .try_send(landing::page(approvals.mode)?)
                .map_err(|_| Unavailable);
        }
        if method != Method::POST
            || one(&headers, header::ORIGIN)? != origin
            || single(&headers, header::HeaderName::from_static("sec-fetch-site"))?
                .is_some_and(|v| v != "same-origin")
            || one(&headers, header::CONTENT_TYPE)? != "application/x-www-form-urlencoded"
            || headers.contains_key(header::TRANSFER_ENCODING)
            || headers.contains_key(header::CONTENT_ENCODING)
        {
            return Err(Forbidden);
        }
        let size = one(&headers, header::CONTENT_LENGTH)?
            .parse::<usize>()
            .map_err(|_| Invalid)?;
        if !(1..=8192).contains(&size) {
            return Err(Invalid);
        }
        let fields = collect(body)?.into_bytes();
        if fields.len() != size {
            return Err(Invalid);
        }
        let ticket = if let Some(raw) = fields.strip_prefix(b"locator=") {
            let locator = std::str::from_utf8(raw).map_err(|_| Invalid)?;
            if locator.len() != 64 || !locator.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Invalid);
            }
            Ticket::Link(locator.to_owned())
        } else {
            Ticket::Browser(
                named_cookie(COOKIE, &cookies(&headers)?)
                    .ok_or(Forbidden)?
                    .to_owned(),
            )
        };
        let now = (self.now)().ok_or(Unavailable)?;
        let pending = approvals
            .state
            .try_lock()
            .map_err(|_| Unavailable)?
            .requests
            .get(&ticket)
            .map(|s| s.pending.clone())
            .filter(|p| p.current(now))
            .ok_or(Forbidden)?;
        if keys
            .store
            .stored_pairing(&pending.holder, origin)
            .map_err(|_| Unavailable)?
            .is_none_or(|pair| pair.generation() != pending.pairing_generation)
        {
            approvals.retire(&ticket, &pending, now);
            return Err(Forbidden);
        }
        let mut form = Request::builder()
            .method(method)
            .uri("/send-review")
            .body(fields)
            .map_err(|_| Invalid)?;
        *form.headers_mut() = headers;
        let deadline = pending.deadline;
        let valid = pending.starts_at..pending.expires_at;
        let post = ReviewPost {
            approvals,
            keys,
            ticket,
            pending,
            form,
            send,
        };
        request_budget::with_sign_in(deadline, self.now, valid, || post.execute(self))
            .ok_or(Forbidden)?
    }
}

impl<'a> ReviewPost<'a> {
    fn execute(self, endpoint: &Endpoint) -> Result<(), Failure> {
        let now = || {
            request_budget::may_check_authority()
                .then(endpoint.now)
                .flatten()
        };
        let pending = self.pending.clone();
        let Some(account) = endpoint
            .grants
            .with_current(|snapshot| {
                endpoint.sessions.account_for_access(
                    &pending.access_id,
                    snapshot.revision,
                    &endpoint.config.mail_key,
                    || now().unwrap_or(0),
                )
            })
            .map_err(|_| Unavailable)?
            .map_err(|_| Unavailable)?
            .filter(|a| {
                self.approvals.mode.permits(a)
                    && a.subject == pending.subject
                    && !endpoint.sessions.uses_original_consent(&a.mailbox)
                    && endpoint.config.browser.as_ref().is_some_and(|browser| {
                        holder_identity(&endpoint.config.issuer, &browser.origin, &a.mailbox)
                            .as_ref()
                            .ok()
                            == Some(&pending.holder)
                    })
            })
        else {
            if let Some(time) = now() {
                self.approvals.retire(&self.ticket, &pending, time);
            }
            return Err(Forbidden);
        };
        if !reply_open(self.send) {
            return Err(Unavailable);
        }
        let mut inbox = endpoint.inbox();
        inbox.scope.owner_id = &account.subject;
        inbox.scope.mailbox_id = &account.subject;
        let mut imap = endpoint.provider(None);
        imap.username = &account.mailbox;
        imap.password = &account.password;
        let drafts = endpoint.drafts();
        let access = VerifiedAccess {
            access_id: &pending.access_id,
            starts: pending.starts_at,
            expires: pending.expires_at,
        };
        let session = inbox
            .bind_for(access, &now, Principal::Account, drafts.as_ref())
            .ok_or(Forbidden)?;
        let search = StoredSearch {
            session: &session,
            imap: &imap,
            drafts: drafts.as_ref(),
            calendar: None,
        };
        let approvals = self.approvals;
        let keys = self.keys;
        let send = self.send;
        let reviewed = search
            .with_send_draft(&pending.reference, &pending.pairing_generation, |live| {
                self.review(live, &account.mailbox, &endpoint.config.issuer)
            })
            .ok_or(Forbidden)?;
        // Never hold local authority guards during a network wait. Keep
        // the claim exclusive through the bounded SMTP settlement.
        let reply = match reviewed {
            Reviewed::PreviewSent => return Ok(()),
            Reviewed::Declined => receipt("Declined. The draft remains in the Outbox."),
            Reviewed::Claimed(claim, mut state) => {
                let AuthorizedSend { mail, grant, copy } = *claim;
                let while_paired = |write: &mut dyn FnMut() -> Option<()>| {
                    let _pairings = keys.logins.try_lock().ok()?;
                    let key = keys
                        .store
                        .stored_pairing(&pending.holder, &endpoint.config.issuer)
                        .ok()??;
                    if key.generation() != pending.pairing_generation
                        || !pending.current(now()?)
                        || !reply_open(send)
                    {
                        return None;
                    }
                    write()
                };
                let credential = approvals.mode.credential(&account).ok_or(Forbidden)?;
                let outcome = state.storage.ledger().deliver_guarded(
                    mail,
                    &approvals.smtp,
                    &credential,
                    |write| {
                        search.with_envelope_grant(&grant, &pending.pairing_generation, || {
                            while_paired(&mut || {
                                write();
                                Some(())
                            })
                        });
                    },
                    |ledger, submission, start_message| {
                        search.with_send_draft(
                            &pending.reference,
                            &pending.pairing_generation,
                            |live| {
                                while_paired(&mut || {
                                    if !ledger.may_release_message(
                                        submission,
                                        pending.card.id(),
                                        &live,
                                    ) {
                                        return None;
                                    }
                                    start_message();
                                    Some(())
                                })
                            },
                        );
                    },
                );
                // Only an accepted, durably settled SMTP transaction may file
                // a copy. Do not hold the submission ledger over IMAP waits.
                drop(state);
                match outcome {
                    Ok(SmtpReceipt::Accepted) => {
                        let filing = copy.map(|copy| {
                            search.file_reviewed_copy(
                                copy,
                                &pending.pairing_generation,
                                while_paired,
                            )
                        });
                        receipt(accepted(approvals.mode, filing))
                    }
                    Ok(SmtpReceipt::Rejected(reason)) => {
                        let mut reply = receipt(format!(
                            "No message was delivered. {} Request a new review after checking the problem.",
                            guidance(reason),
                        ))?;
                        *reply.status_mut() = hyper::StatusCode::FORBIDDEN;
                        Ok(reply)
                    }
                    // A missing or failed settlement is never permission to repeat.
                    Ok(SmtpReceipt::Unknown) | Err(_) => {
                        receipt("Delivery could not be confirmed. Do not send again.")
                    }
                }
            }
        }?;
        send.try_send(reply).map_err(|_| Unavailable)
    }

    fn review(self, live: FreshDraft<'_>, mailbox: &str, origin: &str) -> Option<Reviewed<'a>> {
        // Serialize the final pairing check with enrollment and removal. Never
        // wait for either lock while authenticating the current draft revision.
        let _pairings = self.keys.logins.try_lock().ok()?;
        let mut state = self.approvals.state.try_lock().ok()?;
        let State { storage, requests } = &mut *state;
        let slot = requests.get(&self.ticket)?;
        let now = live.now;
        if !Arc::ptr_eq(&self.pending, &slot.pending)
            || !self.pending.current(live.now)
            || !self.approvals.mode.accepts(live.saved, mailbox)
        {
            return None;
        }
        let Some(key) = self
            .keys
            .store
            .stored_pairing(&self.pending.holder, origin)
            .ok()?
            .filter(|key| key.generation() == self.pending.pairing_generation)
        else {
            if self.pending.withdraw(storage, now) {
                requests.remove(&self.ticket);
            }
            return None;
        };
        if !reply_open(self.send) || !request_budget::may_dispatch_write() {
            return None;
        }
        let ledger = storage.ledger();
        let secret = match &slot.preview {
            Some(view) => view.secret,
            None => random().ok()?,
        };
        let login = ReviewLogin {
            holder_id: &live.scope.owner_id,
            browser_secret: &secret,
            origin,
            now: live.now,
            paired_key: key.public_key(),
            passkey: key.passkey(),
        };
        match (&self.ticket, &slot.preview) {
            (Ticket::Link(locator), None) => {
                let age = self.pending.expires_at.checked_sub(live.now)?;
                let token = URL64.encode(random().ok()?);
                let ticket = Ticket::Browser(token.clone());
                if requests.contains_key(&ticket) {
                    return None;
                }
                let preview =
                    self.pending
                        .card
                        .open_private_preview(ledger, locator, login, || Some(live));
                let (review, mut page) = match preview {
                    Ok(page) => page,
                    Err(ApprovalError::Changed) => {
                        if self.pending.withdraw(storage, now) {
                            requests.remove(&self.ticket);
                        }
                        return None;
                    }
                    Err(_) => return None,
                };
                let cookie = format!(
                    "{COOKIE}={token}; Path=/; Max-Age={age}; Secure; HttpOnly; SameSite=Strict"
                );
                page.headers_mut()
                    .append(header::SET_COOKIE, cookie.parse().ok()?);
                let preview = Some(Box::new(Preview { secret, review }));
                // Release the preview under the same authority that checked
                // it. The HTTP channel must never block these guards.
                if !reply_open(self.send) {
                    return None;
                }
                self.send.try_send(page.map(Full::from)).ok()?;
                requests.remove(&self.ticket);
                requests.insert(
                    ticket,
                    Slot {
                        pending: self.pending,
                        preview,
                    },
                );
                Some(Reviewed::PreviewSent)
            }
            (Ticket::Browser(_), Some(view)) => {
                let grant = live.envelope_grant();
                let claim = view
                    .review
                    .claim(ledger, login, &self.form, || Some(live), true);
                if let Err(ApprovalError::Changed) = claim {
                    // Claiming a changed draft already invalidates it. For a
                    // signed decline the obsolete row may still be pending.
                    self.pending.withdraw(storage, now);
                    requests.remove(&self.ticket);
                    return None;
                }
                let claim = claim.ok()?;
                requests.remove(&self.ticket);
                Some(match claim {
                    Some((mail, saved)) => Reviewed::Claimed(
                        Box::new(AuthorizedSend {
                            mail,
                            grant,
                            copy: saved.reviewed_copy(),
                        }),
                        state,
                    ),
                    None => Reviewed::Declined,
                })
            }
            _ => None,
        }
    }
}

// Fixed guidance only. Even a correctly formatted SMTP reply can quote
// credentials, private addresses or part of the message.
fn guidance(reason: Refusal) -> &'static str {
    match reason {
        Refusal::Relay => {
            "Ponsonby could not open its private mail link. Ask the operator to check the relay."
        }
        Refusal::Connection => {
            "Ponsonby could not connect securely to the mail server. Ask the operator to check the submission host, port and certificate."
        }
        Refusal::Greeting => {
            "The mail server did not give the expected greeting. Ask the operator to check the SMTP service."
        }
        Refusal::AuthenticationUnavailable => {
            "Ponsonby could not complete SMTP authentication. Ask the operator to check the server’s sign-in settings."
        }
        Refusal::Authentication => {
            "The mail server rejected the sign-in. Check that your saved app password allows SMTP in Mailcow."
        }
        Refusal::Sender => {
            "The mail server refused the sender. Ask your mail administrator to check whether this mailbox can send."
        }
        Refusal::Recipient => {
            "The mail server refused a recipient. Check every recipient in the draft."
        }
        Refusal::TimedOut => {
            "Submission timed out before the message body was sent. Ask the operator to check the mail service."
        }
        Refusal::Cancelled => {
            "The request ended before the message body was sent. Check your connection."
        }
        Refusal::Temporary => {
            "The mail server reported a temporary problem before receiving the message body. Ask the operator to check the service."
        }
        Refusal::BeforeData => {
            "The mail server refused submission before receiving the message body. Ask your mail administrator to check the rejection."
        }
        Refusal::AfterData => {
            "The mail server rejected the message after receiving it. Ask your mail administrator to check the rejection."
        }
        Refusal::PermissionCheck => {
            "Ponsonby could no longer confirm permission to send. Check your connection and the saved draft."
        }
        Refusal::Interrupted => {
            "Submission stopped before the message body was sent. The cause is unknown. Ask the operator to check the mail service."
        }
    }
}

fn accepted(mode: Delivery, copy: Option<SentStatus>) -> &'static str {
    match mode {
        #[cfg(feature = "approval-rehearsal")]
        Delivery::Rehearsal => "Test message accepted by the local mail server.",
        Delivery::Mailcow { .. } => match copy {
            None => "Mailcow accepted the message.",
            Some(SentStatus::Saved) => {
                "Mailcow accepted the message. A private copy was saved in Sent."
            }
            Some(SentStatus::NotSaved) => {
                "Mailcow accepted the message. The Sent copy was not saved. Do not send again."
            }
            Some(SentStatus::Unknown) => {
                "Mailcow accepted the message. The Sent copy could not be confirmed. Do not send again."
            }
        },
    }
}

fn receipt(text: impl Into<hyper::body::Bytes>) -> Result<Reply, Failure> {
    Response::builder()
        .header(header::CACHE_CONTROL, "no-store")
        .header(
            header::SET_COOKIE,
            format!("{COOKIE}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict"),
        )
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Full::new(text.into()))
        .map_err(|_| Unavailable)
}
