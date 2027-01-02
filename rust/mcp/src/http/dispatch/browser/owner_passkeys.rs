// SPDX-License-Identifier: AGPL-3.0-only

//! Keep mailbox-owner passkey controls inside the verified browser sign-in.

#[cfg(feature = "approval-rehearsal")]
pub(in crate::http) mod rehearsal;

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::prelude::{BASE64_URL_SAFE_NO_PAD as URL64, Engine as _};
use http_body_util::Full;
use hyper::{HeaderMap, Method, Request, Uri, body::Incoming, header};
use serde::Deserialize;
use subtle::ConstantTimeEq;
use tokio::{sync::mpsc::Sender, time::Instant};

use super::{
    Endpoint,
    Failure::{self, Forbidden, Invalid, NotFound, Unavailable},
    Reply, collect, cookies, one, reply_open,
};
use crate::{
    authorization::browser::login::named_cookie,
    http::{
        dispatch::single,
        passkey_enrollment::{
            EnrollmentLogin, EnrollmentPage, EnrollmentPageStep, PASSKEY_PATH, PASSKEY_VIEW_HEADER,
            PasskeyStore, WINDOW_SECONDS, random,
        },
    },
    outbox::approval::{ApprovalError, passkey::dns_host},
    request_budget,
    session_ledger::hash_fields,
};

const COOKIE: &str = "__Host-ponsonby-passkeys";
const MAX_SIGN_INS: usize = 64;
const MAX_SIGN_INS_PER_MAILBOX: usize = 4;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::http) struct PasskeySettings {
    directory: PathBuf,
    key: [u8; 32],
}

pub(in crate::http) struct OwnerPasskeys {
    store: Arc<PasskeyStore>,
    logins: Mutex<HashMap<String, MailboxSignIn>>,
}

struct MailboxSignIn {
    holder: String,
    mailbox: String,
    secret: [u8; 32],
    sign_out_check: String,
    signed_in: i64,
    expires: i64,
    deadline: Instant,
    page: Option<EnrollmentPage>,
}

pub(super) struct Controls {
    pub(super) cookie: String,
    pub(super) sign_out_check: String,
}

impl MailboxSignIn {
    fn is_current(&self, now: i64) -> bool {
        (self.signed_in..self.expires).contains(&now) && Instant::now() < self.deadline
    }

    fn login<'a>(&'a self, origin: &'a str, now: i64) -> EnrollmentLogin<'a> {
        EnrollmentLogin {
            holder_id: &self.holder,
            browser_secret: &self.secret,
            origin,
            signed_in: self.signed_in,
            now,
        }
    }
}

fn cookie(token: &str, age: i64) -> String {
    format!("{COOKIE}={token}; Path=/; Max-Age={age}; HttpOnly; Secure; SameSite=Strict")
}

pub(super) fn append_cookie(reply: &mut Reply, cookie: &str) -> Result<(), Failure> {
    reply
        .headers_mut()
        .append(header::SET_COOKIE, cookie.parse().map_err(|_| Unavailable)?);
    Ok(())
}

pub(super) fn clear_cookie(reply: &mut Reply) -> Result<(), Failure> {
    append_cookie(reply, &cookie("", 0))
}

pub(super) fn check_host(headers: &HeaderMap, origin: &str) -> Result<(), Failure> {
    if Some(one(headers, header::HOST)?) != origin.strip_prefix("https://") {
        return Err(Invalid);
    }
    Ok(())
}

fn failure(problem: ApprovalError) -> Failure {
    match problem {
        ApprovalError::Denied => Forbidden,
        ApprovalError::Changed | ApprovalError::Closed => Invalid,
        ApprovalError::Unavailable | ApprovalError::AlreadyRequested => Unavailable,
    }
}

fn holder_identity(issuer: &str, mailcow_origin: &str, mailbox: &str) -> Result<String, Failure> {
    hash_fields(&[
        "ponsonby/holder-passkeys/mailcow/v1",
        issuer,
        mailcow_origin,
        mailbox,
    ])
    .map_err(|_| Unavailable)
}

impl OwnerPasskeys {
    pub(in crate::http) fn open(settings: PasskeySettings, uid: u32, origin: &str) -> Option<Self> {
        dns_host(origin)?;
        if !settings.directory.is_absolute() {
            return None;
        }
        let store = PasskeyStore::open(&settings.directory, uid, &settings.key).ok()?;
        Some(Self {
            store: Arc::new(store),
            logins: Mutex::default(),
        })
    }

    pub(super) fn start(
        &self,
        mailbox: &str,
        issuer: &str,
        mailcow_origin: &str,
        now: i64,
        sign_in_expiry: i64,
    ) -> Result<Controls, Failure> {
        let expires = sign_in_expiry.min(now.checked_add(WINDOW_SECONDS).ok_or(Unavailable)?);
        let remaining = expires.checked_sub(now).ok_or(Forbidden)?;
        if now < 0 || remaining <= 0 {
            return Err(Forbidden);
        }
        let deadline = Instant::now() + Duration::from_secs(remaining as u64);
        let holder = holder_identity(issuer, mailcow_origin, mailbox)?;
        let secret = random().map_err(failure)?;
        let sign_out_check = URL64.encode(random().map_err(failure)?);
        let token = URL64.encode(random().map_err(failure)?);
        let mut logins = self.logins.lock().map_err(|_| Unavailable)?;
        logins.retain(|_, login| login.is_current(now));
        let sign_ins_for_holder = logins.values().filter(|login| login.holder == holder);
        if logins.len() >= MAX_SIGN_INS
            || sign_ins_for_holder.count() >= MAX_SIGN_INS_PER_MAILBOX
            || logins.contains_key(&token)
        {
            return Err(Unavailable);
        }
        logins.insert(
            token.clone(),
            MailboxSignIn {
                holder,
                mailbox: mailbox.to_owned(),
                secret,
                sign_out_check: sign_out_check.clone(),
                signed_in: now,
                expires,
                deadline,
                page: None,
            },
        );
        Ok(Controls {
            cookie: cookie(&token, remaining),
            sign_out_check,
        })
    }

    pub(super) fn discard(&self, cookies: &[&str]) -> Result<(), Failure> {
        if let Some(token) = named_cookie(COOKIE, cookies) {
            self.logins.lock().map_err(|_| Unavailable)?.remove(token);
        }
        Ok(())
    }

    pub(super) fn sign_out(&self, cookies: &[&str], check: &str, now: i64) -> Result<(), Failure> {
        let token = named_cookie(COOKIE, cookies).ok_or(Forbidden)?;
        let mut logins = self.logins.lock().map_err(|_| Unavailable)?;
        let has_proof = logins.get(token).is_some_and(|login| {
            login.is_current(now)
                && bool::from(check.as_bytes().ct_eq(login.sign_out_check.as_bytes()))
        });
        if !has_proof {
            return Err(Forbidden);
        }
        logins.remove(token);
        Ok(())
    }
}

impl Endpoint {
    pub(super) fn owner_passkey_request(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: Incoming,
        send: &Sender<Reply>,
    ) -> Result<Reply, Failure> {
        let passkeys = self.owner_passkeys.as_ref().ok_or(NotFound)?;
        if uri.path_and_query().map(|target| target.as_str()) != Some(PASSKEY_PATH) {
            return Err(NotFound);
        }
        let origin = self.config.issuer.as_str();
        check_host(headers, origin)?;
        let token = named_cookie(COOKIE, &cookies(headers)?).ok_or(Forbidden)?;
        let fetch_site = single(headers, header::HeaderName::from_static("sec-fetch-site"))?;
        if method == Method::GET {
            if fetch_site.is_some_and(|site| !matches!(site, "same-origin" | "none"))
                || single(headers, header::ORIGIN)?.is_some_and(|site| site != origin)
            {
                return Err(Forbidden);
            }
        } else if !matches!(*method, Method::POST | Method::DELETE) {
            return Err(NotFound);
        } else if one(headers, header::ORIGIN)? != origin
            || fetch_site.is_some_and(|site| site != "same-origin")
        {
            return Err(Forbidden);
        }

        let before_body = (self.now)().ok_or(Unavailable)?;
        {
            let mut logins = passkeys.logins.lock().map_err(|_| Unavailable)?;
            logins.retain(|_, login| login.is_current(before_body));
            if !logins.contains_key(token) {
                return Err(Forbidden);
            }
        }

        // The shared collector stops at the passkey component's 16 KiB limit.
        // Recheck the session after reading without the login lock.
        let body = collect(body)?.into_bytes();
        let mut logins = passkeys.logins.lock().map_err(|_| Unavailable)?;
        if !reply_open(send) {
            return Err(Unavailable);
        }
        let now = (self.now)().ok_or(Unavailable)?;
        logins.retain(|_, login| login.is_current(now));
        let session = logins.get_mut(token).ok_or(Forbidden)?;
        let response = if method == Method::GET {
            if !body.is_empty() {
                return Err(Invalid);
            }
            let (page, response) = EnrollmentPage::open(
                &passkeys.store,
                session.login(origin, now),
                &session.mailbox,
            )
            .map_err(failure)?;
            session.page = Some(page);
            response
        } else {
            let view = one(
                headers,
                header::HeaderName::from_static(PASSKEY_VIEW_HEADER),
            )?;
            let is_current_page = session
                .page
                .as_ref()
                .is_some_and(|page| bool::from(view.as_bytes().ct_eq(page.view().as_bytes())));
            if !is_current_page {
                return Err(Forbidden);
            }

            let mut request = Request::builder()
                .method(method.clone())
                .uri(uri.clone())
                .body(body)
                .map_err(|_| Invalid)?;
            *request.headers_mut() = headers.clone();

            // Signing out and advancing a view linearize under the same lock.
            // The existing storage writer also checks the shortened deadline.
            let page = session.page.take().ok_or(Forbidden)?;
            let step = request_budget::with_sign_in(
                session.deadline,
                self.now,
                now..session.expires,
                || page.advance(&passkeys.store, session.login(origin, now), &request),
            )
            .ok_or(Forbidden)?
            .map_err(|error| {
                // Publication can stop when the sign-in expires during the write.
                if matches!(error, ApprovalError::Unavailable)
                    && (self.now)().is_some_and(|time| !session.is_current(time))
                {
                    Forbidden
                } else {
                    failure(error)
                }
            })?;
            match step {
                EnrollmentPageStep::Awaiting(page, response) => {
                    session.page = Some(page);
                    response
                }
                EnrollmentPageStep::Finished(response) => response,
            }
        };
        Ok(response.map(Full::from))
    }
}
