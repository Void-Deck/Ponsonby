// SPDX-License-Identifier: AGPL-3.0-only

//! A trusted browser registration is optional. Never build redirect or
//! provider destinations from Host, Origin or forwarded headers.

mod account;
mod calendar;
mod controls;
pub(in crate::http) mod owner_passkeys;
mod page;
mod passkey_test;
pub mod send_review;

use super::{
    Endpoint,
    Failure::{self, *},
    Reply, collect, json_bytes, reply_open,
};
use crate::{
    authorization::{
        AuthorizationError, BrowserClient, Issuer, LoginError, MailcowReply,
        browser::login::{LoginPurpose, matching_cookie, set_cookie},
        consent::{Action, CalendarIntent, ConsentPost, MailIntent, TaskIntent},
        mailcow::MailcowSignIn,
    },
    grant_snapshot::{DraftGrant, InboxSnapshot},
    http::{
        Settings,
        diagnostics::{BrowserStep, Role},
        passkey_enrollment::PASSKEY_PATH,
        trust_anchor,
    },
    inbox_reference::InboxScope,
    mailcow_https::Origin,
    session_ledger::{
        LedgerUnavailable,
        connection::{
            CalendarSubmission, Connection, ConsentEvidence, Decision, DecisionOutcome,
            DraftCandidate, DraftReviewProbe, ReviewedDraft, VerifiedDraft, asks_for_mail,
        },
        mail_consent::{MailProbe, PendingDraft, VerifiedMail},
        pending::BrowserProof,
    },
};
use http_body_util::Full;
use hyper::{
    HeaderMap, Method, Response, Uri,
    body::Incoming,
    header::{self, HeaderName},
};
use rustls::RootCertStore;
use serde::Deserialize;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::Sender;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(in crate::http) struct Registration {
    pub(super) redirect_uri: String,
    #[serde(default, rename = "allowPrivateFolders")]
    pub(in crate::http) can_offer_private_folders: bool,
    pub(in crate::http) origin: String,
    client_id: String,
    client_secret: String,
    port: u16,
    #[serde(rename = "caPem", deserialize_with = "trust_anchor")]
    pub(in crate::http) roots: RootCertStore,
}

impl Registration {
    pub(in crate::http) fn installed(
        redirect_uri: String,
        origin: String,
        client_id: String,
        client_secret: String,
        roots: RootCertStore,
    ) -> Self {
        Self {
            redirect_uri,
            can_offer_private_folders: true,
            origin,
            client_id,
            client_secret,
            port: 1443,
            roots,
        }
    }

    pub(in crate::http) fn uses_stable_callback(&self) -> bool {
        self.redirect_uri == crate::authorization::browser::STABLE_CALLBACK
    }

    pub(in crate::http) fn validate(&self, c: &Settings) -> Option<()> {
        c.signing_key_pem.as_ref()?;
        let scope = InboxScope {
            owner_id: &c.owner_id,
            connection_id: &c.connection_id,
            mailbox_id: &c.mailbox_id,
        };
        let has_bound_private_mail =
            c.outbox.is_some() && c.imap.username == c.mailbox && scope.has_search_identity();
        if self.can_offer_private_folders && !has_bound_private_mail {
            return None;
        }
        Origin::parse(&self.origin)?;
        Origin::parse(&c.issuer)?;
        if self.port == 0
            || self.origin == c.issuer
            || self.client_id == c.client_id
            || self.client_id.contains(':')
            || !c.has_opaque_subject()
            || [
                &self.client_id,
                &self.client_secret,
                &c.client_id,
                &c.mailbox,
            ]
            .iter()
            .any(|s| s.is_empty() || s.len() > 1024 || s.chars().any(char::is_control))
        {
            return None;
        }
        // The enrolled return address is a browser URL. It is never a
        // destination for the Mailcow transport. Keep its exact spelling.
        if self.redirect_uri.len() > 1024 {
            return None;
        }
        let callback = url::Url::parse(&self.redirect_uri).ok()?;
        if callback.scheme() != "https"
            || !callback.username().is_empty()
            || callback.password().is_some()
            || callback.fragment().is_some()
            || callback.as_str() != self.redirect_uri
            || callback.query_pairs().any(|(key, _)| {
                matches!(
                    key.as_ref(),
                    "code" | "iss" | "state" | "error" | "error_description"
                )
            })
        {
            return None;
        }
        Some(())
    }

    pub(super) fn client<'a>(&'a self, issuer: &'a Issuer<'a>) -> BrowserClient<'a> {
        BrowserClient {
            issuer,
            redirect_uri: &self.redirect_uri,
        }
    }
}

fn cookies(headers: &HeaderMap) -> Result<Vec<&str>, Failure> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .map(|c| c.to_str().map_err(|_| Invalid))
        .collect()
}

fn one(headers: &HeaderMap, name: HeaderName) -> Result<&str, Failure> {
    super::single(headers, name)?.ok_or(Invalid)
}

fn redirect(location: &str, cookie: Option<&str>) -> Result<Reply, Failure> {
    let mut response = Response::builder()
        .status(302)
        .header(header::LOCATION, location);
    if let Some(value) = cookie {
        response = response.header(header::SET_COOKIE, value)
    }
    response.body(Full::default()).map_err(|_| Unavailable)
}

fn login_error(error: LoginError) -> Failure {
    match error {
        LoginError::Invalid => Invalid,
        LoginError::Unavailable => Unavailable,
    }
}

impl Endpoint {
    pub(super) fn browser_request(
        &self,
        reg: &Registration,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: Incoming,
        send: &Sender<Reply>,
    ) -> Result<(), Failure> {
        if headers.contains_key(header::CONTENT_ENCODING) {
            return Err(Invalid);
        }
        if uri.path() == PASSKEY_PATH {
            let reply = self.owner_passkey_request(method, uri, headers, body, send)?;
            return send.try_send(reply).map_err(|_| Unavailable);
        }
        let issuer = self.issuer();
        let client = reg.client(&issuer);
        let target = uri.path_and_query().ok_or(Invalid)?.as_str();
        let reply = match (method, uri.path()) {
            (&Method::GET, path) => {
                if !collect(body)?.into_bytes().is_empty() {
                    return Err(Invalid);
                }
                match path {
                    "/" => {
                        if Some(one(headers, header::HOST)?)
                            != self.config.issuer.strip_prefix("https://")
                        {
                            return Err(Invalid);
                        }
                        redirect("/authorize?view=connections", None)?
                    }
                    "/.well-known/oauth-authorization-server" if uri.query().is_none() => {
                        json_bytes(client.metadata().to_string().into_bytes())
                    }
                    "/.well-known/webauthn" if uri.query().is_none() => {
                        let widget = self.config.approved_widget().ok_or(NotFound)?;
                        if Some(one(headers, header::HOST)?)
                            != self.config.issuer.strip_prefix("https://")
                        {
                            return Err(Invalid);
                        }
                        let mut reply =
                            json_bytes(serde_json::json!({"origins":[widget]}).to_string());
                        reply.headers_mut().insert(
                            header::CACHE_CONTROL,
                            header::HeaderValue::from_static("no-store"),
                        );
                        reply.headers_mut().insert(
                            header::X_CONTENT_TYPE_OPTIONS,
                            header::HeaderValue::from_static("nosniff"),
                        );
                        reply
                    }
                    "/authorize" if target == "/authorize?view=passkey-test" => {
                        if Some(one(headers, header::HOST)?)
                            != self.config.issuer.strip_prefix("https://")
                        {
                            return Err(Invalid);
                        }
                        passkey_test::page(self.config.approved_widget().is_some())?
                    }
                    "/authorize" if target == "/authorize?view=connections" => {
                        let _writer = self.issuer_writer.lock().map_err(|_| Unavailable)?;
                        if !reply_open(send) {
                            return Err(Unavailable);
                        }
                        if let Some(passkeys) = &self.owner_passkeys {
                            owner_passkeys::check_host(headers, &self.config.issuer)?;
                            passkeys.discard(&cookies(headers)?)?;
                        }
                        let start = client
                            .begin_connections(&self.sessions, &reg.origin, &reg.client_id, || {
                                (self.now)().unwrap_or(0)
                            })
                            .map_err(login_error)?;
                        // Discard a previous mailbox's controls even if the new
                        // sign-in fails or that holder has no connections.
                        let mut response = redirect(&start.location, Some(&start.set_cookie))?;
                        response.headers_mut().append(
                            header::SET_COOKIE,
                            controls::control_cookie(None)
                                .parse()
                                .map_err(|_| Unavailable)?,
                        );
                        if self.owner_passkeys.is_some() {
                            owner_passkeys::clear_cookie(&mut response)?;
                        }
                        response
                    }
                    "/authorize" => match client.authorize(target) {
                        Err(AuthorizationError::Local) => return Err(Invalid),
                        Err(AuthorizationError::Redirect(url)) => redirect(&url, None)?,
                        Ok(request) => {
                            let _writer = self.issuer_writer.lock().map_err(|_| Unavailable)?;
                            if !reply_open(send) {
                                return Err(Unavailable);
                            }
                            let step = BrowserStep::start(request.scope());
                            let start = request
                                .begin(&self.sessions, &reg.origin, &reg.client_id, || {
                                    (self.now)().unwrap_or(0)
                                })
                                .map_err(login_error)?;
                            step.mark(redirect(&start.location, Some(&start.set_cookie))?)
                        }
                    },
                    "/callback" => self.callback(reg, client, target, headers, send)?,
                    _ => return Err(NotFound),
                }
            }
            (&Method::POST, "/authorize") if target == "/authorize?view=connections" => {
                self.connection_controls(reg, headers, body, send)?
            }
            (&Method::POST, "/authorize") if uri.query().is_none() => {
                let cookies = cookies(headers)?;
                let bytes = collect(body)?.into_bytes();
                let post = ConsentPost {
                    cookies: &cookies,
                    origins: &[one(headers, header::ORIGIN)?],
                    content_types: &[one(headers, header::CONTENT_TYPE)?],
                    body: &bytes,
                };
                if self.uses_account_review(reg, &post)? {
                    let reply = self.account_consent(reg, post, send)?;
                    return send.try_send(reply).map_err(|_| Unavailable);
                }
                let submission = post
                    .parse_with_calendar_review(
                        &self.config.issuer,
                        self.sessions.is_migrated(),
                        |proof, id| {
                            self.calendar_probe(reg, send, |connection| {
                                connection.calendar_switch_required(proof, id)
                            })
                        },
                    )
                    .ok_or(Invalid)?;
                let state = submission.state();
                let proof = BrowserProof {
                    state,
                    token: matching_cookie(state, &cookies).ok_or(Invalid)?,
                };
                let prepared = if self.sessions.is_migrated()
                    && !matches!(submission.action(), Action::Deny)
                {
                    self.with_consent_connection(reg, |connection| {
                        connection.prepared_original_password(&proof)
                    })?
                } else {
                    None
                };
                if prepared.is_some() && submission.replacement_password.is_some() {
                    return Err(Invalid);
                }
                let replacement_password = prepared
                    .as_deref()
                    .or(submission.replacement_password.as_deref());
                if submission.replacement_password.is_some()
                    && !matches!(submission.action(), Action::Allow(_))
                {
                    return send
                        .try_send(page::account_error(
                            "Finish choosing your calendar before changing the app password.",
                        )?)
                        .map_err(|_| Unavailable);
                }
                if let Action::Allow(edits)
                | Action::RecheckCalendar(edits)
                | Action::CreateCalendar(edits) = submission.action()
                    && let Some(inbox) = edits.inbox
                    && let Some(reason) = page::inbox_correction(
                        inbox,
                        edits.folders.get("INBOX").map_or("off", |s| s.value()),
                        edits.read_state,
                    )
                {
                    return send
                        .try_send(page::account_error(reason)?)
                        .map_err(|_| Unavailable);
                }
                if matches!(
                    submission.action(),
                    Action::CreateCalendar(_)
                        | Action::RecheckCalendar(_)
                        | Action::ResetCalendar(_)
                ) {
                    let reply = self.calendar_setup_request(
                        reg,
                        client,
                        send,
                        &proof,
                        &submission,
                        prepared.as_deref(),
                    )?;
                    return send.try_send(reply).map_err(|_| Unavailable);
                }
                let decision = match submission.action() {
                    Action::Deny => Decision::Deny,
                    Action::Allow(c) if self.calendar_picker && c.tasks == TaskIntent::None => {
                        Decision::Allow {
                            replacement_password,
                            renew: submission.renew,
                            notifications: submission.notifications,
                            inbox: c.inbox,
                            requests_mark_permission: c.read_state,
                            choices: &c.folders,
                            draft: c.draft_folder.as_deref(),
                            has_draft_choice: submission.has_draft_choice(),
                            calendar: Some(CalendarSubmission {
                                calendar: &c.calendar,
                                mail: &c.mail,
                                rights: c.rights,
                            }),
                        }
                    }
                    Action::Allow(c)
                        if !self.calendar_picker
                            && c.mail == MailIntent::Review
                            && c.tasks == TaskIntent::None
                            && c.calendar == CalendarIntent::Default
                            && c.rights == Default::default() =>
                    {
                        Decision::Allow {
                            replacement_password,
                            renew: submission.renew,
                            notifications: submission.notifications,
                            inbox: c.inbox,
                            requests_mark_permission: c.read_state,
                            choices: &c.folders,
                            draft: c.draft_folder.as_deref(),
                            has_draft_choice: submission.has_draft_choice(),
                            calendar: None,
                        }
                    }
                    _ => Decision::Unavailable,
                };
                let saved = self.original_password().map_err(|_| Unavailable)?;
                let password = replacement_password.or(saved.as_deref());
                if let Some(reply) =
                    self.check_original_login(reg, &proof, &decision, password, send)?
                {
                    return send.try_send(reply).map_err(|_| Unavailable);
                }
                if submission.check_access {
                    if !matches!(decision, Decision::Allow { .. }) {
                        return Err(Invalid);
                    }
                    let reply = self.discover_replacement(
                        reg,
                        &proof,
                        replacement_password.ok_or(Invalid)?,
                        send,
                    )?;
                    return send.try_send(reply).map_err(|_| Unavailable);
                }
                let calendar = match &decision {
                    Decision::Allow {
                        calendar: Some(calendar),
                        ..
                    } => self.verify_browser_selection(password, || {
                        self.calendar_selection_probe(reg, send, |connection| {
                            connection.calendar_confirmation_target(&proof, *calendar)
                        })
                    }),
                    _ => Vec::new(),
                };
                let verified = match &decision {
                    Decision::Allow {
                        choices,
                        requests_mark_permission,
                        ..
                    } if !choices.is_empty() => {
                        self.verify_mail_probe(password, reg, send, |connection, folder_key| {
                            connection.consent_probe(
                                &proof,
                                choices,
                                *requests_mark_permission,
                                folder_key,
                            )
                        })?
                    }
                    Decision::Deny | Decision::Allow { .. } | Decision::Unavailable => {
                        VerifiedMail::default()
                    }
                };
                let draft = match &decision {
                    Decision::Allow {
                        draft: Some(id),
                        inbox,
                        calendar: selection,
                        choices,
                        requests_mark_permission,
                        ..
                    } => self.verify_draft_review(password, reg, send, |connection| {
                        connection.draft_consent_probe(
                            &proof,
                            id,
                            *selection,
                            &calendar,
                            inbox.is_some() || asks_for_mail(choices, *requests_mark_permission),
                        )
                    })?,
                    _ => None,
                };
                let evidence = ConsentEvidence {
                    mail: verified,
                    draft,
                    calendar,
                };
                let _writer = self.issuer_writer.lock().map_err(|_| Unavailable)?;
                if !reply_open(send) && !matches!(decision, Decision::Deny) {
                    return Err(Unavailable);
                }
                self.grants
                    .with_current_record(|snapshot, drafts| {
                        let connection = reg.connection(self, client, &snapshot, drafts);
                        let result = connection
                            .decide(&proof, decision, evidence, |code, downstream| {
                                let (field, value) = match code.as_deref() {
                                    Some(code) => ("code", code),
                                    None => ("error", "access_denied"),
                                };
                                (
                                    connection.client.response(field, value, downstream),
                                    code.is_some(),
                                )
                            })
                            .map_err(|_| Unavailable)?
                            .ok_or(Invalid)?;
                        let clear_cookie = set_cookie(state, "", 0);
                        match result {
                            DecisionOutcome::Redirect((location, approved)) => {
                                let step = BrowserStep::decision(Role::Original, approved);
                                redirect(&location, Some(&clear_cookie))
                                    .map(|reply| step.mark(reply))
                            }
                            DecisionOutcome::ChooseDraftFolder => {
                                page::draft_review_needed(&clear_cookie, true)
                            }
                            DecisionOutcome::DraftFolderUnavailable => {
                                page::draft_review_needed(&clear_cookie, false)
                            }
                        }
                    })
                    .map_err(|_| Unavailable)??
            }
            _ => return Err(NotFound),
        };
        send.try_send(reply).map_err(|_| Unavailable)
    }

    fn callback(
        &self,
        reg: &Registration,
        client: BrowserClient<'_>,
        target: &str,
        headers: &HeaderMap,
        send: &Sender<Reply>,
    ) -> Result<Reply, Failure> {
        if self.owner_passkeys.is_some() {
            owner_passkeys::check_host(headers, &self.config.issuer)?;
        }
        let cookies = cookies(headers)?;
        let callback = {
            let _writer = self.issuer_writer.lock().map_err(|_| Unavailable)?;
            if !reply_open(send) {
                return Err(Unavailable);
            }
            client
                .browser_callback(
                    &self.sessions,
                    target,
                    &cookies,
                    &reg.origin,
                    &reg.client_id,
                    || (self.now)().unwrap_or(0),
                )
                .map_err(login_error)?
        };
        // The login is spent. Do not hold the writer or the grant lock while
        // waiting for the upstream token and active mailbox profile.
        let provider = MailcowSignIn {
            origin: &reg.origin,
            issuer: &self.config.issuer,
            port: reg.port,
            roots: &reg.roots,
            client_id: &reg.client_id,
            client_secret: &reg.client_secret,
            mailbox: &self.config.mailbox,
        };
        let state = &callback.state;
        let proof = BrowserProof {
            state,
            token: matching_cookie(state, &cookies).ok_or(Invalid)?,
        };
        let LoginPurpose::Authorize(request) = callback.request else {
            let mailbox = match callback.outcome {
                MailcowReply::Denied => None,
                MailcowReply::Exchange { code, verifier } => {
                    match tokio::runtime::Handle::current()
                        .block_on(provider.active_mailbox(&code, &verifier))
                    {
                        Ok(mailbox) => mailbox,
                        Err(_) => return page::connections_error(&callback.set_cookie, 503),
                    }
                }
            };
            let Some(mailbox) = mailbox else {
                return page::connections_error(&callback.set_cookie, 403);
            };
            let writer = self.issuer_writer.lock().map_err(|_| Unavailable)?;
            if !reply_open(send) {
                return Err(Unavailable);
            }
            let overview = self.with_consent_connection(reg, |connection| {
                connection.connections(&proof, callback.expires_at, &mailbox)
            });
            let overview = match overview {
                Ok(Some(overview)) => overview,
                Ok(None) => return page::connections_error(&callback.set_cookie, 403),
                Err(_) => return page::connections_error(&callback.set_cookie, 503),
            };
            let passkey_controls = self
                .owner_passkeys
                .as_ref()
                .map(|passkeys| {
                    passkeys.discard(&cookies)?;
                    passkeys.start(
                        &mailbox,
                        &self.config.issuer,
                        &reg.origin,
                        (self.now)().ok_or(Unavailable)?,
                        callback.expires_at,
                    )
                })
                .transpose()?;
            drop(writer);
            return self.show_connections(
                &mailbox,
                overview,
                &callback.set_cookie,
                passkey_controls.as_ref(),
            );
        };
        let denied = |error| {
            redirect(
                &client.response("error", error, request.client_state()),
                Some(&callback.set_cookie),
            )
        };
        let MailcowReply::Exchange { code, verifier } = callback.outcome else {
            return denied("access_denied");
        };
        let account = if self.sessions.accepts_accounts() {
            let mailbox = match tokio::runtime::Handle::current()
                .block_on(provider.active_mailbox(&code, &verifier))
            {
                Err(_) => return denied("temporarily_unavailable"),
                Ok(None) => return denied("access_denied"),
                Ok(Some(mailbox)) => mailbox,
            };
            (!self.sessions.uses_original_consent(&mailbox)).then_some(mailbox)
        } else {
            match tokio::runtime::Handle::current()
                .block_on(provider.matches_holder(&code, &verifier))
            {
                Err(_) => return denied("temporarily_unavailable"),
                Ok(false) => return denied("access_denied"),
                Ok(true) => {}
            }
            None
        };
        if let Some(mailbox) = account {
            let _writer = self.issuer_writer.lock().map_err(|_| Unavailable)?;
            if !reply_open(send) {
                return Err(Unavailable);
            }
            return self
                .grants
                .with_current_record(|snapshot, drafts| {
                    let connection = reg.connection(self, client, &snapshot, drafts);
                    let review = connection
                        .begin_account_review(&proof, &request, callback.expires_at, &mailbox)
                        .map_err(|_| Unavailable)?
                        .ok_or(Invalid)?;
                    let options = account::Options::suggested(self, &review, &connection.grants);
                    page::account(
                        &self.config,
                        &connection.grants,
                        state,
                        review,
                        &mailbox,
                        request.scope() == crate::session_ledger::OFFLINE,
                        options,
                    )
                    .map(|reply| BrowserStep::show(Role::Account, request.scope()).mark(reply))
                })
                .map_err(|_| Unavailable)?;
        }
        let replacement = self.original_password().map_err(|_| Unavailable)?;
        let password = replacement.as_deref();
        let (evidence, observation, issues) =
            self.original_discovery(reg, send, &proof, callback.expires_at, password)?;
        let _writer = self.issuer_writer.lock().map_err(|_| Unavailable)?;
        if !reply_open(send) {
            return Err(Unavailable);
        }
        self.grants
            .with_current_record(|snapshot, drafts| {
                let connection = reg.connection(self, client, &snapshot, drafts);
                let review = connection
                    .review(&proof, &request, callback.expires_at, evidence, observation)
                    .map_err(|_| Unavailable)?
                    .ok_or(Invalid)?;
                page::render(
                    &self.config,
                    &connection.grants,
                    state,
                    review,
                    connection.draft_permissions(),
                    &issues,
                    page::PasswordPrompt::original(self.sessions.is_migrated()),
                )
                .map(|reply| BrowserStep::show(Role::Original, request.scope()).mark(reply))
            })
            .map_err(|_| Unavailable)?
    }

    fn with_consent_connection<T>(
        &self,
        reg: &Registration,
        inspect: impl FnOnce(&Connection<'_>) -> Result<T, LedgerUnavailable>,
    ) -> Result<T, Failure> {
        self.grants
            .with_current_record(|snapshot, drafts| {
                let issuer = self.issuer();
                inspect(&reg.connection(self, reg.client(&issuer), &snapshot, drafts))
            })
            .map_err(|_| Unavailable)?
            .map_err(|_| Unavailable)
    }

    fn original_discovery(
        &self,
        reg: &Registration,
        send: &Sender<Reply>,
        proof: &BrowserProof<'_>,
        expires: i64,
        password: Option<&str>,
    ) -> Result<
        (
            ConsentEvidence,
            crate::session_ledger::connection::CalendarSetupReview,
            crate::http::calendar::CalendarIssues,
        ),
        Failure,
    > {
        let calendar_current = || {
            self.calendar_probe(reg, send, |connection| {
                connection.can_offer_calendar(proof, expires)
            })
        };
        let offer = self.calendar_creation_offer(password, &calendar_current);
        let mut issues = Default::default();
        let calendar = self.verify_browser_calendars(password, &mut issues, calendar_current);
        let observation = crate::session_ledger::connection::CalendarSetupReview {
            offer,
            inspect: self.calendar_needs_inspection(&calendar),
            verified: false,
        };
        let verified = self.verify_mail_probe(password, reg, send, |connection, folder_key| {
            connection.login_probe(proof, expires, folder_key)
        })?;
        let draft = self.verify_draft_review(password, reg, send, |connection| {
            connection.draft_login_probe(proof, expires)
        })?;
        let evidence = ConsentEvidence {
            mail: verified,
            draft,
            calendar,
        };
        Ok((evidence, observation, issues))
    }

    fn discover_replacement(
        &self,
        reg: &Registration,
        proof: &BrowserProof<'_>,
        password: &str,
        send: &Sender<Reply>,
    ) -> Result<Reply, Failure> {
        let (offer, cookie, expires) = {
            let _writer = self.issuer_writer.lock().map_err(|_| Unavailable)?;
            if !reply_open(send) {
                return Err(Unavailable);
            }
            self.with_consent_connection(reg, |connection| {
                connection.restart_original_review(proof)
            })?
            .ok_or(Invalid)?
        };
        let login = BrowserProof {
            state: proof.state,
            token: &cookie,
        };
        let (evidence, observation, issues) =
            self.original_discovery(reg, send, &login, expires, Some(password))?;
        let _writer = self.issuer_writer.lock().map_err(|_| Unavailable)?;
        if !reply_open(send) {
            return Err(Unavailable);
        }
        let issuer = self.issuer();
        self.grants
            .with_current_record(|snapshot, drafts| {
                let connection = reg.connection(self, reg.client(&issuer), &snapshot, drafts);
                let review = connection
                    .review_original(
                        &login,
                        &offer,
                        expires,
                        evidence,
                        observation,
                        Some(password),
                    )
                    .map_err(|_| Unavailable)?
                    .ok_or(Invalid)?;
                page::render(
                    &self.config,
                    &connection.grants,
                    proof.state,
                    review,
                    connection.draft_permissions(),
                    &issues,
                    page::PasswordPrompt::Verified,
                )
            })
            .map_err(|_| Unavailable)?
    }

    pub(super) fn calendar_probe(
        &self,
        reg: &Registration,
        send: &Sender<Reply>,
        inspect: impl FnOnce(&Connection<'_>) -> Result<bool, LedgerUnavailable>,
    ) -> bool {
        if !self.calendar_picker || !reply_open(send) {
            return false;
        }
        let issuer = self.issuer();
        self.grants
            .with_current_record(|snapshot, drafts| {
                inspect(&reg.connection(self, reg.client(&issuer), &snapshot, drafts))
                    .unwrap_or(false)
            })
            .unwrap_or(false)
    }

    pub(super) fn calendar_selection_probe(
        &self,
        reg: &Registration,
        send: &Sender<Reply>,
        inspect: impl FnOnce(
            &Connection<'_>,
        ) -> Result<
            Option<crate::session_ledger::connection::CalendarTarget>,
            LedgerUnavailable,
        >,
    ) -> Option<crate::session_ledger::connection::CalendarTarget> {
        if !self.calendar_picker || !reply_open(send) {
            return None;
        }
        let issuer = self.issuer();
        self.grants
            .with_current_record(|snapshot, drafts| {
                inspect(&reg.connection(self, reg.client(&issuer), &snapshot, drafts))
                    .ok()
                    .flatten()
            })
            .ok()
            .flatten()
    }

    /// Verify the signed-in mailbox before discovery or approval. A rejected
    /// login gets another review, never an automatic credential change.
    fn check_original_login(
        &self,
        reg: &Registration,
        proof: &BrowserProof<'_>,
        decision: &Decision<'_>,
        password: Option<&str>,
        send: &Sender<Reply>,
    ) -> Result<Option<Reply>, Failure> {
        let Decision::Allow {
            choices,
            requests_mark_permission,
            ..
        } = decision
        else {
            return Ok(None);
        };
        if !self.sessions.is_migrated() {
            return Ok(None);
        }
        let issuer = self.issuer();
        let active = self
            .grants
            .with_current_record(|snapshot, drafts| {
                reg.connection(self, reg.client(&issuer), &snapshot, drafts)
                    .consent_probe(proof, choices, *requests_mark_permission, None)
            })
            .map_err(|_| Unavailable)?
            .map_err(|_| Unavailable)?;
        if active.is_none() || self.config.imap.username != self.config.mailbox || !reply_open(send)
        {
            return Err(Invalid);
        }
        match self.provider(password).check_login() {
            Ok(()) => return Ok(None),
            Err(crate::imap::LoginFailure::Unavailable) => {
                return page::login_unavailable().map(Some);
            }
            Err(crate::imap::LoginFailure::Rejected) => {}
        }
        let _writer = self.issuer_writer.lock().map_err(|_| Unavailable)?;
        if !reply_open(send) {
            return Err(Unavailable);
        }
        self.grants
            .with_current_record(|snapshot, drafts| {
                let connection = reg.connection(self, reg.client(&issuer), &snapshot, drafts);
                let retry = connection
                    .retry_original_review(proof)
                    .map_err(|_| Unavailable)?
                    .ok_or(Invalid)?;
                page::render(
                    &self.config,
                    &connection.grants,
                    proof.state,
                    retry,
                    connection.draft_permissions(),
                    &Default::default(),
                    page::PasswordPrompt::Rejected { saved: true },
                )
                .map(Some)
            })
            .map_err(|_| Unavailable)?
    }

    pub(super) fn verify_draft_probe(
        &self,
        password: Option<&str>,
        reg: &Registration,
        send: &Sender<Reply>,
        inspect: impl Fn(&Connection<'_>) -> Result<Option<DraftCandidate>, LedgerUnavailable>,
    ) -> Result<Option<VerifiedDraft>, Failure> {
        if !reply_open(send) || self.config.imap.username != self.config.mailbox {
            return Ok(None);
        }
        let issuer = self.issuer();
        let observe = || {
            self.grants
                .with_current_record(|snapshot, drafts| {
                    if drafts.is_none() || self.config.outbox.is_none() {
                        return Ok(None);
                    }
                    inspect(&reg.connection(self, reg.client(&issuer), &snapshot, drafts))
                })
                .map_err(|_| Unavailable)?
                .map_err(|_| Unavailable)
        };
        let Some(candidate) = observe()? else {
            return Ok(None);
        };
        let deadline = Instant::now() + Duration::from_secs(15);
        let current = || {
            reply_open(send)
                && Instant::now() < deadline
                && observe().is_ok_and(|fresh| fresh.as_ref() == Some(&candidate))
        };
        Ok(self
            .provider(password)
            .verify_draft_folder(
                &candidate.scope,
                candidate.destination.provider_id.as_deref(),
                candidate.access,
                deadline,
                current,
            )
            .ok()
            .map(|_| VerifiedDraft::Exchange(Box::new(candidate))))
    }

    fn verify_draft_review(
        &self,
        password: Option<&str>,
        reg: &Registration,
        send: &Sender<Reply>,
        inspect: impl Fn(&Connection<'_>) -> Result<Vec<DraftReviewProbe>, LedgerUnavailable>,
    ) -> Result<Option<VerifiedDraft>, Failure> {
        if !reply_open(send) || self.config.imap.username != self.config.mailbox {
            return Ok(None);
        }
        let issuer = self.issuer();
        let observe = || {
            self.grants
                .with_current_record(|snapshot, drafts| {
                    if drafts.is_none() || self.config.outbox.is_none() {
                        return Ok(Vec::new());
                    }
                    inspect(&reg.connection(self, reg.client(&issuer), &snapshot, drafts))
                })
                .map_err(|_| Unavailable)?
                .map_err(|_| Unavailable)
        };
        let probes = observe()?;
        let deadline = Instant::now() + Duration::from_secs(15);
        let current = || {
            reply_open(send)
                && Instant::now() < deadline
                && observe().is_ok_and(|fresh| fresh == probes)
        };
        let provider = self.provider(password);
        let mut verified = Vec::new();
        for probe in &probes {
            if !current() {
                return Ok(None);
            }
            let observed = match &probe.active {
                Some(active) => provider
                    .verify_draft_folder(
                        &active.scope,
                        active.destination.provider_id.as_deref(),
                        active.access,
                        deadline,
                        current,
                    )
                    .map(|role| (active.destination.clone(), role)),
                None => provider
                    .inspect_draft_folder(&probe.path, probe.access, deadline, current)
                    .map(|(epoch, provider_id, role)| {
                        (
                            PendingDraft {
                                path: probe.path.clone(),
                                uid_validity: epoch.to_string(),
                                provider_id,
                            },
                            role,
                        )
                    }),
            };
            if let Ok((destination, has_drafts_role)) = observed
                && probe
                    .expected
                    .as_ref()
                    .is_none_or(|expected| expected == &destination)
            {
                verified.push(ReviewedDraft {
                    probe: probe.clone(),
                    destination,
                    has_drafts_role,
                });
            }
        }
        Ok(current().then_some(VerifiedDraft::Review(verified)))
    }

    pub(super) fn verify_mail_probe(
        &self,
        password: Option<&str>,
        reg: &Registration,
        send: &Sender<Reply>,
        inspect: impl Fn(&Connection<'_>, Option<&str>) -> Result<Option<MailProbe>, LedgerUnavailable>,
    ) -> Result<VerifiedMail, Failure> {
        if !reg.can_offer_private_folders || !reply_open(send) {
            return Ok(VerifiedMail::default());
        }
        let issuer = self.issuer();
        let Some(probe) = self
            .grants
            .with_current_record(|snapshot, drafts| {
                inspect(
                    &reg.connection(self, reg.client(&issuer), &snapshot, drafts),
                    None,
                )
            })
            .map_err(|_| Unavailable)?
            .map_err(|_| Unavailable)?
        else {
            return Ok(VerifiedMail::default());
        };
        let deadline = Instant::now() + Duration::from_secs(15);
        let provider = self.provider(password);
        let mut keys = Vec::new();
        for folder in &probe.folders {
            let Some(target) = folder.target() else {
                continue;
            };
            let is_current = || {
                if !reply_open(send) || Instant::now() >= deadline {
                    return false;
                }
                self.grants
                    .with_current_record(|snapshot, drafts| {
                        let connection =
                            reg.connection(self, reg.client(&issuer), &snapshot, drafts);
                        inspect(&connection, Some(&folder.key))
                            .is_ok_and(|fresh| fresh.as_ref() == Some(&probe))
                    })
                    .unwrap_or(false)
            };
            if provider
                .verify_private_folder(target, folder.provider_id.as_deref(), deadline, is_current)
                .is_ok()
            {
                keys.push(folder.key.clone());
            }
        }
        Ok(VerifiedMail { probe, keys })
    }
}

impl Registration {
    pub(super) fn connection<'a>(
        &self,
        endpoint: &'a Endpoint,
        client: BrowserClient<'a>,
        snapshot: &'a InboxSnapshot<'_>,
        drafts: Option<DraftGrant<'a>>,
    ) -> Connection<'a> {
        let mut grants = endpoint
            .sessions
            .account_capabilities(&snapshot.permissions);
        if !endpoint.inbox().scope.has_search_identity() {
            grants = grants.without_search();
        }
        Connection {
            ledger: &endpoint.sessions,
            client,
            revision: snapshot.revision,
            grants,
            can_offer_private_folders: self.can_offer_private_folders,
            draft_exclusions: endpoint.drafts().map(|source| (source.settings, drafts)),
            mail_key: &endpoint.config.mail_key,
            now: endpoint.now,
            combined: endpoint.browser_calendar(),
            existing: endpoint
                .calendar_setup
                .as_ref()
                .and_then(|setup| setup.existing_authority()),
            requires_calendar_review: endpoint.calendar_picker,
            offers_notifications: endpoint.notifications_enabled(),
        }
    }
}
