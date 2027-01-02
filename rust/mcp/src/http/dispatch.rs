// SPDX-License-Identifier: AGPL-3.0-only

mod browser;
#[cfg(feature = "approval-rehearsal")]
pub(super) use browser::owner_passkeys::rehearsal;
pub use browser::send_review;
mod events;
mod notification_access;
pub(super) use events::Trial;
mod token;
pub(super) use browser::{
    Registration,
    owner_passkeys::{OwnerPasskeys, PasskeySettings},
};

use http_body_util::Full;
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode as Status,
    body::{Bytes, Incoming},
    header::{self, HeaderName, HeaderValue},
};
use serde_json::json;
use tokio::sync::mpsc::Sender;

use super::{
    Endpoint, Site,
    diagnostics::TokenAttempt,
    passkey_enrollment::PASSKEY_PATH,
    transport::{Reply, collect},
};
use crate::{
    authorization::{AccessValidity, IssuerRequest, RevocationReply},
    discovery::{DiscoveryReply, NotificationTools, client_capabilities, discover},
    outbox::approval::chat,
    request_budget,
    stored_session::{StoredSearch, is_task_mutation, is_task_tool},
    universal_search::handle_search,
};

pub(super) enum Failure {
    Invalid,
    InvalidClient,
    InvalidTarget,
    InvalidGrant,
    InvalidScope,
    UnsupportedGrant,
    Unauthorized,
    Expired,
    Forbidden,
    NotFound,
    Method,
    NotAcceptable,
    Unsupported,
    TooLarge,
    Unavailable,
}

fn reply_open(send: &Sender<Reply>) -> bool {
    !send.is_closed() && request_budget::is_active()
}

// Inspect only the server-generated result envelope. Ignore all content,
// including any fields in mailbox data that resemble protocol errors.
fn successful_tool_result(bytes: &[u8]) -> bool {
    #[derive(serde::Deserialize)]
    struct Response {
        result: ToolResult,
    }
    #[derive(serde::Deserialize)]
    struct ToolResult {
        content: Vec<serde::de::IgnoredAny>,
        #[serde(default, rename = "isError")]
        is_error: bool,
    }
    serde_json::from_slice::<Response>(bytes)
        .is_ok_and(|response| !response.result.is_error && !response.result.content.is_empty())
}

fn json_bytes(bytes: impl Into<Bytes>) -> Reply {
    let mut reply = Response::new(Full::new(bytes.into()));
    reply.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    reply
}

fn single(headers: &HeaderMap, field: HeaderName) -> Result<Option<&str>, Failure> {
    let mut values = headers.get_all(field).iter();
    let first = values.next();
    if values.next().is_some() {
        return Err(Failure::Invalid);
    }
    first
        .map(|value| value.to_str().map_err(|_| Failure::Invalid))
        .transpose()
}

fn accepts_mcp(headers: &HeaderMap) -> bool {
    let mut json = false;
    let mut stream = false;
    for field in headers.get_all(header::ACCEPT) {
        let Ok(value) = field.to_str() else {
            return false;
        };
        for item in value.split(',') {
            let Ok(media) = item.trim().parse::<mime::Mime>() else {
                return false;
            };
            if media
                .get_param("q")
                .is_some_and(|q| !matches!(q.as_str().parse::<f32>(), Ok(v) if v > 0.0 && v <= 1.0))
            {
                continue;
            }
            match media.essence_str() {
                "application/json" => json = true,
                "text/event-stream" => stream = true,
                _ => {}
            }
        }
    }
    json && stream
}

fn validate_media(headers: &HeaderMap) -> Result<Option<&str>, Failure> {
    if !accepts_mcp(headers) {
        return Err(Failure::NotAcceptable);
    }
    let media = single(headers, header::CONTENT_TYPE)?
        .and_then(|value| value.parse::<mime::Mime>().ok())
        .ok_or(Failure::Unsupported)?;
    if media.essence_str() != "application/json"
        || media
            .get_param(mime::CHARSET)
            .is_some_and(|charset| charset != mime::UTF_8)
    {
        return Err(Failure::Unsupported);
    }
    single(headers, HeaderName::from_static("mcp-protocol-version"))
}

impl Failure {
    pub(super) fn wire(&self) -> (Status, &'static str) {
        use Failure::*;
        match self {
            Invalid => (Status::BAD_REQUEST, "invalid_request"),
            InvalidClient => (Status::UNAUTHORIZED, "invalid_client"),
            InvalidTarget => (Status::BAD_REQUEST, "invalid_target"),
            InvalidGrant => (Status::BAD_REQUEST, "invalid_grant"),
            InvalidScope => (Status::BAD_REQUEST, "invalid_scope"),
            UnsupportedGrant => (Status::BAD_REQUEST, "unsupported_grant_type"),
            Unauthorized | Expired => (Status::UNAUTHORIZED, "unauthorized"),
            Forbidden => (Status::FORBIDDEN, "forbidden"),
            NotFound => (Status::NOT_FOUND, "not_found"),
            Method => (Status::METHOD_NOT_ALLOWED, "method_not_allowed"),
            NotAcceptable => (Status::NOT_ACCEPTABLE, "invalid_request"),
            Unsupported => (Status::UNSUPPORTED_MEDIA_TYPE, "invalid_request"),
            TooLarge => (Status::PAYLOAD_TOO_LARGE, "invalid_request"),
            Unavailable => (Status::SERVICE_UNAVAILABLE, "temporarily_unavailable"),
        }
    }
}

impl Endpoint {
    pub(super) fn failure(&self, problem: Failure) -> Reply {
        use Failure::*;
        let (status, code) = problem.wire();
        let mut reply = json_bytes(json!({"error":code}).to_string().into_bytes());
        *reply.status_mut() = status;
        match problem {
            Unauthorized => reply
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, self.challenge.clone()),
            Expired => reply
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, self.expired_challenge.clone()),
            InvalidClient => reply.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"Ponsonby\""),
            ),
            Method => reply
                .headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("POST")),
            Invalid | InvalidTarget | InvalidGrant | InvalidScope | UnsupportedGrant
            | Forbidden | NotFound | NotAcceptable | Unsupported | TooLarge | Unavailable => None,
        };
        reply
    }

    pub(super) fn dispatch(
        self: &std::sync::Arc<Self>,
        site: Site,
        request: Request<Incoming>,
        send: &Sender<Reply>,
        token: &mut TokenAttempt,
    ) -> Result<(), Failure> {
        self.sessions
            .verify_installation()
            .map_err(|_| Failure::Unavailable)?;
        let (parts, body) = request.into_parts();
        let uri = parts.uri;
        if uri.authority().is_some() {
            return Err(Failure::NotFound);
        }
        let reply = match (site, uri.path(), &parts.method) {
            (
                Site::Issuer,
                "/authorize" | "/callback" | "/.well-known/oauth-authorization-server" | "/.well-known/webauthn" | PASSKEY_PATH,
                _,
            ) if uri.path() != PASSKEY_PATH || self.owner_passkeys.is_some() => {
                let registration = self.config.browser.as_ref().ok_or(Failure::NotFound)?;
                return self.browser_request(
                    registration,
                    &parts.method,
                    &uri,
                    &parts.headers,
                    body,
                    send,
                );
            }
            #[cfg(feature = "approval-rehearsal")]
            (Site::Issuer, "/send-review", _) if uri.query().is_none() => {
                return self.review_request(parts.method, parts.headers, body, send);
            }
            (Site::Issuer, "/token", &Method::POST) => {
                let key = self.config.signing_key_pem.as_ref().ok_or(Failure::NotFound)?;
                if uri.query().is_some() {
                    return Err(Failure::Invalid);
                }
                let response = self.issuer_request(&parts.headers, body, |request| {
                    if !reply_open(send) {
                        return Err(Failure::Unavailable);
                    }
                    self.issue(request, key, send, token)
                })?;
                token.issued(response);
                return Ok(());
            }
            (Site::Issuer, "/revoke", &Method::POST) => {
                if uri.query().is_some() {
                    return Err(Failure::Invalid);
                }
                return self.issuer_request(&parts.headers, body, |request| self.revoke(request, send));
            }
            _ if uri.query().is_some() => return Err(Failure::NotFound),
            (Site::Resource, "/healthz", &Method::GET) => {
                json_bytes(br#"{"status":"ok"}"#.to_vec())
            }
            (
                Site::Resource,
                "/.well-known/oauth-protected-resource"
                | "/.well-known/oauth-protected-resource/mcp",
                &Method::GET,
            ) => json_bytes(
                json!({"resource":self.config.resource,
                    "authorization_servers":[self.config.issuer],
                    "scopes_supported":self.config.requested_scope().split_ascii_whitespace().collect::<Vec<_>>(),
                    "bearer_methods_supported":["header"]})
                .to_string()
                .into_bytes(),
            ),
            (Site::Resource, "/mcp", method) => {
                if parts.headers.contains_key(header::ORIGIN) {
                    return Err(Failure::Forbidden);
                }
                if method != Method::POST {
                    return Err(Failure::Method);
                }
                return self.mcp(&parts.headers, body, send);
            }
            _ => return Err(Failure::NotFound),
        };
        send.try_send(reply).map_err(|_| Failure::Unavailable)
    }

    fn issuer_request<T>(
        &self,
        headers: &HeaderMap,
        body: Incoming,
        handle: impl FnOnce(IssuerRequest<'_>) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        let client = single(headers, header::AUTHORIZATION)
            .ok()
            .flatten()
            .ok_or(Failure::InvalidClient)?;
        let issuer = self.issuer();
        let key = &self.config.secret_sha256;
        if !issuer.client_matches(&[client], key) {
            return Err(Failure::InvalidClient);
        }
        if headers.contains_key(header::CONTENT_ENCODING) {
            return Err(Failure::Invalid);
        }
        let content_type = single(headers, header::CONTENT_TYPE)?.ok_or(Failure::Invalid)?;
        let bytes = collect(body).map_err(|_| Failure::Invalid)?.into_bytes();
        let request = IssuerRequest {
            authorization: &[client],
            content_type,
            body: &bytes,
        };
        handle(request)
    }

    fn revoke(&self, request: IssuerRequest<'_>, send: &Sender<Reply>) -> Result<(), Failure> {
        let issuer = self.issuer();
        let key = &self.config.secret_sha256;
        // Queue local writers before they each take a checked rollback read lock.
        let _writer = self
            .issuer_writer
            .lock()
            .map_err(|_| Failure::Unavailable)?;
        // Finish an accepted revocation even when only the receiver has closed.
        let now = (self.now)().ok_or(Failure::Unavailable)?;
        match issuer.revoke_bound(
            request,
            key,
            &self.grants,
            &self.sessions,
            now,
            Some(&self.config.mail_key),
        ) {
            RevocationReply::Ok => send
                .try_send(Response::new(Full::default()))
                .map_err(|_| Failure::Unavailable),
            RevocationReply::InvalidRequest => Err(Failure::Invalid),
            RevocationReply::InvalidClient => Err(Failure::InvalidClient),
            RevocationReply::Unavailable => Err(Failure::Unavailable),
        }
    }

    fn mcp(
        self: &std::sync::Arc<Self>,
        headers: &HeaderMap,
        body: Incoming,
        send: &Sender<Reply>,
    ) -> Result<(), Failure> {
        let token = single(headers, header::AUTHORIZATION)
            .ok()
            .flatten()
            .ok_or(Failure::Unauthorized)?;
        let now = || {
            if !request_budget::may_check_authority() {
                None
            } else {
                (self.now)()
            }
        };
        let mut inbox = self.inbox();
        let instant = now().ok_or(Failure::Unauthorized)?;
        use crate::stored_session::Principal;
        let issuer = self.issuer();
        let (subject, validity) = issuer
            .verify_account(&[token], instant)
            .ok_or(Failure::Unauthorized)?;
        let principal = issuer
            .principal(&self.sessions, &subject)
            .ok_or(Failure::Unauthorized)?;
        let access = match validity {
            AccessValidity::Current(access) => access,
            AccessValidity::Expired => return Err(Failure::Expired),
        };
        let account = if principal == Principal::Account {
            Some(
                self.grants
                    .with_current(|snapshot| {
                        self.sessions.account_for_access(
                            &access.id,
                            snapshot.revision,
                            &self.config.mail_key,
                            || now().unwrap_or(0),
                        )
                    })
                    .map_err(|_| Failure::Unavailable)?
                    .map_err(|_| Failure::Unavailable)?
                    .filter(|a| {
                        a.subject == subject && !self.sessions.uses_original_consent(&a.mailbox)
                    })
                    .ok_or(Failure::Unauthorized)?,
            )
        } else {
            None
        };
        let replacement = if account.is_none() {
            self.sessions
                .original_credential(&self.config.mail_key)
                .map_err(|_| Failure::Unavailable)?
        } else {
            None
        };
        let password = replacement
            .as_ref()
            .map(|credential| credential.password.as_str());
        let reference_id = replacement
            .as_ref()
            .map(|credential| credential.reference_id.as_str());
        let mut provider = self.provider(password);
        if let Some(account) = &account {
            // Use a single authenticated record for both the IMAP login and
            // the associated data on every opaque message and cursor.
            inbox.scope.owner_id = &account.subject;
            inbox.scope.mailbox_id = &account.subject;
            provider.username = &account.mailbox;
            provider.password = &account.password;
        }
        let drafts = self.drafts();
        let session = inbox
            .bind_for(access.claims(), &now, principal, drafts.as_ref())
            .ok_or(Failure::Unauthorized)?
            .with_mail_reference_id(reference_id);
        if headers.contains_key(header::CONTENT_ENCODING) {
            return Err(Failure::Invalid);
        }
        let version = validate_media(headers)?;
        let body = collect(body)?;
        let route: serde_json::Value =
            serde_json::from_slice(&body.0).map_err(|_| Failure::Invalid)?;
        // The low-level tool handler accepts transport extensions. The
        // direct HTTP profile checks the closed envelope before dispatch.
        let tool_call = route["method"] == "tools/call";
        let enqueued = std::cell::Cell::new(None::<(i64, Bytes)>);
        let take_success = || {
            let (at, bytes) = enqueued.take()?;
            successful_tool_result(&bytes).then_some(at)
        };
        let session = if tool_call {
            session.track_tool_calls(&self.issuer_writer, &take_success)
        } else {
            session
        };
        // Lookups can return unavailable or uncertain outcomes
        // without isError. They report success explicitly at release.
        let sent = std::cell::Cell::new(false);
        let deliver = |bytes: Vec<u8>, eligible: bool| {
            if reply_open(send) {
                let bytes = Bytes::from(bytes);
                let at = now();
                if send.try_send(json_bytes(bytes.clone())).is_ok() && eligible {
                    sent.set(true);
                    enqueued.set(at.map(|at| (at, bytes)));
                }
            }
        };
        let method = route["method"].as_str();
        let tool = route["params"]["name"].as_str();
        if tool_call && tool == Some(chat::DECISION_TOOL) {
            return Err(Failure::Invalid);
        }
        #[cfg(not(feature = "approval-rehearsal"))]
        if tool_call && tool == Some(chat::REQUEST_TOOL) {
            return Err(Failure::Invalid);
        }
        let checking_client = tool_call && tool == Some(client_capabilities::TOOL);
        let resources = method.is_some_and(|name| name.starts_with("resources/"));
        #[cfg(feature = "approval-rehearsal")]
        let review_access = account
            .as_ref()
            .and_then(|account| self.send_request_access(account));
        let search = StoredSearch {
            session: &session,
            imap: &provider,
            calendar: None,
            drafts: drafts.as_ref(),
        };
        #[cfg(feature = "approval-rehearsal")]
        if tool_call && tool == Some(chat::REQUEST_TOOL) {
            return review_access.ok_or(Failure::Invalid)?.request(
                &search,
                &route,
                &body.0,
                version,
                access.claims(),
                |bytes| deliver(bytes, true),
            );
        }
        if checking_client || resources {
            #[cfg(feature = "approval-rehearsal")]
            if resources
                && let Some(result) = review_access.as_ref().and_then(|review| {
                    review.with_resource(&search, |site| {
                        let bytes = client_capabilities::response(
                            &route,
                            &body.0,
                            version,
                            &self.config.issuer,
                            &self.config.resource,
                            self.config.approved_widget().is_some(),
                            Some(site),
                        )
                        .ok_or(Failure::Invalid)?;
                        deliver(bytes, false);
                        Ok(())
                    })
                })
            {
                return result;
            }
            let bytes = client_capabilities::response(
                &route,
                &body.0,
                version,
                &self.config.issuer,
                &self.config.resource,
                self.config.approved_widget().is_some(),
                #[cfg(feature = "approval-rehearsal")]
                None,
            )
            .ok_or(Failure::Invalid)?;
            return session
                .with_current_access(|| deliver(bytes, checking_client))
                .ok_or(Failure::Unauthorized);
        }
        let target;
        let account_calendar;
        let calendar = match &account {
            Some(account) => {
                account_calendar = self.account_calendar_setup.as_ref().and_then(|setup| {
                    setup.access(
                        &self.config.reference_key,
                        &account.mailbox,
                        &account.password,
                        &account.permissions.calendar,
                    )
                });
                account_calendar.as_ref().map(|access| access.source())
            }
            None => {
                target = session.existing_calendar_target();
                match &target {
                    Some((enrollment, collection)) => {
                        self.calendar_setup.as_ref().and_then(|setup| {
                            setup.existing_source(&self.config, password, enrollment, collection)
                        })
                    }
                    None => self.calendar(password),
                }
            }
        };
        let search = StoredSearch { calendar, ..search };
        if route["method"]
            .as_str()
            .is_some_and(|s| s.starts_with("events/"))
        {
            let owner = events::Owner::new(access.claims(), principal, &subject, &session);
            return self.events(&search, owner, route, version, send);
        }
        if tool_call {
            if !crate::protocol::valid_envelope(&route) {
                return Err(Failure::Invalid);
            }
            let enqueue = |bytes| deliver(bytes, true);
            let params = &route["params"];
            let name = params["name"].as_str();
            if name.is_some_and(|name| !crate::session_ledger::tool_review::registered(name)) {
                return Err(Failure::Invalid);
            }
            let _writing = name
                .filter(|n| {
                    is_task_mutation(n)
                        || matches!(*n, "save_calendar_event" | "delete_calendar_event")
                })
                .and_then(|_| self.begin_notification_write(&search, params));
            let record = |edit: crate::stored_session::notifications::ConfirmedEdit<'_>| {
                if sent.get() {
                    self.acknowledge_own_change(&search, params, edit);
                }
            };
            match name {
                Some("get_notification_status") => self
                    .notification_status(&search, &route, version, deliver)
                    .ok_or(Failure::Invalid),
                Some("get_notification_origin") => self
                    .notification_origin(&search, &route, version, deliver)
                    .ok_or(Failure::Invalid),
                Some(
                    name @ ("check_calendar_availability"
                    | "list_calendar_events"
                    | "search_calendar_events"
                    | "get_calendar_event"),
                ) => tokio::runtime::Handle::current()
                    .block_on(search.read_calendar(name, version, &route, deliver))
                    .ok_or(Failure::Invalid),
                Some(name) if is_task_mutation(name) => tokio::runtime::Handle::current()
                    .block_on(request_budget::track_mutation(
                        search.change_task(name, version, &route, enqueue, &record),
                    ))
                    .ok_or(Failure::Invalid),
                Some(name) if is_task_tool(name) => search
                    .read_tasks(name, version, &route, deliver)
                    .ok_or(Failure::Invalid),
                Some(name @ ("save_calendar_event" | "delete_calendar_event")) => {
                    tokio::runtime::Handle::current()
                        .block_on(request_budget::track_mutation(
                            search.change_calendar(name, version, &route, deliver, &record),
                        ))
                        .ok_or(Failure::Invalid)
                }
                Some("search") => {
                    let now_ms = now()
                        .and_then(|s| s.checked_mul(1000))
                        .ok_or(Failure::Unauthorized)?;
                    // Dispatch already runs on a bounded blocking worker.
                    tokio::runtime::Handle::current()
                        .block_on(handle_search(
                            body,
                            version,
                            &search,
                            &self.config.reference_key,
                            now_ms,
                            enqueue,
                        ))
                        .map_err(|_| Failure::Invalid)
                }
                Some("get_draft" | "save_draft") => search
                    .draft_tool(version, &route, deliver)
                    .ok_or(Failure::Invalid),
                Some("set_read_state") => session
                    .set_read_state(&provider, version, &route, enqueue)
                    .ok_or(Failure::Invalid),
                Some("list_messages") => crate::list_messages::handle_list_messages(
                    body,
                    version,
                    &search.listing(
                        route["params"]["arguments"]["folder"]
                            .as_str()
                            .unwrap_or("INBOX"),
                    ),
                    &self.config.reference_key,
                    enqueue,
                )
                .map_err(|_| Failure::Invalid),
                Some("search_messages") => crate::search_messages::handle_folder_search_messages(
                    body,
                    version,
                    &search,
                    &self.config.reference_key,
                    enqueue,
                )
                .map_err(|_| Failure::Invalid),
                _ => crate::get_message::handle_get_message(body, version, &search, enqueue)
                    .map_err(|_| Failure::Invalid),
            }
        } else {
            #[cfg(feature = "approval-rehearsal")]
            let inventory = &rehearsal::request::Inventory {
                search: &search,
                approval: review_access.as_ref().filter(|_| {
                    method == Some("tools/list") && client_capabilities::valid_tool_list(&body.0)
                }),
            };
            #[cfg(not(feature = "approval-rehearsal"))]
            let inventory = &search;
            discover(
                body,
                version,
                inventory,
                route["method"] == "initialize"
                    && (self.trial.available() || self.offers_notifications(&search)),
                if route["method"] == "tools/list" {
                    self.notification_tools()
                } else {
                    NotificationTools::Disabled
                },
                |result| {
                    let reply = match result {
                        DiscoveryReply::Json(bytes) => json_bytes(bytes),
                        DiscoveryReply::Accepted => {
                            let mut reply = Response::new(Full::default());
                            *reply.status_mut() = Status::ACCEPTED;
                            reply
                        }
                        DiscoveryReply::Unauthorized => self.failure(Failure::Unauthorized),
                    };
                    if reply_open(send) {
                        let _ = send.try_send(reply);
                    }
                },
            )
            .map_err(|_| Failure::Invalid)
        }
    }
}
