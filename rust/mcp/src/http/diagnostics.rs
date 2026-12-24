// SPDX-License-Identifier: AGPL-3.0-only

//! Live OAuth outcomes for a local operator. The wire vocabulary contains
//! no strings supplied by a client, provider, mailbox or database.

mod watch;
pub use watch::watch_oauth;

use serde::{Deserialize, Serialize};
use std::{
    fs,
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        net::UnixDatagram,
    },
    path::Path,
    sync::mpsc::{self, SyncSender},
    thread,
    time::{Duration, Instant, SystemTime},
};

use super::{Settings, dispatch::Failure, transport::Reply};
use crate::{private_storage::PrivateDirectory, session_ledger::OFFLINE};

const SOCKET_NAME: &str = "oauth-watch.sock";

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Stage {
    Authorize,
    Consent,
    Decision,
    Token,
    Mcp,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Role {
    Unknown,
    Original,
    Account,
}

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Grant {
    #[default]
    Unknown,
    AuthorizationCode,
    RefreshToken,
}

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Scope {
    #[default]
    Unknown,
    Omitted,
    Interactive,
    OfflineAccess,
    Invalid,
}

impl Scope {
    fn approved(scope: &str) -> Self {
        match scope {
            OFFLINE => Self::OfflineAccess,
            crate::authorization::INTERACTIVE => Self::Interactive,
            _ => Self::Invalid,
        }
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum IssuedKind {
    None,
    Interactive,
    InteractiveRenewable,
    OfflineAccess,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Started,
    Shown,
    Approved,
    Denied,
    Issued,
    Rotated,
    ReplayRejected,
    InvalidClient,
    InvalidRequest,
    InvalidGrant,
    InvalidScope,
    InvalidTarget,
    UnsupportedGrantType,
    TemporarilyUnavailable,
    Expired,
}

#[derive(Serialize)]
struct Event {
    utc: u64,
    status: u16,
    #[serde(flatten)]
    fields: Observation,
}

// No identifiers, text or user-controlled numbers cross the local socket.
// Derive time at collection and check combinations before printing anything.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    stage: Stage,
    role: Role,
    grant: Grant,
    scope: Scope,
    issued: IssuedKind,
    outcome: Outcome,
}

impl Observation {
    fn status(&self) -> Option<u16> {
        use Outcome::*;
        let verified = matches!(self.role, Role::Original | Role::Account);
        let no_token =
            matches!(self.grant, Grant::Unknown) && matches!(self.issued, IssuedKind::None);
        let offered = matches!(self.scope, Scope::Interactive | Scope::OfflineAccess);
        match (self.stage, self.outcome) {
            (Stage::Authorize, Started) if no_token && offered && !verified => Some(302),
            (Stage::Consent, Shown) if no_token && offered && verified => Some(200),
            (Stage::Decision, Approved | Denied)
                if no_token && verified && matches!(self.scope, Scope::Unknown) =>
            {
                Some(302)
            }
            (Stage::Token, _) => self.token_status(verified),
            (Stage::Mcp, Expired)
                if no_token && !verified && matches!(self.scope, Scope::Unknown) =>
            {
                Some(401)
            }
            _ => None,
        }
    }

    fn token_status(&self, verified: bool) -> Option<u16> {
        use Outcome::*;
        let refused = !verified && matches!(self.issued, IssuedKind::None);
        match (self.outcome, self.grant, self.issued) {
            (Issued, Grant::AuthorizationCode, IssuedKind::InteractiveRenewable)
            | (Rotated, Grant::RefreshToken, IssuedKind::InteractiveRenewable)
                if verified && matches!(self.scope, Scope::Omitted | Scope::Interactive) =>
            {
                Some(200)
            }
            (
                Issued,
                Grant::AuthorizationCode,
                IssuedKind::Interactive | IssuedKind::OfflineAccess,
            )
            | (Rotated, Grant::RefreshToken, IssuedKind::OfflineAccess)
                if verified
                    && matches!(
                        self.scope,
                        Scope::Omitted | Scope::Interactive | Scope::OfflineAccess
                    ) =>
            {
                Some(200)
            }
            (ReplayRejected, Grant::RefreshToken, IssuedKind::None) if verified => Some(400),
            (InvalidClient, Grant::Unknown, _)
                if refused && matches!(self.scope, Scope::Unknown) =>
            {
                Some(401)
            }
            (TemporarilyUnavailable, _, _) if refused => Some(503),
            (
                InvalidRequest | InvalidGrant | InvalidScope | InvalidTarget | UnsupportedGrantType,
                _,
                _,
            ) if refused => Some(400),
            _ => None,
        }
    }

    fn collected(self) -> Option<Event> {
        let status = self.status()?;
        let utc = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()?
            .as_secs();
        Some(Event {
            utc,
            status,
            fields: self,
        })
    }
}

/// Internal response metadata. Leave the body, headers and redirect opaque.
#[derive(Clone, Copy)]
pub(super) struct BrowserStep {
    stage: Stage,
    scope: Scope,
    role: Role,
    outcome: Outcome,
}

impl BrowserStep {
    pub(super) fn start(scope: &str) -> Self {
        Self {
            stage: Stage::Authorize,
            scope: Scope::approved(scope),
            role: Role::Unknown,
            outcome: Outcome::Started,
        }
    }

    pub(super) fn show(role: Role, scope: &str) -> Self {
        Self {
            stage: Stage::Consent,
            scope: Scope::approved(scope),
            role,
            outcome: Outcome::Shown,
        }
    }

    pub(super) fn decision(role: Role, approved: bool) -> Self {
        let outcome = if approved {
            Outcome::Approved
        } else {
            Outcome::Denied
        };
        Self {
            stage: Stage::Decision,
            role,
            scope: Scope::Unknown,
            outcome,
        }
    }

    pub(super) fn mark(self, mut reply: Reply) -> Reply {
        reply.extensions_mut().insert(self);
        reply
    }
}

#[derive(Default)]
pub(super) struct TokenAttempt {
    grant: Grant,
    scope: Scope,
    replay: Option<Role>,
    response: Option<TokenResponse>,
}

impl TokenAttempt {
    // Called only after client authentication and unambiguous form parsing.
    pub(super) fn parsed(&mut self, grant: Option<&str>, scope: Result<Option<&str>, &Failure>) {
        self.grant = match grant {
            Some("authorization_code") => Grant::AuthorizationCode,
            Some("refresh_token") => Grant::RefreshToken,
            _ => Grant::Unknown,
        };
        self.scope = match scope {
            Ok(None) => Scope::Omitted,
            Ok(Some(value)) => Scope::approved(value),
            Err(_) => Scope::Invalid,
        };
    }

    fn refusal(&self, problem: &Failure) -> Option<(Role, Outcome)> {
        let outcome = match problem {
            Failure::InvalidGrant => {
                if let Some(role) = self.replay {
                    return Some((role, Outcome::ReplayRejected));
                }
                Outcome::InvalidGrant
            }
            Failure::Invalid => Outcome::InvalidRequest,
            Failure::InvalidClient => Outcome::InvalidClient,
            Failure::InvalidTarget => Outcome::InvalidTarget,
            Failure::InvalidScope => Outcome::InvalidScope,
            Failure::UnsupportedGrant => Outcome::UnsupportedGrantType,
            Failure::Unavailable => Outcome::TemporarilyUnavailable,
            Failure::Unauthorized
            | Failure::Expired
            | Failure::Forbidden
            | Failure::NotFound
            | Failure::Method
            | Failure::NotAcceptable
            | Failure::Unsupported
            | Failure::TooLarge => return None,
        };
        Some((Role::Unknown, outcome))
    }

    pub(super) fn issued(&mut self, response: TokenResponse) {
        self.response = Some(response);
    }

    pub(super) fn rejected_replay(&mut self, role: Role) {
        self.replay = Some(role);
    }
}

#[derive(Clone, Copy)]
pub(super) struct TokenResponse {
    role: Role,
    issued: IssuedKind,
}

impl TokenResponse {
    pub(super) fn new(role: Role, scope: &str, renewable: bool) -> Self {
        use crate::authorization::INTERACTIVE;
        let issued = match (scope, renewable) {
            (INTERACTIVE, true) => IssuedKind::InteractiveRenewable,
            (OFFLINE, true) => IssuedKind::OfflineAccess,
            (INTERACTIVE | OFFLINE, false) => IssuedKind::Interactive,
            _ => IssuedKind::None,
        };
        Self { role, issued }
    }
}

// A rendezvous channel gives the reporter no backlog. Busy or unavailable
// collectors cannot hold an HTTP worker or a session lock.
pub(super) struct Observer(Option<SyncSender<(Instant, Observation)>>);

impl Observer {
    pub(super) fn start(config: &Settings) -> Self {
        let directory = config.session_dir.clone();
        let uid = config.uid;
        let (sender, receiver) = mpsc::sync_channel(0);
        let worker = thread::Builder::new()
            .name("oauth-observer".into())
            .spawn(move || {
                while let Ok((start, fields)) = receiver.recv() {
                    deliver(&directory, uid, start, fields);
                }
            });
        Self(worker.ok().map(|_| sender))
    }

    fn offer(&self, status: u16, fields: Observation) {
        if let Some(sender) = &self.0
            && fields.status() == Some(status)
        {
            let _ = sender.try_send((Instant::now(), fields));
        }
    }

    pub(super) fn browser(&self, step: BrowserStep, status: u16) {
        self.offer(
            status,
            Observation {
                stage: step.stage,
                role: step.role,
                grant: Grant::Unknown,
                scope: step.scope,
                issued: IssuedKind::None,
                outcome: step.outcome,
            },
        );
    }

    pub(super) fn expired(&self) {
        self.offer(
            401,
            Observation {
                stage: Stage::Mcp,
                role: Role::Unknown,
                grant: Grant::Unknown,
                scope: Scope::Unknown,
                issued: IssuedKind::None,
                outcome: Outcome::Expired,
            },
        );
    }

    pub(super) fn token(&self, request: TokenAttempt, failure: Option<&Failure>) {
        let (role, status, issued, outcome) = match failure {
            None => {
                let Some(response) = request.response else {
                    return;
                };
                let outcome = match request.grant {
                    Grant::RefreshToken => Outcome::Rotated,
                    Grant::AuthorizationCode => Outcome::Issued,
                    Grant::Unknown => return,
                };
                (response.role, 200, response.issued, outcome)
            }
            Some(problem) => {
                let Some((role, outcome)) = request.refusal(problem) else {
                    return;
                };
                (role, problem.wire().0.as_u16(), IssuedKind::None, outcome)
            }
        };
        self.offer(
            status,
            Observation {
                stage: Stage::Token,
                role,
                grant: request.grant,
                scope: request.scope,
                issued,
                outcome,
            },
        );
    }
}

// Only the observer thread touches the filesystem or the datagram socket.
// Discard observations delayed for a second or longer before the send.
fn deliver(directory: &Path, uid: u32, start: Instant, fields: Observation) {
    let path = directory.join(SOCKET_NAME);
    let Ok(info) = fs::symlink_metadata(&path) else {
        return;
    };
    if !info.file_type().is_socket()
        || info.uid() != uid
        || info.nlink() != 1
        || info.mode() & 0o7777 != 0o600
        || PrivateDirectory::open(directory, uid).is_err()
    {
        return;
    }
    let Ok(bytes) = serde_json::to_vec(&fields) else {
        return;
    };
    let Ok(sender) = UnixDatagram::unbound() else {
        return;
    };
    if sender.set_nonblocking(true).is_ok() && start.elapsed() < Duration::from_secs(1) {
        let _ = sender.send_to(&bytes, path);
    }
}
