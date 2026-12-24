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
    time::SystemTime,
};

use super::{Endpoint, dispatch::Failure, transport::Reply};
use crate::{private_storage::PrivateDirectory, session_ledger::OFFLINE};

const SOCKET_NAME: &str = "oauth-watch.sock";

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Stage {
    Authorize,
    Consent,
    Decision,
    Token,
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
enum Issued {
    None,
    Interactive,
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
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Event {
    utc: u64,
    stage: Stage,
    status: u16,
    role: Role,
    grant: Grant,
    scope: Scope,
    issued: Issued,
    outcome: Outcome,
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
            | Failure::Forbidden
            | Failure::NotFound
            | Failure::Method
            | Failure::NotAcceptable
            | Failure::Unsupported
            | Failure::TooLarge => return None,
        };
        Some((Role::Unknown, outcome))
    }

    pub(super) fn rejected_replay(&mut self, role: Role) {
        self.replay = Some(role);
    }
}

#[derive(Clone, Copy)]
pub(super) struct TokenResponse {
    pub(super) role: Role,
    pub(super) renewable: bool,
}

impl Endpoint {
    pub(super) fn observe_browser(&self, step: BrowserStep, status: u16) {
        self.report(|utc| Event {
            utc,
            stage: step.stage,
            status,
            role: step.role,
            grant: Grant::Unknown,
            scope: step.scope,
            issued: Issued::None,
            outcome: step.outcome,
        });
    }

    pub(super) fn observe_token(
        &self,
        request: TokenAttempt,
        result: Result<TokenResponse, &Failure>,
    ) {
        let (role, status, issued, outcome) = match result {
            Ok(response) => {
                let issued = if response.renewable {
                    Issued::OfflineAccess
                } else {
                    Issued::Interactive
                };
                let outcome = match request.grant {
                    Grant::RefreshToken => Outcome::Rotated,
                    Grant::AuthorizationCode => Outcome::Issued,
                    Grant::Unknown => return,
                };
                (response.role, 200, issued, outcome)
            }
            Err(problem) => {
                let Some((role, outcome)) = request.refusal(problem) else {
                    return;
                };
                (role, problem.wire().0.as_u16(), Issued::None, outcome)
            }
        };
        self.report(|utc| Event {
            utc,
            stage: Stage::Token,
            status,
            role,
            grant: request.grant,
            scope: request.scope,
            issued,
            outcome,
        });
    }

    // Only a live observer has a socket. There is no disk queue or retry.
    // This runs on a blocking worker, outside the issuer and ledger locks.
    fn report(&self, event: impl FnOnce(u64) -> Event) {
        let directory = &self.config.session_dir;
        let path = directory.join(SOCKET_NAME);
        let Ok(info) = fs::symlink_metadata(&path) else {
            return;
        };
        if !info.file_type().is_socket()
            || info.uid() != self.config.uid
            || info.nlink() != 1
            || info.mode() & 0o7777 != 0o600
            || PrivateDirectory::open(directory, self.config.uid).is_err()
        {
            return;
        }
        let Ok(now) = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH) else {
            return;
        };
        let Ok(bytes) = serde_json::to_vec(&event(now.as_secs())) else {
            return;
        };
        let Ok(sender) = UnixDatagram::unbound() else {
            return;
        };
        if sender.set_nonblocking(true).is_ok() {
            let _ = sender.send_to(&bytes, path);
        }
    }
}
