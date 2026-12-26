// SPDX-License-Identifier: AGPL-3.0-only

//! Redeem one browser code or rotate a refresh family on the issuer listener.

use serde_json::json;
use tokio::sync::mpsc::Sender;

use super::{Endpoint, Failure, Reply, json_bytes, reply_open};
use crate::{
    authorization::{IssuerRequest, SigningKey, canonical_scope, fresh_id, is_refresh},
    http::diagnostics::{Role, TokenAttempt, TokenResponse},
    session_ledger::{
        Rotation, RotationOutcome,
        connection::{ConsentEvidence, Issuance, Redemption},
    },
};

impl Endpoint {
    pub(super) fn issue(
        &self,
        request: IssuerRequest<'_>,
        key: &SigningKey,
        send: &Sender<Reply>,
        attempt: &mut TokenAttempt,
    ) -> Result<TokenResponse, Failure> {
        use Failure::*;
        let issuer = self.issuer();
        let fields = request.form(issuer.client_id).ok_or(Invalid)?;
        let field = |name: &str| fields.get(name).map(|value| value.as_ref());
        let grant_type = field("grant_type");
        let scope = field("scope")
            .map(|value| canonical_scope(value).ok_or(InvalidScope))
            .transpose();
        attempt.parsed(grant_type, scope.as_ref().copied());
        if field("resource").is_some_and(|resource| resource != issuer.resource) {
            return Err(InvalidTarget);
        }
        let requested_scope = scope?;
        let exchange = match grant_type {
            Some("authorization_code") if self.config.browser.is_some() => true,
            Some("refresh_token") => false,
            _ => return Err(UnsupportedGrant),
        };
        let access_id = fresh_id().ok_or(Unavailable)?;
        let account_token;
        let pending = if exchange {
            let registration = self.config.browser.as_ref().ok_or(Unavailable)?;
            if field("redirect_uri") != Some(registration.redirect_uri.as_str()) {
                return Err(InvalidGrant);
            }
            let code = field("code")
                .filter(|v| v.len() == 43 && is_refresh(v))
                .ok_or(InvalidGrant)?;
            let verifier = field("code_verifier")
                .filter(|v| {
                    (43..=128).contains(&v.len())
                        && v.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
                })
                .ok_or(InvalidGrant)?;
            let redemption = Redemption {
                code,
                verifier,
                scope: requested_scope,
                access_id: &access_id,
            };
            account_token = self
                .sessions
                .uses_account_code(code)
                .map_err(|_| Unavailable)?;
            let evidence = if account_token {
                None
            } else {
                let replacement = self.original_password().map_err(|_| Unavailable)?;
                let password = replacement.as_deref();
                let verified = self.verify_mail_probe(
                    password,
                    registration,
                    send,
                    |connection, folder_key| connection.exchange_probe(&redemption, folder_key),
                )?;
                let calendar = self.verify_browser_selection(password, || {
                    self.calendar_selection_probe(registration, send, |connection| {
                        connection.calendar_exchange_target(&redemption)
                    })
                });
                let draft =
                    self.verify_draft_probe(password, registration, send, |connection| {
                        connection.draft_exchange_probe(&redemption)
                    })?;
                Some(ConsentEvidence {
                    mail: verified,
                    draft,
                    calendar,
                })
            };
            Some((registration, redemption, evidence))
        } else {
            let credential = field("refresh_token")
                .filter(|v| is_refresh(v))
                .ok_or(InvalidGrant)?;
            account_token = self
                .sessions
                .uses_account_refresh(credential)
                .map_err(|_| Unavailable)?;
            None
        };
        let role = if account_token {
            Role::Account
        } else {
            Role::Original
        };
        let _writer = self.issuer_writer.lock().map_err(|_| Unavailable)?;
        if !reply_open(send) {
            return Err(Unavailable);
        }
        self.grants
            .with_current_record(|snapshot, drafts| {
                let revision = snapshot.revision;
                let result = if let Some((registration, redemption, evidence)) = pending {
                    let holder = registration.connection(
                        self,
                        registration.client(&issuer),
                        &snapshot,
                        drafts,
                    );
                    match evidence {
                        Some(evidence) => {
                            holder.redeem(redemption, evidence, |scope, start, expiry| {
                                key.access(&issuer, scope, &access_id, start, expiry)
                            })
                        }
                        None => {
                            holder.redeem_account(redemption, |subject, scope, start, expiry| {
                                if self.sessions.is_migrated() && subject == issuer.subject {
                                    return None;
                                }
                                let user = crate::authorization::Issuer { subject, ..issuer };
                                key.access(&user, scope, &access_id, start, expiry)
                            })
                        }
                    }
                    .map_err(|_| Unavailable)
                } else {
                    let credential = field("refresh_token").ok_or(InvalidGrant)?;
                    let nonce = fresh_id().ok_or(Unavailable)?;
                    let rotation = Rotation {
                        client: issuer.client_id,
                        resource: issuer.resource,
                        revision,
                        credential,
                        requested_scope,
                        access_id: &access_id,
                        nonce: &nonce,
                    };
                    let sign = |subject: &str, scope: &'static str, start, expiry, next| {
                        if account_token && self.sessions.is_migrated() && subject == issuer.subject
                        {
                            return None;
                        }
                        let user = crate::authorization::Issuer { subject, ..issuer };
                        let access = key.access(&user, scope, &access_id, start, expiry)?;
                        Some(Issuance {
                            start,
                            expiry,
                            scope,
                            access,
                            refresh: Some(next),
                        })
                    };
                    let outcome = if account_token {
                        self.sessions.rotate_account(
                            rotation,
                            &self.config.mail_key,
                            self.now,
                            sign,
                        )
                    } else {
                        self.sessions.rotate(
                            rotation,
                            &self.config.mail_key,
                            self.now,
                            |scope, start, expiry, next| {
                                sign(issuer.subject, scope, start, expiry, next)
                            },
                        )
                    }
                    .map_err(|_| Unavailable)?;
                    match outcome {
                        RotationOutcome::Rotated(response) => Ok(Some(response)),
                        RotationOutcome::Rejected => Err(InvalidGrant),
                        RotationOutcome::ReplayRejected => {
                            attempt.rejected_replay(role);
                            Err(InvalidGrant)
                        }
                    }
                };
                let Issuance {
                    start,
                    expiry,
                    scope,
                    access,
                    refresh,
                } = result?.ok_or(InvalidGrant)?;
                // A second client can revoke or replay while the writer commits.
                // Recheck membership before handing anything to the response queue.
                let handoff = || {
                    if !reply_open(send) {
                        return Err(Unavailable);
                    }
                    let now = (self.now)().ok_or(Unavailable)?;
                    if !(start..expiry).contains(&now) {
                        return Err(InvalidGrant);
                    }
                    let mut response = json!({
                        "access_token": access,
                        "token_type": "Bearer",
                        "expires_in": expiry - now,
                        "scope": scope,
                    });
                    let renewable = refresh.is_some();
                    if let Some(token) = refresh {
                        response["refresh_token"] = token.into();
                    }
                    send.try_send(json_bytes(response.to_string().into_bytes()))
                        .map_err(|_| Unavailable)?;
                    Ok(TokenResponse::new(role, scope, renewable))
                };
                let time = || (self.now)().unwrap_or(0);
                if account_token {
                    self.sessions.with_account_access(
                        &access_id,
                        snapshot.revision,
                        &self.config.mail_key,
                        time,
                        |_| handoff(),
                    )
                } else {
                    self.sessions
                        .with_active(&access_id, snapshot.revision, time, |_| handoff())
                }
                .map_err(|_| Unavailable)?
                .ok_or(InvalidGrant)?
            })
            .map_err(|_| Unavailable)?
    }
}
