// SPDX-License-Identifier: AGPL-3.0-only

use super::{Issuer, RevocationRequest, is_refresh, signed_access::Purpose};
use crate::{grant_snapshot::GrantStore, session_ledger::SessionLedger};

/// Return empty 200 for success or unknown credentials, 401 with a Basic
/// challenge for a bad client, 400 for bad input and 503 on storage failure.
#[derive(Debug, PartialEq, Eq)]
pub enum RevocationReply {
    Ok,
    InvalidClient,
    InvalidRequest,
    Unavailable,
}

impl Issuer<'_> {
    /// Use the digest of the configured client secret and trusted stores
    /// for this enrollment. Never retry an uncertain commit here.
    pub fn revoke(
        &self,
        request: RevocationRequest<'_>,
        secret_sha256: &[u8; 32],
        grants: &GrantStore,
        sessions: &SessionLedger,
        now: i64,
    ) -> RevocationReply {
        self.revoke_bound(request, secret_sha256, grants, sessions, now, None)
    }

    pub(crate) fn revoke_bound(
        &self,
        request: RevocationRequest<'_>,
        secret_sha256: &[u8; 32],
        grants: &GrantStore,
        sessions: &SessionLedger,
        now: i64,
        account_key: Option<&[u8; 32]>,
    ) -> RevocationReply {
        if !self.client_matches(request.authorization, secret_sha256) {
            return RevocationReply::InvalidClient;
        }
        let Some(token) = request
            .form(self.client_id)
            .and_then(|mut fields| fields.remove("token"))
            .filter(|token| !token.is_empty())
        else {
            return RevocationReply::InvalidRequest;
        };
        if now <= 0 {
            return RevocationReply::Unavailable;
        }
        let outcome = if sessions.is_server() {
            let Some(key) = account_key else {
                return RevocationReply::Unavailable;
            };
            if is_refresh(&token) {
                sessions.revoke_account_refresh(&token, key)
            } else {
                let Some((subject, access)) = self.verified_claims(&token, now, Purpose::Revoke)
                else {
                    return RevocationReply::Ok;
                };
                let Ok(outcome) = grants.with_current(|snapshot| {
                    sessions.revoke_account_access(&access.id, snapshot.revision, &subject, key)
                }) else {
                    return RevocationReply::Unavailable;
                };
                outcome
            }
        } else if is_refresh(&token) {
            sessions.revoke_refresh(&token)
        } else {
            let Some(access) = self.signed_access(&token, now, Purpose::Revoke) else {
                return RevocationReply::Ok;
            };
            // Take the grant lock before the session lock, as on disclosure.
            let Ok(outcome) = grants
                .with_current(|snapshot| sessions.revoke_access(&access.id, snapshot.revision))
            else {
                return RevocationReply::Unavailable;
            };
            outcome
        };
        match outcome {
            Ok(()) => RevocationReply::Ok,
            Err(_) => RevocationReply::Unavailable,
        }
    }
}
