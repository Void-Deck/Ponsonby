// SPDX-License-Identifier: AGPL-3.0-only

//! One verified Mailcow login per browser review. The browser cannot choose
//! an address or a server. Only the proof can select the pending account.

use super::{
    BrowserProof, ConsentPost, Endpoint,
    Failure::{self, *},
    Registration, Reply, Sender, matching_cookie, redirect, reply_open, set_cookie,
};
use crate::{
    authorization::{browser::is_canonical_32_byte_base64url, form_fields},
    session_ledger::accounts::AccountApproval,
};

impl Endpoint {
    /// The two forms share state and denial fields. Select the handler
    /// from the server's pending proof, never from submitted permissions.
    pub(super) fn uses_account_review(
        &self,
        reg: &Registration,
        post: &ConsentPost<'_>,
    ) -> Result<bool, Failure> {
        if !self.sessions.is_migrated() {
            return Ok(self.sessions.is_server());
        }
        let [media_type] = post.content_types else {
            return Err(Invalid);
        };
        if post.origins != [self.config.issuer.as_str()] {
            return Err(Invalid);
        }
        let fields = form_fields(media_type, post.body).ok_or(Invalid)?;
        let state = fields
            .get("state")
            .filter(|s| is_canonical_32_byte_base64url(s))
            .ok_or(Invalid)?;
        let proof = BrowserProof {
            state,
            token: matching_cookie(state, post.cookies).ok_or(Invalid)?,
        };
        if !proof.accepts_csrf(fields.get("csrf").ok_or(Invalid)?) {
            return Err(Invalid);
        }
        let issuer = self.issuer();
        self.grants
            .with_current_record(|snapshot, drafts| {
                reg.connection(self, reg.client(&issuer), &snapshot, drafts)
                    .is_account_review(&proof)
                    .map_err(|_| Unavailable)
            })
            .map_err(|_| Unavailable)?
    }

    pub(super) fn account_consent(
        &self,
        reg: &Registration,
        post: ConsentPost<'_>,
        send: &Sender<Reply>,
    ) -> Result<Reply, Failure> {
        let [media_type] = post.content_types else {
            return Err(Invalid);
        };
        if post.origins != [self.config.issuer.as_str()] {
            return Err(Invalid);
        }
        let mut fields = form_fields(media_type, post.body).ok_or(Invalid)?;
        let state = fields
            .remove("state")
            .filter(|s| is_canonical_32_byte_base64url(s))
            .ok_or(Invalid)?;
        let proof = BrowserProof {
            state: &state,
            token: matching_cookie(&state, post.cookies).ok_or(Invalid)?,
        };
        if !proof.accepts_csrf(&fields.remove("csrf").ok_or(Invalid)?) {
            return Err(Invalid);
        }
        let decision = fields.remove("decision").ok_or(Invalid)?;
        let password = fields.remove("password").filter(|s| !s.is_empty());
        let mut checked = |name: &str| match fields.remove(name).as_deref() {
            Some("on") => Ok(true),
            None => Ok(false),
            _ => Err(Invalid),
        };
        let list = checked("listing")?;
        let body = checked("body")?;
        if !fields.is_empty() {
            return Err(Invalid);
        }

        let issuer = self.issuer();
        let review;
        let approval = match decision.as_ref() {
            "deny" => None,
            "allow" => {
                if !list && !body {
                    return super::page::account_error("Choose at least one inbox permission.");
                }
                if password
                    .as_deref()
                    .is_some_and(|p| p.len() > 1024 || p.chars().any(char::is_control))
                {
                    return Err(Invalid);
                }
                review = self
                    .grants
                    .with_current_record(|snapshot, drafts| {
                        let connection =
                            reg.connection(self, reg.client(&issuer), &snapshot, drafts);
                        if (list && !connection.grants.can_list())
                            || (body && !connection.grants.can_open_body())
                        {
                            return Err(Invalid);
                        }
                        connection
                            .inspect_account_review(&proof)
                            .map_err(|_| Unavailable)?
                            .ok_or(Invalid)
                    })
                    .map_err(|_| Unavailable)??;
                // Do not hold the grant or session lock across network I/O.
                // The commit checks the exact review and credential again.
                if !reply_open(send) {
                    return Err(Unavailable);
                }
                let mut imap = self.provider();
                imap.username = &review.mailbox;
                imap.password = password
                    .as_deref()
                    .or(review.password.as_deref())
                    .ok_or(Invalid)?;
                if imap.check_login().is_err() {
                    return super::page::account_error(
                        "Ponsonby couldn’t verify the IMAP login. Check the app password for the mailbox shown and try again.",
                    );
                }
                Some((
                    &review,
                    AccountApproval {
                        password: password.as_deref(),
                        list,
                        body,
                    },
                ))
            }
            _ => return Err(Invalid),
        };
        let _writer = self.issuer_writer.lock().map_err(|_| Unavailable)?;
        if approval.is_some() && !reply_open(send) {
            return Err(Unavailable);
        }
        let result = self
            .grants
            .with_current_record(|snapshot, drafts| {
                reg.connection(self, reg.client(&issuer), &snapshot, drafts)
                    .decide_account(&proof, approval)
            })
            .map_err(|_| Unavailable)?
            .map_err(|_| Unavailable)?
            .ok_or(Invalid)?;
        let (field, value) = result
            .code
            .as_deref()
            .map_or(("error", "access_denied"), |code| ("code", code));
        let url = reg
            .client(&issuer)
            .response(field, value, result.state.as_deref());
        redirect(&url, Some(&set_cookie(&state, "", 0)))
    }
}
