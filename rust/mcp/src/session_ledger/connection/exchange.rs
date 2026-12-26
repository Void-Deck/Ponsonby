// SPDX-License-Identifier: AGPL-3.0-only

use std::cell::Cell;

use super::{
    BrowserMail, CalendarEvidence, CalendarTarget, Connection, ConsentEvidence, DraftCandidate,
    LedgerUnavailable, MailLedger, MailProbe, VerifiedMail, calendar::CurrentCalendar, nonce,
    sha256_hex,
};
use crate::{
    authorization::{INTERACTIVE, canonical_scope},
    session_ledger::{NotificationChoices, OFFLINE, renewal, storage::require_active_request},
};
use base64::{Engine as _, prelude::BASE64_URL_SAFE_NO_PAD as URL};
use ring::digest::{SHA256, digest};
use rusqlite::{OptionalExtension, params};
use subtle::ConstantTimeEq;

pub(crate) struct Redemption<'a> {
    pub code: &'a str,
    pub verifier: &'a str,
    pub scope: Option<&'a str>,
    pub access_id: &'a str,
}

pub(in crate::session_ledger) struct ApprovedCode {
    pub(in crate::session_ledger) value: String,
    pub(in crate::session_ledger) exchange: String,
    pub(in crate::session_ledger) scope: &'static str,
}

// Only codes from the current disclosure can start a rolling lifetime.
// Bind the approval to this exact code and OAuth scope, even when two
// authorizations use the same challenge.
fn renewed_binding(binding: &str, code: &str, scope: &str) -> Result<String, LedgerUnavailable> {
    super::hash_fields(&["ponsonby/idle-renewal/v1", binding, code, scope])
}

fn notification_exchange(
    binding: &str,
    code: &str,
    scope: &str,
    choices: NotificationChoices,
) -> Result<String, LedgerUnavailable> {
    super::hash_fields(&[
        "ponsonby/notification-consent/v1",
        binding,
        code,
        scope,
        choices.key(),
    ])
}

impl Connection<'_> {
    pub(in crate::session_ledger) fn approve_code(
        &self,
        offer: &super::Offer,
        renew: bool,
        notifications: NotificationChoices,
    ) -> Result<ApprovedCode, LedgerUnavailable> {
        let scope = canonical_scope(&offer.scope).ok_or(LedgerUnavailable)?;
        let value = nonce()?;
        let binding = self.exchange_hash(&offer.challenge)?;
        if renew && scope != INTERACTIVE {
            return Err(LedgerUnavailable);
        }
        let exchange = if notifications != NotificationChoices::NONE {
            if !renew && scope != OFFLINE {
                return Err(LedgerUnavailable);
            }
            notification_exchange(&binding, &value, scope, notifications)?
        } else if renew || scope == OFFLINE {
            renewed_binding(&binding, &value, scope)?
        } else {
            binding
        };
        Ok(ApprovedCode {
            value,
            exchange,
            scope,
        })
    }
}

impl Redemption<'_> {
    pub(in crate::session_ledger) fn authorize(
        &self,
        connection: &Connection<'_>,
        scope: &str,
        exchange: &str,
    ) -> Result<Option<renewal::Grant>, LedgerUnavailable> {
        if self.scope.is_some_and(|requested| requested != scope) {
            return Ok(None);
        }
        let challenge = URL.encode(digest(&SHA256, self.verifier.as_bytes()));
        let binding = connection.exchange_hash(&challenge)?;
        let matches = |expected: &str| bool::from(expected.as_bytes().ct_eq(exchange.as_bytes()));
        for notifications in NotificationChoices::enabled() {
            if matches(&notification_exchange(
                &binding,
                self.code,
                scope,
                notifications,
            )?) {
                return Ok(match scope {
                    INTERACTIVE => Some(renewal::Grant::RenewableInteractive(notifications)),
                    OFFLINE => Some(renewal::Grant::Offline(notifications)),
                    _ => None,
                });
            }
        }
        Ok(match scope {
            INTERACTIVE if matches(&renewed_binding(&binding, self.code, scope)?) => Some(
                renewal::Grant::RenewableInteractive(NotificationChoices::NONE),
            ),
            INTERACTIVE if matches(&binding) => Some(renewal::Grant::Interactive),
            OFFLINE if matches(&renewed_binding(&binding, self.code, scope)?) => {
                Some(renewal::Grant::Offline(NotificationChoices::NONE))
            }
            // A previously approved offline code keeps its fixed deadline.
            // This binding must also authenticate a replay after an upgrade.
            OFFLINE if matches(&binding) => Some(renewal::Grant::FixedOffline),
            _ => None,
        })
    }
}

struct VerifiedExchange<'a> {
    grant: renewal::Grant,
    mail: &'a VerifiedMail,
    draft: Option<&'a DraftCandidate>,
    calendar: &'a [CalendarEvidence],
}

struct Code<'a> {
    hash: &'a str,
    grant: String,
    exchange: String,
    scope: String,
    spent: Option<String>,
    expires_at: i64,
}

pub(crate) struct Issuance {
    pub scope: &'static str,
    pub start: i64,
    pub expiry: i64,
    pub access: String,
    pub refresh: Option<String>,
}

impl Connection<'_> {
    /// Validate under the same transaction that spends the code. Commit
    /// revocation on an authenticated replay even if it returns an error
    /// response. Roll back a failed signature or write in full.
    pub(crate) fn redeem(
        &self,
        input: Redemption<'_>,
        evidence: ConsentEvidence,
        sign: impl FnOnce(&str, i64, i64) -> Option<String>,
    ) -> Result<Option<Issuance>, LedgerUnavailable> {
        let hash = sha256_hex(input.code.as_bytes())?;
        let [access_hash, _] = self.ledger.access_keys(input.access_id, self.revision)?;
        let ConsentEvidence {
            mail: verified,
            draft,
            calendar,
        } = evidence;
        let calendar = &calendar;
        // The sign-in writer is opened before the claim is acquired, and
        // its commit must finish before retirement can pass that gate.
        let mut calendar_hold = None;
        let accepted_replay = Cell::new(false);
        let change = |db: &rusqlite::Transaction<'_>| {
            self.with_verified_mail(db, verified, |db, verified| {
                require_active_request()?;
                let now = self.clock()?;
                db.execute(
                    "DELETE FROM authorization_code WHERE expires_at <= ?",
                    [now],
                )?;
                let Some(row) = Code::find(db, &hash, now)? else {
                    return Ok(None);
                };
                let Some(approved) = input.authorize(self, &row.scope, &row.exchange)? else {
                    return Ok(None);
                };
                if let Some(session) = row.spent {
                    require_active_request()?;
                    db.execute("DELETE FROM session WHERE session_id = ?", [&session])?;
                    crate::session_ledger::mail_consent::withdraw_suggestions(
                        db,
                        self.mail_key,
                        &session,
                    )?;
                    accepted_replay.set(true);
                    return Ok(None);
                }
                if row.grant == self.declined(self.revision)? {
                    let exchange = VerifiedExchange {
                        grant: approved,
                        mail: verified,
                        draft: None,
                        calendar,
                    };
                    return self.issue_session(
                        db,
                        &access_hash,
                        row,
                        now,
                        exchange,
                        sign,
                        &mut calendar_hold,
                    );
                }
                let grant = row.grant.clone();
                let Some(super::VerifiedDraft::Exchange(draft)) = draft else {
                    self.reject_draft_exchange(db, now, &hash, &grant)?;
                    return Ok(None);
                };
                let outcome = self.with_draft_candidate(|current| {
                    if current != *draft || row.grant != self.grant_for_draft(&current)? {
                        self.reject_draft_exchange(db, now, &hash, &grant)?;
                        return Ok(None);
                    }
                    let exchange = VerifiedExchange {
                        grant: approved,
                        mail: verified,
                        draft: Some(&current),
                        calendar,
                    };
                    self.issue_session(
                        db,
                        &access_hash,
                        row,
                        now,
                        exchange,
                        sign,
                        &mut calendar_hold,
                    )
                })?;
                match outcome {
                    Some(result) => Ok(result),
                    None => {
                        self.reject_draft_exchange(db, now, &hash, &grant)?;
                        Ok(None)
                    }
                }
            })
        };
        let result =
            self.ledger
                .file
                .write_checked(&self.ledger.holder, || !accepted_replay.get(), change);
        drop(calendar_hold);
        result
    }

    pub(crate) fn exchange_probe(
        &self,
        input: &Redemption<'_>,
        folder_key: Option<&str>,
    ) -> Result<Option<MailProbe>, LedgerUnavailable> {
        let hash = sha256_hex(input.code.as_bytes())?;
        self.with_mail_probe(folder_key, |db| {
            let now = self.clock()?;
            let Some(row) = Code::find(db, &hash, now)? else {
                return Ok(None);
            };
            if row.spent.is_some() || input.authorize(self, &row.scope, &row.exchange)?.is_none() {
                return Ok(None);
            }
            let MailLedger::Supported(mail) = self.mail_for_code(db, now, Some(&hash))? else {
                return Ok(None);
            };
            let is_matching_pending = mail.pending().is_some_and(|pending| pending.code == hash);
            if !is_matching_pending
                || !mail.is_pending_current(db, now, self.revision, &self.grants)?
            {
                return Ok(None);
            }
            mail.pending_probe(db, now, self.revision).map(Some)
        })
    }

    pub(crate) fn calendar_exchange_target(
        &self,
        input: &Redemption<'_>,
    ) -> Result<Option<CalendarTarget>, LedgerUnavailable> {
        let hash = sha256_hex(input.code.as_bytes())?;
        self.ledger.file.read(&self.ledger.holder, |db| {
            let now = self.clock()?;
            let Some(row) = Code::find(db, &hash, now)? else {
                return Ok(None);
            };
            if row.spent.is_some() || input.authorize(self, &row.scope, &row.exchange)?.is_none() {
                return Ok(None);
            }
            let MailLedger::Supported(mail) = self.mail_for_code(db, now, Some(&hash))? else {
                return Ok(None);
            };
            let Some(pending) = mail
                .pending()
                .filter(|pending| pending.code == hash && pending.calendar.is_some())
            else {
                return Ok(None);
            };
            let is_bound = row.grant == self.declined(self.revision)?
                || (pending.calendar_only != Some(true)
                    && self.current_draft_grant(self.revision)?.as_deref() == Some(&row.grant));
            if !is_bound || !mail.is_pending_current(db, now, self.revision, &self.grants)? {
                return Ok(None);
            }
            Ok(pending
                .calendar
                .as_ref()
                .and_then(|calendar| calendar.target()))
        })
    }

    pub(crate) fn draft_exchange_probe(
        &self,
        input: &Redemption<'_>,
    ) -> Result<Option<DraftCandidate>, LedgerUnavailable> {
        let hash = sha256_hex(input.code.as_bytes())?;
        self.ledger.file.read(&self.ledger.holder, |db| {
            let now = self.clock()?;
            let Some(row) = Code::find(db, &hash, now)? else {
                return Ok(None);
            };
            if row.spent.is_some()
                || input.authorize(self, &row.scope, &row.exchange)?.is_none()
                || row.grant == self.declined(self.revision)?
            {
                return Ok(None);
            }
            let MailLedger::Supported(mail) = self.mail_for_code(db, now, Some(&hash))? else {
                return Ok(None);
            };
            if has_separate_task_code(db, &hash)? {
                return Ok(None);
            }
            let pending = mail.pending().filter(|pending| pending.code == hash);
            match pending {
                Some(pending)
                    if pending.calendar_only != Some(true)
                        && mail.is_pending_current(db, now, self.revision, &self.grants)? => {}
                None if self.permits_draft_only(&mail) => {}
                _ => return Ok(None),
            }
            let candidate = self.current_candidate()?;
            if let Some(candidate) = candidate
                && pending
                    .and_then(|pending| pending.draft.as_ref())
                    .is_none_or(|expected| candidate.destination == *expected)
                && self.grant_for_draft(&candidate)? == row.grant
            {
                return Ok(Some(candidate));
            }
            Ok(None)
        })
    }

    fn reject_draft_exchange(
        &self,
        db: &rusqlite::Transaction<'_>,
        now: i64,
        hash: &str,
        grant: &str,
    ) -> Result<(), LedgerUnavailable> {
        let current = self.mail_for_code(db, now, Some(hash))?;
        let supported_mail = matches!(current, MailLedger::Supported(_));
        if let MailLedger::Supported(mut mail) = current
            && mail.pending().is_some_and(|pending| pending.code == hash)
        {
            mail.retire_pending(db)?;
            mail.save(db, self.mail_key)?;
        } else if self.requires_calendar_review
            || (supported_mail
                && self.current_draft_grant(self.revision)?.as_deref() == Some(grant)
                && !has_separate_task_code(db, hash)?)
        {
            // This branch follows exact client and PKCE checks. A repair
            // must not revive an already refused folder-bound code.
            db.execute(
                "DELETE FROM authorization_code WHERE code_hash=? AND session_id IS NULL",
                [hash],
            )?;
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Keep the chosen calendar gate alive through the sign-in commit"
    )]
    fn issue_session<'a>(
        &'a self,
        db: &rusqlite::Transaction<'_>,
        access_hash: &str,
        row: Code<'_>,
        now: i64,
        exchange: VerifiedExchange<'_>,
        sign: impl FnOnce(&str, i64, i64) -> Option<String>,
        calendar_hold: &mut Option<CurrentCalendar<'a>>,
    ) -> Result<Option<Issuance>, LedgerUnavailable> {
        let hash = row.hash;
        // Separate-task codes require their own consent boundary.
        if has_separate_task_code(db, hash)? {
            db.execute("DELETE FROM authorization_code WHERE code_hash=?", [hash])?;
            return Ok(None);
        }
        let holder_consent = match self.mail_for_code(db, now, Some(hash))? {
            MailLedger::Legacy if exchange.draft.is_none() => None,
            MailLedger::Supported(mut mail)
                if mail.pending().is_some_and(|pending| pending.code == hash) =>
            {
                let pending = mail.pending().ok_or(LedgerUnavailable)?;
                if (exchange.draft.is_some() && pending.calendar_only == Some(true))
                    || pending.draft.as_ref().is_some_and(|expected| {
                        Some(expected) != exchange.draft.map(|candidate| &candidate.destination)
                    })
                    || !mail.is_pending_current(db, now, self.revision, &self.grants)?
                    || !mail.has_verified_pending(db, now, self.revision, exchange.mail)?
                {
                    mail.retire_pending(db)?;
                    mail.save(db, self.mail_key)?;
                    return Ok(None);
                }
                Some(mail)
            }
            MailLedger::Supported(mail)
                if exchange.draft.is_some() && self.permits_draft_only(&mail) =>
            {
                // Keep display history without promoting any mail rights.
                Some(mail)
            }
            MailLedger::Supported(mut mail) if exchange.draft.is_none() => {
                // An unrelated baseline code cannot inherit a pending choice.
                self.retire_stale_pending(db, now, &mut mail)?;
                if !mail.permits_baseline_sign_in(&self.grants) {
                    db.execute("DELETE FROM authorization_code WHERE code_hash=?", [hash])?;
                    return Ok(None);
                }
                Some(mail)
            }
            _ => {
                // The client and verifier already matched this code. A
                // restored enrollment cannot revive a refused exchange.
                if self.requires_calendar_review {
                    db.execute("DELETE FROM authorization_code WHERE code_hash=?", [hash])?;
                }
                return Ok(None);
            }
        };
        if let Some(grant) = holder_consent
            .as_ref()
            .and_then(|mail| mail.pending()?.calendar.as_ref())
        {
            let verified = exchange
                .calendar
                .iter()
                .find(|evidence| evidence.permits(grant));
            if let Some(evidence) = verified
                && let Some(current) = self.current_calendar(evidence)
            {
                let now = self.clock()?;
                if row.expires_at > now {
                    current.prepare_commit(db)?;
                    *calendar_hold = Some(current);
                    return self.install_session(
                        db,
                        access_hash,
                        row,
                        now,
                        exchange.grant,
                        holder_consent,
                        exchange.draft.is_some(),
                        sign,
                    );
                }
            }
            if let Some(mut mail) = holder_consent {
                mail.retire_pending(db)?;
                mail.save(db, self.mail_key)?;
            }
            return Ok(None);
        }
        let current = self.clock()?;
        if row.expires_at <= current {
            return Ok(None);
        }
        self.install_session(
            db,
            access_hash,
            row,
            current,
            exchange.grant,
            holder_consent,
            exchange.draft.is_some(),
            sign,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Complete the checked authorization code and session transaction"
    )]
    fn install_session(
        &self,
        db: &rusqlite::Transaction<'_>,
        access_hash: &str,
        row: Code<'_>,
        now: i64,
        grant: renewal::Grant,
        holder_consent: Option<Box<BrowserMail>>,
        has_drafts: bool,
        sign: impl FnOnce(&str, i64, i64) -> Option<String>,
    ) -> Result<Option<Issuance>, LedgerUnavailable> {
        let hash = row.hash;
        let session = nonce()?;
        let scope = grant.scope();
        let lifetime = renewal::new_session(db, now, &session, grant, row.expires_at)?;
        let expiry = lifetime.access;
        let until = lifetime.family;
        let access = sign(scope, now, expiry).ok_or(LedgerUnavailable)?;
        require_active_request()?;
        db.execute(
            "INSERT INTO session VALUES(?,?,?,?)",
            params![session, row.grant, grant.stored_scope(), until],
        )?;
        if db.execute(
            "UPDATE authorization_code SET session_id=? WHERE code_hash=? AND session_id IS NULL",
            params![session, hash],
        )? != 1
        {
            return Err(LedgerUnavailable);
        }
        db.execute(
            "INSERT INTO access_token (jti_hash,session_id,expires_at) VALUES(?,?,?)",
            params![access_hash, session, expiry],
        )?;
        let refresh = if grant.renewable() {
            let mut value = nonce()?;
            if has_drafts {
                let binding = super::hash_fields(&[
                    "ponsonby/draft-refresh/v1",
                    &value,
                    &self.grant(self.revision)?,
                ])?;
                value.push('.');
                value.push_str(&binding);
            }
            db.execute(
                "INSERT INTO refresh_token(token_hash,session_id) VALUES(?,?)",
                params![sha256_hex(value.as_bytes())?, session],
            )?;
            Some(value)
        } else {
            None
        };
        if let Some(mut mail) = holder_consent {
            // Only the matching optional consent has a pending grant.
            // A baseline exchange updates preferences, never mail authority.
            if mail.pending().is_some() {
                mail.activate(db, now, &session)?;
            }
            mail.previous_connection = Some(super::mail_consent::PreviousConnection {
                binding: self.suggestion_binding()?,
                session,
                stored_scope: Some(grant.stored_scope()),
            });
            mail.save(db, self.mail_key)?;
        }
        Ok(Some(Issuance {
            scope,
            start: now,
            expiry,
            access,
            refresh,
        }))
    }
}

fn has_separate_task_code(
    db: &rusqlite::Transaction<'_>,
    hash: &str,
) -> Result<bool, LedgerUnavailable> {
    let version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    Ok(version >= 2
        && db
            .prepare("SELECT 1 FROM task_authorization WHERE code_hash=?")?
            .exists([hash])?)
}

impl<'a> Code<'a> {
    fn find(
        db: &rusqlite::Transaction<'_>,
        hash: &'a str,
        now: i64,
    ) -> Result<Option<Self>, LedgerUnavailable> {
        Ok(db
            .query_row(
                "SELECT grant_hash, exchange_hash, scope, session_id, expires_at
             FROM authorization_code WHERE code_hash = ? AND expires_at > ?",
                params![hash, now],
                |r| {
                    Ok(Self {
                        hash,
                        grant: r.get(0)?,
                        exchange: r.get(1)?,
                        scope: r.get(2)?,
                        spent: r.get(3)?,
                        expires_at: r.get(4)?,
                    })
                },
            )
            .optional()?)
    }
}
