// SPDX-License-Identifier: AGPL-3.0-only

use crate::session_ledger::tool_review;
use std::cell::Cell;

use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

use super::{
    Account, AccountAccess, AccountKeys, PermissionSuggestions, Permissions,
    suggestions::ApprovalEvidence,
};
use crate::{
    authorization::browser::is_canonical_32_byte_base64url,
    session_ledger::{
        LedgerUnavailable, Membership, NotificationChoices, NotificationKind, Rotation,
        RotationOutcome, SessionLedger,
        connection::{ApprovedCode, Connection, Issuance, Redemption, nonce},
        hash_fields, renewal, sha256_hex,
        storage::require_active_request,
        validate_access_key_inputs,
    },
};

const MIXED_CREDENTIAL_DOMAIN: &str = "ponsonby/sign-in/accounts/v5";

#[derive(Clone, Copy)]
enum AccountCredential {
    Code,
    Refresh,
}

impl AccountCredential {
    fn domain(self) -> &'static str {
        match self {
            Self::Code => "code",
            Self::Refresh => "refresh",
        }
    }

    fn exists(self, db: &Transaction<'_>, hash: &str) -> Result<bool, LedgerUnavailable> {
        let sql = match self {
            Self::Code => "SELECT 1 FROM authorization_code WHERE code_hash=?",
            Self::Refresh => "SELECT 1 FROM refresh_token WHERE token_hash=?",
        };
        Ok(db.prepare(sql)?.exists([hash])?)
    }
}

struct Code {
    grant: String,
    exchange: String,
    scope: String,
    expires: i64,
    spent: Option<String>,
    subject: String,
    approval: Vec<u8>,
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
pub(super) enum CodeApproval {
    WithEvidence(ApprovalWithEvidence),
    Permissions(Permissions),
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ApprovalWithEvidence {
    permissions: Permissions,
    evidence: ApprovalEvidence,
}

impl CodeApproval {
    pub(super) fn new(permissions: Permissions, evidence: ApprovalEvidence) -> Self {
        if evidence.mail_policy.is_none() && evidence.calendar_offer.is_none() {
            Self::Permissions(permissions)
        } else {
            Self::WithEvidence(ApprovalWithEvidence {
                permissions,
                evidence,
            })
        }
    }

    fn parts(&self) -> (&Permissions, Option<&ApprovalEvidence>) {
        match self {
            Self::WithEvidence(approval) => (&approval.permissions, Some(&approval.evidence)),
            Self::Permissions(permissions) => (permissions, None),
        }
    }
}

impl Code {
    fn load(db: &Transaction<'_>, hash: &str, now: i64) -> Result<Option<Self>, LedgerUnavailable> {
        Ok(db
            .query_row(
                "SELECT grant_hash, exchange_hash, scope, expires_at, session_id, subject, approval
                 FROM authorization_code LEFT JOIN account_authorization USING (code_hash)
                 WHERE code_hash=? AND expires_at>?",
                params![hash, now],
                |row| {
                    Ok(Self {
                        grant: row.get(0)?,
                        exchange: row.get(1)?,
                        scope: row.get(2)?,
                        expires: row.get(3)?,
                        spent: row.get(4)?,
                        subject: row.get(5)?,
                        approval: row.get(6)?,
                    })
                },
            )
            .optional()?)
    }

    fn authentication_fields(&self, hash: &str) -> impl serde::Serialize {
        (
            "code",
            hash,
            &self.subject,
            &self.grant,
            &self.exchange,
            &self.scope,
            self.expires,
            &self.spent,
        )
    }
}

struct AccountSession {
    id: String,
    grant: String,
    scope: String,
    expires: i64,
    subject: String,
    approval: Vec<u8>,
}

impl AccountSession {
    fn load(db: &Transaction<'_>, id: String) -> Result<Self, LedgerUnavailable> {
        db.query_row(
            "SELECT grant_hash, scope, expires_at, subject, approval
             FROM session LEFT JOIN account_session USING (session_id) WHERE session_id=?",
            [&id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .map(|(grant, scope, expires, subject, approval)| Self {
            id,
            grant,
            scope,
            expires,
            subject,
            approval,
        })
        .map_err(Into::into)
    }

    fn authentication_fields(&self) -> impl serde::Serialize {
        (
            "session",
            &self.id,
            &self.subject,
            &self.grant,
            &self.scope,
            self.expires,
        )
    }

    fn permissions(&self, keys: &AccountKeys) -> Result<Permissions, LedgerUnavailable> {
        if !is_canonical_32_byte_base64url(&self.id)
            || renewal::refresh_scope(&self.scope).is_none()
        {
            return Err(LedgerUnavailable);
        }
        keys.open(self.authentication_fields(), self.approval.clone())
    }

    fn install(
        &self,
        db: &Transaction<'_>,
        keys: &AccountKeys,
        permissions: &Permissions,
    ) -> Result<(), LedgerUnavailable> {
        let approval = keys.seal(self.authentication_fields(), permissions)?;
        db.execute(
            "INSERT INTO session VALUES (?, ?, ?, ?)",
            params![self.id, self.grant, self.scope, self.expires],
        )?;
        db.execute(
            "INSERT INTO account_session VALUES (?, ?, ?)",
            params![self.id, self.subject, approval],
        )?;
        Ok(())
    }
}

struct AccessRow {
    session: String,
    expires: i64,
}

impl AccessRow {
    fn load(
        db: &Transaction<'_>,
        keys: &AccountKeys,
        hash: &str,
    ) -> Result<Option<Self>, LedgerUnavailable> {
        let row: Option<(String, i64, Vec<u8>)> = db
            .query_row(
                "SELECT session_id, expires_at, authenticator FROM access_token WHERE jti_hash=?",
                [hash],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        row.map(|(session, expires, tag)| {
            keys.verify(("access", hash, &session, expires), &tag)?;
            Ok(Self { session, expires })
        })
        .transpose()
    }

    fn install(
        db: &Transaction<'_>,
        keys: &AccountKeys,
        hash: &str,
        session: &str,
        expires: i64,
    ) -> Result<(), LedgerUnavailable> {
        let tag = keys.authenticate(("access", hash, session, expires))?;
        db.execute(
            "INSERT INTO access_token (jti_hash,session_id,expires_at,authenticator)
             VALUES (?, ?, ?, ?)",
            params![hash, session, expires, tag.as_ref()],
        )?;
        Ok(())
    }
}

struct RefreshRow {
    session: String,
    used: bool,
}

impl RefreshRow {
    fn fields<'a>(hash: &'a str, session: &'a str, used: bool) -> impl serde::Serialize + use<'a> {
        ("refresh", hash, session, used)
    }

    fn load(
        db: &Transaction<'_>,
        keys: &AccountKeys,
        hash: &str,
    ) -> Result<Option<Self>, LedgerUnavailable> {
        let row: Option<(String, bool, Vec<u8>)> = db
            .query_row(
                "SELECT session_id, used, authenticator FROM refresh_token WHERE token_hash=?",
                [hash],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        row.map(|(session, used, tag)| {
            keys.verify(Self::fields(hash, &session, used), &tag)?;
            Ok(Self { session, used })
        })
        .transpose()
    }

    fn install(
        db: &Transaction<'_>,
        keys: &AccountKeys,
        hash: &str,
        session: &str,
    ) -> Result<(), LedgerUnavailable> {
        let tag = keys.authenticate(Self::fields(hash, session, false))?;
        db.execute(
            "INSERT INTO refresh_token (token_hash,session_id,authenticator) VALUES (?,?,?)",
            params![hash, session, tag.as_ref()],
        )?;
        Ok(())
    }

    fn spend(
        &self,
        db: &Transaction<'_>,
        keys: &AccountKeys,
        hash: &str,
    ) -> Result<(), LedgerUnavailable> {
        let tag = keys.authenticate(Self::fields(hash, &self.session, true))?;
        if db.execute(
            "UPDATE refresh_token SET used=1, authenticator=? WHERE token_hash=? AND used=0",
            params![tag.as_ref(), hash],
        )? != 1
        {
            return Err(LedgerUnavailable);
        }
        Ok(())
    }
}

impl Connection<'_> {
    pub(super) fn managed_approval(
        &self,
        db: &Transaction<'_>,
        keys: &AccountKeys,
        subject: &str,
        id: &str,
    ) -> Result<Option<Permissions>, LedgerUnavailable> {
        let session = AccountSession::load(db, id.to_owned())?;
        let permissions = session.permissions(keys)?;
        if session.subject != subject {
            return Err(LedgerUnavailable);
        }
        let grant = self.ledger.account_grant(&self.grant(self.revision)?)?;
        Ok((session.grant == grant).then_some(permissions))
    }

    pub(super) fn prior_account_approval(
        &self,
        db: &Transaction<'_>,
        keys: &AccountKeys,
        subject: &str,
        session_id: &str,
    ) -> Result<Option<(String, Permissions)>, LedgerUnavailable> {
        let grant = self.ledger.account_grant(&self.grant(self.revision)?)?;
        let approval = AccountSession::load(db, session_id.to_owned())
            .ok()
            .filter(|session| session.subject == subject && session.grant == grant)
            .and_then(|session| {
                let permissions = session.permissions(keys).ok()?;
                Some((session.scope, permissions))
            });
        Ok(approval)
    }

    pub(super) fn issue_account_code(
        &self,
        db: &Transaction<'_>,
        keys: &AccountKeys,
        now: i64,
        authorized: ApprovedCode,
        subject: String,
        approval: CodeApproval,
    ) -> Result<String, LedgerUnavailable> {
        self.reserve_code(db, now)?;
        let token = authorized.value;
        let hash = self
            .ledger
            .account_credential_hash(AccountCredential::Code, &token)?;
        let code = Code {
            grant: self.ledger.account_grant(&self.grant(self.revision)?)?,
            exchange: authorized.exchange,
            scope: authorized.scope.to_owned(),
            expires: renewal::code_expiry(now)?,
            spent: None,
            subject,
            approval: Vec::new(),
        };
        let approval = keys.seal(code.authentication_fields(&hash), approval)?;
        if approval.len() > 128 {
            crate::session_ledger::storage::ensure_account_capacity(db)?;
        }
        db.execute(
            "INSERT INTO authorization_code VALUES (?, ?, ?, ?, ?, NULL)",
            params![hash, code.grant, code.exchange, code.scope, code.expires],
        )?;
        db.execute(
            "INSERT INTO account_authorization VALUES (?, ?, ?)",
            params![hash, code.subject, approval],
        )?;
        Ok(token)
    }

    pub(crate) fn redeem_account(
        &self,
        input: Redemption<'_>,
        sign: impl FnOnce(&str, &str, i64, i64) -> Option<String>,
    ) -> Result<Option<Issuance>, LedgerUnavailable> {
        let keys = self.account_keys()?;
        let hash = self
            .ledger
            .account_credential_hash(AccountCredential::Code, input.code)?;
        let grant = self.ledger.account_grant(&self.grant(self.revision)?)?;
        let access_hash = self
            .ledger
            .account_access_hash(input.access_id, self.revision)?;
        let accepted_replay = Cell::new(false);
        self.ledger.file.write_checked(&self.ledger.holder, || !accepted_replay.get(), |db| {
            keys.verify_installation(db)?;
            let now = self.clock()?;
            db.execute("DELETE FROM authorization_code WHERE expires_at<=?", [now])?;
            let Some(mut code) = Code::load(db, &hash, now)? else {
                return Ok(None);
            };
            let Some(approved) = input.authorize(self, &code.scope, &code.exchange)? else {
                return Ok(None);
            };
            let scope = approved.scope();
            if code.grant != grant {
                return Ok(None);
            }
            let approval: CodeApproval =
                keys.open(code.authentication_fields(&hash), code.approval.clone())?;
            let (permissions, evidence) = approval.parts();
            let mut account = Account::by_subject(db, &keys, code.subject.clone())?;
            if let Some(spent) = &code.spent {
                require_active_request()?;
                db.execute("DELETE FROM session WHERE session_id=?", [spent])?;
                Account::clear_session_suggestions(db, &keys, &code.subject, spent)?;
                accepted_replay.set(true);
                return Ok(None);
            }
            let now = self.clock()?;
            if code.expires <= now {
                return Ok(None);
            }
            let id = nonce()?;
            let lifetime = renewal::new_session(db, now, &id, approved, code.expires)?;
            let session = AccountSession {
                id,
                grant,
                scope: approved.stored_scope(),
                expires: lifetime.family,
                subject: account.subject.clone(),
                approval: Vec::new(),
            };
            let access = sign(&session.subject, scope, now, lifetime.access).ok_or(LedgerUnavailable)?;
            require_active_request()?;
            session.install(db, &keys, permissions)?;
            code.spent = Some(session.id.clone());
            let spent_approval = keys.seal(code.authentication_fields(&hash), &approval)?;
            if db.execute(
                "UPDATE authorization_code SET session_id=? WHERE code_hash=? AND session_id IS NULL",
                params![session.id, hash],
            )? != 1
                || db.execute(
                    "UPDATE account_authorization SET approval=? WHERE code_hash=?",
                    params![spent_approval, hash],
                )? != 1
            {
                return Err(LedgerUnavailable);
            }
            AccessRow::install(db, &keys, &access_hash, &session.id, lifetime.access)?;
            let refresh = if approved.renewable() {
                let value = nonce()?;
                let hash = self.ledger.account_credential_hash(AccountCredential::Refresh, &value)?;
                RefreshRow::install(db, &keys, &hash, &session.id)?;
                Some(value)
            } else {
                None
            };
            let suggestions = PermissionSuggestions::new(
                self.suggestion_binding()?, &session.id, session.scope, permissions, evidence,
            )?;
            account.remember_suggestions(db, &keys, suggestions)?;
            Ok(Some(Issuance {
                scope,
                start: now,
                expiry: lifetime.access,
                access,
                refresh,
            }))
        })
    }
}

impl SessionLedger {
    pub(crate) fn uses_account_code(&self, code: &str) -> Result<bool, LedgerUnavailable> {
        self.uses_account_credential(AccountCredential::Code, code)
    }

    pub(crate) fn uses_account_refresh(&self, credential: &str) -> Result<bool, LedgerUnavailable> {
        self.uses_account_credential(AccountCredential::Refresh, credential)
    }

    fn uses_account_credential(
        &self,
        kind: AccountCredential,
        value: &str,
    ) -> Result<bool, LedgerUnavailable> {
        if !self.is_migrated() {
            return Ok(self.is_server());
        }
        let hash = self.account_credential_hash(kind, value)?;
        let legacy_hash = sha256_hex(value.as_bytes())?;
        self.file.read(&self.holder, |db| {
            // A missing or corrupt approval still belongs to the account
            // credential domain. Its consumer verifies the approval.
            let is_account = kind.exists(db, &hash)?;
            if is_account && kind.exists(db, &legacy_hash)? {
                return Err(LedgerUnavailable);
            }
            Ok(is_account)
        })
    }

    fn account_credential_hash(
        &self,
        kind: AccountCredential,
        value: &str,
    ) -> Result<String, LedgerUnavailable> {
        if self.is_migrated() {
            hash_fields(&[MIXED_CREDENTIAL_DOMAIN, kind.domain(), &self.holder, value])
        } else {
            sha256_hex(value.as_bytes())
        }
    }

    fn account_access_hash(
        &self,
        access_id: &str,
        revision: &str,
    ) -> Result<String, LedgerUnavailable> {
        if self.is_migrated() {
            validate_access_key_inputs(access_id, revision)?;
            hash_fields(&[
                MIXED_CREDENTIAL_DOMAIN,
                "access",
                &self.holder,
                access_id,
                revision,
            ])
        } else {
            let [hash, _] = self.access_keys(access_id, revision)?;
            Ok(hash)
        }
    }

    fn account_grant(&self, holder_grant: &str) -> Result<String, LedgerUnavailable> {
        if self.is_migrated() {
            hash_fields(&[MIXED_CREDENTIAL_DOMAIN, "grant", holder_grant])
        } else {
            Ok(holder_grant.to_owned())
        }
    }

    pub(crate) fn account_for_access(
        &self,
        access_id: &str,
        revision: &str,
        mail_key: &[u8; 32],
        now_seconds: impl FnOnce() -> i64,
    ) -> Result<Option<AccountAccess>, LedgerUnavailable> {
        self.with_account_access(access_id, revision, mail_key, now_seconds, |access| access)
    }

    pub(crate) fn with_account_access<T>(
        &self,
        access_id: &str,
        revision: &str,
        mail_key: &[u8; 32],
        now_seconds: impl FnOnce() -> i64,
        use_access: impl FnOnce(AccountAccess) -> T,
    ) -> Result<Option<T>, LedgerUnavailable> {
        self.with_account_membership(
            Membership::Access {
                id: access_id,
                revision,
            },
            mail_key,
            now_seconds,
            use_access,
        )
    }

    pub(crate) fn account_notification_retired(
        &self,
        family_id: &str,
        kind: NotificationKind,
        operator_grants: &crate::inbox_grants::InboxGrants,
        mail_key: &[u8; 32],
        original_mailbox: &str,
        now: impl FnOnce() -> Option<i64>,
    ) -> Result<bool, LedgerUnavailable> {
        let keys = self.account_keys(mail_key)?;
        self.verified_notification_retirement(|db| {
            keys.verify_installation(db)?;
            if !db
                .prepare("SELECT 1 FROM session WHERE session_id=?")?
                .exists([family_id])?
            {
                return Ok(true);
            }
            let session = AccountSession::load(db, family_id.to_owned())?;
            let permissions = session.permissions(&keys)?;
            let account = Account::by_subject(db, &keys, session.subject)?;
            let expired = now().is_some_and(|now| now > 0 && now >= session.expires);
            if !tool_review::current(&session.scope)
                || expired
                || account
                    .credential
                    .mailbox
                    .eq_ignore_ascii_case(original_mailbox)
            {
                return Ok(true);
            }
            let Some((_, choices)) = renewal::notification_scope(&session.scope) else {
                return Ok(true);
            };
            if !permissions.calendar.is_valid() {
                return Err(LedgerUnavailable);
            }
            let can_list = permissions.list && operator_grants.can_list();
            Ok(!choices.permits(kind, can_list, permissions.calendar.choice()))
        })
    }

    pub(crate) fn account_for_notification_family(
        &self,
        family_id: &str,
        mail_key: &[u8; 32],
        now_seconds: impl FnOnce() -> i64,
    ) -> Result<Option<AccountAccess>, LedgerUnavailable> {
        self.with_account_membership(
            Membership::NotificationFamily(family_id),
            mail_key,
            now_seconds,
            |access| access,
        )
    }

    pub(crate) fn with_account_membership<T>(
        &self,
        membership: Membership<'_>,
        mail_key: &[u8; 32],
        now_seconds: impl FnOnce() -> i64,
        use_access: impl FnOnce(AccountAccess) -> T,
    ) -> Result<Option<T>, LedgerUnavailable> {
        let keys = self.account_keys(mail_key)?;
        self.file.read(&self.holder, |db| {
            keys.verify_installation(db)?;
            let (session_id, bearer_expiry) = match membership {
                Membership::Access { id, revision } => {
                    let hash = self.account_access_hash(id, revision)?;
                    let Some(access) = AccessRow::load(db, &keys, &hash)? else {
                        return Ok(None);
                    };
                    (access.session, Some(access.expires))
                }
                Membership::NotificationFamily(id) => {
                    if !is_canonical_32_byte_base64url(id) {
                        return Ok(None);
                    }
                    let present = db
                        .query_row(
                            "SELECT 1 FROM account_session WHERE session_id=?",
                            [id],
                            |_| Ok(()),
                        )
                        .optional()?
                        .is_some();
                    if !present {
                        return Ok(None);
                    }
                    (id.to_owned(), None)
                }
            };
            let session = AccountSession::load(db, session_id)?;
            let permissions = session.permissions(&keys)?;
            if !tool_review::current(&session.scope) {
                return Ok(None);
            }
            let notifications =
                if let Some((_, choices)) = renewal::notification_scope(&session.scope) {
                    let refresh: Option<String> = db
                        .query_row(
                            "SELECT token_hash FROM refresh_token WHERE session_id=? AND used=0",
                            [&session.id],
                            |row| row.get(0),
                        )
                        .optional()?;
                    match refresh {
                        Some(hash) => {
                            let refresh =
                                RefreshRow::load(db, &keys, &hash)?.ok_or(LedgerUnavailable)?;
                            if refresh.used || refresh.session != session.id {
                                return Err(LedgerUnavailable);
                            }
                            choices
                        }
                        None => NotificationChoices::NONE,
                    }
                } else {
                    NotificationChoices::NONE
                };
            if bearer_expiry.is_none() && notifications == NotificationChoices::NONE {
                return Ok(None);
            }
            let account = Account::by_subject(db, &keys, session.subject)?;
            let now = now_seconds();
            if now <= 0 {
                return Err(LedgerUnavailable);
            }
            if now >= bearer_expiry.map_or(session.expires, |expires| expires.min(session.expires))
            {
                return Ok(None);
            }
            self.file.verify_connection(db)?;
            Ok(Some(use_access(AccountAccess {
                notifications,
                session_expires_at: session.expires,
                rolling: renewal::rolling_scope(&session.scope).is_some(),
                subject: account.subject,
                session_id: session.id,
                mailbox: account.credential.mailbox,
                draft_history: account.credential.draft_history,
                password: account.credential.password,
                permissions,
            })))
        })
    }

    pub(crate) fn record_account_call(
        &self,
        activity: renewal::ToolActivity<'_>,
        mail_key: &[u8; 32],
        subject: &str,
        now: impl FnOnce() -> Option<i64>,
    ) -> Result<(), LedgerUnavailable> {
        let keys = self.account_keys(mail_key)?;
        self.file.write_request(&self.holder, |db| {
            keys.verify_installation(db)?;
            // A simultaneous rotation replaces the access row. Authenticate
            // the exact family that released the result, never a new login.
            let mut session = AccountSession::load(db, activity.session_id.to_owned())?;
            if session.subject != subject || renewal::rolling_scope(&session.scope).is_none() {
                return Ok(());
            }
            // The old deadline authenticates the grant. Reseal exactly those
            // permissions with the new deadline in the same transaction.
            let permissions = session.permissions(&keys)?;
            if let Some(next) = activity.advance(db, session.expires, now())? {
                session.expires = next;
                let approval = keys.seal(session.authentication_fields(), &permissions)?;
                if db.execute(
                    "UPDATE account_session SET approval=? WHERE session_id=?",
                    params![approval, session.id],
                )? != 1
                {
                    return Err(LedgerUnavailable);
                }
            }
            Ok(())
        })
    }

    pub(crate) fn rotate_account<T>(
        &self,
        request: Rotation<'_>,
        mail_key: &[u8; 32],
        clock: fn() -> Option<i64>,
        issue: impl FnOnce(&str, &'static str, i64, i64, String) -> Option<T>,
    ) -> Result<RotationOutcome<T>, LedgerUnavailable> {
        use RotationOutcome::*;
        let keys = self.account_keys(mail_key)?;
        let hash = self.account_credential_hash(AccountCredential::Refresh, request.credential)?;
        let access = self.account_access_hash(request.access_id, request.revision)?;
        let accepted_replay = Cell::new(false);
        self.file.write_checked(
            &self.holder,
            || !accepted_replay.get(),
            |db| {
                keys.verify_installation(db)?;
                let now = clock().filter(|t| *t > 0).ok_or(LedgerUnavailable)?;
                let Some(refresh) = RefreshRow::load(db, &keys, &hash)? else {
                    return Ok(Rejected);
                };
                let session = AccountSession::load(db, refresh.session.clone())?;
                let Some(scope) = renewal::refresh_scope(&session.scope) else {
                    return Ok(Rejected);
                };
                if session.expires <= now
                    || session.grant != self.account_grant(&request.inbox_grant(&self.holder)?)?
                {
                    return Ok(Rejected);
                }
                session.permissions(&keys)?;
                let account = Account::by_subject(db, &keys, session.subject)?;
                if refresh.used {
                    require_active_request()?;
                    db.execute("DELETE FROM session WHERE session_id=?", [&session.id])?;
                    Account::clear_session_suggestions(db, &keys, &account.subject, &session.id)?;
                    accepted_replay.set(true);
                    return Ok(ReplayRejected);
                }
                if !tool_review::current(&session.scope)
                    || request.requested_scope.is_some_and(|s| s != scope)
                    || !is_canonical_32_byte_base64url(request.nonce)
                {
                    return Ok(Rejected);
                }

                renewal::check_capacity(db, now, &session.id)?;
                let expiry = renewal::access_expiry(now)?.min(session.expires);
                let next = request.nonce.to_owned();
                let response = issue(&account.subject, scope, now, expiry, next.clone())
                    .ok_or(LedgerUnavailable)?;
                require_active_request()?;
                refresh.spend(db, &keys, &hash)?;
                // Rotate both tokens together. Other sessions, including any
                // for the same mailbox, retain their own choices and tokens.
                db.execute("DELETE FROM access_token WHERE session_id=?", [&session.id])?;
                AccessRow::install(db, &keys, &access, &session.id, expiry)?;
                let next_hash = self.account_credential_hash(AccountCredential::Refresh, &next)?;
                RefreshRow::install(db, &keys, &next_hash, &session.id)?;
                Ok(Rotated(response))
            },
        )
    }

    pub(crate) fn revoke_account_access(
        &self,
        access_id: &str,
        revision: &str,
        subject: &str,
        mail_key: &[u8; 32],
    ) -> Result<(), LedgerUnavailable> {
        let keys = self.account_keys(mail_key)?;
        let hash = self.account_access_hash(access_id, revision)?;
        self.file.write(&self.holder, |db| {
            keys.verify_installation(db)?;
            let Some(access) = AccessRow::load(db, &keys, &hash)? else {
                return Ok(());
            };
            let mut session = AccountSession::load(db, access.session)?;
            let permissions = session.permissions(&keys)?;
            if session.subject == subject {
                db.execute("DELETE FROM access_token WHERE jti_hash=?", [hash])?;
                if let Some((scope, _)) = renewal::notification_scope(&session.scope) {
                    session.scope = scope.to_owned();
                    let approval = keys.seal(session.authentication_fields(), &permissions)?;
                    db.execute(
                        "UPDATE session SET scope=? WHERE session_id=?",
                        params![session.scope, session.id],
                    )?;
                    db.execute(
                        "UPDATE account_session SET approval=? WHERE session_id=?",
                        params![approval, session.id],
                    )?;
                }
                Account::clear_session_suggestions(db, &keys, subject, &session.id)?;
            }
            Ok(())
        })
    }

    pub(crate) fn revoke_account_refresh(
        &self,
        credential: &str,
        mail_key: &[u8; 32],
    ) -> Result<(), LedgerUnavailable> {
        let keys = self.account_keys(mail_key)?;
        let hash = self.account_credential_hash(AccountCredential::Refresh, credential)?;
        self.file.write(&self.holder, |db| {
            keys.verify_installation(db)?;
            let Some(refresh) = RefreshRow::load(db, &keys, &hash)? else {
                return Ok(());
            };
            let session = AccountSession::load(db, refresh.session)?;
            session.permissions(&keys)?;
            db.execute("DELETE FROM session WHERE session_id=?", [&session.id])?;
            Account::clear_session_suggestions(db, &keys, &session.subject, &session.id)?;
            Ok(())
        })
    }

    fn account_keys(&self, mail_key: &[u8; 32]) -> Result<AccountKeys, LedgerUnavailable> {
        if !self.accepts_accounts() {
            return Err(LedgerUnavailable);
        }
        AccountKeys::derive(&self.holder, mail_key)
    }
}
