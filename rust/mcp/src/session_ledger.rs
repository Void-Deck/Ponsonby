// SPDX-License-Identifier: AGPL-3.0-only

//! Membership, consent and revocation in a mailbox holder's ledger.
//! The caller authenticates the request and supplies the operator's body grant.

pub(crate) mod accounts;
pub mod calendar_consent;
pub(crate) mod connection;
pub(crate) mod mail_consent;
pub(crate) use mail_consent::{FolderChoice, valid_folder_key};
pub(crate) mod pending;
mod renewal;
pub(crate) use renewal::{OFFLINE, Rotation, RotationOutcome, ToolActivity};
mod storage;

use std::{fmt, path::Path};

use ring::digest::{SHA256, digest};
use rusqlite::{OptionalExtension, Transaction};

use storage::LedgerFile;

pub(crate) const SERVER_HOLDER: &str = "@server";

/// Never surface paths, identifiers, SQL or driver diagnostics to callers.
#[derive(Debug, PartialEq, Eq)]
pub struct LedgerUnavailable;

impl fmt::Display for LedgerUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sign-in store is unavailable.")
    }
}

impl std::error::Error for LedgerUnavailable {}

impl From<rusqlite::Error> for LedgerUnavailable {
    fn from(_: rusqlite::Error) -> Self {
        Self
    }
}

/// Identity pinned at enrollment. No cached connections, grants or session decisions.
pub struct SessionLedger {
    file: LedgerFile,
    holder: String,
    mailbox: String,
}

/// The holder's current INBOX decision. Baseline and Reviewed require a
/// separate operator grant for each read, including listing and opening bodies.
/// The epoch detects replacement of a decision.
pub enum InboxConsent<'a> {
    Baseline,
    Blocked { epoch: &'a str },
    Reviewed { epoch: &'a str },
}

/// Only an exchanged choice on the current session can enable search.
#[derive(Clone, Copy, Default, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum SearchChoice {
    #[default]
    Off,
    Fields,
    Full,
}

/// Exchanged holder consent for one selected calendar.
#[derive(Clone, Copy)]
pub(crate) struct CalendarChoice<'a> {
    pub enrollment: &'a str,
    pub collection: &'a str,
    pub combined: bool,
    pub availability: bool,
    pub details: bool,
    pub location: bool,
    pub task_categories: Option<bool>,
    pub task_write: bool,
    pub task_delete: bool,
    pub write: bool,
    pub delete: bool,
}

/// Only completed choices for this session can expand access.
pub(crate) struct HolderChoices<'a> {
    pub inbox: Option<crate::inbox_grants::InboxReads>,
    pub is_exchanged: bool,
    pub calendar: Option<CalendarChoice<'a>>,
    pub search: SearchChoice,
    pub folders: Vec<FolderChoice>,
    pub read_state: bool,
}

impl HolderChoices<'_> {
    const NONE: Self = Self {
        inbox: None,
        is_exchanged: false,
        calendar: None,
        search: SearchChoice::Off,
        folders: Vec::new(),
        read_state: false,
    };
}

fn holder_identity(binding: &str, mailbox: &str) -> Result<String, LedgerUnavailable> {
    if binding.is_empty() || mailbox.is_empty() {
        return Err(LedgerUnavailable);
    }
    let enrollment = hash_fields(&["ponsonby/sign-in/v1", "enrollment", binding])?;
    hash_fields(&["ponsonby/sign-in/holder-consent/v1", &enrollment, mailbox])
}

impl SessionLedger {
    pub(crate) fn initialize(
        directory: &crate::private_storage::PrivateDirectory,
        binding: &str,
        mailbox: &str,
        mail_key: &[u8; 32],
    ) -> Result<(), LedgerUnavailable> {
        let holder = holder_identity(binding, mailbox)?;
        let server = mailbox == SERVER_HOLDER;
        let record = if server {
            accounts::installation_tag(&holder, mail_key)?
                .as_ref()
                .to_vec()
        } else {
            mail_consent::initial_record(mail_key)?
        };
        directory.initialize_database(crate::private_storage::Database::SignIn, |db| {
            db.execute_batch(include_str!("session_ledger/schema.sql"))?;
            if server {
                db.execute_batch(include_str!("session_ledger/accounts/schema.sql"))?;
                db.execute_batch(include_str!("session_ledger/accounts/tables.sql"))?;
                db.execute("INSERT INTO account_installation VALUES (1, ?)", [record])?;
            } else {
                db.execute("INSERT INTO mail_consent VALUES (1, ?1)", [record])?;
            }
            db.execute("INSERT INTO enrollment VALUES (1, ?1)", [holder])?;
            Ok(())
        })?;
        Ok(())
    }

    pub(crate) fn verify_consent(&self, mail_key: &[u8; 32]) -> Result<(), LedgerUnavailable> {
        self.file.read(&self.holder, |db| {
            if self.accepts_accounts() {
                accounts::verify(db, &self.holder, mail_key)?;
            }
            if !self.is_server() {
                mail_consent::read(db, mail_key)?;
            }
            Ok(())
        })
    }

    /// The calendar picker needs an authenticated version 3 holder record.
    /// Verifying an upgrade must never initialize it on behalf of the holder.
    pub(crate) fn combined_calendar_targets(
        &self,
        mail_key: &[u8; 32],
    ) -> Result<[Option<String>; 2], LedgerUnavailable> {
        self.file.read(&self.holder, |db| {
            let saved = mail_consent::read(db, mail_key)?.ok_or(LedgerUnavailable)?;
            Ok(saved.combined_targets())
        })
    }

    /// Supply the deployment account's effective UID and the same trusted
    /// binding and mailbox used during enrollment.
    pub fn open(
        state_dir: &Path,
        owner_uid: u32,
        binding: &str,
        mailbox: &str,
    ) -> Result<Self, LedgerUnavailable> {
        let holder = holder_identity(binding, mailbox)?;
        let server = mailbox == SERVER_HOLDER;
        let file = LedgerFile::open(state_dir, owner_uid, &holder, server)?;
        Ok(Self {
            file,
            holder,
            mailbox: mailbox.to_owned(),
        })
    }

    pub(crate) fn is_server(&self) -> bool {
        self.file.is_server()
    }

    pub(crate) fn is_migrated(&self) -> bool {
        self.file.is_migrated()
    }

    pub(crate) fn accepts_accounts(&self) -> bool {
        self.is_server() || self.is_migrated()
    }

    /// The access ID comes from a verified token. Hold the current grant
    /// revision stable for this call. Recheck token lifetime and the separate
    /// mailbox consent before disclosing anything. Never perform network I/O
    /// in the callback: it holds the SQLite read lock against revocation.
    pub fn with_active<T>(
        &self,
        access_id: &str,
        revision: &str,
        now_seconds: impl FnOnce() -> i64,
        use_session: impl FnOnce(&str) -> T,
    ) -> Result<Option<T>, LedgerUnavailable> {
        self.read_membership(access_id, revision, |transaction, session| {
            self.hand_off(transaction, &session, now_seconds, use_session)
        })
    }

    /// Use the derived mail key with the same trusted access ID
    /// and locked grant revision as `with_active`. Keep the handoff synchronous
    /// and free of network I/O so it can finish under the SQLite read lock.
    pub fn with_inbox_consent<T>(
        &self,
        access_id: &str,
        revision: &str,
        mail_key: &[u8; 32],
        operator_read_state: bool,
        now_seconds: impl FnOnce() -> i64,
        use_session: impl FnOnce(&str, InboxConsent<'_>) -> T,
    ) -> Result<Option<T>, LedgerUnavailable> {
        self.with_mail_consent(
            access_id,
            revision,
            mail_key,
            operator_read_state,
            now_seconds,
            |session, consent, _| use_session(&session.id, consent),
        )
    }

    pub(crate) fn with_mail_consent<T>(
        &self,
        access_id: &str,
        revision: &str,
        mail_key: &[u8; 32],
        operator_read_state: bool,
        now_seconds: impl FnOnce() -> i64,
        use_session: impl FnOnce(&SessionMatch, InboxConsent<'_>, HolderChoices<'_>) -> T,
    ) -> Result<Option<T>, LedgerUnavailable> {
        self.read_membership(access_id, revision, |transaction, session| {
            let record = mail_consent::read(transaction, mail_key)?;
            let (consent, choices) = match &record {
                None => (InboxConsent::Baseline, HolderChoices::NONE),
                Some(record) => record.inbox_consent(&session.id, revision, operator_read_state),
            };
            self.hand_off(transaction, &session, now_seconds, |_| {
                use_session(&session, consent, choices)
            })
        })
    }

    /// The caller authenticates the client and validates the complete refresh
    /// credential. A used refresh credential can still revoke its family.
    pub(crate) fn revoke_refresh(
        &self,
        credential: &str,
        mail_key: Option<&[u8; 32]>,
    ) -> Result<(), LedgerUnavailable> {
        if self.is_server() {
            return Err(LedgerUnavailable);
        }
        let hash = sha256_hex(credential.as_bytes())?;
        self.file.write(&self.holder, |transaction| {
            let session: Option<String> = transaction
                .query_row(
                    "DELETE FROM session WHERE session_id = (
                    SELECT session_id FROM refresh_token WHERE token_hash = ?1
                ) RETURNING session_id",
                    [hash],
                    |row| row.get(0),
                )
                .optional()?;
            if let (Some(key), Some(id)) = (mail_key, session) {
                mail_consent::withdraw_suggestions(transaction, key, &id)?;
            }
            Ok(())
        })
    }

    /// Withdraw all browser flows, codes and session families while retaining
    /// the operator policy and saved IMAP credentials. The caller holds the grant read
    /// lock and must target the authenticated enrollment's existing ledger.
    /// Check the enrollment after taking the write reservation and again
    /// before committing. Any failed check rolls back the entire change.
    pub fn revoke_all(
        &self,
        mail_key: &[u8; 32],
        is_current: impl Fn() -> bool,
    ) -> Result<(), LedgerUnavailable> {
        self.file.write(&self.holder, |transaction| {
            if !is_current() {
                return Err(LedgerUnavailable);
            }
            if self.accepts_accounts() {
                accounts::clear_suggestions(transaction, &self.holder, mail_key)?;
            }
            if !self.is_server() {
                mail_consent::revoke(transaction, mail_key)?;
            }
            transaction.execute_batch(
                "DELETE FROM browser_authorization;
                 DELETE FROM authorization_code;
                 DELETE FROM session;",
            )?;
            if !is_current() {
                return Err(LedgerUnavailable);
            }
            Ok(())
        })
    }

    /// The caller verifies the access token and holds the current grant
    /// revision stable through the commit.
    pub(crate) fn revoke_access(
        &self,
        access_id: &str,
        revision: &str,
        mail_key: Option<&[u8; 32]>,
    ) -> Result<(), LedgerUnavailable> {
        if self.is_server() {
            return Err(LedgerUnavailable);
        }
        let keys = self.access_keys(access_id, revision)?;
        self.file.write(&self.holder, |transaction| {
            let mut delete = transaction.prepare(
                "DELETE FROM access_token WHERE jti_hash IN (?1, ?2) RETURNING session_id",
            )?;
            let removed = delete
                .query_map(keys, |row| row.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            if let Some(key) = mail_key {
                for session in removed {
                    mail_consent::withdraw_suggestions(transaction, key, &session)?;
                }
            }
            Ok(())
        })
    }

    fn read_membership<T>(
        &self,
        access_id: &str,
        revision: &str,
        inspect: impl FnOnce(&Transaction<'_>, SessionMatch) -> Result<Option<T>, LedgerUnavailable>,
    ) -> Result<Option<T>, LedgerUnavailable> {
        if self.is_server() {
            return Err(LedgerUnavailable);
        }
        let [current, earlier] = self.access_keys(access_id, revision)?;
        self.file.read(&self.holder, |transaction| {
            let Some(session) = lookup(transaction, &current, &earlier)? else {
                return Ok(None);
            };
            inspect(transaction, session)
        })
    }

    pub(crate) fn allows_drafts(
        &self,
        stored: &str,
        client: &str,
        resource: &str,
        revision: &str,
        enrollment: &str,
        legacy: bool,
    ) -> bool {
        let fields = [&self.holder, "grant", client, resource, revision];
        let mut bound = fields.to_vec();
        bound.extend(["draft-folder", enrollment]);
        hash_fields(&bound).is_ok_and(|expected| expected == stored)
            || (legacy && hash_fields(&fields).is_ok_and(|expected| expected == stored))
    }

    fn access_keys(
        &self,
        access_id: &str,
        revision: &str,
    ) -> Result<[String; 2], LedgerUnavailable> {
        validate_access_key_inputs(access_id, revision)?;
        Ok([
            hash_fields(&[&self.holder, "folder-aware-access", access_id, revision])?,
            hash_fields(&[&self.holder, "access", access_id, revision])?,
        ])
    }

    fn hand_off<T>(
        &self,
        transaction: &Transaction<'_>,
        session: &SessionMatch,
        now_seconds: impl FnOnce() -> i64,
        use_session: impl FnOnce(&str) -> T,
    ) -> Result<Option<T>, LedgerUnavailable> {
        // Lock acquisition can wait. Sample time after preparing the decision.
        let now = now_seconds();
        if now <= 0 {
            return Err(LedgerUnavailable);
        }
        if session.expires_at <= now {
            return Ok(None);
        }
        self.file.verify_connection(transaction)?;
        Ok(Some(use_session(&session.id)))
    }
}

fn validate_access_key_inputs(access_id: &str, revision: &str) -> Result<(), LedgerUnavailable> {
    if !(16..=128).contains(&access_id.len())
        || !opaque_id(access_id)
        || revision.is_empty()
        || revision.encode_utf16().take(129).count() > 128
    {
        return Err(LedgerUnavailable);
    }
    Ok(())
}

pub(crate) struct SessionMatch {
    pub(crate) rolling: bool,
    pub(crate) id: String,
    pub(crate) grant_hash: String,
    expires_at: i64,
    pub(crate) session_expires_at: i64,
}

fn lookup(
    transaction: &Transaction<'_>,
    current: &str,
    earlier: &str,
) -> Result<Option<SessionMatch>, LedgerUnavailable> {
    // Retain orphaned access rows. A missing family must fail the read
    // even if the other key format has a valid session.
    let mut query = transaction.prepare(
        "SELECT session_id, scope, grant_hash, access_token.expires_at, session.expires_at
         FROM access_token LEFT JOIN session USING (session_id)
         WHERE jti_hash IN (?1, ?2) LIMIT 2",
    )?;
    let mut rows = query.query([current, earlier])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let id: String = row.get(0)?;
    let scope: String = row.get(1)?;
    let grant: String = row.get(2)?;
    let access_expiry: i64 = row.get(3)?;
    let session_expiry: i64 = row.get(4)?;
    if rows.next()?.is_some()
        || id.len() != 43
        || !opaque_id(&id)
        || grant.len() != 64
        || !grant
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        || (renewal::rolling_scope(&scope).is_none()
            && !matches!(
                scope.as_str(),
                "ponsonby.inbox.interactive"
                    | "ponsonby.inbox.interactive offline_access"
                    | "offline_access ponsonby.inbox.interactive"
            ))
    {
        return Err(LedgerUnavailable);
    }
    Ok(Some(SessionMatch {
        rolling: renewal::rolling_scope(&scope).is_some(),
        id,
        grant_hash: grant,
        expires_at: access_expiry.min(session_expiry),
        session_expires_at: session_expiry,
    }))
}

pub(crate) fn opaque_id(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

// Ponsonby hashes compact JSON arrays of strings, in field order.
pub(crate) fn hash_fields(fields: &[&str]) -> Result<String, LedgerUnavailable> {
    let bytes = serde_json::to_vec(fields).map_err(|_| LedgerUnavailable)?;
    sha256_hex(&bytes)
}

fn sha256_hex(bytes: &[u8]) -> Result<String, LedgerUnavailable> {
    use fmt::Write;
    let mut hex = String::with_capacity(64);
    for byte in digest(&SHA256, bytes).as_ref() {
        write!(hex, "{byte:02x}").map_err(|_| LedgerUnavailable)?;
    }
    Ok(hex)
}
