// SPDX-License-Identifier: AGPL-3.0-only

//! Credentials and interactive connections for the configured Mailcow server.

mod review;
mod suggestions;
mod tokens;

use suggestions::PermissionSuggestions;
pub(super) use suggestions::clear_suggestions;
pub(crate) use suggestions::{CalendarDeletionHistory, CalendarSuggestion, MailSuggestions};

use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    hkdf::{HKDF_SHA256, Salt},
    hmac::{self, HMAC_SHA256},
    rand::{SecureRandom, SystemRandom},
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use super::{
    LedgerUnavailable, SearchChoice,
    connection::{Connection as HolderConnection, nonce},
    pending::BrowserProof,
    sha256_hex,
};
use crate::authorization::browser::is_canonical_32_byte_base64url;
use crate::{
    account_folders::{AccountMailOffer, AccountMailPermissions},
    inbox_grants::{InboxGrants, SearchField},
    session_ledger::calendar_consent::AccountCalendarGrant,
};

const NONCE_LENGTH: usize = 12;
const PASSWORD_LIMIT: usize = 1024;
const ACCOUNT_LIMIT: i64 = 4096;
const CREDENTIAL_LIMIT: usize = 8192;

#[derive(Default)]
pub(crate) struct ConnectionCounts {
    pub unexpired: i64,
    pub renewable: i64,
}

impl super::SessionLedger {
    /// The compatibility profile is only used before offline activation.
    pub(crate) fn uses_original_consent(&self, mailbox: &str) -> bool {
        !self.mailbox_owners() && !self.is_server() && mailbox.eq_ignore_ascii_case(&self.mailbox)
    }

    pub(crate) fn account_capabilities(&self, installed: &InboxGrants) -> InboxGrants {
        if self.mailbox_owners() {
            InboxGrants::mailbox_capabilities()
        } else {
            installed.clone()
        }
    }
}

impl HolderConnection<'_> {
    /// The caller has verified this active mailbox with Mailcow for this login.
    pub(crate) fn connection_counts(
        &self,
        proof: &BrowserProof<'_>,
        expires_at: i64,
        mailbox: &str,
    ) -> Result<Option<ConnectionCounts>, LedgerUnavailable> {
        if !valid_mailbox(mailbox) {
            return Err(LedgerUnavailable);
        }
        let state = self.state(proof.state)?;
        let browser = sha256_hex(proof.token.as_bytes())?;
        let holder = &self.ledger.holder;
        self.ledger.file.read(holder, |db| {
            let now = self.clock()?;
            if !self.is_login_current(db, &state, &browser, expires_at, now)? {
                return Ok(None);
            }

            let has_account_records = self.ledger.accepts_accounts();
            let is_original = self.ledger.uses_original_consent(mailbox);
            let subject = if is_original {
                None
            } else {
                if !has_account_records {
                    return Ok(Some(ConnectionCounts::default()));
                }
                let keys = self.account_keys()?;
                keys.verify_installation(db)?;
                let Some(account) = Account::by_mailbox(db, &keys, mailbox)? else {
                    return Ok(Some(ConnectionCounts::default()));
                };
                Some(account.subject)
            };

            let read_counts = |row: &rusqlite::Row<'_>| {
                Ok(ConnectionCounts {
                    unexpired: row.get(0)?,
                    renewable: row.get(1)?,
                })
            };
            let counts = if has_account_records {
                // The original mailbox in a mixed ledger owns only sessions
                // without an account_session record.
                db.query_row(
                    "SELECT count(*), count(*) FILTER (WHERE EXISTS (
                        SELECT 1 FROM refresh_token
                        WHERE refresh_token.session_id = session.session_id AND used = 0
                     ))
                     FROM session LEFT JOIN account_session USING (session_id)
                     WHERE session.expires_at > ?1 AND account_session.subject IS ?2",
                    params![now, subject],
                    read_counts,
                )?
            } else {
                db.query_row(
                    "SELECT count(*), count(*) FILTER (WHERE EXISTS (
                        SELECT 1 FROM refresh_token
                        WHERE refresh_token.session_id = session.session_id AND used = 0
                     ))
                     FROM session WHERE expires_at > ?",
                    [now],
                    read_counts,
                )?
            };
            Ok(Some(counts))
        })
    }
}

pub(crate) struct AccountReview {
    pub offers_notifications: bool,
    pub(crate) reviewed_alerts: super::NotificationChoices,
    pub cookie: String,
    pub csrf: String,
    pub remaining: i64,
    pub has_credential: bool,
    pub(crate) suggestions: Option<PermissionSuggestions>,
}

pub(crate) struct AccountReviewCheck {
    pub draft_history: Vec<String>,
    pub mailbox: String,
    pub password: Option<String>,
    pub(crate) prepared: Option<PreparedReview>,
    pub(crate) offline: bool,
    pub(crate) review_hash: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PreparedReview {
    pub(crate) password: Option<String>,
    pub(crate) mail: Option<AccountMailOffer>,
    pub(crate) calendars: Vec<String>,
    pub(crate) creation: Option<String>,
}

pub(crate) struct AccountApproval<'a> {
    pub notifications: super::NotificationChoices,
    pub renew: bool,
    pub password: Option<&'a str>,
    pub permissions: Permissions,
    pub calendar_offer: Option<&'a str>,
}

pub(crate) struct AccountDecision {
    pub code: Option<String>,
    pub state: Option<String>,
}

pub(crate) struct AccountAccess {
    pub notifications: super::NotificationChoices,
    pub session_expires_at: i64,
    pub rolling: bool,
    pub draft_history: Vec<String>,
    pub subject: String,
    pub session_id: String,
    pub mailbox: String,
    pub password: String,
    pub permissions: Permissions,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Permissions {
    pub list: bool,
    pub body: bool,
    // Before activation the installed listing policy included any preview.
    // Preserve those serialized decisions until activation revokes them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<bool>,
    #[serde(default, skip_serializing_if = "no_search")]
    pub search: SearchChoice,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read_state: bool,
    #[serde(default, skip_serializing_if = "AccountMailPermissions::is_empty")]
    pub mail: AccountMailPermissions,
    #[serde(default, skip_serializing_if = "AccountCalendarGrant::is_empty")]
    pub calendar: AccountCalendarGrant,
}

fn no_search(choice: &SearchChoice) -> bool {
    *choice == SearchChoice::Off
}

impl Permissions {
    pub(crate) fn is_empty(&self) -> bool {
        !self.list && !self.body && self.mail.is_empty() && self.calendar.is_empty()
    }

    pub(crate) fn inbox(&self, ceiling: &InboxGrants) -> Option<InboxGrants> {
        if !self.mail.is_valid()
            || !self.calendar.is_valid()
            || self.list && !ceiling.can_list()
            || self.body && !ceiling.can_open_body()
            || self.preview == Some(true)
                && !(self.list && ceiling.lists(crate::inbox_grants::ListField::Preview))
            || self.read_state && !(self.list && ceiling.can_change_read_state())
        {
            return None;
        }
        let (listing, search) = if self.preview == Some(false) {
            ceiling.clone().without_preview().masks()
        } else {
            ceiling.masks()
        };
        let fields = search & !(SearchField::Body as u64);
        let allowed = match self.search {
            SearchChoice::Off => 0,
            SearchChoice::Fields if self.list && fields != 0 => fields,
            SearchChoice::Full if self.list && self.body && ceiling.searches(SearchField::Body) => {
                search
            }
            _ => return None,
        };
        InboxGrants::decode(
            self.body,
            self.list.then_some(listing),
            Some(allowed),
            Some(self.read_state),
        )
        .ok()
    }

    pub(crate) fn revision(&self) -> Result<String, LedgerUnavailable> {
        super::sha256_hex(&encode(self)?)
    }
}

struct AccountKeys {
    cipher: LessSafeKey,
    mac: hmac::Key,
}

impl AccountKeys {
    fn derive(holder: &str, mail_key: &[u8; 32]) -> Result<Self, LedgerUnavailable> {
        let secret = Salt::new(HKDF_SHA256, b"ponsonby/sign-in/accounts/v1").extract(mail_key);
        let encryption_context = [b"encryption".as_slice(), holder.as_bytes()];
        let authentication_context = [b"authentication".as_slice(), holder.as_bytes()];
        let encryption = secret
            .expand(&encryption_context, &AES_256_GCM)
            .map_err(|_| LedgerUnavailable)?;
        let authentication = secret
            .expand(&authentication_context, HMAC_SHA256)
            .map_err(|_| LedgerUnavailable)?;
        Ok(Self {
            cipher: LessSafeKey::new(UnboundKey::from(encryption)),
            mac: hmac::Key::from(authentication),
        })
    }

    fn authenticate(&self, fields: impl Serialize) -> Result<hmac::Tag, LedgerUnavailable> {
        Ok(hmac::sign(&self.mac, &encode(fields)?))
    }

    fn verify(&self, fields: impl Serialize, tag: &[u8]) -> Result<(), LedgerUnavailable> {
        hmac::verify(&self.mac, &encode(fields)?, tag).map_err(|_| LedgerUnavailable)
    }

    fn seal(
        &self,
        fields: impl Serialize,
        value: impl Serialize,
    ) -> Result<Vec<u8>, LedgerUnavailable> {
        let mut nonce = [0; NONCE_LENGTH];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| LedgerUnavailable)?;
        let mut record = nonce.to_vec();
        let mut body = encode(value)?;
        self.cipher
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(encode(fields)?),
                &mut body,
            )
            .map_err(|_| LedgerUnavailable)?;
        record.extend_from_slice(&body);
        Ok(record)
    }

    fn open<T: DeserializeOwned>(
        &self,
        fields: impl Serialize,
        mut record: Vec<u8>,
    ) -> Result<T, LedgerUnavailable> {
        let (nonce, body) = record
            .split_at_mut_checked(NONCE_LENGTH)
            .ok_or(LedgerUnavailable)?;
        let plaintext = self
            .cipher
            .open_in_place(
                Nonce::try_assume_unique_for_key(nonce).map_err(|_| LedgerUnavailable)?,
                Aad::from(encode(fields)?),
                body,
            )
            .map_err(|_| LedgerUnavailable)?;
        serde_json::from_slice(plaintext).map_err(|_| LedgerUnavailable)
    }

    fn verify_installation(&self, db: &Connection) -> Result<(), LedgerUnavailable> {
        let tag: Vec<u8> = db.query_row(
            "SELECT authenticator FROM account_installation WHERE singleton=1",
            [],
            |r| r.get(0),
        )?;
        self.verify("installed", &tag)
    }

    fn mailbox_key(&self, address: &str) -> Result<hmac::Tag, LedgerUnavailable> {
        self.authenticate(("mailbox", address))
    }
}

fn encode(fields: impl Serialize) -> Result<Vec<u8>, LedgerUnavailable> {
    serde_json::to_vec(&fields).map_err(|_| LedgerUnavailable)
}

pub(super) fn installation_tag(
    holder: &str,
    mail_key: &[u8; 32],
) -> Result<hmac::Tag, LedgerUnavailable> {
    AccountKeys::derive(holder, mail_key)?.authenticate("installed")
}

pub(super) fn verify(
    db: &Connection,
    holder: &str,
    mail_key: &[u8; 32],
) -> Result<(), LedgerUnavailable> {
    AccountKeys::derive(holder, mail_key)?.verify_installation(db)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    // An absent local folder record must never reopen a former draft folder to search.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    draft_history: Vec<String>,
    mailbox: String,
    password: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    suggestions: Vec<PermissionSuggestions>,
}

struct Account {
    subject: String,
    credential: Credential,
}

impl Account {
    fn by_mailbox(
        db: &Transaction<'_>,
        keys: &AccountKeys,
        address: &str,
    ) -> Result<Option<Self>, LedgerUnavailable> {
        let key = keys.mailbox_key(address)?;
        let row = db
            .query_row(
                "SELECT subject, credential FROM account WHERE mailbox_key=?",
                [key.as_ref()],
                |row| Ok((row.get::<_, String>(0)?, row.get(1)?)),
            )
            .optional()?;
        row.map(|(subject, record)| Self::open(keys, subject, key.as_ref(), record))
            .transpose()
    }

    fn by_subject(
        db: &Transaction<'_>,
        keys: &AccountKeys,
        subject: String,
    ) -> Result<Self, LedgerUnavailable> {
        let (key, record) = Self::stored_by_subject(db, &subject)?;
        Self::open(keys, subject, &key, record)
    }

    fn stored_by_subject(
        db: &Transaction<'_>,
        subject: &str,
    ) -> Result<(Vec<u8>, Vec<u8>), LedgerUnavailable> {
        Ok(db.query_row(
            "SELECT mailbox_key, credential FROM account WHERE subject=?",
            [subject],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?)
    }

    fn open(
        keys: &AccountKeys,
        subject: String,
        key: &[u8],
        record: Vec<u8>,
    ) -> Result<Self, LedgerUnavailable> {
        let credential: Credential = keys.open(("credential", &subject, key), record)?;
        if !is_canonical_32_byte_base64url(&subject)
            || !valid_mailbox(&credential.mailbox)
            || !valid_password(&credential.password)
        {
            return Err(LedgerUnavailable);
        }
        keys.verify(("mailbox", &credential.mailbox), key)?;
        Ok(Self {
            subject,
            credential,
        })
    }

    fn remember_draft(
        db: &Transaction<'_>,
        keys: &AccountKeys,
        subject: &str,
        draft_id: String,
    ) -> Result<(), LedgerUnavailable> {
        let mut account = Self::by_subject(db, keys, subject.to_owned())?;
        if account.credential.draft_history.contains(&draft_id) {
            return Ok(());
        }
        // Leave space for the maximum credential when a password is replaced.
        if account.credential.draft_history.len() >= 128 {
            return Err(LedgerUnavailable);
        }
        account.credential.draft_history.push(draft_id);
        account.save_credential(db, keys)
    }

    fn save_credential(
        &mut self,
        db: &Transaction<'_>,
        keys: &AccountKeys,
    ) -> Result<(), LedgerUnavailable> {
        let key = keys.mailbox_key(&self.credential.mailbox)?;
        let fields = ("credential", &self.subject, key.as_ref());
        let mut record = keys.seal(fields, &self.credential)?;
        // Draft history and the credential take precedence over suggestions.
        if record.len() > CREDENTIAL_LIMIT && !self.credential.suggestions.is_empty() {
            self.credential.suggestions.clear();
            record = keys.seal(fields, &self.credential)?;
        }
        if db.execute(
            "UPDATE account SET credential=? WHERE subject=?",
            params![record, self.subject],
        )? != 1
        {
            return Err(LedgerUnavailable);
        }
        Ok(())
    }

    fn install(
        db: &Transaction<'_>,
        keys: &AccountKeys,
        mailbox: String,
        password: &str,
        prior: Option<Self>,
    ) -> Result<String, LedgerUnavailable> {
        let draft_history = prior
            .as_ref()
            .map(|a| a.credential.draft_history.clone())
            .unwrap_or_default();
        if let Some(prior) = prior {
            // Discard the old binding before inserting the replacement. If
            // any part of approval fails, the transaction restores it all.
            db.execute(
                "DELETE FROM authorization_code WHERE code_hash IN (
                    SELECT code_hash FROM account_authorization WHERE subject=?
                )",
                [&prior.subject],
            )?;
            db.execute(
                "DELETE FROM session WHERE session_id IN (
                    SELECT session_id FROM account_session WHERE subject=?
                )",
                [&prior.subject],
            )?;
            db.execute("DELETE FROM account WHERE subject=?", [&prior.subject])?;
        } else {
            let count: i64 = db.query_row("SELECT count(*) FROM account", [], |row| row.get(0))?;
            if count >= ACCOUNT_LIMIT {
                return Err(LedgerUnavailable);
            }
        }
        let subject = nonce()?;
        let key = keys.mailbox_key(&mailbox)?;
        let credential = Credential {
            draft_history,
            mailbox,
            password: password.to_owned(),
            suggestions: Vec::new(),
        };
        let record = keys.seal(("credential", &subject, key.as_ref()), credential)?;
        db.execute(
            "INSERT INTO account VALUES (?, ?, ?)",
            params![subject, key.as_ref(), record],
        )?;
        Ok(subject)
    }
}

fn valid_mailbox(value: &str) -> bool {
    crate::imap::mailbox_login(value) && !value.bytes().any(|b| b.is_ascii_uppercase())
}

pub(super) fn valid_password(value: &str) -> bool {
    !value.is_empty() && value.len() <= PASSWORD_LIMIT && !value.chars().any(char::is_control)
}
