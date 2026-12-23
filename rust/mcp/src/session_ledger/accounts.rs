// SPDX-License-Identifier: AGPL-3.0-only

//! Credentials and interactive connections for the configured Mailcow server.

mod review;
mod tokens;

use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    hkdf::{HKDF_SHA256, Salt},
    hmac::{self, HMAC_SHA256},
    rand::{SecureRandom, SystemRandom},
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use super::{LedgerUnavailable, connection::nonce};
use crate::authorization::browser::is_canonical_32_byte_base64url;

const NONCE_LENGTH: usize = 12;
const PASSWORD_LIMIT: usize = 1024;
const ACCOUNT_LIMIT: i64 = 4096;

pub(crate) struct AccountReview {
    pub cookie: String,
    pub csrf: String,
    pub remaining: i64,
    pub has_credential: bool,
}

pub(crate) struct AccountReviewCheck {
    pub mailbox: String,
    pub password: Option<String>,
    review_hash: String,
}

pub(crate) struct AccountApproval<'a> {
    pub password: Option<&'a str>,
    pub list: bool,
    pub body: bool,
}

pub(crate) struct AccountDecision {
    pub code: Option<String>,
    pub state: Option<String>,
}

pub(crate) struct AccountAccess {
    pub subject: String,
    pub session_id: String,
    pub mailbox: String,
    pub password: String,
    pub list: bool,
    pub body: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Permissions {
    list: bool,
    body: bool,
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
    mailbox: String,
    password: String,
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
        let (key, record): (Vec<u8>, Vec<u8>) = db.query_row(
            "SELECT mailbox_key, credential FROM account WHERE subject=?",
            [&subject],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        Self::open(keys, subject, &key, record)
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

    fn install(
        db: &Transaction<'_>,
        keys: &AccountKeys,
        mailbox: String,
        password: &str,
        prior: Option<Self>,
    ) -> Result<String, LedgerUnavailable> {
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
            mailbox,
            password: password.to_owned(),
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

fn valid_password(value: &str) -> bool {
    !value.is_empty() && value.len() <= PASSWORD_LIMIT && !value.chars().any(char::is_control)
}
