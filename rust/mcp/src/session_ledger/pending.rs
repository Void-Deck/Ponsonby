// SPDX-License-Identifier: AGPL-3.0-only

//! Ponsonby browser_authorization rows for the mailbox holder profile.

use super::{
    LedgerUnavailable, SessionLedger,
    connection::DraftOffer,
    hash_fields,
    mail_consent::{MailOffer, StockOffer},
    sha256_hex,
};
use crate::authorization::AuthorizationRequest;
use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    digest::{Digest, SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use rusqlite::{OptionalExtension, params};
use serde_json::json;

const LIFETIME: i64 = 300;
const MAX_PENDING: i64 = 256;
// Reserve the rest of the shared queue for assistant sign-ins. The overview
// has a public starting link and must not fill the pending table on its own.
const OVERVIEW_ADMISSION_LIMIT: i64 = 32;
const MAX_REQUEST: usize = 8192;
// Bounded encrypted discovery metadata for an interactive account only.
// The limits for untrusted form fields and other pending requests are unchanged.
const MAX_DISCOVERY: usize = 32768;

// Preserve the original offer budget. A staged credential adds only its
// JSON field and escaped bytes, within the existing discovery read limit.
pub(super) fn review_limit(mail: Option<&MailOffer>) -> usize {
    let Some(password) = mail.and_then(|offer| offer.prepared_password.as_deref()) else {
        return MAX_REQUEST;
    };
    let extra = r#","preparedPassword":"#.len() + json!(password).to_string().len();
    (MAX_REQUEST + extra).min(MAX_DISCOVERY)
}

fn sealed_limit(phase: &str) -> usize {
    if phase == "account-consent" {
        MAX_DISCOVERY
    } else {
        MAX_REQUEST
    }
}
const IV: usize = 12;
const TAG: usize = 16;
pub(super) const READ_LIMIT: i64 = (IV + TAG + MAX_DISCOVERY + 1) as i64;

pub(crate) struct BrowserProof<'a> {
    pub state: &'a str,
    pub token: &'a str,
}

pub(super) struct ConsentPayload<'a> {
    pub revision: &'a str,
    pub offers_notifications: bool,
    pub draft_offer: Option<&'a DraftOffer>,
    pub mail_offer: Option<&'a MailOffer>,
    pub stock_offer: Option<&'a StockOffer>,
}

impl BrowserProof<'_> {
    fn secret(&self, purpose: &str) -> Result<Digest, LedgerUnavailable> {
        let fields = ["ponsonby/sign-in/v1", purpose, self.state, self.token];
        let serialized = serde_json::to_vec(&fields).map_err(|_| LedgerUnavailable)?;
        Ok(digest(&SHA256, &serialized))
    }

    pub(crate) fn verifier(&self) -> Result<String, LedgerUnavailable> {
        Ok(BASE64_URL_SAFE_NO_PAD.encode(self.secret("pkce")?))
    }

    pub(super) fn csrf(&self) -> Result<String, LedgerUnavailable> {
        Ok(BASE64_URL_SAFE_NO_PAD.encode(self.secret("consent-csrf")?))
    }
    pub(crate) fn accepts_csrf(&self, csrf: &str) -> bool {
        use subtle::ConstantTimeEq;
        self.secret("consent-csrf").is_ok_and(|secret| {
            let expected = BASE64_URL_SAFE_NO_PAD.encode(secret);
            bool::from(expected.as_bytes().ct_eq(csrf.as_bytes()))
        })
    }

    fn key(&self, holder: &str, phase: &str) -> Result<LessSafeKey, LedgerUnavailable> {
        let purpose = serde_json::to_string(&[holder, phase]).map_err(|_| LedgerUnavailable)?;
        let key = UnboundKey::new(&AES_256_GCM, self.secret(&purpose)?.as_ref())
            .map_err(|_| LedgerUnavailable)?;
        Ok(LessSafeKey::new(key))
    }

    pub(super) fn seal(
        &self,
        holder: &str,
        request: &AuthorizationRequest<'_>,
        consent: Option<ConsentPayload<'_>>,
    ) -> Result<Vec<u8>, LedgerUnavailable> {
        let fields = vec![
            json!(request.client_id()),
            json!(request.redirect_uri()),
            json!(request.code_challenge()),
            json!(request.resource()),
            json!(request.scope()),
            json!(request.client_state()),
        ];
        match consent {
            Some(consent) => self.seal_review(holder, fields, consent),
            None => self.seal_fields(holder, "authorization", fields),
        }
    }

    pub(super) fn seal_review(
        &self,
        holder: &str,
        mut fields: Vec<serde_json::Value>,
        consent: ConsentPayload<'_>,
    ) -> Result<Vec<u8>, LedgerUnavailable> {
        let ConsentPayload {
            revision,
            offers_notifications,
            draft_offer,
            mail_offer,
            stock_offer,
        } = consent;
        fields.push(json!(revision));
        if draft_offer.is_some()
            || mail_offer.is_some()
            || stock_offer.is_some()
            || offers_notifications
        {
            fields.extend([json!(draft_offer), json!(stock_offer), json!(mail_offer)]);
        }
        if offers_notifications {
            fields.push(json!(true));
        }
        self.seal_bounded(holder, "consent", fields, review_limit(mail_offer))
    }

    pub(super) fn seal_fields(
        &self,
        holder: &str,
        phase: &str,
        fields: Vec<serde_json::Value>,
    ) -> Result<Vec<u8>, LedgerUnavailable> {
        self.seal_bounded(holder, phase, fields, sealed_limit(phase))
    }

    fn seal_bounded(
        &self,
        holder: &str,
        phase: &str,
        fields: Vec<serde_json::Value>,
        limit: usize,
    ) -> Result<Vec<u8>, LedgerUnavailable> {
        let mut record = vec![0; IV + TAG];
        serde_json::to_writer(&mut record, &fields).map_err(|_| LedgerUnavailable)?;
        if record.len() > IV + TAG + limit {
            return Err(LedgerUnavailable);
        }
        let mut iv = [0; IV];
        SystemRandom::new()
            .fill(&mut iv)
            .map_err(|_| LedgerUnavailable)?;
        // Ponsonby places the detached tag between the IV and ciphertext.
        let tag = self
            .key(holder, phase)?
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(iv),
                Aad::empty(),
                &mut record[IV + TAG..],
            )
            .map_err(|_| LedgerUnavailable)?;
        record[..IV].copy_from_slice(&iv);
        record[IV..IV + TAG].copy_from_slice(tag.as_ref());
        Ok(record)
    }

    pub(super) fn open<'r>(
        &self,
        holder: &str,
        phase: &str,
        record: &'r mut [u8],
    ) -> Result<&'r [u8], LedgerUnavailable> {
        // RecordedReview checks the precise limit after authentication.
        let limit = if phase == "consent" {
            MAX_DISCOVERY
        } else {
            sealed_limit(phase)
        };
        if !(IV + TAG + 1..=IV + TAG + limit).contains(&record.len()) {
            return Err(LedgerUnavailable);
        }
        let (iv, body) = record.split_at_mut(IV);
        let nonce = Nonce::try_assume_unique_for_key(iv).map_err(|_| LedgerUnavailable)?;
        body.rotate_left(TAG);
        let plaintext = self
            .key(holder, phase)?
            .open_in_place(nonce, Aad::empty(), body)
            .map_err(|_| LedgerUnavailable)?;
        Ok(plaintext)
    }
}

impl SessionLedger {
    pub(crate) fn begin_login(
        &self,
        proof: &BrowserProof<'_>,
        request: &AuthorizationRequest<'_>,
        now: impl FnOnce() -> i64,
    ) -> Result<i64, LedgerUnavailable> {
        let record = proof.seal(&self.holder, request, None)?;
        self.save_login(proof, record, MAX_PENDING, now)
    }

    pub(crate) fn begin_connections(
        &self,
        proof: &BrowserProof<'_>,
        issuer: &str,
        origin: &str,
        client_id: &str,
        now: impl FnOnce() -> i64,
    ) -> Result<i64, LedgerUnavailable> {
        // The four fields cannot be mistaken for an assistant's six-field
        // authorization request. Only the sealed record selects this view.
        let record = proof.seal_fields(
            &self.holder,
            "authorization",
            vec![
                json!("connections-v1"),
                json!(issuer),
                json!(origin),
                json!(client_id),
            ],
        )?;
        self.save_login(proof, record, OVERVIEW_ADMISSION_LIMIT, now)
    }

    fn save_login(
        &self,
        proof: &BrowserProof<'_>,
        record: Vec<u8>,
        admission_limit: i64,
        now: impl FnOnce() -> i64,
    ) -> Result<i64, LedgerUnavailable> {
        let state = hash_fields(&[&self.holder, "state", proof.state])?;
        let browser = sha256_hex(proof.token.as_bytes())?;
        self.file.write_request(&self.holder, |db| {
            let now = now();
            purge_expired(db, now)?;
            let expires = now.checked_add(LIFETIME).ok_or(LedgerUnavailable)?;
            let count: i64 =
                db.query_row("SELECT count(*) FROM browser_authorization", [], |row| {
                    row.get(0)
                })?;
            if count >= admission_limit {
                return Err(LedgerUnavailable);
            }
            super::storage::require_active_request()?;
            db.execute(
                "INSERT INTO browser_authorization(state_hash, browser_hash, request, expires_at)
                        VALUES (?, ?, ?, ?)",
                params![state, browser, record, expires],
            )?;
            Ok(LIFETIME)
        })
    }

    pub(crate) fn consume_login<T>(
        &self,
        proof: &BrowserProof<'_>,
        now: impl FnOnce() -> i64,
        restore: impl FnOnce(&[u8]) -> Result<Option<T>, LedgerUnavailable>,
    ) -> Result<Option<(T, i64)>, LedgerUnavailable> {
        let state = hash_fields(&[&self.holder, "state", proof.state])?;
        let browser = sha256_hex(proof.token.as_bytes())?;
        self.file.write_request(&self.holder, |db| {
            let now = now();
            // Use the stored deadline even if the clock has stepped back.
            // Once observed expired, a request cannot become live again.
            purge_expired(db, now)?;
            let row = db.query_row(
                "SELECT substr(request, 1, ?), expires_at FROM browser_authorization
                 WHERE state_hash = ? AND browser_hash = ? AND request IS NOT NULL AND expires_at > ?",
                params![READ_LIMIT, state, browser, now],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?)),
            ).optional()?;
            let Some((mut record, expires)) = row else { return Ok(None) };
            let Some(request) = restore(proof.open(&self.holder, "authorization", &mut record)?)? else {
                return Ok(None);
            };
            // Keep the spent marker. Consent must find it after the upstream
            // exchange, and withdrawal during that exchange can still remove it.
            super::storage::require_active_request()?;
            let changed = db.execute(
                "UPDATE browser_authorization SET request = NULL WHERE state_hash = ?", [state],
            )?;
            if changed != 1 {
                return Err(LedgerUnavailable);
            }
            Ok(Some((request, expires)))
        })
    }
}

/// Stop unfinished holder approvals after an explicit withdrawal.
/// A browser login whose mailbox has not been verified is still eligible
/// for withdrawal, as are frozen holder reviews and draft claims.
pub(super) fn retire_browser_transactions(
    db: &rusqlite::Transaction<'_>,
) -> Result<(), LedgerUnavailable> {
    let sql = if super::storage::has_mixed_schema(db)? {
        "DELETE FROM browser_authorization WHERE account_review IS NULL"
    } else {
        "DELETE FROM browser_authorization"
    };
    db.execute(sql, [])?;
    Ok(())
}

pub(super) fn purge_expired(
    db: &rusqlite::Transaction<'_>,
    now: i64,
) -> Result<(), LedgerUnavailable> {
    if now <= 0 {
        return Err(LedgerUnavailable);
    }
    db.execute(
        "DELETE FROM browser_authorization WHERE expires_at <= ?",
        [now],
    )?;
    Ok(())
}
