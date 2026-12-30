// SPDX-License-Identifier: AGPL-3.0-only

//! A Mailcow login can review, then withdraw one existing session. Each
//! transition consumes an encrypted browser record under the ledger lock.
//! Controls have a separate purpose, cookie and state from OAuth consent.

mod sessions;

use super::{Account, valid_mailbox};
use crate::session_ledger::{
    LedgerUnavailable,
    connection::{Connection, nonce},
    hash_fields, mail_consent,
    pending::{self, BrowserProof},
    sha256_hex,
};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
pub(crate) use sessions::{Access, Card};

const PURPOSE: &str = "connection-controls-v1";

#[derive(Deserialize, Serialize)]
struct View {
    mailbox: String,
    binding: String,
    expires: i64,
    selected: Option<Selection>,
}

#[derive(Deserialize, Serialize)]
struct Selection {
    fingerprint: String,
}

pub(crate) struct Controls {
    pub view: String,
    pub cookie: String,
    pub check: String,
    pub remaining: i64,
}

pub(crate) struct Overview {
    pub cards: Vec<Card>,
    pub controls: Option<Controls>,
}

pub(crate) enum Action<'a> {
    Review(&'a str),
    Disconnect,
    Close,
}

pub(crate) enum Outcome {
    Confirm {
        mailbox: String,
        card: Box<Card>,
        controls: Controls,
    },
    Disconnected,
    Closed,
    Stale,
}

impl Connection<'_> {
    pub(crate) fn connections(
        &self,
        proof: &BrowserProof<'_>,
        expires: i64,
        mailbox: &str,
    ) -> Result<Option<Overview>, LedgerUnavailable> {
        if !valid_mailbox(mailbox) {
            return Err(LedgerUnavailable);
        }
        let holder = &self.ledger.holder;
        self.ledger.file.write_request(holder, |db| {
            let now = self.clock()?;
            let state = self.state(proof.state)?;
            let browser = sha256_hex(proof.token.as_bytes())?;
            if !self.is_login_current(db, &state, &browser, expires, now)? {
                return Ok(None);
            }
            // Reuse this login's admission slot without extending its lifetime.
            db.execute(
                "DELETE FROM browser_authorization WHERE state_hash=?",
                [state],
            )?;
            let Some(owner) = self.owner(db, mailbox)? else {
                return Ok(Some(Overview {
                    cards: vec![],
                    controls: None,
                }));
            };
            let mut cards = self.session_cards(db, &owner, now)?;
            let view = View {
                mailbox: mailbox.to_owned(),
                binding: self.suggestion_binding()?,
                expires,
                selected: None,
            };
            let controls = if cards.is_empty() {
                None
            } else {
                let controls = self.save_view(db, &view)?;
                for card in &mut cards {
                    card.choice = hash_fields(&[&controls.view, &card.fingerprint])?;
                }
                Some(controls)
            };
            Ok(Some(Overview { cards, controls }))
        })
    }

    fn save_view(&self, db: &Transaction<'_>, view: &View) -> Result<Controls, LedgerUnavailable> {
        let state = nonce()?;
        let token = nonce()?;
        let proof = BrowserProof {
            state: &state,
            token: &token,
        };
        let holder = &self.ledger.holder;
        let record = proof.seal_fields(holder, PURPOSE, vec![json!(view)])?;
        let remaining = view.expires - self.clock()?;
        if !(1..=300).contains(&remaining) {
            return Err(LedgerUnavailable);
        }
        db.execute(
            "INSERT INTO browser_authorization(state_hash,browser_hash,request,expires_at)
             VALUES (?, ?, ?, ?)",
            params![
                hash_fields(&[holder, PURPOSE, &state])?,
                sha256_hex(token.as_bytes())?,
                record,
                view.expires
            ],
        )?;
        let check = proof.csrf()?;
        Ok(Controls {
            view: state,
            cookie: token,
            check,
            remaining,
        })
    }

    pub(crate) fn manage_connection(
        &self,
        proof: &BrowserProof<'_>,
        action: Action<'_>,
    ) -> Result<Outcome, LedgerUnavailable> {
        let holder = &self.ledger.holder;
        self.ledger.file.write_request(holder, |db| {
            let now = self.clock()?;
            pending::purge_expired(db, now)?;
            let state = hash_fields(&[holder, PURPOSE, proof.state])?;
            let consume = || {
                if db.execute(
                    "DELETE FROM browser_authorization WHERE state_hash=?",
                    [&state],
                )? != 1
                {
                    return Err(LedgerUnavailable);
                }
                Ok(())
            };
            let row = db
                .query_row(
                    "SELECT substr(request,1,?),expires_at FROM browser_authorization
                 WHERE state_hash=? AND browser_hash=? AND request IS NOT NULL",
                    params![
                        pending::READ_LIMIT,
                        state,
                        sha256_hex(proof.token.as_bytes())?
                    ],
                    |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?)),
                )
                .optional()?;
            let Some((mut record, expires)) = row else {
                return Ok(Outcome::Stale);
            };
            let [mut view] =
                serde_json::from_slice::<[View; 1]>(proof.open(holder, PURPOSE, &mut record)?)
                    .map_err(|_| LedgerUnavailable)?;
            if matches!(action, Action::Close) {
                consume()?;
                return Ok(Outcome::Closed);
            }
            if expires != view.expires || view.binding != self.suggestion_binding()? {
                return Ok(Outcome::Stale);
            }
            let Some(owner) = self.owner(db, &view.mailbox)? else {
                return Ok(Outcome::Stale);
            };
            // Resolve the saved identity again. A row number is only a label,
            // never a selector, even when a different session has expired.
            let cards = self.session_cards(db, &owner, now)?;
            match (action, &view.selected) {
                (Action::Review(choice), None) => {
                    for card in cards {
                        if hash_fields(&[proof.state, &card.fingerprint])? == choice {
                            consume()?;
                            view.selected = Some(Selection {
                                fingerprint: card.fingerprint.clone(),
                            });
                            let controls = self.save_view(db, &view)?;
                            return Ok(Outcome::Confirm {
                                mailbox: view.mailbox,
                                card: Box::new(card),
                                controls,
                            });
                        }
                    }
                    Ok(Outcome::Stale)
                }
                (Action::Disconnect, Some(selected)) => {
                    let Some(card) = cards
                        .iter()
                        .find(|card| card.fingerprint == selected.fingerprint)
                    else {
                        return Ok(Outcome::Stale);
                    };
                    let now = self.clock()?;
                    if now >= expires || now >= card.expires {
                        return Ok(Outcome::Stale);
                    }
                    consume()?;
                    if db.execute("DELETE FROM session WHERE session_id=?", [&card.id])? != 1 {
                        return Err(LedgerUnavailable);
                    }
                    match owner {
                        Owner::Original => {
                            mail_consent::withdraw_suggestions(db, self.mail_key, &card.id)?
                        }
                        Owner::Account(subject) => Account::clear_session_suggestions(
                            db,
                            &self.account_keys()?,
                            &subject,
                            &card.id,
                        )?,
                    }
                    Ok(Outcome::Disconnected)
                }
                _ => Ok(Outcome::Stale),
            }
        })
    }

    fn owner(
        &self,
        db: &Transaction<'_>,
        mailbox: &str,
    ) -> Result<Option<Owner>, LedgerUnavailable> {
        if !self.ledger.is_server() && mailbox.eq_ignore_ascii_case(&self.ledger.mailbox) {
            return Ok(Some(Owner::Original));
        }
        if !self.ledger.accepts_accounts() {
            return Ok(None);
        }
        let keys = self.account_keys()?;
        keys.verify_installation(db)?;
        Ok(Account::by_mailbox(db, &keys, mailbox)?.map(|account| Owner::Account(account.subject)))
    }
}

enum Owner {
    Original,
    Account(String),
}
