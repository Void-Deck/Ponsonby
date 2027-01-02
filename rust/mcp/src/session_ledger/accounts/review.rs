// SPDX-License-Identifier: AGPL-3.0-only

use rusqlite::{Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{
    Account, AccountApproval, AccountDecision, AccountKeys, AccountReview, AccountReviewCheck,
    PreparedReview, suggestions::ApprovalEvidence, tokens::CodeApproval, valid_mailbox,
    valid_password,
};
use crate::{
    account_folders::DraftCreation,
    authorization::AuthorizationRequest,
    session_ledger::{
        LedgerUnavailable, NotificationChoices,
        connection::{Connection, Offer, nonce},
        pending::{self, BrowserProof},
        sha256_hex,
    },
};

const PHASE: &str = "account-consent";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReviewOffer {
    request: Offer,
    mailbox: String,
    subject: Option<String>,
    expires: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prepared: Option<PreparedReview>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    alerts: Option<AlertReview>,
}

// Keep edits on the sealed, short-lived review. A failed discovery can
// hide checkboxes without indicating that the holder cleared them.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AlertReview {
    offered: bool,
    inbox: bool,
    calendar: Option<CalendarAlerts>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CalendarAlerts {
    offer: String,
    reminders: bool,
    task_changes: bool,
    appointment_changes: bool,
}

impl AlertReview {
    fn recheck(
        &mut self,
        prior: Option<&PreparedReview>,
        submitted: NotificationChoices,
        saved: Option<&super::PermissionSuggestions>,
        offered: bool,
    ) -> NotificationChoices {
        if self.offered {
            self.inbox = submitted.inbox();
            // The authenticated calendar ID includes the collection and ceiling.
            if let Some(alerts) = &mut self.calendar
                && prior.is_some_and(|view| view.calendars.contains(&alerts.offer))
            {
                *alerts = CalendarAlerts::new(alerts.offer.clone(), submitted);
            }
        }
        self.offered = offered;
        let Some((saved, calendar)) = saved.and_then(|s| Some((s, s.calendar.as_ref()?))) else {
            return NotificationChoices::from_checks(self.inbox, false, false, false);
        };
        if self
            .calendar
            .as_ref()
            .is_none_or(|prior| prior.offer != calendar.offer)
        {
            self.calendar = Some(CalendarAlerts::new(
                calendar.offer.clone(),
                saved.connection().notifications,
            ));
        }
        NotificationChoices::from_checks(
            self.inbox,
            self.calendar.as_ref().is_some_and(|a| a.reminders),
            self.calendar.as_ref().is_some_and(|a| a.task_changes),
            self.calendar
                .as_ref()
                .is_some_and(|a| a.appointment_changes),
        )
    }
}

impl CalendarAlerts {
    fn new(offer: String, choices: NotificationChoices) -> Self {
        Self {
            offer,
            reminders: choices.reminders(),
            task_changes: choices.tasks(),
            appointment_changes: choices.appointment_changes(),
        }
    }
}

impl Connection<'_> {
    pub(crate) fn begin_account_review(
        &self,
        login: &BrowserProof<'_>,
        request: &AuthorizationRequest<'_>,
        expires: i64,
        mailbox: &str,
    ) -> Result<Option<AccountReview>, LedgerUnavailable> {
        let keys = self.account_keys()?;
        if !self.is_account_mailbox(mailbox) {
            return Err(LedgerUnavailable);
        }
        let offer = Offer::new(request, self.revision, self.offers_notifications);
        if !self.matches(&offer) {
            return Ok(None);
        }

        let cookie = nonce()?;
        let state = self.state(login.state)?;
        let original = sha256_hex(login.token.as_bytes())?;
        let holder = &self.ledger.holder;
        self.ledger.file.write_request(holder, |db| {
            let now = self.clock()?;
            pending::purge_expired(db, now)?;
            if !self.is_login_current(db, &state, &original, expires, now)? {
                return Ok(None);
            }
            keys.verify_installation(db)?;
            let account = Account::by_mailbox(db, &keys, mailbox)?;
            let subject = account.as_ref().map(|account| account.subject.clone());
            let has_credential = subject.is_some();
            let suggestions = match account {
                Some(account) => self.account_review_suggestions(db, &keys, account, None)?,
                None => None,
            };
            let proof = BrowserProof {
                state: login.state,
                token: &cookie,
            };
            let csrf = proof.csrf()?;
            let sealed = proof.seal_fields(
                holder,
                PHASE,
                vec![json!(ReviewOffer {
                    request: offer,
                    mailbox: mailbox.to_owned(),
                    subject,
                    expires,
                    prepared: None,
                    alerts: None,
                })],
            )?;
            let now = self.clock()?;
            if expires <= now {
                return Ok(None);
            }
            let store = if self.ledger.is_migrated() {
                "UPDATE browser_authorization SET browser_hash=?, request=?, account_review=1
                 WHERE state_hash=? AND browser_hash=? AND request IS NULL AND expires_at=?"
            } else {
                "UPDATE browser_authorization SET browser_hash=?, request=?
                 WHERE state_hash=? AND browser_hash=? AND request IS NULL AND expires_at=?"
            };
            let changed = db.execute(
                store,
                params![self.cookie(&cookie)?, sealed, state, original, expires],
            )?;
            Ok((changed == 1).then_some(AccountReview {
                cookie,
                csrf,
                remaining: expires - now,
                has_credential,
                reviewed_alerts: NotificationChoices::NONE,
                offers_notifications: self.offers_notifications,
                suggestions,
            }))
        })
    }

    pub(crate) fn is_account_review(
        &self,
        proof: &BrowserProof<'_>,
    ) -> Result<bool, LedgerUnavailable> {
        if !self.ledger.is_migrated() {
            return Ok(self.ledger.is_server());
        }
        self.ledger.file.read(&self.ledger.holder, |db| {
            let state = self.state(proof.state)?;
            let Some(mut record) = self.read_review_record(db, proof, &state, self.clock()?)?
            else {
                return Ok(false);
            };
            // A tampered marker cannot preserve a usable holder review
            // through withdrawal or dispatch either review to the other path.
            let phase = if record.account { PHASE } else { "consent" };
            proof.open(&self.ledger.holder, phase, &mut record.sealed)?;
            Ok(record.account)
        })
    }

    pub(crate) fn inspect_account_review(
        &self,
        proof: &BrowserProof<'_>,
    ) -> Result<Option<AccountReviewCheck>, LedgerUnavailable> {
        let keys = self.account_keys()?;
        self.ledger.file.read(&self.ledger.holder, |db| {
            let now = self.clock()?;
            let state = self.state(proof.state)?;
            let Some((offer, review_hash, expiry)) = self.account_review(db, proof, &state, now)?
            else {
                return Ok(None);
            };
            if offer.request.revision != self.revision {
                return Ok(None);
            }
            keys.verify_installation(db)?;
            let account = Account::by_mailbox(db, &keys, &offer.mailbox)?;
            if !offer.matches_account(account.as_ref()) || expiry <= self.clock()? {
                return Ok(None);
            }
            self.ledger.file.verify_connection(db)?;
            Ok(Some(AccountReviewCheck {
                offline: offer.request.scope == crate::session_ledger::OFFLINE,
                prepared: offer.prepared,
                mailbox: offer.mailbox,
                draft_history: account
                    .as_ref()
                    .map(|a| a.credential.draft_history.clone())
                    .unwrap_or_default(),
                password: account.map(|account| account.credential.password),
                review_hash,
            }))
        })
    }

    /// Rotate the proof without extending its lifetime. Only the browser
    /// holding the new cookie can recover the pending discovery results.
    pub(crate) fn prepare_account_review(
        &self,
        proof: &BrowserProof<'_>,
        checked: &AccountReviewCheck,
        prepared: &PreparedReview,
        submitted: NotificationChoices,
    ) -> Result<Option<AccountReview>, LedgerUnavailable> {
        self.rotate_account_review(proof, checked, Some((prepared, submitted)))
    }

    pub(crate) fn retry_account_review(
        &self,
        proof: &BrowserProof<'_>,
        checked: &AccountReviewCheck,
    ) -> Result<Option<AccountReview>, LedgerUnavailable> {
        self.rotate_account_review(proof, checked, None)
    }

    fn rotate_account_review(
        &self,
        proof: &BrowserProof<'_>,
        checked: &AccountReviewCheck,
        discovery: Option<(&PreparedReview, NotificationChoices)>,
    ) -> Result<Option<AccountReview>, LedgerUnavailable> {
        let keys = self.account_keys()?;
        let holder = &self.ledger.holder;
        self.ledger.file.write_request(holder, |db| {
            let state = self.state(proof.state)?;
            let Some((mut offer, hash, expiry)) =
                self.account_review(db, proof, &state, self.clock()?)?
            else {
                return Ok(None);
            };
            keys.verify_installation(db)?;
            let account = Account::by_mailbox(db, &keys, &offer.mailbox)?;
            let invalid_password = discovery.is_some_and(|(prepared, _)| {
                prepared
                    .password
                    .as_deref()
                    .is_some_and(|p| !valid_password(p))
            });
            if hash != checked.review_hash
                || offer.request.revision != self.revision
                || !offer.matches_account(account.as_ref())
                || invalid_password
            {
                return Ok(None);
            }
            let cookie = nonce()?;
            let next = BrowserProof {
                state: proof.state,
                token: &cookie,
            };
            let csrf = next.csrf()?;
            let has_credential = account.is_some();
            let suggestions = if let Some(account) = account.filter(|account| {
                discovery.is_none_or(|(prepared, _)| {
                    prepared.password.is_none()
                        && account.credential.draft_history == checked.draft_history
                })
            }) {
                let calendars = discovery.map(|(prepared, _)| prepared.calendars.as_slice());
                self.account_review_suggestions(db, &keys, account, calendars)?
            } else {
                None
            };
            let offers_notifications =
                offer.request.offers_notifications && self.offers_notifications;
            let reviewed_alerts = match discovery {
                Some((prepared, submitted)) => {
                    let alerts = offer
                        .alerts
                        .get_or_insert(AlertReview {
                            offered: offer.request.offers_notifications,
                            inbox: false,
                            calendar: None,
                        })
                        .recheck(
                            offer.prepared.as_ref(),
                            submitted,
                            suggestions.as_ref(),
                            offers_notifications,
                        );
                    offer.prepared = Some(prepared.clone());
                    alerts
                }
                None => {
                    offer.prepared = None;
                    offer.alerts = None;
                    NotificationChoices::NONE
                }
            };
            let sealed = next.seal_fields(holder, PHASE, vec![json!(offer)])?;
            let remaining = expiry - self.clock()?;
            if remaining <= 0 {
                return Ok(None);
            }
            let updated = db.execute(
                "UPDATE browser_authorization SET browser_hash=?, request=?
                 WHERE state_hash=? AND browser_hash=? AND expires_at=?",
                params![
                    self.cookie(&cookie)?,
                    sealed,
                    state,
                    self.cookie(proof.token)?,
                    expiry
                ],
            )?;
            Ok((updated == 1).then_some(AccountReview {
                cookie,
                csrf,
                remaining,
                has_credential,
                reviewed_alerts,
                offers_notifications,
                suggestions,
            }))
        })
    }

    fn accepts_account_approval(&self, request: &Offer, approval: &AccountApproval<'_>) -> bool {
        let permissions = &approval.permissions;
        let alerts = approval.notifications;
        let calendar = permissions.calendar.choice();
        permissions.inbox(&self.grants).is_some()
            && (!approval.renew || request.scope == crate::authorization::INTERACTIVE)
            && self.accepts_notifications(request, approval.renew, alerts)
            && (!alerts.inbox() || permissions.list)
            && (!alerts.tasks() || calendar.is_some_and(|choice| choice.task_categories.is_some()))
            && (!alerts.requires_details() || calendar.is_some_and(|choice| choice.details))
    }

    /// Order a durable local reservation with denial and other approvals.
    /// The caller releases all locks before sending CREATE to Mailcow.
    pub(crate) fn claim_account_draft_creation(
        &self,
        proof: &BrowserProof<'_>,
        checked: &AccountReviewCheck,
        approval: &AccountApproval<'_>,
        requested: DraftCreation,
        claim: impl FnOnce() -> Option<String>,
    ) -> Result<Option<String>, LedgerUnavailable> {
        let keys = self.account_keys()?;
        self.ledger.file.write_request(&self.ledger.holder, |db| {
            let state = self.state(proof.state)?;
            let Some((offer, review_hash, expiry)) =
                self.account_review(db, proof, &state, self.clock()?)?
            else {
                return Ok(None);
            };
            let offered = offer
                .prepared
                .as_ref()
                .and_then(|review| review.mail.as_ref())
                .and_then(|mail| mail.creation);
            if checked.review_hash != review_hash
                || offer.request.revision != self.revision
                || checked.mailbox != offer.mailbox
                || !offered.is_some_and(|choice| choice.permits(requested))
                || approval.permissions.mail.draft.is_some()
                || !self.accepts_account_approval(&offer.request, approval)
            {
                return Ok(None);
            }
            keys.verify_installation(db)?;
            let prior = Account::by_mailbox(db, &keys, &offer.mailbox)?;
            if !offer.matches_account(prior.as_ref())
                || prior
                    .as_ref()
                    .is_some_and(|a| a.credential.draft_history != checked.draft_history)
                || !approval.password.map_or(prior.is_some(), valid_password)
                || expiry <= self.clock()?
            {
                return Ok(None);
            }
            Ok(claim())
        })
    }

    pub(crate) fn decide_account(
        &self,
        proof: &BrowserProof<'_>,
        decision: Option<(&AccountReviewCheck, AccountApproval<'_>)>,
        prepare_draft: impl FnOnce(&str, &crate::account_folders::AccountDraftChoice) -> Option<String>,
    ) -> Result<Option<AccountDecision>, LedgerUnavailable> {
        let keys = self.account_keys()?;
        let approving = decision.is_some();
        self.ledger.file.write_checked(
            &self.ledger.holder,
            || approving,
            |db| {
                let now = self.clock()?;
                pending::purge_expired(db, now)?;
                let state = self.state(proof.state)?;
                let Some((offer, review_hash, expiry)) =
                    self.account_review(db, proof, &state, now)?
                else {
                    return Ok(None);
                };
                keys.verify_installation(db)?;
                if db.execute(
                    "DELETE FROM browser_authorization WHERE state_hash=?",
                    [state],
                )? != 1
                {
                    return Err(LedgerUnavailable);
                }
                let Some((checked, approval)) = decision else {
                    return Ok(Some(AccountDecision {
                        code: None,
                        state: offer.request.downstream,
                    }));
                };

                let valid_review =
                    checked.review_hash == review_hash && offer.request.revision == self.revision;
                let mail = &approval.permissions.mail;
                let opted_into_send_requests = mail.send_request_destination().is_some();
                let prepared = offer.prepared.as_ref();
                let permits_sending = self.ledger.mailbox_owners()
                    && prepared
                        .and_then(|review| review.mail.as_ref())
                        .is_some_and(|offered| {
                            offered.offers_send_requests() && offered.permits_submission(mail)
                        });
                if !valid_review
                    || approval.permissions.is_empty()
                    || !self.accepts_account_approval(&offer.request, &approval)
                    || !mail.is_valid()
                    || (opted_into_send_requests && !permits_sending)
                {
                    return Ok(None);
                }
                let prior = Account::by_mailbox(db, &keys, &offer.mailbox)?;
                let now = self.clock()?;
                if !offer.matches_account(prior.as_ref()) || expiry <= now {
                    return Ok(None);
                }
                if prior
                    .as_ref()
                    .is_some_and(|a| a.credential.draft_history != checked.draft_history)
                {
                    return Ok(None);
                }
                let subject = match approval.password {
                    Some(password) if valid_password(password) => {
                        Account::install(db, &keys, offer.mailbox, password, prior)?
                    }
                    Some(_) => return Ok(None),
                    None => {
                        let Some(prior) = prior else {
                            return Ok(None);
                        };
                        prior.subject
                    }
                };
                // No network calls here. Prepare local storage only once the
                // transaction has consumed this exact unexpired approval.
                if let Some(choice) = &approval.permissions.mail.draft {
                    let id = prepare_draft(&checked.mailbox, choice).ok_or(LedgerUnavailable)?;
                    Account::remember_draft(db, &keys, &subject, id)?;
                }
                let permissions = approval.permissions;
                let evidence = ApprovalEvidence {
                    mail_policy: if permissions.mail.is_empty() {
                        None
                    } else {
                        Some(
                            prepared
                                .and_then(|p| p.mail.as_ref())
                                .ok_or(LedgerUnavailable)?
                                .policy
                                .clone(),
                        )
                    },
                    calendar_offer: approval.calendar_offer.map(str::to_owned),
                };
                let code = self.issue_account_code(
                    db,
                    &keys,
                    now,
                    self.approve_code(&offer.request, approval.renew, approval.notifications)?,
                    subject,
                    CodeApproval::new(permissions, evidence),
                )?;
                Ok(Some(AccountDecision {
                    code: Some(code),
                    state: offer.request.downstream,
                }))
            },
        )
    }

    pub(super) fn account_keys(&self) -> Result<AccountKeys, LedgerUnavailable> {
        if !self.ledger.accepts_accounts() {
            return Err(LedgerUnavailable);
        }
        AccountKeys::derive(&self.ledger.holder, self.mail_key)
    }

    fn is_account_mailbox(&self, mailbox: &str) -> bool {
        valid_mailbox(mailbox) && !self.ledger.uses_original_consent(mailbox)
    }

    fn account_review(
        &self,
        db: &Transaction<'_>,
        proof: &BrowserProof<'_>,
        state: &str,
        now: i64,
    ) -> Result<Option<(ReviewOffer, String, i64)>, LedgerUnavailable> {
        let Some(mut record) = self
            .read_review_record(db, proof, state, now)?
            .filter(|record| record.account)
        else {
            return Ok(None);
        };
        let review_hash = sha256_hex(&record.sealed)?;
        let clear = proof.open(&self.ledger.holder, PHASE, &mut record.sealed)?;
        let [offer]: [ReviewOffer; 1] =
            serde_json::from_slice(clear).map_err(|_| LedgerUnavailable)?;
        if offer.expires != record.expires_at {
            return Err(LedgerUnavailable);
        }
        if !self.matches(&offer.request) || !self.is_account_mailbox(&offer.mailbox) {
            return Ok(None);
        }
        Ok(Some((offer, review_hash, record.expires_at)))
    }
}

impl ReviewOffer {
    fn matches_account(&self, account: Option<&Account>) -> bool {
        self.subject.as_deref() == account.map(|account| account.subject.as_str())
    }
}
