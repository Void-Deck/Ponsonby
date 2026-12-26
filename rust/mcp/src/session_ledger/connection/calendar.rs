// SPDX-License-Identifier: AGPL-3.0-only

//! Bind the live combined-calendar observation to an authenticated holder review.

use super::{
    Connection, LedgerUnavailable, MailLedger, Offer, OriginalReviewRestart, RecordedReview,
    Review, nonce,
};
use crate::{
    authorization::{
        canonical_scope,
        consent::{CalendarIntent, Choices, MailIntent},
    },
    calendar_claim::{CalendarClaim, CurrentClaim},
    session_ledger::{
        calendar_consent::CalendarPermissions,
        mail_consent::{
            BrowserMail, CalendarEvidence, CalendarGrant, MailOffer, StockOffer, VerifiedMail,
        },
        pending::{BrowserProof, ConsentPayload},
        sha256_hex,
        storage::require_active_request,
    },
};
use rusqlite::{Transaction, params};

pub(crate) struct CombinedCalendar<'a> {
    pub(crate) claim: &'a CalendarClaim,
    pub(crate) enrollment: &'a str,
    pub(crate) collection: &'a str,
    pub(crate) stock_enrollment: Option<&'a str>,
}

impl CombinedCalendar<'_> {
    fn matches_target(&self, evidence: &CalendarEvidence) -> bool {
        evidence.enrollment == self.enrollment && evidence.collection == self.collection
    }
}

pub(super) enum CurrentCalendar<'a> {
    Anchored { _claim: CurrentClaim<'a> },
    Unclaimed,
}

impl CurrentCalendar<'_> {
    pub(super) fn prepare_commit(&self, db: &Transaction<'_>) -> Result<(), LedgerUnavailable> {
        if matches!(self, Self::Anchored { .. }) {
            // A signed reader may hold the sign-in read lock while waiting
            // for this claim. Roll back a contended commit instead of waiting.
            db.busy_timeout(std::time::Duration::ZERO)?;
        }
        Ok(())
    }
}

#[derive(Eq, PartialEq)]
pub(crate) enum CalendarTarget {
    Combined,
    Existing(String),
}

#[derive(Clone, Copy)]
pub(crate) struct CalendarSubmission<'a> {
    pub(crate) calendar: &'a CalendarIntent,
    pub(crate) mail: &'a MailIntent,
    pub(crate) rights: CalendarPermissions,
}

impl CalendarSubmission<'_> {
    pub(super) fn offered(
        self,
        offer: &MailOffer,
    ) -> Option<&crate::session_ledger::mail_consent::CalendarOption> {
        let CalendarIntent::Selected(id) = self.calendar else {
            return None;
        };
        offer.calendar(id)
    }

    pub(super) fn selection(
        self,
        offer: &MailOffer,
        stock: Option<&StockOffer>,
        observed: Option<&CalendarEvidence>,
    ) -> Option<Option<CalendarGrant>> {
        match self.calendar {
            CalendarIntent::Off
                if offer.has_calendar_picker() && self.rights == CalendarPermissions::default() =>
            {
                return Some(None);
            }
            CalendarIntent::Default
                if offer.has_calendar_picker()
                    && !offer.has_calendar_choices()
                    && self.rights == CalendarPermissions::default() =>
            {
                return Some(None);
            }
            CalendarIntent::Default | CalendarIntent::Selected(_) | CalendarIntent::Off => {}
        }
        let calendar = self.offered(offer)?;
        if offer.needs_calendar_review(&calendar.id) {
            return None;
        }
        let observed = observed?;
        let stock = stock.filter(|_| observed.combined);
        if !calendar.permits(self.rights, stock)
            || !observed.matches(calendar)
            || observed.stock.as_ref() != stock
            || !observed.ceiling.permits(self.rights)
            || (self.rights.task_read && stock.is_none())
        {
            return None;
        }
        Some((self.rights != CalendarPermissions::default()).then(|| observed.grant(self.rights)))
    }

    pub(super) fn mail_is_off(
        self,
        current: &BrowserMail,
        db: &Transaction<'_>,
        now: i64,
        asked_for_mail: bool,
    ) -> Result<bool, LedgerUnavailable> {
        match self.mail {
            MailIntent::Include => Ok(false),
            MailIntent::KeepOff => Ok(true),
            MailIntent::Review if asked_for_mail => Ok(false),
            MailIntent::Review => current.mail_starts_off(db, now),
        }
    }
}

impl Connection<'_> {
    pub(super) fn matches_list_binding(
        &self,
        grant: Option<&str>,
    ) -> Result<bool, LedgerUnavailable> {
        let Some(grant) = grant else { return Ok(true) };
        // Recognize an older list grant even when this page offers only
        // appointments. Recognition alone does not withdraw that grant.
        let Some(enrollment) = self
            .combined
            .as_ref()
            .and_then(|binding| binding.stock_enrollment)
        else {
            return Ok(false);
        };
        let issuer = self.client.issuer;
        Ok(StockOffer::grant_hashes(
            enrollment,
            &self.ledger.holder,
            issuer.client_id,
            issuer.resource,
        )?
        .iter()
        .any(|hash| hash == grant))
    }

    pub(crate) fn can_offer_calendar(
        &self,
        proof: &BrowserProof<'_>,
        expires: i64,
    ) -> Result<bool, LedgerUnavailable> {
        self.ledger.file.read(&self.ledger.holder, |db| {
            let now = self.clock()?;
            self.is_login_current(
                db,
                &self.state(proof.state)?,
                &sha256_hex(proof.token.as_bytes())?,
                expires,
                now,
            )
        })
    }

    pub(crate) fn calendar_confirmation_target(
        &self,
        proof: &BrowserProof<'_>,
        request: CalendarSubmission<'_>,
    ) -> Result<Option<CalendarTarget>, LedgerUnavailable> {
        self.ledger.file.read(&self.ledger.holder, |db| {
            let now = self.clock()?;
            let state = self.state(proof.state)?;
            let Some(mut record) = self.review_record(db, proof, &state, now)? else {
                return Ok(None);
            };
            let clear = proof.open(&self.ledger.holder, "consent", &mut record.sealed)?;
            let Some(RecordedReview {
                request: offer,
                mail: Some(mail_offer),
                stock,
                ..
            }) = RecordedReview::restore(clear)
            else {
                return Ok(None);
            };
            let Some(option) = request.offered(&mail_offer) else {
                return Ok(None);
            };
            if !self.matches(&offer)
                || offer.revision != self.revision
                || !option.permits(request.rights, stock.as_ref())
            {
                return Ok(None);
            }
            let MailLedger::Supported(mail) = self.current_mail(db, now)? else {
                return Ok(None);
            };
            let now = self.clock()?;
            let reviewed = mail.probe(db, now, self.revision, |_| false)?;
            if record.expires_at <= self.clock()?
                || !mail_offer.matches_version(&reviewed.review_version)
            {
                return Ok(None);
            }
            Ok(option.target())
        })
    }
    pub(super) fn current_calendar(
        &self,
        evidence: &CalendarEvidence,
    ) -> Option<CurrentCalendar<'_>> {
        if !evidence.combined && !self.existing.is_some_and(|access| access.is_current()) {
            return None;
        }
        if evidence.combined || evidence.requires_creation_claim {
            let binding = self
                .combined
                .as_ref()
                .filter(|binding| binding.matches_target(evidence))?;
            return Some(CurrentCalendar::Anchored {
                _claim: binding.claim.try_hold_current()?,
            });
        }
        Some(CurrentCalendar::Unclaimed)
    }

    pub(super) fn reviewable_calendars<'a>(
        &self,
        evidence: &'a [CalendarEvidence],
    ) -> Result<Vec<(&'a CalendarEvidence, String)>, LedgerUnavailable> {
        evidence
            .iter()
            .filter(|observation| self.current_calendar(observation).is_some())
            .map(|observation| Ok((observation, nonce()?[..32].to_owned())))
            .collect()
    }
}

#[derive(Default)]
pub(crate) struct CalendarSetupReview {
    pub(crate) offer: Option<String>,
    pub(crate) inspect: bool,
    pub(crate) verified: bool,
}

impl Connection<'_> {
    /// Browser-only authority. The encrypted reviewed offer and current mail
    /// revision still have to agree before redisplaying or changing the review.
    pub(crate) fn can_recheck_calendar(
        &self,
        proof: &BrowserProof<'_>,
    ) -> Result<bool, LedgerUnavailable> {
        self.ledger.file.read(&self.ledger.holder, |db| {
            let now = self.clock()?;
            Ok(self.current_picker_review(db, proof, now)?.is_some())
        })
    }

    pub(crate) fn calendar_recheck_target(
        &self,
        proof: &BrowserProof<'_>,
        id: &str,
    ) -> Result<Option<CalendarTarget>, LedgerUnavailable> {
        self.ledger.file.read(&self.ledger.holder, |db| {
            let now = self.clock()?;
            Ok(self
                .current_picker_review(db, proof, now)?
                .and_then(|(record, _, _)| record.mail?.calendar(id)?.target()))
        })
    }

    pub(crate) fn calendar_switch_required(
        &self,
        proof: &BrowserProof<'_>,
        id: &str,
    ) -> Result<bool, LedgerUnavailable> {
        self.ledger.file.read(&self.ledger.holder, |db| {
            let now = self.clock()?;
            Ok(self
                .current_picker_review(db, proof, now)?
                .is_some_and(|(record, _, _)| {
                    record
                        .mail
                        .is_some_and(|offer| offer.needs_calendar_review(id))
                }))
        })
    }

    pub(crate) fn calendar_creation_binding(
        &self,
        proof: &BrowserProof<'_>,
    ) -> Result<Option<String>, LedgerUnavailable> {
        self.ledger.file.read(&self.ledger.holder, |db| {
            let now = self.clock()?;
            Ok(self
                .current_picker_review(db, proof, now)?
                .and_then(|(record, _, _)| record.mail?.calendar_creation))
        })
    }

    pub(crate) fn consume_creation_offer(
        &self,
        proof: &BrowserProof<'_>,
        expected: &str,
    ) -> Result<Option<String>, LedgerUnavailable> {
        self.ledger.file.write_request(&self.ledger.holder, |db| {
            let now = self.clock()?;
            let Some((review, expires, _)) = self.current_picker_review(db, proof, now)? else {
                return Ok(None);
            };
            let RecordedReview {
                request,
                draft,
                stock,
                mail: Some(mut mail),
            } = review
            else {
                return Ok(None);
            };
            if mail.has_calendar_choices()
                || mail.calendar_creation.take().as_deref() != Some(expected)
            {
                return Ok(None);
            }
            self.rotate_mail_review(
                db,
                proof,
                &request,
                expires,
                draft.as_ref(),
                &mail,
                stock.as_ref(),
            )
        })
    }

    pub(crate) fn refresh_calendar_review(
        &self,
        proof: &BrowserProof<'_>,
        edits: &Choices,
        observed: &[CalendarEvidence],
        mut setup: CalendarSetupReview,
    ) -> Result<Option<Review>, LedgerUnavailable> {
        self.ledger.file.write_request(&self.ledger.holder, |db| {
            let now = self.clock()?;
            let Some((record, expires, mail)) = self.current_picker_review(db, proof, now)? else {
                return Ok(None);
            };
            let RecordedReview {
                request,
                mut draft,
                mail: Some(offer),
                ..
            } = record
            else {
                return Ok(None);
            };
            let verified = VerifiedMail {
                probe: mail.probe(db, now, self.revision, |key| {
                    offer.eligible_keys().iter().any(|offered| offered == key)
                })?,
                keys: offer.eligible_keys().to_vec(),
            };
            self.with_verified_mail(db, verified, |db, verified| {
                let mut next = mail.review(db, now, self.revision, &self.grants, verified)?;
                if next.offer.eligible_keys() != offer.eligible_keys()
                    || !mail.approve(
                        &offer,
                        &next,
                        &self.grants,
                        &edits.folders,
                        edits.read_state,
                    )
                {
                    return Ok(None);
                }
                if let Some(draft) = &mut draft {
                    if !self.draft_review_is_current(draft)?
                        || !draft.show_selection(
                            edits.draft_folder.is_some(),
                            edits.draft_folder.as_deref().filter(|id| !id.is_empty()),
                        )
                    {
                        return Ok(None);
                    }
                } else if edits.draft_folder.is_some() {
                    return Ok(None);
                }
                let choices = self.reviewable_calendars(observed)?;
                let created = setup
                    .verified
                    .then(|| choices.iter().find(|(evidence, _)| evidence.combined))
                    .flatten();
                setup.verified = created.is_some();
                let previous = match &edits.calendar {
                    CalendarIntent::Selected(id) => offer.calendar(id),
                    CalendarIntent::Default | CalendarIntent::Off => None,
                };
                let selected = created.or_else(|| {
                    previous.and_then(|option| {
                        choices.iter().find(|(seen, _)| seen.same_choice(option))
                    })
                });
                mail.add_calendar_review(self.revision, &mut next, &choices);
                next.offer.created_enrollment = created
                    .map(|(evidence, _)| evidence.enrollment.clone())
                    .or(offer.created_enrollment);
                if !next.offer.has_calendar_choices() {
                    next.offer.calendar_creation = setup.offer.clone();
                }
                let calendar = next.calendar.as_mut().ok_or(LedgerUnavailable)?;
                for option in &mut calendar.calendars {
                    option.selected = CalendarPermissions::default();
                    option.preselected = selected.is_some_and(|(_, id)| id == &option.id);
                }
                next.offer
                    .review_selection(&choices, selected.map(|(_, id)| id.as_str()));
                next.offer.prepared_password = offer.prepared_password;
                next.show_edits(&edits.folders, edits.read_state);
                next.inbox = edits.inbox.unwrap_or_default();
                let Some(cookie) = self.rotate_mail_review(
                    db,
                    proof,
                    &request,
                    expires,
                    draft.as_ref(),
                    &next.offer,
                    choices
                        .iter()
                        .find_map(|(evidence, _)| evidence.stock.as_ref())
                        .filter(|_| next.offer.has_calendar_categories()),
                )?
                else {
                    return Ok(None);
                };
                next.offer.prepared_password = None;
                let next_proof = BrowserProof {
                    state: proof.state,
                    token: &cookie,
                };
                let csrf = next_proof.csrf()?;
                Ok(Some(Review {
                    cookie,
                    csrf,
                    remaining: expires - self.clock()?,
                    scope: canonical_scope(&request.scope).ok_or(LedgerUnavailable)?,
                    offers_notifications: request.offers_notifications && self.offers_notifications,
                    connection: Default::default(),
                    mail: Some(next),
                    draft,
                    draft_declined: edits.draft_folder.as_deref() == Some(""),
                    calendar_setup: setup,
                }))
            })
        })
    }

    fn current_picker_review(
        &self,
        db: &Transaction<'_>,
        proof: &BrowserProof<'_>,
        now: i64,
    ) -> Result<Option<(RecordedReview, i64, BrowserMail)>, LedgerUnavailable> {
        if !self.requires_calendar_review {
            return Ok(None);
        }
        self.current_review(db, proof, now)
    }

    fn current_review(
        &self,
        db: &Transaction<'_>,
        proof: &BrowserProof<'_>,
        now: i64,
    ) -> Result<Option<(RecordedReview, i64, BrowserMail)>, LedgerUnavailable> {
        let state = self.state(proof.state)?;
        let Some(mut record) = self.review_record(db, proof, &state, now)? else {
            return Ok(None);
        };
        let clear = proof.open(&self.ledger.holder, "consent", &mut record.sealed)?;
        let Some(review) = RecordedReview::restore(clear) else {
            return Ok(None);
        };
        let Some(offer) = &review.mail else {
            return Ok(None);
        };
        if !self.matches(&review.request)
            || review.request.revision != self.revision
            || offer.has_calendar_picker() != self.requires_calendar_review
        {
            return Ok(None);
        }
        let MailLedger::Supported(mail) = self.current_mail(db, now)? else {
            return Ok(None);
        };
        let current = mail.probe(db, now, self.revision, |_| false)?;
        if !offer.matches_version(&current.review_version) || record.expires_at <= self.clock()? {
            return Ok(None);
        }
        Ok(Some((review, record.expires_at, *mail)))
    }

    /// Reuse the original OAuth request for provider discovery on a fresh
    /// spent-login proof. Only the existing review's deadline is available.
    pub(crate) fn restart_original_review(
        &self,
        proof: &BrowserProof<'_>,
    ) -> Result<Option<(Offer, String, i64)>, LedgerUnavailable> {
        if !self.ledger.is_migrated() {
            return Ok(None);
        }
        self.ledger.file.write_request(&self.ledger.holder, |db| {
            let now = self.clock()?;
            let Some((record, expires, mail)) = self.current_review(db, proof, now)? else {
                return Ok(None);
            };
            let cookie = nonce()?;
            let browser_hash = sha256_hex(cookie.as_bytes())?;
            let current = mail.probe(db, now, self.revision, |_| false)?;
            let mut request = record.request;
            request.restart = Some(OriginalReviewRestart {
                browser_hash: browser_hash.clone(),
                mail_version: current.review_version,
            });
            if expires <= self.clock()? {
                return Ok(None);
            }
            let changed = db.execute(
                "UPDATE browser_authorization SET browser_hash=?, request=NULL
                 WHERE state_hash=? AND browser_hash=? AND request IS NOT NULL AND expires_at=?
                   AND account_review IS NULL",
                params![
                    browser_hash,
                    self.state(proof.state)?,
                    self.cookie(proof.token)?,
                    expires,
                ],
            )?;
            Ok((changed == 1).then_some((request, cookie, expires)))
        })
    }

    pub(crate) fn prepared_original_password(
        &self,
        proof: &BrowserProof<'_>,
    ) -> Result<Option<String>, LedgerUnavailable> {
        if !self.ledger.is_migrated() {
            return Ok(None);
        }
        self.ledger.file.read(&self.ledger.holder, |db| {
            let now = self.clock()?;
            Ok(self
                .current_review(db, proof, now)?
                .and_then(|(record, _, _)| record.mail?.prepared_password))
        })
    }

    /// Redisplay the authenticated offer after a rejected login. Provider
    /// evidence is still required when the fresh proof is submitted.
    pub(crate) fn retry_original_review(
        &self,
        proof: &BrowserProof<'_>,
    ) -> Result<Option<Review>, LedgerUnavailable> {
        if !self.ledger.is_migrated() {
            return Ok(None);
        }
        self.ledger.file.write_request(&self.ledger.holder, |db| {
            let now = self.clock()?;
            let Some((record, expires, mail)) = self.current_review(db, proof, now)? else {
                return Ok(None);
            };
            let RecordedReview {
                request,
                draft,
                stock,
                mail: Some(mut offer),
            } = record
            else {
                return Ok(None);
            };
            if let Some(draft) = &draft
                && !self.draft_review_is_current(draft)?
            {
                return Ok(None);
            }
            offer.prepared_password = None;
            let keys = offer.eligible_keys();
            // These are display choices from the sealed offer. Approval
            // still verifies the requested folders with the provider.
            let verified = VerifiedMail {
                probe: mail.probe(db, now, self.revision, |key| {
                    keys.iter().any(|id| id == key)
                })?,
                keys: keys.to_vec(),
            };
            self.with_verified_mail(db, verified, |db, verified| {
                let mut next = mail.review(db, now, self.revision, &self.grants, verified)?;
                if next.offer.eligible_keys() != offer.eligible_keys() {
                    return Ok(None);
                }
                let connection = self.holder_connection_choices(db, &mail)?;
                mail.suggest_previous_choices(&mut next, self.revision, &self.grants);
                next.calendar = mail.offered_calendars(self.revision, &offer, stock.as_ref());
                let calendar_setup = CalendarSetupReview {
                    offer: offer.calendar_creation.clone(),
                    ..CalendarSetupReview::default()
                };
                let Some(cookie) = self.rotate_mail_review(
                    db,
                    proof,
                    &request,
                    expires,
                    draft.as_ref(),
                    &offer,
                    stock.as_ref(),
                )?
                else {
                    return Ok(None);
                };
                let remaining = expires - self.clock()?;
                if remaining <= 0 {
                    return Ok(None);
                }
                let next_proof = BrowserProof {
                    state: proof.state,
                    token: &cookie,
                };
                let csrf = next_proof.csrf()?;
                next.offer = offer;
                Ok(Some(Review {
                    cookie,
                    csrf,
                    remaining,
                    scope: canonical_scope(&request.scope).ok_or(LedgerUnavailable)?,
                    offers_notifications: request.offers_notifications && self.offers_notifications,
                    connection,
                    mail: Some(next),
                    draft,
                    draft_declined: false,
                    calendar_setup,
                }))
            })
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn rotate_mail_review(
        &self,
        db: &Transaction<'_>,
        proof: &BrowserProof<'_>,
        request: &Offer,
        expires: i64,
        draft: Option<&super::DraftOffer>,
        mail: &MailOffer,
        stock: Option<&StockOffer>,
    ) -> Result<Option<String>, LedgerUnavailable> {
        if expires <= self.clock()? {
            return Ok(None);
        }
        let cookie = nonce()?;
        let next = BrowserProof {
            state: proof.state,
            token: &cookie,
        };
        let sealed = next.seal_review(
            &self.ledger.holder,
            request.browser_fields(),
            ConsentPayload {
                revision: self.revision,
                offers_notifications: request.offers_notifications && self.offers_notifications,
                draft_offer: draft,
                mail_offer: Some(mail),
                stock_offer: stock,
            },
        )?;
        require_active_request()?;
        let changed = db.execute(
            "UPDATE browser_authorization SET browser_hash=?, request=?
             WHERE state_hash=? AND browser_hash=? AND request IS NOT NULL AND expires_at=?",
            params![
                self.cookie(&cookie)?,
                sealed,
                self.state(proof.state)?,
                self.cookie(proof.token)?,
                expires
            ],
        )?;
        Ok((changed == 1).then_some(cookie))
    }
}
