// SPDX-License-Identifier: AGPL-3.0-only

//! Bind a verified browser decision to the existing qualified draft enrollment.

use rusqlite::{Transaction, params};
use serde::{Deserialize, Serialize};

use super::{
    BrowserMail, BrowserProof, CalendarEvidence, CalendarSubmission, Connection, LedgerUnavailable,
    MailLedger, RecordedReview, pending, sha256_hex,
};
use crate::{
    grant_snapshot::DraftGrant,
    outbox::{Access, Scope, enrollment, ledger::Ledger},
    session_ledger::mail_consent::{PendingDraft, VerifiedMail},
};

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct DraftCandidate {
    pub(crate) scope: Scope,
    pub(crate) access: Access,
    pub(crate) destination: PendingDraft,
    enrollment: String,
    revision: String,
    option: String,
    legacy: bool,
}

pub(crate) enum VerifiedDraft {
    Exchange(Box<DraftCandidate>),
    Review(Vec<ReviewedDraft>),
}

impl VerifiedDraft {
    /// New destinations have no local epoch or provider exclusion until
    /// activation. Keep matching private-mail aliases out of this consent too.
    pub(super) fn exclude_aliases(&self, mail: &mut VerifiedMail) {
        let Self::Review(folders) = self else { return };
        mail.keys.retain(|key| {
            !mail.probe.folders.iter().any(|mail| {
                &mail.key == key
                    && folders.iter().any(|draft| {
                        let folder = &draft.destination;
                        mail.path == folder.path
                            || (folder.provider_id.is_some()
                                && mail.provider_id == folder.provider_id)
                            || mail
                                .target()
                                .and_then(|target| target.epoch())
                                .is_some_and(|epoch| folder.uid_validity.parse() == Ok(epoch))
                    })
            })
        });
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct DraftReviewProbe {
    pub(crate) path: String,
    pub(crate) active: Option<DraftCandidate>,
    pub(crate) access: Access,
    pub(crate) expected: Option<PendingDraft>,
    revision: String,
}

pub(crate) struct ReviewedDraft {
    pub(crate) probe: DraftReviewProbe,
    pub(crate) destination: PendingDraft,
    pub(crate) has_drafts_role: bool,
}

pub(super) struct DraftSwitch {
    review_revision: String,
    directory_id: String,
    enrollment_id: String,
    destination: PendingDraft,
}

pub(super) enum DraftApproval {
    NoGrant,
    Withdraw {
        bound: String,
        legacy: Option<String>,
    },
    Allow {
        grant: String,
        destination: PendingDraft,
    },
    Switch {
        grant: String,
        previous: Option<(String, Option<String>)>,
        selection: DraftSwitch,
    },
}

impl DraftApproval {
    pub(super) fn apply(
        self,
        db: &Transaction<'_>,
        declined: String,
        switch: &mut Option<DraftSwitch>,
    ) -> Result<Option<(String, PendingDraft)>, LedgerUnavailable> {
        match self {
            Self::NoGrant => Ok(None),
            Self::Withdraw { bound, legacy } => {
                db.execute(
                    "UPDATE session SET grant_hash = ?1 WHERE grant_hash IN (?2, ?3)",
                    params![declined, bound, legacy],
                )?;
                // A frozen draft-only review can leave a bound code without
                // a singleton pending consent. Withdrawal must retire it too.
                db.execute(
                    "DELETE FROM authorization_code WHERE grant_hash = ? AND session_id IS NULL",
                    [&bound],
                )?;
                pending::retire_browser_transactions(db)?;
                Ok(None)
            }
            Self::Allow { grant, destination } => Ok(Some((grant, destination))),
            Self::Switch {
                grant,
                previous,
                selection,
            } => {
                if let Some((bound, legacy)) = previous {
                    Self::Withdraw { bound, legacy }.apply(db, declined, switch)?;
                } else {
                    pending::retire_browser_transactions(db)?;
                }
                let destination = selection.destination.clone();
                *switch = Some(selection);
                Ok(Some((grant, destination)))
            }
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct DraftOffer {
    revision: String,
    options: Vec<DraftOption>,
    selected_id: Option<String>,
    #[serde(skip)]
    show_drafts_off: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct DraftOption {
    id: String,
    kind: DraftKind,
    path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    uid_validity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider_id: Option<String>,
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum DraftKind {
    Existing,
    Create,
}

impl DraftOffer {
    pub(crate) fn choices(&self) -> impl Iterator<Item = (&str, &str, bool)> {
        self.options
            .iter()
            .filter(|option| option.kind == DraftKind::Existing)
            .map(|option| {
                (
                    option.id.as_str(),
                    option.path.as_str(),
                    self.selected_id.as_ref() == Some(&option.id),
                )
            })
    }

    pub(crate) fn is_withdrawal_only(&self) -> bool {
        self.options.is_empty()
    }

    pub(super) fn requires_choice(&self) -> bool {
        // A preselected folder is still a form field. Only an explicit empty
        // value withdraws draft access when the holder can choose a folder.
        self.choices().next().is_some()
    }

    pub(crate) fn shows_drafts_off(&self) -> bool {
        self.show_drafts_off
    }

    pub(super) fn existing(&self, id: &str) -> Option<PendingDraft> {
        let option = self
            .options
            .iter()
            .find(|option| option.kind == DraftKind::Existing && option.id == id)?;
        Some(PendingDraft {
            path: option.path.clone(),
            uid_validity: option.uid_validity.clone()?,
            provider_id: option.provider_id.clone(),
        })
    }

    pub(super) fn show_selection(&mut self, has_choice: bool, id: Option<&str>) -> bool {
        if !has_choice {
            return true;
        }
        if id.is_some_and(|id| !self.options.iter().any(|option| option.id == id)) {
            return false;
        }
        self.selected_id = id.map(str::to_owned);
        self.show_drafts_off = id.is_none();
        true
    }
}

impl DraftOption {
    fn existing(id: String, folder: PendingDraft) -> Self {
        Self {
            id,
            path: folder.path,
            kind: DraftKind::Existing,
            uid_validity: Some(folder.uid_validity),
            provider_id: folder.provider_id,
        }
    }
}

impl Connection<'_> {
    pub(crate) fn draft_permissions(&self) -> Option<(bool, bool)> {
        self.draft_settings()
            .map(|(_, grant)| (grant.read, grant.write))
    }

    fn draft_settings(&self) -> Option<(&enrollment::Settings<'_>, DraftGrant<'_>)> {
        self.draft_exclusions
            .as_ref()
            .and_then(|(settings, operator)| {
                operator
                    .filter(|grant| grant.read || grant.write)
                    .map(|grant| (settings, grant))
            })
    }

    pub(super) fn with_draft_candidate<T>(
        &self,
        apply: impl FnOnce(DraftCandidate) -> Result<T, LedgerUnavailable>,
    ) -> Result<Option<T>, LedgerUnavailable> {
        let Some((settings, operator)) = self.draft_settings() else {
            return Ok(None);
        };
        let mut apply = Some(apply);
        let result = settings.with_review(
            operator.enrollment,
            self.revision,
            |current, revision, option| {
                Ledger::open(settings.uid, current).ok()?;
                Some(apply.take()?(DraftCandidate::new(
                    operator, current, revision, option,
                )))
            },
        );
        match result {
            Some(result) => result.map(Some),
            None if apply.is_some() => Ok(None),
            None => Err(LedgerUnavailable),
        }
    }

    pub(super) fn current_candidate(&self) -> Result<Option<DraftCandidate>, LedgerUnavailable> {
        self.with_draft_candidate(Ok)
    }

    fn with_review_state<T>(
        &self,
        apply: impl FnOnce(
            &enrollment::Settings<'_>,
            DraftGrant<'_>,
            &enrollment::Review,
        ) -> Result<T, LedgerUnavailable>,
    ) -> Result<Option<T>, LedgerUnavailable> {
        let Some((settings, operator)) = self.draft_settings() else {
            return Ok(None);
        };
        let mut apply = Some(apply);
        let result = settings.with_review_state(operator.enrollment, self.revision, |review| {
            Some(apply.take()?(settings, operator, review))
        });
        match result {
            Some(result) => result.map(Some),
            None if apply.is_some() => Ok(None),
            None => Err(LedgerUnavailable),
        }
    }

    pub(crate) fn draft_login_probe(
        &self,
        login: &BrowserProof<'_>,
        expires: i64,
    ) -> Result<Vec<DraftReviewProbe>, LedgerUnavailable> {
        self.ledger.file.read(&self.ledger.holder, |db| {
            let now = self.clock()?;
            let state = self.state(login.state)?;
            let browser = sha256_hex(login.token.as_bytes())?;
            if !self.is_login_current(db, &state, &browser, expires, now)?
                || !matches!(self.current_mail(db, now)?, MailLedger::Supported(_))
            {
                return Ok(Vec::new());
            }
            Ok(self
                .with_review_state(|settings, operator, review| {
                    review
                        .paths
                        .iter()
                        .map(|path| DraftReviewProbe::new(settings, operator, review, path, None))
                        .collect()
                })?
                .unwrap_or_default())
        })
    }

    pub(crate) fn draft_consent_probe(
        &self,
        proof: &BrowserProof<'_>,
        id: &str,
        calendar: Option<CalendarSubmission<'_>>,
        observed_calendar: &[CalendarEvidence],
        asks_for_mail: bool,
    ) -> Result<Vec<DraftReviewProbe>, LedgerUnavailable> {
        self.ledger.file.read(&self.ledger.holder, |db| {
            let now = self.clock()?;
            let state = self.state(proof.state)?;
            let Some(mut record) = self.review_record(db, proof, &state, now)? else {
                return Ok(Vec::new());
            };
            let clear = proof.open(&self.ledger.holder, "consent", &mut record.sealed)?;
            let Some(RecordedReview {
                request,
                draft: Some(offer),
                mail: mail_offer,
                stock,
            }) = RecordedReview::restore(clear)
            else {
                return Ok(Vec::new());
            };
            if !self.matches(&request)
                || request.revision != self.revision
                || self.requires_calendar_review != calendar.is_some()
                || mail_offer
                    .as_ref()
                    .is_some_and(|offer| offer.has_calendar_picker())
                    != calendar.is_some()
            {
                return Ok(Vec::new());
            }
            let MailLedger::Supported(mail) = self.current_mail(db, now)? else {
                return Ok(Vec::new());
            };
            if record.expires_at <= self.clock()? {
                return Ok(Vec::new());
            }
            if let Some(mail_offer) = mail_offer {
                let reviewed = mail.probe(db, now, self.revision, |_| false)?;
                if !mail_offer.matches_version(&reviewed.review_version) {
                    return Ok(Vec::new());
                }
                if let Some(calendar) = calendar
                    && (calendar
                        .selection(
                            &mail_offer,
                            stock.as_ref(),
                            calendar.offered(&mail_offer).and_then(|option| {
                                observed_calendar
                                    .iter()
                                    .find(|evidence| evidence.matches(option))
                            }),
                        )
                        .is_none()
                        || calendar.mail_is_off(&mail, db, now, asks_for_mail)?)
                {
                    return Ok(Vec::new());
                }
            } else if asks_for_mail || !self.permits_draft_only(&mail) {
                return Ok(Vec::new());
            }
            let Some(destination) = offer.existing(id) else {
                return Ok(Vec::new());
            };
            Ok(self
                .with_review_state(|settings, operator, review| {
                    if !valid_review_option(settings, review, &offer, id, &destination) {
                        return Ok(Vec::new());
                    }
                    Ok(vec![DraftReviewProbe::new(
                        settings,
                        operator,
                        review,
                        &destination.path,
                        Some(&destination),
                    )?])
                })?
                .unwrap_or_default())
        })
    }

    pub(super) fn draft_offer(
        &self,
        db: &Transaction<'_>,
        now: i64,
        verified: Vec<ReviewedDraft>,
        mail: &BrowserMail,
    ) -> Result<Option<DraftOffer>, LedgerUnavailable> {
        self.with_review_state(|settings, operator, review| {
            let mut options = Vec::new();
            let mut existing = None;
            let mut defaults = Vec::new();
            for observed in verified {
                let destination = &observed.destination;
                let path = &destination.path;
                let Ok(probe) = DraftReviewProbe::new(settings, operator, review, path, None)
                else {
                    continue;
                };
                if observed.probe != probe || !permits(review, destination) {
                    continue;
                }
                let id = settings
                    .option_id(&review.revision, path, &destination.uid_validity)
                    .ok_or(LedgerUnavailable)?;
                if let Some(active) = probe.active
                    && (review.managed || self.has_live_draft_link(db, now, &active, mail)?)
                {
                    existing = Some(id.clone());
                }
                if observed.has_drafts_role {
                    defaults.push(id.clone());
                }
                options.push(DraftOption::existing(id, observed.destination));
            }
            let selected_id = if mail.suggestions_withdrawn() {
                None
            } else if review.managed && review.previous.is_some() {
                existing
            } else {
                existing.or_else(|| {
                    let [id] = defaults.as_slice() else {
                        return None;
                    };
                    Some(id.clone())
                })
            };
            Ok(DraftOffer {
                revision: review.revision.clone(),
                options,
                selected_id,
                show_drafts_off: mail.suggestions_withdrawn(),
            })
        })
    }

    fn has_live_draft_link(
        &self,
        db: &Transaction<'_>,
        now: i64,
        candidate: &DraftCandidate,
        mail: &BrowserMail,
    ) -> Result<bool, LedgerUnavailable> {
        let bound = self.grant_for_draft(candidate)?;
        let legacy = candidate
            .legacy
            .then(|| self.grant(self.revision))
            .transpose()?;
        let mut query = db.prepare(
            "SELECT session_id FROM session WHERE expires_at > ?1 AND grant_hash IN (?2, ?3) LIMIT 256",
        )?;
        let mut ids =
            query.query_map(params![now, bound, legacy], |row| row.get::<_, String>(0))?;
        ids.try_fold(false, |linked, id| {
            Ok::<_, LedgerUnavailable>(linked || !mail.blocks_mail(&id?))
        })
    }

    pub(super) fn draft_review_is_current(
        &self,
        offer: &DraftOffer,
    ) -> Result<bool, LedgerUnavailable> {
        Ok(self
            .with_review_state(|settings, _, review| {
                Ok(offer.revision == review.revision
                    && offer.choices().all(|(id, _, _)| {
                        offer.existing(id).is_some_and(|folder| {
                            valid_review_option(settings, review, offer, id, &folder)
                        })
                    }))
            })?
            .unwrap_or(false))
    }

    pub(super) fn grant_for_draft(
        &self,
        candidate: &DraftCandidate,
    ) -> Result<String, LedgerUnavailable> {
        self.draft_grant(self.revision, Some(&candidate.enrollment))
    }

    pub(in crate::session_ledger) fn current_draft_grant(
        &self,
        revision: &str,
    ) -> Result<Option<String>, LedgerUnavailable> {
        let Some((settings, operator)) = self.draft_settings() else {
            return Ok(None);
        };
        settings
            .with_binding(operator.enrollment, |current| {
                Some(self.draft_grant(revision, Some(&current.enrollment_id)))
            })
            .transpose()
    }

    pub(super) fn can_review_after_draft_replacement(
        &self,
        grant: &str,
    ) -> Result<bool, LedgerUnavailable> {
        let Some((settings, operator)) = self.draft_settings() else {
            return Ok(false);
        };
        if grant.len() != 64
            || !grant
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        {
            return Ok(false);
        }
        let Some((has_older_selection, legacy)) = settings.replacement_history(operator.enrollment)
        else {
            return Ok(false);
        };
        Ok(has_older_selection
            || legacy
                .as_ref()
                .map(|id| self.draft_grant(self.revision, Some(id)))
                .transpose()?
                .as_deref()
                == Some(grant))
    }

    /// Hold the authenticated selection while calculating a same-folder grant.
    /// A proposed switch commits later, after the private-folder read lease ends.
    pub(super) fn with_approved_draft<T>(
        &self,
        selected: Option<&str>,
        offer: Option<&DraftOffer>,
        verified: Option<VerifiedDraft>,
        apply: impl FnOnce(DraftApproval) -> Result<Option<T>, LedgerUnavailable>,
    ) -> Result<Option<T>, LedgerUnavailable> {
        let Some(offer) = offer else {
            return if selected.is_none() {
                apply(DraftApproval::NoGrant)
            } else {
                Ok(None)
            };
        };
        self.with_review_state(|settings, operator, review| {
            if offer.revision != review.revision {
                return Ok(None);
            }
            let previous = || {
                review
                    .previous
                    .as_ref()
                    .map(|old| {
                        Ok::<_, LedgerUnavailable>((
                            self.draft_grant(self.revision, Some(&old.enrollment_id))?,
                            old.allow_legacy_session
                                .then(|| self.grant(self.revision))
                                .transpose()?,
                        ))
                    })
                    .transpose()
            };
            let Some(id) = selected else {
                return match previous()? {
                    Some((bound, legacy)) => apply(DraftApproval::Withdraw { bound, legacy }),
                    None => apply(DraftApproval::NoGrant),
                };
            };
            let Some(VerifiedDraft::Review(verified)) = verified else {
                return Ok(None);
            };
            let [observed] = verified.as_slice() else {
                return Ok(None);
            };
            let destination = &observed.destination;
            if !valid_review_option(settings, review, offer, id, destination) {
                return Ok(None);
            }
            let fresh = DraftReviewProbe::new(
                settings,
                operator,
                review,
                &destination.path,
                Some(destination),
            )?;
            if fresh != observed.probe {
                return Ok(None);
            }
            if let Some(active) = fresh.active {
                return apply(DraftApproval::Allow {
                    grant: self.grant_for_draft(&active)?,
                    destination: active.destination,
                });
            }
            if !review.managed {
                return Ok(None);
            }
            let enrollment = enrollment::new_identity().ok_or(LedgerUnavailable)?;
            apply(DraftApproval::Switch {
                grant: self.draft_grant(self.revision, Some(&enrollment))?,
                previous: previous()?,
                selection: DraftSwitch {
                    review_revision: review.revision.clone(),
                    directory_id: enrollment::new_identity().ok_or(LedgerUnavailable)?,
                    enrollment_id: enrollment,
                    destination: destination.clone(),
                },
            })
        })
        .map(Option::flatten)
    }

    pub(super) fn activate_draft(
        &self,
        switch: DraftSwitch,
        expires: i64,
    ) -> Result<(), LedgerUnavailable> {
        let (settings, operator) = self.draft_settings().ok_or(LedgerUnavailable)?;
        settings
            .activate(
                operator.enrollment,
                self.revision,
                enrollment::SelectionApproval {
                    review_revision: &switch.review_revision,
                    enrollment_id: &switch.enrollment_id,
                    directory_id: &switch.directory_id,
                    path: &switch.destination.path,
                    uid_validity: &switch.destination.uid_validity,
                    provider_id: switch.destination.provider_id.as_deref(),
                },
                || {
                    crate::request_budget::is_active()
                        && self.clock().is_ok_and(|now| now < expires)
                },
            )
            .ok_or(LedgerUnavailable)
    }
}

fn permits(review: &enrollment::Review, folder: &PendingDraft) -> bool {
    folder
        .uid_validity
        .parse()
        .ok()
        .is_some_and(|epoch| review.permits(&folder.path, epoch, folder.provider_id.as_deref()))
}

fn valid_review_option(
    settings: &enrollment::Settings<'_>,
    review: &enrollment::Review,
    offer: &DraftOffer,
    id: &str,
    folder: &PendingDraft,
) -> bool {
    offer.revision == review.revision
        && offer.existing(id).as_ref() == Some(folder)
        && permits(review, folder)
        && settings
            .option_id(&review.revision, &folder.path, &folder.uid_validity)
            .as_deref()
            == Some(id)
}

impl DraftReviewProbe {
    fn new(
        settings: &enrollment::Settings<'_>,
        operator: DraftGrant<'_>,
        review: &enrollment::Review,
        path: &str,
        expected: Option<&PendingDraft>,
    ) -> Result<Self, LedgerUnavailable> {
        let active = review
            .previous
            .as_ref()
            .filter(|old| review.current_is_eligible && old.scope.folder == path)
            .map(|old| {
                let id = settings
                    .option_id(&review.revision, path, &old.scope.uid_validity.to_string())
                    .ok_or(LedgerUnavailable)?;
                Ok::<_, LedgerUnavailable>(DraftCandidate::new(
                    operator,
                    old,
                    review.revision.clone(),
                    id,
                ))
            })
            .transpose()?;
        Ok(Self {
            path: path.to_owned(),
            active,
            access: if operator.write {
                Access::Write
            } else {
                Access::Read
            },
            expected: expected.cloned(),
            revision: review.revision.clone(),
        })
    }
}

impl DraftCandidate {
    fn new(
        operator: DraftGrant<'_>,
        current: &enrollment::Enrollment,
        revision: String,
        option: String,
    ) -> Self {
        Self {
            scope: current.scope.clone(),
            access: if operator.write {
                Access::Write
            } else {
                Access::Read
            },
            destination: PendingDraft {
                path: current.scope.folder.clone(),
                uid_validity: current.scope.uid_validity.to_string(),
                provider_id: current.provider_id.clone(),
            },
            enrollment: current.enrollment_id.clone(),
            revision,
            option,
            legacy: current.allow_legacy_session,
        }
    }
}
