// SPDX-License-Identifier: AGPL-3.0-only

//! Create and recheck a calendar without finalizing holder consent.

use super::{BrowserClient, Endpoint, Failure, Registration, Reply, page};
use crate::{
    authorization::consent::{Action, CalendarIntent, Submission, TaskIntent},
    http::calendar::setup::Setup,
    session_ledger::{
        LedgerUnavailable,
        connection::{CalendarSetupReview, CalendarTarget, Connection},
        pending::BrowserProof,
    },
};
use http_body_util::Full;
use hyper::{Response, header};
use tokio::sync::mpsc::Sender;

impl Endpoint {
    pub(super) fn calendar_creation_offer(
        &self,
        password: Option<&str>,
        current: &impl Fn() -> bool,
    ) -> Option<String> {
        self.calendar_setup
            .as_ref()?
            .creation_offer(&self.config, password, current)
    }

    pub(super) fn calendar_needs_inspection(
        &self,
        observed: &[crate::session_ledger::mail_consent::CalendarEvidence],
    ) -> bool {
        self.calendar_setup
            .as_ref()
            .is_some_and(|setup| setup.needs_inspection(observed))
    }

    pub(super) fn calendar_setup_request(
        &self,
        reg: &Registration,
        client: BrowserClient<'_>,
        send: &Sender<Reply>,
        proof: &BrowserProof<'_>,
        submission: &Submission,
        prepared: Option<&str>,
    ) -> Result<Reply, Failure> {
        let (edits, create) = match submission.action() {
            Action::CreateCalendar(edits) => (edits, true),
            Action::RecheckCalendar(edits) | Action::ResetCalendar(edits) => (edits, false),
            _ => return Err(Failure::Invalid),
        };
        if !self.calendar_picker || edits.tasks != TaskIntent::None {
            return Err(Failure::Invalid);
        }
        let old_current = || {
            self.calendar_probe(reg, send, |connection| {
                connection.can_recheck_calendar(proof)
            })
        };
        if !old_current() {
            return Err(Failure::Invalid);
        }
        let replacement = self.original_password().map_err(|_| Failure::Unavailable)?;
        let password = prepared.or(replacement.as_deref());
        let mut claimed = None;
        let mut created = false;
        if create {
            let setup = self.calendar_setup.as_ref().ok_or(Failure::Invalid)?;
            let binding = self
                .with_picker_connection(reg, |connection| {
                    connection.calendar_creation_binding(proof)
                })?
                .ok_or(Failure::Invalid)?;
            let permit = setup
                .lock(&self.config, password, &binding, &old_current)
                .ok_or(Failure::Invalid)?;
            let cookie = {
                let _writer = self
                    .issuer_writer
                    .lock()
                    .map_err(|_| Failure::Unavailable)?;
                self.with_picker_connection(reg, |connection| {
                    connection.consume_creation_offer(proof, &binding)
                })?
                .ok_or(Failure::Invalid)?
            };
            claimed = Some(cookie);
            let live = BrowserProof {
                state: proof.state,
                token: claimed.as_deref().ok_or(Failure::Unavailable)?,
            };
            let current = || {
                self.calendar_probe(reg, send, |connection| {
                    connection.can_recheck_calendar(&live)
                })
            };
            created = setup
                .create(&self.config, password, permit, &current)
                .is_some();
        }

        let next = BrowserProof {
            state: proof.state,
            token: claimed.as_deref().unwrap_or(proof.token),
        };
        let current = || {
            self.calendar_probe(reg, send, |connection| {
                connection.can_recheck_calendar(&next)
            })
        };
        let mut issues = Default::default();
        let (observed, setup) = if create {
            let observed: Vec<_> = created
                .then(|| self.verify_browser_calendar(password, current))
                .flatten()
                .filter(Setup::created_choice)
                .into_iter()
                .collect();
            let has_calendar = !observed.is_empty();
            let inspect = !has_calendar || self.calendar_needs_inspection(&observed);
            (
                observed,
                CalendarSetupReview {
                    offer: None,
                    inspect,
                    verified: has_calendar,
                },
            )
        } else {
            let offer = self.calendar_creation_offer(password, &current);
            let mut observed = self.verify_browser_calendars(password, &mut issues, current);
            if let CalendarIntent::Selected(id) = &edits.calendar {
                let probe = || {
                    self.calendar_selection_probe(reg, send, |connection| {
                        connection.calendar_recheck_target(&next, id)
                    })
                };
                if let Some(CalendarTarget::Existing(collection)) = probe() {
                    let mut verified = self.verify_browser_selection(password, probe).into_iter();
                    observed = observed
                        .into_iter()
                        .filter_map(|choice| {
                            if !choice.combined && choice.collection == collection {
                                verified.next()
                            } else {
                                Some(choice)
                            }
                        })
                        .collect();
                }
            }
            let inspect = self.calendar_needs_inspection(&observed);
            (
                observed,
                CalendarSetupReview {
                    offer,
                    inspect,
                    verified: false,
                },
            )
        };
        let _writer = self
            .issuer_writer
            .lock()
            .map_err(|_| Failure::Unavailable)?;
        let response = self
            .grants
            .with_current_record(|snapshot, drafts| {
                let connection = reg.connection(self, client, &snapshot, drafts);
                let mut review = connection
                    .refresh_calendar_review(&next, edits, &observed, setup)
                    .map_err(|_| Failure::Unavailable)?
                    .ok_or(Failure::Invalid)?;
                review.connection.renew = submission.renew;
                review.connection.notifications = submission.notifications;
                page::render(
                    &self.config,
                    &connection.grants,
                    proof.state,
                    review,
                    connection.draft_permissions(),
                    &issues,
                    if prepared.is_some() {
                        page::PasswordPrompt::Verified
                    } else {
                        page::PasswordPrompt::original(self.sessions.is_migrated())
                    },
                )
            })
            .map_err(|_| Failure::Unavailable)?;
        match response {
            Err(_) if create => interrupted(),
            other => other,
        }
    }

    pub(super) fn with_picker_connection<T>(
        &self,
        reg: &Registration,
        inspect: impl FnOnce(&Connection<'_>) -> Result<T, LedgerUnavailable>,
    ) -> Result<T, Failure> {
        self.grants
            .with_current_record(|snapshot, drafts| {
                let issuer = self.issuer();
                inspect(&reg.connection(self, reg.client(&issuer), &snapshot, drafts))
            })
            .map_err(|_| Failure::Unavailable)?
            .map_err(|_| Failure::Unavailable)
    }
}

fn interrupted() -> Result<Reply, Failure> {
    Response::builder()
        .status(400)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Full::from("Setup stopped. If SOGo created a Ponsonby calendar, keep it empty and check Sharing. Sign in again to continue."))
        .map_err(|_| Failure::Unavailable)
}
