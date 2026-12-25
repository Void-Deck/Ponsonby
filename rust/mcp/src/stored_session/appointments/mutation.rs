// SPDX-License-Identifier: AGPL-3.0-only

//! At most one provider mutation for a durable attempt. Access checks bracket
//! provider I/O. Only the independent attempt reservation spans the network.

mod remove;
mod request;
mod save;

use base64::prelude::{BASE64_URL_SAFE_NO_PAD as B64, Engine as _};
use ring::hmac;
use serde::Serialize;
use serde_json::{Value, json};
use std::cell::Cell;

use super::super::{CalendarSource, search::CalendarObservation};
use super::{Handles, StoredSearch};
use crate::{
    caldav::{Acknowledgment, EventTarget, MemberFile},
    calendar_claim::{
        CalendarOperation,
        attempts::{Attempts, Phase, Record},
    },
    calendar_file::{Component, read_component, unfold},
    event_calendar::change::Editable,
    mail_page::PageCall,
    protocol::Revision,
    request_budget,
    stored_session::notifications::{ConfirmedEdit, Transition},
    universal_search::event_content,
};
use request::{Change, Version};

struct Writer<'a> {
    search: &'a StoredSearch<'a>,
    source: &'a CalendarSource<'a>,
    provider: EventTarget<'a>,
    handles: Handles,
    key: hmac::Key,
    ledger: Attempts<'a>,
    deleting: bool,
    dispatched: Cell<bool>,
    location: bool,
}

struct Existing {
    file: MemberFile,
    event: Editable,
    revision: String,
}

struct CalendarEdit {
    name: String,
    transition: Transition<Editable>,
    location: bool,
}

struct Applied {
    response: Value,
    edit: Option<CalendarEdit>,
}

#[derive(Clone, Copy)]
enum Refusal {
    Unavailable,
    Conflict,
    Unknown,
}

impl StoredSearch<'_> {
    pub(crate) async fn change_calendar(
        &self,
        name: &str,
        protocol: Option<&str>,
        request: &Value,
        send: impl FnOnce(Vec<u8>, bool),
        record: &dyn Fn(ConfirmedEdit<'_>),
    ) -> Option<()> {
        Revision::subsequent(protocol).ok()?;
        let call = PageCall::parse(request, name)?;
        let Some(change) = Change::parse(name, call.params) else {
            send(call.invalid("Invalid calendar arguments."), false);
            return Some(());
        };
        let deleting = matches!(change, Change::Delete(_));
        let mut observation = None;
        let outcome = self.apply_change(change, &mut observation).await;
        let succeeded = outcome.is_ok();
        let Applied { response, edit } = match outcome {
            Ok(applied) => applied,
            Err(refusal) => {
                let status = match refusal {
                    Refusal::Unavailable => "unavailable",
                    Refusal::Conflict => "conflict",
                    Refusal::Unknown => "unknown",
                };
                Applied {
                    response: json!({ "status": status }),
                    edit: None,
                }
            }
        };
        let denied = call.success(&json!({"status":"unavailable"}))?;
        let bytes = call.success(&response)?;
        let released = self.with_access(|grants, events, _| {
            if grants.is_some() && events.write && (!deleting || events.delete) {
                send(bytes, succeeded);
                true
            } else {
                send(denied, false);
                false
            }
        });
        if released && let Some(edit) = edit {
            record(ConfirmedEdit::Appointment {
                name: &edit.name,
                transition: edit.transition.as_ref(),
                location: edit.location,
            });
        }
        drop(observation);
        Some(())
    }

    async fn apply_change<'a>(
        &'a self,
        change: Change<'_>,
        held_observation: &mut Option<CalendarObservation<'a>>,
    ) -> Result<Applied, Refusal> {
        let deleting = matches!(change, Change::Delete(_));
        let authorized = || {
            self.with_access(|grants, events, _| {
                if !(events.write && (!deleting || events.delete)) {
                    return None;
                }
                Some(grants?.calendar?.location)
            })
        };
        let source = self.calendar.as_ref().ok_or(Refusal::Unavailable)?;
        let location = authorized().ok_or(Refusal::Unavailable)?;
        if matches!(&change,Change::Write{save,..} if save.location.is_some() && !location) {
            return Err(Refusal::Unavailable);
        }
        let current = || authorized() == Some(location);
        let observation = source
            .wait_for_observation(CalendarOperation::Write, current)
            .await
            .ok_or(Refusal::Unavailable)?;
        // Keep the observation through the request's response and notification handoff.
        let observation = held_observation.insert(observation);
        let missing = || observation.retire();
        let mut policy = source.policy;
        policy.write = true;
        let policy_current = || source.policy_is_current();
        let writer = Writer {
            search: self,
            source,
            location,
            deleting,
            provider: EventTarget {
                account: &source.account,
                policy,
                collection: source.collection,
                current: &current,
                missing: &missing,
            },
            handles: Handles::for_session(self).ok_or(Refusal::Unavailable)?,
            key: self.attempt_key(source).ok_or(Refusal::Unavailable)?,
            ledger: source
                .lock_attempts(&policy_current)
                .ok_or(Refusal::Unknown)?,
            dispatched: Cell::new(false),
        };
        match change {
            Change::Delete(version) => writer.remove(version).await,
            Change::Write {
                request,
                prior,
                save,
            } => writer.save(request, prior, save).await,
        }
    }

    // Match the collection key independently of bearer refresh.
    fn attempt_key(&self, source: &CalendarSource<'_>) -> Option<hmac::Key> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Binding<'a> {
            owner_id: &'a str,
            connection_id: &'a str,
            mailbox_id: &'a str,
        }
        let inbox = &self.session.request.inbox;
        let account = &source.account;
        let scope = Binding {
            owner_id: inbox.scope.owner_id,
            connection_id: inbox.scope.connection_id,
            mailbox_id: inbox.scope.mailbox_id,
        };
        let principal = crate::caldav::encoded_principal(account.origin, account.username)?;
        let path = format!("{principal}/Calendar/{}/", source.collection);
        let bytes = serde_json::to_vec(&(
            "ponsonby/calendar/v1",
            scope,
            account.origin,
            path,
            "references",
        ))
        .ok()?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, inbox.reference_key);
        Some(hmac::Key::new(
            hmac::HMAC_SHA256,
            hmac::sign(&key, &bytes).as_ref(),
        ))
    }
}

impl Writer<'_> {
    fn mac(&self, fields: impl Serialize) -> Result<String, Refusal> {
        let bytes = serde_json::to_vec(&fields).map_err(|_| Refusal::Unavailable)?;
        Ok(B64.encode(hmac::sign(&self.key, &bytes)))
    }

    /// Recheck the bearer and consent with both locks held through the
    /// ledger transaction. The transaction itself validates the creation.
    fn authorized<T>(&self, change: impl FnOnce() -> Option<T>) -> Option<T> {
        let session = self.search.session;
        session.with_decision(|d| {
            let c = d?.calendar?;
            if !self.source.write
                || !c.details
                || !c.write
                || self.deleting && !c.delete
                || !self.source.matches(c)
            {
                return None;
            }
            session.request.now()?;
            change()
        })
    }

    async fn dispatch(
        &self,
        record: &mut Record,
        name: &str,
        prior: Option<&MemberFile>,
        body: Option<String>,
    ) -> Result<(), Refusal> {
        let result = self
            .provider
            .change(name, prior, body, |send| {
                self.authorized(|| {
                    self.ledger.transition(record, Phase::Reconciling)?;
                    record.phase = Phase::Reconciling;
                    self.search.session.request.now()?;
                    send()?;
                    self.dispatched.set(true);
                    request_budget::settle_dispatched_mutation();
                    Some(())
                })
            })
            .await;
        match result {
            Some(Acknowledgment::Conflict) => {
                // The final comparison can establish a conflict before
                // enqueue. That save is as terminal as a refused PUT.
                self.ledger
                    .transition(record, Phase::Rejected)
                    .ok_or(Refusal::Unknown)?;
                Err(Refusal::Conflict)
            }
            Some(Acknowledgment::Accepted) if self.dispatched.get() => Ok(()),
            _ if self.dispatched.get() => Err(Refusal::Unknown),
            _ => {
                if record.phase == Phase::Reconciling {
                    self.ledger
                        .transition(record, Phase::Denied)
                        .ok_or(Refusal::Unknown)?;
                }
                Err(Refusal::Unavailable)
            }
        }
    }

    async fn file(&self, target: &str) -> Result<MemberFile, Refusal> {
        let mut found = None;
        self.provider
            .account
            .event_report_observing(
                self.provider.policy,
                self.provider.collection,
                self.provider.current,
                self.provider.missing,
                |name, etag, data| {
                    read_component(&unfold(data)?, Component::EventEnvelope, |_| Ok(())).ok()?;
                    if self.handles.target(name)? == target {
                        if found.is_some() {
                            return None;
                        }
                        found = Some(MemberFile {
                            name: name.to_owned(),
                            etag: etag.to_owned(),
                            data: data.to_owned(),
                        });
                    }
                    Some(())
                },
            )
            .await
            .map_err(|_| Refusal::Unavailable)?;
        found.ok_or(Refusal::Conflict)
    }

    async fn locate(&self, version: Version<'_>) -> Result<Existing, Refusal> {
        let super::handles::Opened { range, target, .. } = self
            .handles
            .open(version.reference)
            .ok_or(Refusal::Conflict)?;
        let file = self.file(&target).await?;
        let event = Editable::parse(&file.data).ok_or(Refusal::Unavailable)?;
        let (reference, revision) = self
            .handles
            .identify(
                range,
                &file.name,
                &file.etag,
                event_content(&file.data).as_ref(),
                event.uid(),
                None,
            )
            .ok_or(Refusal::Unavailable)?;
        if reference != version.reference {
            return Err(Refusal::Conflict);
        }
        Ok(Existing {
            file,
            event,
            revision,
        })
    }
}
