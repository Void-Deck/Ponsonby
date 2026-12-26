// SPDX-License-Identifier: AGPL-3.0-only

//! Mutate only the original managed VTODO under the live combined-calendar rights.

mod create;
mod remove;
mod request;
mod update;

use std::cell::Cell;

use serde_json::{Value, json};

use super::{Grant, StoredSearch, TaskSession};
use crate::{
    caldav::{Acknowledgment, TaskLookup, TaskTarget},
    calendar_claim::{
        CalendarOperation,
        attempts::{Attempts, Record},
    },
    mail_page::PageCall,
    mailcow_https::Enqueue,
    protocol::Revision,
    request_budget,
    stored_session::notifications::{ConfirmedEdit, Transition},
    task_calendar::{CategoryAccess, TaskFields, parse_managed_task},
    task_reader::{
        Claim, File, Observation, Snapshot,
        observation::{Note, mac},
    },
};

pub(in crate::stored_session) use request::tools as mutation_tools;
use request::{CREATE, DELETE, Mutation, UPDATE, Version};

pub(crate) fn is_task_mutation(name: &str) -> bool {
    matches!(name, CREATE | UPDATE | DELETE)
}

struct Writer<'a, 'session> {
    access: &'a TaskSession<'session>,
    grant: &'a Grant,
    provider: TaskTarget<'a>,
    ledger: Attempts<'a>,
}

struct Saved {
    claim: Claim,
    note: Note,
    before: Option<Snapshot>,
    edit: Option<SavedEdit>,
}

enum SavedEdit {
    Created,
    Revised(TaskFields),
}

struct Deleted {
    claim: Claim,
    fields: TaskFields,
}

enum Success {
    Saved(Box<Saved>),
    Deleted(Option<Box<Deleted>>),
}

impl Success {
    fn confirmed_edit(&self) -> Option<ConfirmedEdit<'_>> {
        let (reference, transition) = match self {
            Self::Saved(saved) => {
                let after = &saved.note.fields;
                let transition = match saved.edit.as_ref()? {
                    SavedEdit::Created => Transition::Created(after),
                    SavedEdit::Revised(before) => Transition::Revised { before, after },
                };
                (&saved.claim.reference, transition)
            }
            Self::Deleted(Some(deleted)) => (
                &deleted.claim.reference,
                Transition::Deleted(&deleted.fields),
            ),
            Self::Deleted(None) => return None,
        };
        Some(ConfirmedEdit::Task {
            reference,
            transition,
        })
    }
}

enum Release {
    Allowed,
    CheckpointUnavailable,
    Denied,
}

#[derive(Clone, Copy)]
enum Failure {
    Unavailable,
    Conflict,
    Unknown,
}

impl Failure {
    fn value(self, deleting: bool) -> Value {
        let (status, message) = match self {
            Self::Unavailable => ("unavailable", "Task deletion is unavailable."),
            Self::Conflict => (
                "conflict",
                "The task changed in SOGo. I stopped without deleting it.",
            ),
            Self::Unknown => (
                "unknown",
                "I could not confirm whether SOGo deleted the task. Stop and tell the mailbox holder. Do not retry the deletion.",
            ),
        };
        if deleting {
            json!({"status":status,"message":message})
        } else if matches!(self, Self::Conflict) {
            json!({"status":status,"message":"The task changed. Reopen it before editing."})
        } else {
            json!({"status":status})
        }
    }
}

impl StoredSearch<'_> {
    pub(crate) async fn change_task(
        &self,
        name: &str,
        protocol: Option<&str>,
        request: &Value,
        send: impl FnOnce(Vec<u8>),
        record: &dyn Fn(ConfirmedEdit<'_>),
    ) -> Option<()> {
        Revision::subsequent(protocol).ok()?;
        let call = PageCall::parse(request, name)?;
        let deleting = name == DELETE;
        let denied = call.task_failure(&Failure::Unavailable.value(deleting))?;
        let Some((source, (identity, claim))) = self
            .calendar
            .as_ref()
            .and_then(|source| Some((source, source.task_binding()?)))
        else {
            send(denied);
            return Some(());
        };
        let access = TaskSession::new(self.session, source, identity, claim);
        let Some(grant) = access.mutation_grant(deleting) else {
            send(denied);
            return Some(());
        };
        let Some((list, mutation)) = call
            .params
            .get("arguments")
            .filter(|_| call.params.get("task").is_none())
            .and_then(|args| Mutation::parse(name, args, grant.categories))
        else {
            access.publish_mutation(&grant, deleting, None, |released| {
                send(if matches!(released, Release::Allowed) {
                    call.invalid("Invalid task arguments.")
                } else {
                    denied
                });
            });
            return Some(());
        };
        if list != identity.list_ref {
            send(denied);
            return Some(());
        }

        let result = access.mutate(&grant, deleting, mutation).await;
        let (response, saved) = match &result {
            Ok(Success::Saved(saved)) => (
                call.success(&json!({"status":"saved","task":saved.note.view()}))?,
                Some(saved.as_ref()),
            ),
            Ok(Success::Deleted(_)) => (call.success(&json!({"status":"deleted"}))?, None),
            Err(failure) => (call.task_failure(&failure.value(deleting))?, None),
        };
        let uncertain = call.task_failure(&Failure::Unknown.value(deleting))?;
        let mut released = false;
        access.publish_mutation(&grant, deleting, saved, |release| {
            released = matches!(release, Release::Allowed);
            send(match release {
                Release::Allowed => response,
                Release::CheckpointUnavailable => uncertain,
                Release::Denied => denied,
            });
        });
        // The observation marker still excludes polls after the claim and grant locks close.
        if released && let Some(edit) = result.as_ref().ok().and_then(Success::confirmed_edit) {
            record(edit);
        }
        Some(())
    }
}

impl TaskSession<'_> {
    fn with_mutation<T>(
        &self,
        deleting: bool,
        apply: impl FnOnce(Grant) -> Option<T>,
    ) -> Option<T> {
        self.session.with_decision(|decision| {
            let d = decision?;
            let rights = self.identity.rights(d.calendar?)?;
            if !rights.write || deleting && !rights.delete {
                return None;
            }
            let grant = self.grant(d)?;
            self.session.request.now()?;
            apply(grant)
        })
    }

    fn mutation_grant(&self, deleting: bool) -> Option<Grant> {
        self.with_mutation(deleting, |grant| {
            self.claim.with_current(|active| {
                (active && self.session.request.now().is_some()).then_some(grant)
            })
        })
    }

    async fn mutate(
        &self,
        grant: &Grant,
        deleting: bool,
        mutation: Mutation<'_>,
    ) -> Result<Success, Failure> {
        let current = || self.mutation_grant(deleting).as_ref() == Some(grant);
        let observation = self
            .claim
            .wait_for_observation(CalendarOperation::Write, current)
            .await
            .ok_or(Failure::Unknown)?;
        // The marker outlives the provider work and the final enqueue.
        self.observation.replace(Some(observation));
        let ledger = self.claim.lock_attempts().ok_or(Failure::Unknown)?;
        let missing = || self.missing_collection();
        let mut policy = self.source.policy;
        policy.write = true;
        let provider = TaskTarget {
            account: &self.source.account,
            policy,
            collection: self.source.collection,
            current: &current,
            missing: &missing,
            deleting,
        };
        let writer = Writer {
            access: self,
            grant,
            provider,
            ledger,
        };
        match mutation {
            Mutation::Create(create) => writer.create(&create).await,
            Mutation::Update(version, change) => writer.update(version, &change).await,
            Mutation::Delete(version) => writer.remove(version).await,
        }
    }

    fn publish_mutation(
        &self,
        expected: &Grant,
        deleting: bool,
        saved: Option<&Saved>,
        send: impl FnOnce(Release),
    ) {
        let mut pending = Some(send);
        self.with_mutation(deleting, |grant| {
            if &grant != expected {
                return None;
            }
            if let Some(saved) = saved {
                let fingerprints = saved.note.fingerprints(self.key(), &grant, &saved.claim)?;
                self.claim.observe_note(
                    &self.identity.claim_scope,
                    &saved.claim,
                    Observation {
                        before: saved.before.as_ref(),
                        after: &fingerprints,
                    },
                    || self.session.request.now().is_some(),
                    || {
                        if let Some(send) = pending.take() {
                            send(Release::Allowed);
                        }
                    },
                );
                if pending.is_none() {
                    return Some(());
                }
                return self.claim.with_notes(&self.identity.claim_scope, |notes| {
                    if notes.confirmed(&saved.claim.reference).as_ref() != Some(&saved.claim) {
                        return None;
                    }
                    self.session.request.now()?;
                    pending.take()?(Release::CheckpointUnavailable);
                    Some(())
                });
            }
            self.claim.with_current(|active| {
                if !active {
                    return None;
                }
                self.session.request.now()?;
                pending.take()?(Release::Allowed);
                Some(())
            })
        });
        if let Some(send) = pending {
            send(Release::Denied);
        }
    }

    fn key(&self) -> &[u8; 32] {
        self.session.request.inbox.reference_key
    }
}

impl Writer<'_, '_> {
    fn scope(&self) -> &str {
        &self.access.identity.claim_scope
    }

    fn mac(&self, parts: &[&str]) -> Result<String, Failure> {
        mac(self.access.key(), &self.grant.note_scope, parts).ok_or(Failure::Unavailable)
    }

    fn authorized<T>(&self, effect: impl FnOnce() -> Option<T>) -> Option<T> {
        self.access
            .with_mutation(self.provider.deleting, |current| {
                if &current != self.grant {
                    return None;
                }
                effect()
            })
    }

    fn now(&self) -> Result<i64, Failure> {
        self.access
            .session
            .request
            .now()
            .ok_or(Failure::Unavailable)
    }

    fn categories(&self) -> CategoryAccess {
        if self.grant.categories {
            CategoryAccess::Granted
        } else {
            CategoryAccess::Hidden
        }
    }

    fn claim(&self, reference: &str) -> Result<Claim, Failure> {
        self.access
            .with_notes(self.grant, |notes| notes.confirmed(reference))
            .ok_or(Failure::Unavailable)
    }

    fn before(&self, claim: &Claim) -> Result<Option<Snapshot>, Failure> {
        self.access
            .with_notes(self.grant, |notes| notes.checkpoint(claim))
            .ok_or(Failure::Unavailable)
    }

    fn note(&self, claim: &Claim, file: &File) -> Option<Note> {
        let (uid, fields) = parse_managed_task(&file.calendar, self.categories())?;
        (claim.name == file.name && claim.uid == uid).then_some(())?;
        Note::new(self.access.key(), self.grant, claim, &file.etag, fields)
    }

    async fn file(&self, claim: &Claim, confirmed: bool) -> Result<File, Failure> {
        match self.provider.lookup(claim).await {
            Some(TaskLookup::Present(file)) => Ok(file),
            Some(TaskLookup::Missing) if confirmed => {
                self.access.missing_note(claim);
                Err(Failure::Unavailable)
            }
            _ => Err(Failure::Unavailable),
        }
    }

    async fn review(&self, version: Version<'_>, claim: &Claim) -> Result<(File, Note), Failure> {
        let file = self.file(claim, true).await?;
        let note = self.note(claim, &file).ok_or(Failure::Unavailable)?;
        if note.revision != version.revision {
            return Err(Failure::Conflict);
        }
        Ok((file, note))
    }

    fn enqueue(
        &self,
        durable: impl FnOnce() -> Option<()>,
        sent: &Cell<bool>,
        dispatch: Enqueue<'_>,
    ) -> Option<()> {
        self.authorized(|| {
            durable()?;
            // Preparing a durable attempt can block past the bearer deadline.
            self.access.session.request.now()?;
            dispatch()?;
            sent.set(true);
            request_budget::settle_dispatched_mutation();
            Some(())
        })
    }
}

fn claim_for(record: &Record) -> Claim {
    Claim {
        reference: record.reference.clone(),
        name: record.name.clone(),
        uid: record.uid.clone(),
    }
}
