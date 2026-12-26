// SPDX-License-Identifier: AGPL-3.0-only

//! Release managed notes through the signed session and the paired claim store.

mod changes;
mod mutation;
mod recovery;

use std::cell::RefCell;

pub(crate) use mutation::is_task_mutation;
pub(super) use mutation::mutation_tools;

use base64::prelude::{BASE64_URL_SAFE_NO_PAD as B64, Engine as _};
use ring::{
    hmac,
    rand::{SecureRandom as _, SystemRandom},
};
use serde_json::{Value, json};
use tokio::runtime::Handle;

use super::{CalendarSource, Decision, StoredSearch, StoredSession};
use crate::{
    caldav::{ManagedTask, TaskRead, VerifiedInventory},
    calendar_claim::{CalendarObservationGuard, tasks::Notes},
    calendar_membership::Component,
    mail_page::PageCall,
    protocol::Revision,
    session_ledger::CalendarChoice,
    task_reader::{self, Claim, File, Grant, Observation, Snapshot, TaskAccess},
};

const LISTS: &str = "list_task_lists";
const LIST: &str = "list_tasks";
const SEARCH: &str = "search_tasks";
const OPEN: &str = "get_task";

pub(crate) fn is_task_tool(name: &str) -> bool {
    matches!(name, LISTS | LIST | SEARCH | OPEN)
}

pub(crate) fn tools(categories: bool) -> [Value; 4] {
    let reference = json!({"type":"string","pattern":"^[A-Za-z0-9_-]{43}$"});
    let cursor = json!({"type":"string"});
    let mut filters = json!({
        "listRef":reference, "cursor":cursor, "query":{"type":"string"},
        "field":{"enum":["title","progress","any"]},
        "status":{"enum":["open","completed","cancelled"]}
    });
    if categories {
        filters["category"] = json!({"type":["string","null"]});
    }
    let tool = |name, description, properties: Value, required: &[&str]| {
        json!({
            "name":name, "description":description,
            "inputSchema":{
                "$schema":"http://json-schema.org/draft-07/schema#","type":"object",
                "properties":properties,"required":required,"additionalProperties":false
            },
            "annotations":{"readOnlyHint":true,"destructiveHint":false,"openWorldHint":false},
            "execution":{"taskSupport":"forbidden"}
        })
    };
    [
        tool(
            LISTS,
            "List the selected SOGo calendar for managed tasks.",
            json!({}),
            &[],
        ),
        tool(
            LIST,
            "List current tasks saved through this connection. Continue with nextCursor when present.",
            json!({"listRef":reference,"cursor":cursor}),
            &["listRef"],
        ),
        tool(
            SEARCH,
            "Search saved tasks. Reuse the same filters with nextCursor, even on an empty page.",
            filters,
            &[],
        ),
        tool(
            OPEN,
            "Open a saved task and report field changes since its last observation.",
            json!({"listRef":reference,"reference":reference}),
            &["listRef", "reference"],
        ),
    ]
}

pub(crate) struct TaskIdentity {
    pub list_ref: String,
    pub note_scope: String,
    pub claim_scope: String,
    pub write: bool,
    pub delete: bool,
}

#[derive(Clone, Copy)]
pub(super) struct TaskRights {
    pub categories: bool,
    pub write: bool,
    pub delete: bool,
}

impl TaskIdentity {
    pub(super) fn rights(&self, choice: CalendarChoice<'_>) -> Option<TaskRights> {
        let categories = choice.task_categories?;
        let write = self.write && choice.task_write;
        Some(TaskRights {
            categories,
            write,
            delete: write && self.delete && choice.task_delete,
        })
    }
}

struct TaskSession<'a> {
    session: &'a StoredSession<'a>,
    source: &'a CalendarSource<'a>,
    claim: &'a crate::calendar_claim::CalendarClaim,
    identity: &'a TaskIdentity,
    observation: RefCell<Option<CalendarObservationGuard<'a>>>,
    inventory: RefCell<Option<VerifiedInventory>>,
    revisions: RefCell<Vec<(String, String)>>,
    unresolved: RefCell<Vec<Claim>>,
    recovered: RefCell<Option<File>>,
}

impl StoredSearch<'_> {
    pub(crate) fn read_tasks(
        &self,
        name: &str,
        protocol: Option<&str>,
        request: &Value,
        send: impl FnOnce(Vec<u8>, bool),
    ) -> Option<()> {
        Revision::subsequent(protocol).ok()?;
        let call = PageCall::parse(request, name)?;
        let denied = json!({"status":"unavailable"});
        let unavailable = if name == "get_task" {
            call.success(&json!({"status":"unavailable","message":"Task unavailable."}))?
        } else {
            call.task_failure(&denied)?
        };
        let configured = self
            .calendar
            .as_ref()
            .and_then(|source| Some((source, source.task_binding()?)));
        let Some((source, (identity, claim))) = configured else {
            send(unavailable, false);
            return Some(());
        };
        let access = TaskSession::new(self.session, source, identity, claim);
        let empty = json!({});
        let args = call.params.get("arguments").unwrap_or(&empty);
        if let Some(grant) = access.current()
            && (call.params.get("task").is_some()
                || !task_reader::valid_arguments(name, args, &grant))
        {
            send(call.invalid("Invalid task arguments."), false);
            return Some(());
        }
        task_reader::read_tasks(
            &access,
            self.session.request.inbox.reference_key,
            name,
            args,
            |value| {
                if value != denied
                    && let Some(reply) = call.success(&value)
                {
                    send(reply, true);
                } else {
                    send(unavailable, false);
                }
            },
        );
        Some(())
    }
}

impl<'a> TaskSession<'a> {
    fn new(
        session: &'a StoredSession<'a>,
        source: &'a CalendarSource<'a>,
        identity: &'a TaskIdentity,
        claim: &'a crate::calendar_claim::CalendarClaim,
    ) -> Self {
        Self {
            session,
            source,
            claim,
            identity,
            observation: RefCell::new(None),
            inventory: RefCell::new(None),
            revisions: RefCell::new(Vec::new()),
            unresolved: RefCell::default(),
            recovered: RefCell::default(),
        }
    }

    fn grant(&self, decision: Decision<'_>) -> Option<Grant> {
        let choice = decision.calendar?;
        if !self.source.matches(choice) {
            return None;
        }
        let categories = choice.task_categories?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, self.session.request.inbox.reference_key);
        let binding = serde_json::to_vec(&[
            "ponsonby/task-reader/authorization/v1",
            decision.authorization_revision,
            &self.identity.list_ref,
            if categories { "categories" } else { "fields" },
        ])
        .ok()?;
        Some(Grant {
            list_ref: self.identity.list_ref.clone(),
            note_scope: self.identity.note_scope.clone(),
            authorization_revision: B64.encode(hmac::sign(&key, &binding)),
            categories,
        })
    }

    fn with_notes<T>(&self, grant: &Grant, f: impl FnOnce(Notes<'_>) -> Option<T>) -> Option<T> {
        self.session.with_decision(|decision| {
            if &self.grant(decision?)? != grant {
                return None;
            }
            self.claim.with_notes(&self.identity.claim_scope, |notes| {
                self.session.request.now()?;
                f(notes)
            })
        })
    }

    fn missing_collection(&self) {
        // An authenticated direct 404 is durable even if consent is withdrawn
        // while the already dispatched request is receiving its reply.
        if let Some(observation) = self.observation.borrow().as_ref() {
            observation.retire();
        }
    }

    fn missing_note(&self, claim: &Claim) {
        // Once a verified report has proved absence, withdrawal cannot
        // revive the old identity. This records only a local retirement.
        if self
            .claim
            .retire_note(&self.identity.claim_scope, claim)
            .is_none()
            && let Some(observation) = self.observation.borrow().as_ref()
        {
            observation.block();
        }
    }

    fn cover(&self, grant: &Grant) -> Option<(String, VerifiedInventory)> {
        Handle::current().block_on(self.cover_current(|| self.current().as_ref() == Some(grant)))
    }

    async fn cover_current(
        &self,
        current: impl Fn() -> bool,
    ) -> Option<(String, VerifiedInventory)> {
        self.source
            .account
            .task_inventory(self.source.policy, self.source.collection, current, || {
                self.missing_collection()
            })
            .await
            .ok()
    }

    async fn read_covered(
        &self,
        claim: &Claim,
        etag: &str,
        current: impl Fn() -> bool,
    ) -> Option<File> {
        self.source
            .account
            .covered_task(
                ManagedTask {
                    name: &claim.name,
                    uid: &claim.uid,
                },
                TaskRead {
                    policy: self.source.policy,
                    collection: self.source.collection,
                    etag,
                },
                current,
                || self.missing_collection(),
                || self.missing_note(claim),
            )
            .await
            .ok()
    }

    fn finish(
        &self,
        grant: &Grant,
        page: &[Claim],
        change: Option<Observation<'_>>,
        send: impl FnOnce(bool),
    ) {
        let mut pending = Some(send);
        self.session.with_decision(|decision| {
            if &self.grant(decision?)? != grant {
                return None;
            }
            if let Some(observation) = change {
                let [claim] = page else {
                    return None;
                };
                return self.claim.observe_note(
                    &self.identity.claim_scope,
                    claim,
                    observation,
                    || self.session.request.now().is_some(),
                    || {
                        if let Some(send) = pending.take() {
                            send(true);
                        }
                    },
                );
            }
            self.claim.with_notes(&self.identity.claim_scope, |notes| {
                for claim in page {
                    let eligible = if self.unresolved.borrow().contains(claim) {
                        notes.provisional(claim)?
                    } else {
                        notes.confirmed(&claim.reference).as_ref() == Some(claim)
                    };
                    if !eligible {
                        return None;
                    }
                }
                self.session.request.now()?;
                let send = pending.take()?;
                send(true);
                Some(())
            })
        });
        if let Some(send) = pending {
            send(false);
        }
    }
}

impl TaskAccess for TaskSession<'_> {
    fn nonce(&self) -> Option<[u8; 12]> {
        let mut nonce = [0; 12];
        SystemRandom::new().fill(&mut nonce).ok()?;
        Some(nonce)
    }

    fn current(&self) -> Option<Grant> {
        self.session.with_decision(|decision| {
            let grant = self.grant(decision?)?;
            self.claim.with_current(|active| {
                (active && self.session.request.now().is_some()).then_some(grant)
            })
        })
    }

    fn confirmed(&self, grant: &Grant, reference: &str) -> Option<Claim> {
        self.with_notes(grant, |notes| notes.confirmed(reference))
    }

    fn candidates(&self, grant: &Grant, after: Option<&str>, limit: usize) -> Option<Vec<Claim>> {
        let entries = self.with_notes(grant, |notes| notes.candidates(after, limit))?;
        let mut claims = Vec::with_capacity(entries.len());
        for (claim, provisional) in entries {
            if provisional {
                self.unresolved.borrow_mut().push(claim.clone());
            }
            claims.push(claim);
        }
        Some(claims)
    }

    fn reconcile_candidate(&self, grant: &Grant, claim: &Claim) -> Option<bool> {
        self.recover(grant, claim)
    }

    fn checkpoint(&self, grant: &Grant, claim: &Claim) -> Option<Option<Snapshot>> {
        self.with_notes(grant, |notes| notes.checkpoint(claim))
    }

    fn display_name(&self, grant: &Grant) -> Option<String> {
        let read = Handle::current().block_on(
            self.claim
                .begin_task_read(|| self.current().as_ref() == Some(grant)),
        )?;
        self.observation.replace(Some(read));
        let (label, inventory) = self.cover(grant)?;
        self.inventory.replace(Some(inventory));
        Some(label)
    }

    fn read(&self, grant: &Grant, claim: &Claim) -> Option<File> {
        let inventory = self.inventory.borrow();
        let Some((etag, Component::Task)) = inventory.as_ref()?.member(&claim.name) else {
            self.missing_note(claim);
            return None;
        };
        let file = if let Some(recovered) = self.recovered.take() {
            if recovered.name != claim.name || recovered.etag != etag {
                return None;
            }
            recovered
        } else {
            Handle::current().block_on(self.read_covered(claim, etag, || {
                self.confirmed(grant, &claim.reference).as_ref() == Some(claim)
            }))?
        };
        self.revisions
            .borrow_mut()
            .push((claim.name.clone(), etag.to_owned()));
        Some(file)
    }

    fn publish(
        &self,
        grant: &Grant,
        page: &[Claim],
        change: Option<Observation<'_>>,
        send: impl FnOnce(bool),
    ) {
        let Some((_, current)) = self.cover(grant) else {
            return send(false);
        };
        let observed = self.revisions.borrow();
        for claim in page {
            let Some((_, etag)) = observed.iter().find(|(name, _)| name == &claim.name) else {
                // The bounded lookahead establishes local pagination only.
                continue;
            };
            match current.member(&claim.name) {
                Some((latest, Component::Task)) if latest == etag => (),
                Some((_, Component::Task)) => return send(false),
                Some((_, Component::Appointment)) | None => {
                    self.missing_note(claim);
                    return send(false);
                }
            }
        }
        self.finish(grant, page, change, send);
    }
}
