// SPDX-License-Identifier: AGPL-3.0-only

use std::cell::{Cell, RefCell};

use ponsonby_mcp::task_reader::{
    Claim, File, Grant, Observation, Snapshot, TaskAccess, read_tasks,
};
use serde_json::Value;

pub(super) const LIST_NAME: &str = "Private fixture postcards";
pub(super) const KEY: [u8; 32] = [17; 32];

pub(super) fn fixture_identity(prefix: &str, index: usize) -> String {
    format!("{prefix}{index:041}A")
}

pub(super) fn list_ref() -> String {
    fixture_identity("L", 1)
}

pub(super) fn calendar(uid: &str, fields: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Fixture//Task Reader//EN\r\n\
         BEGIN:VTODO\r\nUID:{uid}\r\n{fields}END:VTODO\r\nEND:VCALENDAR\r\n"
    )
}

pub(super) struct ManagedTask {
    pub(super) claim: Claim,
    pub(super) file: RefCell<Option<File>>,
    pub(super) checkpoint: RefCell<Option<Snapshot>>,
}

impl ManagedTask {
    pub(super) fn new(index: usize, fields: &str) -> Self {
        let uid = fixture_identity("U", index);
        let name = format!("{uid}.ics");
        Self {
            file: RefCell::new(Some(File {
                name: name.clone(),
                etag: format!("\"private-etag-{index}\""),
                calendar: calendar(&uid, fields),
            })),
            claim: Claim {
                reference: fixture_identity("R", index),
                uid,
                name,
            },
            checkpoint: RefCell::new(None),
        }
    }

    pub(super) fn edit(&self, fields: &str) {
        let mut file = self.file.borrow_mut();
        let file = file.as_mut().expect("fixture native file");
        file.calendar = calendar(&self.claim.uid, fields);
        file.etag = "\"updated-private-etag\"".to_owned();
    }
}

pub(super) enum BeforePublish {
    Revoke,
    NarrowCategories,
    Retire(String),
    AdvanceCheckpoint(Snapshot),
}

pub(super) struct PrivateList {
    pub(super) grant: RefCell<Option<Grant>>,
    pub(super) tasks: Vec<ManagedTask>,
    pub(super) coverage_available: Cell<bool>,
    pub(super) checkpoint_available: Cell<bool>,
    pub(super) before_publish: Cell<Option<BeforePublish>>,
    pub(super) reads: RefCell<Vec<String>>,
    pub(super) checkpoint_reads: Cell<usize>,
    pub(super) checkpoint_writes: Cell<usize>,
    pub(super) next_nonce: Cell<Option<u32>>,
    retired: RefCell<Option<String>>,
    publishing: Cell<bool>,
}

impl PrivateList {
    pub(super) fn new(categories: bool, tasks: Vec<ManagedTask>) -> Self {
        Self {
            grant: RefCell::new(Some(Grant {
                list_ref: list_ref(),
                note_scope: fixture_identity("S", 1),
                authorization_revision: fixture_identity("A", 1),
                categories,
            })),
            tasks,
            coverage_available: Cell::new(true),
            checkpoint_available: Cell::new(true),
            before_publish: Cell::new(None),
            reads: RefCell::new(Vec::new()),
            checkpoint_reads: Cell::new(0),
            checkpoint_writes: Cell::new(0),
            next_nonce: Cell::new(Some(1)),
            retired: RefCell::new(None),
            publishing: Cell::new(false),
        }
    }

    pub(super) fn call(&self, method: &str, args: &Value) -> Value {
        self.call_with_key(&KEY, method, args)
    }

    pub(super) fn call_with_key(&self, key: &[u8; 32], method: &str, args: &Value) -> Value {
        let mut reply = None;
        read_tasks(self, key, method, args, |value| {
            if value["status"] != "unavailable" {
                assert!(
                    self.publishing.get(),
                    "disclosed outside final authorization"
                );
            }
            reply = Some(value);
        });
        reply.expect("call returned without delivering a result")
    }

    fn confirmed_task(&self, reference: &str) -> Option<&ManagedTask> {
        let retired = self.retired.borrow();
        if retired.as_deref() == Some(reference) {
            return None;
        }
        self.tasks
            .iter()
            .find(|task| task.claim.reference == reference)
    }

    fn is_current(&self, grant: &Grant) -> bool {
        self.grant.borrow().as_ref() == Some(grant)
    }
}

impl TaskAccess for PrivateList {
    fn current(&self) -> Option<Grant> {
        self.grant.borrow().clone()
    }

    fn nonce(&self) -> Option<[u8; 12]> {
        // Each scenario has one issuer, with a nonce counter scoped to that issuer.
        let counter = self.next_nonce.get()?;
        self.next_nonce.set(counter.checked_add(1));
        let mut nonce = [0; 12];
        nonce[8..].copy_from_slice(&counter.to_be_bytes());
        Some(nonce)
    }

    fn confirmed(&self, grant: &Grant, reference: &str) -> Option<Claim> {
        if !self.is_current(grant) {
            return None;
        }
        Some(self.confirmed_task(reference)?.claim.clone())
    }

    fn candidates(&self, grant: &Grant, after: Option<&str>, limit: usize) -> Option<Vec<Claim>> {
        if !self.is_current(grant) {
            return None;
        }
        let retired = self.retired.borrow();
        Some(
            self.tasks
                .iter()
                .filter(|task| after.is_none_or(|after| task.claim.reference.as_str() > after))
                .filter(|task| retired.as_deref() != Some(task.claim.reference.as_str()))
                .take(limit)
                .map(|task| task.claim.clone())
                .collect(),
        )
    }

    fn checkpoint(&self, grant: &Grant, claim: &Claim) -> Option<Option<Snapshot>> {
        self.checkpoint_reads.set(self.checkpoint_reads.get() + 1);
        if !self.is_current(grant) || !self.checkpoint_available.get() {
            return None;
        }
        Some(
            self.confirmed_task(&claim.reference)?
                .checkpoint
                .borrow()
                .clone(),
        )
    }

    fn display_name(&self, grant: &Grant) -> Option<String> {
        (self.is_current(grant) && self.coverage_available.get()).then(|| LIST_NAME.to_owned())
    }

    fn read(&self, grant: &Grant, claim: &Claim) -> Option<File> {
        self.reads.borrow_mut().push(claim.reference.clone());
        if !self.is_current(grant) {
            return None;
        }
        let task = self.confirmed_task(&claim.reference)?;
        let file = task.file.borrow();
        let file = file.as_ref()?;
        Some(File {
            name: file.name.clone(),
            etag: file.etag.clone(),
            calendar: file.calendar.clone(),
        })
    }

    fn publish(
        &self,
        grant: &Grant,
        page: &[Claim],
        change: Option<Observation<'_>>,
        send: impl FnOnce(bool),
    ) {
        match self.before_publish.take() {
            Some(BeforePublish::Revoke) => {
                self.grant.replace(None);
            }
            Some(BeforePublish::NarrowCategories) => {
                self.grant
                    .borrow_mut()
                    .as_mut()
                    .expect("fixture grant")
                    .categories = false;
            }
            Some(BeforePublish::Retire(reference)) => {
                self.retired.replace(Some(reference));
            }
            Some(BeforePublish::AdvanceCheckpoint(current)) => {
                let [claim] = page else {
                    panic!("get_task must hand off its exact claim");
                };
                let task = self.confirmed_task(&claim.reference).expect("fixture task");
                task.checkpoint.replace(Some(current));
            }
            None => {}
        }
        let claims_current = page
            .iter()
            .all(|claim| self.confirmed(grant, &claim.reference).as_ref() == Some(claim));
        if !claims_current || !self.is_current(grant) {
            send(false);
            return;
        }
        if let Some(change) = change {
            let [claim] = page else {
                panic!("checkpoint handoff requires exactly one claim");
            };
            let task = self.confirmed_task(&claim.reference).expect("fixture task");
            let mut checkpoint = task.checkpoint.borrow_mut();
            if checkpoint.as_ref() != change.before {
                send(false);
                return;
            }
            let write = self.checkpoint_writes.get() + 1;
            *checkpoint = Some(Snapshot {
                generation: fixture_identity("G", write),
                fields: change.after.clone(),
            });
            self.checkpoint_writes.set(write);
        }
        self.publishing.set(true);
        send(true);
        self.publishing.set(false);
    }
}
