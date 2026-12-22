// SPDX-License-Identifier: AGPL-3.0-only

//! Scope native mutations to one confirmed collection and their VTODO identity.

use std::cell::Cell;

use super::{CalDavAccount, DiscoveryPolicy, Home, ManagedTask, ReadRequest, TaskRead};
use crate::{
    caldav::{
        eligibility::privileges,
        multistatus::{self, DAV, Properties, leaf, only, unique},
        transport::{self, Acknowledgment, MemberRequest},
    },
    calendar_membership::{Component, strong_etag},
    task_reader::{Claim, File},
};

pub(crate) struct TaskTarget<'a> {
    pub account: &'a CalDavAccount<'a>,
    pub policy: DiscoveryPolicy<'a>,
    pub collection: &'a str,
    pub current: &'a dyn Fn() -> bool,
    pub missing: &'a dyn Fn(),
    pub deleting: bool,
}

pub(crate) enum TaskLookup {
    Present(File),
    Missing,
    Conflict,
}

pub(crate) enum TaskWrite<'a> {
    Create(String),
    Update { previous: &'a File, body: String },
    Delete(&'a File),
}

impl TaskTarget<'_> {
    async fn verify(&self, home: &Home<'_>) -> Option<()> {
        let xml = self
            .account
            .read_while_current(home, ReadRequest::Home, &self.current)
            .await
            .ok()?;
        let target = self.deleting.then_some(self.collection);
        let eligible = multistatus::read_for_operation(home, &xml, self.policy, target)?;
        eligible
            .options
            .iter()
            .any(|item| item.collection == self.collection && item.combined)
            .then_some(())
    }

    pub(crate) async fn lookup(&self, claim: &Claim) -> Option<TaskLookup> {
        let found = self.inspect(claim, None).await?;
        if matches!(found, TaskLookup::Present(_)) {
            let home = self
                .account
                .confirmed_home(&self.policy, self.collection)
                .ok()?;
            self.verify(&home).await?;
            (self.current)().then_some(())?;
        }
        Some(found)
    }

    async fn inspect(&self, claim: &Claim, update_etag: Option<&str>) -> Option<TaskLookup> {
        let (_, inventory) = self
            .account
            .task_inventory(self.policy, self.collection, self.current, self.missing)
            .await
            .ok()?;
        let home = self
            .account
            .confirmed_home(&self.policy, self.collection)
            .ok()?;
        if self.deleting {
            self.verify(&home).await?;
        }
        let Some((etag, Component::Task)) = inventory.member(&claim.name) else {
            return Some(TaskLookup::Missing);
        };
        if let Some(previous) = update_etag
            && !self
                .verify_member_write(&home, &claim.name, previous)
                .await?
        {
            return Some(TaskLookup::Conflict);
        }
        let replaced = Cell::new(false);
        let file = self
            .account
            .covered_task(
                ManagedTask {
                    name: &claim.name,
                    uid: &claim.uid,
                },
                TaskRead {
                    policy: self.policy,
                    collection: self.collection,
                    etag,
                },
                self.current,
                self.missing,
                || replaced.set(true),
            )
            .await;
        if replaced.get() {
            Some(TaskLookup::Missing)
        } else {
            Some(TaskLookup::Present(file.ok()?))
        }
    }

    async fn verify_member_write(&self, home: &Home<'_>, name: &str, etag: &str) -> Option<bool> {
        let path = format!("{}{}/{name}", home.path, self.collection);
        let bytes = self
            .account
            .read_while_current(home, ReadRequest::MemberPrivileges(&path), &self.current)
            .await
            .ok()?;
        let doc = multistatus::document(&bytes, 64 * 1024, false)?;
        let root = doc.root_element();
        let response = only(root)?;
        if !root.has_tag_name((DAV, "multistatus")) || !response.has_tag_name((DAV, "response")) {
            return None;
        }
        let href = leaf(unique(response, (DAV, "href"))?)?;
        if home.path_for(href)? != format!("{}/Calendar/{}/{name}", home.principal, self.collection)
        {
            return None;
        }
        let props = Properties::parse(response, |key| {
            matches!(key, (DAV, "getetag" | "current-user-privilege-set"))
        })?;
        let allowed = privileges(props.get(DAV, "current-user-privilege-set")?)?;
        if !allowed.contains(&(DAV, "read")) || !allowed.contains(&(DAV, "write-content")) {
            return None;
        }
        let current = leaf(props.get(DAV, "getetag")?)?;
        strong_etag(current).then_some(current == etag)
    }

    /// Revalidate the exact original member including its body as the last
    /// DAV read before enqueue. A reused ETag alone cannot identify a task.
    pub(crate) async fn change(
        &self,
        claim: &Claim,
        operation: TaskWrite<'_>,
        replaced: impl FnOnce(),
        dispatch: impl FnOnce(crate::mailcow_https::Enqueue<'_>) -> Option<()>,
    ) -> Option<Acknowledgment> {
        let target = ManagedTask {
            name: &claim.name,
            uid: &claim.uid,
        };
        target.validated_uid().ok()?;
        if !self.policy.write || self.deleting != matches!(operation, TaskWrite::Delete(_)) {
            return None;
        }
        let home = self
            .account
            .confirmed_home(&self.policy, self.collection)
            .ok()?;
        let request = match operation {
            TaskWrite::Create(body) => {
                let (_, inventory) = self
                    .account
                    .task_inventory(self.policy, self.collection, self.current, self.missing)
                    .await
                    .ok()?;
                if inventory.member(&claim.name).is_some() {
                    return Some(Acknowledgment::Conflict);
                }
                MemberRequest::PutTask {
                    previous: None,
                    body,
                }
            }
            TaskWrite::Update { previous, .. } | TaskWrite::Delete(previous) => {
                let update_etag =
                    matches!(operation, TaskWrite::Update { .. }).then_some(previous.etag.as_str());
                let current = match self.inspect(claim, update_etag).await? {
                    TaskLookup::Present(file) => file,
                    TaskLookup::Conflict => return Some(Acknowledgment::Conflict),
                    TaskLookup::Missing => {
                        replaced();
                        return (!self.deleting).then_some(Acknowledgment::Conflict);
                    }
                };
                if current.name != previous.name
                    || current.etag != previous.etag
                    || current.calendar != previous.calendar
                {
                    return Some(Acknowledgment::Conflict);
                }
                match operation {
                    TaskWrite::Update { body, .. } => MemberRequest::PutTask {
                        previous: Some(&previous.etag),
                        body,
                    },
                    TaskWrite::Delete(_) => MemberRequest::RemoveTask(&previous.etag),
                    TaskWrite::Create(_) => return None,
                }
            }
        };
        let path = format!("{}{}/{}", home.path, self.collection, claim.name);
        transport::member(self.account, &home, &path, request, dispatch).await
    }

    pub(crate) async fn absent(&self, claim: &Claim) -> Option<()> {
        let target = ManagedTask {
            name: &claim.name,
            uid: &claim.uid,
        };
        target.validated_uid().ok()?;
        let home = self
            .account
            .confirmed_home(&self.policy, self.collection)
            .ok()?;
        let (_, inventory) = self
            .account
            .task_inventory(self.policy, self.collection, self.current, self.missing)
            .await
            .ok()?;
        if inventory.member(&claim.name).is_some() {
            return None;
        }
        self.verify(&home).await?;
        let path = format!("{}{}/{}", home.path, self.collection, claim.name);
        let response = transport::member(
            self.account,
            &home,
            &path,
            MemberRequest::CheckAbsent,
            |dispatch| (self.current)().then(dispatch).flatten(),
        )
        .await?;
        if response != Acknowledgment::Absent {
            return None;
        }
        self.verify(&home).await?;
        (self.current)().then_some(())
    }
}
