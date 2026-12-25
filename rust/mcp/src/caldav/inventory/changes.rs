// SPDX-License-Identifier: AGPL-3.0-only

//! Conditional mutation of one verified VEVENT. Never load an arbitrary
//! replacement with GET, even when the provider reuses an ETag.

use super::{
    CalDavAccount, CalendarProfile, DiscoveryPolicy, MemberRows, ReadRequest, Report, multistatus,
    read_members,
    transport::{self, Acknowledgment, MemberRequest},
};
use crate::{calendar_membership::direct_name, universal_search::event_content};

pub(crate) struct MemberFile {
    pub name: String,
    pub etag: String,
    pub data: String,
}

pub(crate) struct EventTarget<'a> {
    pub account: &'a CalDavAccount<'a>,
    pub policy: DiscoveryPolicy<'a>,
    pub collection: &'a str,
    pub current: &'a dyn Fn() -> bool,
    pub missing: &'a dyn Fn(),
}

impl EventTarget<'_> {
    async fn verify(&self, deleting: bool) -> Option<()> {
        if !(self.current)() {
            return None;
        }
        let home = self
            .account
            .report_home(
                &self.policy,
                self.collection,
                CalendarProfile::for_events(&self.policy),
            )
            .ok()?;
        let bytes =
            transport::read_observing(self.account, &home, ReadRequest::Home, || {}, self.current)
                .await?;
        if !(self.current)() {
            return None;
        }
        let eligible = multistatus::read_for_operation(
            &home,
            &bytes,
            self.policy,
            deleting.then_some(self.collection),
        )?;
        eligible
            .options
            .iter()
            .any(|item| {
                item.collection == self.collection
                    && item.combined == self.policy.confirmed_combined.is_some()
            })
            .then_some(())
    }

    /// Obtain a complete typed inventory, then repeat the typed report last
    /// before changing an existing member. SOGo may ignore If-Match.
    pub(crate) async fn change(
        &self,
        name: &str,
        previous: Option<&MemberFile>,
        body: Option<String>,
        dispatch: impl FnOnce(crate::mailcow_https::Enqueue<'_>) -> Option<()>,
    ) -> Option<Acknowledgment> {
        if !self.policy.write || !direct_name(name) {
            return None;
        }
        let home = self
            .account
            .report_home(
                &self.policy,
                self.collection,
                CalendarProfile::for_events(&self.policy),
            )
            .ok()?;
        let path = format!("{}{}/", home.path, self.collection);
        let deleting = body.is_none();
        self.verify(deleting).await?;
        let (coverage, _) = self
            .account
            .read_coverage(
                self.policy,
                self.collection,
                CalendarProfile::for_events(&self.policy),
                Report::EventFiles,
                &self.current,
                &self.missing,
            )
            .await
            .ok()?;
        self.verify(deleting).await?;
        if let Some(expected) = previous {
            let matches = |rows: &[super::MemberRow]| {
                rows.iter().any(|r| {
                    r.name == name
                        && r.etag == expected.etag
                        && r.calendar_data.as_ref().is_some_and(|data| {
                            event_content(data).as_ref() == event_content(&expected.data).as_ref()
                        })
                })
            };
            if expected.name != name || !matches(&coverage.appointments) {
                return Some(Acknowledgment::Conflict);
            }
            if !(self.current)() {
                return None;
            }
            let report = transport::read_observing(
                self.account,
                &home,
                ReadRequest::ComponentReport(&path, Report::EventFiles),
                self.missing,
                self.current,
            )
            .await?;
            let rows = read_members(
                &home,
                &format!("{}/Calendar/{}/", home.principal, self.collection),
                MemberRows::Report(Report::EventFiles),
                &report,
            )
            .ok()?;
            if !matches(&rows) {
                return Some(Acknowledgment::Conflict);
            }
        } else if coverage.membership.member(name).is_some() {
            return Some(Acknowledgment::Conflict);
        }
        let path = path + name;
        let operation = match body {
            Some(body) => MemberRequest::Put {
                previous: previous.map(|f| f.etag.as_str()),
                body,
            },
            None => MemberRequest::Remove(&previous?.etag),
        };
        transport::member(self.account, &home, &path, operation, dispatch).await
    }

    pub(crate) async fn absent(&self, name: &str) -> Option<()> {
        if !self.policy.write || !direct_name(name) {
            return None;
        }
        let home = self
            .account
            .report_home(
                &self.policy,
                self.collection,
                CalendarProfile::for_events(&self.policy),
            )
            .ok()?;
        self.verify(true).await?;
        let (coverage, _) = self
            .account
            .read_coverage(
                self.policy,
                self.collection,
                CalendarProfile::for_events(&self.policy),
                Report::EventFiles,
                &self.current,
                &self.missing,
            )
            .await
            .ok()?;
        if coverage.membership.member(name).is_some() {
            return None;
        }
        let path = format!("{}{}/{name}", home.path, self.collection);
        let answer = transport::member(
            self.account,
            &home,
            &path,
            MemberRequest::CheckAbsent,
            |send| (self.current)().then(send).flatten(),
        )
        .await?;
        if answer != Acknowledgment::Absent {
            return None;
        }
        self.verify(true).await
    }
}
