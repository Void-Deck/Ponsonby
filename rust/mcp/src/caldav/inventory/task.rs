// SPDX-License-Identifier: AGPL-3.0-only

//! A VTODO report can include substring matches. Pin the addressed file
//! to task membership before letting a local parser inspect its content.

pub(crate) mod mutation;

use std::collections::BTreeSet;

use super::{
    CalDavAccount, DiscoveryPolicy, Home, InvalidMembership, MemberRow, MemberRows, ReadRequest,
    Report, calendar_membership::direct_name, multistatus, read_members,
};

/// From the caller's approved task record for this collection. A UID
/// or member name supplied by a client is insufficient authority.
pub struct ManagedTask<'a> {
    pub name: &'a str,
    pub uid: &'a str,
}

/// Generated identifiers contain no XML metacharacters.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::caldav) struct TaskUid<'a>(&'a str);

impl<'a> TaskUid<'a> {
    pub(in crate::caldav) fn as_str(self) -> &'a str {
        self.0
    }
}

impl<'a> ManagedTask<'a> {
    fn validated_uid(&self) -> Result<TaskUid<'a>, InvalidMembership> {
        if !direct_name(self.name) || !crate::task_calendar::is_managed_uid(self.uid) {
            return Err(InvalidMembership);
        }
        Ok(TaskUid(self.uid))
    }

    fn member(
        &self,
        home: &Home<'_>,
        path: &str,
        report: Report<'_>,
        bytes: &[u8],
    ) -> Result<MemberRow, InvalidMembership> {
        self.member_if_present(home, path, report, bytes)?
            .ok_or(InvalidMembership)
    }

    fn member_if_present(
        &self,
        home: &Home<'_>,
        path: &str,
        report: Report<'_>,
        bytes: &[u8],
    ) -> Result<Option<MemberRow>, InvalidMembership> {
        let rows = read_members(home, path, MemberRows::Report(report), bytes)?;
        let mut names = BTreeSet::new();
        if rows.iter().any(|row| !names.insert(&row.name)) {
            return Err(InvalidMembership);
        }
        Ok(rows.into_iter().find(|row| row.name == self.name))
    }

    fn project<T>(
        &self,
        membership: MemberRow,
        file: MemberRow,
        parse: impl FnOnce(&str, &str, &str) -> Option<(String, T)>,
    ) -> Result<T, InvalidMembership> {
        if file.etag != membership.etag {
            return Err(InvalidMembership);
        }
        let data = file.calendar_data.as_deref().ok_or(InvalidMembership)?;
        let (uid, value) = parse(&file.name, &file.etag, data).ok_or(InvalidMembership)?;
        (uid == self.uid).then_some(value).ok_or(InvalidMembership)
    }
}

/// Replay the two task reports without network access or a grant.
/// The parser has the same trust contract as CalDavAccount::task_report.
pub fn evaluate_task_report<T>(
    origin: &str,
    username: &str,
    collection: &str,
    target: ManagedTask<'_>,
    membership: &[u8],
    matches: &[u8],
    parse: impl FnOnce(&str, &str, &str) -> Option<(String, T)>,
) -> Result<T, InvalidMembership> {
    let home = Home::new(origin, username).ok_or(InvalidMembership)?;
    if !multistatus::selectable(collection) {
        return Err(InvalidMembership);
    }
    let report = Report::ManagedTask(target.validated_uid()?);
    let path = format!("{}/Calendar/{collection}/", home.principal);
    let member = target.member(&home, &path, Report::TaskEtags, membership)?;
    let file = target.member(&home, &path, report, matches)?;
    target.project(member, file, parse)
}

impl CalDavAccount<'_> {
    /// Call only for a currently authorized managed task. Recheck that
    /// authorization, policy and account in still_current and at disclosure.
    /// The trusted local parser must validate one safe VTODO, return its
    /// actual UID and allowed fields, and have no side effects.
    pub async fn task_report<T>(
        &self,
        policy: DiscoveryPolicy<'_>,
        collection: &str,
        target: ManagedTask<'_>,
        still_current: impl Fn() -> bool,
        parse: impl FnOnce(&str, &str, &str) -> Option<(String, T)>,
    ) -> Result<T, InvalidMembership> {
        let report = Report::ManagedTask(target.validated_uid()?);
        let home = self.confirmed_home(&policy, collection)?;
        let path = format!("{}{collection}/", home.path);
        let decoded = format!("{}/Calendar/{collection}/", home.principal);
        self.verify_combined(&home, collection, policy, &still_current)
            .await?;

        let membership = self
            .read_while_current(
                &home,
                ReadRequest::ComponentReport(&path, Report::TaskEtags),
                &still_current,
            )
            .await?;
        let member = target.member(&home, &decoded, Report::TaskEtags, &membership)?;
        let matches = self
            .read_while_current(
                &home,
                ReadRequest::ComponentReport(&path, report),
                &still_current,
            )
            .await?;
        let file = target.member(&home, &decoded, report, &matches)?;
        self.verify_combined(&home, collection, policy, &still_current)
            .await?;
        if !still_current() {
            return Err(InvalidMembership);
        }
        let value = target.project(member, file, parse)?;
        still_current().then_some(value).ok_or(InvalidMembership)
    }
}

impl CalDavAccount<'_> {
    /// Check coverage using only metadata, even when no managed claim exists.
    pub(crate) async fn task_inventory(
        &self,
        policy: DiscoveryPolicy<'_>,
        collection: &str,
        current: impl Fn() -> bool,
        missing: impl Fn(),
    ) -> Result<(String, super::VerifiedInventory), InvalidMembership> {
        let (coverage, label) = self
            .coverage(
                policy,
                collection,
                Report::AppointmentEtags,
                &current,
                &missing,
            )
            .await?;
        Ok((label, coverage.membership))
    }

    /// The caller has checked membership against the independent coverage
    /// reports. This report must corroborate the exact member and revision.
    pub(crate) async fn covered_task(
        &self,
        target: ManagedTask<'_>,
        read: TaskRead<'_>,
        current: impl Fn() -> bool,
        missing: impl Fn(),
        replaced: impl FnOnce(),
    ) -> Result<crate::task_reader::File, InvalidMembership> {
        let home = self.confirmed_home(&read.policy, read.collection)?;
        let path = format!("{}{}/", home.path, read.collection);
        let decoded = format!("{}/Calendar/{}/", home.principal, read.collection);
        let report = Report::ManagedTask(target.validated_uid()?);
        let matches = self
            .read_collection(
                &home,
                ReadRequest::ComponentReport(&path, report),
                &current,
                &missing,
            )
            .await?;
        let Some(file) = target.member_if_present(&home, &decoded, report, &matches)? else {
            // A valid UID report with no match at this address is affirmative
            // evidence about the original task, even if another VTODO now
            // has its name. A failed or malformed report never reaches here.
            replaced();
            return Err(InvalidMembership);
        };
        if file.etag != read.etag {
            return Err(InvalidMembership);
        }
        // A withdrawal during the report must withhold content but cannot
        // undo proof that this exact member now represents another task.
        let calendar = file.calendar_data.ok_or(InvalidMembership)?;
        if crate::task_calendar::observed_replacement(&calendar, target.uid)
            .ok_or(InvalidMembership)?
        {
            replaced();
            return Err(InvalidMembership);
        }
        if !current() {
            return Err(InvalidMembership);
        }
        Ok(crate::task_reader::File {
            name: file.name,
            etag: file.etag,
            calendar,
        })
    }
}

pub(crate) struct TaskRead<'a> {
    pub policy: DiscoveryPolicy<'a>,
    pub collection: &'a str,
    pub etag: &'a str,
}
