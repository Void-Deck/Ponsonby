// SPDX-License-Identifier: AGPL-3.0-only

//! Observe visible managed task fields without advancing tool checkpoints.

use std::{collections::BTreeMap, time::Duration};

use tokio::time::{Instant, timeout_at};
use unicode_normalization::UnicodeNormalization;

use super::{Claim, Grant, Notes, StoredSearch, TaskSession, VerifiedInventory};
use crate::{
    calendar_membership::{Component, MAX_REPORT_ROWS},
    stored_session::notifications::{ChangeFingerprint, ChangeRead},
    task_calendar::{CategoryAccess, TaskFields, TaskStatus, parse_managed_task},
};

impl StoredSearch<'_> {
    pub(in crate::stored_session) fn task_change_fingerprint(
        &self,
        reference: &str,
        fields: &TaskFields,
    ) -> Option<ChangeFingerprint> {
        let status = match fields.status {
            TaskStatus::Open => "open",
            TaskStatus::Completed => "completed",
            TaskStatus::Cancelled => "cancelled",
        };
        let visible = (
            fields.title.nfc().collect::<String>(),
            &fields.due,
            &fields.due_time_zone,
            status,
            fields
                .progress
                .as_deref()
                .map(|text| text.nfc().collect::<String>()),
            &fields.categories,
        );
        self.change_fingerprint(reference, &visible)
            .map(ChangeFingerprint::Aggregate)
    }

    pub(crate) async fn notification_tasks(
        &self,
        read: ChangeRead,
        still_subscribed: impl Fn() -> bool,
    ) -> Option<BTreeMap<String, ChangeFingerprint>> {
        let deadline = Instant::now() + Duration::from_secs(8);
        let subscribed = || Instant::now() < deadline && still_subscribed();
        timeout_at(deadline, async {
            if !subscribed() {
                return None;
            }
            let source = self.calendar.as_ref()?;
            let (identity, claim) = source.task_binding()?;
            let access = TaskSession::new(self.session, source, identity, claim);
            let grant = access.with_notification_notes(|grant, _| Some(grant))?;
            let current = || {
                subscribed()
                    && access.with_notification_notes(|latest, _| Some(latest == grant))
                        == Some(true)
            };
            if !subscribed() {
                return None;
            }
            let observation = match read {
                ChangeRead::Subscribe => claim.begin_task_read(current).await?,
                ChangeRead::Poll(cleanup) => claim.begin_poll(cleanup)?,
            };
            access.observation.replace(Some(observation));
            let mut claims = access.with_notification_notes(|latest, notes| {
                (latest == grant).then_some(())?;
                confirmed_claims(notes)
            })?;
            let (_, before) = access.cover_current(current).await?;
            access.retire_missing_tasks(&before, &mut claims);
            let categories = if grant.categories {
                CategoryAccess::Granted
            } else {
                CategoryAccess::Hidden
            };
            let mut fingerprints = BTreeMap::new();
            for claim in &claims {
                let Some((etag, Component::Task)) = before.member(&claim.name) else {
                    return None;
                };
                let file = access
                    .read_covered(claim, etag, || {
                        subscribed()
                            && access.with_notification_notes(|latest, notes| {
                                Some(
                                    latest == grant
                                        && notes.confirmed(&claim.reference).as_ref()
                                            == Some(claim),
                                )
                            }) == Some(true)
                    })
                    .await?;
                let (uid, fields) = parse_managed_task(&file.calendar, categories)?;
                if uid != claim.uid {
                    return None;
                }
                let fingerprint = self.task_change_fingerprint(&claim.reference, &fields)?;
                fingerprints.insert(claim.reference.clone(), fingerprint);
            }

            if !claims.is_empty() {
                let (_, after) = access.cover_current(current).await?;
                access.retire_missing_tasks(&after, &mut claims);
                if fingerprints.len() != claims.len()
                    || claims
                        .iter()
                        .any(|claim| before.member(&claim.name) != after.member(&claim.name))
                {
                    return None;
                }
            }
            if !subscribed() {
                return None;
            }
            let fingerprints = access.with_notification_notes(|latest, notes| {
                (latest == grant && confirmed_claims(notes)? == claims && Instant::now() < deadline)
                    .then_some(fingerprints)
            })?;
            subscribed().then_some(fingerprints)
        })
        .await
        .ok()?
    }
}

impl TaskSession<'_> {
    fn retire_missing_tasks(&self, inventory: &VerifiedInventory, claims: &mut Vec<Claim>) {
        claims.retain(|claim| {
            if matches!(inventory.member(&claim.name), Some((_, Component::Task))) {
                return true;
            }
            self.missing_note(claim);
            false
        });
    }

    fn with_notification_notes<T>(
        &self,
        apply: impl FnOnce(Grant, Notes<'_>) -> Option<T>,
    ) -> Option<T> {
        self.session.with_decision(|decision| {
            let decision = decision?;
            if !decision.notifications.tasks() {
                return None;
            }
            let expires_at = decision.session_expires_at;
            let grant = self.grant(decision)?;
            self.claim.with_notes(&self.identity.claim_scope, |notes| {
                (self.session.request.now()? < expires_at).then_some(())?;
                let result = apply(grant, notes)?;
                (self.session.request.now()? < expires_at).then_some(result)
            })
        })
    }
}

fn confirmed_claims(notes: Notes<'_>) -> Option<Vec<Claim>> {
    let candidates = notes.candidates(None, MAX_REPORT_ROWS + 1)?;
    if candidates.len() > MAX_REPORT_ROWS {
        return None;
    }
    Some(
        candidates
            .into_iter()
            .filter_map(|(claim, provisional)| (!provisional).then_some(claim))
            .collect(),
    )
}
