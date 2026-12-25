// SPDX-License-Identifier: AGPL-3.0-only

//! Compare complete, verified DAV metadata for one monitored component.

use std::{collections::BTreeMap, fmt};

use super::{CalendarProfile, Component, InventoryScope, VerifiedInventory};

/// One component's verified membership, scoped to a caller-owned subscription.
/// A snapshot conveys no authority to fetch or disclose a member.
pub struct CalendarSnapshot {
    scope: InventoryScope,
    component: Component,
    subscription_generation: [u8; 32],
    members: BTreeMap<String, String>,
}

/// State observed after comparing snapshots. Establish a quiet baseline on the
/// first observation and whenever the scope changes.
#[derive(PartialEq, Eq)]
pub enum CalendarObservation<'a> {
    Baseline,
    Changes(Vec<CalendarChange<'a>>),
}

/// A candidate for private processing. Member names are provider coordinates.
/// Removal from the covered component set does not prove deletion.
#[derive(PartialEq, Eq)]
pub enum CalendarChange<'a> {
    Added { member: &'a str },
    Revised { member: &'a str },
    NoLongerListed { member: &'a str },
}

impl VerifiedInventory {
    /// Keep only the selected component's metadata. Event-only coverage
    /// cannot establish a task baseline. The caller must change the opaque
    /// generation when monitoring authority changes.
    pub fn monitoring_snapshot(
        &self,
        component: Component,
        subscription_generation: [u8; 32],
    ) -> Option<CalendarSnapshot> {
        if self.scope.profile == CalendarProfile::EventOnly && component == Component::Task {
            return None;
        }

        let members = self
            .members
            .iter()
            .filter(|(_, (_, observed))| *observed == component)
            .map(|(name, (etag, _))| (name.clone(), etag.clone()))
            .collect();
        Some(CalendarSnapshot {
            scope: self.scope.clone(),
            component,
            subscription_generation,
            members,
        })
    }
}

impl CalendarSnapshot {
    /// Compare members by canonical name and ETag, in name order. Supply
    /// only a prior successful observation. Failure to obtain a complete
    /// new snapshot is not a comparison against an empty collection.
    pub fn changes_since<'a>(&'a self, previous: Option<&'a Self>) -> CalendarObservation<'a> {
        let Some(previous) = previous.filter(|previous| {
            self.scope == previous.scope
                && self.component == previous.component
                && self.subscription_generation == previous.subscription_generation
        }) else {
            return CalendarObservation::Baseline;
        };

        CalendarObservation::Changes(Self::compare_members(
            &self.members,
            &previous.members,
            String::eq,
        ))
    }

    /// Diff either verified DAV metadata or its authorized projection.
    pub(crate) fn compare_members<'a, T>(
        current: &'a BTreeMap<String, T>,
        previous: &'a BTreeMap<String, T>,
        same_revision: impl Fn(&T, &T) -> bool,
    ) -> Vec<CalendarChange<'a>> {
        let mut changes = Vec::new();
        for (member, revision) in current {
            match previous.get(member) {
                Some(prior) if !same_revision(prior, revision) => {
                    changes.push(CalendarChange::Revised { member });
                }
                Some(_) => {}
                None => changes.push(CalendarChange::Added { member }),
            }
        }
        for member in previous.keys() {
            if !current.contains_key(member) {
                changes.push(CalendarChange::NoLongerListed { member });
            }
        }
        changes.sort_unstable_by_key(CalendarChange::member);
        changes
    }
}

impl<'a> CalendarChange<'a> {
    fn member(&self) -> &'a str {
        match *self {
            Self::Added { member } | Self::Revised { member } | Self::NoLongerListed { member } => {
                member
            }
        }
    }
}

impl fmt::Debug for CalendarSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CalendarSnapshot").finish_non_exhaustive()
    }
}

impl fmt::Debug for CalendarObservation<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Baseline => f.write_str("Baseline"),
            Self::Changes(_) => f.debug_tuple("Changes").finish_non_exhaustive(),
        }
    }
}

impl fmt::Debug for CalendarChange<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::Added { .. } => "Added",
            Self::Revised { .. } => "Revised",
            Self::NoLongerListed { .. } => "NoLongerListed",
        };
        f.debug_struct(kind).finish_non_exhaustive()
    }
}
