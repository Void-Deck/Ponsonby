// SPDX-License-Identifier: AGPL-3.0-only

//! Authenticated single-calendar choice stored in one mailbox approval.

use super::{CalendarChoice, CalendarPermissions};
use serde::{Deserialize, Serialize};

#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountCalendarGrant {
    pub(crate) selected: Option<AccountSelection>,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountSelection {
    pub(crate) enrollment: String,
    pub(crate) collection: String,
    pub(crate) combined: bool,
    pub(crate) permissions: CalendarPermissions,
}

impl AccountCalendarGrant {
    pub(crate) fn is_empty(&self) -> bool {
        self.selected.is_none()
    }

    pub(crate) fn is_valid(&self) -> bool {
        self.selected
            .as_ref()
            .is_none_or(AccountSelection::is_valid)
    }

    pub(crate) fn choice(&self) -> Option<CalendarChoice<'_>> {
        let target = self.selected.as_ref().filter(|target| target.is_valid())?;
        let rights = target.permissions;
        Some(CalendarChoice {
            enrollment: &target.enrollment,
            collection: &target.collection,
            combined: target.combined,
            availability: rights.availability,
            details: rights.details,
            location: rights.location,
            write: rights.write,
            delete: rights.delete,
            task_categories: rights.task_read.then_some(rights.task_categories),
            task_write: rights.task_write,
            task_delete: rights.task_delete,
        })
    }
}

impl AccountSelection {
    pub(crate) fn is_valid(&self) -> bool {
        super::valid_calendar_enrollment(&self.enrollment)
            && crate::caldav::selectable_collection(&self.collection)
            && self.permissions != CalendarPermissions::default()
            && self.permissions.valid(self.combined)
    }
}
