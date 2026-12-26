// SPDX-License-Identifier: AGPL-3.0-only

//! Ponsonby combined-calendar consent records and the separate-list scope they replace.

use rusqlite::Transaction;
use serde::{Deserialize, Serialize};

use super::{
    CalendarGrant, CalendarTasks, LedgerUnavailable, Object, True, present,
    valid_calendar_enrollment,
};
use crate::session_ledger::{
    accounts::CalendarDeletionHistory, calendar_consent::CalendarPermissions,
    connection::CalendarTarget, sha256_hex,
};

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StockOffer {
    enrollment: String,
    stock: True,
    write: bool,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    delete: Option<True>,
}

impl StockOffer {
    pub(crate) fn new(enrollment: String, write: bool, delete: bool) -> Self {
        Self {
            enrollment,
            stock: True,
            write,
            delete: delete.then_some(True),
        }
    }

    pub(in crate::session_ledger) fn is_supported(&self) -> bool {
        valid_calendar_enrollment(&self.enrollment) && (self.delete.is_none() || self.write)
    }

    pub(in crate::session_ledger) fn grant_hashes(
        enrollment: &str,
        holder: &str,
        client: &str,
        resource: &str,
    ) -> Result<Vec<String>, LedgerUnavailable> {
        let mut hashes = Vec::with_capacity(9);
        for (create, read, write) in [
            (false, false, true),
            (false, true, false),
            (false, true, true),
            (true, false, false),
            (true, false, true),
            (true, true, false),
            (true, true, true),
        ] {
            // Include every historical selection, even when the current
            // operator would permit fewer list rights.
            let profile = "stock-task-grant/v1";
            let data = serde_json::to_vec(&(
                holder, profile, client, resource, enrollment, create, read, write,
            ))
            .map_err(|_| LedgerUnavailable)?;
            hashes.push(sha256_hex(&data)?);
            if read && write {
                let data = serde_json::to_vec(&(
                    holder, profile, client, resource, enrollment, create, read, write, "delete",
                ))
                .map_err(|_| LedgerUnavailable)?;
                hashes.push(sha256_hex(&data)?);
            }
        }
        Ok(hashes)
    }

    pub(in crate::session_ledger) fn withdraw(
        &self,
        db: &Transaction<'_>,
        holder: &str,
        client: &str,
        resource: &str,
    ) -> Result<(), LedgerUnavailable> {
        let mut drafts = db.prepare(
            "DELETE FROM browser_authorization WHERE request IS NULL AND browser_hash = ?",
        )?;
        let mut sessions = db.prepare("DELETE FROM task_session WHERE grant_hash = ?")?;
        let mut pending = db.prepare("DELETE FROM task_authorization WHERE grant_hash = ?")?;
        for hash in Self::grant_hashes(&self.enrollment, holder, client, resource)? {
            drafts.execute([&hash])?;
            sessions.execute([&hash])?;
            pending.execute([&hash])?;
        }
        Ok(())
    }
}

#[derive(Clone, Eq, PartialEq)]
pub(crate) struct CalendarEvidence {
    pub(crate) name: String,
    pub(crate) ceiling: CalendarPermissions,
    pub(crate) enrollment: String,
    pub(crate) collection: String,
    pub(crate) combined: bool,
    /// Appointment-only presentation can still depend on a creation claim.
    pub(crate) requires_creation_claim: bool,
    pub(crate) stock: Option<StockOffer>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::session_ledger) struct CalendarOption {
    pub(crate) id: String,
    pub(crate) name: String,
    grant: Object<CalendarGrant>,
}

pub(crate) struct CalendarReview {
    pub(crate) calendars: Vec<ReviewedCalendar>,
}

impl CalendarReview {
    pub(crate) fn selected(&self) -> Option<&ReviewedCalendar> {
        self.calendars
            .iter()
            .find(|choice| choice.preselected || choice.selected != CalendarPermissions::default())
    }
}

pub(crate) struct ReviewedCalendar {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) ceiling: CalendarPermissions,
    pub(crate) selected: CalendarPermissions,
    pub(crate) previously_approved_deletion: CalendarDeletionHistory,
    pub(crate) preselected: bool,
}

impl CalendarEvidence {
    pub(in crate::session_ledger) fn offer(&self, id: String) -> CalendarOption {
        CalendarOption {
            id,
            name: self.name.clone(),
            grant: Object(self.event_ceiling()),
        }
    }

    pub(in crate::session_ledger) fn same_choice(&self, offered: &CalendarOption) -> bool {
        self.name == offered.name
            && offered
                .grant
                .0
                .is_for(&self.enrollment, &self.collection, self.combined)
    }

    pub(in crate::session_ledger) fn matches(&self, offered: &CalendarOption) -> bool {
        self.name == offered.name && self.event_ceiling() == offered.grant.0
    }

    fn event_ceiling(&self) -> CalendarGrant {
        self.grant(CalendarPermissions {
            availability: self.ceiling.availability,
            details: self.ceiling.details,
            location: self.ceiling.location,
            write: self.ceiling.write,
            delete: self.ceiling.delete,
            ..CalendarPermissions::default()
        })
    }

    pub(in crate::session_ledger) fn grant(&self, rights: CalendarPermissions) -> CalendarGrant {
        CalendarGrant {
            availability: rights.availability,
            details: rights.details,
            location: rights.location,
            write: rights.write,
            delete: rights.delete.then_some(True),
            combined: self.combined.then_some(True),
            tasks: rights.task_read.then_some(Object(CalendarTasks {
                _read: True,
                write: rights.task_write,
                delete: rights.task_delete,
                categories: rights.task_categories.then_some(True),
            })),
            enrollment: self.enrollment.clone(),
            collection: Some(self.collection.clone()),
        }
    }

    pub(in crate::session_ledger) fn permits(&self, grant: &CalendarGrant) -> bool {
        grant.is_for(&self.enrollment, &self.collection, self.combined)
            && self.ceiling.permits(grant.permissions())
    }
}

impl CalendarOption {
    pub(in crate::session_ledger) fn target(&self) -> Option<CalendarTarget> {
        self.grant.0.target()
    }

    pub(in crate::session_ledger) fn permits(
        &self,
        requested: CalendarPermissions,
        stock: Option<&StockOffer>,
    ) -> bool {
        self.ceiling(stock).permits(requested)
    }

    pub(super) fn ceiling(&self, stock: Option<&StockOffer>) -> CalendarPermissions {
        let mut offered = self.grant.0.permissions();
        if let Some(stock) = stock.filter(|_| self.grant.0.is_combined()) {
            offered.task_read = true;
            offered.task_categories = true;
            offered.task_write = stock.write;
            offered.task_delete = stock.delete.is_some();
        }
        offered
    }

    pub(super) fn matches_grant(&self, grant: &CalendarGrant) -> bool {
        self.grant.0.enrollment == grant.enrollment
            && self.grant.0.collection == grant.collection
            && self.grant.0.is_combined() == grant.is_combined()
    }

    pub(in crate::session_ledger) fn is_supported(&self) -> bool {
        self.id.len() == 32
            && super::opaque_id(&self.id)
            && (1..=128).contains(&self.name.encode_utf16().count())
            && !self.name.chars().any(char::is_control)
            && self.grant.0.collection.is_some()
            && self.grant.0.tasks.is_none()
            && super::valid_calendar(&Some(self.grant.clone()))
    }
}

impl CalendarGrant {
    pub(in crate::session_ledger) fn target(&self) -> Option<CalendarTarget> {
        if self.is_combined() {
            Some(CalendarTarget::Combined)
        } else {
            Some(CalendarTarget::Existing(self.collection.clone()?))
        }
    }

    pub(in crate::session_ledger) fn is_combined(&self) -> bool {
        self.combined.is_some()
    }

    pub(in crate::session_ledger) fn is_selected_event_only(&self) -> bool {
        !self.is_combined() && self.collection.is_some()
    }

    pub(in crate::session_ledger) fn is_for(
        &self,
        enrollment: &str,
        collection: &str,
        combined: bool,
    ) -> bool {
        self.is_combined() == combined
            && self.enrollment == enrollment
            && self.collection.as_deref() == Some(collection)
    }

    pub(in crate::session_ledger) fn retained(&self, next: &CalendarGrant) -> Option<Self> {
        if self.enrollment != next.enrollment
            || self.collection != next.collection
            || self.combined != next.combined
        {
            return None;
        }
        let rights = self.permissions().retained(next.permissions());
        if rights == CalendarPermissions::default() {
            return None;
        }
        Some(Self {
            availability: rights.availability,
            details: rights.details,
            location: rights.location,
            write: rights.write,
            delete: rights.delete.then_some(True),
            combined: self.combined.clone(),
            tasks: rights.task_read.then_some(Object(CalendarTasks {
                _read: True,
                write: rights.task_write,
                delete: rights.task_delete,
                categories: rights.task_categories.then_some(True),
            })),
            enrollment: self.enrollment.clone(),
            collection: self.collection.clone(),
        })
    }
}
