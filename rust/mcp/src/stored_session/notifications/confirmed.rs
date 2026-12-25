// SPDX-License-Identifier: AGPL-3.0-only

use super::ChangeFingerprint;
use crate::{
    event_calendar::change::Editable, stored_session::StoredSearch, task_calendar::TaskFields,
};

pub(crate) enum Transition<T> {
    Created(T),
    Revised { before: T, after: T },
    Deleted(T),
}

impl<T> Transition<T> {
    pub(in crate::stored_session) fn as_ref(&self) -> Transition<&T> {
        match self {
            Self::Created(after) => Transition::Created(after),
            Self::Revised { before, after } => Transition::Revised { before, after },
            Self::Deleted(before) => Transition::Deleted(before),
        }
    }

    fn fingerprint(
        &self,
        project: impl Fn(&T) -> Option<ChangeFingerprint>,
    ) -> Option<(Option<ChangeFingerprint>, Option<ChangeFingerprint>)> {
        Some(match self {
            Self::Created(after) => (None, Some(project(after)?)),
            Self::Revised { before, after } => (Some(project(before)?), Some(project(after)?)),
            Self::Deleted(before) => (Some(project(before)?), None),
        })
    }
}

pub(crate) enum ConfirmedEdit<'a> {
    Task {
        reference: &'a str,
        transition: Transition<&'a TaskFields>,
    },
    Appointment {
        name: &'a str,
        transition: Transition<&'a Editable>,
        location: bool,
    },
}

impl ConfirmedEdit<'_> {
    pub(crate) fn is_task(&self) -> bool {
        matches!(self, Self::Task { .. })
    }

    pub(crate) fn projection(
        &self,
        search: &StoredSearch<'_>,
        started_ms: i64,
    ) -> Option<(String, Option<ChangeFingerprint>, Option<ChangeFingerprint>)> {
        match self {
            Self::Task {
                reference,
                transition,
            } => {
                let (before, after) = transition
                    .fingerprint(|fields| search.task_change_fingerprint(reference, fields))?;
                Some(((*reference).to_owned(), before, after))
            }
            Self::Appointment {
                name,
                transition,
                location,
            } => {
                let event = match transition {
                    Transition::Created(event)
                    | Transition::Revised { before: event, .. }
                    | Transition::Deleted(event) => event,
                };
                let reference =
                    search.one_off_notification_reference(started_ms, name, event.uid())?;
                let (before, after) = transition.fingerprint(|event| {
                    let event = event.utc_event();
                    let details = event.details.as_ref()?;
                    search.appointment_fingerprint(
                        &reference,
                        (
                            &details.title,
                            event.start_ms,
                            event.end_ms,
                            false,
                            details.location.as_deref(),
                        ),
                        *location,
                    )
                })?;
                Some((reference, before, after))
            }
        }
    }
}
