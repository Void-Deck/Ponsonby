// SPDX-License-Identifier: AGPL-3.0-only

//! Form fields shared by account calendar review and final approval.

use std::{borrow::Cow, collections::BTreeMap, fmt::Write};

use super::{super::page, Failure};
use crate::{
    caldav::CalendarIssue,
    http::calendar::account::{AccountCalendarReview, Selection},
    session_ledger::{
        accounts::CalendarSuggestion, calendar_consent::CalendarPermissions, opaque_id,
    },
};

pub(super) struct CalendarRequest {
    pub(super) selection: Option<Selection>,
    pub(super) creation: Option<String>,
}

pub(super) fn request(
    fields: &mut BTreeMap<Cow<'_, str>, Cow<'_, str>>,
    rechecking: bool,
) -> Result<CalendarRequest, Failure> {
    let invalid = Failure::Invalid;
    let selected = fields.remove("calendarChoice");
    let creation = fields.remove("calendarCreation").map(Cow::into_owned);
    if creation
        .as_ref()
        .is_some_and(|id| id.len() != 43 || !opaque_id(id))
    {
        return Err(invalid);
    }
    let mut checked = |name: &str| match fields.remove(name).as_deref() {
        Some("on") => Ok(true),
        None => Ok(false),
        _ => Err(Failure::Invalid),
    };
    let task_read = checked("calendarTaskRead")?;
    let permissions = CalendarPermissions {
        availability: checked("calendarAvailability")?,
        details: checked("calendarDetails")?,
        location: checked("calendarLocation")?,
        write: checked("calendarWrite")?,
        delete: checked("calendarDelete")?,
        task_read,
        task_categories: task_read,
        task_write: checked("calendarTaskWrite")?,
        task_delete: checked("calendarTaskDelete")?,
    };
    // Refreshing metadata discards combinations that are incomplete or
    // obsolete. Only approval can turn these choices into a grant.
    let selection = match selected.as_deref() {
        _ if rechecking => None,
        None | Some("off") if permissions == CalendarPermissions::default() => None,
        Some(id) => Some(Selection::new(id.to_owned(), permissions).ok_or(Failure::Invalid)?),
        _ => return Err(Failure::Invalid),
    };
    Ok(CalendarRequest {
        selection,
        creation,
    })
}

pub(super) fn controls(
    review: &AccountCalendarReview,
    saved: Option<&CalendarSuggestion>,
) -> (String, CalendarPermissions) {
    let mut current = CalendarPermissions::default();
    let mut tasks = String::new();
    let mut html = String::from(
        r#"<fieldset class="mail-choice calendar-choice"><legend>Private calendar</legend>"#,
    );
    if review.creation_interrupted {
        html.push_str("<p>An earlier calendar setup needs attention. Keep that calendar empty and check Sharing in SOGo before adding events.</p>");
    }
    if review.calendars.is_empty() {
        html.push_str("<p>No eligible private calendar was found for this account.</p>");
    } else {
        let saved = saved.filter(|saved| {
            saved.permissions != CalendarPermissions::default()
                && review.calendars.iter().any(|choice| {
                    choice.id == saved.offer && choice.ceiling.permits(saved.permissions)
                })
        });
        let off = if saved.is_none() { " selected" } else { "" };
        let _ = write!(
            html,
            r#"<label for="calendar-choice">Choose a calendar</label>
<select id="calendar-choice" name="calendarChoice"><option value="off"{off}>No calendar access</option>"#
        );
        for choice in &review.calendars {
            let name = choice
                .name
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            let id = &choice.id;
            let selected = if saved.is_some_and(|saved| saved.offer == *id) {
                " selected"
            } else {
                ""
            };
            let _ = write!(
                html,
                r#"<option dir="auto" value="{id}"{selected}>{name}</option>"#
            );
        }
        html.push_str("</select>");
        let offered = |allowed: fn(CalendarPermissions) -> bool| {
            review
                .calendars
                .iter()
                .any(|choice| allowed(choice.ceiling))
        };
        let ceiling = CalendarPermissions {
            availability: offered(|p| p.availability),
            details: offered(|p| p.details),
            location: offered(|p| p.location),
            write: offered(|p| p.write),
            delete: offered(|p| p.delete),
            task_read: offered(|p| p.task_read),
            task_write: offered(|p| p.task_write),
            task_delete: offered(|p| p.task_delete),
            task_categories: offered(|p| p.task_categories),
        };
        current = saved.map(|s| s.permissions).unwrap_or_default();
        let history = saved.and_then(|s| {
            let previous = review
                .calendars
                .iter()
                .find(|choice| choice.id == s.offer)?;
            Some((previous.name.as_str(), s.previously_approved_deletion))
        });
        html.push_str("<h2>Appointments</h2>");
        html.push_str(&page::event_choices(ceiling, current, history));
        tasks = page::task_controls(ceiling, current, history, false);
    }
    if let Some(binding) = review.creation.as_ref() {
        let _ = write!(
            html,
            r#"<input type="hidden" name="calendarCreation" value="{binding}">
<h2>New calendar</h2><p id="account-calendar-creation">Create an empty calendar named Ponsonby. Other users may briefly see it and SOGo may send a notification. You can choose access after it is created.</p>
<button type="submit" name="decision" value="createCalendar" aria-describedby="account-calendar-creation">Create calendar</button>"#
        );
    }
    if !review.issues.is_empty() {
        html.push_str("<details><summary>Missing a calendar?</summary><ul>");
        for issue in &review.issues {
            let message = match issue {
                CalendarIssue::Sharing => {
                    "In SOGo Sharing, remove other users’ access. Give Any Authenticated User no access to all three event types and turn off creation and deletion."
                }
                CalendarIssue::FreeBusy => {
                    "In SOGo Properties, exclude the calendar from published free/busy times."
                }
                CalendarIssue::Alarms => "Turn on Show alarms in SOGo Properties.",
                CalendarIssue::Notifications => {
                    "Turn off the three change emails in SOGo Properties."
                }
                CalendarIssue::Permissions => {
                    "Ask your administrator to check your SOGo permissions."
                }
                CalendarIssue::Tasks => {
                    "Keep Show tasks on for a calendar Ponsonby created here. For a separate appointment calendar, turn it off in SOGo Properties."
                }
                CalendarIssue::Metadata => {
                    "Check the SOGo connection and confirm that this app password is allowed to use CalDAV."
                }
                CalendarIssue::Duplicates => "Give each calendar a distinct name in SOGo.",
            };
            let _ = write!(html, "<li>{message}</li>");
        }
        html.push_str("</ul></details>");
    }
    html.push_str("</fieldset>");
    html.push_str(&tasks);
    (html, current)
}
