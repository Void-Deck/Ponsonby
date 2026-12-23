// SPDX-License-Identifier: AGPL-3.0-only

//! Form fields shared by account calendar review and final approval.

use std::{borrow::Cow, collections::BTreeMap, fmt::Write};

use super::Failure;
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
) -> String {
    let mut html = String::from(
        r#"<fieldset class="mail-choice calendar-choice"><legend>Private calendar and tasks</legend>"#,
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
            r#"<label for="calendar-choice">Calendar access</label>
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
        type PermissionControl = (&'static str, &'static str, fn(CalendarPermissions) -> bool);
        let choices: [PermissionControl; 8] = [
            (
                "calendarAvailability",
                "Check busy times in the selected calendar",
                |p| p.availability,
            ),
            (
                "calendarDetails",
                "Read existing and new appointments",
                |p| p.details,
            ),
            (
                "calendarLocation",
                "Read locations (requires appointment access)",
                |p| p.location,
            ),
            (
                "calendarWrite",
                "Save and edit appointments (requires appointment access)",
                |p| p.write,
            ),
            (
                "calendarDelete",
                "Permanently delete appointments (requires editing access)",
                |p| p.delete,
            ),
            (
                "calendarTaskRead",
                "Read tasks and categories saved through Ponsonby",
                |p| p.task_read,
            ),
            (
                "calendarTaskWrite",
                "Save and edit tasks (requires task access)",
                |p| p.task_write,
            ),
            (
                "calendarTaskDelete",
                "Permanently delete tasks (requires editing access)",
                |p| p.task_delete,
            ),
        ];
        for (name, label, allowed) in choices {
            if offered(allowed) {
                let checked = if saved.is_some_and(|saved| allowed(saved.permissions)) {
                    " checked"
                } else {
                    ""
                };
                let _ = write!(
                    html,
                    r#"<div><label><input type="checkbox" name="{name}" value="on"{checked}>{label}</label></div>"#
                );
            }
        }
        if offered(|p| p.task_read) {
            html.push_str(
                "<p>Task access requires the calendar Ponsonby created for this account.</p>",
            );
        }
        if offered(|p| p.write || p.task_write) {
            html.push_str("<p>Ponsonby checks items again before saving. SOGo could overwrite a replacement made in that short gap.</p>");
        }
        if offered(|p| p.delete || p.task_delete) {
            html.push_str("<p>A deletion could remove a replacement made just before the delete operation.</p>");
        }
    }
    if let Some(binding) = review.creation.as_ref() {
        let _ = write!(
            html,
            r#"<input type="hidden" name="calendarCreation" value="{binding}">
<p id="account-calendar-creation">Create an empty calendar named Ponsonby. Other users may briefly see it and SOGo may send a notification. You can choose access after it is created.</p>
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
    html
}
