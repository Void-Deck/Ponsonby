// SPDX-License-Identifier: AGPL-3.0-only

use super::{
    Action, CalendarIntent, CalendarPermissions, Choices, MailChoice, MailIntent, TaskIntent,
};
use crate::session_ledger::{opaque_id, valid_folder_key};
use std::{borrow::Cow, collections::BTreeMap};

type Fields<'a> = BTreeMap<Cow<'a, str>, Cow<'a, str>>;

pub(super) fn action(
    decision: &str,
    mut fields: Fields<'_>,
    needs_review: impl FnOnce(&str) -> bool,
) -> Option<Action> {
    let keep_off = checked(&mut fields, "calendarOnly")?;
    let mail = match (keep_off, decision) {
        (true, "allowMail") => return None,
        (true, _) => MailIntent::KeepOff,
        (false, "allowMail") => MailIntent::Include,
        (false, _) => MailIntent::Review,
    };
    // An explicit marker distinguishes two unchecked boxes from older
    // reviews whose only choice was the entire enrolled inbox grant.
    let inbox = match fields.remove("inboxChoices").as_deref() {
        Some("explicit") => Some(crate::inbox_grants::InboxReads {
            list: checked(&mut fields, "listing")?,
            body: checked(&mut fields, "body")?,
        }),
        None => None,
        _ => return None,
    };
    let read_state = checked(&mut fields, "inboxReadState")?;
    let draft_folder = fields.remove("draftFolder").map(Cow::into_owned);
    if let Some(id) = &draft_folder
        && !id.is_empty()
        && (id.len() != 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')))
    {
        return None;
    }
    let calendar = match fields.remove("calendarChoice").as_deref() {
        None => CalendarIntent::Default,
        Some("off") => CalendarIntent::Off,
        Some(id) if id.len() == 32 && opaque_id(id) => CalendarIntent::Selected(id.to_owned()),
        Some(_) => return None,
    };
    let tasks = separate_tasks(&mut fields)?;
    let rights = calendar_rights(&mut fields)?;
    let mut edits = Choices {
        inbox,
        mail,
        read_state,
        draft_folder,
        tasks,
        calendar,
        rights,
        folders: folders(fields)?,
    };
    match decision {
        "deny" => Some(Action::Deny),
        "resetCalendar"
            if edits.calendar != CalendarIntent::Default && edits.tasks == TaskIntent::None =>
        {
            edits.rights = CalendarPermissions::default();
            edits.calendar = CalendarIntent::Off;
            Some(Action::ResetCalendar(edits))
        }
        "recheckCalendar" => Some(Action::RecheckCalendar(edits)),
        "createCalendar"
            if edits.calendar == CalendarIntent::Default
                && edits.rights == CalendarPermissions::default() =>
        {
            Some(Action::CreateCalendar(edits))
        }
        "allow" | "allowMail" => {
            if !edits.consistent() {
                return None;
            }
            if let CalendarIntent::Selected(id) = &edits.calendar
                && needs_review(id)
            {
                return Some(Action::RecheckCalendar(edits));
            }
            if edits.draft_folder.as_deref() == Some("") {
                edits.draft_folder = None;
            }
            if edits.mail == MailIntent::KeepOff {
                if let Some(reads) = &mut edits.inbox {
                    *reads = Default::default();
                }
                edits.read_state = false;
                edits.folders.clear();
                edits.draft_folder = None;
            }
            Some(Action::Allow(edits))
        }
        _ => None,
    }
}

impl Choices {
    fn consistent(&self) -> bool {
        // The live offer must still permit each right and combined tasks.
        let calendar_off = self.calendar == CalendarIntent::Off;
        let both_task_sources = self.rights.task_read && self.tasks != TaskIntent::None;
        let invalid_delete = matches!(
            self.tasks,
            TaskIntent::Stock {
                delete: true,
                read: false,
                ..
            } | TaskIntent::Stock {
                delete: true,
                write: false,
                ..
            }
        );
        self.rights.valid(true)
            && (!calendar_off || self.rights == CalendarPermissions::default())
            && !both_task_sources
            && !invalid_delete
    }
}

fn checked(fields: &mut Fields<'_>, name: &str) -> Option<bool> {
    match fields.remove(name).as_deref() {
        Some("on") => Some(true),
        None => Some(false),
        Some(_) => None,
    }
}

fn calendar_rights(fields: &mut Fields<'_>) -> Option<CalendarPermissions> {
    let task_read = checked(fields, "calendarTaskRead")?;
    Some(CalendarPermissions {
        availability: checked(fields, "calendarAvailability")?,
        details: checked(fields, "calendarDetails")?,
        location: checked(fields, "calendarLocation")?,
        write: checked(fields, "calendarWrite")?,
        delete: checked(fields, "calendarDelete")?,
        task_read,
        task_categories: task_read,
        task_write: checked(fields, "calendarTaskWrite")?,
        task_delete: checked(fields, "calendarTaskDelete")?,
    })
}

fn separate_tasks(fields: &mut Fields<'_>) -> Option<TaskIntent> {
    let create_lists = checked(fields, "stockTaskCreate")?;
    let read = checked(fields, "stockTaskRead")?;
    let write = checked(fields, "stockTaskWrite")?;
    let delete = checked(fields, "stockTaskDelete")?;
    let stock = create_lists || read || write || delete;
    match fields.remove("taskNotes").as_deref() {
        Some(_) if stock => None,
        None if stock => Some(TaskIntent::Stock {
            create_lists,
            read,
            write,
            delete,
        }),
        Some("read") => Some(TaskIntent::Read),
        Some("read-write") => Some(TaskIntent::ReadWrite),
        None | Some("none") => Some(TaskIntent::None),
        Some(_) => None,
    }
}

// All named fields have been consumed. Only per-folder controls may remain.
fn folders(fields: Fields<'_>) -> Option<BTreeMap<String, MailChoice>> {
    if fields.len() > 13 {
        return None;
    }
    fields
        .into_iter()
        .map(|(name, value)| {
            let key = name.strip_prefix("mail-")?;
            if !valid_folder_key(key) {
                return None;
            }
            let choice = match value.as_ref() {
                "off" => MailChoice::Off,
                "list" => MailChoice::List,
                "read" => MailChoice::Read,
                "search" => MailChoice::Search,
                "full" => MailChoice::Full,
                _ => return None,
            };
            Some((key.to_owned(), choice))
        })
        .collect()
}
