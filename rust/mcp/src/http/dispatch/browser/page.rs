// SPDX-License-Identifier: AGPL-3.0-only

use super::{Failure, Reply, Settings, set_cookie};
use crate::{
    authorization::consent::MailChoice,
    http::calendar::CalendarIssues,
    inbox_grants::{InboxGrants, InboxReads, ListField, SearchField},
    session_ledger::{
        ConnectionChoices, NotificationChoices, OFFLINE,
        accounts::{CalendarDeletionHistory, ConnectionCounts},
        calendar_consent::CalendarPermissions,
        connection::{CalendarSetupReview, DraftOffer, Review},
        mail_consent::{CalendarReview, MailReview, inbox_search_choices},
    },
};
use base64::prelude::{BASE64_STANDARD, Engine as _};
use http_body_util::Full;
use hyper::{Response, header};
use ring::digest::{SHA256, digest};

const STYLE: &str = include_str!("page.css");

pub(super) fn text(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub(super) fn rights(grants: &InboxGrants, has_inbox_scope: bool) -> String {
    let mut items = String::new();
    if grants.can_list() {
        let mut fields = vec!["a message reference"];
        for (field, name) in [
            (ListField::From, "sender"),
            (ListField::Subject, "subject"),
            (ListField::ReceivedAt, "received time"),
            (ListField::Read, "read state"),
            (ListField::Preview, "a short preview"),
        ] {
            if grants.lists(field) {
                fields.push(name)
            }
        }
        if let [rest @ .., last] = fields.as_slice()
            && !rest.is_empty()
        {
            items.push_str(&format!(
                "<li>List messages with {} and {last}.</li>",
                rest.join(", ")
            ));
        } else {
            items.push_str("<li>List messages by reference.</li>");
        }
    }
    if grants.can_open_body() {
        items.push_str("<li>Read plain text, including text extracted from HTML messages.</li>");
    }
    if items.is_empty() && has_inbox_scope {
        items.push_str("<li>Connect without reading messages. Your administrator has disabled INBOX reads.</li>");
    }
    items
}

pub(super) fn search_fields(grants: &InboxGrants) -> String {
    [
        (SearchField::From, "sender"),
        (SearchField::Subject, "subject"),
        (SearchField::ReceivedAt, "received date"),
        (SearchField::Preview, "short preview"),
    ]
    .into_iter()
    .filter_map(|(field, name)| grants.searches(field).then_some(name))
    .collect::<Vec<_>>()
    .join(", ")
}

fn notification_choices(
    inbox: bool,
    appointments: bool,
    tasks: bool,
    selected: NotificationChoices,
) -> String {
    if !inbox && !appointments && !tasks {
        return String::new();
    }
    let inbox = checkbox(
        "notifyInbox",
        "Notify me about new inbox messages",
        inbox,
        selected.inbox(),
        None,
    );
    let task_changes = checkbox(
        "notifyTaskChanges",
        "Notify me about task changes",
        tasks,
        selected.tasks(),
        None,
    );
    let appointment_changes = checkbox(
        "notifyAppointmentChanges",
        "Notify me about appointment changes",
        appointments,
        selected.appointment_changes(),
        None,
    );
    let appointments = checkbox(
        "notifyAppointments",
        "Remind me about timed appointments",
        appointments,
        selected.reminders(),
        None,
    );
    format!(
        r#"<fieldset class="mail-choice calendar-choice"><legend>Notifications</legend>
{inbox}{task_changes}{appointment_changes}{appointments}
<p>Notifications need a renewable connection. Allow inbox listing for mail, task reading for tasks and appointment details for appointments.</p>
<p>Subscribe in a chat to start background checks and send references to that chat.</p>
<details class="learn"><summary>Learn more about alerts</summary><p>Change alerts cover additions, edits and items that disappear. Set reminder times in the chat.</p></details></fieldset>"#
    )
}

impl ConnectionChoices {
    // Only suggest alerts whose prerequisites are also selected on this page.
    fn alerts(
        self,
        offline: bool,
        listing: bool,
        calendar: CalendarPermissions,
    ) -> NotificationChoices {
        if !offline && !self.renew {
            return NotificationChoices::NONE;
        }
        let saved = self.notifications;
        NotificationChoices::from_checks(
            listing && saved.inbox(),
            calendar.details && saved.reminders(),
            calendar.task_read && saved.tasks(),
            calendar.details && saved.appointment_changes(),
        )
    }
}

fn connection_duration(offline: bool, renew: bool) -> String {
    let checked = if renew { " checked" } else { "" };
    let terms = "Renewal ends after 30 days without a successful tool call. Each successful tool call restarts the 30-day period. Automatic token renewal alone never counts as activity.";
    if offline {
        format!(
            r#"<p class="duration">The app can renew this connection while you’re away. {terms}</p>"#
        )
    } else {
        format!(
            r#"<fieldset class="mail-choice calendar-choice">
<legend>Connection length</legend>
<div class="flag-choice"><label><input type="checkbox" name="renew" value="on" autocomplete="off" aria-describedby="renew-hint"{checked}> Keep this mailbox connected</label></div>
<p id="renew-hint">For 10 minutes of access, leave this box and all notifications unchecked. Select it to let the app renew access while you’re away. {terms}</p>
</fieldset>"#
        )
    }
}

fn choice_option(choice: MailChoice, label: &str, current: &str) -> String {
    let value = choice.value();
    let selected = if current == value { " selected" } else { "" };
    format!(r#"<option value="{value}"{selected}>{label}</option>"#)
}

fn inbox_search(grants: &InboxGrants, current: &str, owner: bool) -> String {
    let choices = inbox_search_choices(grants);
    if choices.iter().all(Option::is_none) {
        return String::new();
    }
    let mut options = choice_option(MailChoice::Off, "No search", current);
    if choices.contains(&Some(MailChoice::Search)) {
        options.push_str(&choice_option(
            MailChoice::Search,
            if owner {
                "Sender, subject and date"
            } else {
                "Search listed fields"
            },
            current,
        ));
    }
    if choices.contains(&Some(MailChoice::Full)) {
        options.push_str(&choice_option(
            MailChoice::Full,
            if choices.contains(&Some(MailChoice::Search)) {
                if owner {
                    "Also search message text"
                } else {
                    "Search fields and bodies"
                }
            } else {
                "Search message bodies"
            },
            current,
        ));
    }
    if owner {
        return format!(
            r#"<label for="inbox-search">Search</label>
<select id="inbox-search" name="mail-INBOX" aria-describedby="inbox-search-hint">{options}</select>
<p id="inbox-search-hint">Search needs listing and includes any previews you allow. To search message text, allow the app to open it.</p>"#
        );
    }
    let fields = search_fields(grants);
    let eligible = if fields.is_empty() {
        String::new()
    } else {
        format!("Field search covers {fields}. ")
    };
    let bodies = if choices.contains(&Some(MailChoice::Full)) {
        "Body search uses the plain text of messages. "
    } else {
        ""
    };
    format!(
        r#"<div class="mail-choice"><label for="inbox-search">Search INBOX</label>
<p id="inbox-search-hint">{eligible}{bodies}Your choice covers current and future messages in INBOX.</p>
<select id="inbox-search" name="mail-INBOX" aria-describedby="inbox-search-hint">{options}</select></div>"#
    )
}

fn private_folders(mail: &MailReview) -> String {
    let mut sections = String::new();
    for folder in &mail.folders {
        let key = &folder.key;
        let path = text(&folder.path);
        let current = mail.choice(key);
        let mut options = choice_option(MailChoice::Off, "No access", current);
        for (choice, label) in [
            (MailChoice::List, "List messages"),
            (MailChoice::Read, "List and open messages"),
            (MailChoice::Search, "List and search messages"),
            (MailChoice::Full, "List, read and search"),
        ] {
            if folder.permissions(choice.value()).is_some() {
                options.push_str(&choice_option(choice, label, current));
            }
        }
        let list = folder
            .permissions("list")
            .map_or_else(String::new, |grants| rights(&grants, false));
        let plain_text = if folder.permissions("read").is_some() {
            "<p>Reading gives the app the plain text of individual messages.</p>"
        } else {
            ""
        };
        let field_search = folder
            .permissions("search")
            .map_or_else(String::new, |grants| {
                format!("<p>Field search covers {}.</p>", search_fields(&grants))
            });
        let body_search = if folder
            .permissions("full")
            .is_some_and(|grants| grants.searches(SearchField::Body))
        {
            "<p>Choosing “List, read and search” includes plain-text body search.</p>"
        } else {
            ""
        };
        sections.push_str(&format!(r#"<div class="mail-choice"><h2><bdi>{path}</bdi></h2>
<ul>{list}</ul>{plain_text}{field_search}{body_search}
<p id="folder-hint-{key}">This choice covers current and future messages in this folder.</p>
<label for="folder-choice-{key}">App access to <bdi>{path}</bdi></label>
<select id="folder-choice-{key}" name="mail-{key}" aria-describedby="folder-hint-{key}">{options}</select>
</div>"#));
    }
    if mail.unavailable_folders != 0 {
        sections.push_str(
            "<p>Some private folders are unavailable. Choosing Allow access removes any existing access to those folders immediately. You can still allow INBOX access.</p>",
        );
    }
    if sections.is_empty() {
        return sections;
    }
    format!(
        r#"<fieldset class="mail-choice"><legend>Private mail folders</legend><p>To withdraw access to a folder, choose “No access” and then “Allow access”. The change takes effect immediately. The app may keep results it already received.</p>{sections}</fieldset>"#
    )
}

fn read_state_choice(grants: &InboxGrants, has_mark_permission: Option<bool>) -> String {
    match has_mark_permission {
        Some(has_mark_permission) => {
            let checked = if has_mark_permission { " checked" } else { "" };
            format!(
                r#"<div class="flag-choice"><label><input type="checkbox" name="inboxReadState" value="on"{checked} aria-describedby="read-state-hint"> Mark INBOX messages as read or unread</label></div>"#
            )
        }
        None if !grants.can_change_read_state() => {
            "<p>Marking messages as read or unread is disabled by your administrator.</p>".into()
        }
        None => "<p>Changing read status is unavailable for this connection.</p>".into(),
    }
}

fn draft_folder(
    offer: Option<&DraftOffer>,
    rights: Option<(bool, bool)>,
    declined: bool,
) -> String {
    let Some((read, write)) = rights else {
        return String::new();
    };
    let Some(offer) = offer.filter(|offer| offer.choices().next().is_some()) else {
        return if offer.is_some_and(DraftOffer::is_withdrawal_only) {
            "<p>Draft access is unavailable. Ask your administrator to check the draft folder setup. Allowing access ends any existing draft permission or pending draft approval for this folder. You can still allow inbox access.</p>".into()
        } else {
            "<p>Draft access is unavailable. Ask your administrator to check the draft folder setup. You can still allow inbox access.</p>".into()
        };
    };
    let permission = match (read, write) {
        (true, true) => {
            "The app can open and save drafts recorded by Ponsonby for this connection."
        }
        (true, false) => "The app can open drafts recorded by Ponsonby for this connection.",
        (false, true) => "The app can save drafts under this connection.",
        (false, false) => return String::new(),
    };
    let unselected =
        if declined || offer.shows_drafts_off() || offer.choices().any(|(_, _, selected)| selected)
        {
            ""
        } else {
            "<option value=\"\" selected disabled>Select a folder</option>"
        };
    let off_selected = if declined || offer.shows_drafts_off() {
        " selected"
    } else {
        ""
    };
    let choices: String = offer
        .choices()
        .map(|(id, path, selected)| {
            let selected = if selected { " selected" } else { "" };
            format!(
                r#"<option value="{}"{selected}>{}</option>"#,
                text(id),
                text(path)
            )
        })
        .collect();
    format!(
        r#"<fieldset class="mail-choice"><legend>Drafts</legend><label for="draft-folder">Draft access and folder</label>
<p id="draft-folder-hint">{permission} Saving edits keeps earlier versions visible in this folder. Other drafts remain private. The app cannot send drafts. If you switch folders, earlier versions stay in Mailcow and their Ponsonby references expire, even if you switch back. To withdraw access to this folder, choose “Continue without draft access” and then “Allow access”.</p>
<select id="draft-folder" name="draftFolder" aria-describedby="draft-folder-hint">
{unselected}<option value=""{off_selected}>Continue without draft access</option>
{choices}
</select></fieldset>"#
    )
}

pub(super) fn draft_review_needed(cookie: &str, needs_choice: bool) -> Result<Reply, Failure> {
    let (title, instruction) = if needs_choice {
        (
            "Choose a draft folder",
            "Start sign-in again from your app. Choose a draft folder or Continue without draft access before you allow access.",
        )
    } else {
        (
            "Draft folder unavailable",
            "Start sign-in again from your app to review the available draft folders. If the folder is still missing, ask your administrator to check the setup. You can continue without draft access.",
        )
    };
    let html = format!(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{title} · Ponsonby</title><main><h1>{title}</h1><p>{instruction}</p></main></html>"
    );
    Response::builder()
        .status(400)
        .header(header::SET_COOKIE, cookie)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
        )
        .body(Full::from(html))
        .map_err(|_| Failure::Unavailable)
}

pub(super) fn checkbox(
    name: &str,
    label: &str,
    offered: bool,
    selected: bool,
    hint: Option<&str>,
) -> String {
    if !offered {
        return String::new();
    }
    let checked = if selected { " checked" } else { "" };
    let hint = hint.map_or_else(String::new, |id| format!(r#" aria-describedby="{id}""#));
    format!(
        r#"<div class="flag-choice"><label><input type="checkbox" name="{name}" value="on"{checked}{hint}> {label}</label></div>"#
    )
}

fn calendar_help(issues: &CalendarIssues, empty: bool) -> String {
    use crate::caldav::CalendarIssue;
    if issues.is_empty() {
        return String::new();
    }
    let open = if empty { " open" } else { "" };
    let mut html = format!(
        "<details{open}><summary>Missing a calendar?</summary><p>In SOGo, open the menu beside a calendar you own.</p><ul>"
    );
    for issue in issues {
        let hint = match issue {
            CalendarIssue::Sharing => {
                "In Sharing, remove other users’ access. Give Any Authenticated User no access to all three event types and turn off creation and deletion."
            }
            CalendarIssue::FreeBusy => {
                "In Properties, exclude the calendar from published free/busy times."
            }
            CalendarIssue::Alarms => "Turn on Show alarms in Properties.",
            CalendarIssue::Notifications => "In Properties, turn off all three change emails.",
            CalendarIssue::Permissions => {
                "Ask your administrator to check your calendar permissions."
            }
            CalendarIssue::Tasks => {
                "Keep Show tasks on for a calendar Ponsonby created here. For a separate appointment calendar, turn off Show tasks in Properties."
            }
            CalendarIssue::Metadata => {
                "Ponsonby could not verify the calendar settings. Check the SOGo connection."
            }
            CalendarIssue::Duplicates => "Give each calendar a distinct name.",
        };
        html.push_str("<li>");
        html.push_str(hint);
        html.push_str("</li>");
    }
    html.push_str("</ul><p>Save any changes, then choose Recheck calendars. Rechecking clears the calendar permissions on this form and grants no access.</p></details>");
    html
}

/// History is display-only. Even a verified previous grant needs a fresh check.
type History<'a> = Option<(&'a str, CalendarDeletionHistory)>;

fn deletion(name: &str, label: &str, warning: &str, previous: Option<&str>) -> String {
    let label = match previous {
        Some(calendar) => format!(
            r#"<span>{label}<span class="history">Previously granted for <bdi>{}</bdi> — confirm again</span></span>"#,
            text(calendar)
        ),
        None => label.to_owned(),
    };
    checkbox(name, &label, true, false, Some(warning))
}

pub(super) fn event_choices(
    ceiling: CalendarPermissions,
    current: CalendarPermissions,
    history: History<'_>,
) -> String {
    let mut fields = [
        checkbox(
            "calendarAvailability",
            "Check busy times in this calendar",
            ceiling.availability,
            current.availability,
            None,
        ),
        checkbox(
            "calendarDetails",
            "Read existing and new appointments",
            ceiling.details,
            current.details,
            None,
        ),
        checkbox(
            "calendarLocation",
            "Read locations (requires appointment access)",
            ceiling.location,
            current.location,
            None,
        ),
        checkbox(
            "calendarWrite",
            "Save and edit appointments (requires appointment access)",
            ceiling.write,
            current.write,
            None,
        ),
    ]
    .concat();
    if ceiling.write || ceiling.task_write {
        fields.push_str("<p>Ponsonby checks each item before saving. A change made just after that check could be overwritten.</p>");
    }
    if ceiling.delete {
        fields.push_str(&deletion(
            "calendarDelete",
            "Permanently delete appointments",
            "appointment-delete-warning",
            history.and_then(|(name, flags)| flags.appointments.then_some(name)),
        ));
        fields.push_str(r#"<p id="appointment-delete-warning">Requires reading and editing appointments. This can delete appointments you created or a replacement made just before deletion.</p>"#);
    }
    fields
}

pub(super) fn task_controls(
    ceiling: CalendarPermissions,
    current: CalendarPermissions,
    history: History<'_>,
    migrated: bool,
) -> String {
    if !ceiling.task_read {
        return String::new();
    }
    let mut html = String::from(
        r#"<fieldset class="mail-choice calendar-choice"><legend>Tasks</legend>
<p>The app sees only tasks saved through Ponsonby in the calendar created for this mailbox.</p>"#,
    );
    if migrated {
        html.push_str("<p>Older lists stay in SOGo. Approving this review ends this client’s separate-list access for this mailbox, including earlier sessions.</p>");
    }
    html.push_str(&checkbox(
        "calendarTaskRead",
        "Read and search tasks and categories",
        true,
        current.task_read,
        None,
    ));
    if ceiling.task_write {
        html.push_str(&checkbox(
            "calendarTaskWrite",
            "Save, edit and complete tasks",
            true,
            current.task_write,
            Some("task-write-hint"),
        ));
        html.push_str(r#"<p id="task-write-hint">Editing includes category changes and requires reading tasks.</p>"#);
    }
    if ceiling.task_delete {
        html.push_str(&deletion(
            "calendarTaskDelete",
            "Permanently delete tasks",
            "task-delete-warning",
            history.and_then(|(name, flags)| flags.tasks.then_some(name)),
        ));
        html.push_str(r#"<p id="task-delete-warning">Requires reading and editing tasks. If a task changes or is replaced just after the final check, SOGo could delete the changed task or the replacement, including an appointment. Leave this off to keep completed tasks.</p>"#);
    }
    html.push_str("</fieldset>");
    html
}

fn calendar_review(
    review: &CalendarReview,
    setup: &CalendarSetupReview,
    issues: &CalendarIssues,
) -> String {
    let help = calendar_help(issues, review.calendars.is_empty());
    let recheck = r#"<button type="submit" name="decision" value="recheckCalendar" formnovalidate>Recheck calendars</button>"#;
    let warning = match (setup.inspect, setup.verified) {
        (true, true) => {
            "<p>An earlier calendar setup still needs attention. Keep that calendar empty and check Sharing in SOGo before adding events.</p>"
        }
        (true, false) => {
            "<p>Calendar setup needs attention. Keep the calendar empty and check Sharing in SOGo before adding events.</p>"
        }
        (false, _) => "",
    };
    if review.calendars.is_empty() && setup.offer.is_some() {
        return format!(
            r#"<fieldset class="mail-choice calendar-choice"><legend>Private calendar</legend>
<p>No eligible private calendar is available.</p>
<strong>Create an empty calendar named Ponsonby</strong>
<p id="creation-warning">Other users may briefly see the empty calendar. SOGo may send a notification. If setup stops, check Sharing in SOGo before adding events.</p>
<button type="submit" name="decision" value="createCalendar" aria-describedby="creation-warning" formnovalidate>Create calendar</button>
{warning}{help}{recheck}</fieldset>"#
        );
    }

    let selected = review.selected();
    let previous = selected.or_else(|| {
        review.calendars.iter().find(|c| {
            let history = c.previously_approved_deletion;
            history.appointments || history.tasks
        })
    });
    let controls = previous.or_else(|| review.calendars.first());
    let Some(controls) = controls else {
        return format!(
            r#"<fieldset class="mail-choice calendar-choice"><legend>Private calendar</legend>
<label for="calendar-choice">Calendar access</label>
<select id="calendar-choice" name="calendarChoice"><option value="off" selected>No calendar access</option></select>
<p>No eligible private calendar is available.</p>{warning}{help}{recheck}</fieldset>"#
        );
    };
    let off = if selected.is_some() { "" } else { " selected" };
    let options = review
        .calendars
        .iter()
        .map(|choice| {
            let name = text(&choice.name);
            let id = &choice.id;
            let active = if selected.is_some_and(|option| option.id == choice.id) {
                " selected"
            } else {
                ""
            };
            format!(r#"<option dir="auto" value="{id}"{active}>{name}</option>"#)
        })
        .collect::<String>();
    let ceiling = controls.ceiling;
    let current = controls.selected;
    let history =
        previous.map(|choice| (choice.name.as_str(), choice.previously_approved_deletion));
    let events = event_choices(ceiling, current, history);
    let task_choices = selected.or_else(|| {
        review
            .calendars
            .iter()
            .find(|choice| choice.ceiling.task_read)
    });
    let tasks = task_choices.map_or_else(String::new, |choice| {
        task_controls(choice.ceiling, choice.selected, history, true)
    });
    let verified = if setup.verified {
        "<p>Ponsonby created the calendar and verified its settings. Choose the permissions you want, then select Allow access.</p>"
    } else {
        ""
    };
    let switch_hint = if review.calendars.len() > 1 {
        "<p>To switch calendars, choose the new one and select Recheck calendars. Then choose its permissions.</p>"
    } else {
        ""
    };
    format!(
        r#"<fieldset class="mail-choice calendar-choice"><legend>Private calendar</legend>
{verified}{warning}
<label for="calendar-choice">Choose a calendar</label>
<select id="calendar-choice" name="calendarChoice" aria-describedby="calendar-hint">
<option value="off"{off}>No calendar access</option>{options}
</select>
<p id="calendar-hint">Choose the calendar and the permissions you want. To turn off calendar access, reset the choices and then choose “Allow access”. Ponsonby enforces your choices even if the service credential has broader access.</p>
<button type="submit" name="decision" value="resetCalendar">Reset calendar choices</button>
{switch_hint}{help}{recheck}{events}</fieldset>{tasks}"#
    )
}

#[derive(Clone, Copy)]
pub(super) enum PasswordPrompt {
    Managed,
    First,
    Saved,
    Verified,
    VerifiedOwner { replacing: bool },
    Rejected { saved: bool },
}

impl PasswordPrompt {
    pub(super) fn original(migrated: bool) -> Self {
        if migrated { Self::Saved } else { Self::Managed }
    }

    fn render(self, mailcow: &super::Registration, include_discovery: bool) -> String {
        let (saved, rejected) = match self {
            Self::Managed => return String::new(),
            Self::Verified => return "<p><strong>App password verified.</strong> Restart sign-in to enter a different password.</p><p>If you entered a replacement, Allow access saves it and disconnects other sessions for this mailbox.</p>".into(),
            Self::VerifiedOwner { replacing } => {
                let notice = if replacing {
                    "Allow access saves the replacement and disconnects other sessions for this mailbox."
                } else {
                    "Restart sign-in to use a different password."
                };
                return format!("<p><strong>App password verified.</strong> {notice}</p>");
            }
            Self::First => (false, false),
            Self::Saved => (true, false),
            Self::Rejected { saved } => (saved, true),
        };
        let error = if rejected {
            "<p role=\"alert\"><strong>Mailcow rejected the app password.</strong> Check the password for this mailbox, then review your choices again. Nothing was saved.</p>"
        } else {
            ""
        };
        // Use the same validated HTTPS origin as Mailcow sign-in. Never
        // include the mailbox, OAuth request or browser proof in this link.
        let origin = text(&mailcow.origin).replace('"', "&quot;");
        let required = if !saved { " required" } else { "" };
        let field = format!(
            r#"<label for="password">Mailcow app password</label>
<p><a href="{origin}/user#AppPasswds" target="_blank" rel="noopener noreferrer">Open Mailcow app passwords (new tab)</a></p>
<p id="password-help">Create an app password with IMAP access. Add CalDAV for calendars and tasks. Paste it below. Ponsonby encrypts it when you allow access. The app never receives it.</p>
<input type="password" id="password" name="password" autocomplete="new-password" maxlength="1024" aria-describedby="password-help"{required}>"#
        );
        if !saved {
            return format!(r#"<div class="mail-choice">{error}{field}</div>"#);
        }
        let discovery = if include_discovery {
            r#"<p>Check which folders and calendars the new password can open. This refreshes your choices and discards unsaved edits.</p>
<button type="submit" name="decision" value="checkAccess">Check folders and calendars</button>"#
        } else {
            ""
        };
        let open = if rejected { " open" } else { "" };
        let status = if rejected {
            "Your saved app password has not changed."
        } else {
            "<strong>App password saved</strong>. You can reconnect without entering it again."
        };
        format!(
            r#"<div class="mail-choice">{error}<p>{status}</p>
<details{open}><summary>Change app password</summary>
{field}
<p id="replace-help">Replacing the saved password disconnects other sessions for this mailbox. Other mailboxes stay connected.</p>
<label><input name="replacePassword" type="checkbox" value="on" aria-describedby="replace-help"> Replace the saved app password when I allow access</label>
{discovery}</details></div>"#
        )
    }
}

pub(super) fn render(
    settings: &Settings,
    grants: &InboxGrants,
    state: &str,
    review: Review,
    draft_permissions: Option<(bool, bool)>,
    issues: &CalendarIssues,
    prompt: PasswordPrompt,
) -> Result<Reply, Failure> {
    let combined = review.mail.as_ref().and_then(|mail| mail.calendar.as_ref());
    let connection = review.connection;
    let selected = combined
        .and_then(CalendarReview::selected)
        .map(|choice| choice.selected)
        .unwrap_or_default();
    let calendar = match combined {
        Some(combined) => calendar_review(combined, &review.calendar_setup, issues),
        None if review.calendar_setup.inspect => "<p>Calendar setup needs attention. Keep the calendar empty and check Sharing in SOGo before adding events.</p>".into(),
        None => String::new(),
    };
    let inbox = match &review.mail {
        Some(mail) => {
            let choices = inbox_controls(
                grants,
                mail.inbox,
                mail.choice("INBOX"),
                mail.has_mark_permission,
                None,
            );
            format!(r#"<input type="hidden" name="inboxChoices" value="explicit">{choices}"#)
        }
        None => format!("<h2>Access to INBOX</h2><ul>{}</ul>", rights(grants, true)),
    };
    let folders = review
        .mail
        .as_ref()
        .map_or_else(String::new, private_folders);
    let drafts = draft_folder(
        review.draft.as_ref(),
        draft_permissions,
        review.draft_declined,
    );
    let notifications = notification_choices(
        review.offers_notifications && grants.can_list(),
        review.offers_notifications
            && combined.is_some_and(|review| {
                review
                    .calendars
                    .iter()
                    .any(|calendar| calendar.ceiling.details)
            }),
        review.offers_notifications
            && combined.is_some_and(|review| {
                review
                    .calendars
                    .iter()
                    .any(|calendar| calendar.ceiling.task_read)
            }),
        connection.alerts(
            review.scope == OFFLINE,
            review
                .mail
                .as_ref()
                .map_or_else(|| grants.can_list(), |mail| mail.inbox.list),
            selected,
        ),
    );
    ConsentPage {
        settings,
        mailbox: &settings.mailbox,
        offline: review.scope == OFFLINE,
        renew: connection.renew,
        reviewed_tools: connection.reviewed_tools,
        csrf: &review.csrf,
        state,
        cookie: &review.cookie,
        remaining: review.remaining,
    }
    .respond(
        format!(
            "{}{inbox}{folders}{drafts}{calendar}{notifications}",
            prompt.render(settings.browser.as_ref().ok_or(Failure::Unavailable)?, true)
        ),
        true,
    )
}

// Explain dependent choices before spending the browser review. The grant
// transaction still checks the complete submission against its signed offer.
pub(super) fn inbox_correction(
    reads: InboxReads,
    search: &str,
    mark: bool,
) -> Option<&'static str> {
    if !reads.list && (mark || search != "off") {
        return Some(
            "Search and read status changes require inbox listing. Select List inbox messages, or turn off search and read status changes.",
        );
    }
    if !reads.body && search == "full" {
        return Some(
            "To search message bodies, select Open message text or choose a search option that excludes bodies.",
        );
    }
    None
}

fn inbox_controls(
    grants: &InboxGrants,
    reads: InboxReads,
    search: &str,
    mark: bool,
    preview: Option<bool>,
) -> String {
    if !grants.can_list() && !grants.can_open_body() {
        return "<p>Inbox reading is disabled for this installation.</p>".to_owned();
    }
    let listing = checkbox(
        "listing",
        "List inbox messages",
        grants.can_list(),
        reads.list,
        None,
    );
    let body = checkbox(
        "body",
        "Open message text",
        grants.can_open_body(),
        reads.body,
        None,
    );
    let owner = preview.is_some();
    let basics;
    let (grants, preview) = if let Some(selected) = preview {
        basics = grants.clone().without_preview();
        let control = checkbox(
            "inboxPreview",
            "Include previews in lists and searches",
            true,
            selected,
            None,
        );
        (&basics, control)
    } else {
        (grants, String::new())
    };
    let allowed = rights(grants, false);
    let search = inbox_search(grants, search, owner);
    let can_mark = grants.can_list() && grants.can_change_read_state();
    if owner {
        let marking = checkbox(
            "inboxReadState",
            "Mark messages as read or unread",
            can_mark,
            mark,
            Some("read-state-hint"),
        );
        return format!(
            r#"<fieldset class="mail-choice mail-access inbox"><legend>Inbox</legend>
{listing}{preview}{body}{marking}{search}
<p class="listing-needed" role="status">Select List inbox messages for previews, search or read status changes.</p>
<p class="text-needed" role="status">Select Open message text to search it.</p>
<details class="learn"><summary>Learn more about inbox access</summary>
<ul>{allowed}</ul><p>These permissions apply to current and future messages. Previews can reveal part of a message even if you leave Open message text off.</p>
<p id="read-state-hint">Opening a message leaves its read status unchanged.</p></details></fieldset>"#
        );
    }
    let marking = read_state_choice(grants, can_mark.then_some(mark));
    let hint = if grants.can_change_read_state() || !search.is_empty() {
        "<p>Listing is required for search and read status changes. Body search also needs access to message text.</p><p class=\"listing-needed\" role=\"status\">Select List inbox messages or turn off search and read status changes.</p><p class=\"text-needed\" role=\"status\">Select Open message text or turn off body search.</p>"
    } else {
        ""
    };
    format!(
        r#"<fieldset class="mail-choice mail-access"><legend>Choose access to INBOX</legend>
{listing}{preview}{body}<details><summary>What these choices include</summary><ul>{allowed}</ul></details>
{search}{marking}<p id="read-state-hint">Opening a message leaves its read status unchanged.</p>{hint}</fieldset>"#
    )
}

pub(super) fn account(
    settings: &Settings,
    grants: &InboxGrants,
    state: &str,
    review: crate::session_ledger::accounts::AccountReview,
    mailbox: &str,
    offline: bool,
    options: super::account::Options,
) -> Result<Reply, Failure> {
    let can_allow = grants.can_list() || grants.can_open_body() || options.can_check;
    let connection = options.connection;
    let options = if !can_allow {
        "<p>The administrator has disabled inbox access. Contact them before connecting.</p>"
            .to_owned()
    } else {
        let password = if options.rejected_password {
            PasswordPrompt::Rejected {
                saved: review.has_credential,
            }
        } else if options.prepared && options.preview.is_some() {
            PasswordPrompt::VerifiedOwner {
                replacing: options.replacing_password,
            }
        } else if options.prepared {
            PasswordPrompt::Verified
        } else if review.has_credential {
            PasswordPrompt::Saved
        } else {
            PasswordPrompt::First
        }
        .render(
            settings.browser.as_ref().ok_or(Failure::Unavailable)?,
            false,
        );
        let check = if options.can_check {
            let hint = if options.prepared {
                "Checking again resets unsaved folder and calendar changes to your saved choices."
            } else if review
                .suggestions
                .as_ref()
                .is_some_and(|saved| saved.mail.is_some() || saved.calendar.is_some())
            {
                "Check folders and calendars to restore your saved choices. If you skip this step, this connection gets inbox access only."
            } else {
                "To choose folders, drafts, calendars or tasks, check what’s available first. Checking grants no access."
            };
            format!(
                r#"<div class="discovery"><p>{hint}</p>
<button type="submit" name="decision" value="checkAccess">Check folders and calendars</button></div>"#
            )
        } else {
            String::new()
        };
        let extra = options.extra;
        let inbox = inbox_controls(
            grants,
            InboxReads {
                list: options.list,
                body: options.body,
            },
            options.search,
            options.read_state,
            options.preview,
        );
        let notifications = notification_choices(
            review.offers_notifications && grants.can_list(),
            review.offers_notifications && options.calendar_details,
            review.offers_notifications && options.task_read,
            connection.alerts(offline, options.list, options.selected_calendar_permissions),
        );
        format!(
            r#"<section class="account"><h2>Mailbox sign-in</h2>{password}{check}</section>
<div class="permissions"><h2>Mail access</h2><p>Leave permissions you don’t need off. Review any saved choices.</p></div>
{inbox}{extra}{notifications}"#
        )
    };
    ConsentPage {
        settings,
        mailbox,
        offline,
        renew: connection.renew,
        reviewed_tools: connection.reviewed_tools,
        csrf: &review.csrf,
        state,
        cookie: &review.cookie,
        remaining: review.remaining,
    }
    .respond(options, can_allow)
}

struct ConsentPage<'a> {
    reviewed_tools: usize,
    settings: &'a Settings,
    mailbox: &'a str,
    offline: bool,
    renew: bool,
    csrf: &'a str,
    state: &'a str,
    cookie: &'a str,
    remaining: i64,
}

impl ConsentPage<'_> {
    fn respond(&self, options: String, can_allow: bool) -> Result<Reply, Failure> {
        let mailbox = text(self.mailbox);
        let client = text(&self.settings.client_id);
        let resource = text(&self.settings.resource);
        let additions = crate::session_ledger::tool_review::additions_since(self.reviewed_tools)
            .map(|(name, summary)| {
                format!("<li>{} <code>{}</code></li>", text(summary), text(name))
            })
            .collect::<String>();
        let review_notice = if additions.is_empty() {
            String::new()
        } else {
            format!(
                "<h2>Review new tools</h2><ul>{additions}</ul><p>After reconnecting, refresh the app’s tool list and set up subscriptions and pairing again.</p>"
            )
        };
        let duration = if can_allow {
            connection_duration(self.offline, self.renew)
        } else {
            String::new()
        };
        let (csrf, state) = (self.csrf, self.state);
        let allow = if can_allow {
            r#"<button type="submit" name="decision" value="allow">Allow access</button>"#
        } else {
            ""
        };
        let document = format!(
            r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Allow access · Ponsonby</title><style>{STYLE}</style></head><body>
<main class="consent"><header>Ponsonby</header><h1>Allow access</h1>
<dl><dt>Mailbox</dt><dd><strong><bdi>{mailbox}</bdi></strong></dd><dt>App (client ID)</dt><dd><bdi>{client}</bdi></dd><dt>MCP server</dt><dd><bdi>{resource}</bdi></dd></dl>
<p>Check the mailbox, app and server before continuing. The app cannot send email or open attachments.</p>
{review_notice}
<form method="post" action="/authorize">
<input type="hidden" name="state" value="{state}">
<input type="hidden" name="csrf" value="{csrf}">
{options}
{duration}
<div class="actions">{allow}
<button type="submit" name="decision" value="deny" formnovalidate>Deny</button></div>
</form>
<p class="connections"><a href="/authorize?view=connections" target="_blank" rel="noopener noreferrer">Check your existing connections</a> in a new tab. Sign in with Mailcow to see your sessions.</p>
</main></body></html>"#
        );
        browser_page(
            document,
            &set_cookie(state, self.cookie, self.remaining),
            200,
        )
    }
}

pub(super) fn connections(
    mailbox: &str,
    counts: ConnectionCounts,
    clear_cookie: &str,
) -> Result<Reply, Failure> {
    let mailbox = text(mailbox);
    let ConnectionCounts {
        unexpired,
        renewable,
    } = counts;
    let detail = if unexpired == 0 {
        "There are no unexpired sessions for this mailbox. To connect, start from your assistant."
    } else {
        "One app can have several sessions. Sessions with renewal let the app request more time without asking you to sign in again. Your permissions and notification settings can still limit access."
    };
    let document = format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Your connections · Ponsonby</title><style>{STYLE}</style></head><body>
<main><header>Ponsonby</header><h1>Your connections</h1>
<p>Assistant sessions for <strong><bdi>{mailbox}</bdi></strong> when you signed in.</p>
<dl><dt>Unexpired sessions</dt><dd>{unexpired}</dd><dt>With renewal</dt><dd>{renewable}</dd></dl>
<p>{detail}</p>
<p>To change permissions, reconnect from your assistant. Viewing this page leaves your access unchanged.</p>
<p>Close this tab when you finish. On a shared device, also sign out of Mailcow.</p>
</main></body></html>"#
    );
    browser_page(document, clear_cookie, 200)
}

pub(super) fn connections_error(clear_cookie: &str, status: u16) -> Result<Reply, Failure> {
    let document = format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in again · Ponsonby</title><style>{STYLE}</style></head><body>
<main><header>Ponsonby</header><h1>Couldn’t check connections</h1>
<p>Ponsonby couldn’t verify this sign-in. <a href="/authorize?view=connections">Start again with Mailcow</a>.</p>
</main></body></html>"#
    );
    browser_page(document, clear_cookie, status)
}

fn browser_page(document: String, cookie: &str, status: u16) -> Result<Reply, Failure> {
    Response::builder()
        .status(status)
        .header(header::SET_COOKIE, cookie)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::REFERRER_POLICY, "strict-origin")
        .header(header::CONTENT_SECURITY_POLICY, style_policy())
        .body(Full::from(document))
        .map_err(|_| Failure::Unavailable)
}

pub(super) fn login_unavailable() -> Result<Reply, Failure> {
    account_error(
        "Ponsonby couldn’t check the mailbox connection. Nothing was saved. Try again later.",
    )
}

fn style_policy() -> String {
    let hash = BASE64_STANDARD.encode(digest(&SHA256, STYLE.as_bytes()));
    format!(
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; style-src 'sha256-{hash}'"
    )
}

pub(super) fn account_error(reason: &'static str) -> Result<Reply, Failure> {
    let html = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Review access · Ponsonby</title><style>{STYLE}</style></head><body><main><header>Ponsonby</header><h1>Review your choices</h1><p>{reason}</p><p>Go back to review your choices, or start sign-in again from the app.</p></main></body></html>"#
    );
    Response::builder()
        .status(400)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_SECURITY_POLICY, style_policy())
        .body(Full::from(html))
        .map_err(|_| Failure::Unavailable)
}
