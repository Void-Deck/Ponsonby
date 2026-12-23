// SPDX-License-Identifier: AGPL-3.0-only

use super::{Failure, Reply, Settings, set_cookie};
use crate::{
    authorization::consent::MailChoice,
    http::calendar::CalendarIssues,
    inbox_grants::{InboxGrants, ListField, SearchField},
    session_ledger::{
        OFFLINE,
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

fn connection_duration(offline: bool) -> &'static str {
    if offline {
        "The app can renew this connection for up to 30 days, including while you’re away."
    } else {
        "This connection lasts 10 minutes. The app will need you to sign in again."
    }
}

fn choice_option(choice: MailChoice, label: &str, current: &str) -> String {
    let value = choice.value();
    let selected = if current == value { " selected" } else { "" };
    format!(r#"<option value="{value}"{selected}>{label}</option>"#)
}

fn inbox_search(grants: &InboxGrants, current: &str) -> String {
    let choices = inbox_search_choices(grants);
    if choices.iter().all(Option::is_none) {
        return String::new();
    }
    let mut options = choice_option(MailChoice::Off, "No search", current);
    if choices.contains(&Some(MailChoice::Search)) {
        options.push_str(&choice_option(
            MailChoice::Search,
            "Search listed fields",
            current,
        ));
    }
    if choices.contains(&Some(MailChoice::Full)) {
        options.push_str(&choice_option(
            MailChoice::Full,
            if choices.contains(&Some(MailChoice::Search)) {
                "Search fields and bodies"
            } else {
                "Search message bodies"
            },
            current,
        ));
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
            (MailChoice::Read, "List and read"),
            (MailChoice::Search, "List and search fields"),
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
        sections.push_str(&format!(r#"<fieldset class="mail-choice"><legend><bdi>{path}</bdi></legend>
<ul>{list}</ul>{plain_text}{field_search}{body_search}
<p id="folder-hint-{key}">This choice covers current and future messages in this folder.</p>
<label for="folder-choice-{key}">App access to <bdi>{path}</bdi></label>
<select id="folder-choice-{key}" name="mail-{key}" aria-describedby="folder-hint-{key}">{options}</select>
</fieldset>"#));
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
        "<h2>Private mail folders</h2><p>To withdraw access to a folder, choose “No access” and then “Allow access”. The change takes effect immediately. The app may keep results it already received.</p>{sections}"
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
        r#"<div class="mail-choice"><label for="draft-folder">Draft folder</label>
<p id="draft-folder-hint">{permission} Saving edits keeps earlier versions visible in this folder. Other drafts remain private. The app cannot send drafts. If you switch folders, earlier versions stay in Mailcow and their Ponsonby references expire, even if you switch back. To withdraw access to this folder, choose “Continue without draft access” and then “Allow access”.</p>
<select id="draft-folder" name="draftFolder" aria-describedby="draft-folder-hint">
{unselected}<option value=""{off_selected}>Continue without draft access</option>
{choices}
</select></div>"#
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

fn checkbox(name: &str, label: &str, offered: bool, selected: bool, hint: Option<&str>) -> String {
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

    let selected = review
        .calendars
        .iter()
        .find(|choice| choice.preselected || choice.selected != Default::default());
    let controls = selected.or_else(|| review.calendars.first());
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
    let event_choices = [
        checkbox(
            "calendarAvailability",
            "Check busy times",
            ceiling.availability,
            current.availability,
            Some("busy-hint"),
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
        checkbox(
            "calendarDelete",
            "Permanently delete appointments",
            ceiling.delete,
            false,
            Some("appointment-delete-warning"),
        ),
    ]
    .concat();
    let busy = if ceiling.availability {
        r#"<p id="busy-hint">Busy times cover this calendar only.</p>"#
    } else {
        ""
    };
    let appointment_warning = if ceiling.delete {
        r#"<p id="appointment-delete-warning">Requires reading and editing appointments. This can delete appointments you created or a replacement made just before deletion.</p>"#
    } else {
        ""
    };
    let write_warning = if ceiling.write || ceiling.task_write {
        "<p>Bob checks items again before saving. If someone replaces an appointment or task in that short gap, SOGo could overwrite the replacement.</p>"
    } else {
        ""
    };
    let mut tasks = String::new();
    if let Some(task_choices) = selected.map_or_else(
        || {
            review
                .calendars
                .iter()
                .find(|choice| choice.ceiling.task_read)
        },
        |choice| choice.ceiling.task_read.then_some(choice),
    ) {
        let ceiling = task_choices.ceiling;
        let current = task_choices.selected;
        let read = checkbox(
            "calendarTaskRead",
            "Read and search Bob’s tasks and categories",
            true,
            current.task_read,
            None,
        );
        let write = checkbox(
            "calendarTaskWrite",
            "Save, edit and complete tasks",
            ceiling.task_write,
            current.task_write,
            Some("task-write-hint"),
        );
        let write_hint = if ceiling.task_write {
            r#"<p id="task-write-hint">Editing includes category changes and requires reading tasks.</p>"#
        } else {
            ""
        };
        let delete = checkbox(
            "calendarTaskDelete",
            "Permanently delete Bob’s tasks",
            ceiling.task_delete,
            false,
            Some("task-delete-warning"),
        );
        let warning = if ceiling.task_delete {
            r#"<p id="task-delete-warning">Requires reading and editing tasks. Bob checks the task just before deleting it. If someone changes it or replaces it with an appointment in that gap, SOGo could delete the changed task or the appointment. Leave this off to keep completed tasks.</p>"#
        } else {
            ""
        };
        tasks = format!(
            r#"<fieldset class="mail-choice calendar-choice"><legend>Tasks</legend>
<p>Bob sees only tasks saved through this connection. Older lists stay in SOGo. Approving this Tasks review ends this client’s separate-list access for this mailbox and connection, including earlier sessions.</p>
{read}{write}{write_hint}{delete}{warning}</fieldset>"#
        );
    }
    let verified = if setup.verified {
        "<p>Ponsonby created the calendar and verified its settings. Choose the permissions Bob needs, then select Allow access.</p>"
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
<label for="calendar-choice">Choose one calendar for Bob</label>
<select id="calendar-choice" name="calendarChoice" aria-describedby="calendar-hint">
<option value="off"{off}>No calendar access</option>{options}
</select>
<p id="calendar-hint">Choose the calendar and the permissions Bob needs. To turn off calendar access, reset the choices and then choose “Allow access”. Ponsonby enforces your choices even if the service credential has broader access.</p>
<button type="submit" name="decision" value="resetCalendar">Reset calendar choices</button>
{switch_hint}{help}{recheck}{event_choices}{busy}{appointment_warning}{write_warning}</fieldset>{tasks}"#
    )
}

pub(super) fn render(
    settings: &Settings,
    grants: &InboxGrants,
    state: &str,
    review: Review,
    draft_permissions: Option<(bool, bool)>,
    issues: &CalendarIssues,
) -> Result<Reply, Failure> {
    let combined = review.mail.as_ref().and_then(|mail| mail.calendar.as_ref());
    let title = if combined.is_some() {
        "Allow access?"
    } else {
        "Allow inbox access?"
    };
    let calendar = match combined {
        Some(combined) => calendar_review(combined, &review.calendar_setup, issues),
        None if review.calendar_setup.inspect => "<p>Calendar setup needs attention. Keep the calendar empty and check Sharing in SOGo before adding events.</p>".into(),
        None => String::new(),
    };
    let permissions = rights(grants, true);
    let marking = review
        .mail
        .as_ref()
        .filter(|_| grants.can_change_read_state())
        .map(|mail| mail.has_mark_permission);
    let inbox_search = review.mail.as_ref().map_or_else(String::new, |mail| {
        inbox_search(grants, mail.choice("INBOX"))
    });
    let private_folders = review
        .mail
        .as_ref()
        .map_or_else(String::new, private_folders);
    let opening = if marking == Some(true) {
        r#"<p id="read-state-hint">Opening a message leaves its read status unchanged. If you clear the checkbox and choose Allow access, the current connection loses permission to mark messages immediately.</p>"#
    } else if marking.is_some() {
        r#"<p id="read-state-hint">Opening a message leaves its read status unchanged. Marking applies to individual messages.</p>"#
    } else if grants.can_open_body() {
        r#"<p id="read-state-hint">Opening a message leaves its read status unchanged.</p>"#
    } else {
        ""
    };
    let read_state = read_state_choice(grants, marking);
    let duration = connection_duration(review.scope == OFFLINE);
    let drafts = draft_folder(
        review.draft.as_ref(),
        draft_permissions,
        review.draft_declined,
    );
    let (mail_summary, mail_section, allow_mail) = if let Some(review) = combined {
        let choice = checkbox(
            "calendarOnly",
            "Keep mail off",
            true,
            review.mail_is_off,
            Some("calendar-only-hint"),
        );
        let summary = format!("<p>{duration}</p>");
        let section = format!(
            r#"<fieldset class="mail-choice mail-access"><legend>Mail access</legend>
{choice}<p id="calendar-only-hint">To enable mail, clear this box and choose “Allow access with mail”.</p>
<h2>INBOX permissions if enabled</h2>
<ul>{permissions}</ul>
{opening}
<p>The app can use these mail permissions if you enable them. Sending and opening attachments are unavailable.</p>
{inbox_search}{read_state}{private_folders}{drafts}
</fieldset>"#
        );
        let allow = r#"<button type="submit" name="decision" value="allowMail">Allow access with mail</button>"#;
        (summary, section, allow)
    } else {
        let summary = format!(
            r#"<h2>Access to INBOX</h2>
<ul>{permissions}<li>{duration}</li></ul>
{opening}
<p>The app can use the mail permissions shown here. It cannot send messages or open attachments.</p>"#
        );
        let section = format!("{inbox_search}{read_state}{private_folders}{drafts}");
        (summary, section, "")
    };
    let mailbox = text(&settings.mailbox);
    let client = text(&settings.client_id);
    let resource = text(&settings.resource);
    let csrf = review.csrf;
    let document = format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} · Ponsonby</title><style>{STYLE}</style></head><body>
<main><header>Ponsonby</header>
<h1>{title}</h1>
<p>Connect <strong><bdi>{mailbox}</bdi></strong> to the app below.</p>
<dl><dt>Client ID</dt><dd><bdi>{client}</bdi></dd><dt>MCP server</dt><dd><bdi>{resource}</bdi></dd></dl>
{mail_summary}
<form method="post" action="/authorize">
<input type="hidden" name="state" value="{state}">
<input type="hidden" name="csrf" value="{csrf}">
{calendar}{mail_section}
<button type="submit" name="decision" value="allow">Allow access</button>{allow_mail}
<button type="submit" name="decision" value="deny">Deny</button>
</form></main></body></html>"#
    );
    let hash = BASE64_STANDARD.encode(digest(&SHA256, STYLE.as_bytes()));
    Response::builder()
        .header(header::SET_COOKIE,set_cookie(state,&review.cookie,review.remaining))
        .header(header::CONTENT_TYPE,"text/html; charset=utf-8")
        // Keep the callback query private without turning the form's POST Origin into null.
        .header(header::REFERRER_POLICY, "strict-origin")
        .header(header::CONTENT_SECURITY_POLICY,format!("default-src 'none'; frame-ancestors 'none'; base-uri 'none'; style-src 'sha256-{hash}'"))
        .body(Full::from(document)).map_err(|_|Failure::Unavailable)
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
    let mailbox = text(mailbox);
    let client = text(&settings.client_id);
    let resource = text(&settings.resource);
    let csrf = review.csrf;
    let listing = checkbox(
        "listing",
        "List inbox messages",
        grants.can_list(),
        options.list,
        None,
    );
    let body = checkbox(
        "body",
        "Open message text",
        grants.can_open_body(),
        options.body,
        None,
    );
    let duration = connection_duration(offline);
    let options = if listing.is_empty() && body.is_empty() && !options.can_check {
        "<p>The administrator has disabled inbox access. Contact them before connecting.</p>"
            .to_owned()
    } else {
        let (label, required, hint) = if review.has_credential {
            (
                "Replace saved app password (optional)",
                "",
                "Leave this blank to reuse your saved password. Replacing it disconnects other sessions for this mailbox.",
            )
        } else {
            (
                "Mailcow app password",
                " required",
                "Create an app password for IMAP in Mailcow. Include CalDAV for calendars and tasks. Keep your regular login password private.",
            )
        };
        let password = if options.prepared {
            "<p>App password verified for this review. Restart sign-in to use a different password.</p>".to_owned()
        } else {
            format!(
                r#"<div class="mail-choice"><label for="password">{label}</label>
<p id="password-help">{hint} Ponsonby encrypts the password during review and saves it when you allow access. The connected app never receives it.</p>
<input type="password" id="password" name="password" autocomplete="off" maxlength="1024" aria-describedby="password-help"{required}></div>"#
            )
        };
        let check = if options.can_check {
            let hint = if options.prepared {
                "Checking again replaces unsaved folder and calendar choices with eligible saved choices."
            } else if review
                .suggestions
                .as_ref()
                .is_some_and(|saved| saved.mail.is_some() || saved.calendar.is_some())
            {
                "Check folders and calendars to restore your saved choices. If you skip this step, this connection gets inbox access only."
            } else {
                "Check for private folders, drafts, calendars and tasks. Checking grants no access."
            };
            format!(
                r#"<p>{hint}</p>
<button type="submit" name="decision" value="checkAccess">Check folders and calendars</button>"#
            )
        } else {
            String::new()
        };
        let extra = options.extra;
        let inbox = if grants.can_list() || grants.can_open_body() {
            let allowed = rights(grants, false);
            let search = inbox_search(grants, options.search);
            let marking = checkbox(
                "inboxReadState",
                "Mark INBOX messages as read or unread",
                grants.can_list() && grants.can_change_read_state(),
                options.read_state,
                None,
            );
            let hint = if !marking.is_empty() || !search.is_empty() {
                "<p>Listing is required for search and read status changes. Body search also needs access to message text.</p>"
            } else {
                ""
            };
            format!(
                r#"<fieldset class="mail-choice"><legend>Choose access to INBOX</legend>
{listing}{body}<ul>{allowed}</ul>{search}{marking}{hint}</fieldset>"#
            )
        } else {
            String::new()
        };
        format!(
            r#"{password}{check}{inbox}{extra}
<button type="submit" name="decision" value="allow">Allow access</button>"#
        )
    };
    let document = format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Allow access · Ponsonby</title><style>{STYLE}</style></head><body>
<main><header>Ponsonby</header><h1>Allow access</h1>
<p>Connect <strong><bdi>{mailbox}</bdi></strong> to the app below.</p>
<dl><dt>Client ID</dt><dd><bdi>{client}</bdi></dd><dt>MCP server</dt><dd><bdi>{resource}</bdi></dd></dl>
<p>{duration} Choose what this connection can do with this mailbox. It cannot send email.</p>
<form method="post" action="/authorize">
<input type="hidden" name="state" value="{state}">
<input type="hidden" name="csrf" value="{csrf}">
{options}
<button type="submit" name="decision" value="deny" formnovalidate>Deny</button>
</form></main></body></html>"#
    );
    let hash = BASE64_STANDARD.encode(digest(&SHA256, STYLE.as_bytes()));
    Response::builder()
        .header(header::SET_COOKIE, set_cookie(state, &review.cookie, review.remaining))
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::REFERRER_POLICY, "strict-origin")
        .header(header::CONTENT_SECURITY_POLICY,format!("default-src 'none'; frame-ancestors 'none'; base-uri 'none'; style-src 'sha256-{hash}'"))
        .body(Full::from(document)).map_err(|_|Failure::Unavailable)
}

pub(super) fn account_error(reason: &'static str) -> Result<Reply, Failure> {
    let html = format!(
        r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Inbox access · Ponsonby</title><main><h1>Inbox not connected</h1><p>{reason}</p><p>Go back to review your choices, or start sign-in again from the app.</p></main></html>"#
    );
    Response::builder()
        .status(400)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
        )
        .body(Full::from(html))
        .map_err(|_| Failure::Unavailable)
}
