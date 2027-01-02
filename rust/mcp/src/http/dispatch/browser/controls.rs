// SPDX-License-Identifier: AGPL-3.0-only

//! Mailbox holder controls have no route to an OAuth code or token.

use super::{
    Endpoint,
    Failure::{self, Invalid, Unavailable},
    Registration, Reply, collect, cookies, one, owner_passkeys,
    page::{self, text},
    reply_open,
};
use crate::{
    authorization::{
        browser::{is_canonical_32_byte_base64url, login::named_cookie},
        form_fields,
    },
    http::{dispatch::events::RegistrationCounts, passkey_enrollment::PASSKEY_PATH},
    session_ledger::{
        SearchChoice,
        accounts::management::{Access, Action, Card, Controls, Outcome, Overview},
        pending::BrowserProof,
    },
};
use chrono::DateTime;
use hyper::{HeaderMap, body::Incoming, header};
use tokio::sync::mpsc::Sender;

const COOKIE: &str = "__Host-ponsonby-controls";
const URL: &str = "/authorize?view=connections";

pub(super) fn control_cookie(controls: Option<&Controls>) -> String {
    let (value, age) = controls.map_or(("", 0), |c| (c.cookie.as_str(), c.remaining));
    format!("{COOKIE}={value}; Path=/; Max-Age={age}; HttpOnly; Secure; SameSite=Strict")
}

impl Endpoint {
    pub(super) fn connection_controls(
        &self,
        reg: &Registration,
        headers: &HeaderMap,
        body: Incoming,
        send: &Sender<Reply>,
    ) -> Result<Reply, Failure> {
        if one(headers, header::ORIGIN)? != self.config.issuer {
            return Err(Invalid);
        }
        let cookies = cookies(headers)?;
        if self.owner_passkeys.is_some() {
            owner_passkeys::check_host(headers, &self.config.issuer)?;
        }
        let bytes = collect(body)?.into_bytes();
        let mut fields = form_fields(one(headers, header::CONTENT_TYPE)?, &bytes).ok_or(Invalid)?;
        let action = fields.remove("action");
        let check = fields.remove("check").ok_or(Invalid)?;
        if action.as_deref() == Some("close-passkeys") && fields.is_empty() {
            let passkeys = self.owner_passkeys.as_ref().ok_or(Invalid)?;
            let _writer = self.issuer_writer.lock().map_err(|_| Unavailable)?;
            if !reply_open(send) {
                return Err(Unavailable);
            }
            passkeys.sign_out(&cookies, &check, (self.now)().ok_or(Unavailable)?)?;
            return signed_out(true);
        }

        let token = named_cookie(COOKIE, &cookies).ok_or(Invalid)?;
        let view = fields.remove("view").ok_or(Invalid)?;
        let proof = BrowserProof {
            state: &view,
            token,
        };
        if !is_canonical_32_byte_base64url(&view) || !proof.accepts_csrf(&check) {
            return Err(Invalid);
        }
        let choice = fields.remove("choice");
        let action = match (action.as_deref(), choice.as_deref()) {
            (Some("review"), Some(key))
                if key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()) =>
            {
                Action::Review(key)
            }
            (Some("disconnect"), None) => Action::Disconnect,
            (Some("close"), None) => Action::Close,
            _ => return Err(Invalid),
        };
        if !fields.is_empty() {
            return Err(Invalid);
        }
        let outcome = {
            let _writer = self.issuer_writer.lock().map_err(|_| Unavailable)?;
            if !reply_open(send) {
                return Err(Unavailable);
            }
            let outcome = self.with_consent_connection(reg, |connection| {
                connection.manage_connection(&proof, action)
            })?;
            if matches!(outcome, Outcome::Closed | Outcome::Disconnected)
                && let Some(passkeys) = &self.owner_passkeys
            {
                passkeys.discard(&cookies)?;
            }
            outcome
        };
        match outcome {
            Outcome::Stale => {
                let mut response = document(
                    "Check this connection again",
                    "Sign in again to check current access.",
                    None,
                    409,
                )?;
                // A stale tab must not clear a newer view in this browser.
                response.headers_mut().remove(header::SET_COOKIE);
                Ok(response)
            }
            Outcome::Closed => signed_out(self.owner_passkeys.is_some()),
            Outcome::Disconnected => {
                let mut reply = document(
                    "Connection disconnected",
                    "This session can no longer access your mailbox, renew or send new notifications. An alert already on its way may still arrive. Other connections are unchanged.",
                    None,
                    200,
                )?;
                if self.owner_passkeys.is_some() {
                    owner_passkeys::clear_cookie(&mut reply)?;
                }
                Ok(reply)
            }
            Outcome::Confirm {
                mailbox,
                card,
                controls,
            } => {
                let notice = self.delivery_notice();
                let registrations = self.registration_counts(std::slice::from_ref(&card));
                let events =
                    notifications(&card, registrations.as_ref().and_then(|rows| rows.first()));
                let body = format!(
                    r#"<p>For <strong><bdi>{}</bdi></strong></p>
{}{notice}{events}
<p>This stops access, renewal and notifications for this connection only. An alert already on its way may still arrive. You can reconnect from your assistant.</p>
<form method="post" action="{URL}">{}
<button name="action" value="close">Cancel and sign out</button>
<button name="action" value="disconnect">Confirm disconnect</button></form>"#,
                    text(&mailbox),
                    summary(&card, "Selected connection"),
                    hidden(&controls)
                );
                document("Disconnect this connection?", &body, Some(&controls), 200)
            }
        }
    }

    fn delivery_notice(&self) -> &'static str {
        if self.notifications_enabled() {
            ""
        } else {
            "<p>Notification delivery is currently unavailable.</p>"
        }
    }

    pub(super) fn show_connections(
        &self,
        mailbox: &str,
        overview: Overview,
        clear_login: &str,
        passkeys: Option<&owner_passkeys::Controls>,
    ) -> Result<Reply, Failure> {
        let Overview { cards, controls } = overview;
        let mut body = format!(
            r#"<p>Assistant sessions for <strong><bdi>{}</bdi></strong> when you signed in.</p>
<dl class="session-counts">
<div><dt>Unexpired sessions</dt><dd>{}</dd></div>
<div><dt>With renewal</dt><dd>{}</dd></div>
</dl>"#,
            text(mailbox),
            cards.len(),
            cards.iter().filter(|c| c.renewable).count()
        );
        if let Some(controls) = &controls {
            let fields = hidden(controls);
            body.push_str(&format!(r#"<form method="post" action="{URL}">{fields}<button name="action" value="close">Sign out of Ponsonby</button></form>
<p>One app can have several sessions. Compare permissions and expiry times before disconnecting. To change permissions, reconnect from your assistant.</p>
<p>Alerts need both permission and a subscription. A delivery acknowledgment means the app accepted an alert. It cannot confirm that you saw it.</p>"#));
            let counts = self.registration_counts(&cards);
            body.push_str(self.delivery_notice());
            for (index, card) in cards.iter().enumerate() {
                let events = notifications(card, counts.as_ref().map(|rows| &rows[index]));
                body.push_str(&format!(r#"<article>{}{events}
<form method="post" action="{URL}">{fields}<input type="hidden" name="choice" value="{}">
<button name="action" value="review">Review disconnect for connection {}</button></form></article>"#,
                    summary(card, &format!("Connection {}", card.number)), card.choice, card.number));
            }
            body.push_str("<p>These controls expire within five minutes. On a shared device, also sign out of Mailcow.</p>");
        } else {
            body.push_str("<p>There are no unexpired sessions for this mailbox. To connect, start from your assistant.</p>");
        }
        if let Some(passkeys) = passkeys {
            body.push_str(&format!(
                r#"<p><a href="{PASSKEY_PATH}">Manage mailbox passkey</a></p>"#
            ));
            if controls.is_none() {
                let check = &passkeys.sign_out_check;
                body.push_str(&format!(
                    r#"<form method="post" action="{URL}">
<input type="hidden" name="check" value="{check}">
<button name="action" value="close-passkeys">Sign out of Ponsonby</button></form>
<p>These controls expire within five minutes. On a shared device, also sign out of Mailcow.</p>"#
                ));
            }
        }
        body.push_str(
            r#"<p><a href="/authorize?view=passkey-test" target="_blank" rel="noopener noreferrer">Try a fictional passkey approval in a new tab</a></p>"#,
        );
        let mut response = browser_page(shell("Your connections", &body), clear_login, 200)?;
        if controls.is_some() {
            response.headers_mut().append(
                header::SET_COOKIE,
                control_cookie(controls.as_ref())
                    .parse()
                    .map_err(|_| Unavailable)?,
            );
        }
        if let Some(passkeys) = passkeys {
            owner_passkeys::append_cookie(&mut response, &passkeys.cookie)?;
        }
        Ok(response)
    }
}

fn signed_out(had_passkey_controls: bool) -> Result<Reply, Failure> {
    let mut reply = document(
        "Signed out of Ponsonby",
        "Your assistant connections are unchanged. On a shared device, also sign out of Mailcow.",
        None,
        200,
    )?;
    if had_passkey_controls {
        owner_passkeys::clear_cookie(&mut reply)?;
    }
    Ok(reply)
}

fn hidden(controls: &Controls) -> String {
    format!(
        r#"<input type="hidden" name="view" value="{}"><input type="hidden" name="check" value="{}">"#,
        controls.view, controls.check
    )
}

fn shell(title: &str, body: &str) -> String {
    let style = super::page::STYLE;
    format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} · Ponsonby</title><style>{style}</style></head><body class="connections">
<main>
<header>
<div class="wordmark">
<svg viewBox="0 0 44 36" aria-hidden="true" fill="none">
<rect x="2" y="4" width="40" height="28" rx="4" fill="currentColor"/>
<path d="M3 6l19 15L41 6M3 30l13-13m12 0 13 13" stroke="var(--forest)" stroke-width="2.3"/>
</svg>
Ponsonby
</div>
<h1>{title}</h1>
</header>
{body}</main></body></html>"#
    )
}

fn document(
    title: &str,
    body: &str,
    controls: Option<&Controls>,
    status: u16,
) -> Result<Reply, Failure> {
    let next = if controls.is_some() {
        String::new()
    } else {
        format!(r#"<p><a href="{URL}">Check connections with Mailcow</a></p>"#)
    };
    browser_page(
        shell(title, &format!("{body}{next}")),
        &control_cookie(controls),
        status,
    )
}

fn summary(card: &Card, heading: &str) -> String {
    let expiry = DateTime::from_timestamp(card.expires, 0)
        .map(|t| t.format("%d %b %Y, %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| "Unknown".into());
    let renewal = match (card.renewable, card.access.is_some(), card.rolling) {
        (false, _, _) => "Off",
        (true, false, _) => "Reconnect to renew",
        (true, true, true) => "On, up to 30 days after the last tool call",
        (true, true, false) => "On, until the fixed expiry",
    };
    let permissions = match &card.access {
        Some(access) => permissions(access),
        None => "Previous approval. Reconnect to review current permissions.".to_owned(),
    };
    format!(
        "<h2>{heading}</h2><dl><dt>Renewal</dt><dd>{renewal}</dd><dt>Current expiry</dt><dd>{expiry}</dd><dt>Saved permissions</dt><dd>{permissions}</dd></dl>"
    )
}

fn permissions(access: &Access) -> String {
    let calendar = access.calendar;
    let (read, write) = access.drafts.unwrap_or_default();
    let mut rights: Vec<_> = [
        (
            true,
            if access.list {
                "List inbox messages"
            } else {
                "List inbox messages off"
            },
        ),
        (
            access.list,
            if access.previews {
                "Include short previews"
            } else {
                "Short previews off"
            },
        ),
        (
            true,
            if access.body {
                "Open messages"
            } else {
                "Open messages off"
            },
        ),
        (access.read_state, "Mark messages read or unread"),
        (access.search == SearchChoice::Fields, "Search inbox fields"),
        (
            access.search == SearchChoice::Full,
            "Search inbox fields and text",
        ),
        (read, "Open drafts"),
        (write, "Save drafts"),
        (
            access.send_requests,
            if access.approved_submission {
                "Allow send requests"
            } else {
                "Allow send requests (sending unavailable)"
            },
        ),
        (access.approved_submission, "Allow approved sends"),
        (access.save_sent_copy, "Save a copy in Sent"),
        (calendar.availability, "Check availability"),
        (calendar.details, "Read appointments"),
        (calendar.location, "Read locations"),
        (calendar.write, "Save appointments"),
        (calendar.delete, "Permanently delete appointments"),
        (calendar.task_read, "Read tasks"),
        (calendar.task_categories, "Use task categories"),
        (calendar.task_write, "Save tasks"),
        (calendar.task_delete, "Permanently delete tasks"),
    ]
    .into_iter()
    .filter_map(|(allowed, label)| allowed.then_some(label.to_owned()))
    .collect();
    let folders = &access.other_folders;
    if folders.list > 0 {
        rights.push(format!(
            "Additional mail folders (list in {}, open in {}, search in {}, full text in {})",
            folders.list, folders.open, folders.search, folders.full_text
        ));
    }
    rights.join(" · ")
}

fn notifications(card: &Card, counts: Option<&[RegistrationCounts; 4]>) -> String {
    let mut list = String::from("<h3>Notifications</h3><ul>");
    for (i, (label, allowed)) in [
        ("New mail", card.alerts.inbox()),
        ("Task changes", card.alerts.tasks()),
        ("Appointment changes", card.alerts.appointment_changes()),
        ("Appointment reminders", card.alerts.reminders()),
    ]
    .into_iter()
    .enumerate()
    {
        let detail = if card.access.is_none() {
            "Approval needs review".to_owned()
        } else if !allowed {
            "Permission off · No subscription can deliver".to_owned()
        } else if let Some(counts) = counts {
            let n = counts[i];
            if n.unverified {
                "Allowed · Subscription status unavailable".to_owned()
            } else if n.total == 0 {
                "Allowed · No subscription".to_owned()
            } else {
                let delivery = if n.acknowledged == 0 {
                    "Delivery unverified".to_owned()
                } else {
                    format!("{} acknowledged", n.acknowledged)
                };
                let mut detail = format!(
                    "Allowed · {} registered · {} ready · {delivery}",
                    n.total, n.ready
                );
                if n.retrying > 0 {
                    detail.push_str(&format!(" · {} retrying", n.retrying));
                }
                detail
            }
        } else {
            "Allowed · Subscription status unavailable".to_owned()
        };
        list.push_str(&format!("<li><strong>{label}</strong><br>{detail}</li>"));
    }
    list.push_str("</ul>");
    list
}

fn browser_page(document: String, cookie: &str, status: u16) -> Result<Reply, Failure> {
    let mut reply = page::browser_page(document, cookie, status)?;
    let policy = reply
        .headers_mut()
        .get_mut(header::CONTENT_SECURITY_POLICY)
        .ok_or(Unavailable)?;
    let current = policy.to_str().map_err(|_| Unavailable)?;
    *policy = format!("{current}; form-action 'self'")
        .parse()
        .map_err(|_| Unavailable)?;
    Ok(reply)
}
