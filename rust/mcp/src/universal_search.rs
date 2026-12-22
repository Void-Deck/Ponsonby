// SPDX-License-Identifier: AGPL-3.0-only

//! Literal search for a single authenticated session. Each source can
//! return one page. A continuation resumes only the source that issued it.

mod calendar;
pub(crate) use calendar::event_content;
mod mail;
pub(crate) mod request;

use crate::{
    RequestBody,
    event_calendar::EventOccurrence,
    imap::SearchPage,
    inbox_grants::{InboxGrants, SearchField},
    inbox_reference::InboxScope,
    mail_page::PageCall,
    mail_read::MessageKey,
    protocol::Revision,
};
use request::{Arguments, Source};
use serde_json::{Value, json};
use std::num::NonZeroU32;

/// A trusted caller verifies ownership, ACL, namespace, retained draft
/// exclusions and continuity before supplying the exact IMAP wire path.
/// A folder key from a client is never evidence of any of those properties.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Folder<'a> {
    Inbox,
    Private {
        key: &'a str,
        path: &'a str,
        uid_validity: NonZeroU32,
        binding: &'a str,
    },
}

pub struct MailGrant<'a> {
    pub folder: Folder<'a>,
    pub permissions: InboxGrants,
}

/// Only present for a verified private calendar with detail consent.
/// Availability alone never provides a text-search oracle.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CalendarGrant<'a> {
    pub collection: &'a str,
    pub zone: &'a str,
    pub location: bool,
}

pub struct Grants<'a> {
    pub scope: InboxScope<'a>,
    /// Changes with the session, enrollment, approval and operator revision.
    pub revision: &'a str,
    pub mail: Vec<MailGrant<'a>>,
    pub calendar: Option<CalendarGrant<'a>>,
}

pub struct TextRequest<'a> {
    pub folder: Folder<'a>,
    pub query: &'a str,
    pub limit: usize,
    pub before: Option<MessageKey>,
}

#[derive(Clone, Copy)]
pub struct CalendarRequest<'a> {
    pub calendar: CalendarGrant<'a>,
    pub start_ms: i64,
    pub end_ms: i64,
}

/// The verified report supplies opaque event handles, never DAV paths,
/// ETags or UIDs. No write permission follows from a result.
pub struct Appointment {
    pub reference: String,
    pub revision: String,
    pub event: EventOccurrence,
}

/// The host checks live grants and exact provider identity. Use the native
/// text scan on a blocking worker. Supply only complete, verified appointment
/// reports. Hold the final authorization decision through synchronous enqueue.
pub trait SearchAccess {
    fn current(&self) -> Option<Grants<'_>>;
    fn messages(
        &self,
        request: TextRequest<'_>,
        grants: &InboxGrants,
        still_current: impl Fn() -> bool,
    ) -> Option<SearchPage>;
    fn appointments(
        &self,
        request: CalendarRequest<'_>,
        still_current: impl Fn() -> bool,
    ) -> impl Future<Output = Option<Vec<Appointment>>>;
    fn release(&self, enqueue: impl FnOnce(Option<Grants<'_>>));
}

pub(crate) fn searchable(grants: &InboxGrants) -> bool {
    grants.can_list()
        && [
            SearchField::From,
            SearchField::Subject,
            SearchField::Preview,
            SearchField::Body,
        ]
        .into_iter()
        .any(|field| grants.searches(field))
}

impl Grants<'_> {
    fn valid(&self) -> bool {
        self.scope.has_search_identity()
            && !self.revision.trim().is_empty()
            && mail::valid_folders(&self.mail)
            && self.calendar.is_none_or(|grant| {
                !grant.collection.trim().is_empty() && !grant.zone.trim().is_empty()
            })
    }

    fn has_mail(&self) -> bool {
        self.mail.iter().any(|grant| searchable(&grant.permissions))
    }

    fn same(&self, other: &Self) -> bool {
        self.scope == other.scope
            && self.revision == other.revision
            && self.calendar == other.calendar
            && self.mail.len() == other.mail.len()
            && self
                .mail
                .iter()
                .zip(&other.mail)
                .all(|(a, b)| a.folder == b.folder && a.permissions == b.permissions)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct InvalidRequest;

pub fn tool(grants: &Grants<'_>) -> Option<Value> {
    if !grants.valid() || !(grants.has_mail() || grants.calendar.is_some()) {
        return None;
    }
    let mut sources = vec!["all"];
    if grants.has_mail() {
        sources.push("mail");
    }
    if grants.calendar.is_some() {
        sources.push("calendar");
    }
    Some(json!({
        "name":"search",
        "description":concat!(
            "Find literal text across approved mail and appointments. ",
            "Mail searches one folder per page, starting with INBOX when approved. ",
            "Optional start and end limit only appointments to at most 93 days. ",
            "The default calendar window starts 31 days before today and ends 62 days after today in UTC. ",
            "Use each nextCursor separately with the same query and filters, even on an empty page. ",
            "Incomplete mail results may miss matches."
        ),
        "annotations":{"readOnlyHint":true,"destructiveHint":false,"openWorldHint":false},
        "inputSchema":{"type":"object","additionalProperties":false,"required":["query"],
            "properties":{
                "query":{"type":"string","minLength":1,"maxLength":256},
                "source":{"type":"string","enum":sources},
                "start":{"type":"string","format":"date-time","description":"Inclusive appointment start, with UTC offset. Supply both dates."},
                "end":{"type":"string","format":"date-time","description":"Exclusive appointment end, with UTC offset."},
                "limit":{"type":"integer","minimum":1,"maximum":25},
                "cursor":{"type":"string","description":"Opaque nextCursor returned by search."}
            }
        }
    }))
}

#[derive(serde::Serialize)]
struct Results {
    #[serde(skip_serializing_if = "Option::is_none")]
    mail: Option<mail::Page>,
    #[serde(skip_serializing_if = "Option::is_none")]
    calendar: Option<calendar::Page>,
}

async fn prepare(
    args: &Arguments<'_>,
    grants: &Grants<'_>,
    access: &impl SearchAccess,
    key: &[u8; 32],
) -> Option<Results> {
    let current = || access.current().is_some_and(|latest| grants.same(&latest));
    let mut result = Results {
        mail: None,
        calendar: None,
    };
    let mail = args.source != Source::Calendar && grants.has_mail();
    let calendar = args.source != Source::Mail && grants.calendar.is_some();
    if !grants.valid() || (!mail && !calendar) || !current() {
        return None;
    }
    if mail && let Some(plan) = mail::locate(grants, args, key) {
        result.mail = Some(plan.scan(grants, args, access, key, current)?);
        if args.cursor.is_some() {
            return Some(result);
        }
    }
    if calendar {
        current().then_some(())?;
        result.calendar = Some(calendar::page(grants, args, access, key, current).await?);
    }
    (result.mail.is_some() || result.calendar.is_some()).then_some(result)
}

/// `now_ms` is an injected UTC clock for the default appointment range.
/// Never hold the authorization lock across network I/O.
pub async fn handle_search(
    body: RequestBody,
    protocol: Option<&str>,
    access: &impl SearchAccess,
    key: &[u8; 32],
    now_ms: i64,
    send: impl FnOnce(Vec<u8>),
) -> Result<(), InvalidRequest> {
    Revision::subsequent(protocol).map_err(|_| InvalidRequest)?;
    let request: Value = serde_json::from_slice(&body.into_bytes()).map_err(|_| InvalidRequest)?;
    let call = PageCall::parse(&request, "search").ok_or(InvalidRequest)?;
    let Some(args) = Arguments::parse(call.params, now_ms) else {
        send(call.invalid_search());
        return Ok(());
    };
    let unavailable = call.search_unavailable();
    if args.cursor.is_some_and(|s| !matches!(s.len(), 48 | 96)) {
        send(unavailable);
        return Ok(());
    }
    let Some(grants) = access.current() else {
        send(unavailable);
        return Ok(());
    };
    let Some(response) = prepare(&args, &grants, access, key)
        .await
        .and_then(|results| call.success(&results))
    else {
        send(unavailable);
        return Ok(());
    };
    access.release(|latest| {
        send(if latest.is_some_and(|value| grants.same(&value)) {
            response
        } else {
            unavailable
        });
    });
    Ok(())
}
