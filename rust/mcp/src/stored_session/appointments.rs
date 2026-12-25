// SPDX-License-Identifier: AGPL-3.0-only

//! The availability grant never authorizes a detail projection, even locally.

mod arguments;
mod changes;
mod handles;
mod mutation;
mod reminders;

use super::StoredSearch;
use crate::event_calendar::change::Editable;
use crate::{
    calendar_claim::CalendarOperation,
    calendar_file::{Component, read_component, unfold},
    event_calendar::{EventAccess, EventWindow, ReportBudget, availability},
    mail_page::PageCall,
    protocol::Revision,
    universal_search::{Appointment, CalendarRequest, SearchAccess},
};
pub(super) use arguments::tools;
use arguments::{BUSY, Read};
use chrono::{DateTime, SecondsFormat, Utc};
use handles::Handles;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use unicode_normalization::UnicodeNormalization;

const PAGE: usize = 25;

fn iso(ms: i64) -> Option<String> {
    Some(DateTime::<Utc>::from_timestamp_millis(ms)?.to_rfc3339_opts(SecondsFormat::Millis, true))
}

fn fold(s: &str) -> String {
    s.nfc().collect::<String>().to_lowercase()
}

fn project(item: Appointment, editable: bool) -> Option<Value> {
    let event = item.event;
    let details = event.details?;
    let mut value = json!({
        "reference":item.reference,"revision":item.revision,
        "title":details.title,"start":iso(event.start_ms)?,"end":iso(event.end_ms)?,
        "allDay":event.all_day,"editable":editable
    });
    if let Some(location) = details.location {
        value["location"] = Value::String(location);
    }
    Some(value)
}

impl StoredSearch<'_> {
    pub(crate) async fn read_calendar(
        &self,
        name: &str,
        protocol: Option<&str>,
        request: &Value,
        send: impl FnOnce(Vec<u8>, bool),
    ) -> Option<()> {
        Revision::subsequent(protocol).ok()?;
        let call = PageCall::parse(request, name)?;
        let Some(read) = Read::parse(name, call.params) else {
            send(call.invalid("Invalid calendar arguments."), false);
            return Some(());
        };
        let busy = name == BUSY;
        let denied = call.success(&json!({"status":if busy {"unknown"}else{"unavailable"}}))?;
        let result = match read {
            Read::Busy(window) => self.busy(window).await,
            Read::Page {
                start,
                end,
                query,
                cursor,
            } => self.list((start, end), query, cursor).await,
            Read::Open(reference) => self.open_event(reference).await,
        }
        .and_then(|result| call.success(&result));
        // Recheck both stores, time and the protected creation after all
        // network I/O and serialization. Only enqueue while holding the locks.
        self.with_access(|grants, availability, _| {
            let authorized = grants.is_some_and(|g| {
                if busy {
                    availability.available
                } else {
                    g.calendar.is_some()
                }
            });
            if let Some(bytes) = result.filter(|_| authorized) {
                send(bytes, true);
            } else {
                send(denied, false);
            }
        });
        Some(())
    }

    async fn busy(&self, window: EventWindow) -> Option<Value> {
        let source = self.calendar.as_ref()?;
        let current =
            || self.with_access(|grants, available, _| grants.is_some() && available.available);
        if !current() {
            return None;
        }
        let observation = source
            .wait_for_observation(CalendarOperation::Read, current)
            .await?;
        let mut budget = ReportBudget::default();
        let mut seen = BTreeSet::new();
        let mut events = Vec::new();
        source
            .account
            .event_report_observing(
                source.policy,
                source.collection,
                current,
                || observation.retire(),
                |_, _, text| {
                    let series =
                        budget.expand(text, EventAccess::Availability, source.zone, window)?;
                    if !seen.insert(series.uid) || series.occurrences.len() > 4096 - events.len() {
                        return None;
                    }
                    events.extend(series.occurrences);
                    Some(())
                },
            )
            .await
            .ok()?;
        let intervals = availability(window, &events)?
            .into_iter()
            .map(|(start, end)| Some(json!({"start":iso(start)?,"end":iso(end)?})))
            .collect::<Option<Vec<_>>>()?;
        Some(json!({"status":"known","busy":intervals}))
    }

    pub(super) async fn appointment_report(
        &self,
        request: CalendarRequest<'_>,
        mut editable: Option<&mut BTreeSet<String>>,
        still_current: impl Fn() -> bool,
    ) -> Option<Vec<Appointment>> {
        let source = self.calendar.as_ref()?;
        if self.current()?.calendar != Some(request.calendar) {
            return None;
        }
        let window = EventWindow::new(request.start_ms, request.end_ms)?;
        let mut budget = ReportBudget::default();
        let handles = Handles::for_session(self)?;
        let observation = source
            .wait_for_observation(CalendarOperation::Read, &still_current)
            .await?;
        request
            .read_series(
                &source.account,
                source.policy,
                still_current,
                || observation.retire(),
                |data, access, zone| budget.expand(data, access, zone, window),
                |name, etag, (content, data), uid, recurring, event| {
                    let pair = handles.identify(
                        (request.start_ms, request.end_ms),
                        name,
                        etag,
                        content,
                        uid,
                        recurring.then_some(event.start_ms),
                    )?;
                    if !recurring
                        && let Some(set) = editable.as_mut()
                        && Editable::parse(data).is_some()
                    {
                        set.insert(pair.0.clone());
                    }
                    Some(pair)
                },
            )
            .await
    }

    async fn list(
        &self,
        range: (i64, i64),
        query: Option<&str>,
        cursor: Option<&str>,
    ) -> Option<Value> {
        let calendar = self.current()?.calendar?;
        let request = CalendarRequest {
            calendar,
            start_ms: range.0,
            end_ms: range.1,
        };
        let mut writable = BTreeSet::new();
        let write = self.with_access(|grants, rights, _| grants.is_some() && rights.write);
        let mut items = self
            .appointment_report(request, write.then_some(&mut writable), || {
                self.current().and_then(|g| g.calendar) == Some(calendar)
            })
            .await?;
        let query = query.map(fold);
        if let Some(text) = query.as_ref() {
            items.retain(|entry| {
                entry.event.details.as_ref().is_some_and(|fields| {
                    fold(&fields.title).contains(text)
                        || fields
                            .location
                            .as_ref()
                            .is_some_and(|location| fold(location).contains(text))
                })
            });
        }
        items.sort_unstable_by(|a, b| {
            (a.event.start_ms, a.event.end_ms, &a.reference).cmp(&(
                b.event.start_ms,
                b.event.end_ms,
                &b.reference,
            ))
        });
        let key = Handles::for_session(self)?.page_key(range, &query, &items)?;
        let offset = match cursor {
            None => 0,
            Some(token) => (PAGE..items.len())
                .step_by(PAGE)
                .find(|&pos| Handles::cursor(&key, pos) == token)?,
        };
        let more = items.len() > offset + PAGE;
        let events = items
            .into_iter()
            .skip(offset)
            .take(PAGE)
            .map(|item| {
                let editable = writable.contains(&item.reference);
                project(item, editable)
            })
            .collect::<Option<Vec<_>>>()?;
        let mut page = json!({"status":"listed","events":events});
        if more {
            page["nextCursor"] = Value::String(Handles::cursor(&key, offset + PAGE));
        }
        Some(page)
    }

    async fn open_event(&self, reference: &str) -> Option<Value> {
        let handles = Handles::for_session(self)?;
        let handles::Opened { range, target, .. } = handles.open(reference)?;
        let window = EventWindow::new(range.0, range.1)?;
        let source = self.calendar.as_ref()?;
        let calendar = self.current()?.calendar?;
        let mut budget = ReportBudget::default();
        let mut found = None;
        let mut editable = false;
        let access = if calendar.location {
            EventAccess::DetailsWithLocation
        } else {
            EventAccess::Details
        };
        let current = || self.current().and_then(|g| g.calendar) == Some(calendar);
        let observation = source
            .wait_for_observation(CalendarOperation::Read, current)
            .await?;
        let write = self.with_access(|grants, rights, _| grants.is_some() && rights.write);
        source
            .account
            .event_report_observing(
                source.policy,
                source.collection,
                current,
                || observation.retire(),
                |name, etag, data| {
                    // A covered member must really be an event even when
                    // its recurrence rules are irrelevant to this open.
                    if handles.target(name)? != target {
                        let calendar = unfold(data)?;
                        return read_component(&calendar, Component::EventEnvelope, |_| Ok(()))
                            .ok();
                    }
                    let series =
                        budget.expand_for_read(data, access, calendar.zone, window, true)?;
                    let content = crate::universal_search::event_content(data);
                    for event in series.occurrences {
                        let (token, revision) = handles.identify(
                            range,
                            name,
                            etag,
                            content.as_ref(),
                            &series.uid,
                            series.recurring.then_some(event.start_ms),
                        )?;
                        if token == reference {
                            if found.is_some() {
                                return None;
                            }
                            editable =
                                write && !series.recurring && Editable::parse(data).is_some();
                            found = Some(Appointment {
                                reference: token,
                                revision,
                                event,
                            });
                        }
                    }
                    Some(())
                },
            )
            .await
            .ok()?;
        Some(json!({"status":"found","event":project(found?,editable)?}))
    }
}
