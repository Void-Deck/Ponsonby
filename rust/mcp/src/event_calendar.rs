// SPDX-License-Identifier: AGPL-3.0-only

//! Local grant projections for one appointment or a bounded recurrence set.

mod availability;
pub mod change;
mod recurrence;
mod time;

use std::collections::{BTreeMap, BTreeSet};

use chrono::NaiveDateTime;
use ical::tree::line::IcalLine;
use serde::{Deserialize, Serialize};

use crate::calendar_file::{
    Component, Evidence, InvalidCalendar,
    properties::{release_whitespace, text},
    read_component, unfold,
};

pub use availability::{EventWindow, availability};

const DAY_MS: i64 = 86_400_000;
pub(crate) const MAX_OCCURRENCES: usize = 4096;

/// The caller selects one authorized projection for this operation.
#[derive(Clone, Copy)]
pub enum EventAccess {
    Availability,
    Details,
    DetailsWithLocation,
}

/// The UTC-only entry point never returns an all-day event.
pub struct UtcEvent {
    pub start_ms: i64,
    pub end_ms: i64,
    pub busy: bool,
    pub details: Option<EventDetails>,
}

pub struct EventOccurrence {
    pub all_day: bool,
    pub start_ms: i64,
    pub end_ms: i64,
    pub busy: bool,
    pub details: Option<EventDetails>,
}

pub struct EventDetails {
    pub title: String,
    pub location: Option<String>,
}

/// Fields visible when reopening an appointment, in notification order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AppointmentField {
    Title,
    Start,
    End,
    AllDay,
    Location,
}

impl AppointmentField {
    pub(crate) const ALL: [Self; 5] = [
        Self::Title,
        Self::Start,
        Self::End,
        Self::AllDay,
        Self::Location,
    ];
}

/// A nonempty, ordered set of changed appointment field names.
#[derive(Serialize, Deserialize)]
#[serde(try_from = "Vec<AppointmentField>")]
pub struct ChangedAppointmentFields(Vec<AppointmentField>);

impl TryFrom<Vec<AppointmentField>> for ChangedAppointmentFields {
    type Error = &'static str;

    fn try_from(fields: Vec<AppointmentField>) -> Result<Self, Self::Error> {
        if fields.is_empty() || fields.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err("Expected distinct appointment fields in notification order");
        }
        Ok(Self(fields))
    }
}

/// Return the internal UID and its occurrence. A cancellation has no
/// occurrence. An outer None invalidates the entire report, even for a
/// busy-only request. Never pass the UID or individual busy events to MCP.
pub fn parse_utc_event(text: &str, access: EventAccess) -> Option<(String, Option<UtcEvent>)> {
    let (uid, event) = parse(text, access, time::Clock::UtcOnly)?;
    let timed = event.map(|event| UtcEvent {
        start_ms: event.start_ms,
        end_ms: event.end_ms,
        busy: event.busy,
        details: event.details,
    });
    Some((uid, timed))
}

/// Resolve calendar dates and floating times using the caller's verified
/// calendar zone. No machine-local zone or embedded rules are consulted.
pub fn parse_event(
    text: &str,
    access: EventAccess,
    calendar_zone: &str,
) -> Option<(String, Option<EventOccurrence>)> {
    parse(text, access, time::Clock::calendar(calendar_zone).ok()?)
}

/// Return the internal UID and every complete occurrence overlapping the
/// window. A valid cancellation returns an empty set. Invalid or unsupported
/// evidence withholds the entire set, including for busy-only requests.
pub fn parse_occurrences(
    text: &str,
    access: EventAccess,
    calendar_zone: &str,
    window: EventWindow,
) -> Option<(String, Vec<EventOccurrence>)> {
    let result = ReportBudget::default().expand(text, access, calendar_zone, window)?;
    Some((result.uid, result.occurrences))
}

pub(crate) fn valid_zone(name: &str) -> bool {
    time::Clock::calendar(name).is_ok()
}

pub(crate) struct ExpandedEvent {
    pub uid: String,
    pub recurring: bool,
    pub occurrences: Vec<EventOccurrence>,
}

/// Each DAV report shares a single budget, including sparse rules with no matches.
#[derive(Default)]
pub(crate) struct ReportBudget {
    candidate_days: u32,
}

impl ReportBudget {
    pub(crate) fn expand(
        &mut self,
        text: &str,
        access: EventAccess,
        calendar_zone: &str,
        window: EventWindow,
    ) -> Option<ExpandedEvent> {
        self.expand_for_read(text, access, calendar_zone, window, false)
    }

    /// Reopening a one-off follows the same native UID across a move. Never
    /// widen the recurrence expansion window, even during an exact lookup.
    pub(crate) fn expand_for_read(
        &mut self,
        text: &str,
        access: EventAccess,
        calendar_zone: &str,
        window: EventWindow,
        reopen: bool,
    ) -> Option<ExpandedEvent> {
        let clock = time::Clock::calendar(calendar_zone).ok()?;
        let calendar = unfold(text)?;
        let fields = event_properties(&calendar, Component::EventSeries).ok()?;
        let appointment = fields.project(access, &clock).ok()?;
        let recurring =
            fields.rule.is_some() || !fields.additions.is_empty() || !fields.exclusions.is_empty();
        let window = if reopen && !recurring {
            let start = appointment.timing.start_ms;
            EventWindow::new(start, start.checked_add(1)?)?
        } else {
            window
        };
        let bounds = fields
            .occurrence_bounds(&appointment, &clock, window, self)
            .ok()?;
        let occurrences = bounds
            .into_iter()
            .map(|(start_ms, end_ms)| appointment.occurrence(start_ms, end_ms))
            .collect();
        Some(ExpandedEvent {
            uid: appointment.uid,
            recurring,
            occurrences,
        })
    }
}

fn parse(
    text: &str,
    access: EventAccess,
    clock: time::Clock,
) -> Option<(String, Option<EventOccurrence>)> {
    let calendar = unfold(text)?;
    let fields = event_properties(&calendar, Component::Event).ok()?;
    let appointment = fields.project(access, &clock).ok()?;
    let event = (!appointment.is_cancelled)
        .then(|| appointment.occurrence(appointment.timing.start_ms, appointment.timing.end_ms));
    Some((appointment.uid, event))
}

fn event_properties(calendar: &str, component: Component) -> Evidence<EventProperties<'_>> {
    validate_event_lines(calendar)?;
    let mut event = EventProperties::default();
    read_component(calendar, component, |line| event.insert(line))?;
    Ok(event)
}

fn validate_event_lines(calendar: &str) -> Evidence<()> {
    // Unfolding preserves interior and extra trailing lines. A bare CR
    // remains a control here, while both DAV LF and CRLF have become LF.
    for (index, line) in calendar.split('\n').enumerate() {
        if index >= 4096
            || line.is_empty()
            || line.bytes().any(|b| b.is_ascii_control() && b != b'\t')
        {
            return Err(InvalidCalendar);
        }
    }
    Ok(())
}

fn event_uid<'a>(line: &'a IcalLine<'_>) -> Evidence<std::borrow::Cow<'a, str>> {
    let uid = text(line)?;
    if uid.trim_matches(release_whitespace).is_empty()
        || uid.encode_utf16().count() > 1024
        || uid.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(InvalidCalendar);
    }
    Ok(uid)
}

/// A series that cannot be expanded can be withheld independently only if
/// each VEVENT in this resource identifies the same UID.
#[cfg(unix)]
pub(crate) fn unexpanded_event_uid(data: &str) -> Option<String> {
    use crate::calendar_file::{ComponentItem, validate_event_parameters, visit_components};

    let calendar = unfold(data)?;
    validate_event_lines(&calendar).ok()?;
    let mut resource_uid = None;
    let mut component_uid = None;
    visit_components(&calendar, Component::EventEnvelope, |item| match item {
        ComponentItem::Property(line) if line.name.get().eq_ignore_ascii_case("UID") => {
            if component_uid.is_some() {
                return Err(InvalidCalendar);
            }
            validate_event_parameters(&line)?;
            component_uid = Some(event_uid(&line)?.into_owned());
            Ok(())
        }
        ComponentItem::Property(_) => Ok(()),
        ComponentItem::End => {
            let uid = component_uid.take().ok_or(InvalidCalendar)?;
            match &resource_uid {
                Some(previous) if previous != &uid => return Err(InvalidCalendar),
                Some(_) => {}
                None => resource_uid = Some(uid),
            }
            Ok(())
        }
    })
    .ok()?;
    resource_uid
}

struct Appointment {
    uid: String,
    timing: time::Timing,
    details: Option<EventDetails>,
    is_opaque: bool,
    is_cancelled: bool,
}

impl Appointment {
    fn occurrence(&self, start_ms: i64, end_ms: i64) -> EventOccurrence {
        EventOccurrence {
            all_day: self.timing.start.is_all_day(),
            start_ms,
            end_ms,
            busy: self.is_opaque && end_ms > start_ms,
            details: self.details.as_ref().map(|details| EventDetails {
                title: details.title.clone(),
                location: details.location.clone(),
            }),
        }
    }
}

#[derive(Default)]
struct EventProperties<'a> {
    uid: Option<IcalLine<'a>>,
    start: Option<IcalLine<'a>>,
    end: Option<IcalLine<'a>>,
    summary: Option<IcalLine<'a>>,
    location: Option<IcalLine<'a>>,
    status: Option<IcalLine<'a>>,
    transparency: Option<IcalLine<'a>>,
    rule: Option<IcalLine<'a>>,
    additions: Vec<IcalLine<'a>>,
    exclusions: Vec<IcalLine<'a>>,
}

impl<'a> EventProperties<'a> {
    fn insert(&mut self, line: IcalLine<'a>) -> Evidence<()> {
        let slot = match line.name.get().to_ascii_uppercase().as_str() {
            "UID" => &mut self.uid,
            "DTSTART" => &mut self.start,
            "DTEND" => &mut self.end,
            "SUMMARY" => &mut self.summary,
            "LOCATION" => &mut self.location,
            "STATUS" => &mut self.status,
            "TRANSP" => &mut self.transparency,
            "RRULE" => &mut self.rule,
            "RDATE" => {
                self.additions.push(line);
                return Ok(());
            }
            "EXDATE" => {
                self.exclusions.push(line);
                return Ok(());
            }
            _ => return Ok(()),
        };
        if slot.is_some() {
            return Err(InvalidCalendar);
        }
        *slot = Some(line);
        Ok(())
    }

    fn project(&self, access: EventAccess, clock: &time::Clock) -> Evidence<Appointment> {
        let uid = event_uid(self.uid.as_ref().ok_or(InvalidCalendar)?)?;

        let timing = clock.timing(
            self.start.as_ref().ok_or(InvalidCalendar)?,
            self.end.as_ref(),
        )?;
        let summary = self
            .summary
            .as_ref()
            .map(text)
            .transpose()?
            .unwrap_or_default();
        let location = self.location.as_ref().map(text).transpose()?;
        let transparency = self.transparency.as_ref().map(text).transpose()?;
        let is_opaque = match transparency
            .as_deref()
            .map(str::to_ascii_uppercase)
            .as_deref()
        {
            None | Some("OPAQUE") => true,
            Some("TRANSPARENT") => false,
            Some(_) => return Err(InvalidCalendar),
        };
        let status = self.status.as_ref().map(text).transpose()?;
        let is_cancelled = match status.as_deref().map(str::to_ascii_uppercase).as_deref() {
            None | Some("CONFIRMED" | "TENTATIVE") => false,
            Some("CANCELLED") => true,
            Some(_) => return Err(InvalidCalendar),
        };

        let details = match (access, is_cancelled) {
            (EventAccess::Availability, _) | (_, true) => None,
            (EventAccess::Details, false) => Some(EventDetails {
                title: summary.into_owned(),
                location: None,
            }),
            (EventAccess::DetailsWithLocation, false) => Some(EventDetails {
                title: summary.into_owned(),
                location: location.map(|place| place.into_owned()),
            }),
        };
        Ok(Appointment {
            uid: uid.into_owned(),
            timing,
            details,
            is_opaque,
            is_cancelled,
        })
    }

    fn occurrence_bounds(
        &self,
        appointment: &Appointment,
        clock: &time::Clock,
        window: EventWindow,
        budget: &mut ReportBudget,
    ) -> Evidence<BTreeMap<i64, i64>> {
        let timing = &appointment.timing;
        let master = &timing.start;
        let mut exclusions = BTreeSet::new();
        for line in &self.exclusions {
            clock.recurrence_dates(line, master, |_, instant| {
                exclusions.insert(instant);
                Ok(())
            })?;
        }

        let mut bounds = BTreeMap::new();
        let mut include = |date: &time::Boundary, local: NaiveDateTime, start_ms: i64| {
            if appointment.is_cancelled
                || exclusions.contains(&start_ms)
                || bounds.contains_key(&start_ms)
            {
                return Ok(());
            }
            let end_ms = timing.occurrence_end(date, local, start_ms, clock)?;
            if end_ms < start_ms {
                return Err(InvalidCalendar);
            }
            if window.overlaps(start_ms, end_ms) {
                if bounds.len() >= MAX_OCCURRENCES {
                    return Err(InvalidCalendar);
                }
                bounds.insert(start_ms, end_ms);
            }
            Ok(())
        };

        include(master, master.local, timing.start_ms)?;
        if let Some(line) = &self.rule {
            recurrence::Rule::parse(line, master)?.expand(
                timing,
                clock,
                window.end_ms,
                budget,
                |local, instant| include(master, local, instant),
            )?;
        }
        for line in &self.additions {
            clock.recurrence_dates(line, master, |date, instant| {
                include(date, date.local, instant)
            })?;
        }
        Ok(bounds)
    }
}
