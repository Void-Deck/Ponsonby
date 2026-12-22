// SPDX-License-Identifier: AGPL-3.0-only

//! Resolve timed boundaries independently and keep all-day spans in civil days.

use chrono::{Datelike, Days, NaiveDate, NaiveDateTime, NaiveTime, Timelike};
use ical::tree::line::IcalLine;
use jiff::{
    Timestamp,
    civil::DateTime,
    tz::{AmbiguousOffset, Offset, TimeZone, TimeZoneDatabase},
};

use crate::calendar_file::{
    Evidence, InvalidCalendar,
    properties::{datetime, datetime_fields, digits, value_type, value_without_zone},
};

pub(super) enum Clock {
    UtcOnly,
    Calendar(TimeZone),
}

enum TimeForm {
    Date,
    Floating,
    Utc,
    Zoned(TimeZone),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RecurrenceForm {
    Date,
    Floating,
    Instant,
}

pub(super) struct Boundary {
    pub local: NaiveDateTime,
    form: TimeForm,
}

enum TimeParameters {
    Date,
    DateTime(Option<TimeZone>),
}

enum Span {
    Days(Days),
    ElapsedMillis(i64),
}

pub(super) struct Timing {
    pub start: Boundary,
    pub start_ms: i64,
    pub end_ms: i64,
    span: Span,
}

impl Clock {
    pub(super) fn calendar(name: &str) -> Evidence<Self> {
        zone(name).map(Self::Calendar)
    }

    pub(super) fn timing(
        &self,
        start: &IcalLine<'_>,
        end: Option<&IcalLine<'_>>,
    ) -> Evidence<Timing> {
        let (value, parameters) = self.time_value(start)?;
        let start = parameters.parse(&value)?;
        let start_ms = start.instant(self)?;
        let (end_ms, span) = if let Some(line) = end {
            let (value, parameters) = self.time_value(line)?;
            let end = parameters.parse(&value)?;
            if start.recurrence_form() != end.recurrence_form() {
                return Err(InvalidCalendar);
            }
            let end_ms = end.instant(self)?;
            if end_ms <= start_ms {
                return Err(InvalidCalendar);
            }
            let span = if start.is_all_day() {
                let days = (end.local - start.local).num_days();
                Span::Days(Days::new(u64::try_from(days).map_err(|_| InvalidCalendar)?))
            } else {
                Span::ElapsedMillis(end_ms - start_ms)
            };
            (end_ms, span)
        } else if start.is_all_day() {
            let days = Days::new(1);
            let end_ms = start.end_date(start.local, days, self)?;
            if end_ms <= start_ms {
                return Err(InvalidCalendar);
            }
            (end_ms, Span::Days(days))
        } else {
            (start_ms, Span::ElapsedMillis(0))
        };
        Ok(Timing {
            start,
            start_ms,
            end_ms,
            span,
        })
    }

    pub(super) fn recurrence_dates(
        &self,
        line: &IcalLine<'_>,
        master: &Boundary,
        mut visit: impl FnMut(&Boundary, i64) -> Evidence<()>,
    ) -> Evidence<()> {
        let (value, parameters) = self.time_value(line)?;
        for raw in value.split(',') {
            let date = parameters.parse(raw)?;
            if date.recurrence_form() != master.recurrence_form() {
                return Err(InvalidCalendar);
            }
            visit(&date, date.instant(self)?)?;
        }
        Ok(())
    }

    fn time_value<'a>(
        &self,
        line: &'a IcalLine<'_>,
    ) -> Evidence<(std::borrow::Cow<'a, str>, TimeParameters)> {
        if line.params.iter().any(|param| {
            let name = param.name.get();
            !name.eq_ignore_ascii_case("VALUE") && !name.eq_ignore_ascii_case("TZID")
        }) {
            return Err(InvalidCalendar);
        }
        if value_type(line)?.is_some_and(|kind| kind.eq_ignore_ascii_case("DATE")) {
            value_without_zone(line, "DATE")?;
            return Ok((line.raw_value_str(), TimeParameters::Date));
        }

        let (value, name) = datetime_fields(line)?;
        if matches!(self, Self::UtcOnly) && name.is_some() {
            return Err(InvalidCalendar);
        }
        let named_zone = name.as_deref().map(zone).transpose()?;
        Ok((value, TimeParameters::DateTime(named_zone)))
    }
}

impl TimeParameters {
    fn parse(&self, value: &str) -> Evidence<Boundary> {
        if let Self::Date = self {
            return Ok(Boundary {
                local: parse_date(value)?,
                form: TimeForm::Date,
            });
        }
        let Self::DateTime(zone) = self else {
            return Err(InvalidCalendar);
        };
        let (local, utc) = datetime(value)?;
        if local.year() == 0 {
            return Err(InvalidCalendar);
        }
        let form = match (utc, zone) {
            (true, None) => TimeForm::Utc,
            (false, None) => TimeForm::Floating,
            (false, Some(zone)) => TimeForm::Zoned(zone.clone()),
            (true, Some(_)) => return Err(InvalidCalendar),
        };
        Ok(Boundary { local, form })
    }
}

pub(super) fn parse_date(value: &str) -> Evidence<NaiveDateTime> {
    if value.len() != 8 || !digits(value) || value.starts_with("0000") {
        return Err(InvalidCalendar);
    }
    NaiveDate::parse_from_str(value, "%Y%m%d")
        .map(|date| date.and_time(NaiveTime::MIN))
        .map_err(|_| InvalidCalendar)
}

impl Boundary {
    pub(super) fn is_all_day(&self) -> bool {
        matches!(self.form, TimeForm::Date)
    }

    pub(super) fn civil_horizon(&self, last_instant_ms: i64, clock: &Clock) -> i64 {
        match (&self.form, clock) {
            (TimeForm::Date | TimeForm::Floating, Clock::Calendar(zone))
            | (TimeForm::Zoned(zone), Clock::Calendar(_)) => civil_horizon(last_instant_ms, zone),
            (TimeForm::Utc, _) | (_, Clock::UtcOnly) => last_instant_ms,
        }
    }

    pub(super) fn recurrence_form(&self) -> RecurrenceForm {
        match self.form {
            TimeForm::Date => RecurrenceForm::Date,
            TimeForm::Floating => RecurrenceForm::Floating,
            TimeForm::Utc | TimeForm::Zoned(_) => RecurrenceForm::Instant,
        }
    }

    pub(super) fn comparison_ms(&self, local: NaiveDateTime, instant: i64) -> i64 {
        match self.recurrence_form() {
            RecurrenceForm::Date | RecurrenceForm::Floating => local.and_utc().timestamp_millis(),
            RecurrenceForm::Instant => instant,
        }
    }

    fn instant(&self, clock: &Clock) -> Evidence<i64> {
        self.local_instant(self.local, clock)?
            .ok_or(InvalidCalendar)
    }

    pub(super) fn generated_instant(
        &self,
        local: NaiveDateTime,
        clock: &Clock,
    ) -> Evidence<Option<i64>> {
        let instant = self.local_instant(local, clock)?;
        if self.is_all_day() && instant.is_none() {
            return Err(InvalidCalendar);
        }
        Ok(instant)
    }

    fn local_instant(&self, local: NaiveDateTime, clock: &Clock) -> Evidence<Option<i64>> {
        match (&self.form, clock) {
            (TimeForm::Utc, _) => Ok(Some(local.and_utc().timestamp_millis())),
            (TimeForm::Date | TimeForm::Floating, Clock::Calendar(zone))
            | (TimeForm::Zoned(zone), Clock::Calendar(_)) => resolve(local, zone),
            (_, Clock::UtcOnly) => Err(InvalidCalendar),
        }
    }

    fn end_date(&self, local: NaiveDateTime, days: Days, clock: &Clock) -> Evidence<i64> {
        let end = local.checked_add_days(days).ok_or(InvalidCalendar)?;
        self.local_instant(end, clock)?.ok_or(InvalidCalendar)
    }
}

impl Timing {
    pub(super) fn occurrence_end(
        &self,
        date: &Boundary,
        local: NaiveDateTime,
        start_ms: i64,
        clock: &Clock,
    ) -> Evidence<i64> {
        match self.span {
            Span::Days(days) => date.end_date(local, days, clock),
            Span::ElapsedMillis(ms) => start_ms.checked_add(ms).ok_or(InvalidCalendar),
        }
    }
}

fn zone(name: &str) -> Evidence<TimeZone> {
    if !(1..=255).contains(&name.len())
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_+./-".contains(&b))
    {
        return Err(InvalidCalendar);
    }
    let zone = TimeZoneDatabase::bundled()
        .get(name)
        .map_err(|_| InvalidCalendar)?;
    if zone.is_unknown() {
        return Err(InvalidCalendar);
    }
    Ok(zone)
}

fn civil_horizon(last_instant_ms: i64, zone: &TimeZone) -> i64 {
    let max_offset_ms = i64::from(Offset::MAX.seconds()) * 1000;
    // Jiff's timestamp bounds leave offset headroom at year 9999. Probe
    // equivalent far-future transition rules one Gregorian cycle earlier.
    let gregorian_cycle_ms = 146_097 * super::DAY_MS;
    let beyond_headroom = last_instant_ms >= Timestamp::MAX.as_millisecond();
    let shift = if beyond_headroom {
        gregorian_cycle_ms
    } else {
        0
    };
    let probe_ms = last_instant_ms - shift;
    let (Ok(end), Ok(anchor)) = (
        Timestamp::from_millisecond(probe_ms),
        Timestamp::from_millisecond(probe_ms.saturating_add(1)),
    ) else {
        return last_instant_ms.saturating_add(max_offset_ms);
    };

    // A backward transition can make an earlier instant's civil time
    // later than the cutoff's civil time. Only transitions near the cutoff
    // can do so, because every offset's magnitude is bounded.
    let earliest_ms = probe_ms - 2 * max_offset_ms;
    let mut horizon = probe_ms + i64::from(zone.to_offset(end).seconds()) * 1000;
    for transition in zone.preceding(anchor) {
        let before_ms = transition.timestamp().as_millisecond() - 1;
        if before_ms < earliest_ms {
            break;
        }
        let Ok(before) = Timestamp::from_millisecond(before_ms) else {
            return last_instant_ms.saturating_add(max_offset_ms);
        };
        horizon = horizon.max(before_ms + i64::from(zone.to_offset(before).seconds()) * 1000);
    }
    horizon + shift
}

fn resolve(local: NaiveDateTime, zone: &TimeZone) -> Evidence<Option<i64>> {
    // Only derived end dates can cross into year 10000. Beyond the final
    // TZif transition, fixed offsets and annual rules repeat every 400 years.
    let rule_year = match local.year() {
        year if year > 9999 => (9600 + (year - 9600) % 400) as i16,
        year if year >= 1 => year as i16,
        _ => return Err(InvalidCalendar),
    };
    let civil = DateTime::new(
        rule_year,
        local.month() as i8,
        local.day() as i8,
        local.hour() as i8,
        local.minute() as i8,
        local.second() as i8,
        0,
    )
    .map_err(|_| InvalidCalendar)?;
    // Resolve the offset directly, preserving the full range of local dates.
    match zone.to_ambiguous_timestamp(civil).offset() {
        AmbiguousOffset::Unambiguous { offset } => Ok(Some(
            local.and_utc().timestamp_millis() - i64::from(offset.seconds()) * 1000,
        )),
        AmbiguousOffset::Gap { .. } => Ok(None),
        AmbiguousOffset::Fold { .. } => Err(InvalidCalendar),
    }
}
