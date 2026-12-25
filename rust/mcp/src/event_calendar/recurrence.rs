// SPDX-License-Identifier: AGPL-3.0-only

//! Validate the supported rule grammar before bounded civil expansion.

use std::collections::BTreeSet;

use chrono::{Datelike, Days, Months, NaiveDate, NaiveDateTime};
use ical::{
    recur::{IcalRecurDateTime, IcalRecurFreq, IcalRecurRule, expand::IcalRecurExpand},
    tree::line::IcalLine,
};

use crate::calendar_file::{
    Evidence, InvalidCalendar,
    properties::{datetime, digits, value_without_zone},
};

use super::time::{Boundary, Clock, RecurrenceForm, Timing, parse_date};

const MAX_RULE_DAYS: u32 = 160_000;
const MAX_RULE_OCCURRENCES: u32 = 12_000;
const LAST_DATE: IcalRecurDateTime = IcalRecurDateTime {
    year: 9999,
    month: 12,
    day: 31,
    hour: 23,
    minute: 59,
    second: 59,
};

pub(super) struct Rule {
    civil: IcalRecurRule,
    until_ms: Option<i64>,
}

impl Rule {
    pub(super) fn parse(line: &IcalLine<'_>, start: &Boundary) -> Evidence<Self> {
        if line
            .params
            .iter()
            .any(|p| !p.name.get().eq_ignore_ascii_case("VALUE"))
        {
            return Err(InvalidCalendar);
        }
        value_without_zone(line, "RECUR")?;
        let raw = line.raw_value_str();
        if raw.len() > 4096 || !raw.is_ascii() || raw.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(InvalidCalendar);
        }

        // The library intentionally normalizes unknown parts, duplicate
        // keys, whitespace and missing list values. Those are invalid evidence.
        let raw = raw.to_ascii_uppercase();
        let mut names = BTreeSet::new();
        let mut until_ms = None;
        for part in raw.split(';') {
            let (name, value) = part.split_once('=').ok_or(InvalidCalendar)?;
            if value.is_empty() || value.contains('=') || !names.insert(name) {
                return Err(InvalidCalendar);
            }
            match name {
                "FREQ" | "WKST" => {}
                "UNTIL" => until_ms = Some(parse_until(value, start.recurrence_form())?),
                "INTERVAL" => validate_number(value, 7, 1, 3660)?,
                "COUNT" => validate_number(value, 7, 1, 1_000_000)?,
                "BYDAY" => {
                    if value.split(',').count() > 64 {
                        return Err(InvalidCalendar);
                    }
                    for item in value.split(',') {
                        if item.len() < 2 {
                            return Err(InvalidCalendar);
                        }
                        let (ordinal, _) = item.split_at(item.len() - 2);
                        if !ordinal.is_empty() {
                            validate_number(ordinal, 2, -53, 53)?;
                        }
                    }
                }
                "BYMONTHDAY" => validate_list(value, -31, 31)?,
                "BYMONTH" => validate_list(value, 1, 12)?,
                "BYSETPOS" => validate_list(value, -366, 366)?,
                _ => return Err(InvalidCalendar),
            }
        }

        let mut civil = IcalRecurRule::parse(&raw).map_err(|_| InvalidCalendar)?;
        match civil.freq {
            IcalRecurFreq::Daily | IcalRecurFreq::Weekly => {
                if civil.by_day.iter().any(|day| day.ordinal.is_some()) {
                    return Err(InvalidCalendar);
                }
            }
            IcalRecurFreq::Monthly | IcalRecurFreq::Yearly => {}
            IcalRecurFreq::Hourly | IcalRecurFreq::Minutely | IcalRecurFreq::Secondly => {
                return Err(InvalidCalendar);
            }
        }
        let selects_days = !civil.by_day.is_empty()
            || !civil.by_month_day.is_empty()
            || !civil.by_month.is_empty();
        if (civil.count.is_some() && until_ms.is_some())
            || (!civil.by_month_day.is_empty() && civil.freq == IcalRecurFreq::Weekly)
            || (!civil.by_set_pos.is_empty() && !selects_days)
        {
            return Err(InvalidCalendar);
        }
        civil.by_month_day.sort_unstable();
        civil.by_month_day.dedup();
        civil.by_month.sort_unstable();
        civil.by_month.dedup();
        civil.by_set_pos.sort_unstable();
        civil.by_set_pos.dedup();
        Ok(Self { civil, until_ms })
    }

    pub(super) fn expand(
        mut self,
        timing: &Timing,
        clock: &Clock,
        through_ms: i64,
        budget: &mut super::ReportBudget,
        mut visit: impl FnMut(NaiveDateTime, i64) -> Evidence<()>,
    ) -> Evidence<()> {
        let start = &timing.start;
        let first = start.comparison_ms(start.local, timing.start_ms);
        if self.until_ms.is_some_and(|until| until < first) {
            return Err(InvalidCalendar);
        }

        let latest_ms = through_ms.saturating_sub(1);
        let mut civil_end = start.civil_horizon(latest_ms, clock);
        if let Some(until) = self.until_ms {
            let civil_until = match start.recurrence_form() {
                RecurrenceForm::Instant => start.civil_horizon(until, clock),
                RecurrenceForm::Date | RecurrenceForm::Floating => until,
            };
            civil_end = civil_end.min(civil_until);
        }
        let seed = IcalRecurDateTime::from_seconds(start.local.and_utc().timestamp());
        let requested = IcalRecurDateTime::from_seconds(
            civil_end
                .min(LAST_DATE.seconds() * 1000)
                .max(seed.seconds() * 1000)
                .div_euclid(1000),
        );
        let periods = Periods::new(&self.civil, start.local.date())?;
        let prior_days = budget.candidate_days;
        let remaining = MAX_RULE_DAYS
            .checked_sub(prior_days)
            .ok_or(InvalidCalendar)?;
        let (budget_end, days) = periods.cover(requested, remaining)?;
        // A reminder report can withhold a failed member and continue. Charge
        // the bounded work before iteration so failed rules cannot reset it.
        budget.candidate_days = prior_days + days;
        // COUNT can finish before the requested horizon. Charge only the
        // periods actually traversed, including the entire final period.
        let mut finish_count = |last| {
            budget.candidate_days = prior_days + periods.cover(last, remaining)?.1;
            Ok(())
        };
        let count = self.civil.count.take();
        self.civil.until = Some(requested.min(budget_end));
        let mut candidates = IcalRecurExpand::new(self.civil, seed);
        if candidates.next() != Some(seed) {
            return Err(InvalidCalendar);
        }
        let mut valid = 1;
        if count == Some(valid) {
            return finish_count(seed);
        }
        for candidate in candidates {
            let local = chrono::DateTime::from_timestamp(candidate.seconds(), 0)
                .ok_or(InvalidCalendar)?
                .naive_utc();
            let Some(instant) = start.generated_instant(local, clock)? else {
                continue;
            };
            let past_window = instant > latest_ms;
            let past_until = self
                .until_ms
                .is_some_and(|until| start.comparison_ms(local, instant) > until);
            if past_window || past_until {
                continue;
            }
            valid += 1;
            if valid > MAX_RULE_OCCURRENCES {
                return Err(InvalidCalendar);
            }
            visit(local, instant)?;
            if count == Some(valid) {
                return finish_count(candidate);
            }
        }

        // The iterator stops at the last representable date as well as
        // the work limit. Only a completed COUNT or the original civil
        // horizon (including UNTIL) proves we covered the whole window.
        if civil_end.div_euclid(1000) <= budget_end.seconds() {
            Ok(())
        } else {
            Err(InvalidCalendar)
        }
    }
}

fn parse_until(value: &str, form: RecurrenceForm) -> Evidence<i64> {
    let time = match form {
        RecurrenceForm::Date => parse_date(value)?,
        RecurrenceForm::Floating | RecurrenceForm::Instant => {
            let (local, utc) = datetime(value)?;
            if local.year() == 0 || utc != (form == RecurrenceForm::Instant) {
                return Err(InvalidCalendar);
            }
            local
        }
    };
    Ok(time.and_utc().timestamp_millis())
}

fn validate_number(value: &str, max_digits: usize, min: i32, max: i32) -> Evidence<()> {
    let number = value.strip_prefix(['+', '-']).unwrap_or(value);
    if !(1..=max_digits).contains(&number.len()) || !digits(number) {
        return Err(InvalidCalendar);
    }
    let number: i32 = value.parse().map_err(|_| InvalidCalendar)?;
    if number == 0 || !(min..=max).contains(&number) {
        return Err(InvalidCalendar);
    }
    Ok(())
}

fn validate_list(value: &str, min: i32, max: i32) -> Evidence<()> {
    for item in value.split(',') {
        validate_number(item, 7, min, max)?;
    }
    Ok(())
}

enum Periods {
    Fixed {
        start: NaiveDate,
        days: u32,
        stride: u32,
    },
    Calendar {
        start: NaiveDate,
        months: u32,
        stride: u32,
    },
}

impl Periods {
    fn new(rule: &IcalRecurRule, date: NaiveDate) -> Evidence<Self> {
        let interval = rule.interval;
        Ok(match rule.freq {
            IcalRecurFreq::Daily => Self::Fixed {
                start: date,
                days: 1,
                stride: interval,
            },
            IcalRecurFreq::Weekly => {
                let weekday = date.weekday().num_days_from_sunday();
                let offset = (weekday + 7 - rule.week_start as u32) % 7;
                let start = date
                    .checked_sub_days(Days::new(u64::from(offset)))
                    .ok_or(InvalidCalendar)?;
                Self::Fixed {
                    start,
                    days: 7,
                    stride: 7 * interval,
                }
            }
            IcalRecurFreq::Monthly => Self::Calendar {
                start: date.with_day(1).ok_or(InvalidCalendar)?,
                months: 1,
                stride: interval,
            },
            IcalRecurFreq::Yearly => Self::Calendar {
                start: date.with_ordinal(1).ok_or(InvalidCalendar)?,
                months: 12,
                stride: 12 * interval,
            },
            IcalRecurFreq::Hourly | IcalRecurFreq::Minutely | IcalRecurFreq::Secondly => {
                return Err(InvalidCalendar);
            }
        })
    }

    // Charge complete selected periods. Stop the iterator before an
    // unbudgeted period: library exhaustion can look like end-of-series.
    fn cover(
        &self,
        through: IcalRecurDateTime,
        remaining: u32,
    ) -> Evidence<(IcalRecurDateTime, u32)> {
        let last = chrono::DateTime::from_timestamp(through.seconds(), 0)
            .ok_or(InvalidCalendar)?
            .date_naive();
        let mut used = 0;
        let excluded = match *self {
            Self::Fixed {
                start,
                days,
                stride,
            } => {
                let span = u32::try_from((last - start).num_days()).map_err(|_| InvalidCalendar)?;
                let required = 1 + span / stride;
                let allowed = required.min(remaining / days);
                used = allowed * days;
                if required > allowed {
                    Some(
                        start
                            .checked_add_days(Days::new(u64::from(allowed * stride)))
                            .ok_or(InvalidCalendar)?,
                    )
                } else {
                    None
                }
            }
            Self::Calendar {
                start,
                months,
                stride,
            } => {
                let mut period = start;
                while period <= last {
                    let end = period
                        .checked_add_months(Months::new(months))
                        .ok_or(InvalidCalendar)?;
                    let days =
                        u32::try_from((end - period).num_days()).map_err(|_| InvalidCalendar)?;
                    if used + days > remaining {
                        break;
                    }
                    used += days;
                    period = period
                        .checked_add_months(Months::new(stride))
                        .ok_or(InvalidCalendar)?;
                }
                (period <= last).then_some(period)
            }
        };
        if used == 0 {
            return Err(InvalidCalendar);
        }
        let end = match excluded {
            Some(date) => {
                let before = date.and_hms_opt(0, 0, 0).ok_or(InvalidCalendar)?;
                IcalRecurDateTime::from_seconds(before.and_utc().timestamp() - 1)
            }
            None => LAST_DATE,
        };
        Ok((end, used))
    }
}
