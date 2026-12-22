// SPDX-License-Identifier: AGPL-3.0-only

//! Validate and project the direct fields of a managed task.

use std::{borrow::Cow, collections::BTreeSet};

use chrono::NaiveDate;
use ical::tree::{line::IcalLine, param::tzid::TZID};
use unicode_normalization::UnicodeNormalization;

use super::{CategoryAccess, TaskFields, TaskStatus};
use crate::calendar_file::{
    Evidence, InvalidCalendar,
    properties::{
        datetime, datetime_fields, digits, release_whitespace, scalar_parameter, text, value_type,
        value_without_zone,
    },
};

const MAX_CATEGORY_UNITS: usize = 64;
const MAX_CATEGORIES: usize = 16;

#[derive(Default)]
pub(super) struct TaskProperties<'a> {
    uid: Option<IcalLine<'a>>,
    summary: Option<IcalLine<'a>>,
    description: Option<IcalLine<'a>>,
    progress: Option<IcalLine<'a>>,
    due: Option<IcalLine<'a>>,
    status: Option<IcalLine<'a>>,
    completed: Option<IcalLine<'a>>,
    percent: Option<IcalLine<'a>>,
    categories: Option<IcalLine<'a>>,
}

impl<'a> TaskProperties<'a> {
    pub(super) fn insert(
        &mut self,
        line: IcalLine<'a>,
        categories: CategoryAccess,
    ) -> Evidence<()> {
        let field = match line.name.get().to_ascii_uppercase().as_str() {
            "UID" => &mut self.uid,
            "SUMMARY" => &mut self.summary,
            "DESCRIPTION" => &mut self.description,
            "X-PONSONBY-PROGRESS" => &mut self.progress,
            "DUE" => &mut self.due,
            "STATUS" => &mut self.status,
            "COMPLETED" => &mut self.completed,
            "PERCENT-COMPLETE" => &mut self.percent,
            "CATEGORIES" if matches!(categories, CategoryAccess::Granted) => &mut self.categories,
            "RECURRENCE-ID" => return Err(InvalidCalendar),
            _ => return Ok(()),
        };
        if field.is_some() {
            return Err(InvalidCalendar);
        }
        *field = Some(line);
        Ok(())
    }

    pub(super) fn project(self) -> Evidence<(String, TaskFields)> {
        let uid = text(self.uid.as_ref().ok_or(InvalidCalendar)?)?;
        if !super::is_managed_uid(&uid) {
            return Err(InvalidCalendar);
        }
        let title = text(self.summary.as_ref().ok_or(InvalidCalendar)?)?;
        if title.trim_matches(release_whitespace).is_empty() {
            return Err(InvalidCalendar);
        }
        if let Some(description) = &self.description {
            text(description)?;
        }

        let progress = self
            .progress
            .as_ref()
            .map(text)
            .transpose()?
            .map(Cow::into_owned);
        let (due, due_time_zone) = self.due.as_ref().map_or(Ok((None, None)), due)?;
        let categories = self
            .categories
            .as_ref()
            .map(categories)
            .transpose()?
            .unwrap_or_default();

        Ok((
            uid.into_owned(),
            TaskFields {
                title: title.into_owned(),
                due,
                due_time_zone,
                status: self.status()?,
                progress,
                categories,
            },
        ))
    }

    fn status(&self) -> Evidence<TaskStatus> {
        let reported = self.status.as_ref().map(text).transpose()?;
        let status = match reported.as_deref().map(str::to_ascii_uppercase).as_deref() {
            None | Some("NEEDS-ACTION" | "IN-PROCESS") => TaskStatus::Open,
            Some("COMPLETED") => TaskStatus::Completed,
            Some("CANCELLED") => TaskStatus::Cancelled,
            Some(_) => return Err(InvalidCalendar),
        };
        if let Some(line) = &self.completed {
            let (value, zone) = datetime_fields(line)?;
            let (_, utc) = datetime(&value)?;
            if zone.is_some() || !utc {
                return Err(InvalidCalendar);
            }
        }
        let percent = self.percent.as_ref().map(percent_complete).transpose()?;

        if status == TaskStatus::Open && (self.completed.is_some() || percent == Some(100)) {
            return Ok(TaskStatus::Completed);
        }
        Ok(status)
    }
}

fn due(line: &IcalLine<'_>) -> Evidence<(Option<String>, Option<String>)> {
    let kind = value_type(line)?;
    if kind.is_some_and(|kind| kind.eq_ignore_ascii_case("DATE")) {
        if scalar_parameter::<TZID>(line)?.is_some() {
            return Err(InvalidCalendar);
        }
        let value = line.raw_value_str();
        if value.len() != 8 || !digits(&value) {
            return Err(InvalidCalendar);
        }
        let date = NaiveDate::parse_from_str(&value, "%Y%m%d").map_err(|_| InvalidCalendar)?;
        return Ok((Some(date.format("%Y-%m-%d").to_string()), None));
    }

    let (value, zone) = datetime_fields(line)?;
    let (parsed, utc) = datetime(&value)?;
    if zone.as_deref().is_some_and(|zone| {
        zone.is_empty()
            || zone.len() > 255
            || !zone
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_+./-".contains(&b))
            || utc
    }) {
        return Err(InvalidCalendar);
    }
    let suffix = if utc { "Z" } else { "" };
    let formatted = format!("{}{suffix}", parsed.format("%Y-%m-%dT%H:%M:%S"));
    Ok((Some(formatted), zone.map(Cow::into_owned)))
}

fn percent_complete(line: &IcalLine<'_>) -> Evidence<i16> {
    value_without_zone(line, "INTEGER")?;
    let percent = line
        .raw_value_str()
        .parse::<i16>()
        .map_err(|_| InvalidCalendar)?;
    if !(0..=100).contains(&percent) {
        return Err(InvalidCalendar);
    }
    Ok(percent)
}

fn categories(line: &IcalLine<'_>) -> Evidence<Vec<String>> {
    value_without_zone(line, "TEXT")?;
    let raw = line.raw_value();
    // A label cannot contain any character produced by a TEXT escape.
    // Bound the number of labels before asking the library to allocate them.
    if raw.contains(&b'\\')
        || raw.contains(&b';')
        || raw
            .iter()
            .filter(|&&byte| byte == b',')
            .take(MAX_CATEGORIES)
            .count()
            == MAX_CATEGORIES
    {
        return Err(InvalidCalendar);
    }

    let mut seen = BTreeSet::new();
    let mut labels = Vec::new();
    for label in line.value.decode_list() {
        if label.is_empty()
            || label.trim_matches(release_whitespace) != label
            || label.chars().any(char::is_control)
            || label.encode_utf16().count() > MAX_CATEGORY_UNITS
        {
            return Err(InvalidCalendar);
        }
        let canonical: String = label.nfc().collect();
        if canonical.encode_utf16().count() > MAX_CATEGORY_UNITS
            || !seen.insert(canonical.to_lowercase().nfc().collect::<String>())
        {
            return Err(InvalidCalendar);
        }
        labels.push(canonical);
    }
    Ok(labels)
}
