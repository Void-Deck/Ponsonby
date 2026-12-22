// SPDX-License-Identifier: AGPL-3.0-only

//! Decode the scalar iCalendar values shared by tasks and appointments.

use std::borrow::Cow;

use chrono::NaiveDateTime;
use ical::tree::{
    line::IcalLine,
    param::{lens::IcalParamLens, tzid::TZID, value::VALUE},
};

use ical::value::duration::IcalDuration;

use super::{Evidence, InvalidCalendar};

const MAX_TEXT_UNITS: usize = 4096;

pub(crate) fn scalar_parameter<'a, P: IcalParamLens>(
    line: &'a IcalLine<'_>,
) -> Evidence<Option<P::Target<'a>>> {
    let mut params = line
        .params
        .iter()
        .filter(|param| param.name.get().eq_ignore_ascii_case(&P::KIND));
    let Some(param) = params.next() else {
        return Ok(None);
    };
    if param.values.len() != 1 || params.next().is_some() {
        return Err(InvalidCalendar);
    }
    Ok(Some(P::decode(param)))
}

pub(crate) fn value_type<'a>(line: &'a IcalLine<'_>) -> Evidence<Option<Cow<'a, str>>> {
    if line.params.iter().any(|p| {
        p.name.get().eq_ignore_ascii_case("ENCODING")
            || p.name.get().eq_ignore_ascii_case("CHARSET")
    }) {
        return Err(InvalidCalendar);
    }
    scalar_parameter::<VALUE>(line)
}

pub(crate) fn value_without_zone(line: &IcalLine<'_>, expected_type: &str) -> Evidence<()> {
    if value_type(line)?.is_some_and(|kind| !kind.eq_ignore_ascii_case(expected_type))
        || scalar_parameter::<TZID>(line)?.is_some()
    {
        return Err(InvalidCalendar);
    }
    Ok(())
}

pub(crate) fn text<'a>(line: &'a IcalLine<'_>) -> Evidence<Cow<'a, str>> {
    value_without_zone(line, "TEXT")?;
    // The library decodes TEXT permissively. Require valid escapes and reject
    // unescaped list separators on properties with one value.
    let raw = line.raw_value();
    let mut bytes = raw.iter().copied();
    while let Some(byte) = bytes.next() {
        match byte {
            b'\\' if !matches!(bytes.next(), Some(b'\\' | b',' | b';' | b'n' | b'N')) => {
                return Err(InvalidCalendar);
            }
            b',' | b';' => return Err(InvalidCalendar),
            _ => {}
        }
    }

    let decoded = line.value.decode();
    if decoded.encode_utf16().count() > MAX_TEXT_UNITS
        || decoded.bytes().any(|b| matches!(b, 0..=8 | 11..=31 | 127))
    {
        return Err(InvalidCalendar);
    }
    Ok(decoded)
}

pub(crate) fn datetime_fields<'a>(
    line: &'a IcalLine<'_>,
) -> Evidence<(Cow<'a, str>, Option<Cow<'a, str>>)> {
    if value_type(line)?.is_some_and(|kind| !kind.eq_ignore_ascii_case("DATE-TIME")) {
        return Err(InvalidCalendar);
    }
    Ok((line.raw_value_str(), scalar_parameter::<TZID>(line)?))
}

pub(crate) fn datetime(value: &str) -> Evidence<(NaiveDateTime, bool)> {
    let (local, utc) = value
        .strip_suffix('Z')
        .map_or((value, false), |value| (value, true));
    let (date, time) = local.split_once('T').ok_or(InvalidCalendar)?;
    if date.len() != 8 || time.len() != 6 || !digits(date) || !digits(time) || &time[4..] == "60" {
        return Err(InvalidCalendar);
    }
    let parsed =
        NaiveDateTime::parse_from_str(local, "%Y%m%dT%H%M%S").map_err(|_| InvalidCalendar)?;
    Ok((parsed, utc))
}

pub(crate) fn utc_millis(line: &IcalLine<'_>) -> Evidence<i64> {
    if line
        .params
        .iter()
        .any(|p| !p.name.get().eq_ignore_ascii_case("VALUE"))
    {
        return Err(InvalidCalendar);
    }
    let (value, zone) = datetime_fields(line)?;
    let (parsed, utc) = datetime(&value)?;
    if !utc || zone.is_some() || value.starts_with("0000") {
        return Err(InvalidCalendar);
    }
    Ok(parsed.and_utc().timestamp_millis())
}

pub(crate) fn digits(value: &str) -> bool {
    value.bytes().all(|b| b.is_ascii_digit())
}

// Ponsonby uses ECMAScript String.prototype.trim for text validation.
pub(crate) fn release_whitespace(character: char) -> bool {
    character == '\u{feff}' || (character.is_whitespace() && character != '\u{85}')
}

// IcalDuration computes the span but tolerates misplaced units and fractions.
// Apply the frozen reader's spelling and size limits before conversion.
pub(super) fn alarm_duration(line: &IcalLine<'_>) -> Evidence<()> {
    let raw = line.raw_value_str();
    let span = raw
        .strip_prefix('+')
        .unwrap_or(&raw)
        .strip_prefix('P')
        .ok_or(InvalidCalendar)?;
    if let Some(weeks) = span.strip_suffix('W') {
        duration_number(weeks)?;
    } else {
        let (date, clock) = span
            .split_once('T')
            .map_or((span, None), |(d, t)| (d, Some(t)));
        if !date.is_empty() {
            duration_number(date.strip_suffix('D').ok_or(InvalidCalendar)?)?;
        }
        if let Some(mut time) = clock {
            if time.is_empty() {
                return Err(InvalidCalendar);
            }
            for unit in ['H', 'M', 'S'] {
                if let Some((number, rest)) = time.split_once(unit) {
                    duration_number(number)?;
                    time = rest;
                }
            }
            if !time.is_empty() {
                return Err(InvalidCalendar);
            }
        }
    }
    let seconds = IcalDuration(raw).seconds().ok_or(InvalidCalendar)?;
    if !(1..=3660 * 86_400).contains(&seconds) {
        return Err(InvalidCalendar);
    }
    Ok(())
}

fn duration_number(value: &str) -> Evidence<()> {
    if !(1..=6).contains(&value.len()) || !digits(value) {
        return Err(InvalidCalendar);
    }
    Ok(())
}
