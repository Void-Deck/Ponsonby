// SPDX-License-Identifier: AGPL-3.0-only

//! Read a single filtered iCalendar component without crossing component boundaries.

use std::{borrow::Cow, collections::BTreeSet};

use ical::tree::{line::IcalLine, value::node::IcalValueNode};

pub(crate) mod properties;

const MAX_CALENDAR_BYTES: usize = 128 * 1024;

pub(crate) struct InvalidCalendar;
pub(crate) type Evidence<T> = Result<T, InvalidCalendar>;

pub(crate) enum Component {
    Task,
    Event,
    EventSeries,
    /// For non-target report rows, verify the component tree without
    /// projecting fields or evaluating recurrence rules.
    EventEnvelope,
}

impl Component {
    fn name(&self) -> &'static [u8] {
        match self {
            Self::Task => b"VTODO",
            Self::Event | Self::EventSeries | Self::EventEnvelope => b"VEVENT",
        }
    }
}

/// Build an RFC 5545 TEXT property from decoded values. The line
/// constructor takes wire data. The list setter escapes each value before
/// the library folds the complete property at UTF-8 boundaries.
pub(crate) fn text_line(name: &str, values: &[impl AsRef<str>]) -> String {
    let mut line = IcalLine::text(name, "");
    line.value.set(values);
    line.to_string()
}

// ical-rs also supports vCalendar 1.0 soft breaks. Frame the v2 input
// before tokenization so even a quoted extension cannot join two fields.
// Only a newline followed by one space or tab denotes a fold (RFC 5545 §3.1).
pub(crate) fn unfold(text: &str) -> Option<String> {
    if text.len() > MAX_CALENDAR_BYTES {
        return None;
    }
    let mut logical = String::with_capacity(text.len());
    let mut can_continue = false;
    for (index, row) in text.lines().enumerate() {
        if let Some(rest) = row.strip_prefix([' ', '\t']) {
            // A blank row has no content line to continue. Removing the
            // indent there could turn a fragment into a direct property.
            if !can_continue {
                return None;
            }
            logical.push_str(rest);
        } else {
            if index != 0 {
                logical.push('\n');
            }
            can_continue = !row.is_empty();
            logical.push_str(row);
        }
    }
    Some(logical)
}

pub(crate) fn read_component<'a>(
    text: &'a str,
    component: Component,
    mut field: impl FnMut(IcalLine<'a>) -> Evidence<()>,
) -> Evidence<()> {
    visit_components(text, component, |item| match item {
        ComponentItem::Property(line) => field(line),
        ComponentItem::End => Ok(()),
    })
}

pub(crate) enum ComponentItem<'a> {
    Property(IcalLine<'a>),
    End,
}

pub(crate) fn visit_components<'a>(
    text: &'a str,
    component: Component,
    mut visit: impl FnMut(ComponentItem<'a>) -> Evidence<()>,
) -> Evidence<()> {
    let target = component.name();
    let (start, mut remaining) = content_line(text.as_bytes())?;
    if !start.name.get().eq_ignore_ascii_case("BEGIN")
        || !component_name(&start)?.eq_ignore_ascii_case(b"VCALENDAR")
    {
        return Err(InvalidCalendar);
    }

    // Use the library's content lines with an explicit stack. This checks each
    // boundary as it arrives and keeps nesting off the call stack.
    let mut components = vec![start];
    let mut version_seen = false;
    let mut target_seen = false;
    let mut scale_seen = false;

    loop {
        let (line, tail) = content_line(remaining)?;
        remaining = tail;
        if matches!(component, Component::Event | Component::EventSeries) {
            validate_event_line(
                &line,
                components.len(),
                matches!(component, Component::EventSeries),
            )?;
        }
        match line.name.get().to_ascii_uppercase().as_str() {
            "BEGIN" => {
                let name = component_name(&line)?;
                match components.as_slice() {
                    [_] if (!target_seen || matches!(component, Component::EventEnvelope))
                        && name.eq_ignore_ascii_case(target) =>
                    {
                        target_seen = true
                    }
                    [_] if matches!(component, Component::Task | Component::EventEnvelope)
                        && name.eq_ignore_ascii_case(b"VTIMEZONE") => {}
                    [_, parent]
                        if parent.raw_value().eq_ignore_ascii_case(target)
                            && name.eq_ignore_ascii_case(b"VALARM") => {}
                    [_, parent]
                        if parent.raw_value().eq_ignore_ascii_case(b"VTIMEZONE")
                            && (name.eq_ignore_ascii_case(b"STANDARD")
                                || name.eq_ignore_ascii_case(b"DAYLIGHT")) => {}
                    _ => return Err(InvalidCalendar),
                }
                components.push(line);
            }
            "END" => {
                let begin = components.pop().ok_or(InvalidCalendar)?;
                let name = component_name(&line)?;
                if !name.eq_ignore_ascii_case(&begin.raw_value()) {
                    return Err(InvalidCalendar);
                }
                if components.is_empty() {
                    break;
                }
                if components.len() == 1 && name.eq_ignore_ascii_case(target) {
                    visit(ComponentItem::End)?;
                }
            }
            "VERSION" if components.len() == 1 => {
                let valid_version = match component {
                    Component::Task => {
                        line.params.is_empty() && line.raw_value().as_ref() == b"2.0"
                    }
                    Component::Event | Component::EventSeries | Component::EventEnvelope => {
                        properties::text(&line)? == "2.0"
                    }
                };
                if version_seen || !valid_version {
                    return Err(InvalidCalendar);
                }
                version_seen = true;
            }
            "METHOD"
                if components.len() == 1
                    && matches!(component, Component::Event | Component::EventSeries) =>
            {
                return Err(InvalidCalendar);
            }
            "CALSCALE"
                if components.len() == 1
                    && matches!(component, Component::Event | Component::EventSeries) =>
            {
                if scale_seen || !properties::text(&line)?.eq_ignore_ascii_case("GREGORIAN") {
                    return Err(InvalidCalendar);
                }
                scale_seen = true;
            }
            _ if components.len() == 2
                && components[1].raw_value().eq_ignore_ascii_case(target) =>
            {
                visit(ComponentItem::Property(line))?;
            }
            _ => {}
        }
    }

    let trailing = str::from_utf8(remaining).map_err(|_| InvalidCalendar)?;
    if !version_seen
        || !target_seen
        || !trailing
            .split_inclusive('\n')
            .all(|line| matches!(line, "\n" | "\r\n"))
    {
        return Err(InvalidCalendar);
    }
    Ok(())
}

// The frozen appointment reader validates the envelope even on lines
// excluded from the requested projection. Tasks have a separate contract.
fn validate_event_line(line: &IcalLine<'_>, depth: usize, allow_series: bool) -> Evidence<()> {
    validate_event_parameters(line)?;
    // Only direct VEVENT bounds supply the occurrence. Validate stray
    // time evidence too, without treating a repeating alarm as an event.
    match line.name.get().to_ascii_uppercase().as_str() {
        "DTSTART" | "DTEND" if depth == 2 => {}
        "DTSTART" | "DTEND" | "DTSTAMP" | "CREATED" | "LAST-MODIFIED" => {
            properties::utc_millis(line)?;
        }
        "RRULE" | "RDATE" | "EXDATE" if allow_series && depth == 2 => {}
        "RRULE" | "EXRULE" | "RECURRENCE-ID" | "RDATE" | "EXDATE" => return Err(InvalidCalendar),
        "DURATION" if depth == 3 => properties::alarm_duration(line)?,
        "DURATION" => return Err(InvalidCalendar),
        _ => {}
    }
    Ok(())
}

pub(crate) fn validate_event_parameters(line: &IcalLine<'_>) -> Evidence<()> {
    let mut names = BTreeSet::new();
    for param in &line.params {
        let name = param.name.get().to_ascii_uppercase();
        if !names.insert(name) || param.values.iter().any(|v| v.get().is_empty()) {
            return Err(InvalidCalendar);
        }
    }
    Ok(())
}

fn component_name<'a>(line: &'a IcalLine<'_>) -> Evidence<Cow<'a, [u8]>> {
    let value = line.raw_value();
    if !line.params.is_empty() || !valid_name(&value) {
        return Err(InvalidCalendar);
    }
    Ok(value)
}

pub(crate) fn content_line(input: &[u8]) -> Evidence<(IcalLine<'_>, &[u8])> {
    // The library also accepts dangling continuations and skips empty lines.
    if !input
        .first()
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
    {
        return Err(InvalidCalendar);
    }
    let (row, remaining) = IcalLine::take_physical(input);
    let row = row.strip_suffix(b"\n").unwrap_or(row);
    // A final '=' is data in v2. Keep the literal suffix outside the
    // tokenizer's legacy soft-break handling, then give the complete raw
    // value to the library's normal TEXT and list decoders.
    let field = str::from_utf8(row).map_err(|_| InvalidCalendar)?;
    let prefix = field.trim_end_matches('=');
    let (mut line, tail) = IcalLine::take(prefix.as_bytes()).map_err(|_| InvalidCalendar)?;
    if !tail.is_empty() || !valid_name(line.name.get().as_bytes()) {
        return Err(InvalidCalendar);
    }
    if prefix.len() != row.len() {
        let start = prefix
            .len()
            .checked_sub(line.raw_value().len())
            .ok_or(InvalidCalendar)?;
        line.value = IcalValueNode::parse(&row[start..]);
    }
    for param in &line.params {
        let name = param.name.get();
        if !valid_name(name.as_bytes()) || param.values.is_empty() {
            return Err(InvalidCalendar);
        }
        for value in &param.values {
            let value = value.get();
            let unquoted = value
                .strip_prefix('"')
                .and_then(|inner| inner.strip_suffix('"'));
            let text = unquoted.unwrap_or(value);
            if text.contains('"')
                || text.as_bytes().iter().any(forbidden_control)
                || (unquoted.is_none() && text.contains([':', ';', ',']))
                || (name.eq_ignore_ascii_case("ENCODING")
                    && text.eq_ignore_ascii_case("QUOTED-PRINTABLE"))
            {
                return Err(InvalidCalendar);
            }
        }
    }
    Ok((line, remaining))
}

fn valid_name(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

fn forbidden_control(byte: &u8) -> bool {
    matches!(byte, 0..=8 | 10..=31 | 127)
}
