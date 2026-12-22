// SPDX-License-Identifier: AGPL-3.0-only

//! Reconcile metadata from a single, independently verified CalDAV collection.
//! The adapter checks response status, origin, exact collection and the one
//! inventory parent. Supply canonical direct names from the same stock SOGo
//! href normalization for all three sets. Retain duplicates, including names
//! that become equal after normalization. No calendar bodies are needed here.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};

pub(crate) const MAX_REPORT_ROWS: usize = 512;

#[derive(Clone, Copy)]
pub struct Member<'a> {
    pub name: &'a str,
    pub etag: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Component {
    Appointment,
    Task,
}

/// A snapshot for checking coverage, never permission to fetch a member.
pub struct Membership<'a>(BTreeMap<&'a str, (&'a str, Component)>);

impl Membership<'_> {
    pub(crate) fn into_owned(self) -> BTreeMap<String, (String, Component)> {
        self.0
            .into_iter()
            .map(|(name, (etag, component))| (name.to_owned(), (etag.to_owned(), component)))
            .collect()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn component(&self, name: &str, etag: &str) -> Option<Component> {
        let &(revision, component) = self.0.get(name)?;
        (revision == etag).then_some(component)
    }
}

/// Failure means coverage is unknown. Never treat it as an empty calendar.
#[derive(Debug, Eq, PartialEq)]
pub struct InvalidMembership;

impl fmt::Display for InvalidMembership {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Calendar membership unavailable.")
    }
}

impl std::error::Error for InvalidMembership {}

pub fn verify<'a>(
    inventory: &[Member<'_>],
    appointments: &[Member<'a>],
    tasks: &[Member<'a>],
) -> Result<Membership<'a>, InvalidMembership> {
    if appointments.len() > MAX_REPORT_ROWS
        || tasks.len() > MAX_REPORT_ROWS
        || inventory.len() != appointments.len() + tasks.len()
    {
        return Err(InvalidMembership);
    }

    let mut members = BTreeMap::new();
    for (rows, component) in [
        (appointments, Component::Appointment),
        (tasks, Component::Task),
    ] {
        for &Member { name, etag } in rows {
            if !direct_name(name) || !strong_etag(etag) {
                return Err(InvalidMembership);
            }
            if members.insert(name, (etag, component)).is_some() {
                return Err(InvalidMembership);
            }
        }
    }

    // Equal counts prove coverage only when the inventory is unique too.
    let snapshot = Membership(members);
    let mut seen = BTreeSet::new();
    for &Member { name, etag } in inventory {
        if !seen.insert(name) || snapshot.component(name, etag).is_none() {
            return Err(InvalidMembership);
        }
    }
    Ok(snapshot)
}

pub(crate) fn strong_etag(value: &str) -> bool {
    matches!(value.as_bytes(), [b'"', opaque @ .., b'"']
        if opaque.len() <= 510 && opaque.iter().all(|b| matches!(b, b'!' | b'#'..=b'~')))
}

// Check the normalized segment. URI pchar literals stay literal. Other
// allowed characters must round-trip as escaped UTF-8.
const ESCAPE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~')
    .remove(b'!')
    .remove(b'$')
    .remove(b'&')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')')
    .remove(b'*')
    .remove(b'+')
    .remove(b',')
    .remove(b';')
    .remove(b'=')
    .remove(b':')
    .remove(b'@');

pub(crate) fn direct_name(name: &str) -> bool {
    name.len() <= 512
        && percent_decode_str(name)
            .decode_utf8()
            .ok()
            .and_then(|name| canonical_member_name(&name))
            .is_some_and(|canonical| canonical == name)
}

pub(crate) fn canonical_member_name(decoded: &str) -> Option<String> {
    if decoded.is_empty()
        || decoded.len() > 512
        || matches!(decoded, "." | "..")
        || decoded
            .bytes()
            .any(|byte| byte.is_ascii_control() || b"/\\%?#".contains(&byte))
    {
        return None;
    }
    let canonical = utf8_percent_encode(decoded, ESCAPE).to_string();
    (canonical.len() <= 512).then_some(canonical)
}
