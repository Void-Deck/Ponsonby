// SPDX-License-Identifier: AGPL-3.0-only

//! Resolve the home and ambiguous identities before inspecting choices.
//! One row's missing privacy evidence must never validate a different row.

use std::collections::{BTreeMap, BTreeSet};

use roxmltree::{Document, Node, ParsingOptions};
use unicode_normalization::UnicodeNormalization;

use super::{CalendarHome, CalendarIssue, DiscoveryPolicy, Home, MAX_HOME_BYTES, eligibility};

pub(super) const DAV: &str = "DAV:";
pub(super) const CAL: &str = "urn:ietf:params:xml:ns:caldav";
pub(super) const INV: &str = "urn:inverse:params:xml:ns:inverse-dav";
const SERVER: &str = "http://calendarserver.org/ns/";
const XML: &str = "http://www.w3.org/XML/1998/namespace";
pub(super) type Name<'a> = (&'a str, &'a str);
pub(super) type Element<'a> = Node<'a, 'a>;

pub(super) fn elements(node: Element<'_>) -> impl Iterator<Item = Element<'_>> {
    node.children().filter(Node::is_element)
}

pub(super) fn only(node: Element<'_>) -> Option<Element<'_>> {
    let mut children = elements(node);
    let first = children.next()?;
    children.next().is_none().then_some(first)
}

pub(super) fn unique<'a>(node: Element<'a>, tag: Name<'_>) -> Option<Element<'a>> {
    let mut children = elements(node).filter(|n| n.has_tag_name(tag));
    let first = children.next()?;
    children.next().is_none().then_some(first)
}

pub(super) fn leaf(node: Element<'_>) -> Option<&str> {
    if node.has_children() && (node.children().count() != 1 || !node.first_child()?.is_text()) {
        return None;
    }
    Some(
        node.text()
            .unwrap_or_default()
            .trim_matches([' ', '\t', '\r', '\n']),
    )
}

pub(super) fn empty(node: Element<'_>) -> bool {
    leaf(node) == Some("")
}

pub(super) fn document(xml: &[u8], max_bytes: usize, calendar_data: bool) -> Option<Document<'_>> {
    if xml.len() > max_bytes {
        return None;
    }
    let input = std::str::from_utf8(xml)
        .ok()?
        .trim_start_matches('\u{feff}');
    // A small metadata document should not need thousands of attributes.
    // Bound the work of checking duplicate attributes before building the tree.
    if input.matches('=').nth(8192).is_some() {
        return None;
    }
    // roxmltree checks declaration syntax but ignores version and encoding.
    // The parser below rejects DTD declarations. A literal marker in
    // calendar-data CDATA is ordinary text, not an XML declaration.
    if (!calendar_data && input.contains("<!DOCTYPE")) || input.contains('\0') {
        return None;
    }
    if let Some(declared) = input.strip_prefix("<?xml") {
        let (header, _) = declared.split_once("?>")?;
        if header.len() > 256
            || header
                .split(['\'', '"'])
                .skip(1)
                .step_by(2)
                .any(|value| value.contains(char::is_whitespace))
        {
            return None;
        }
        let header = header
            .replace([' ', '\t', '\r', '\n'], "")
            .replace('\'', "\"")
            .to_ascii_lowercase();
        let rest = header.strip_prefix("version=\"1.0\"")?;
        let rest = rest.strip_prefix("encoding=\"utf-8\"").unwrap_or(rest);
        if !matches!(rest, "" | "standalone=\"yes\"" | "standalone=\"no\"") {
            return None;
        }
    }
    let doc = Document::parse_with_options(
        input,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 65_536,
            ..Default::default()
        },
    )
    .ok()?;
    for node in doc.descendants() {
        if node.is_pi() || node.is_comment() {
            return None;
        }
        if !node.is_element() {
            continue;
        }
        if node.ancestors().nth(33).is_some()
            || node.has_attribute((XML, "base"))
            || (node.attributes().len() != 0
                && !node.has_tag_name((CAL, "comp"))
                && !(calendar_data
                    && node.has_tag_name((CAL, "calendar-data"))
                    && node.attributes().all(|attr| {
                        matches!(
                            (attr.namespace(), attr.name(), attr.value()),
                            (None, "content-type", "text/calendar") | (None, "version", "2.0")
                        )
                    })))
            || (elements(node).next().is_some()
                && node.children().filter(Node::is_text).any(|text| {
                    !text
                        .text()
                        .unwrap_or_default()
                        .trim_matches([' ', '\n', '\t', '\r'])
                        .is_empty()
                }))
        {
            return None;
        }
    }
    Some(doc)
}

pub(crate) fn selectable(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        && !["personal", "inbox", "outbox"]
            .iter()
            .any(|v| id.eq_ignore_ascii_case(v))
        && !id.strip_prefix("ponsonby-").is_some_and(|v| v.len() == 43)
}

pub(super) fn read(
    home: &Home<'_>,
    bytes: &[u8],
    policy: DiscoveryPolicy<'_>,
) -> Option<CalendarHome> {
    read_for_operation(home, bytes, policy, None)
}

pub(super) fn read_for_operation(
    home: &Home<'_>,
    bytes: &[u8],
    policy: DiscoveryPolicy<'_>,
    deleting: Option<&str>,
) -> Option<CalendarHome> {
    let doc = document(bytes, MAX_HOME_BYTES, false)?;
    let root = doc.root_element();
    if !root.has_tag_name((DAV, "multistatus")) || elements(root).count() > 129 {
        return None;
    }
    let mut result = CalendarHome {
        options: Vec::new(),
        issues: BTreeSet::new(),
    };
    let base = format!("{}/Calendar/", home.principal);
    let mut seen_home = false;
    let mut ids = BTreeMap::new();
    let mut rows = Vec::new();
    for response in elements(root) {
        if !response.has_tag_name((DAV, "response")) {
            return None;
        }
        let href = leaf(unique(response, (DAV, "href"))?)?;
        let Some(path) = home.path_for(href) else {
            continue;
        };
        if path == base {
            if seen_home {
                return None;
            }
            eligibility::verify_home(home, &Properties::parse(response, home_property)?)?;
            seen_home = true;
            continue;
        }
        let Some(child) = path.strip_prefix(&base) else {
            continue;
        };
        let id = child.strip_suffix('/').unwrap_or(child);
        if !selectable(id) {
            continue;
        }
        let count = ids.entry(id.to_owned()).or_insert(0);
        *count += 1;
        if *count > 1 {
            result.issues.insert(CalendarIssue::Duplicates);
        }
        if href.ends_with(&format!("/{id}/")) {
            rows.push((id.to_owned(), response));
        }
    }
    if !seen_home {
        return None;
    }

    let mut names = BTreeSet::new();
    let mut duplicates = BTreeSet::new();
    let mut choices = Vec::new();
    for (id, response) in rows {
        if ids[&id] != 1 {
            continue;
        }
        let Some(props) = Properties::parse(response, home_property) else {
            result.issues.insert(CalendarIssue::Metadata);
            continue;
        };
        match eligibility::classify(home, &id, &props, policy, deleting == Some(id.as_str())) {
            Ok(Some((choice, issues))) => {
                let key = choice.name.nfc().collect::<String>().to_lowercase();
                if !names.insert(key.clone()) {
                    duplicates.insert(key.clone());
                    result.issues.insert(CalendarIssue::Duplicates);
                }
                if issues.is_empty() {
                    choices.push((key, choice));
                }
                result.issues.extend(issues);
            }
            Ok(None) => {}
            Err(issue) => {
                result.issues.insert(issue);
            }
        }
    }
    result.options = choices
        .into_iter()
        .filter_map(|(key, choice)| (!duplicates.contains(&key)).then_some(choice))
        .collect();
    Some(result)
}

pub(super) struct Properties<'a>(BTreeMap<Name<'a>, (u16, Element<'a>)>);

impl<'a> Properties<'a> {
    pub(super) fn parse(response: Element<'a>, is_allowed: fn(Name<'_>) -> bool) -> Option<Self> {
        let mut props = BTreeMap::new();
        for stat in elements(response).filter(|n| !n.has_tag_name((DAV, "href"))) {
            if !stat.has_tag_name((DAV, "propstat")) || elements(stat).count() != 2 {
                return None;
            }
            let status = leaf(unique(stat, (DAV, "status"))?)?;
            let (version, rest) = status.split_once(' ')?;
            let code = rest.split(' ').next()?;
            if !matches!(version, "HTTP/1.0" | "HTTP/1.1")
                || code.len() != 3
                || !code.bytes().all(|b| b.is_ascii_digit())
                || status.contains(['\r', '\n'])
            {
                return None;
            }
            let status = code.parse::<u16>().ok()?;
            if !(200..600).contains(&status) {
                return None;
            }
            let prop = unique(stat, (DAV, "prop"))?;
            if elements(prop).next().is_none() && (status != 200 || !empty(prop)) {
                return None;
            }
            for prop in elements(prop) {
                let tag = prop.tag_name();
                let key = (tag.namespace()?, tag.name());
                if !is_allowed(key) || props.insert(key, (status, prop)).is_some() {
                    return None;
                }
            }
        }
        Some(Self(props))
    }

    pub(super) fn get(&self, ns: &str, name: &str) -> Option<Element<'a>> {
        let &(200, node) = self.0.get(&(ns, name))? else {
            return None;
        };
        Some(node)
    }

    pub(super) fn entries(&self) -> impl Iterator<Item = (Name<'a>, u16, Element<'a>)> + '_ {
        self.0
            .iter()
            .map(|(&name, &(status, node))| (name, status, node))
    }

    pub(super) fn subscription_absent(&self) -> bool {
        matches!(self.0.get(&(SERVER, "source")), Some((404, node)) if empty(*node))
    }
}

pub(super) fn home_property(key: Name<'_>) -> bool {
    matches!(
        key,
        (
            DAV,
            "resourcetype"
                | "current-user-principal"
                | "owner"
                | "current-user-privilege-set"
                | "acl"
                | "displayname"
                | "resource-id"
                | "principal-URL"
        ) | (
            CAL,
            "supported-calendar-component-set" | "schedule-calendar-transp" | "calendar-home-set"
        ) | (
            INV,
            "notify-on-personal-modifications"
                | "notify-on-external-modifications"
                | "notify-user-on-personal-modifications"
                | "calendar-show-alarms"
        ) | (SERVER, "source")
    )
}
