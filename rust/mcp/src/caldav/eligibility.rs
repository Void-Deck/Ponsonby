// SPDX-License-Identifier: AGPL-3.0-only

//! SOGo-specific privacy and component evidence. Do not infer absence
//! of sharing or subscriptions from a successful PROPFIND alone.

use std::collections::BTreeSet;

use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};

use super::{
    CalendarChoice, CalendarIssue, DiscoveryPolicy, Home,
    multistatus::{CAL, DAV, Element, INV, Properties, elements, empty, leaf, only, unique},
};

pub(super) const GROUP: &str = "http://groupdav.org/";
type Classification = Result<Option<(CalendarChoice, Vec<CalendarIssue>)>, CalendarIssue>;

pub(super) fn verify_home(home: &Home<'_>, props: &Properties<'_>) -> Option<()> {
    check_owner(home, props).ok()?;
    let kind = only(props.get(DAV, "resourcetype")?)?;
    let access = privileges(props.get(DAV, "current-user-privilege-set")?)?;
    (kind.has_tag_name((DAV, "collection")) && empty(kind) && access.contains(&(DAV, "read")))
        .then_some(())
}

pub(super) fn check_owner(home: &Home<'_>, props: &Properties<'_>) -> Result<(), CalendarIssue> {
    use CalendarIssue::Metadata;
    for name in ["owner", "current-user-principal"] {
        let href = props.get(DAV, name).and_then(only).ok_or(Metadata)?;
        if !href.has_tag_name((DAV, "href")) || !home.owns(leaf(href).ok_or(Metadata)?) {
            return Err(Metadata);
        }
    }
    Ok(())
}

pub(super) fn classify(
    home: &Home<'_>,
    id: &str,
    props: &Properties<'_>,
    policy: DiscoveryPolicy<'_>,
    deleting: bool,
) -> Classification {
    use CalendarIssue::*;
    check_owner(home, props)?;
    if !props.subscription_absent() {
        return Err(Metadata);
    }
    let types = markers(props.get(DAV, "resourcetype").ok_or(Metadata)?).ok_or(Metadata)?;
    if !types.contains(&(DAV, "collection"))
        || !types.contains(&(CAL, "calendar"))
        || types.iter().any(|key| {
            !matches!(
                *key,
                (DAV, "collection")
                    | (CAL, "calendar")
                    | (GROUP, "vevent-collection" | "vtodo-collection")
            )
        })
    {
        return Ok(None);
    }
    let kinds = components(props).ok_or(Metadata)?;
    if !kinds.contains("VEVENT") {
        return Ok(None);
    }
    let name = display_name(props).ok_or(Metadata)?;
    let mut issues = Vec::new();
    if !props
        .get(DAV, "acl")
        .is_some_and(|acl| private(home, acl) == Some(true))
    {
        issues.push(Sharing);
    }
    if !props
        .get(CAL, "schedule-calendar-transp")
        .and_then(only)
        .is_some_and(|n| n.has_tag_name((CAL, "transparent")) && empty(n))
    {
        issues.push(FreeBusy);
    }
    if props.get(INV, "calendar-show-alarms").and_then(leaf) != Some("true") {
        issues.push(Alarms);
    }
    if [
        "notify-on-personal-modifications",
        "notify-on-external-modifications",
        "notify-user-on-personal-modifications",
    ]
    .iter()
    .any(|key| props.get(INV, key).and_then(leaf) != Some("false"))
    {
        issues.push(Notifications);
    }
    let access = props
        .get(DAV, "current-user-privilege-set")
        .and_then(privileges);
    let writable = access
        .as_ref()
        .is_some_and(|set| set.contains(&(DAV, "bind")));
    let deletable = access
        .as_ref()
        .is_some_and(|set| set.contains(&(DAV, "unbind")));
    let readable = access.is_some_and(|set| set.contains(&(DAV, "read")));
    if !readable || (policy.write && !writable) || (deleting && !deletable) {
        issues.push(Permissions);
    }
    let combined = kinds.contains("VTODO");
    if (combined && policy.confirmed_combined != Some(id))
        || (!combined && types.contains(&(GROUP, "vtodo-collection")))
    {
        issues.push(Tasks);
    }
    Ok(Some((
        CalendarChoice {
            collection: id.to_owned(),
            name: name.trim().to_owned(),
            combined,
            writable,
            deletable,
        },
        issues,
    )))
}

pub(super) fn components<'a>(props: &Properties<'a>) -> Option<BTreeSet<&'a str>> {
    let mut kinds = BTreeSet::new();
    for kind in elements(props.get(CAL, "supported-calendar-component-set")?) {
        let name = kind
            .attributes()
            .next()
            .filter(|a| a.namespace().is_none() && a.name() == "name")?
            .value();
        if !kind.has_tag_name((CAL, "comp"))
            || kind.attributes().len() != 1
            || !empty(kind)
            || !matches!(name, "VEVENT" | "VTODO" | "VFREEBUSY")
            || !kinds.insert(name)
        {
            return None;
        }
    }
    (!kinds.is_empty()).then_some(kinds)
}

pub(super) fn display_name<'a>(props: &Properties<'a>) -> Option<&'a str> {
    let display = props.get(DAV, "displayname")?;
    let name = leaf(display)?.trim();
    if name.is_empty()
        || name.encode_utf16().count() > 128
        || display
            .text()?
            .chars()
            .any(|c| c.is_control() || c.general_category() == GeneralCategory::Format)
    {
        return None;
    }
    Some(name)
}

type Names<'a> = BTreeSet<(&'a str, &'a str)>;

pub(super) fn markers(node: Element<'_>) -> Option<Names<'_>> {
    let mut names = BTreeSet::new();
    for marker in elements(node) {
        let tag = marker.tag_name();
        if !empty(marker) || !names.insert((tag.namespace()?, tag.name())) {
            return None;
        }
    }
    Some(names)
}

pub(super) fn privileges(node: Element<'_>) -> Option<Names<'_>> {
    let mut names = BTreeSet::new();
    for privilege in elements(node) {
        if !privilege.has_tag_name((DAV, "privilege")) {
            return None;
        }
        let marker = only(privilege)?;
        let tag = marker.tag_name();
        if !empty(marker) || !names.insert((tag.namespace()?, tag.name())) {
            return None;
        }
    }
    (!names.is_empty()).then_some(names)
}

pub(super) fn private(home: &Home<'_>, acl: Element<'_>) -> Option<bool> {
    let mut owner_seen = false;
    let mut private = true;
    for ace in elements(acl) {
        if !ace.has_tag_name((DAV, "ace")) {
            return None;
        }
        let selector = only(unique(ace, (DAV, "principal"))?)?;
        let grants = privileges(unique(ace, (DAV, "grant"))?)?;
        match elements(ace).count() {
            2 => {}
            3 => {
                let href = only(unique(ace, (DAV, "inherited"))?)?;
                if !href.has_tag_name((DAV, "href")) || !home.owns(leaf(href)?) {
                    return None;
                }
            }
            _ => return None,
        }
        if selector.has_tag_name((DAV, "authenticated")) && empty(selector) {
            // SOGo advertises protocol discovery for authenticated accounts.
            // Classification and free/busy rights are separate privileges.
            if grants
                .iter()
                .any(|key| !matches!(*key, (DAV, "read" | "read-current-user-privilege-set")))
            {
                private = false;
            }
        } else if (selector.has_tag_name((DAV, "self")) && empty(selector))
            || (selector.has_tag_name((DAV, "href")) && home.owns(leaf(selector)?))
            || (selector.has_tag_name((DAV, "property"))
                && only(selector).is_some_and(|n| n.has_tag_name((DAV, "owner")) && empty(n)))
        {
            owner_seen = true;
        } else if selector.has_tag_name((DAV, "href")) && home.path_for(leaf(selector)?).is_some() {
            private = false;
        } else {
            return None;
        }
    }
    owner_seen.then_some(private)
}
