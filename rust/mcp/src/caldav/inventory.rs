// SPDX-License-Identifier: AGPL-3.0-only

//! Read-only coverage of one enrolled calendar. Each response is bound
//! to the same collection before its member sets are reconciled.

pub(super) mod changes;
mod monitoring;
pub(super) mod task;
pub use monitoring::{CalendarChange, CalendarObservation, CalendarSnapshot};

use std::collections::BTreeMap;

use hyper::body::Bytes;

use crate::calendar_membership::{
    self, Component, InvalidMembership, MAX_REPORT_ROWS, Member, canonical_member_name, strong_etag,
};

use super::{
    CalDavAccount, DiscoveryPolicy, Home, credential, eligibility,
    multistatus::{self, CAL, DAV, Element, Name, Properties, elements, empty, leaf, only, unique},
    transport::{self, ReadRequest, Report},
};

pub(super) const MAX_INVENTORY_BYTES: usize = 4 * 1024 * 1024;

/// The component observed at a canonical member name and strong ETag.
/// This snapshot conveys no authority to fetch content or calculate availability.
pub struct VerifiedInventory {
    scope: InventoryScope,
    members: BTreeMap<String, (String, Component)>,
}

#[derive(Clone, PartialEq, Eq)]
struct InventoryScope {
    origin: String,
    collection_path: String,
    profile: CalendarProfile,
}

impl VerifiedInventory {
    pub(crate) fn member(&self, name: &str) -> Option<(&str, Component)> {
        self.members
            .get(name)
            .map(|(etag, component)| (etag.as_str(), *component))
    }

    pub fn component(&self, name: &str, etag: &str) -> Option<Component> {
        let (revision, component) = self.members.get(name)?;
        (revision == etag).then_some(*component)
    }
}

/// Reconcile complete DAV metadata supplied by the caller. No permission or
/// collection eligibility can be inferred from these XML responses alone.
pub fn evaluate_inventory(
    origin: &str,
    username: &str,
    collection: &str,
    appointments: &[u8],
    tasks: &[u8],
    inventory: &[u8],
) -> Result<VerifiedInventory, InvalidMembership> {
    Ok(evaluate_coverage(
        origin,
        username,
        collection,
        appointments,
        Some(tasks),
        inventory,
        Report::AppointmentEtags,
    )?
    .membership)
}

/// Replay complete event-only DAV metadata without provider access or authority.
pub fn evaluate_event_only_inventory(
    origin: &str,
    username: &str,
    collection: &str,
    appointments: &[u8],
    inventory: &[u8],
) -> Result<VerifiedInventory, InvalidMembership> {
    Ok(evaluate_coverage(
        origin,
        username,
        collection,
        appointments,
        None,
        inventory,
        Report::AppointmentEtags,
    )?
    .membership)
}

/// Replay the same evidence as event_report, without network or authority.
/// The parser runs locally on untrusted input after full reconciliation.
pub fn evaluate_event_report<T>(
    origin: &str,
    username: &str,
    collection: &str,
    appointments: &[u8],
    tasks: &[u8],
    inventory: &[u8],
    parse: impl FnMut(&str, &str, &str) -> Option<T>,
) -> Result<Vec<T>, InvalidMembership> {
    evaluate_coverage(
        origin,
        username,
        collection,
        appointments,
        Some(tasks),
        inventory,
        Report::EventFiles,
    )?
    .parse_events(parse, || true)
}

/// Replay event-only membership evidence without network or authority.
/// The caller supplies a trusted local parser that validates each event.
pub fn evaluate_event_only_report<T>(
    origin: &str,
    username: &str,
    collection: &str,
    appointments: &[u8],
    inventory: &[u8],
    parse: impl FnMut(&str, &str, &str) -> Option<T>,
) -> Result<Vec<T>, InvalidMembership> {
    evaluate_coverage(
        origin,
        username,
        collection,
        appointments,
        None,
        inventory,
        Report::EventFiles,
    )?
    .parse_events(parse, || true)
}

fn evaluate_coverage(
    origin: &str,
    username: &str,
    collection: &str,
    appointments: &[u8],
    task_report: Option<&[u8]>,
    inventory: &[u8],
    report: Report<'_>,
) -> Result<Coverage, InvalidMembership> {
    let home = Home::new(origin, username).ok_or(InvalidMembership)?;
    if !multistatus::selectable(collection) {
        return Err(InvalidMembership);
    }
    let collection = format!("{}/Calendar/{collection}/", home.principal);
    let appointments = read_members(&home, &collection, MemberRows::Report(report), appointments)?;
    let tasks = match task_report {
        Some(xml) => read_members(
            &home,
            &collection,
            MemberRows::Report(Report::TaskEtags),
            xml,
        )?,
        None => Vec::new(),
    };
    let profile = if task_report.is_some() {
        CalendarProfile::Combined
    } else {
        CalendarProfile::EventOnly
    };
    let inventory = read_members(
        &home,
        &collection,
        MemberRows::Inventory(profile),
        inventory,
    )?;
    Coverage::verify(
        origin,
        collection,
        profile,
        appointments,
        &tasks,
        &inventory,
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CalendarProfile {
    Combined,
    EventOnly,
}

impl CalendarProfile {
    fn for_events(policy: &DiscoveryPolicy<'_>) -> Self {
        if policy.confirmed_combined.is_some() {
            Self::Combined
        } else {
            Self::EventOnly
        }
    }
}

impl CalDavAccount<'_> {
    /// Check the exact child in the same metadata-only discovery as the picker.
    pub(crate) async fn verify_consent_target(
        &self,
        policy: DiscoveryPolicy<'_>,
        collection: &str,
        current: impl Fn() -> bool,
    ) -> Option<(String, bool, bool)> {
        let home = self.confirmed_home(&policy, collection).ok()?;
        if !current() {
            return None;
        }
        let bytes =
            transport::read_observing(self, &home, ReadRequest::Home, || {}, &current).await?;
        let name =
            eligible_calendar_name(&home, &bytes, collection, policy, CalendarProfile::Combined)
                .ok()?;
        let editing = DiscoveryPolicy {
            write: true,
            ..policy
        };
        let writable = eligible_calendar_name(
            &home,
            &bytes,
            collection,
            editing,
            CalendarProfile::Combined,
        )
        .is_ok();
        let deletable = multistatus::read_for_operation(&home, &bytes, editing, Some(collection))?
            .options
            .iter()
            .any(|item| item.collection == collection && item.combined);
        current().then_some((name, writable, deletable))
    }

    /// The caller must already have holder approval for this exact mixed
    /// calendar and event access. Supply a callback that checks that authority,
    /// the enrollment, credential and policy before each exchange and return.
    pub async fn inventory(
        &self,
        policy: DiscoveryPolicy<'_>,
        collection: &str,
        still_current: impl Fn() -> bool,
    ) -> Result<VerifiedInventory, InvalidMembership> {
        Ok(self
            .coverage(
                policy,
                collection,
                Report::AppointmentEtags,
                &still_current,
                &|| {},
            )
            .await?
            .0
            .membership)
    }

    /// Call only with current approval for this exact private event-only calendar.
    /// Verify authority, enrollment, credential and policy on each exchange and return.
    pub async fn event_only_inventory(
        &self,
        policy: DiscoveryPolicy<'_>,
        collection: &str,
        still_current: impl Fn() -> bool,
    ) -> Result<VerifiedInventory, InvalidMembership> {
        Ok(self
            .read_coverage(
                policy,
                collection,
                CalendarProfile::EventOnly,
                Report::AppointmentEtags,
                &still_current,
                &|| {},
            )
            .await?
            .0
            .membership)
    }

    /// Call only with current event access to this confirmed calendar.
    /// Supply a trusted side-effect-free local iCalendar parser. It must
    /// validate the component, UID and revision against the intended read,
    /// project only allowed fields and return None on any uncertainty.
    /// Recheck consent at disclosure. No data from this API grants access.
    pub async fn event_report<T>(
        &self,
        policy: DiscoveryPolicy<'_>,
        collection: &str,
        still_current: impl Fn() -> bool,
        parse: impl FnMut(&str, &str, &str) -> Option<T>,
    ) -> Result<Vec<T>, InvalidMembership> {
        self.confirmed_home(&policy, collection)?;
        self.event_report_observing(policy, collection, still_current, || {}, parse)
            .await
    }

    /// Call only with current event access to this exact private event-only
    /// calendar. Supply the same authority check and trusted local parser as
    /// for event_report. Require an unset combined collection.
    pub async fn event_only_report<T>(
        &self,
        policy: DiscoveryPolicy<'_>,
        collection: &str,
        still_current: impl Fn() -> bool,
        parse: impl FnMut(&str, &str, &str) -> Option<T>,
    ) -> Result<Vec<T>, InvalidMembership> {
        self.read_coverage(
            policy,
            collection,
            CalendarProfile::EventOnly,
            Report::EventFiles,
            &still_current,
            &|| {},
        )
        .await?
        .0
        .parse_events(parse, still_current)
    }

    pub(crate) async fn event_report_observing<T>(
        &self,
        policy: DiscoveryPolicy<'_>,
        collection: &str,
        still_current: impl Fn() -> bool,
        missing: impl Fn(),
        parse: impl FnMut(&str, &str, &str) -> Option<T>,
    ) -> Result<Vec<T>, InvalidMembership> {
        self.read_coverage(
            policy,
            collection,
            CalendarProfile::for_events(&policy),
            Report::EventFiles,
            &still_current,
            &missing,
        )
        .await?
        .0
        .parse_events(parse, still_current)
    }

    async fn coverage(
        &self,
        policy: DiscoveryPolicy<'_>,
        collection: &str,
        report: Report<'_>,
        still_current: &impl Fn() -> bool,
        missing: &impl Fn(),
    ) -> Result<(Coverage, String), InvalidMembership> {
        self.read_coverage(
            policy,
            collection,
            CalendarProfile::Combined,
            report,
            still_current,
            missing,
        )
        .await
    }

    async fn read_coverage(
        &self,
        policy: DiscoveryPolicy<'_>,
        collection: &str,
        profile: CalendarProfile,
        report: Report<'_>,
        still_current: &impl Fn() -> bool,
        missing: &impl Fn(),
    ) -> Result<(Coverage, String), InvalidMembership> {
        let home = self.report_home(&policy, collection, profile)?;
        let path = format!("{}{collection}/", home.path);
        let decoded_path = format!("{}/Calendar/{collection}/", home.principal);
        let read = async |request| match profile {
            CalendarProfile::Combined => {
                self.read_collection(&home, request, still_current, missing)
                    .await
            }
            CalendarProfile::EventOnly => {
                if !still_current() {
                    return Err(InvalidMembership);
                }
                // Authority can change during TLS setup or while receiving the response.
                let bytes = transport::read_observing(self, &home, request, missing, still_current)
                    .await
                    .ok_or(InvalidMembership)?;
                still_current().then_some(bytes).ok_or(InvalidMembership)
            }
        };

        let check_home = async || {
            let bytes = read(ReadRequest::Home).await?;
            eligible_calendar_name(&home, &bytes, collection, policy, profile)
        };
        check_home().await?;
        let appointments = read(ReadRequest::ComponentReport(&path, report)).await?;
        let appointments = read_members(
            &home,
            &decoded_path,
            MemberRows::Report(report),
            &appointments,
        )?;
        let tasks = match profile {
            CalendarProfile::Combined => {
                let report = Report::TaskEtags;
                let bytes = read(ReadRequest::ComponentReport(&path, report)).await?;
                read_members(&home, &decoded_path, MemberRows::Report(report), &bytes)?
            }
            CalendarProfile::EventOnly => Vec::new(),
        };
        let inventory = read(ReadRequest::Inventory(&path)).await?;
        let inventory = read_members(
            &home,
            &decoded_path,
            MemberRows::Inventory(profile),
            &inventory,
        )?;
        let coverage = Coverage::verify(
            home.origin,
            decoded_path,
            profile,
            appointments,
            &tasks,
            &inventory,
        )?;

        let label = check_home().await?;
        still_current()
            .then_some((coverage, label))
            .ok_or(InvalidMembership)
    }

    pub(crate) fn has_confirmed_combined_route(
        &self,
        policy: &DiscoveryPolicy<'_>,
        collection: &str,
    ) -> bool {
        self.confirmed_home(policy, collection).is_ok()
    }

    fn confirmed_home(
        &self,
        policy: &DiscoveryPolicy<'_>,
        collection: &str,
    ) -> Result<Home<'_>, InvalidMembership> {
        self.report_home(policy, collection, CalendarProfile::Combined)
    }

    fn report_home(
        &self,
        policy: &DiscoveryPolicy<'_>,
        collection: &str,
        profile: CalendarProfile,
    ) -> Result<Home<'_>, InvalidMembership> {
        let home = Home::new(self.origin, self.username).ok_or(InvalidMembership)?;
        let has_route = self.port != 0 && !self.roots.is_empty();
        let profile_matches_policy = match profile {
            CalendarProfile::Combined => policy.confirmed_combined == Some(collection),
            CalendarProfile::EventOnly => policy.confirmed_combined.is_none(),
        };
        if !policy.unrestricted_history
            || !has_route
            || !profile_matches_policy
            || !multistatus::selectable(collection)
            || !credential(self.password)
        {
            return Err(InvalidMembership);
        }
        Ok(home)
    }

    async fn read_while_current(
        &self,
        home: &Home<'_>,
        request: ReadRequest<'_>,
        still_current: &impl Fn() -> bool,
    ) -> Result<Bytes, InvalidMembership> {
        self.read_collection(home, request, still_current, &|| {})
            .await
    }

    async fn read_collection(
        &self,
        home: &Home<'_>,
        request: ReadRequest<'_>,
        still_current: &impl Fn() -> bool,
        missing: &impl Fn(),
    ) -> Result<Bytes, InvalidMembership> {
        if !still_current() {
            return Err(InvalidMembership);
        }
        transport::read_observing(self, home, request, missing, still_current)
            .await
            .ok_or(InvalidMembership)
    }

    async fn verify_combined(
        &self,
        home: &Home<'_>,
        collection: &str,
        policy: DiscoveryPolicy<'_>,
        still_current: &impl Fn() -> bool,
    ) -> Result<String, InvalidMembership> {
        let bytes = self
            .read_while_current(home, ReadRequest::Home, still_current)
            .await?;
        eligible_calendar_name(home, &bytes, collection, policy, CalendarProfile::Combined)
    }
}

fn eligible_calendar_name(
    home: &Home<'_>,
    xml: &[u8],
    collection: &str,
    policy: DiscoveryPolicy<'_>,
    profile: CalendarProfile,
) -> Result<String, InvalidMembership> {
    let eligible = multistatus::read(home, xml, policy).ok_or(InvalidMembership)?;
    let requires_combined = match profile {
        CalendarProfile::Combined => true,
        CalendarProfile::EventOnly => false,
    };
    eligible
        .options
        .into_iter()
        .find(|choice| choice.collection == collection && choice.combined == requires_combined)
        .map(|choice| choice.name)
        .ok_or(InvalidMembership)
}

struct MemberRow {
    name: String,
    etag: String,
    calendar_data: Option<String>,
}

fn member_refs(rows: &[MemberRow]) -> Vec<Member<'_>> {
    rows.iter()
        .map(|row| Member {
            name: &row.name,
            etag: &row.etag,
        })
        .collect()
}

struct Coverage {
    membership: VerifiedInventory,
    appointments: Vec<MemberRow>,
}

impl Coverage {
    fn verify(
        origin: &str,
        collection_path: String,
        profile: CalendarProfile,
        appointments: Vec<MemberRow>,
        tasks: &[MemberRow],
        inventory: &[MemberRow],
    ) -> Result<Self, InvalidMembership> {
        let snapshot = calendar_membership::verify(
            &member_refs(inventory),
            &member_refs(&appointments),
            &member_refs(tasks),
        )?;
        Ok(Self {
            membership: VerifiedInventory {
                scope: InventoryScope {
                    origin: origin.to_owned(),
                    collection_path,
                    profile,
                },
                members: snapshot.into_owned(),
            },
            appointments,
        })
    }

    fn parse_events<T>(
        self,
        mut parse: impl FnMut(&str, &str, &str) -> Option<T>,
        still_current: impl Fn() -> bool,
    ) -> Result<Vec<T>, InvalidMembership> {
        let mut events = Vec::with_capacity(self.appointments.len());
        for row in self.appointments {
            if !still_current() {
                return Err(InvalidMembership);
            }
            let data = row.calendar_data.as_deref().ok_or(InvalidMembership)?;
            events.push(parse(&row.name, &row.etag, data).ok_or(InvalidMembership)?);
        }
        still_current().then_some(events).ok_or(InvalidMembership)
    }
}

#[derive(PartialEq, Eq)]
enum MemberRows<'a> {
    Report(Report<'a>),
    Inventory(CalendarProfile),
}

fn read_members(
    home: &Home<'_>,
    collection: &str,
    rows: MemberRows<'_>,
    xml: &[u8],
) -> Result<Vec<MemberRow>, InvalidMembership> {
    parse_rows(home, collection, rows, xml).ok_or(InvalidMembership)
}

fn parse_rows(
    home: &Home<'_>,
    collection: &str,
    rows: MemberRows<'_>,
    xml: &[u8],
) -> Option<Vec<MemberRow>> {
    let with_content = matches!(
        rows,
        MemberRows::Report(Report::EventFiles | Report::ManagedTask(_))
    );
    // Enforce the wire limit before XML 1.0 line-end normalization.
    // A literal CR beside a reference can otherwise survive in roxmltree.
    // Numeric references to CR must reach the parser unchanged.
    if xml.len() > MAX_INVENTORY_BYTES {
        return None;
    }
    let normalized;
    let input = if with_content && xml.contains(&b'\r') {
        normalized = std::str::from_utf8(xml)
            .ok()?
            .replace("\r\n", "\n")
            .replace('\r', "\n");
        normalized.as_bytes()
    } else {
        xml
    };
    let doc = multistatus::document(input, MAX_INVENTORY_BYTES, with_content)?;
    let root = doc.root_element();
    let max_rows = match rows {
        MemberRows::Report(_) => MAX_REPORT_ROWS,
        MemberRows::Inventory(_) => 2 * MAX_REPORT_ROWS + 1,
    };
    if !root.has_tag_name((DAV, "multistatus"))
        || !container(root)
        || elements(root).nth(max_rows).is_some()
    {
        return None;
    }

    let mut members = Vec::new();
    let mut seen_parent = false;
    for response in elements(root) {
        if !response.has_tag_name((DAV, "response")) || elements(response).nth(1).is_none() {
            return None;
        }
        let href = leaf(unique(response, (DAV, "href"))?)?;
        let path = home.path_for(href)?;
        let name = path.strip_prefix(collection)?;
        let is_parent = name.is_empty();
        let properties = Properties::parse(
            response,
            if is_parent {
                parent_property
            } else {
                member_property
            },
        )?;
        if is_parent {
            let MemberRows::Inventory(profile) = rows else {
                return None;
            };
            if seen_parent || !valid_parent(home, &properties, profile) {
                return None;
            }
            seen_parent = true;
        } else {
            if !valid_metadata(&properties, false) {
                return None;
            }
            let name = canonical_member_name(name)?;
            let etag = leaf(properties.get(DAV, "getetag")?)?;
            let calendar_data = if with_content {
                let node = properties.get(CAL, "calendar-data")?;
                if !node.children().all(|child| child.is_text()) {
                    return None;
                }
                let content = node.text()?;
                if content.len() > 128 * 1024 || content.trim().is_empty() {
                    return None;
                }
                Some(content.to_owned())
            } else {
                None
            };
            members.push(MemberRow {
                calendar_data,
                name,
                etag: etag.to_owned(),
            });
        }
    }
    // A nested lookalike in a resource type or privilege is not data.
    let expected = if with_content { members.len() } else { 0 };
    let actual = doc
        .descendants()
        .filter(|n| n.has_tag_name((CAL, "calendar-data")))
        .count();
    (actual == expected && seen_parent == matches!(rows, MemberRows::Inventory(_)))
        .then_some(members)
}

fn member_property(name: Name<'_>) -> bool {
    matches!(
        name,
        (CAL, "calendar-data")
            | (
                DAV,
                "getetag" | "resourcetype" | "current-user-privilege-set"
            )
    )
}

fn container(node: Element<'_>) -> bool {
    elements(node).next().is_some() || empty(node)
}

fn parent_property(name: Name<'_>) -> bool {
    member_property(name) || multistatus::home_property(name)
}

// Parent metadata is optional in this ETag request. It cannot grant
// access or contradict either of the independent calendar home checks.
fn valid_parent(home: &Home<'_>, properties: &Properties<'_>, profile: CalendarProfile) -> bool {
    use super::multistatus::INV;
    let combined = profile == CalendarProfile::Combined;
    let href = |node| {
        only(node)
            .filter(|n| n.has_tag_name((DAV, "href")))
            .and_then(leaf)
    };
    valid_metadata(properties, true)
        && properties.entries().all(|(name, status, node)| {
            match (name, status) {
                ((DAV, "current-user-principal" | "principal-URL" | "owner"), 200) => {
                    href(node).is_some_and(|uri| home.owns(uri))
                }
                ((CAL, "calendar-home-set"), 200) => href(node)
                    .and_then(|uri| home.path_for(uri))
                    .is_some_and(|path| path == format!("{}/Calendar/", home.principal)),
                ((DAV, "acl"), 200) => eligibility::private(home, node) == Some(true),
                ((DAV, "current-user-privilege-set"), 200) => {
                    eligibility::privileges(node).is_some_and(|set| set.contains(&(DAV, "read")))
                }
                ((DAV, "resourcetype"), 200) => eligibility::markers(node).is_some_and(|set| {
                    set.iter().all(|marker| {
                        matches!(
                            *marker,
                            (DAV, "collection")
                                | (CAL, "calendar")
                                | (eligibility::GROUP, "vevent-collection")
                        ) || (combined && *marker == (eligibility::GROUP, "vtodo-collection"))
                    })
                }),
                ((CAL, "supported-calendar-component-set"), 200) => {
                    eligibility::components(properties).is_some_and(|set| {
                        set.contains("VEVENT") && set.contains("VTODO") == combined
                    })
                }
                ((CAL, "schedule-calendar-transp"), 200) => {
                    only(node).is_some_and(|n| n.has_tag_name((CAL, "transparent")) && empty(n))
                }
                ((INV, "calendar-show-alarms"), 200) => leaf(node) == Some("true"),
                (
                    (
                        INV,
                        "notify-on-personal-modifications"
                        | "notify-on-external-modifications"
                        | "notify-user-on-personal-modifications",
                    ),
                    200,
                ) => leaf(node) == Some("false"),
                ((DAV, "displayname"), 200) => eligibility::display_name(properties).is_some(),
                ((DAV, "resource-id"), 200) => leaf(node).is_some_and(|id| !id.is_empty()),
                ((_, "source"), 404) => properties.subscription_absent(),
                ((DAV, "getetag"), _) => true, // Already checked by valid_metadata.
                _ => false,
            }
        })
}

fn valid_metadata(properties: &Properties<'_>, is_parent: bool) -> bool {
    properties
        .entries()
        .all(|(name, status, node)| match (name, status) {
            ((CAL, "calendar-data"), 200) => !is_parent,
            ((DAV, "getetag"), 200) => {
                leaf(node).is_some_and(|value| strong_etag(value) || is_parent && value.is_empty())
            }
            ((DAV, "getetag"), 404) if is_parent => empty(node),
            ((DAV, "resourcetype"), 200) => valid_resource_type(node, is_parent),
            ((DAV, "current-user-privilege-set"), 200) => {
                container(node)
                    && elements(node).all(|entry| {
                        entry.has_tag_name((DAV, "privilege"))
                            && only(entry).is_some_and(|marker| {
                                marker.tag_name().namespace().is_some() && empty(marker)
                            })
                    })
            }
            (name, _) if is_parent => multistatus::home_property(name),
            _ => false,
        })
}

// The inventory asks only for getetag. If the server adds a resource type,
// its markers must agree with the calendar collection and its members.
fn valid_resource_type(node: Element<'_>, is_parent: bool) -> bool {
    if !container(node)
        || !elements(node).all(|marker| marker.tag_name().namespace().is_some() && empty(marker))
    {
        return false;
    }
    let collection = (DAV, "collection");
    let calendar = (CAL, "calendar");
    if is_parent {
        unique(node, collection).is_some() && unique(node, calendar).is_some()
    } else {
        !elements(node).any(|child| child.has_tag_name(collection) || child.has_tag_name(calendar))
    }
}
