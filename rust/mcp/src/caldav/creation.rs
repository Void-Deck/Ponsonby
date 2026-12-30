// SPDX-License-Identifier: AGPL-3.0-only

//! Collection-only SOGo setup. The browser owns authorization and durable attempts.

use std::{collections::BTreeSet, time::Duration};

use http_body_util::{BodyExt as _, Full, Limited};
use hyper::{Request, StatusCode, body::Bytes, header};
use unicode_normalization::UnicodeNormalization as _;

use super::{
    CalDavAccount, CalendarChoice, DiscoveryPolicy, Home, credential,
    eligibility::{self, GROUP},
    multistatus::{self as xml, CAL, DAV, INV, Properties},
    transport,
};
use crate::{mailcow_https::Exchange, request_budget};

pub(crate) const CALENDAR_NAME: &str = "Ponsonby";
const MAX_METADATA: usize = 128 * 1024;
const SETTINGS: [(&str, &str); 5] = [
    (CAL, "schedule-calendar-transp"),
    (INV, "calendar-show-alarms"),
    (INV, "notify-on-personal-modifications"),
    (INV, "notify-on-external-modifications"),
    (INV, "notify-user-on-personal-modifications"),
];

impl CalDavAccount<'_> {
    /// A reliable home inventory and bind permission are required even if no calendar was selectable.
    pub(crate) async fn can_create_calendar(&self, current: &impl Fn() -> bool) -> Option<bool> {
        self.can_provision_calendar(false, current).await
    }

    /// An ordinary event calendar cannot serve as a managed task list.
    /// The inventory still has to prove a fresh target and creation rights.
    pub(crate) async fn can_provision_calendar(
        &self,
        needs_managed_tasks: bool,
        current: &impl Fn() -> bool,
    ) -> Option<bool> {
        let home = self.setup_home()?;
        if !current() {
            return None;
        }
        let bytes =
            transport::read_observing(self, &home, transport::ReadRequest::Home, || {}, current)
                .await?;
        if !current() {
            return None;
        }
        // Establish eligibility independently of the stricter creation inventory.
        let policy = DiscoveryPolicy {
            unrestricted_history: true,
            write: true,
            confirmed_combined: None,
        };
        let choices = xml::read(&home, &bytes, policy)?;
        Some(
            (needs_managed_tasks || choices.options.is_empty())
                && reliable_inventory(&home, &bytes).is_some(),
        )
    }

    /// The caller has already recorded a durable attempt. No result from this
    /// sequence grants consent. All writes use a single fresh native address.
    pub(crate) async fn create_calendar(
        &self,
        child: &str,
        current: &impl Fn() -> bool,
    ) -> Option<()> {
        let home = self.setup_home()?;
        if child.len() != 32
            || !child
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return None;
        }
        let policy = DiscoveryPolicy {
            unrestricted_history: true,
            write: true,
            confirmed_combined: Some(child),
        };
        let path = format!("{}{child}/", home.path);
        setup_request(self, &home, &path, Step::CheckAbsent, current).await?;
        setup_request(self, &home, &path, Step::Create, current).await?;
        let bytes = setup_request(self, &home, &path, Step::Read, current).await?;
        verify_target(&home, child, &bytes, policy, false, true)?;
        setup_request(self, &home, &path, Step::RestrictAcl, current).await?;
        let bytes = setup_request(self, &home, &path, Step::WriteSettings, current).await?;
        let doc = xml::document(&bytes, MAX_METADATA, false)?;
        let row = exact_row(&home, child, &doc)?;
        let props = Properties::parse(row, |key| SETTINGS.contains(&key))?;
        if SETTINGS
            .iter()
            .any(|&(ns, key)| props.get(ns, key).is_none())
        {
            return None;
        }
        let bytes = setup_request(self, &home, &path, Step::Read, current).await?;
        verify_target(&home, child, &bytes, policy, true, true)?;
        current().then_some(())
    }

    /// Ponsonby retained only an authenticated digest of the target.
    /// Resolve that digest against exact DAV children without choosing by name.
    pub(crate) async fn find_setup_child(
        &self,
        matches_target: impl Fn(&str) -> bool,
        current: &impl Fn() -> bool,
    ) -> Option<String> {
        let home = self.setup_home()?;
        if !current() {
            return None;
        }
        let bytes =
            transport::read_observing(self, &home, transport::ReadRequest::Home, || {}, current)
                .await?;
        let doc = xml::document(&bytes, super::MAX_HOME_BYTES, false)?;
        let root = doc.root_element();
        if !root.has_tag_name((DAV, "multistatus")) || xml::elements(root).count() > 129 {
            return None;
        }
        let base = format!("{}/Calendar/", home.principal);
        let mut child = None;
        for row in xml::elements(root) {
            if !row.has_tag_name((DAV, "response")) {
                return None;
            }
            let href = xml::leaf(xml::unique(row, (DAV, "href"))?)?;
            let Some(path) = home.path_for(href) else {
                continue;
            };
            let Some(id) = path
                .strip_prefix(&base)
                .map(|path| path.strip_suffix('/').unwrap_or(path))
            else {
                continue;
            };
            if xml::selectable(id) && matches_target(id) {
                if child.is_some() || !href.ends_with(&format!("/{id}/")) {
                    return None;
                }
                child = Some(id.to_owned());
            }
        }
        current().then_some(child)?
    }

    pub(crate) async fn verify_setup_target(
        &self,
        child: &str,
        require_write: bool,
        current: &impl Fn() -> bool,
        missing: &impl Fn(),
    ) -> Option<()> {
        let home = self.setup_home()?;
        if !xml::selectable(child) {
            return None;
        }
        let path = format!("{}{child}/", home.path);
        let bytes = setup_request(self, &home, &path, Step::Verify(missing), current).await?;
        let policy = DiscoveryPolicy {
            unrestricted_history: true,
            write: require_write,
            confirmed_combined: Some(child),
        };
        verify_target(&home, child, &bytes, policy, true, false)?;
        current().then_some(())
    }

    pub(crate) async fn verify_existing_target(
        &self,
        child: &CalendarChoice,
        policy: DiscoveryPolicy<'_>,
        current: &impl Fn() -> bool,
        missing: &impl Fn(),
    ) -> Option<()> {
        let home = self.setup_home()?;
        if !xml::selectable(&child.collection)
            || child.combined
            || policy.confirmed_combined.is_some()
        {
            return None;
        }
        let path = format!("{}{}/", home.path, child.collection);
        let bytes = setup_request(self, &home, &path, Step::Verify(missing), current).await?;
        let doc = xml::document(&bytes, MAX_METADATA, false)?;
        let row = exact_row(&home, &child.collection, &doc)?;
        let props = Properties::parse(row, xml::home_property)?;
        let (verified, issues) =
            eligibility::classify(&home, &child.collection, &props, policy, false).ok()??;
        (issues.is_empty() && verified == *child && current()).then_some(())
    }

    fn setup_home(&self) -> Option<Home<'_>> {
        if self.roots.is_empty() || self.port == 0 || !credential(self.password) {
            return None;
        }
        Home::new(self.origin, self.username)
    }
}

fn reliable_inventory(home: &Home<'_>, bytes: &[u8]) -> Option<()> {
    let doc = xml::document(bytes, super::MAX_HOME_BYTES, false)?;
    let base = format!("{}/Calendar/", home.principal);
    let mut seen_home = false;
    let mut ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    for row in xml::elements(doc.root_element()) {
        let href = xml::leaf(xml::unique(row, (DAV, "href"))?)?;
        let path = home.path_for(href)?;
        let props = Properties::parse(row, xml::home_property)?;
        if path == base {
            eligibility::verify_home(home, &props)?;
            let privileges =
                eligibility::privileges(props.get(DAV, "current-user-privilege-set")?)?;
            if seen_home || !privileges.contains(&(DAV, "bind")) {
                return None;
            }
            seen_home = true;
            continue;
        }
        let id = path.strip_prefix(&base)?.strip_suffix('/')?;
        if id.is_empty()
            || id.len() > 128
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            || !href.ends_with(&format!("/{id}/"))
            || !ids.insert(id.to_owned())
        {
            return None;
        }
        eligibility::check_owner(home, &props).ok()?;
        let name = eligibility::display_name(&props)?;
        if name
            .nfkc()
            .collect::<String>()
            .eq_ignore_ascii_case(CALENDAR_NAME)
            || !props.subscription_absent()
        {
            return None;
        }
        let types = eligibility::markers(props.get(DAV, "resourcetype")?)?;
        let scheduling = |name: &str| {
            id.eq_ignore_ascii_case(name)
                || (name == "outbox" && id.eq_ignore_ascii_case("personal"))
        };
        let recognized = types.iter().all(|&tag| {
            matches!(
                tag,
                (DAV, "collection")
                    | (CAL, "calendar")
                    | (GROUP, "vevent-collection" | "vtodo-collection")
            ) || tag == (CAL, "schedule-inbox") && scheduling("inbox")
                || tag == (CAL, "schedule-outbox") && scheduling("outbox")
        });
        let calendar = types.contains(&(CAL, "calendar"))
            || types.contains(&(CAL, "schedule-inbox"))
            || types.contains(&(CAL, "schedule-outbox"));
        let kinds = eligibility::components(&props)?;
        if !recognized
            || !calendar
            || !types.contains(&(DAV, "collection"))
            || !(kinds.contains("VEVENT") || kinds.contains("VTODO"))
        {
            return None;
        }
        if xml::selectable(id) && kinds.contains("VEVENT") {
            if !names.insert(name.nfc().collect::<String>().to_lowercase()) {
                return None;
            }
            eligibility::private(home, props.get(DAV, "acl")?)?;
            eligibility::privileges(props.get(DAV, "current-user-privilege-set")?)?;
            let transparency = xml::only(props.get(CAL, "schedule-calendar-transp")?)?;
            if !(transparency.has_tag_name((CAL, "transparent"))
                || transparency.has_tag_name((CAL, "opaque")))
                || !xml::empty(transparency)
                || SETTINGS[1..].iter().any(|&(ns, name)| {
                    !matches!(
                        props.get(ns, name).and_then(xml::leaf),
                        Some("true" | "false")
                    )
                })
            {
                return None;
            }
        }
    }
    seen_home.then_some(())
}

fn exact_row<'a>(
    home: &Home<'_>,
    child: &str,
    doc: &'a roxmltree::Document<'a>,
) -> Option<xml::Element<'a>> {
    let root = doc.root_element();
    let row = xml::only(root)?;
    if !root.has_tag_name((DAV, "multistatus")) || !row.has_tag_name((DAV, "response")) {
        return None;
    }
    let href = xml::leaf(xml::unique(row, (DAV, "href"))?)?;
    let path = format!("{}/Calendar/{child}/", home.principal);
    (href.ends_with(&format!("/{child}/")) && home.path_for(href)? == path).then_some(row)
}

fn verify_target(
    home: &Home<'_>,
    child: &str,
    bytes: &[u8],
    policy: DiscoveryPolicy<'_>,
    configured: bool,
    require_created_name: bool,
) -> Option<()> {
    let doc = xml::document(bytes, MAX_METADATA, false)?;
    let row = exact_row(home, child, &doc)?;
    let props = Properties::parse(row, xml::home_property)?;
    let (choice, issues) = eligibility::classify(home, child, &props, policy, false).ok()??;
    if !choice.combined
        || (require_created_name && choice.name != CALENDAR_NAME)
        || issues.iter().any(|issue| {
            configured
                || matches!(
                    issue,
                    super::CalendarIssue::Permissions | super::CalendarIssue::Tasks
                )
        })
    {
        return None;
    }
    Some(())
}

enum Step<'a> {
    CheckAbsent,
    Create,
    Read,
    Verify(&'a dyn Fn()),
    RestrictAcl,
    WriteSettings,
}

async fn setup_request(
    account: &CalDavAccount<'_>,
    home: &Home<'_>,
    path: &str,
    step: Step<'_>,
    current: &impl Fn() -> bool,
) -> Option<Bytes> {
    use StatusCode as Code;
    let (method, status, body, limit) = match step {
        Step::CheckAbsent => (
            "PROPFIND",
            Code::NOT_FOUND,
            transport::PROPERTIES,
            MAX_METADATA,
        ),
        Step::Create => (
            "MKCALENDAR",
            Code::CREATED,
            concat!(
                r#"<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">"#,
                "<D:set><D:prop><D:displayname>Ponsonby</D:displayname></D:prop></D:set></C:mkcalendar>"
            ),
            MAX_METADATA,
        ),
        Step::Read | Step::Verify(_) => (
            "PROPFIND",
            Code::MULTI_STATUS,
            transport::PROPERTIES,
            MAX_METADATA,
        ),
        Step::RestrictAcl => (
            "REPORT",
            Code::NO_CONTENT,
            concat!(
                r#"<I:acl-query xmlns:I="urn:inverse:params:xml:ns:inverse-dav">"#,
                r#"<I:set-roles user="&lt;default&gt;"><I:None/></I:set-roles></I:acl-query>"#
            ),
            0,
        ),
        Step::WriteSettings => (
            "PROPPATCH",
            Code::MULTI_STATUS,
            concat!(
                r#"<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:I="urn:inverse:params:xml:ns:inverse-dav">"#,
                "<D:set><D:prop><C:schedule-calendar-transp><C:transparent/></C:schedule-calendar-transp>",
                "<I:calendar-show-alarms>true</I:calendar-show-alarms>",
                "<I:notify-on-personal-modifications>false</I:notify-on-personal-modifications>",
                "<I:notify-on-external-modifications>false</I:notify-on-external-modifications>",
                "<I:notify-user-on-personal-modifications>false</I:notify-user-on-personal-modifications>",
                "</D:prop></D:set></D:propertyupdate>"
            ),
            MAX_METADATA,
        ),
    };
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ACCEPT, "application/xml, text/xml")
        .header(header::CONTENT_TYPE, "application/xml; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-cache");
    if matches!(
        step,
        Step::CheckAbsent | Step::Read | Step::Verify(_) | Step::RestrictAcl
    ) {
        builder = builder.header("depth", "0");
    }
    if matches!(step, Step::Create) {
        builder = builder.header(header::IF_NONE_MATCH, "*");
    }
    let request = builder
        .body(Full::new(Bytes::from_static(body.as_bytes())))
        .ok()?;
    if !current() {
        return None;
    }
    let read = matches!(step, Step::CheckAbsent | Step::Read | Step::Verify(_));
    let request = if read {
        Exchange::Read(request)
    } else {
        Exchange::Write(request)
    };
    let response = transport::exchange(
        account,
        home,
        request,
        |send| current().then(send).flatten(),
        |response| async move {
            if let Step::Verify(missing) = step
                && response.status() == Code::NOT_FOUND
            {
                missing();
                return None;
            }
            if response.status() != status {
                return None;
            }
            if status == Code::MULTI_STATUS {
                let mut types = response.headers().get_all(header::CONTENT_TYPE).iter();
                let mut encodings = response.headers().get_all(header::CONTENT_ENCODING).iter();
                if !transport::xml_type(types.next()?.to_str().ok()?)
                    || types.next().is_some()
                    || encodings
                        .next()
                        .is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
                    || encodings.next().is_some()
                {
                    return None;
                }
            }
            let body = Limited::new(response.into_body(), limit)
                .collect()
                .await
                .ok()?;
            body.trailers().is_none().then(|| body.to_bytes())
        },
    );
    let response = tokio::time::timeout(Duration::from_secs(15), response);
    if read {
        request_budget::cancel_read(response).await?.ok()?
    } else {
        response.await.ok()?
    }
}
