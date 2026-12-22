// SPDX-License-Identifier: AGPL-3.0-only

use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, StatusCode, body::Bytes, header};
use tokio::time::timeout;

use super::{CalDavAccount, Home, MAX_HOME_BYTES, inventory::MAX_INVENTORY_BYTES};
use crate::{
    mailcow_https::{Enqueue, Exchange},
    request_budget,
};

pub(super) const PROPERTIES: &str = concat!(
    r#"<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" "#,
    r#"xmlns:I="urn:inverse:params:xml:ns:inverse-dav" xmlns:S="http://calendarserver.org/ns/"><D:prop>"#,
    "<D:resourcetype/><D:current-user-principal/><D:owner/><D:current-user-privilege-set/>",
    "<D:acl/><C:supported-calendar-component-set/><C:schedule-calendar-transp/>",
    "<I:notify-on-personal-modifications/><I:notify-on-external-modifications/>",
    "<I:notify-user-on-personal-modifications/><I:calendar-show-alarms/>",
    "<D:displayname/><S:source/></D:prop></D:propfind>"
);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Report<'a> {
    AppointmentEtags,
    TaskEtags,
    EventFiles,
    ManagedTask(super::inventory::task::TaskUid<'a>),
}

pub(super) enum ReadRequest<'a> {
    Home,
    ComponentReport(&'a str, Report<'a>),
    Inventory(&'a str),
    MemberPrivileges(&'a str),
}

impl<'a> ReadRequest<'a> {
    fn parts(self, home: &'a Home<'_>) -> (&'static str, &'a str, Bytes, usize) {
        match self {
            Self::Home => (
                "PROPFIND",
                &home.path,
                Bytes::from_static(PROPERTIES.as_bytes()),
                MAX_HOME_BYTES,
            ),
            Self::Inventory(path) => (
                "PROPFIND",
                path,
                Bytes::from_static(
                    b"<D:propfind xmlns:D=\"DAV:\"><D:prop><D:getetag/></D:prop></D:propfind>",
                ),
                MAX_INVENTORY_BYTES,
            ),
            Self::MemberPrivileges(path) => (
                "PROPFIND",
                path,
                Bytes::from_static(
                    concat!(
                        r#"<D:propfind xmlns:D="DAV:"><D:prop>"#,
                        "<D:current-user-privilege-set/><D:getetag/></D:prop></D:propfind>"
                    )
                    .as_bytes(),
                ),
                64 * 1024,
            ),
            Self::ComponentReport(path, report) => {
                // Request content only inside the component filter. An
                // If-Match GET can still return a replacement of a different type.
                let (filter, data) = match report {
                    Report::AppointmentEtags => {
                        (r#"<C:comp-filter name="VEVENT"/>"#.to_owned(), "")
                    }
                    Report::TaskEtags => (r#"<C:comp-filter name="VTODO"/>"#.to_owned(), ""),
                    Report::EventFiles => (
                        r#"<C:comp-filter name="VEVENT"/>"#.to_owned(),
                        "<C:calendar-data/>",
                    ),
                    Report::ManagedTask(uid) => (
                        format!(
                            concat!(
                                r#"<C:comp-filter name="VTODO"><C:prop-filter name="UID">"#,
                                r#"<C:text-match collation="i;octet">{}</C:text-match>"#,
                                "</C:prop-filter></C:comp-filter>"
                            ),
                            uid.as_str()
                        ),
                        "<C:calendar-data/>",
                    ),
                };
                let query = format!(
                    concat!(
                        r#"<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">"#,
                        "<D:prop><D:getetag/>{}</D:prop><C:filter>",
                        r#"<C:comp-filter name="VCALENDAR">{}</C:comp-filter>"#,
                        "</C:filter></C:calendar-query>"
                    ),
                    data, filter
                );
                ("REPORT", path, Bytes::from(query), MAX_INVENTORY_BYTES)
            }
        }
    }
}

pub(super) async fn read_observing(
    account: &CalDavAccount<'_>,
    home: &Home<'_>,
    request: ReadRequest<'_>,
    missing: impl FnOnce(),
    still_current: impl FnOnce() -> bool,
) -> Option<Bytes> {
    request_budget::cancel_read(timeout(
        Duration::from_secs(15),
        fetch(account, home, request, missing, still_current),
    ))
    .await?
    .ok()?
}

async fn fetch(
    account: &CalDavAccount<'_>,
    home: &Home<'_>,
    request: ReadRequest<'_>,
    missing: impl FnOnce(),
    still_current: impl FnOnce() -> bool,
) -> Option<Bytes> {
    let member = matches!(request, ReadRequest::MemberPrivileges(_));
    let direct = !member && !matches!(request, ReadRequest::Home);
    let (method, path, body, max_bytes) = request.parts(home);
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ACCEPT, "application/xml, text/xml")
        .header(header::CONTENT_TYPE, "application/xml; charset=utf-8")
        .header("depth", if member { "0" } else { "1" })
        .body(Full::new(body))
        .ok()?;
    exchange(
        account,
        home,
        Exchange::Read(request),
        |send| still_current().then(send).flatten(),
        |response| async move {
            // A missing property inside a multistatus says nothing about
            // the collection. Only the direct request can establish absence.
            if direct && response.status() == StatusCode::NOT_FOUND {
                missing();
                return None;
            }
            let headers = response.headers();
            let mut types = headers.get_all(header::CONTENT_TYPE).iter();
            let mut encodings = headers.get_all(header::CONTENT_ENCODING).iter();
            if response.status() != StatusCode::MULTI_STATUS
                || !xml_type(types.next()?.to_str().ok()?)
                || types.next().is_some()
                || encodings
                    .next()
                    .is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
                || encodings.next().is_some()
            {
                return None;
            }
            let data = Limited::new(response.into_body(), max_bytes)
                .collect()
                .await
                .ok()?;
            data.trailers().is_none().then(|| data.to_bytes())
        },
    )
    .await
}

pub(super) async fn exchange<T, F: Future<Output = Option<T>>>(
    account: &CalDavAccount<'_>,
    home: &Home<'_>,
    mut request: Exchange,
    dispatch: impl FnOnce(Enqueue<'_>) -> Option<()>,
    consume: impl FnOnce(hyper::Response<hyper::body::Incoming>) -> F,
) -> Option<T> {
    let encoded = STANDARD.encode(format!("{}:{}", account.username, account.password));
    let mut basic = header::HeaderValue::from_str(&format!("Basic {encoded}")).ok()?;
    basic.set_sensitive(true);
    let headers = match &mut request {
        Exchange::Read(request) | Exchange::Write(request) => request.headers_mut(),
    };
    headers.insert(header::AUTHORIZATION, basic);
    home.endpoint
        .exchange(
            account.port,
            account.roots,
            std::convert::identity,
            request,
            dispatch,
            consume,
        )
        .await
}

pub(super) fn xml_type(value: &str) -> bool {
    let Ok(media) = value.parse::<mime::Mime>() else {
        return false;
    };
    let mut params = media.params();
    matches!(media.essence_str(), "text/xml" | "application/xml")
        && params
            .next()
            .is_none_or(|(k, v)| k == mime::CHARSET && v == mime::UTF_8)
        && params.next().is_none()
}

pub(super) enum MemberRequest<'a> {
    CheckAbsent,
    Put {
        previous: Option<&'a str>,
        body: String,
    },
    Remove(&'a str),
    PutTask {
        previous: Option<&'a str>,
        body: String,
    },
    RemoveTask(&'a str),
}

#[derive(PartialEq, Eq)]
pub(crate) enum Acknowledgment {
    Conflict,
    Denied,
    Accepted,
    Absent,
}

/// Only a verified resource name can be appended to a confirmed collection.
/// Consume the whole bounded acknowledgement before assigning a definite result.
pub(super) async fn member(
    account: &CalDavAccount<'_>,
    home: &Home<'_>,
    path: &str,
    action: MemberRequest<'_>,
    dispatch: impl FnOnce(Enqueue<'_>) -> Option<()>,
) -> Option<Acknowledgment> {
    use crate::calendar_membership::strong_etag;
    use MemberRequest::*;
    let builder = Request::builder().uri(path);
    let request = match &action {
        CheckAbsent => builder
            .method("PROPFIND")
            .header("depth", "0")
            .header(header::CONTENT_TYPE, "application/xml; charset=utf-8")
            .body(Full::new(Bytes::from_static(
                br#"<D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>"#,
            ))),
        Remove(etag) | RemoveTask(etag) if strong_etag(etag) => builder
            .method("DELETE")
            .header(header::IF_MATCH, *etag)
            .body(Full::new(Bytes::new())),
        Put { previous, body } | PutTask { previous, body } => {
            let conditional = match previous {
                None => builder.header(header::IF_NONE_MATCH, "*"),
                Some(etag) if strong_etag(etag) => builder.header(header::IF_MATCH, *etag),
                _ => return None,
            };
            conditional
                .method("PUT")
                .header(header::CONTENT_TYPE, "text/calendar; charset=utf-8")
                .body(Full::new(Bytes::copy_from_slice(body.as_bytes())))
        }
        _ => return None,
    }
    .ok()?;
    let read = matches!(action, CheckAbsent);
    let task = matches!(action, PutTask { .. } | RemoveTask(_));
    let request = if read {
        Exchange::Read(request)
    } else {
        Exchange::Write(request)
    };
    let response = exchange(account, home, request, dispatch, |response| async move {
        let (parts, body) = response.into_parts();
        let max_bytes = if task { 16 } else { 64 } * 1024;
        let data = Limited::new(body, max_bytes).collect().await.ok()?;
        if data.trailers().is_some() {
            return None;
        }
        use StatusCode as Code;
        match (action, parts.status) {
            (CheckAbsent, Code::NOT_FOUND) => Some(Acknowledgment::Absent),
            (CheckAbsent, _) => None,
            (_, Code::PRECONDITION_FAILED) => Some(Acknowledgment::Conflict),
            // Ponsonby treats these as a definite refusal only for DELETE.
            // A non-successful PUT other than 412 still needs reconciliation.
            (RemoveTask(_), Code::UNAUTHORIZED | Code::FORBIDDEN) => Some(Acknowledgment::Denied),
            (RemoveTask(_), Code::NOT_FOUND) => Some(Acknowledgment::Absent),
            (Remove(_) | RemoveTask(_), Code::OK | Code::NO_CONTENT)
            | (
                PutTask {
                    previous: Some(_), ..
                },
                Code::OK | Code::NO_CONTENT,
            )
            | (PutTask { previous: None, .. }, Code::CREATED) => Some(Acknowledgment::Accepted),
            (Put { previous, .. }, status) => {
                let valid = if previous.is_some() {
                    matches!(status, Code::OK | Code::NO_CONTENT)
                } else {
                    status == Code::CREATED
                };
                let mut tags = parts.headers.get_all(header::ETAG).iter();
                let tag = tags.next()?.to_str().ok()?;
                (valid && strong_etag(tag) && Some(tag) != previous && tags.next().is_none())
                    .then_some(Acknowledgment::Accepted)
            }
            _ => None,
        }
    });
    let response = timeout(Duration::from_secs(15), response);
    if read {
        request_budget::cancel_read(response).await?.ok()?
    } else {
        // Let the writer settle a possibly accepted mutation from its receipt.
        response.await.ok()?
    }
}
