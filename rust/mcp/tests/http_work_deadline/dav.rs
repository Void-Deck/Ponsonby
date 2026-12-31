// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use roxmltree::Document;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, timeout};
use tokio_rustls::TlsAcceptor;

use super::tls_material;

pub(super) const MAILBOX: &str = "fixture-owner@example.invalid";
pub(super) const PASSWORD: &str = "synthetic-dav-password";
pub(super) const COLLECTION: &str = "fixture-calendar";
pub(super) const TITLE: &str = "Inspect the fixture mosaic";
pub(super) const DESCRIPTION: &str = "Synthetic description that must remain private";
const PRINCIPAL: &str = "/SOGo/dav/fixture-owner%40example.invalid/";
const HOME: &str = "/SOGo/dav/fixture-owner%40example.invalid/Calendar/";
const DAV: &str = "DAV:";
const CALDAV: &str = "urn:ietf:params:xml:ns:caldav";
const RESOURCE: &str = "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype>";
const ETAG: &str = "\"task-1\"";
const IO_LIMIT: Duration = Duration::from_secs(4);

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Exchange {
    Home,
    Collection,
    Inventory,
    EventMembership,
    TaskMembership,
    TaskContent,
    TaskProperties,
    Delete,
    TaskAbsence,
}

struct PendingGate {
    reached: oneshot::Sender<Instant>,
    released: oneshot::Receiver<()>,
}

pub(super) struct ResponseGate {
    exchange: Exchange,
    reached: oneshot::Receiver<Instant>,
    release: oneshot::Sender<()>,
}

impl ResponseGate {
    pub(super) async fn reached(&mut self) -> Instant {
        timeout(IO_LIMIT, &mut self.reached)
            .await
            .unwrap_or_else(|_| panic!("signed request did not reach DAV {:?}", self.exchange))
            .unwrap_or_else(|_| panic!("DAV peer dropped gate for {:?}", self.exchange))
    }

    pub(super) fn release(self) {
        let _ = self.release.send(());
    }
}

pub(super) struct DavPeer {
    pub(super) port: u16,
    pub(super) ca_pem: String,
    gates: Arc<Mutex<HashMap<Exchange, PendingGate>>>,
    #[allow(
        dead_code,
        reason = "the signed mutation suite inspects deletion attempts"
    )]
    fixture: Arc<Responses>,
    listener: JoinHandle<()>,
}

impl DavPeer {
    pub(super) async fn start(name: &str, uid: &str) -> Self {
        Self::start_peer(name, uid, false).await
    }

    #[allow(
        dead_code,
        reason = "the signed mutation suite uses a writable DAV peer"
    )]
    pub(super) async fn with_deletion(name: &str, uid: &str) -> Self {
        Self::start_peer(name, uid, true).await
    }

    #[allow(
        dead_code,
        reason = "the signed mutation suite inspects deletion attempts"
    )]
    pub(super) fn deletions(&self) -> usize {
        self.fixture.deletions.load(Ordering::Relaxed)
    }

    async fn start_peer(name: &str, uid: &str, can_delete: bool) -> Self {
        let collection = format!("{HOME}{COLLECTION}/");
        let task_href = format!("{collection}{name}");
        let managed_marker = if can_delete {
            "X-PONSONBY-TASK:1\r\n"
        } else {
            ""
        };
        let task_calendar = format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//HTTP deadline fixture//EN\r\n\
             BEGIN:VTODO\r\nUID:{uid}\r\nDTSTAMP:20261101T000000Z\r\nCLASS:PRIVATE\r\n\
             SUMMARY:{TITLE}\r\nDESCRIPTION:{DESCRIPTION}\r\nSTATUS:NEEDS-ACTION\r\n\
             {managed_marker}END:VTODO\r\nEND:VCALENDAR\r\n"
        );
        let metadata = collection_row(&collection, can_delete);
        let fixture = Arc::new(Responses {
            home: multistatus(&[home_row(), metadata.clone()]),
            collection_metadata: multistatus(&[metadata]),
            inventory: multistatus(&[row(&collection, RESOURCE), task_row(&task_href, "")]),
            empty_inventory: multistatus(&[row(&collection, RESOURCE)]),
            task_href: task_href.clone(),
            event_membership: multistatus(&[]),
            task_membership: multistatus(&[task_row(&task_href, "")]),
            task_properties: multistatus(&[task_row(
                &task_href,
                concat!(
                    "<d:current-user-privilege-set><d:privilege><d:read/></d:privilege>",
                    "<d:privilege><d:write-content/></d:privilege></d:current-user-privilege-set>"
                ),
            )]),
            task_content: multistatus(&[task_row(
                &task_href,
                &format!("<c:calendar-data><![CDATA[{task_calendar}]]></c:calendar-data>"),
            )]),
            uid: uid.to_owned(),
            collection,
            can_delete,
            present: AtomicBool::new(true),
            deletions: AtomicUsize::new(0),
            connections: AtomicUsize::new(0),
        });
        let (server, _, _, _, ca_pem) = tls_material::material_with_ca();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind private DAV fixture");
        let port = listener.local_addr().expect("DAV fixture address").port();
        let acceptor = TlsAcceptor::from(server);
        let gates = Arc::new(Mutex::new(HashMap::new()));
        let peer_gates = Arc::clone(&gates);
        let peer_fixture = Arc::clone(&fixture);
        let listener = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    next = listener.accept() => {
                        let (socket, _) = next.expect("accept private DAV connection");
                        peer_fixture.connections.fetch_add(1, Ordering::Relaxed);
                        connections.spawn(serve(socket, acceptor.clone(), Arc::clone(&peer_fixture), Arc::clone(&peer_gates)));
                    }
                    Some(connection) = connections.join_next(), if !connections.is_empty() => {
                        connection.expect("DAV fixture handled a valid request");
                    }
                }
            }
        });
        Self {
            port,
            ca_pem,
            gates,
            fixture,
            listener,
        }
    }

    #[allow(
        dead_code,
        reason = "the installed capability check observes DAV connections"
    )]
    pub(super) fn connections(&self) -> usize {
        self.fixture.connections.load(Ordering::Relaxed)
    }

    pub(super) fn hold(&self, exchange: Exchange) -> ResponseGate {
        let (reached, observed) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let previous = self
            .gates
            .lock()
            .unwrap()
            .insert(exchange, PendingGate { reached, released });
        assert!(previous.is_none(), "only one waiting gate per DAV exchange");
        ResponseGate {
            exchange,
            reached: observed,
            release,
        }
    }
}

impl Drop for DavPeer {
    fn drop(&mut self) {
        self.listener.abort();
    }
}

struct Responses {
    collection: String,
    uid: String,
    home: String,
    collection_metadata: String,
    inventory: String,
    empty_inventory: String,
    task_href: String,
    event_membership: String,
    task_membership: String,
    task_properties: String,
    task_content: String,
    can_delete: bool,
    present: AtomicBool,
    deletions: AtomicUsize,
    connections: AtomicUsize,
}

const MULTI_STATUS: &str = "207 Multi-Status";

impl Responses {
    fn response(&self, request: &Request) -> (Exchange, &'static str, &str) {
        let Request {
            method,
            path,
            body,
            depth,
            if_match,
        } = request;
        if method == "DELETE" {
            self.deletions.fetch_add(1, Ordering::Relaxed);
            assert!(
                self.can_delete,
                "read-only fixture cannot receive a deletion"
            );
            assert_eq!(
                path, &self.task_href,
                "delete only the reviewed direct member"
            );
            assert!(if_match.as_deref() == Some(ETAG) && body.is_empty());
            assert!(
                self.present.swap(false, Ordering::Relaxed),
                "duplicate deletion"
            );
            return (Exchange::Delete, "204 No Content", "");
        }
        let document = Document::parse(body).expect("well-formed fixture DAV query");
        let has = |ns, tag| {
            document
                .descendants()
                .any(|node| node.has_tag_name((ns, tag)))
        };
        assert!(!has(DAV, "allprop") && !has(DAV, "propname"));
        let requests_data = has(CALDAV, "calendar-data");
        if method == "PROPFIND" && path == HOME {
            assert!(has(DAV, "acl") && !requests_data);
            return (Exchange::Home, MULTI_STATUS, &self.home);
        }
        let present = self.present.load(Ordering::Relaxed);
        if method == "PROPFIND" && path == &self.task_href {
            assert_eq!(depth.as_deref(), Some("0"));
            assert!(self.can_delete && has(DAV, "getetag") && !requests_data);
            return if present {
                (
                    Exchange::TaskProperties,
                    MULTI_STATUS,
                    &self.task_properties,
                )
            } else {
                (Exchange::TaskAbsence, "404 Not Found", "")
            };
        }
        assert_eq!(path, &self.collection);
        if method == "PROPFIND" {
            assert!(!requests_data);
            if depth.as_deref() == Some("0") {
                return (
                    Exchange::Collection,
                    MULTI_STATUS,
                    &self.collection_metadata,
                );
            }
            assert!(has(DAV, "getetag"));
            let inventory = if present {
                &self.inventory
            } else {
                &self.empty_inventory
            };
            return (Exchange::Inventory, MULTI_STATUS, inventory);
        }
        assert_eq!(method, "REPORT");
        assert!(has(DAV, "getetag"));
        let selects = |component| {
            document.descendants().any(|node| {
                node.has_tag_name((CALDAV, "comp-filter"))
                    && node.attribute("name") == Some(component)
            })
        };
        if selects("VTODO") {
            if requests_data {
                assert!(document.descendants().any(|node| {
                    node.has_tag_name((CALDAV, "text-match"))
                        && node.text() == Some(self.uid.as_str())
                }));
                return (
                    Exchange::TaskContent,
                    MULTI_STATUS,
                    if present {
                        &self.task_content
                    } else {
                        &self.event_membership
                    },
                );
            }
            return (
                Exchange::TaskMembership,
                MULTI_STATUS,
                if present {
                    &self.task_membership
                } else {
                    &self.event_membership
                },
            );
        }
        assert!(selects("VEVENT") && !requests_data);
        (
            Exchange::EventMembership,
            MULTI_STATUS,
            &self.event_membership,
        )
    }
}

async fn serve(
    socket: TcpStream,
    acceptor: TlsAcceptor,
    fixture: Arc<Responses>,
    gates: Arc<Mutex<HashMap<Exchange, PendingGate>>>,
) {
    let Ok(Ok(stream)) = timeout(IO_LIMIT, acceptor.accept(socket)).await else {
        return;
    };
    let mut stream = BufReader::new(stream);
    let request = timeout(IO_LIMIT, read_request(&mut stream))
        .await
        .expect("read fixture DAV request within its I/O bound");
    let (exchange, status, response) = fixture.response(&request);
    let gate = gates.lock().unwrap().remove(&exchange);
    if let Some(gate) = gate {
        let _ = gate.reached.send(Instant::now());
        let _ = gate.released.await;
    }
    let media_type = if status == MULTI_STATUS {
        "Content-Type: application/xml; charset=UTF-8\r\n"
    } else {
        ""
    };
    let wire = format!(
        "HTTP/1.1 {status}\r\n{media_type}Connection: close\r\nContent-Length: {}\r\n\r\n{response}",
        response.len()
    );
    // The request under test can close its socket before the delayed response.
    let mut stream = stream.into_inner();
    let _ = timeout(IO_LIMIT, async {
        stream.write_all(wire.as_bytes()).await?;
        stream.shutdown().await
    })
    .await;
}

struct Request {
    method: String,
    path: String,
    body: String,
    depth: Option<String>,
    if_match: Option<String>,
}

async fn read_request(
    stream: &mut BufReader<tokio_rustls::server::TlsStream<TcpStream>>,
) -> Request {
    let mut line = String::new();
    stream.read_line(&mut line).await.unwrap();
    let parts = line.split_ascii_whitespace().collect::<Vec<_>>();
    let [method, path, "HTTP/1.1"] = *parts.as_slice() else {
        panic!("expected one HTTP/1.1 request");
    };
    let (method, path) = (method.to_owned(), path.to_owned());
    let authorization = format!("Basic {}", STANDARD.encode(format!("{MAILBOX}:{PASSWORD}")));
    let mut authenticated = false;
    let mut length = None;
    let mut depth = None;
    let mut if_match = None;
    for _ in 0..32 {
        line.clear();
        stream.read_line(&mut line).await.unwrap();
        if line == "\r\n" {
            break;
        }
        let (name, value) = line.split_once(':').expect("DAV header");
        if name.eq_ignore_ascii_case("content-length") {
            length = Some(value.trim().parse::<usize>().expect("DAV body length"));
        }
        if name.eq_ignore_ascii_case("authorization") {
            authenticated = value.trim() == authorization;
        }
        if name.eq_ignore_ascii_case("depth") {
            depth = Some(value.trim().to_owned());
        }
        if name.eq_ignore_ascii_case("if-match") {
            if_match = Some(value.trim().to_owned());
        }
    }
    assert!(authenticated && line == "\r\n");
    let length = if method == "DELETE" {
        length.unwrap_or(0)
    } else {
        length.expect("DAV body length")
    };
    assert!(length < 4096 && (length > 0 || method == "DELETE"));
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.unwrap();
    Request {
        method,
        path,
        body: String::from_utf8(body).expect("UTF-8 DAV query"),
        depth,
        if_match,
    }
}

fn row(href: &str, properties: &str) -> String {
    format!(
        "<d:response><d:href>{href}</d:href><d:propstat><d:prop>{properties}</d:prop>\
         <d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
    )
}

fn task_row(href: &str, properties: &str) -> String {
    row(href, &format!("<d:getetag>{ETAG}</d:getetag>{properties}"))
}

fn multistatus(rows: &[String]) -> String {
    format!(
        "<?xml version='1.0' encoding='UTF-8'?>\
         <d:multistatus xmlns:d='{DAV}' xmlns:c='{CALDAV}' xmlns:cs='http://calendarserver.org/ns/' \
         xmlns:i='urn:inverse:params:xml:ns:inverse-dav'>{}</d:multistatus>",
        rows.join("")
    )
}

fn identities() -> String {
    let owner = format!("<d:href>{PRINCIPAL}</d:href>");
    format!(
        "<d:owner>{owner}</d:owner><d:current-user-principal>{owner}</d:current-user-principal>\
         <d:principal-URL>{owner}</d:principal-URL><c:calendar-home-set><d:href>{HOME}</d:href></c:calendar-home-set>"
    )
}

fn home_row() -> String {
    let identity = identities();
    let read = "<d:privilege><d:read/></d:privilege>";
    let privileges = format!("<d:current-user-privilege-set>{read}</d:current-user-privilege-set>");
    row(
        HOME,
        &format!("{identity}<d:resourcetype><d:collection/></d:resourcetype>{privileges}"),
    )
}

fn collection_row(collection: &str, can_delete: bool) -> String {
    let identity = identities();
    let owner = format!("<d:href>{PRINCIPAL}</d:href>");
    let read = "<d:privilege><d:read/></d:privilege>";
    let write = if can_delete {
        "<d:privilege><d:write/></d:privilege><d:privilege><d:bind/></d:privilege><d:privilege><d:unbind/></d:privilege>"
    } else {
        ""
    };
    let privileges =
        format!("<d:current-user-privilege-set>{read}{write}</d:current-user-privilege-set>");
    let selected = row(
        collection,
        &format!(
            "{identity}{RESOURCE}{privileges}<d:acl><d:ace><d:principal>{owner}</d:principal>\
             <d:grant>{read}{write}</d:grant></d:ace></d:acl><d:displayname>Fixture notebook</d:displayname>\
             <c:supported-calendar-component-set><c:comp name='VEVENT'/><c:comp name='VTODO'/></c:supported-calendar-component-set>\
             <c:schedule-calendar-transp><c:transparent/></c:schedule-calendar-transp>\
             <i:calendar-show-alarms>true</i:calendar-show-alarms>\
             <i:notify-on-personal-modifications>false</i:notify-on-personal-modifications>\
             <i:notify-on-external-modifications>false</i:notify-on-external-modifications>\
             <i:notify-user-on-personal-modifications>false</i:notify-user-on-personal-modifications>"
        ),
    );
    let source_absent = "<d:propstat><d:prop><cs:source/></d:prop><d:status>HTTP/1.1 404 Not Found</d:status></d:propstat>";
    selected.replace("</d:response>", &format!("{source_absent}</d:response>"))
}
