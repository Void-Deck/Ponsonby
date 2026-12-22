// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use roxmltree::{Document, Node};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use crate::provider_fixture::{Check, Stage, bounded, connect, require, timeout, tls_provider};

pub const HOME: &str = "/SOGo/dav/fixture-owner%40example.invalid/Calendar/";
pub const DAV: &str = "DAV:";
pub const CALDAV: &str = "urn:ietf:params:xml:ns:caldav";
const NETWORK: &str = "DAV_WIRE";

#[derive(Clone, Copy)]
pub enum Request {
    Home,
    Inventory,
    EventMetadata,
    TaskMetadata,
    EventContent,
    TaskContent,
}

fn children<'a, 'b>(node: Node<'a, 'b>) -> Vec<Node<'a, 'b>> {
    node.children().filter(Node::is_element).collect()
}

impl Request {
    fn valid(
        self,
        path: &str,
        method: &str,
        headers: &Headers,
        body: &[u8],
        collection: &str,
        uid: &str,
    ) -> bool {
        let (expected_method, expected_path) = match self {
            Self::Home => ("PROPFIND", HOME),
            Self::Inventory => ("PROPFIND", collection),
            _ => ("REPORT", collection),
        };
        if method != expected_method
            || path != expected_path
            || headers.get("depth").map(String::as_str) != Some("1")
        {
            return false;
        }
        let Some(xml) = std::str::from_utf8(body)
            .ok()
            .and_then(|body| Document::parse(body).ok())
        else {
            return false;
        };
        let root = xml.root_element();
        let elements = children(root);
        let wants_content = matches!(self, Self::EventContent | Self::TaskContent);
        if xml.descendants().filter(Node::is_element).any(|node| {
            matches!(node.tag_name().name(), "allprop" | "propname")
                || (!wants_content && node.tag_name().name() == "calendar-data")
        }) {
            return false;
        }
        if matches!(self, Self::Home) {
            let [props] = elements.as_slice() else {
                return false;
            };
            return root.has_tag_name((DAV, "propfind"))
                && props.has_tag_name((DAV, "prop"))
                && [
                    (DAV, "acl"),
                    (CALDAV, "supported-calendar-component-set"),
                    (CALDAV, "schedule-calendar-transp"),
                ]
                .into_iter()
                .all(|tag| props.children().any(|node| node.has_tag_name(tag)));
        }
        let Some(props) = elements.first() else {
            return false;
        };
        let fields = children(*props);
        if !props.has_tag_name((DAV, "prop"))
            || fields.len() != (if wants_content { 2 } else { 1 })
            || fields
                .iter()
                .filter(|item| item.has_tag_name((DAV, "getetag")))
                .count()
                != 1
            || (wants_content
                && fields
                    .iter()
                    .filter(|item| item.has_tag_name((CALDAV, "calendar-data")))
                    .count()
                    != 1)
            || fields.iter().any(|item| {
                !children(*item).is_empty()
                    || item.text().is_some_and(|text| !text.trim().is_empty())
            })
        {
            return false;
        }
        if matches!(self, Self::Inventory) {
            return root.has_tag_name((DAV, "propfind")) && elements.len() == 1;
        }
        let [_, filter] = elements.as_slice() else {
            return false;
        };
        let calendars = children(*filter);
        let [calendar] = calendars.as_slice() else {
            return false;
        };
        let components = children(*calendar);
        let [component] = components.as_slice() else {
            return false;
        };
        let expected_component = if matches!(self, Self::EventMetadata | Self::EventContent) {
            "VEVENT"
        } else {
            "VTODO"
        };
        if !root.has_tag_name((CALDAV, "calendar-query"))
            || !filter.has_tag_name((CALDAV, "filter"))
            || !calendar.has_tag_name((CALDAV, "comp-filter"))
            || calendar.attribute("name") != Some("VCALENDAR")
            || !component.has_tag_name((CALDAV, "comp-filter"))
            || component.attribute("name") != Some(expected_component)
        {
            return false;
        }
        let filters = children(*component);
        if !matches!(self, Self::TaskContent) {
            return filters.is_empty();
        }
        let [property] = filters.as_slice() else {
            return false;
        };
        let comparisons = children(*property);
        let [comparison] = comparisons.as_slice() else {
            return false;
        };
        property.has_tag_name((CALDAV, "prop-filter"))
            && property.attribute("name") == Some("UID")
            && comparison.has_tag_name((CALDAV, "text-match"))
            && comparison.attribute("collation") == Some("i;octet")
            && matches!(comparison.attribute("negate-condition"), None | Some("no"))
            && children(*comparison).is_empty()
            && comparison.text() == Some(uid)
    }
}

type Headers = BTreeMap<String, String>;

fn read_line(input: &mut impl BufRead) -> Check<Option<String>> {
    let mut line = String::new();
    let length = input.take(8193).read_line(&mut line).stage(NETWORK)?;
    if length == 0 {
        return Ok(None);
    }
    require(line.ends_with("\r\n"), NETWORK)?;
    line.truncate(line.len() - 2);
    Ok(Some(line))
}

fn line(input: &mut impl BufRead) -> Check<String> {
    read_line(input)?.ok_or(NETWORK)
}

fn headers(input: &mut impl BufRead, expected: &[&str]) -> Check<Headers> {
    let mut result = Headers::new();
    for _ in 0..32 {
        let field = line(input)?;
        if field.is_empty() {
            return Ok(result);
        }
        let (name, value) = field.split_once(':').ok_or(NETWORK)?;
        let name = name.to_ascii_lowercase();
        if expected.contains(&name.as_str()) {
            require(
                result.insert(name, value.trim().to_owned()).is_none(),
                NETWORK,
            )?;
        }
    }
    Err(NETWORK)
}

fn content_length(headers: &Headers) -> Check<Option<usize>> {
    headers
        .get("content-length")
        .map(|size| size.parse().stage(NETWORK))
        .transpose()
}

pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

fn parse_response(bytes: &[u8]) -> Check<Response> {
    let mut input = BufReader::new(bytes);
    let status_line = line(&mut input)?;
    let status = status_line
        .split_ascii_whitespace()
        .nth(1)
        .ok_or(NETWORK)?
        .parse()
        .stage(NETWORK)?;
    let headers = headers(&mut input, &["content-length", "transfer-encoding"])?;
    let mut body = Vec::new();
    if let Some(encoding) = headers.get("transfer-encoding") {
        require(
            encoding.eq_ignore_ascii_case("chunked") && !headers.contains_key("content-length"),
            NETWORK,
        )?;
        loop {
            let size_line = line(&mut input)?;
            let size = usize::from_str_radix(size_line.split(';').next().ok_or(NETWORK)?, 16)
                .stage(NETWORK)?;
            if size == 0 {
                break;
            }
            let length = body.len().checked_add(size).ok_or(NETWORK)?;
            require(length <= 64 * 1024, NETWORK)?;
            let old_length = body.len();
            body.resize(length, 0);
            input.read_exact(&mut body[old_length..]).stage(NETWORK)?;
            require(line(&mut input)?.is_empty(), NETWORK)?;
        }
    } else {
        body = bounded(input, 64 * 1024).stage(NETWORK)?;
        require(
            content_length(&headers)?.is_none_or(|len| len == body.len()),
            NETWORK,
        )?;
    }
    Ok(Response { status, body })
}

pub struct Server {
    stop: Arc<AtomicBool>,
    failed: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    port: u16,
}

impl Server {
    fn start(port: u16, serve: impl Fn(TcpStream) -> Check<()> + Send + 'static) -> Check<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).stage(NETWORK)?;
        listener.set_nonblocking(true).stage(NETWORK)?;
        let port = listener.local_addr().stage(NETWORK)?.port();
        let stop = Arc::new(AtomicBool::new(false));
        let failed = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread_failed = Arc::clone(&failed);
        let thread = thread::spawn(move || {
            while !thread_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if timeout(&stream)
                            .stage(NETWORK)
                            .and_then(|()| serve(stream))
                            .is_err()
                        {
                            thread_failed.store(true, Ordering::Release);
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => {
                        thread_failed.store(true, Ordering::Release);
                        break;
                    }
                }
            }
        });
        Ok(Self {
            stop,
            failed,
            port,
            thread: Some(thread),
        })
    }

    fn healthy(&self) -> bool {
        !self.failed.load(Ordering::Acquire)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn upstream(method: &str, path: &str, port: u16, headers: &Headers, body: &[u8]) -> Check<Vec<u8>> {
    require(
        path.starts_with("/SOGo/dav/") && !path.contains(".."),
        NETWORK,
    )?;
    let authority = format!("fixture.invalid:{port}");
    let mut socket = connect(20000).stage(NETWORK)?;
    write!(
        socket,
        "{method} {path} HTTP/1.1\r\nHost: {authority}\r\n\
         X-WebObjects-Server-Name: {authority}\r\nX-WebObjects-Server-Port: {port}\r\n\
         X-WebObjects-Server-URL: https://{authority}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len(),
    ).stage(NETWORK)?;
    for name in [
        "authorization",
        "depth",
        "content-type",
        "if-match",
        "if-none-match",
    ] {
        if let Some(value) = headers.get(name) {
            write!(socket, "{name}: {value}\r\n").stage(NETWORK)?;
        }
    }
    socket.write_all(b"\r\n").stage(NETWORK)?;
    socket.write_all(body).stage(NETWORK)?;
    socket.flush().stage(NETWORK)?;
    bounded(socket, 128 * 1024).stage(NETWORK)
}

pub struct Proxy {
    server: Server,
    pending: Arc<Mutex<VecDeque<Request>>>,
}

impl Proxy {
    pub fn start(collection: String, uid: &str, authorization: String) -> Check<Self> {
        let leaf: CertificateDer<'static> =
            CertificateDer::from_pem_slice(&fs::read("/fixture/cert.pem").stage(NETWORK)?)
                .stage(NETWORK)?;
        let key = PrivateKeyDer::from_pem_slice(&fs::read("/fixture/key.pem").stage(NETWORK)?)
            .stage(NETWORK)?;
        let config = Arc::new(
            ServerConfig::builder_with_provider(tls_provider())
                .with_safe_default_protocol_versions()
                .stage(NETWORK)?
                .with_no_client_auth()
                .with_single_cert(vec![leaf], key)
                .stage(NETWORK)?,
        );
        let pending = Arc::new(Mutex::new(VecDeque::<Request>::new()));
        let expected = Arc::clone(&pending);
        let uid = uid.to_owned();
        let server = Server::start(0, move |socket| {
            let port = socket.local_addr().stage(NETWORK)?.port();
            let tls = ServerConnection::new(Arc::clone(&config)).stage(NETWORK)?;
            let mut client = BufReader::new(StreamOwned::new(tls, socket));
            let request_line = line(&mut client)?;
            let mut parts = request_line.split_ascii_whitespace();
            let (Some(method), Some(path), Some("HTTP/1.1"), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return Err(NETWORK);
            };
            let headers = headers(
                &mut client,
                &[
                    "authorization",
                    "content-length",
                    "content-type",
                    "depth",
                    "host",
                    "transfer-encoding",
                ],
            )?;
            let body_len = content_length(&headers)?.ok_or(NETWORK)?;
            require(
                body_len > 0 && body_len <= 4096 && !headers.contains_key("transfer-encoding"),
                NETWORK,
            )?;
            let mut body = vec![0; body_len];
            client.read_exact(&mut body).stage(NETWORK)?;
            let expected_host = format!("fixture.invalid:{port}");
            require(
                client.get_ref().conn.server_name() == Some("fixture.invalid")
                    && headers.get("host") == Some(&expected_host)
                    && headers.get("authorization") == Some(&authorization),
                "DAV_PROXY_AUTHORITY",
            )?;
            let next = expected.lock().stage(NETWORK)?.pop_front().ok_or(NETWORK)?;
            require(
                next.valid(path, method, &headers, &body, &collection, &uid),
                "DAV_REQUEST_AUDIT",
            )?;
            let mut client = client.into_inner();
            let response = upstream(method, path, port, &headers, &body)?;
            client.write_all(&response).stage(NETWORK)?;
            client.conn.send_close_notify();
            client.flush().stage(NETWORK)
        })?;
        Ok(Self { server, pending })
    }

    pub fn port(&self) -> u16 {
        self.server.port
    }

    pub fn script(&self, script: &[Request]) -> Check<()> {
        let mut pending = self.pending.lock().stage(NETWORK)?;
        require(
            pending.is_empty() && self.server.healthy(),
            "DAV_REQUEST_AUDIT",
        )?;
        pending.extend(script);
        Ok(())
    }

    pub fn complete(&self) -> Check<()> {
        let pending = self.pending.lock().stage(NETWORK)?;
        require(
            pending.is_empty() && self.server.healthy(),
            "DAV_REQUEST_AUDIT",
        )
    }
}

pub fn direct(
    method: &str,
    path: &str,
    port: u16,
    headers: &[(&str, &str)],
    body: &str,
) -> Check<Response> {
    let headers: Headers = headers
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    parse_response(&upstream(method, path, port, &headers, body.as_bytes())?)
}

pub struct MailSink {
    server: Server,
    accepted: Arc<AtomicUsize>,
    deliveries: Arc<AtomicUsize>,
}

impl MailSink {
    pub fn start() -> Check<Self> {
        let accepted = Arc::new(AtomicUsize::new(0));
        let deliveries = Arc::new(AtomicUsize::new(0));
        let captured = Arc::clone(&accepted);
        let attempts = Arc::clone(&deliveries);
        let server = Server::start(2525, move |socket| {
            let mut socket = BufReader::new(socket);
            socket
                .get_mut()
                .write_all(b"220 fixture.invalid ESMTP\r\n")
                .stage(NETWORK)?;
            let mut sender = false;
            let mut recipient = false;
            let mut data = false;
            for _ in 0..128 {
                let Some(input) = read_line(&mut socket)? else {
                    return Ok(());
                };
                let command = input.to_ascii_uppercase();
                let response = if data {
                    if input != "." {
                        continue;
                    }
                    captured.fetch_add(1, Ordering::Release);
                    data = false;
                    sender = false;
                    recipient = false;
                    "250 captured"
                } else if command.starts_with("EHLO ") || command.starts_with("HELO ") {
                    "250 fixture.invalid"
                } else if command.starts_with("MAIL FROM:") {
                    attempts.fetch_add(1, Ordering::Release);
                    sender = true;
                    recipient = false;
                    "250 ok"
                } else if sender && command.starts_with("RCPT TO:") {
                    recipient = true;
                    "250 ok"
                } else if recipient && command == "DATA" {
                    data = true;
                    "354 send data"
                } else if command == "RSET" {
                    sender = false;
                    recipient = false;
                    "250 ok"
                } else if command == "QUIT" {
                    return socket.get_mut().write_all(b"221 bye\r\n").stage(NETWORK);
                } else {
                    "503 unsupported"
                };
                write!(socket.get_mut(), "{response}\r\n").stage(NETWORK)?;
            }
            Err(NETWORK)
        })?;
        Ok(Self {
            server,
            accepted,
            deliveries,
        })
    }

    pub fn counts(&self) -> Check<(usize, usize)> {
        require(self.server.healthy(), "DAV_SMTP_SINK")?;
        Ok((
            self.accepted.load(Ordering::Acquire),
            self.deliveries.load(Ordering::Acquire),
        ))
    }

    pub fn calibrate(&self) -> Check<()> {
        let mut socket = BufReader::new(connect(2525).stage(NETWORK)?);
        for (request, expected) in [
            ("", "220 "),
            ("EHLO calibration.example.invalid\r\n", "250 "),
            ("MAIL FROM:<calibration@example.invalid>\r\n", "250 "),
            ("RCPT TO:<sink@example.invalid>\r\n", "250 "),
            ("DATA\r\n", "354 "),
            (
                "Subject: calibration\r\n\r\nFictional control only.\r\n.\r\n",
                "250 ",
            ),
            ("QUIT\r\n", "221 "),
        ] {
            socket
                .get_mut()
                .write_all(request.as_bytes())
                .stage(NETWORK)?;
            require(line(&mut socket)?.starts_with(expected), "DAV_SMTP_CONTROL")?;
        }
        require(self.counts()? == (1, 1), "DAV_SMTP_CONTROL")
    }
}
