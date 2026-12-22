// SPDX-License-Identifier: AGPL-3.0-only
#![forbid(unsafe_code)]

#[path = "provider_fixture/messages.rs"]
mod messages;
mod provider_fixture;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::num::NonZeroU32;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use ponsonby_mcp::inbox_grants::InboxGrants;
use ponsonby_mcp::inbox_listing::{
    InboxPage, InboxRow, ListingGrant, ListingSource, PageRequest, list_inbox,
};
use ponsonby_mcp::inbox_reference::InboxScope;
use provider_fixture::{Check, Stage, bounded, connect, entry, probe, require, tls_provider};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::{Value, json};

const RECEIVED_AT: &str = "2026-11-22T12:34:56.000Z";
const MAX_SECTION: usize = 65_537;
const SECTION: &str = "Rust section provider message.";
const STAGE: &str = "IMAP_PROTOCOL";
const KEY: [u8; 32] = [0x5a; 32];
const REVISION: &str = "synthetic-revision";
const SCOPE: InboxScope<'static> = InboxScope {
    owner_id: "provider-fixture-owner",
    connection_id: "provider-fixture-connection",
    mailbox_id: "provider-fixture",
};

#[derive(Clone, Copy)]
struct Message {
    epoch: NonZeroU32,
    uid: NonZeroU32,
    fixture: messages::Fixture,
}

struct Inbox {
    stream: BufReader<StreamOwned<ClientConnection, TcpStream>>,
    tag: u32,
}

struct Reply {
    lines: Vec<String>,
    literal: Option<Vec<u8>>,
}

impl Inbox {
    fn open(config: &Arc<ClientConfig>, password: &str) -> Check<Self> {
        let name = "fixture.invalid".try_into().stage(STAGE)?;
        let tls = ClientConnection::new(Arc::clone(config), name).stage(STAGE)?;
        let socket = connect(993).stage(STAGE)?;
        let mut inbox = Self {
            stream: BufReader::new(StreamOwned::new(tls, socket)),
            tag: 0,
        };
        require(inbox.line()?.starts_with("* OK "), STAGE)?;
        inbox.command(&format!("LOGIN reader@fixture.invalid {password}"), None)?;
        Ok(inbox)
    }

    fn line(&mut self) -> Check<String> {
        let mut line = String::new();
        self.stream
            .by_ref()
            .take(4097)
            .read_line(&mut line)
            .stage(STAGE)?;
        require(line.ends_with("\r\n"), STAGE)?;
        line.truncate(line.len() - 2);
        Ok(line)
    }

    fn send(&mut self, bytes: &[u8]) -> Check<()> {
        let stream = self.stream.get_mut();
        stream.write_all(bytes).stage(STAGE)?;
        stream.flush().stage(STAGE)
    }

    fn command(&mut self, command: &str, input: Option<&[u8]>) -> Check<Reply> {
        self.tag += 1;
        let tag = format!("t{}", self.tag);
        self.send(format!("{tag} {command}\r\n").as_bytes())?;
        if let Some(bytes) = input {
            require(self.line()?.starts_with("+ "), STAGE)?;
            self.send(bytes)?;
            self.send(b"\r\n")?;
        }
        let mut lines = Vec::new();
        let mut literal = None;
        for _ in 0..128 {
            let line = self.line()?;
            if line.starts_with(&format!("{tag} ")) {
                require(line.starts_with(&format!("{tag} OK ")), STAGE)?;
                lines.push(line);
                return Ok(Reply { lines, literal });
            }
            if let Some((_, len)) = line
                .strip_suffix('}')
                .and_then(|line| line.rsplit_once('{'))
            {
                let size = len.parse::<usize>().stage(STAGE)?;
                require(size <= MAX_SECTION && literal.is_none(), STAGE)?;
                let mut bytes = vec![0; size];
                self.stream.read_exact(&mut bytes).stage(STAGE)?;
                literal = Some(bytes);
                let close = self.line()?;
                require(close.ends_with(')'), STAGE)?;
                if close != ")" {
                    let prefix = line
                        .split_once(" {")
                        .map_or(line.as_str(), |(prefix, _)| prefix);
                    lines.push(format!("{prefix}{close}"));
                    continue;
                }
            }
            lines.push(line);
        }
        Err(STAGE)
    }

    fn examine(&mut self) -> Check<(NonZeroU32, usize)> {
        let reply = self.command("EXAMINE INBOX", None)?;
        let mut epochs = reply.lines.iter().filter_map(|line| {
            line.split_once("[UIDVALIDITY ")?
                .1
                .split_once(']')
                .map(|(id, _)| id)
        });
        let epoch = epochs.next().ok_or(STAGE)?.parse().stage(STAGE)?;
        require(epochs.next().is_none(), STAGE)?;
        let mut counts = reply
            .lines
            .iter()
            .filter_map(|line| line.strip_prefix("* ")?.strip_suffix(" EXISTS"));
        let count = counts.next().ok_or(STAGE)?.parse().stage(STAGE)?;
        require(counts.next().is_none(), STAGE)?;
        require(
            reply
                .lines
                .last()
                .is_some_and(|line| line.contains("[READ-ONLY]")),
            STAGE,
        )?;
        Ok((epoch, count))
    }

    fn append(&mut self, fixture: messages::Fixture) -> Check<Message> {
        let bytes = fixture.message();
        let reply = self.command(
            &format!(
                "APPEND INBOX ({}) \"22-Nov-2026 12:34:56 +0000\" {{{}}}",
                fixture.flag,
                bytes.len()
            ),
            Some(bytes.as_bytes()),
        )?;
        let code = reply
            .lines
            .last()
            .and_then(|line| line.split_once("[APPENDUID "))
            .and_then(|(_, tail)| tail.split_once(']'))
            .map(|(ids, _)| ids)
            .ok_or(STAGE)?;
        let (epoch, uid) = code.split_once(' ').ok_or(STAGE)?;
        Ok(Message {
            epoch: epoch.parse().stage(STAGE)?,
            uid: uid.parse().stage(STAGE)?,
            fixture,
        })
    }

    fn flags(&mut self, uid: NonZeroU32) -> Check<BTreeSet<&'static str>> {
        let reply = self.command(&format!("UID FETCH {uid} (UID FLAGS)"), None)?;
        let [fetched, _] = reply.lines.as_slice() else {
            return Err(STAGE);
        };
        require(
            fetched_uid(fetched) == Some(uid) && reply.literal.is_none(),
            STAGE,
        )?;
        let flags = fetched
            .split_once("FLAGS (")
            .and_then(|(_, tail)| tail.split_once(')'))
            .map(|(flags, _)| flags)
            .ok_or(STAGE)?;
        flags
            .split_ascii_whitespace()
            .filter(|flag| *flag != "\\Recent")
            .map(|flag| match flag {
                "\\Answered" => Ok("\\Answered"),
                "\\Flagged" => Ok("\\Flagged"),
                "\\Seen" => Ok("\\Seen"),
                "\\Draft" => Ok("\\Draft"),
                _ => Err(STAGE),
            })
            .collect()
    }
}

fn fetched_uid(line: &str) -> Option<NonZeroU32> {
    let (_, fields) = line.split_once(" FETCH (")?;
    let fields = fields
        .strip_prefix("UID ")
        .or_else(|| fields.split_once(" UID ").map(|(_, tail)| tail))?;
    fields.split([' ', ')']).next()?.parse().ok()
}

fn readiness(config: &Arc<ClientConfig>, password: &str) -> Check<Inbox> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(inbox) = Inbox::open(config, password) {
            return Ok(inbox);
        }
        require(Instant::now() < deadline, "IMAP_READY")?;
        thread::sleep(Duration::from_millis(100));
    }
}

fn verify_flags(
    config: &Arc<ClientConfig>,
    password: &str,
    messages: &[Message],
    read: Option<NonZeroU32>,
) -> Check<()> {
    let mut inbox = Inbox::open(config, password)?;
    let (epoch, count) = inbox.examine()?;
    require(count == messages.len(), "IMAP_FLAGS")?;
    for message in messages {
        let mut expected = BTreeSet::from([message.fixture.flag]);
        if read == Some(message.uid) {
            expected.insert("\\Seen");
        }
        require(
            epoch == message.epoch && inbox.flags(message.uid)? == expected,
            "IMAP_FLAGS",
        )?;
    }
    Ok(())
}

fn section(mut inbox: Inbox, target: Message) -> Check<()> {
    const STAGE: &str = "IMAP_SECTION";
    let (epoch, _) = inbox.examine()?;
    require(epoch == target.epoch, STAGE)?;
    probe(
        "/probe/section",
        &[],
        Duration::from_secs(6),
        STAGE,
        |mut input, output| {
            writeln!(input, "{} {}", target.epoch, target.uid).stage(STAGE)?;
            let mut output = BufReader::new(output);
            let mut peek = String::new();
            output
                .by_ref()
                .take(128)
                .read_line(&mut peek)
                .stage(STAGE)?;
            require(
                peek == format!("PEEK {} {MAX_SECTION}\n", target.uid),
                STAGE,
            )?;
            let reply = inbox.command(
                &format!(
                    "UID FETCH {} (UID BODY.PEEK[1]<0.{MAX_SECTION}>)",
                    target.uid
                ),
                None,
            )?;
            let [line, _] = reply.lines.as_slice() else {
                return Err(STAGE);
            };
            require(
                fetched_uid(line) == Some(target.uid) && line.contains("BODY[1]<0>"),
                STAGE,
            )?;
            let body = reply.literal.ok_or(STAGE)?;
            writeln!(input, "{} {}", target.epoch, target.uid).stage(STAGE)?;
            input.write_all(&body).stage(STAGE)?;
            drop(input);
            let reply = bounded(output, 128).stage(STAGE)?;
            require(reply == format!("OK\n{SECTION}").as_bytes(), STAGE)
        },
    )
}

fn native(input: &str, stage: &'static str) -> Check<Value> {
    probe(
        "/probe/imap",
        &[],
        Duration::from_secs(6),
        stage,
        |mut writer, reader| {
            writer.write_all(input.as_bytes()).stage(stage)?;
            drop(writer);
            serde_json::from_slice(&bounded(reader, 4096).stage(stage)?).stage(stage)
        },
    )
}

fn body(input: &str, expected: Option<&str>, stage: &'static str) -> Check<()> {
    let output = native(input, stage)?;
    let result = &output["result"];
    let success = result.get("isError").is_none() || result["isError"] == false;
    let expected_status = if expected.is_some() {
        success
    } else {
        result["isError"] == true
    };
    require(
        output["jsonrpc"] == "2.0"
            && output["id"] == "imap-provider"
            && output.get("error").is_none()
            && expected_status
            && result["content"]
                == json!([
                    {"type": "text", "text": expected.unwrap_or("Message unavailable.")}
                ]),
        stage,
    )
}

fn reference(value: &Value) -> Check<&str> {
    let value = value.as_str().ok_or("IMAP_REFERENCE")?;
    require(
        value.len() == 48
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
        "IMAP_REFERENCE",
    )?;
    Ok(value)
}

fn listed_row(row: &Value, message: Message, visible: bool) -> Check<()> {
    const STAGE: &str = "IMAP_LIST_PROJECTION";
    let opaque = reference(&row["reference"])?;
    let permissions = InboxGrants::decode(true, None, None, None).stage(STAGE)?;
    let grant = SCOPE
        .resolve_body(&KEY, opaque, REVISION, permissions)
        .stage(STAGE)?;
    require(
        grant.key.uid_validity == message.epoch && grant.key.uid == message.uid,
        STAGE,
    )?;
    let mut expected = BTreeMap::from([("reference", json!(opaque))]);
    if visible {
        expected.insert("from", json!("sender@fixture.invalid"));
        expected.insert("subject", json!(message.fixture.subject()));
        expected.insert("read", json!(message.fixture.flag == "\\Seen"));
        expected.insert("receivedAt", json!(RECEIVED_AT));
        if message.fixture.preview {
            expected.insert("preview", json!(message.fixture.expected));
        }
    }
    require(*row == json!(expected), STAGE)
}

// Issue a valid reference for the real Dovecot UID under an independent
// mailbox grant. The native session has the matching key but a different scope.
struct ForeignMailbox(Message);

impl ListingSource for ForeignMailbox {
    fn current_grant(&self) -> Option<ListingGrant<'_>> {
        Some(ListingGrant {
            scope: InboxScope {
                mailbox_id: "other-provider-fixture",
                ..SCOPE
            },
            revision: REVISION,
            permissions: InboxGrants::decode(false, Some(1), None, None).ok()?,
        })
    }

    fn read_page(&self, request: PageRequest<'_>) -> Option<InboxPage> {
        if !request.fields.is_empty() || request.before.is_some() || request.limit == 0 {
            return None;
        }
        Some(InboxPage {
            uid_validity: self.0.epoch.get(),
            messages: vec![InboxRow {
                uid: self.0.uid.get(),
                from: None,
                subject: None,
                received_at: None,
                read: None,
                preview: None,
            }],
            has_more: false,
        })
    }
}

fn foreign_reference(message: Message) -> Check<()> {
    const STAGE: &str = "IMAP_SESSION_FOREIGN_MAILBOX";
    let page = list_inbox(&ForeignMailbox(message), &KEY, "INBOX", 1, None).stage(STAGE)?;
    let page = serde_json::to_value(page).stage(STAGE)?;
    let opaque = reference(&page["messages"][0]["reference"])?;
    body(&format!("session {opaque}\n"), None, STAGE)
}

fn check_listing(
    config: &Arc<ClientConfig>,
    password: &str,
    messages: &mut Vec<Message>,
) -> Check<()> {
    const STAGE: &str = "IMAP_LIST_CURSOR";
    let before = native("list 2\n", STAGE)?;
    let page = before["messages"].as_array().ok_or(STAGE)?;
    require(page.len() == 2, STAGE)?;
    let mut newest = messages.iter().copied().rev();
    for row in page {
        listed_row(row, newest.next().ok_or(STAGE)?, true)?;
    }
    let cursor = reference(&before["nextCursor"])?;
    let arrival = Inbox::open(config, password)?.append(messages::plain(
        "listing-arrival",
        "A new synthetic arrival.",
        "\\Flagged",
    ))?;
    let previous = messages.last().ok_or(STAGE)?;
    require(
        arrival.epoch == previous.epoch && arrival.uid > previous.uid,
        STAGE,
    )?;

    let continued = native(&format!("list 25 {cursor}\n"), STAGE)?;
    let page = continued["messages"].as_array().ok_or(STAGE)?;
    require(
        continued.get("nextCursor").is_none() && page.len() == newest.len(),
        STAGE,
    )?;
    for (row, message) in page.iter().zip(newest) {
        listed_row(row, message, true)?;
    }
    for (mode, visible) in [("list", true), ("references", false)] {
        let fresh = native(&format!("{mode} 1\n"), STAGE)?;
        let page = fresh["messages"].as_array().ok_or(STAGE)?;
        let [row] = page.as_slice() else {
            return Err(STAGE);
        };
        listed_row(row, arrival, visible)?;
        let reference = reference(&row["reference"])?;
        body(
            &format!("session {reference}\n"),
            arrival.fixture.expected,
            "IMAP_SESSION_READ",
        )?;
        let prefix = if reference.starts_with('A') { "B" } else { "A" };
        let unissued = format!("{prefix}{}", &reference[1..]);
        body(
            &format!("session {unissued}\n"),
            None,
            "IMAP_SESSION_DENIAL",
        )?;
    }
    foreign_reference(arrival)?;
    messages.push(arrival);
    verify_flags(config, password, messages, None)
}

fn trust() -> Check<RootCertStore> {
    let bytes = fs::read("/fixture/imap-ca.pem").stage("IMAP_CA")?;
    let certificate = CertificateDer::from_pem_slice(&bytes).stage("IMAP_CA")?;
    let mut roots = RootCertStore::empty();
    roots.add(certificate).stage("IMAP_CA")?;
    Ok(roots)
}

fn verify() -> Check<()> {
    let password = fs::read_to_string("/fixture/imap-password").stage("IMAP_PASSWORD")?;
    require(
        password.len() == 64 && password.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "IMAP_PASSWORD",
    )?;
    let config = Arc::new(
        ClientConfig::builder_with_provider(tls_provider())
            .with_safe_default_protocol_versions()
            .stage("IMAP_TLS_CONFIG")?
            .with_root_certificates(trust()?)
            .with_no_client_auth(),
    );

    let mut inbox = readiness(&config, &password)?;
    let (epoch, count) = inbox.examine()?;
    require(count == 0, "IMAP_NOT_EMPTY")?;
    let mut seeded = Vec::new();
    for fixture in messages::fixtures(SECTION) {
        let appended = inbox.append(fixture)?;
        require(
            appended.epoch == epoch
                && seeded
                    .last()
                    .is_none_or(|last: &Message| last.uid < appended.uid),
            "IMAP_SEED",
        )?;
        seeded.push(appended);
    }
    let [plain, target, html, ..] = seeded.as_slice() else {
        return Err("IMAP_SEED");
    };
    let (plain, target, html) = (*plain, *target, *html);
    drop(inbox);

    verify_flags(&config, &password, &seeded, None)?;
    section(Inbox::open(&config, &password)?, target)?;
    verify_flags(&config, &password, &seeded, None)?;
    for message in &seeded {
        body(
            &format!("open {} {}\n", message.epoch, message.uid),
            message.fixture.expected,
            message.fixture.stage,
        )?;
    }
    let stale = if epoch.get() == 1 { 2 } else { 1 };
    for (mode, validity, uid, stage) in [
        ("open", stale, plain.uid.get(), "IMAP_BODY_STALE"),
        ("open", epoch.get(), u32::MAX, "IMAP_BODY_MISSING"),
        (
            "wrong-name",
            epoch.get(),
            plain.uid.get(),
            "IMAP_BODY_TLS_NAME",
        ),
        (
            "withdraw",
            epoch.get(),
            plain.uid.get(),
            "IMAP_BODY_WITHDRAWN",
        ),
    ] {
        body(&format!("{mode} {validity} {uid}\n"), None, stage)?;
    }
    verify_flags(&config, &password, &seeded, None)?;

    for (query, expected, stage) in [
        (
            format!("search-preview SeCtIoN {epoch} {}\n", target.uid),
            json!({"preview": SECTION}),
            "IMAP_SEARCH_PREVIEW",
        ),
        (
            format!("search-preview AtTaChMeNt {epoch}\n"),
            json!({"preview": null}),
            "IMAP_SEARCH_PREVIEW_PRIVATE",
        ),
        (
            format!("search-body TeA. {epoch} {}\n", html.uid),
            json!({"matched": true}),
            "IMAP_SEARCH_BODY",
        ),
        (
            format!("search-body AtTaChMeNt {epoch}\n"),
            json!({"matched": false}),
            "IMAP_SEARCH_BODY_PRIVATE",
        ),
    ] {
        require(native(&query, stage)? == expected, stage)?;
    }
    verify_flags(&config, &password, &seeded, None)?;

    for (validity, uid, action, outcome, marked_read, stage) in [
        (
            epoch.get(),
            target.uid.get(),
            "read",
            "confirmed",
            Some(target.uid),
            "IMAP_MARK_READ",
        ),
        (
            epoch.get(),
            target.uid.get(),
            "unread",
            "confirmed",
            None,
            "IMAP_MARK_UNREAD",
        ),
        (
            epoch.get(),
            target.uid.get(),
            "withdraw",
            "unavailable",
            None,
            "IMAP_MARK_WITHDRAWN",
        ),
        (
            stale,
            target.uid.get(),
            "read",
            "unavailable",
            None,
            "IMAP_MARK_STALE",
        ),
        (
            epoch.get(),
            u32::MAX,
            "read",
            "unavailable",
            None,
            "IMAP_MARK_MISSING",
        ),
    ] {
        let query = format!("read-state {validity} {uid} {action}\n");
        require(native(&query, stage)? == json!({"outcome": outcome}), stage)?;
        verify_flags(&config, &password, &seeded, marked_read)?;
    }
    check_listing(&config, &password, &mut seeded)
}

fn main() -> ExitCode {
    entry(verify)
}
