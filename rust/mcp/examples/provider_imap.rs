// SPDX-License-Identifier: AGPL-3.0-only

use std::cell::Cell;
use std::fs;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::process::ExitCode;
use std::time::Instant;

use ponsonby_mcp::RequestBody;
use ponsonby_mcp::get_message::{BodyGrant, InboxAccess, handle_get_message};
use ponsonby_mcp::imap::{ImapAccount, NativeSection, ReadStateError, SearchRequest};
use ponsonby_mcp::inbox_grants::{InboxGrants, SearchField};
use ponsonby_mcp::inbox_listing::{ListingGrant, list_inbox};
use ponsonby_mcp::inbox_reference::InboxScope;
use ponsonby_mcp::mail_read::MessageKey;
use ponsonby_mcp::message_body::MessageBody;
use ponsonby_mcp::session_reader::{SessionGrant, SessionIdentity, SessionReader, SessionStore};
use ponsonby_mcp::universal_search::{Folder, TextRequest};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, pem::PemObject};

const REFERENCE: &str = "synthetic-body-reference";
const SESSION_ID: &str = "synthetic-session";
const SESSION_REFERENCE_KEY: [u8; 32] = [0x5a; 32];
const INPUT_LIMIT: u64 = 96;

enum Probe<'a> {
    Legacy {
        key: MessageKey,
        withdraw: bool,
    },
    Session {
        reference: &'a str,
    },
    List {
        limit: usize,
        all_fields: bool,
        cursor: Option<&'a str>,
    },
    SearchPreview {
        query: &'a str,
        uid_validity: NonZeroU32,
        expected_uid: Option<NonZeroU32>,
    },
    SearchBody {
        query: &'a str,
        uid_validity: NonZeroU32,
        expected_uid: Option<NonZeroU32>,
    },
    ReadState {
        key: MessageKey,
        action: ReadStateAction,
    },
}

enum ReadStateAction {
    Read,
    Unread,
    Withdraw,
}

struct Access<'a> {
    account: ImapAccount<'a>,
    key: MessageKey,
    withdraw: bool,
    opened: Cell<bool>,
    withheld: Cell<bool>,
}

impl Access<'_> {
    fn grant(&self) -> Option<BodyGrant> {
        Some(BodyGrant {
            mailbox_id: "provider-fixture".into(),
            revision: "synthetic-revision".into(),
            folder_binding: None,
            key: self.key,
            permissions: InboxGrants::decode(true, None, None, None).ok()?,
        })
    }
}

impl InboxAccess for Access<'_> {
    type Section = NativeSection;

    fn resolve_body(&self, reference: &str) -> Option<BodyGrant> {
        if reference == REFERENCE {
            self.grant()
        } else {
            None
        }
    }

    fn open_body(&self, grant: &BodyGrant) -> Option<(Self::Section, MessageBody)> {
        let opened = self.account.open_body(grant.key).ok()?;
        self.opened.set(true);
        Some(opened)
    }

    fn release(&self, reference: &str, enqueue: impl FnOnce(Option<BodyGrant>)) {
        if self.withdraw {
            self.withheld.set(true);
            enqueue(None);
        } else {
            enqueue(self.resolve_body(reference));
        }
    }
}

struct FixtureSession;

impl FixtureSession {
    fn identity() -> SessionIdentity<'static> {
        SessionIdentity {
            session_id: SESSION_ID,
            inbox: InboxScope {
                owner_id: "provider-fixture-owner",
                connection_id: "provider-fixture-connection",
                mailbox_id: "provider-fixture",
            },
        }
    }
}

impl SessionStore for FixtureSession {
    fn with_current<T>(
        &self,
        session_id: &str,
        check: impl FnOnce(Option<SessionGrant<'_>>) -> T,
    ) -> T {
        if session_id != SESSION_ID {
            return check(None);
        }
        let grant = InboxGrants::decode(true, None, None, None)
            .ok()
            .map(|permissions| SessionGrant {
                identity: Self::identity(),
                revision: "synthetic-revision",
                permissions,
                reference_key: &SESSION_REFERENCE_KEY,
            });
        check(grant)
    }
}

fn opaque_token(value: &str) -> bool {
    value.len() == 48
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn body_request(reference: &str) -> Option<RequestBody> {
    let request = serde_json::json!({
        "jsonrpc": "2.0",
        "id": "imap-provider",
        "method": "tools/call",
        "params": {
            "name": "get_message",
            "arguments": {"reference": reference}
        }
    });
    RequestBody::default()
        .append(&serde_json::to_vec(&request).ok()?)
        .ok()
}

fn run() -> Option<()> {
    let mut input = String::new();
    io::stdin()
        .take(INPUT_LIMIT)
        .read_to_string(&mut input)
        .ok()?;
    if u64::try_from(input.len()).ok()? == INPUT_LIMIT {
        return None;
    }
    let mut fields = input.split_ascii_whitespace();
    let mode = fields.next()?;
    let (probe, server_name) = if mode == "session" {
        let reference = fields.next()?;
        if !opaque_token(reference) {
            return None;
        }
        (Probe::Session { reference }, "fixture.invalid")
    } else if matches!(mode, "list" | "references") {
        let limit = fields.next()?.parse().ok()?;
        let cursor = fields.next();
        if cursor.is_some_and(|value| !opaque_token(value)) {
            return None;
        }
        (
            Probe::List {
                limit,
                all_fields: mode == "list",
                cursor,
            },
            "fixture.invalid",
        )
    } else if matches!(mode, "search-preview" | "search-body") {
        let query = fields.next()?;
        let uid_validity = fields.next()?.parse().ok()?;
        let expected_uid = fields.next().map(str::parse).transpose().ok()?;
        let probe = if mode == "search-body" {
            Probe::SearchBody {
                query,
                uid_validity,
                expected_uid,
            }
        } else {
            Probe::SearchPreview {
                query,
                uid_validity,
                expected_uid,
            }
        };
        (probe, "fixture.invalid")
    } else {
        let uid_validity: NonZeroU32 = fields.next()?.parse().ok()?;
        let uid: NonZeroU32 = fields.next()?.parse().ok()?;
        let key = MessageKey { uid_validity, uid };
        if mode == "read-state" {
            let action = match fields.next()? {
                "read" => ReadStateAction::Read,
                "unread" => ReadStateAction::Unread,
                "withdraw" => ReadStateAction::Withdraw,
                _ => return None,
            };
            (Probe::ReadState { key, action }, "fixture.invalid")
        } else {
            let (server_name, withdraw) = match mode {
                "open" => ("fixture.invalid", false),
                "wrong-name" => ("unrelated.invalid", false),
                "withdraw" => ("fixture.invalid", true),
                _ => return None,
            };
            (Probe::Legacy { key, withdraw }, server_name)
        }
    };
    if fields.next().is_some() {
        return None;
    }

    let password = fs::read_to_string("/fixture/imap-password").ok()?;
    let ca = fs::read("/fixture/imap-ca.pem").ok()?;
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(&ca).ok()?).ok()?;
    let account = ImapAccount {
        address: SocketAddr::from(([127, 0, 0, 1], 993)),
        server_name,
        roots: &roots,
        username: "reader@fixture.invalid",
        password: &password,
    };
    let mut reply = None;
    match probe {
        Probe::ReadState { key, action } => {
            let read = !matches!(action, ReadStateAction::Unread);
            let withdraw = matches!(action, ReadStateAction::Withdraw);
            let mut checks = 0;
            let result = account.set_read_state(key, read, || {
                checks += 1;
                !withdraw || checks == 1
            });
            if withdraw && checks < 2 {
                return None;
            }
            let outcome = match result {
                Ok(()) => "confirmed",
                Err(ReadStateError::Unavailable) => "unavailable",
                Err(ReadStateError::Unknown) => "unknown",
            };
            return serde_json::to_writer(io::stdout(), &serde_json::json!({ "outcome": outcome }))
                .ok();
        }
        Probe::Legacy { key, withdraw } => {
            let access = Access {
                account,
                key,
                withdraw,
                opened: Cell::new(false),
                withheld: Cell::new(false),
            };
            handle_get_message(
                body_request(REFERENCE)?,
                Some("2025-06-18"),
                &access,
                |bytes| {
                    reply = Some(bytes);
                },
            )
            .ok()?;
            if withdraw && !(access.opened.get() && access.withheld.get()) {
                return None;
            }
        }
        Probe::Session { reference } => {
            let reader = SessionReader {
                identity: FixtureSession::identity(),
                store: &FixtureSession,
                provider: &account,
            };
            reader
                .get_message(body_request(reference)?, Some("2025-06-18"), |bytes| {
                    reply = Some(bytes);
                })
                .ok()?;
        }
        Probe::List {
            limit,
            all_fields,
            cursor,
        } => {
            // Preview, list metadata and reference issuance need no open grant.
            let list_bits = if all_fields { 63 } else { 1 };
            let source = account.listing_source(|| {
                Some(ListingGrant {
                    scope: FixtureSession::identity().inbox,
                    revision: "synthetic-revision",
                    permissions: InboxGrants::decode(false, Some(list_bits), None, None).ok()?,
                })
            });
            let page = list_inbox(&source, &SESSION_REFERENCE_KEY, "INBOX", limit, cursor).ok()?;
            return serde_json::to_writer(io::stdout(), &page).ok();
        }
        Probe::SearchPreview {
            query,
            uid_validity,
            expected_uid,
        } => {
            let grants = InboxGrants::decode(false, Some(33), Some(4), None).ok()?;
            let page = account
                .search_page(
                    SearchRequest {
                        field: SearchField::Preview,
                        query,
                        since: None,
                        before_date: None,
                        limit: 25,
                        before: None,
                    },
                    &grants,
                    || true,
                )
                .ok()?;
            if page.uid_validity != uid_validity.get()
                || page.next_before_uid.is_some()
                || page.incomplete
            {
                return None;
            }
            let start = Instant::now();
            let text = account
                .search_text(
                    TextRequest {
                        folder: Folder::Inbox,
                        query,
                        limit: 25,
                        before: None,
                    },
                    &grants,
                    || true,
                    || start.elapsed(),
                )
                .ok()?;
            if text.uid_validity != page.uid_validity
                || text.next_before_uid.is_some()
                || text.incomplete
                || !text.messages.iter().all(|row| {
                    row.from.is_none()
                        && row.subject.is_none()
                        && row.received_at.is_none()
                        && row.read.is_none()
                })
                || !text
                    .messages
                    .iter()
                    .map(|row| (row.uid, row.preview.as_deref()))
                    .eq(page
                        .messages
                        .iter()
                        .map(|row| (row.uid, row.preview.as_deref())))
            {
                return None;
            }
            let preview = match (expected_uid, page.messages.as_slice()) {
                (None, []) => None,
                (Some(expected_uid), [row]) => {
                    if row.uid != expected_uid.get()
                        || row.from.is_some()
                        || row.subject.is_some()
                        || row.received_at.is_some()
                        || row.read.is_some()
                    {
                        return None;
                    }
                    Some(row.preview.as_deref()?)
                }
                _ => return None,
            };
            return serde_json::to_writer(io::stdout(), &serde_json::json!({ "preview": preview }))
                .ok();
        }
        Probe::SearchBody {
            query,
            uid_validity,
            expected_uid,
        } => {
            let grants = InboxGrants::decode(true, Some(1), Some(8), None).ok()?;
            let page = account
                .search_page(
                    SearchRequest {
                        field: SearchField::Body,
                        query,
                        since: None,
                        before_date: None,
                        limit: 25,
                        before: None,
                    },
                    &grants,
                    || true,
                )
                .ok()?;
            if page.uid_validity != uid_validity.get() || page.next_before_uid.is_some() {
                return None;
            }
            let matched = match (expected_uid, page.messages.as_slice()) {
                (None, []) => false,
                (Some(expected_uid), [row]) => {
                    if row.uid != expected_uid.get()
                        || row.from.is_some()
                        || row.subject.is_some()
                        || row.received_at.is_some()
                        || row.read.is_some()
                        || row.preview.is_some()
                    {
                        return None;
                    }
                    true
                }
                _ => return None,
            };
            // Expose only the outcome, without message bodies or mailbox identifiers.
            return serde_json::to_writer(io::stdout(), &serde_json::json!({ "matched": matched }))
                .ok();
        }
    }
    io::stdout().write_all(&reply?).ok()
}

fn main() -> ExitCode {
    if run().is_some() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
