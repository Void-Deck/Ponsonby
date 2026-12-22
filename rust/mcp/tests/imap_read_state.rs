// SPDX-License-Identifier: AGPL-3.0-only

use ponsonby_mcp::imap::{ImapAccount, ReadStateError};
use ponsonby_mcp::mail_read::MessageKey;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

#[path = "imap/tls.rs"]
mod tls;

const LIMIT: Duration = Duration::from_secs(4);
const INBOX: &str = "* FLAGS (\\Seen \\Answered \\Flagged fixture-keyword)\r\n\
    * 1 EXISTS\r\n* 0 RECENT\r\n* OK [UIDVALIDITY 303] mailbox identity\r\n";
const PERMANENT: &str =
    "* OK [PERMANENTFLAGS (\\Seen \\Answered \\Flagged \\*)] writable flags\r\n";
const UNREAD: &str = "* 1 FETCH (UID 707 FLAGS (\\Answered \\Flagged fixture-keyword))\r\n";
const READ: &str = "* 1 FETCH (FLAGS (fixture-keyword \\Flagged \\Seen \\Answered) UID 707)\r\n";
const WRONG_UID: &str = "* 1 FETCH (UID 708 FLAGS (\\Seen))\r\n";
const MISSING_FLAGS: &str = "* 1 FETCH (UID 707)\r\n";
const AMBIGUOUS_FLAGS: &str = "* 1 FETCH (UID 707 FLAGS (\\Seen) FLAGS ())\r\n";
const TWO_ROWS: &str = "* 1 FETCH (UID 707 FLAGS (\\Seen))\r\n* 1 FETCH (UID 707 FLAGS ())\r\n";
const CLOSED: &str = "* OK [CLOSED] selection closed\r\n";
const CHANGED_UID_VALIDITY: &str = "* OK [UIDVALIDITY 304] mailbox identity changed\r\n";
const WRITABLE: &str = "OK [READ-WRITE] selected";
const MAILBOX_ID: &str = "* OK [MAILBOXID (Inbox_A0-9)] mailbox object\r\n";

fn mailbox_id_length_boundaries() -> &'static [String; 2] {
    static REPLIES: OnceLock<[String; 2]> = OnceLock::new();
    REPLIES.get_or_init(|| {
        [255, 256].map(|length| {
            format!(
                "* OK [MAILBOXID ({})] mailbox object\r\n",
                "Z".repeat(length)
            )
        })
    })
}

#[test]
fn applies_only_the_seen_delta_to_the_exact_uid_and_requires_readback() {
    for (case, select, read, before, store, after) in [
        ("mark read", SELECT, true, UNREAD, Command::StoreRead, READ),
        (
            "mark unread",
            SELECT,
            false,
            READ,
            Command::StoreUnread,
            UNREAD,
        ),
        ("already read", SELECT, true, READ, Command::StoreRead, READ),
        (
            "empty flags confirmed without a PERMANENTFLAGS advertisement",
            Exchange::selection(INBOX, "", WRITABLE),
            false,
            "* 1 FETCH (UID 707 FLAGS (\\Seen))\r\n",
            Command::StoreUnread,
            "* 1 FETCH (UID 707 FLAGS ())\r\n",
        ),
        (
            "already unread",
            SELECT,
            false,
            UNREAD,
            Command::StoreUnread,
            UNREAD,
        ),
    ] {
        exercise(
            case,
            read,
            true,
            &[
                select,
                fetch(before),
                Exchange::reply(store, "", "OK STORE completed"),
                fetch(after),
            ],
            2,
            Ok(()),
        );
    }
}

#[test]
fn accepts_one_select_mailbox_id_and_verifies_the_final_flag() {
    let selection = Exchange::selection(INBOX, MAILBOX_ID, WRITABLE);
    let [maximum, _] = mailbox_id_length_boundaries();
    for (case, selection) in [
        ("letters, digits, underscore and hyphen", selection),
        (
            "one ASCII character",
            Exchange::selection(INBOX, "* OK [MAILBOXID (A)] mailbox object\r\n", WRITABLE),
        ),
        (
            "255 ASCII characters",
            Exchange::selection(INBOX, maximum, WRITABLE),
        ),
    ] {
        exercise(
            case,
            true,
            true,
            &[
                selection,
                fetch(UNREAD),
                Exchange::reply(Command::StoreRead, "", "OK STORE completed"),
                fetch(READ),
            ],
            2,
            Ok(()),
        );
    }
    exercise(
        "one valid mailbox ID with a final flag that is still unread",
        true,
        true,
        &[
            selection,
            fetch(UNREAD),
            Exchange::reply(Command::StoreRead, "", "OK STORE completed"),
            fetch(UNREAD),
        ],
        2,
        Err(ReadStateError::Unknown),
    );
}

#[test]
fn refuses_malformed_or_repeated_select_mailbox_ids_before_store() {
    let [_, overlong] = mailbox_id_length_boundaries();
    for (case, response) in [
        ("empty ID", "* OK [MAILBOXID ()] mailbox object\r\n"),
        ("256 ASCII characters", overlong.as_str()),
        (
            "missing parentheses",
            "* OK [MAILBOXID Inbox] mailbox object\r\n",
        ),
        (
            "quoted ID",
            "* OK [MAILBOXID (\"Inbox\")] mailbox object\r\n",
        ),
        (
            "whitespace in ID",
            "* OK [MAILBOXID (Inbox Other)] mailbox object\r\n",
        ),
        (
            "punctuation in ID",
            "* OK [MAILBOXID (Inbox.Other)] mailbox object\r\n",
        ),
        (
            "non-ASCII ID",
            "* OK [MAILBOXID (Boîte)] mailbox object\r\n",
        ),
        (
            "extra argument",
            "* OK [MAILBOXID (Inbox) (Other)] mailbox object\r\n",
        ),
        (
            "identical IDs in two response codes",
            concat!(
                "* OK [MAILBOXID (Inbox_A0-9)] mailbox object\r\n",
                "* OK [MAILBOXID (Inbox_A0-9)] mailbox object\r\n"
            ),
        ),
        (
            "different IDs in two response codes",
            "* OK [MAILBOXID (Inbox_A0-9)] mailbox object\r\n* OK [MAILBOXID (Other)] mailbox object\r\n",
        ),
    ] {
        exercise(
            case,
            true,
            true,
            &[Exchange::selection(INBOX, response, WRITABLE)],
            1,
            Err(ReadStateError::Unavailable),
        );
    }
}

#[test]
fn valid_select_mailbox_id_does_not_replace_required_write_checks() {
    for (case, selection) in [
        (
            "valid mailbox ID without UIDVALIDITY",
            Exchange::selection("* 1 EXISTS\r\n", MAILBOX_ID, WRITABLE),
        ),
        (
            "valid mailbox ID with stale UIDVALIDITY",
            Exchange::selection(CHANGED_UID_VALIDITY, MAILBOX_ID, WRITABLE),
        ),
        (
            "valid mailbox ID with read-only selection",
            Exchange::selection(INBOX, MAILBOX_ID, "OK [READ-ONLY] selected"),
        ),
    ] {
        exercise(
            case,
            true,
            true,
            &[selection],
            1,
            Err(ReadStateError::Unavailable),
        );
    }
    let selection = Exchange::selection(INBOX, MAILBOX_ID, WRITABLE);
    exercise(
        "valid mailbox ID with the wrong UID",
        true,
        true,
        &[selection, fetch(WRONG_UID)],
        1,
        Err(ReadStateError::Unavailable),
    );
    exercise(
        "valid mailbox ID with a grant withdrawn at claim",
        true,
        false,
        &[selection, fetch(UNREAD)],
        2,
        Err(ReadStateError::Unavailable),
    );
}

#[test]
fn initial_denial_makes_no_connection() {
    let listener = listener();
    let account = account(&listener, tls::SERVER_NAME);
    let mut checks = 0;
    let result = account.set_read_state(key(), true, || {
        checks += 1;
        false
    });
    assert_eq!(result, Err(ReadStateError::Unavailable));
    assert_eq!(checks, 1);
    assert_no_connection(&listener);
}

#[test]
fn rejects_the_wrong_tls_hostname_before_login() {
    let listener = listener();
    let account = account(&listener, "unrelated.imap.test");
    thread::scope(|scope| {
        let peer = scope.spawn(|| {
            let mut stream = tls_stream(&listener);
            while stream.conn.is_handshaking() {
                if stream.conn.complete_io(&mut stream.sock).is_err() {
                    return;
                }
            }
            panic!("client accepted a certificate for a different hostname");
        });
        assert_eq!(
            account.set_read_state(key(), true, || true),
            Err(ReadStateError::Unavailable)
        );
        peer.join().expect("scripted IMAPS peer");
    });
    assert_no_connection(&listener);
}

#[test]
fn revocation_after_proving_presence_prevents_store() {
    exercise(
        "withdraw at claim",
        true,
        false,
        &[SELECT, fetch(UNREAD)],
        2,
        Err(ReadStateError::Unavailable),
    );
}

#[test]
fn refuses_selection_without_current_identity_and_proven_write_access() {
    for (case, selection) in [
        (
            "stale UIDVALIDITY",
            Exchange::selection(
                "* 1 EXISTS\r\n* OK [UIDVALIDITY 304] stale\r\n",
                PERMANENT,
                WRITABLE,
            ),
        ),
        (
            "missing UIDVALIDITY",
            Exchange::selection("* 1 EXISTS\r\n", PERMANENT, WRITABLE),
        ),
        (
            "repeated UIDVALIDITY",
            Exchange::selection(INBOX, "* OK [UIDVALIDITY 303] UID validity\r\n", WRITABLE),
        ),
        (
            "read only",
            Exchange::selection(INBOX, PERMANENT, "OK [READ-ONLY] selected"),
        ),
        (
            "untagged write mode",
            Exchange::selection(INBOX, "* OK [READ-WRITE] untagged\r\n", "OK selected"),
        ),
        (
            "select refused",
            Exchange::selection(INBOX, PERMANENT, "NO SELECT refused"),
        ),
        (
            "wildcard without Seen",
            Exchange::selection(
                INBOX,
                "* OK [PERMANENTFLAGS (\\Answered \\*)] writable flags\r\n",
                WRITABLE,
            ),
        ),
        (
            "selection closed",
            Exchange::selection(INBOX, CLOSED, WRITABLE),
        ),
    ] {
        exercise(
            case,
            true,
            false,
            &[selection],
            1,
            Err(ReadStateError::Unavailable),
        );
    }
}

#[test]
fn refuses_store_until_one_current_target_uid_and_flags_row_is_confirmed() {
    for (case, response) in [
        ("target absent", fetch("")),
        ("wrong UID", fetch(WRONG_UID)),
        ("missing flags", fetch(MISSING_FLAGS)),
        ("ambiguous flags in one row", fetch(AMBIGUOUS_FLAGS)),
        ("conflicting rows", fetch(TWO_ROWS)),
        (
            "UIDVALIDITY changed",
            fetch(UNREAD).after_notice(CHANGED_UID_VALIDITY),
        ),
        ("selection closed", fetch(UNREAD).after_notice(CLOSED)),
        (
            "fetch refused after a valid row",
            Exchange::reply(Command::Fetch, UNREAD, "NO FETCH refused"),
        ),
    ] {
        exercise(
            case,
            true,
            false,
            &[SELECT, response],
            1,
            Err(ReadStateError::Unavailable),
        );
    }
}

#[test]
fn selection_invalidated_after_tagged_pre_store_fetch_prevents_mutation() {
    for (case, notice) in [
        ("untagged closure after pre-STORE FETCH completion", CLOSED),
        (
            "untagged UIDVALIDITY change after pre-STORE FETCH completion",
            CHANGED_UID_VALIDITY,
        ),
    ] {
        exercise(
            case,
            true,
            true,
            &[SELECT, fetch(UNREAD).followed_by(notice)],
            1,
            Err(ReadStateError::Unavailable),
        );
    }
}

#[test]
fn one_store_with_lost_or_rejected_completion_is_unknown() {
    for (case, store) in [
        (
            "connection lost after STORE",
            Exchange {
                command: Command::StoreRead,
                untagged: "",
                final_lines: "",
                completion: None,
                trailing_untagged: "",
            },
        ),
        (
            "STORE refused",
            Exchange::reply(Command::StoreRead, "", "NO STORE refused"),
        ),
        (
            "mailbox changed during STORE",
            Exchange::reply(
                Command::StoreRead,
                CHANGED_UID_VALIDITY,
                "OK STORE completed",
            ),
        ),
    ] {
        exercise(
            case,
            true,
            true,
            &[SELECT, fetch(UNREAD), store],
            2,
            Err(ReadStateError::Unknown),
        );
    }
}

#[test]
fn successful_store_without_matching_readback_is_unknown() {
    for (case, response) in [
        ("still unread", fetch(UNREAD)),
        ("target missing", fetch("")),
        ("wrong UID", fetch(WRONG_UID)),
        ("missing flags", fetch(MISSING_FLAGS)),
        ("ambiguous flags in one row", fetch(AMBIGUOUS_FLAGS)),
        ("conflicting rows", fetch(TWO_ROWS)),
        (
            "readback refused",
            Exchange::reply(Command::Fetch, READ, "NO FETCH refused"),
        ),
        ("readback after closure", fetch(READ).after_notice(CLOSED)),
        (
            "readback after UIDVALIDITY change",
            fetch(READ).after_notice(CHANGED_UID_VALIDITY),
        ),
    ] {
        exercise(
            case,
            true,
            true,
            &[
                SELECT,
                fetch(UNREAD),
                Exchange::reply(Command::StoreRead, "", "OK STORE completed"),
                response,
            ],
            2,
            Err(ReadStateError::Unknown),
        );
    }
}

#[test]
fn selection_invalidated_after_tagged_readback_leaves_store_unknown() {
    for (case, notice) in [
        ("untagged closure after readback completion", CLOSED),
        (
            "untagged UIDVALIDITY change after readback completion",
            CHANGED_UID_VALIDITY,
        ),
    ] {
        exercise(
            case,
            true,
            true,
            &[
                SELECT,
                fetch(UNREAD),
                Exchange::reply(Command::StoreRead, "", "OK STORE completed"),
                fetch(READ).followed_by(notice),
            ],
            2,
            Err(ReadStateError::Unknown),
        );
    }
}

#[test]
fn errors_use_only_the_content_free_messages() {
    assert_eq!(
        ReadStateError::Unavailable.to_string(),
        "Message unavailable."
    );
    assert_eq!(
        ReadStateError::Unknown.to_string(),
        "Read-state update could not be confirmed."
    );
}

#[derive(Clone, Copy)]
enum Command {
    Select,
    Fetch,
    StoreRead,
    StoreUnread,
}

impl Command {
    fn matches(self, command: &str) -> bool {
        match self {
            Self::Select => matches!(command, "SELECT INBOX" | "SELECT \"INBOX\""),
            Self::Fetch => matches!(
                command,
                "UID FETCH 707 (UID FLAGS)" | "UID FETCH 707 (FLAGS UID)"
            ),
            Self::StoreRead => command == "UID STORE 707 +FLAGS.SILENT (\\SEEN)",
            Self::StoreUnread => command == "UID STORE 707 -FLAGS.SILENT (\\SEEN)",
        }
    }
}

#[derive(Clone, Copy)]
struct Exchange {
    command: Command,
    untagged: &'static str,
    final_lines: &'static str,
    completion: Option<&'static str>,
    trailing_untagged: &'static str,
}

impl Exchange {
    const fn reply(command: Command, untagged: &'static str, completion: &'static str) -> Self {
        Self {
            command,
            untagged,
            final_lines: "",
            completion: Some(completion),
            trailing_untagged: "",
        }
    }

    const fn selection(
        identity: &'static str,
        permanent: &'static str,
        completion: &'static str,
    ) -> Self {
        Self {
            final_lines: permanent,
            ..Self::reply(Command::Select, identity, completion)
        }
    }

    fn after_notice(self, notice: &'static str) -> Self {
        Self {
            untagged: notice,
            final_lines: self.untagged,
            ..self
        }
    }

    fn followed_by(self, notice: &'static str) -> Self {
        Self {
            trailing_untagged: notice,
            ..self
        }
    }
}

const SELECT: Exchange = Exchange::selection(INBOX, PERMANENT, WRITABLE);

const fn fetch(untagged: &'static str) -> Exchange {
    Exchange::reply(Command::Fetch, untagged, "OK FETCH completed")
}

fn key() -> MessageKey {
    MessageKey {
        uid_validity: NonZeroU32::new(303).unwrap(),
        uid: NonZeroU32::new(707).unwrap(),
    }
}

fn listener() -> TcpListener {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback IMAPS");
    listener.set_nonblocking(true).expect("nonblocking accept");
    listener
}

fn material() -> &'static (Arc<ServerConfig>, RootCertStore, String, String) {
    static MATERIAL: OnceLock<(Arc<ServerConfig>, RootCertStore, String, String)> = OnceLock::new();
    MATERIAL.get_or_init(tls::material)
}

fn account<'a>(listener: &TcpListener, server_name: &'a str) -> ImapAccount<'a> {
    let (_, roots, username, password) = material();
    ImapAccount {
        address: listener.local_addr().expect("loopback listener address"),
        server_name,
        roots,
        username,
        password,
    }
}

fn assert_no_connection(listener: &TcpListener) {
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
        "unexpected connection to the IMAPS peer"
    );
}

#[derive(Default)]
struct PermissionEvidence {
    presence_reply_begun: AtomicBool,
    granted_claim: AtomicBool,
}

fn exercise(
    case: &str,
    read: bool,
    may_write: bool,
    script: &[Exchange],
    expected_checks: usize,
    expected: Result<(), ReadStateError>,
) {
    let listener = listener();
    let account = account(&listener, tls::SERVER_NAME);
    let evidence = PermissionEvidence::default();
    let mut checks = 0;
    thread::scope(|scope| {
        let peer = scope.spawn(|| serve(&listener, script, &evidence, case));
        let result = account.set_read_state(key(), read, || {
            checks += 1;
            let presence_reply_begun = evidence.presence_reply_begun.load(Ordering::Acquire);
            if checks == 1 {
                assert!(
                    !presence_reply_begun,
                    "{case}: initial permission check was late"
                );
                return true;
            }
            assert!(
                presence_reply_begun,
                "{case}: claim before fetching presence"
            );
            evidence.granted_claim.store(may_write, Ordering::Release);
            may_write
        });
        peer.join().expect("scripted IMAPS peer");
        assert_eq!(result, expected, "{case}");
        assert_eq!(checks, expected_checks, "{case}: permission checks");
    });
    assert_no_connection(&listener);
}

fn tls_stream(listener: &TcpListener) -> StreamOwned<ServerConnection, TcpStream> {
    let deadline = Instant::now() + LIMIT;
    let socket = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "client did not connect");
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("accept IMAPS connection: {}", error.kind()),
        }
    };
    socket.set_nonblocking(false).expect("blocking connection");
    socket.set_read_timeout(Some(LIMIT)).expect("read timeout");
    socket
        .set_write_timeout(Some(LIMIT))
        .expect("write timeout");
    let connection = ServerConnection::new(material().0.clone()).expect("TLS server");
    StreamOwned::new(connection, socket)
}

fn serve(listener: &TcpListener, script: &[Exchange], evidence: &PermissionEvidence, case: &str) {
    let mut wire = BufReader::new(tls_stream(listener));
    wire.get_mut()
        .write_all(b"* OK [CAPABILITY IMAP4rev1] scripted IMAP peer\r\n")
        .expect("greeting");
    let (_, _, username, password) = material();
    let mut login_accepted = false;
    let mut completed = 0;
    for _ in 0..16 {
        let mut line = String::new();
        match wire.by_ref().take(2049).read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => (),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                ) =>
            {
                break;
            }
            Err(error) => panic!("{case}: read IMAP command: {}", error.kind()),
        }
        assert!(
            line.len() <= 2048 && line.ends_with("\r\n"),
            "{case}: invalid IMAP command line"
        );
        let (tag, raw_command) = line.trim_end().split_once(' ').expect("tagged command");
        let normalized = raw_command
            .split_ascii_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_uppercase();
        let verb = normalized
            .split_ascii_whitespace()
            .next()
            .expect("IMAP verb");
        let reply = match verb {
            "CAPABILITY" => format!("* CAPABILITY IMAP4rev1\r\n{tag} OK CAPABILITY completed\r\n"),
            "LOGIN" => {
                assert!(
                    !login_accepted && completed == 0,
                    "{case}: unexpected LOGIN"
                );
                let arguments = raw_command
                    .split_ascii_whitespace()
                    .skip(1)
                    .map(|value| value.trim_matches('"'))
                    .collect::<Vec<_>>();
                assert!(
                    arguments == [username.as_str(), password.as_str()],
                    "{case}: unexpected login credentials"
                );
                login_accepted = true;
                format!("{tag} OK LOGIN completed\r\n")
            }
            "LOGOUT" => {
                write!(wire.get_mut(), "* BYE\r\n{tag} OK LOGOUT completed\r\n").ok();
                break;
            }
            _ => {
                assert!(login_accepted, "{case}: mailbox operation before login");
                let step = script
                    .get(completed)
                    .expect("unexpected extra mailbox operation");
                assert!(
                    step.command.matches(&normalized),
                    "{case}: unexpected mailbox operation at exchange {completed}"
                );
                if matches!(step.command, Command::Fetch) {
                    evidence.presence_reply_begun.store(true, Ordering::Release);
                }
                if matches!(step.command, Command::StoreRead | Command::StoreUnread) {
                    assert!(
                        evidence.granted_claim.load(Ordering::Acquire),
                        "{case}: STORE before a permitted claim"
                    );
                }
                completed += 1;
                let Some(completion) = step.completion else {
                    break;
                };
                // Keep the completion and trailing notice in the same TLS write.
                format!(
                    "{}{}{tag} {completion}\r\n{}",
                    step.untagged, step.final_lines, step.trailing_untagged
                )
            }
        };
        wire.get_mut()
            .write_all(reply.as_bytes())
            .expect("IMAP reply");
    }
    assert_eq!(completed, script.len(), "{case}: incomplete wire script");
}
