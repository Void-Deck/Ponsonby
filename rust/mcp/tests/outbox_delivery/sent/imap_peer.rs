// SPDX-License-Identifier: AGPL-3.0-only

use super::super::{
    ApprovalId, ApprovalLedger, LEDGER_KEY, SENDER, assert_state, idle_listener, peer,
};
use super::{FOLDER, VALIDITY};
use ponsonby_mcp::outbox::approval::ApprovalState;
use rusqlite::Connection;
use rustls::{ServerConnection, StreamOwned};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub(super) const PASSWORD: &str = "fictional-sent-copy-secret";
const TIMEOUT: Duration = Duration::from_secs(5);
const MAX_COMMAND_BYTES: usize = 512;
const APPEND_UID: u32 = 83;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Response {
    Saved,
    MissingReceipt,
    WrongReceiptValidity,
    Interrupted,
    RefusedBeforeContinuation,
    UnsolicitedAfterContinuation,
    PartialAfterContinuation,
    WithdrawnAfterCommand,
    MissingUidPlus,
    MissingSentRole,
    SharedNamespace,
    SharedAcl,
    MissingInsertRight,
    ChangedUidValidity,
    ChangedProviderId,
    WithdrawnAtWrite,
}

impl Response {
    fn may_receive_literal(self) -> bool {
        matches!(
            self,
            Self::Saved | Self::MissingReceipt | Self::WrongReceiptValidity | Self::Interrupted
        )
    }

    fn expects_append_command(self) -> bool {
        self.may_receive_literal()
            || matches!(
                self,
                Self::RefusedBeforeContinuation
                    | Self::UnsolicitedAfterContinuation
                    | Self::PartialAfterContinuation
                    | Self::WithdrawnAfterCommand
            )
    }

    fn capabilities(self) -> String {
        let mut capabilities = "IMAP4rev1 ACL NAMESPACE SPECIAL-USE".to_owned();
        if self != Self::MissingUidPlus {
            capabilities.push_str(" UIDPLUS");
        }
        if self == Self::ChangedProviderId {
            capabilities.push_str(" OBJECTID");
        }
        capabilities
    }
}

pub(super) struct AcceptedOnDisk {
    pub(super) database: PathBuf,
    pub(super) id: Arc<OnceLock<ApprovalId>>,
}

impl AcceptedOnDisk {
    fn assert(&self) {
        let connection = Connection::open(&self.database).expect("open independent ledger handle");
        let ledger =
            ApprovalLedger::open(connection, &LEDGER_KEY).expect("reopen ledger from disk");
        let id = self
            .id
            .get()
            .expect("review is registered before Sent connects");
        assert_state(&ledger, id, ApprovalState::Accepted);
    }
}

pub(super) fn start(
    expected_message: Vec<u8>,
    response: Response,
    acceptance: Option<AcceptedOnDisk>,
    append_command_seen: Option<Arc<AtomicBool>>,
) -> (SocketAddr, JoinHandle<TcpListener>) {
    let listener = idle_listener();
    let address = listener.local_addr().unwrap();
    let worker = start_on(
        listener,
        expected_message,
        response,
        acceptance,
        append_command_seen,
    );
    (address, worker)
}

pub(super) fn start_on(
    listener: TcpListener,
    expected_message: Vec<u8>,
    response: Response,
    acceptance: Option<AcceptedOnDisk>,
    append_command_seen: Option<Arc<AtomicBool>>,
) -> JoinHandle<TcpListener> {
    let config = Arc::clone(&peer::tls_material().0);
    thread::spawn(move || {
        let socket = accept(&listener);
        if let Some(acceptance) = acceptance {
            acceptance.assert();
        }
        let stream = StreamOwned::new(ServerConnection::new(config).unwrap(), socket);
        serve(
            BufReader::new(stream),
            &expected_message,
            response,
            append_command_seen.as_deref(),
        );
        listener
    })
}

fn accept(listener: &TcpListener) -> TcpStream {
    let deadline = Instant::now() + TIMEOUT;
    let socket = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "Sent client did not connect");
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("accept Sent session: {}", error.kind()),
        }
    };
    socket.set_nonblocking(false).unwrap();
    socket.set_read_timeout(Some(TIMEOUT)).unwrap();
    socket.set_write_timeout(Some(TIMEOUT)).unwrap();
    socket
}

type Wire = BufReader<StreamOwned<ServerConnection, TcpStream>>;

fn reply(wire: &mut Wire, response: &str) {
    wire.get_mut().write_all(response.as_bytes()).unwrap();
    wire.get_mut().flush().unwrap();
}

fn command(wire: &mut Wire) -> Option<String> {
    let mut received = String::new();
    let result = wire
        .take(MAX_COMMAND_BYTES as u64 + 1)
        .read_line(&mut received);
    match result {
        Ok(0) => None,
        Err(error) if error.kind() == ErrorKind::UnexpectedEof && received.is_empty() => None,
        Err(error) => panic!("read Sent command: {}", error.kind()),
        Ok(_) => {
            assert!(received.len() <= MAX_COMMAND_BYTES);
            assert!(received.ends_with("\r\n"), "complete Sent command");
            received.truncate(received.len() - 2);
            Some(received)
        }
    }
}

#[derive(Default)]
struct FolderProof {
    namespace: bool,
    role: bool,
    rights: bool,
    acl: bool,
    selection: bool,
}

fn serve(
    mut wire: Wire,
    expected_message: &[u8],
    response: Response,
    append_command_seen: Option<&AtomicBool>,
) {
    let capabilities = response.capabilities();
    reply(
        &mut wire,
        &format!("* OK [CAPABILITY {capabilities}] fictional Sent peer\r\n"),
    );
    let mut authenticated = false;
    let mut observed = FolderProof::default();
    let mut append_started = false;
    let mut appended = false;
    let mut decisive_response = response == Response::MissingUidPlus;
    let folder = format!("\"{FOLDER}\"");
    for _ in 0..16 {
        let Some(line) = command(&mut wire) else {
            break;
        };
        let (tag, command) = line.split_once(' ').expect("tagged Sent command");
        let (verb, arguments) = command.split_once(' ').unwrap_or((command, ""));
        let verb = verb.to_ascii_uppercase();
        if verb == "LOGOUT" {
            reply(
                &mut wire,
                &format!("* BYE Sent fixture finished\r\n{tag} OK logout\r\n"),
            );
            break;
        }
        if verb == "CAPABILITY" {
            assert!(arguments.is_empty());
            reply(
                &mut wire,
                &format!("* CAPABILITY {capabilities}\r\n{tag} OK capability\r\n"),
            );
            continue;
        }
        if verb == "LOGIN" {
            let mut credentials = arguments
                .split_ascii_whitespace()
                .map(|part| part.trim_matches('"'));
            assert!(
                !authenticated
                    && credentials.next() == Some(SENDER)
                    && credentials.next() == Some(PASSWORD)
                    && credentials.next().is_none(),
                "one login with the qualified synthetic account"
            );
            authenticated = true;
            reply(&mut wire, &format!("{tag} OK login\r\n"));
            continue;
        }

        assert!(authenticated, "Sent folder proof follows verified login");
        let evidence = match verb.as_str() {
            "NAMESPACE" => {
                assert!(arguments.is_empty());
                observed.namespace = true;
                if response == Response::SharedNamespace {
                    decisive_response = true;
                    "* NAMESPACE ((\"Personal/\" \"/\")) ((\"\" \"/\")) NIL\r\n".to_owned()
                } else {
                    "* NAMESPACE ((\"\" \"/\")) NIL NIL\r\n".to_owned()
                }
            }
            "LIST" => {
                assert!(
                    [
                        format!("\"\" {folder}"),
                        format!("\"\" {folder} RETURN (SPECIAL-USE)"),
                        format!("(SPECIAL-USE) \"\" {folder}"),
                    ]
                    .iter()
                    .any(|expected| arguments.eq_ignore_ascii_case(expected)
                        && arguments.contains(&folder)),
                    "LIST must name only the approved Sent folder"
                );
                observed.role = true;
                let role = if response == Response::MissingSentRole {
                    decisive_response = true;
                    "\\HasNoChildren"
                } else {
                    "\\HasNoChildren \\Sent"
                };
                format!("* LIST ({role}) \"/\" {folder}\r\n")
            }
            "MYRIGHTS" => {
                assert_eq!(arguments, folder);
                observed.rights = true;
                let rights = if response == Response::MissingInsertRight {
                    decisive_response = true;
                    "lrs"
                } else {
                    "lris"
                };
                format!("* MYRIGHTS {folder} {rights}\r\n")
            }
            "GETACL" => {
                assert_eq!(arguments, folder);
                observed.acl = true;
                let other = if response == Response::SharedAcl {
                    decisive_response = true;
                    " \"anyone\" l"
                } else {
                    ""
                };
                format!("* ACL {folder} \"{SENDER}\" lris{other}\r\n")
            }
            "EXAMINE" => {
                assert_eq!(arguments, folder);
                observed.selection = true;
                let validity = if response == Response::ChangedUidValidity {
                    decisive_response = true;
                    VALIDITY + 1
                } else {
                    VALIDITY
                };
                let identity = if response == Response::ChangedProviderId {
                    decisive_response = true;
                    "* OK [MAILBOXID (F-other)] object identity\r\n"
                } else {
                    ""
                };
                reply(
                    &mut wire,
                    &format!(
                        "* FLAGS (\\Seen)\r\n* 0 EXISTS\r\n* 0 RECENT\r\n{identity}* OK [UIDVALIDITY {validity}] validity\r\n* OK [UIDNEXT {APPEND_UID}] next UID\r\n{tag} OK [READ-ONLY] examined\r\n"
                    ),
                );
                continue;
            }
            "APPEND" => {
                assert!(
                    response.expects_append_command() || response == Response::WithdrawnAtWrite,
                    "unsafe folder preflight sent APPEND"
                );
                assert!(!append_started, "the Sent copy never retries an append");
                append_started = true;
                assert!(
                    observed.namespace
                        && observed.role
                        && observed.rights
                        && observed.acl
                        && observed.selection,
                    "all live evidence precedes the first write"
                );
                let command = format!("{folder} (\\Seen) {{{}}}", expected_message.len());
                assert_eq!(
                    arguments, command,
                    "append to the exact folder with Seen and a synchronizing literal"
                );
                assert!(
                    wire.buffer().is_empty(),
                    "literal bytes must wait for the server's continuation"
                );
                if response == Response::RefusedBeforeContinuation {
                    decisive_response = true;
                    reply(&mut wire, &format!("{tag} NO cannot append\r\n"));
                    continue;
                }
                if let Some(seen) = append_command_seen {
                    seen.store(true, Ordering::SeqCst);
                }
                let continuation = match response {
                    Response::UnsolicitedAfterContinuation => {
                        "+ ready to receive the message\r\n* 17 EXISTS\r\n"
                    }
                    Response::PartialAfterContinuation => {
                        "+ ready to receive the message\r\n* 17 EX"
                    }
                    _ => "+ ready to receive the message\r\n",
                };
                // Deliver the continuation and any trailing bytes in one TLS write.
                reply(&mut wire, continuation);
                if matches!(
                    response,
                    Response::UnsolicitedAfterContinuation
                        | Response::PartialAfterContinuation
                        | Response::WithdrawnAtWrite
                        | Response::WithdrawnAfterCommand
                ) {
                    decisive_response = true;
                    // Once the server continues APPEND, any byte would begin the literal.
                    match wire.read(&mut [0]) {
                        Ok(0) => (),
                        Err(error) if error.kind() == ErrorKind::UnexpectedEof => (),
                        _ => panic!("the client must close APPEND without releasing any byte"),
                    }
                    break;
                }
                let mut literal = vec![0; expected_message.len() + 2];
                wire.read_exact(&mut literal).unwrap();
                assert_eq!(&literal[..expected_message.len()], expected_message);
                assert_eq!(&literal[expected_message.len()..], b"\r\n");
                appended = true;
                match response {
                    Response::Saved => {
                        reply(
                            &mut wire,
                            &format!("{tag} OK [APPENDUID {VALIDITY} {APPEND_UID}] saved\r\n"),
                        );
                    }
                    Response::MissingReceipt => {
                        reply(&mut wire, &format!("{tag} OK unqualified success\r\n"));
                    }
                    Response::WrongReceiptValidity => {
                        let other = VALIDITY + 1;
                        reply(
                            &mut wire,
                            &format!(
                                "{tag} OK [APPENDUID {other} {APPEND_UID}] wrong validity\r\n"
                            ),
                        );
                    }
                    Response::Interrupted => return,
                    _ => unreachable!(),
                }
                continue;
            }
            _ => panic!("unexpected operation in read-only Sent preflight"),
        };
        reply(&mut wire, &format!("{evidence}{tag} OK evidence\r\n"));
    }
    if response != Response::WithdrawnAtWrite {
        assert_eq!(
            append_started,
            response.expects_append_command(),
            "expected APPEND command"
        );
    }
    assert_eq!(
        appended,
        response.may_receive_literal(),
        "expected Sent write"
    );
    if response == Response::WithdrawnAtWrite {
        assert!(
            observed.namespace
                && observed.role
                && observed.rights
                && observed.acl
                && observed.selection
        );
    } else if !response.may_receive_literal() {
        assert!(
            decisive_response,
            "peer presented the intended denial evidence"
        );
    }
}
