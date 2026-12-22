// SPDX-License-Identifier: AGPL-3.0-only

use std::io::{self, ErrorKind};
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::LocalSet;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, server::TlsStream};

use super::{BrowserFixture, IMAP_PASSWORD, MAILBOX, approve, bearer, exchange, login, tls};
use crate::client::{call, receive, rpc};

const SUBJECT: &str = "Fictional beacon inventory";
const SUBJECT_SECTION: &str = "HEADER.FIELDS (SUBJECT)";
const IMAP_IO_LIMIT: Duration = Duration::from_secs(5);
const CANCELLATION_LIMIT: Duration = Duration::from_secs(5);
const OFFLINE_WITHDRAWAL_LIMIT: Duration = Duration::from_millis(2500);

type Wire = BufReader<TlsStream<TcpStream>>;

#[tokio::test(flavor = "current_thread")]
async fn blocking_imap_stops_on_disconnect_and_offline_withdrawal_needs_no_provider_response() {
    LocalSet::new()
        .run_until(async {
            let fixture = BrowserFixture::launch().await;
            let review = login(&fixture, 35).await;
            let code = approve(fixture.issuer, &review, false).await;
            let access = bearer(exchange(fixture.issuer, &code, &review.verifier).await);
            let listener = fixture.imap_listener();

            let start = || call(fixture.mcp, &access, "list_messages", json!({"limit": 1}));
            let control = start().await;
            let held = HeldFetch::accept(&listener).await;
            let (control, ()) = tokio::join!(receive(control), held.deliver());
            let page = control.tool_result();
            let messages = page["messages"].as_array().expect("authorized INBOX page");
            assert_eq!(messages.len(), 1);
            assert_eq!(messages[0]["subject"], SUBJECT);
            assert!(messages[0]["reference"].as_str().is_some_and(|reference| !reference.is_empty()));

            let disconnected = start().await;
            let mut held = HeldFetch::accept(&listener).await;
            drop(disconnected);
            let command = timeout(CANCELLATION_LIMIT, read_command(&mut held.wire))
                .await
                .expect("the blocked IMAP socket closes within the 3-second read bound plus scheduling margin");
            assert!(command.is_none(), "client cancellation allowed another IMAP command");

            let pending = start().await;
            let held = HeldFetch::accept(&listener).await;
            // The bound is shorter than an ordinary blocked IMAP socket read. The
            // offline ledger write must finish before the fixture lets that read progress.
            timeout(OFFLINE_WITHDRAWAL_LIMIT, fixture.withdraw_offline())
                .await
                .expect("emergency withdrawal did not wait for the held IMAP reply");
            let denied = receive(rpc(fixture.mcp, Some(&access), "tools/list", None).await).await;
            assert_eq!(denied.status, 401, "the offline change applies to a fresh HTTP request");
            let (pending, ()) = tokio::join!(receive(pending), held.deliver());
            assert_eq!(
                pending.rpc_result(),
                json!({"isError": true, "content": [{"type": "text", "text": "Inbox unavailable."}]}),
            );
            fixture.assert_no_imap();
        })
        .await;
}

struct HeldFetch {
    wire: Wire,
    reply: String,
}

impl HeldFetch {
    async fn accept(listener: &TcpListener) -> Self {
        timeout(IMAP_IO_LIMIT, async {
            let (socket, _) = listener.accept().await.expect("accept the private IMAP client");
            let (server, _, _, _) = tls::material();
            let wire = TlsAcceptor::from(server).accept(socket).await.expect("fixture IMAP TLS");
            let mut wire = BufReader::new(wire);
            send(&mut wire, "* OK [CAPABILITY IMAP4rev1] synthetic mailbox ready\r\n")
                .await
                .expect("send IMAP greeting");
            let mut authenticated = false;
            let mut selected = false;
            for _ in 0..16 {
                let command = read_command(&mut wire).await.expect("receive the authorized IMAP command");
                let (tag, arguments) = command.split_once(' ').expect("tagged IMAP command");
                let upper = arguments.to_ascii_uppercase();
                let (verb, argument) = upper.split_once(' ').unwrap_or((&upper, ""));
                let reply = match verb {
                    "CAPABILITY" => format!("* CAPABILITY IMAP4rev1\r\n{tag} OK capabilities\r\n"),
                    "LOGIN" => {
                        let fields = arguments.split_ascii_whitespace().skip(1);
                        assert!(fields.map(|item| item.trim_matches('"')).eq([MAILBOX, IMAP_PASSWORD]));
                        assert!(!authenticated, "only one synthetic login");
                        authenticated = true;
                        format!("{tag} OK signed fixture login\r\n")
                    }
                    "EXAMINE" => {
                        assert!(authenticated && argument.trim_matches('"') == "INBOX");
                        selected = true;
                        selection(tag)
                    }
                    "FETCH" | "UID" => {
                        assert!(selected, "read only the selected fictional INBOX");
                        let fetch = if verb == "UID" {
                            if argument.starts_with("SEARCH ") {
                                send(&mut wire, &format!("* SEARCH 707\r\n{tag} OK search completed\r\n"))
                                    .await
                                    .expect("send one fictional UID");
                                continue;
                            }
                            argument.strip_prefix("FETCH ").expect("the selected read uses UID FETCH")
                        } else {
                            argument
                        };
                        let (_, items) = fetch.split_once(' ').expect("FETCH range and data items");
                        let items = items.trim_start_matches('(').trim_end_matches(')');
                        if items == "UID" {
                            format!("* 1 FETCH (UID 707)\r\n{tag} OK membership\r\n")
                        } else {
                            let request = format!("BODY.PEEK[{SUBJECT_SECTION}]");
                            let section = items.strip_prefix("UID ").or_else(|| items.strip_suffix(" UID"))
                                .expect("subject reads also prove the message UID");
                            let suffix = section.strip_prefix(&request)
                                .expect("read only the granted Subject section without marking");
                            let origin = if suffix.is_empty() {
                                ""
                            } else {
                                assert!(suffix.starts_with("<0.") && suffix.ends_with('>'));
                                "<0>"
                            };
                            let body = format!("Subject: {SUBJECT}\r\n\r\n");
                            let reply = format!(
                                "* 1 FETCH (UID 707 BODY[{SUBJECT_SECTION}]{origin} {{{}}}\r\n{body})\r\n{tag} OK subject\r\n",
                                body.len(),
                            );
                            return Self { wire, reply };
                        }
                    }
                    "SEARCH" => {
                        assert!(selected);
                        format!("* SEARCH 1\r\n{tag} OK search completed\r\n")
                    }
                    _ => panic!("unexpected command before the Subject fetch"),
                };
                send(&mut wire, &reply).await.expect("send the scripted IMAP reply");
            }
            panic!("the signed INBOX read did not ask for Subject");
        })
        .await
        .expect("the signed read reached the held Subject response")
    }

    async fn deliver(mut self) {
        timeout(IMAP_IO_LIMIT, async {
            if send(&mut self.wire, &self.reply).await.is_err() {
                return;
            }
            for _ in 0..4 {
                let Some(command) = read_command(&mut self.wire).await else {
                    return;
                };
                let (tag, verb) = command.split_once(' ').expect("tagged IMAP command");
                let upper = verb.to_ascii_uppercase();
                let reply = match upper.as_str() {
                    "EXAMINE INBOX" | "EXAMINE \"INBOX\"" => selection(tag),
                    "NOOP" => format!("{tag} OK NOOP\r\n"),
                    "LOGOUT" => {
                        let _ = send(
                            &mut self.wire,
                            &format!("* BYE done\r\n{tag} OK LOGOUT\r\n"),
                        )
                        .await;
                        return;
                    }
                    _ => panic!("unexpected command after the Subject fetch"),
                };
                if send(&mut self.wire, &reply).await.is_err() {
                    return;
                }
            }
            panic!("IMAP fixture exceeded its final identity-check budget");
        })
        .await
        .expect("IMAP fixture finished after a delivered or discarded Subject response");
    }
}

fn selection(tag: &str) -> String {
    format!(
        "* FLAGS (\\Seen)\r\n* 1 EXISTS\r\n* 0 RECENT\r\n* OK [UIDVALIDITY 303] mailbox identity\r\n\
         * OK [UIDNEXT 708] next message\r\n{tag} OK [READ-ONLY] selected INBOX\r\n"
    )
}

async fn send(wire: &mut Wire, reply: &str) -> io::Result<()> {
    wire.get_mut().write_all(reply.as_bytes()).await
}

async fn read_command(wire: &mut Wire) -> Option<String> {
    let mut line = String::new();
    match wire.take(2049).read_line(&mut line).await {
        Ok(0) => None,
        Ok(length) => {
            assert!(
                length <= 2048 && line.ends_with("\r\n"),
                "bounded IMAP command"
            );
            line.truncate(length - 2);
            Some(line)
        }
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
            ) =>
        {
            None
        }
        Err(error) => panic!("unexpected IMAP fixture read error: {:?}", error.kind()),
    }
}
