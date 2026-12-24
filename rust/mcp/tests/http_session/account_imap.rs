// SPDX-License-Identifier: AGPL-3.0-only

use std::future::Future;
use std::io::ErrorKind;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, server::TlsStream};

use super::browser_fixture::BrowserFixture;
use super::tls;

const IMAP_LIMIT: Duration = Duration::from_secs(6);
const UID: u32 = 707;
const UID_VALIDITY: u32 = 303;
const MIME_HEADERS: &str = concat!(
    "Content-Type: text/plain; charset=UTF-8\r\n",
    "Content-Transfer-Encoding: 8bit\r\n\r\n"
);

type Wire = BufReader<TlsStream<TcpStream>>;

// Both mailboxes intentionally reuse the same UIDVALIDITY and UID.
pub(super) const ALICE: Account = Account {
    mailbox: "alice-fixture@example.test",
    password: "app-credential-alice-fictional",
    subject: "Fictional copper lighthouse",
    body: "Alice's fictional lighthouse inventory is complete.",
};
pub(super) const BOB: Account = Account {
    mailbox: "bob-fixture@example.test",
    password: "app-credential-bob-fictional",
    subject: "Fictional paper telescope",
    body: "Bob's fictional telescope inventory is complete.",
};

#[derive(Clone, Copy)]
pub(super) struct Account {
    pub(super) mailbox: &'static str,
    pub(super) password: &'static str,
    pub(super) subject: &'static str,
    pub(super) body: &'static str,
}

#[derive(Clone, Copy)]
pub(super) enum Exchange {
    Credential {
        password: &'static str,
        accepted: bool,
    },
    Listing,
    Body,
    MarkRead,
}

pub(super) async fn with_imap<T>(
    fixture: &BrowserFixture,
    account: Account,
    exchange: Exchange,
    request: impl Future<Output = T>,
) -> T {
    let listener = fixture.imap_listener();
    let peer = timeout(IMAP_LIMIT, serve(&listener, account, exchange));
    let (response, served) = tokio::join!(request, peer);
    served.expect("the expected account reached the synthetic IMAP operation");
    fixture.assert_no_imap();
    response
}

pub(super) async fn with_optional_imap<T>(
    fixture: &BrowserFixture,
    account: Account,
    exchange: Exchange,
    request: impl Future<Output = T>,
) -> T {
    // Make valid credentials usable even when an earlier form check can reject the request.
    let listener = fixture.imap_listener();
    tokio::pin!(request);
    let response = tokio::select! {
        response = &mut request => response,
        () = serve(&listener, account, exchange) => request.await,
    };
    fixture.assert_no_imap();
    response
}

async fn serve(listener: &TcpListener, account: Account, exchange: Exchange) {
    let (socket, _) = listener
        .accept()
        .await
        .expect("accept synthetic IMAP client");
    let (server, _, _, _) = tls::material();
    let tls = TlsAcceptor::from(server)
        .accept(socket)
        .await
        .expect("use the synthetic IMAP TLS server");
    let mut wire = BufReader::new(tls);
    send(
        &mut wire,
        "* OK [CAPABILITY IMAP4rev1] synthetic mailbox ready\r\n",
    )
    .await;
    let mut saw_login = false;
    let mut authenticated = false;
    let mut selected = false;
    let mut subject_returned = false;
    let mut body_returned = false;
    let mut flags_fetches = 0;
    let mut seen_stored = false;
    for _ in 0..20 {
        let Some(command) = read_command(&mut wire).await else {
            break;
        };
        let (tag, arguments) = command.split_once(' ').expect("tagged IMAP command");
        let upper = arguments.to_ascii_uppercase();
        let (verb, argument) = upper.split_once(' ').unwrap_or((&upper, ""));
        let response = match verb {
            "CAPABILITY" => format!("* CAPABILITY IMAP4rev1\r\n{tag} OK CAPABILITY\r\n"),
            "LOGIN" => {
                let (password, accepted) = match exchange {
                    Exchange::Credential { password, accepted } => (password, accepted),
                    Exchange::Listing | Exchange::Body | Exchange::MarkRead => {
                        (account.password, true)
                    }
                };
                let fields = arguments.split_ascii_whitespace().skip(1);
                assert!(!saw_login, "one login per connection");
                assert!(
                    fields
                        .map(|value| value.trim_matches('"'))
                        .eq([account.mailbox, password]),
                    "LOGIN must use the expected verified mailbox and its selected credential"
                );
                saw_login = true;
                authenticated = accepted;
                if accepted {
                    format!("{tag} OK LOGIN\r\n")
                } else {
                    format!("{tag} NO LOGIN refused\r\n")
                }
            }
            "SELECT" if matches!(exchange, Exchange::MarkRead) => {
                assert!(authenticated && !selected && argument.trim_matches('"') == "INBOX");
                selected = true;
                format!(
                    "* FLAGS (\\Seen \\Flagged)\r\n* 1 EXISTS\r\n* 0 RECENT\r\n* OK [UIDVALIDITY {UID_VALIDITY}] identity\r\n\
                     * OK [PERMANENTFLAGS (\\Seen \\Flagged)] writable flags\r\n{tag} OK [READ-WRITE] SELECT\r\n"
                )
            }
            "UID" if selected && matches!(exchange, Exchange::MarkRead) => match argument {
                "FETCH 707 (UID FLAGS)" | "FETCH 707 (FLAGS UID)" => {
                    assert_eq!(flags_fetches, u8::from(seen_stored));
                    flags_fetches += 1;
                    let flags = if seen_stored {
                        "\\Flagged \\Seen"
                    } else {
                        "\\Flagged"
                    };
                    format!("* 1 FETCH (UID {UID} FLAGS ({flags}))\r\n{tag} OK FETCH\r\n")
                }
                "STORE 707 +FLAGS.SILENT (\\SEEN)" => {
                    assert_eq!(flags_fetches, 1);
                    assert!(!seen_stored);
                    seen_stored = true;
                    format!("{tag} OK STORE\r\n")
                }
                _ => panic!("unexpected read-state operation in synthetic account exchange"),
            },
            "EXAMINE" => {
                assert!(authenticated && argument.trim_matches('"') == "INBOX");
                assert!(
                    matches!(exchange, Exchange::Listing | Exchange::Body),
                    "consent login must not browse the mailbox"
                );
                selected = true;
                format!(
                    "* FLAGS (\\Seen)\r\n* 1 EXISTS\r\n* 0 RECENT\r\n* OK [UIDVALIDITY {UID_VALIDITY}] identity\r\n\
                     * OK [UIDNEXT 708] next message\r\n{tag} OK [READ-ONLY] EXAMINE\r\n"
                )
            }
            "UID" if selected && argument.starts_with("SEARCH ") => {
                format!("* SEARCH {UID}\r\n{tag} OK SEARCH\r\n")
            }
            "SEARCH" if selected => format!("* SEARCH 1\r\n{tag} OK SEARCH\r\n"),
            "FETCH" | "UID" if selected => {
                let items = if verb == "UID" {
                    argument.strip_prefix("FETCH ").expect("UID FETCH")
                } else {
                    argument
                };
                let (range, items) = items.split_once(' ').expect("FETCH range and data items");
                if matches!(exchange, Exchange::Body) {
                    assert_eq!((verb, range), ("UID", "707"), "body reads the exact UID");
                }
                let items = items
                    .strip_prefix('(')
                    .and_then(|wrapped| wrapped.strip_suffix(')'))
                    .unwrap_or(items);
                let values = items
                    .strip_prefix("UID ")
                    .or_else(|| items.strip_suffix(" UID"))
                    .unwrap_or(items);
                if values == "UID" {
                    format!("* 1 FETCH (UID {UID})\r\n{tag} OK FETCH\r\n")
                } else {
                    let (section, partial) = values
                        .strip_prefix("BODY.PEEK[")
                        .and_then(|item| item.split_once(']'))
                        .expect("fetch only the granted sections without marking the message");
                    let literal = match (exchange, section) {
                        (Exchange::Listing, "HEADER.FIELDS (SUBJECT)") => {
                            subject_returned = true;
                            format!("Subject: {}\r\n\r\n", account.subject)
                        }
                        (
                            Exchange::Body,
                            "HEADER.FIELDS (CONTENT-TYPE CONTENT-DISPOSITION CONTENT-TRANSFER-ENCODING)",
                        ) => MIME_HEADERS.to_owned(),
                        (Exchange::Body, "TEXT") => {
                            body_returned = true;
                            account.body.to_owned()
                        }
                        _ => panic!("unexpected IMAP section in synthetic account exchange"),
                    };
                    let origin = if partial.is_empty() {
                        ""
                    } else {
                        assert!(partial.starts_with("<0.") && partial.ends_with('>'));
                        "<0>"
                    };
                    format!(
                        "* 1 FETCH (UID {UID} BODY[{section}]{origin} {{{}}}\r\n{literal})\r\n{tag} OK FETCH\r\n",
                        literal.len()
                    )
                }
            }
            "NOOP" if authenticated => format!("{tag} OK NOOP\r\n"),
            "LOGOUT" => {
                let _ = wire
                    .get_mut()
                    .write_all(format!("* BYE done\r\n{tag} OK LOGOUT\r\n").as_bytes())
                    .await;
                break;
            }
            _ => panic!("unexpected IMAP operation in synthetic account exchange"),
        };
        send(&mut wire, &response).await;
    }
    assert!(
        saw_login,
        "the synthetic exchange checked the account credential"
    );
    match exchange {
        Exchange::Credential { .. } => assert!(!selected),
        Exchange::Listing => assert!(subject_returned && !body_returned),
        Exchange::Body => assert!(body_returned && !subject_returned),
        Exchange::MarkRead => assert!(seen_stored && flags_fetches == 2),
    }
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
        Err(error) => panic!("synthetic IMAP read failed: {:?}", error.kind()),
    }
}

async fn send(wire: &mut Wire, reply: &str) {
    wire.get_mut()
        .write_all(reply.as_bytes())
        .await
        .expect("send scripted IMAP reply");
}
