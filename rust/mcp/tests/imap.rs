// SPDX-License-Identifier: AGPL-3.0-only

use ponsonby_mcp::imap::ImapAccount;
use ponsonby_mcp::mail_read::{MessageKey, MessageUnavailable, read_section};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

#[path = "imap/tls.rs"]
mod tls;

const BODY: &str = "Bonjour, café.";
const ROOT_HEADERS: &str = "Content-Type: multipart/mixed; boundary=outer\r\n\r\n";
const ENCLOSING_HEADERS: &str = "Content-Type: multipart/alternative; boundary=inner\r\n\r\n";
const LEAF_HEADERS: &str =
    "Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n";
const BODYSTRUCTURE: &str = concat!(
    "(((",
    "\"TEXT\" \"HTML\" (\"CHARSET\" \"UTF-8\") NIL NIL \"8BIT\" 12 1 NIL NIL NIL NIL)",
    "(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"8BIT\" 15 1 NIL NIL NIL NIL)",
    " \"ALTERNATIVE\" (\"BOUNDARY\" \"inner\") NIL NIL NIL)",
    "(\"APPLICATION\" \"OCTET-STREAM\" (\"NAME\" \"omit.bin\") NIL NIL \"BASE64\" 8 NIL ",
    "(\"ATTACHMENT\" (\"FILENAME\" \"omit.bin\")) NIL NIL)",
    " \"MIXED\" (\"BOUNDARY\" \"outer\") NIL NIL NIL)"
);
const EMPTY_LEAF_STRUCTURE: &str = concat!(
    "(((",
    "\"TEXT\" \"HTML\" (\"CHARSET\" \"UTF-8\") NIL NIL \"8BIT\" 12 1 NIL NIL NIL NIL)",
    "(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL \"Notes -12\" \"8BIT\" {octets} 0 NIL NIL NIL NIL)",
    " \"ALTERNATIVE\" (\"BOUNDARY\" \"inner\") NIL NIL NIL)",
    " \"MIXED\" (\"BOUNDARY\" \"outer-notes\") NIL NIL NIL)"
);
const INLINE_MIXED_STRUCTURE: &str = concat!(
    "((",
    "\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"8BIT\" 15 1 NIL NIL NIL NIL)",
    "(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"8BIT\" 15 1 NIL NIL NIL NIL)",
    " \"MIXED\" (\"BOUNDARY\" \"outer\") NIL NIL NIL)"
);
const RELATED_STRUCTURE: &str = concat!(
    "((",
    "\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") \"<other@fixture.invalid>\" NIL \"8BIT\" 15 1 NIL NIL NIL NIL)",
    "(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") \"<root@fixture.invalid>\" NIL \"8BIT\" 15 1 NIL NIL NIL NIL)",
    " \"RELATED\" (\"BOUNDARY\" \"outer\" \"TYPE\" \"text/plain\" \"START\" \"<root@fixture.invalid>\")",
    " NIL NIL NIL)"
);
const HEADER_WITHOUT_SEPARATOR: &str =
    "Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n";
const CLOSED: &str = "* OK [CLOSED] Previous mailbox closed.\r\n";
const UID: u32 = 707;
const UID_VALIDITY: u32 = 303;
const LIMIT: Duration = Duration::from_secs(4);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Case {
    Read,
    RootText,
    RootSpacedParameter,
    DuplicateSpacedParameter,
    RelatedQuotedStart,
    RelatedUnquotedStart,
    HeaderOnlyEmpty,
    HeaderOnlyWithContent,
    LeafOctetCount(i32),
    Revoked,
    WrongHostname,
    StaleMailbox,
    ChangedUidValidity,
    ClosedOnReselection,
    ClosedOnInitialSelection,
    ClosedDuringFetch,
    RepeatedClosed,
    ClosedAfterSelectionMetadata,
    ClosedChangedUidValidity,
    ClosedWithoutReadOnly,
    ReadWriteMailbox,
    AttachedLeaf,
    ConflictingRoot,
    MalformedRoot,
    ConflictingAncestor,
    InvalidFirstMixedPart,
    OversizedLiteral,
    WrongSection,
    WrongUid,
    WrongOrigin,
    MissingBody,
    ShortBody,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fetch {
    Structure,
    RootHeaders,
    FirstMime,
    SecondMime,
    LeafMime,
    Section,
    RelatedSection,
    Text,
}

#[derive(Default)]
struct Observed {
    login: bool,
    examinations: usize,
    fetches: Vec<Fetch>,
}

#[test]
fn reads_only_the_preferred_plain_leaf_and_preserves_utf8() {
    let (result, observed) = exercise(Case::Read);
    assert_eq!(result.as_deref().expect("the message is readable"), BODY);
    assert_metadata(&observed);
    assert!(observed.fetches.contains(&Fetch::Section));
    assert_eq!(observed.examinations, 2);
}

#[test]
fn reads_root_text_with_a_mime_comment_without_discovering_other_parts() {
    let (result, observed) = exercise(Case::RootText);
    assert_eq!(result.as_deref().expect("the message is readable"), BODY);
    assert_eq!(observed.fetches, [Fetch::RootHeaders, Fetch::Text]);
    assert_eq!(observed.examinations, 2);
}

#[test]
fn accepts_parameter_whitespace_but_refuses_ambiguous_duplicates() {
    let (result, observed) = exercise(Case::RootSpacedParameter);
    assert_eq!(result.as_deref().expect("spaced parameter is valid"), BODY);
    assert_eq!(observed.fetches, [Fetch::RootHeaders, Fetch::Text]);
    assert_eq!(observed.examinations, 2);

    assert_refused(Case::DuplicateSpacedParameter, |observed| {
        assert_eq!(observed.fetches, [Fetch::RootHeaders]);
    });
}

#[test]
fn related_start_selects_the_named_root_in_quoted_and_unquoted_forms() {
    for case in [Case::RelatedQuotedStart, Case::RelatedUnquotedStart] {
        let (result, observed) = exercise(case);
        assert_eq!(
            result
                .as_deref()
                .unwrap_or_else(|_| panic!("{case:?} withheld the named related root")),
            BODY
        );
        for fetch in [
            Fetch::RootHeaders,
            Fetch::Structure,
            Fetch::SecondMime,
            Fetch::RelatedSection,
        ] {
            assert!(
                observed.fetches.contains(&fetch),
                "{case:?} skipped {fetch:?}"
            );
        }
        assert_eq!(observed.examinations, 2);
    }
}

#[test]
fn a_missing_header_separator_requires_an_empty_text_literal() {
    let (result, observed) = exercise(Case::HeaderOnlyEmpty);
    assert_eq!(result.as_deref().expect("confirmed empty body"), "");
    assert_eq!(observed.fetches, [Fetch::RootHeaders, Fetch::Text]);
    assert_eq!(observed.examinations, 2);

    assert_refused(Case::HeaderOnlyWithContent, |observed| {
        assert_eq!(observed.fetches, [Fetch::RootHeaders, Fetch::Text]);
    });
}

#[test]
fn zero_octets_are_readable_with_hyphens_in_quoted_mime_metadata() {
    let (result, observed) = exercise(Case::LeafOctetCount(0));
    assert_eq!(result.as_deref().expect("valid empty multipart leaf"), "");
    assert_metadata(&observed);
    assert!(observed.fetches.contains(&Fetch::Section));
    assert_eq!(observed.examinations, 2);
}

#[test]
fn negative_bodystructure_octet_counts_prevent_body_fetch() {
    for octets in [-1, -12] {
        assert_refused(Case::LeafOctetCount(octets), |observed| {
            assert!(observed.fetches.contains(&Fetch::Structure));
            assert!(!observed.fetches.contains(&Fetch::Section));
        });
    }
}

#[test]
fn malformed_root_headers_prevent_structure_and_body_requests() {
    assert_refused(Case::MalformedRoot, |observed| {
        assert_eq!(observed.fetches, [Fetch::RootHeaders]);
        assert_eq!(observed.examinations, 1);
    });
}

#[test]
fn withdrawal_after_metadata_prevents_the_section_request() {
    assert_refused(Case::Revoked, |observed| {
        assert_metadata(observed);
        assert!(!observed.fetches.contains(&Fetch::Section));
    });
}

#[test]
fn wrong_tls_hostname_prevents_login() {
    assert_refused(Case::WrongHostname, |observed| {
        assert!(!observed.login);
        assert_eq!(observed.examinations, 0);
        assert!(observed.fetches.is_empty());
    });
}

#[test]
fn refuses_mailbox_identity_mismatch_or_write_access_before_fetching() {
    for case in [Case::StaleMailbox, Case::ReadWriteMailbox] {
        assert_refused(case, |observed| {
            assert!(observed.login);
            assert_eq!(observed.examinations, 1);
            assert!(observed.fetches.is_empty());
        });
    }
}

#[test]
fn uidvalidity_change_after_the_literal_withholds_the_body() {
    assert_refused(Case::ChangedUidValidity, |observed| {
        assert_metadata(observed);
        assert!(observed.fetches.contains(&Fetch::Section));
        assert_eq!(observed.examinations, 2);
    });
}

#[test]
fn closed_before_reselection_accepts_the_same_read_only_mailbox() {
    let (result, observed) = exercise(Case::ClosedOnReselection);
    assert_eq!(
        result.as_deref().expect("read-only replacement selection"),
        BODY
    );
    assert_metadata(&observed);
    assert!(observed.fetches.contains(&Fetch::Section));
    assert_eq!(observed.examinations, 2);
}

#[test]
fn closed_on_initial_selection_prevents_any_fetch() {
    assert_refused(Case::ClosedOnInitialSelection, |observed| {
        assert_eq!(observed.examinations, 1);
        assert!(observed.fetches.is_empty());
    });
}

#[test]
fn closed_during_fetch_withholds_the_body() {
    assert_refused(Case::ClosedDuringFetch, |observed| {
        assert_metadata(observed);
        assert!(observed.fetches.contains(&Fetch::Section));
    });
}

#[test]
fn closed_reselection_requires_one_notification_and_same_read_only_epoch() {
    for case in [
        Case::RepeatedClosed,
        Case::ClosedAfterSelectionMetadata,
        Case::ClosedChangedUidValidity,
        Case::ClosedWithoutReadOnly,
    ] {
        assert_refused(case, |observed| {
            assert_metadata(observed);
            assert!(observed.fetches.contains(&Fetch::Section));
            assert_eq!(observed.examinations, 2);
        });
    }
}

#[test]
fn attachment_and_conflicting_enclosing_metadata_prevent_body_fetch() {
    for (case, metadata) in [
        (Case::AttachedLeaf, Fetch::LeafMime),
        (Case::ConflictingRoot, Fetch::Structure),
        (Case::ConflictingAncestor, Fetch::FirstMime),
    ] {
        assert_refused(case, |observed| {
            assert!(observed.login);
            assert_eq!(observed.examinations, 1);
            assert!(observed.fetches.contains(&metadata), "{case:?}");
            assert!(!observed.fetches.contains(&Fetch::Section), "{case:?}");
        });
    }
}

#[test]
fn invalid_first_inline_mixed_part_does_not_open_a_later_sibling() {
    assert_refused(Case::InvalidFirstMixedPart, |observed| {
        assert!(observed.fetches.contains(&Fetch::FirstMime));
        assert_eq!(observed.examinations, 1);
    });
}

#[test]
fn closes_when_the_server_announces_an_oversized_literal_without_sending_it() {
    assert_refused(Case::OversizedLiteral, |observed| {
        assert_metadata(observed);
        assert!(observed.fetches.contains(&Fetch::Section));
        assert_eq!(observed.examinations, 1);
    });
}

#[test]
fn refuses_a_section_without_matching_identity_and_complete_bytes() {
    for case in [
        Case::WrongSection,
        Case::WrongUid,
        Case::WrongOrigin,
        Case::MissingBody,
        Case::ShortBody,
    ] {
        assert_refused(case, |observed| {
            assert_metadata(observed);
            assert!(observed.fetches.contains(&Fetch::Section), "{case:?}");
        });
    }
}

fn assert_refused(case: Case, check_wire: impl FnOnce(&Observed)) {
    let (result, observed) = exercise(case);
    assert!(result.is_err(), "{case:?} returned a body");
    check_wire(&observed);
}

fn assert_metadata(observed: &Observed) {
    assert!(observed.login && observed.examinations > 0);
    for fetch in [
        Fetch::Structure,
        Fetch::RootHeaders,
        Fetch::FirstMime,
        Fetch::LeafMime,
    ] {
        assert!(observed.fetches.contains(&fetch), "{fetch:?} was absent");
    }
}

fn exercise(case: Case) -> (Result<String, MessageUnavailable>, Observed) {
    let (config, roots, username, password) = tls::material();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback IMAPS");
    let address = listener.local_addr().expect("loopback listener address");
    let server_name = if case == Case::WrongHostname {
        "wrong.imap.test"
    } else {
        tls::SERVER_NAME
    };
    let account = ImapAccount {
        address,
        server_name,
        roots: &roots,
        username: &username,
        password: &password,
    };
    let key = MessageKey {
        uid_validity: NonZeroU32::new(UID_VALIDITY).unwrap(),
        uid: NonZeroU32::new(UID).unwrap(),
    };
    thread::scope(|scope| {
        let peer = scope.spawn(|| serve(&listener, config, &username, &password, case));
        let result = account.open_body(key).and_then(|(mut section, body)| {
            let bytes = read_section(&mut section, key, || case != Case::Revoked)?;
            body.decode(bytes)
        });
        (result, peer.join().expect("scripted IMAP peer"))
    })
}

fn accept(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).expect("nonblocking accept");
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
    socket
}

fn serve(
    listener: &TcpListener,
    config: Arc<ServerConfig>,
    username: &str,
    password: &str,
    case: Case,
) -> Observed {
    let socket = accept(listener);
    let mut stream = StreamOwned::new(ServerConnection::new(config).expect("TLS server"), socket);
    let mut observed = Observed::default();
    while stream.conn.is_handshaking() {
        let progress = stream.conn.complete_io(&mut stream.sock);
        if case == Case::WrongHostname && progress.is_err() {
            return observed;
        }
        progress.expect("complete the loopback TLS handshake");
    }
    assert_ne!(case, Case::WrongHostname, "mismatched TLS handshake");
    let mut wire = BufReader::new(stream);
    let greeting = b"* OK [CAPABILITY IMAP4rev1] scripted IMAP peer\r\n";
    wire.get_mut().write_all(greeting).expect("greeting");

    for _ in 0..16 {
        let mut command = String::new();
        match wire.by_ref().take(2049).read_line(&mut command) {
            Ok(0) => return observed,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return observed,
            Ok(_) => (),
            Err(error) => panic!("read IMAP command: {}", error.kind()),
        }
        assert!(command.len() <= 2048 && command.ends_with("\r\n"));
        let (tag, command) = command.trim_end().split_once(' ').expect("tagged command");
        let upper = command
            .split_ascii_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_uppercase();
        let (verb, arguments) = upper.split_once(' ').unwrap_or((&upper, ""));
        let reply = match verb {
            "CAPABILITY" => format!("* CAPABILITY IMAP4rev1\r\n{tag} OK CAPABILITY completed\r\n"),
            "NOOP" => format!("{tag} OK NOOP completed\r\n"),
            "LOGOUT" => {
                write!(wire.get_mut(), "* BYE\r\n{tag} OK LOGOUT completed\r\n").ok();
                return observed;
            }
            "LOGIN" => {
                let login: Vec<_> = command
                    .split_ascii_whitespace()
                    .skip(1)
                    .map(|argument| argument.trim_matches('"'))
                    .collect();
                assert!(
                    login == [username, password],
                    "unexpected login credentials"
                );
                assert!(!observed.login);
                observed.login = true;
                format!("{tag} OK LOGIN completed\r\n")
            }
            "EXAMINE" => {
                assert!(observed.login);
                assert_eq!(arguments.trim_matches('"'), "INBOX");
                if observed.examinations > 0 {
                    assert_eq!(observed.examinations, 1);
                    assert!(
                        observed.fetches.contains(&Fetch::Section)
                            || observed.fetches.contains(&Fetch::RelatedSection)
                            || observed.fetches.contains(&Fetch::Text)
                    );
                }
                observed.examinations += 1;
                let reselection = observed.examinations == 2;
                let stale_now = case == Case::StaleMailbox
                    || (reselection
                        && matches!(
                            case,
                            Case::ChangedUidValidity | Case::ClosedChangedUidValidity
                        ));
                let validity = if stale_now {
                    UID_VALIDITY + 1
                } else {
                    UID_VALIDITY
                };
                let access = match (case, reselection) {
                    (Case::ReadWriteMailbox, _) => "[READ-WRITE] ",
                    (Case::ClosedWithoutReadOnly, true) => "",
                    _ => "[READ-ONLY] ",
                };
                let closed_count = match (case, reselection) {
                    (Case::ClosedOnInitialSelection, false)
                    | (
                        Case::ClosedOnReselection
                        | Case::ClosedChangedUidValidity
                        | Case::ClosedWithoutReadOnly,
                        true,
                    ) => 1,
                    (Case::RepeatedClosed, true) => 2,
                    _ => 0,
                };
                let closed = CLOSED.repeat(closed_count);
                let late_closed = if reselection && case == Case::ClosedAfterSelectionMetadata {
                    CLOSED
                } else {
                    ""
                };
                format!(
                    "{closed}* FLAGS (\\Seen \\Answered)\r\n{late_closed}* 1 EXISTS\r\n* 0 RECENT\r\n\
                     * OK [UIDVALIDITY {validity}] mailbox identity\r\n\
                     * OK [UIDNEXT 708] next identity\r\n\
                     {tag} OK {access}EXAMINE completed\r\n"
                )
            }
            "UID" => {
                assert_eq!(observed.examinations, 1);
                assert!(!matches!(case, Case::StaleMailbox | Case::ReadWriteMailbox));
                let Some(reply) = fetch_reply(tag, arguments, case, &mut observed) else {
                    expect_close_after_oversized_announcement(&mut wire);
                    return observed;
                };
                reply
            }
            _ => panic!("unexpected IMAP operation"),
        };
        wire.get_mut()
            .write_all(reply.as_bytes())
            .expect("IMAP reply");
    }
    panic!("client exceeded the scripted command limit");
}

fn expect_close_after_oversized_announcement(
    wire: &mut BufReader<StreamOwned<ServerConnection, TcpStream>>,
) {
    // The peer's deadline expires well before the client's three-second read
    // timeout. No literal bytes, tagged completion, or server-side EOF follow.
    let start = Instant::now();
    wire.get_mut()
        .sock
        .set_read_timeout(Some(Duration::from_secs(1)))
        .expect("short oversize observation deadline");
    wire.get_mut()
        .write_all(b"* 1 FETCH (UID 707 BODY[1.2]<0> {65538}\r\n")
        .expect("oversized literal marker");
    match wire.read(&mut [0]) {
        Ok(0) => (),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
            ) => {}
        _ => panic!("client did not close on the oversized literal announcement"),
    }
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "late client close"
    );
}

fn fetch_reply(tag: &str, command: &str, case: Case, observed: &mut Observed) -> Option<String> {
    let command = command.strip_prefix("FETCH ").expect("UID FETCH");
    let (uid, items) = command.split_once(' ').expect("UID and fetch items");
    assert_eq!(uid.parse::<u32>().expect("numeric UID"), UID);
    let mut items = items
        .strip_prefix('(')
        .and_then(|wrapped| wrapped.strip_suffix(')'))
        .unwrap_or(items);

    let mut requested = Vec::new();
    let mut data = Vec::new();
    while !items.is_empty() {
        let (fetch, remaining) = fetch_item(items);
        items = remaining.trim_start();
        let Some(fetch) = fetch else { continue };
        assert!(!requested.contains(&fetch) && !observed.fetches.contains(&fetch));
        requested.push(fetch);
        let value = match fetch {
            Fetch::Structure => {
                assert!(observed.fetches.contains(&Fetch::RootHeaders));
                assert!(!matches!(
                    case,
                    Case::MalformedRoot
                        | Case::RootText
                        | Case::RootSpacedParameter
                        | Case::DuplicateSpacedParameter
                        | Case::HeaderOnlyEmpty
                        | Case::HeaderOnlyWithContent
                ));
                if let Case::LeafOctetCount(octets) = case {
                    let structure = EMPTY_LEAF_STRUCTURE.replace("{octets}", &octets.to_string());
                    data.push(format!("BODYSTRUCTURE {structure}"));
                    continue;
                }
                let structure = match case {
                    Case::InvalidFirstMixedPart => INLINE_MIXED_STRUCTURE,
                    Case::RelatedQuotedStart | Case::RelatedUnquotedStart => RELATED_STRUCTURE,
                    _ => BODYSTRUCTURE,
                };
                format!("BODYSTRUCTURE {structure}")
            }
            Fetch::RootHeaders => {
                let headers = match case {
                    Case::RootText => concat!(
                        "Content-Type: text/plain; charset=UTF-8 (Harbor log)\r\n",
                        "Content-Transfer-Encoding: 8bit\r\n\r\n"
                    ),
                    Case::RootSpacedParameter => concat!(
                        "Content-Type: text/plain; charset = utf-8\r\n",
                        "Content-Transfer-Encoding: 8bit\r\n\r\n"
                    ),
                    Case::DuplicateSpacedParameter => concat!(
                        "Content-Type: text/plain; charset=UTF-8; charset = US-ASCII\r\n",
                        "Content-Transfer-Encoding: 8bit\r\n\r\n"
                    ),
                    Case::RelatedQuotedStart => concat!(
                        "Content-Type: multipart/related; boundary=outer; type=\"text/plain\";",
                        " start=\"<root@fixture.invalid>\"\r\n\r\n"
                    ),
                    Case::RelatedUnquotedStart => concat!(
                        "Content-Type: multipart/related; boundary=outer; type=\"text/plain\";",
                        " start=<root@fixture.invalid>\r\n\r\n"
                    ),
                    Case::HeaderOnlyEmpty | Case::HeaderOnlyWithContent => HEADER_WITHOUT_SEPARATOR,
                    Case::LeafOctetCount(_) => {
                        "Content-Type: multipart/mixed; boundary=\"outer-notes\"\r\n\r\n"
                    }
                    Case::ConflictingRoot => {
                        "Content-Type: multipart/related; boundary=outer\r\n\r\n"
                    }
                    Case::MalformedRoot => concat!(
                        "Content-Type: multipart/mixed; boundary=outer\r\n",
                        "Content-Type: text/plain; charset=UTF-8\r\n\r\n"
                    ),
                    _ => ROOT_HEADERS,
                };
                literal(
                    "HEADER.FIELDS (CONTENT-TYPE CONTENT-DISPOSITION CONTENT-TRANSFER-ENCODING)",
                    0,
                    headers,
                )
            }
            Fetch::FirstMime => {
                let headers = match case {
                    Case::ConflictingAncestor => {
                        "Content-Type: multipart/related; boundary=inner\r\n\r\n"
                    }
                    Case::InvalidFirstMixedPart => concat!(
                        "Content-Type: text/plain; charset=UTF-8; charset=US-ASCII\r\n",
                        "Content-Transfer-Encoding: 8bit\r\n\r\n"
                    ),
                    Case::RelatedQuotedStart | Case::RelatedUnquotedStart => concat!(
                        "Content-Type: text/plain; charset=UTF-8\r\n",
                        "Content-Transfer-Encoding: 8bit\r\n",
                        "Content-ID: <other@fixture.invalid>\r\n\r\n"
                    ),
                    _ => ENCLOSING_HEADERS,
                };
                literal("1.MIME", 0, headers)
            }
            Fetch::SecondMime => {
                let headers = match case {
                    Case::RelatedQuotedStart | Case::RelatedUnquotedStart => concat!(
                        "Content-Type: text/plain; charset=UTF-8\r\n",
                        "Content-Transfer-Encoding: 8bit\r\n",
                        "Content-ID: <root@fixture.invalid>\r\n\r\n"
                    ),
                    Case::InvalidFirstMixedPart => LEAF_HEADERS,
                    _ => panic!("unexpected second part MIME request"),
                };
                literal("2.MIME", 0, headers)
            }
            Fetch::LeafMime => {
                let headers = match case {
                    Case::AttachedLeaf => concat!(
                        "Content-Type: text/plain; charset=UTF-8\r\n",
                        "Content-Transfer-Encoding: 8bit\r\n",
                        "Content-Disposition: attachment; filename=omit.txt\r\n\r\n"
                    ),
                    Case::LeafOctetCount(_) => concat!(
                        "Content-Type: text/plain; charset=UTF-8\r\n",
                        "Content-Transfer-Encoding: 8bit\r\n",
                        "Content-Description: Notes -12\r\n\r\n"
                    ),
                    _ => LEAF_HEADERS,
                };
                literal("1.2.MIME", 0, headers)
            }
            Fetch::Section => {
                assert_metadata(observed);
                assert!(!matches!(
                    case,
                    Case::Revoked
                        | Case::AttachedLeaf
                        | Case::ConflictingRoot
                        | Case::ConflictingAncestor
                ));
                match case {
                    Case::WrongSection => literal("1.1", 0, BODY),
                    Case::WrongOrigin => literal("1.2", 1, BODY),
                    Case::MissingBody | Case::OversizedLiteral => continue,
                    Case::ShortBody => literal("1.2", 0, "short"),
                    Case::LeafOctetCount(_) => literal("1.2", 0, ""),
                    _ => literal("1.2", 0, BODY),
                }
            }
            Fetch::RelatedSection => {
                assert!(matches!(
                    case,
                    Case::RelatedQuotedStart | Case::RelatedUnquotedStart
                ));
                assert!(observed.fetches.contains(&Fetch::SecondMime));
                literal("2", 0, BODY)
            }
            Fetch::Text => {
                assert_eq!(observed.fetches, [Fetch::RootHeaders]);
                let body = match case {
                    Case::RootText | Case::RootSpacedParameter => BODY,
                    Case::HeaderOnlyEmpty => "",
                    Case::HeaderOnlyWithContent => "X",
                    _ => panic!("unexpected root text request"),
                };
                literal("TEXT", 0, body)
            }
        };
        data.push(value);
    }
    assert!(!requested.is_empty(), "UID FETCH without a requested field");
    let uid = if case == Case::WrongUid && requested.contains(&Fetch::Section) {
        UID + 1
    } else {
        UID
    };
    let announce_oversize = case == Case::OversizedLiteral && requested.contains(&Fetch::Section);
    let closed = if case == Case::ClosedDuringFetch && requested.contains(&Fetch::Section) {
        CLOSED
    } else {
        ""
    };
    observed.fetches.extend(requested);
    if announce_oversize {
        return None;
    }
    data.push(format!("UID {uid}"));
    Some(format!(
        "{closed}* 1 FETCH ({})\r\n{tag} OK FETCH completed\r\n",
        data.join(" ")
    ))
}

fn fetch_item(items: &str) -> (Option<Fetch>, &str) {
    if let Some(header) = items.strip_prefix("BODY.PEEK[HEADER.FIELDS (") {
        let (fields, remaining) = header
            .split_once(")]<0.8193>")
            .expect("bounded non-marking root header request");
        let mut fields = fields.split_ascii_whitespace().collect::<Vec<_>>();
        fields.sort_unstable();
        assert_eq!(
            fields,
            [
                "CONTENT-DISPOSITION",
                "CONTENT-TRANSFER-ENCODING",
                "CONTENT-TYPE"
            ]
        );
        return (Some(Fetch::RootHeaders), remaining);
    }
    let (item, remaining) = items.split_once(' ').unwrap_or((items, ""));
    let fetch = match item {
        "UID" => None,
        "BODYSTRUCTURE" => Some(Fetch::Structure),
        "BODY.PEEK[1.MIME]<0.8193>" => Some(Fetch::FirstMime),
        "BODY.PEEK[2.MIME]<0.8193>" => Some(Fetch::SecondMime),
        "BODY.PEEK[1.2.MIME]<0.8193>" => Some(Fetch::LeafMime),
        "BODY.PEEK[1.2]<0.65537>" => Some(Fetch::Section),
        "BODY.PEEK[2]<0.65537>" => Some(Fetch::RelatedSection),
        "BODY.PEEK[TEXT]<0.65537>" => Some(Fetch::Text),
        _ => panic!("unexpected IMAP fetch item"),
    };
    (fetch, remaining)
}

fn literal(section: &str, origin: usize, bytes: &str) -> String {
    format!("BODY[{section}]<{origin}> {{{}}}\r\n{bytes}", bytes.len())
}
