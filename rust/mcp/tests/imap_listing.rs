// SPDX-License-Identifier: AGPL-3.0-only

use std::cell::Cell;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::num::NonZeroU32;
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use ponsonby_mcp::imap::ImapAccount;
use ponsonby_mcp::inbox_grants::{InboxGrants, ListField};
use ponsonby_mcp::inbox_listing::{
    InboxPage, InboxRow, InboxUnavailable, ListingGrant, ListingSource, PageRequest, list_inbox,
};
use ponsonby_mcp::inbox_reference::InboxScope;
use ponsonby_mcp::mail_read::MessageKey;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};

#[path = "imap/body_search.rs"]
mod body_search;
#[path = "imap/search.rs"]
mod search;
#[path = "imap/text_search.rs"]
mod text_search;
#[path = "imap/tls.rs"]
mod tls;

const EPOCH: u32 = 303;
const LIMIT: Duration = Duration::from_secs(4);
const MESSAGES: [u32; 3] = [1, 58, 74];
const WITH_ARRIVAL: [u32; 4] = [1, 58, 74, 91];
const KEY: [u8; 32] = [0x35; 32];
const LITERAL_ADDRESS: &str = "=?UTF-8?Q?alias?=@example.invalid";
const QUOTED_WORD: &str = "=?UTF-8?Q?Cl=C3=A9?=";
const ADJACENT_WORD: &str = "Watch=?UTF-8?Q?J=C3=A9r=C3=B4me?=";

const BOUNDARY_MAILBOX: &str = "<author@example.invalid>";
const FIRST_BOUNDARY_UID: u32 = 510;

// Each expected display phrase was observed by calling the frozen release 312
// formatter. The optional space is the separator before the opening bracket.
const SENDER_BOUNDARIES: [(&str, &str, &str, &str); 9] = [
    ("comment before the word", "(before) {word}", " ", "Clé"),
    ("comment after the word", "{word} (after)", " ", "Clé"),
    (
        "adjacent preceding comment",
        "(before){word}",
        " ",
        "(before){word}",
    ),
    (
        "adjacent following comment",
        "{word}(after)",
        " ",
        "{word}(after)",
    ),
    (
        "comments within a phrase",
        "Keeper (before) {word} (after) Watch",
        " ",
        "Keeper Clé Watch",
    ),
    (
        "comments without whitespace",
        "Keeper(before){word}(after)Watch",
        " ",
        "Keeper(before){word}(after)Watch",
    ),
    ("word touches address", "{word}", "", "{word}"),
    (
        "word in phrase touches address",
        "Keeper {word}",
        "",
        "Keeper {word}",
    ),
    ("word separated from address", "{word}", " ", "Clé"),
];

const FIRST_DISPLAY_SYNTAX_UID: u32 = 520;
const SENDER_DISPLAY_SYNTAX: [(&str, Option<&str>); 4] = [
    (
        "(watch) <author@example.invalid>",
        Some("author@example.invalid"),
    ),
    (
        "(watch)<author@example.invalid>",
        Some("author@example.invalid"),
    ),
    ("Harbor [Watch] <author@example.invalid>", None),
    (
        r#""Harbor [Watch]" <author@example.invalid>"#,
        Some(r#""Harbor [Watch]" <author@example.invalid>"#),
    ),
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Scenario {
    #[default]
    Stable,
    Stale,
    NoValidity,
    OversizedValidity,
    ReadWrite,
    ChangedAfterFetch,
    TaggedFailure,
    ExpungedDuringRead,
    WrongPreviewOrigin,
    Attachment,
    InvalidEncoding,
    ControlHeader,
    OversizedSubjects,
    SenderGrammar,
    SenderBoundaries,
    SenderDisplaySyntax,
    LongMimeComment,
    PartialEncoding,
    LongPreview,
    SearchDates,
    TextUnion,
    WithdrawSearchAt(search::WithdrawalMilestone),
}

#[derive(Default)]
struct Observed {
    selected: bool,
    discovered: bool,
    fetched: bool,
    preview_requested: bool,
    expunged: bool,
    oversized_subject_uids: Vec<u32>,
    long_mime_header_octets: usize,
    selections: usize,
    accesses: Vec<(u32, String)>,
    body_fetches: Vec<(u32, body_search::BodyFetch)>,
    interleaved_fetch_sent: bool,
    initial_inventory_uids: Vec<u32>,
    withdrawal_milestone: Option<search::WithdrawalMilestone>,
    command_after_withdrawal: Option<String>,
}

#[test]
fn pages_in_descending_uid_order_and_excludes_a_new_arrival_from_the_continuation() {
    let fields = &[ListField::Subject, ListField::Read];
    let (first, _) = exercise(&MESSAGES, fields, 2, None, Scenario::Stable);
    let first = first.expect("first two messages");
    assert_eq!(first.uid_validity, EPOCH);
    assert_rows(
        &first.messages,
        [
            InboxRow {
                uid: 74,
                subject: Some("Fictional subject 74".into()),
                read: Some(false),
                ..InboxRow::default()
            },
            InboxRow {
                uid: 58,
                subject: Some("Fictional subject 58".into()),
                read: Some(true),
                ..InboxRow::default()
            },
        ],
        "first page",
    );
    assert!(first.has_more);
    let (next, _) = exercise(
        &WITH_ARRIVAL,
        fields,
        2,
        Some(key(EPOCH, first.messages[1].uid)),
        Scenario::Stable,
    );
    let next = next.expect("continuation below the previous UID");
    assert_eq!(next.uid_validity, EPOCH);
    assert_eq!(uids(&next), [1]);
    assert!(!next.has_more);

    let (fresh, _) = exercise(&WITH_ARRIVAL, &[], 1, None, Scenario::Stable);
    let fresh = fresh.expect("a new listing sees the later arrival");
    assert_rows(
        &fresh.messages,
        [InboxRow {
            uid: 91,
            ..InboxRow::default()
        }],
        "references only",
    );
    assert!(fresh.has_more);

    let (exhausted, _) = exercise(&WITH_ARRIVAL, &[], 1, Some(key(EPOCH, 1)), Scenario::Stable);
    let exhausted = exhausted.expect("UID 1 has no predecessors");
    assert_eq!(exhausted.uid_validity, EPOCH);
    assert!(exhausted.messages.is_empty() && !exhausted.has_more);
}

#[test]
fn fetches_only_granted_metadata_and_decodes_received_timestamp_and_sender() {
    let (page, _) = exercise(
        &[74],
        &[ListField::From, ListField::ReceivedAt],
        25,
        None,
        Scenario::Stable,
    );
    let page = page.expect("metadata page");
    assert_rows(
        &page.messages,
        [InboxRow {
            uid: 74,
            from: Some("Café Sender <sender@fixture.invalid>".into()),
            received_at: Some("2026-07-03T12:34:56.000Z".into()),
            ..InboxRow::default()
        }],
        "metadata projection",
    );
    assert!(!page.has_more);
}

#[test]
fn sender_grammar_preserves_literal_addresses_and_decodes_only_display_words() {
    let (page, observed) = exercise(
        &[501, 502],
        &[ListField::From],
        2,
        None,
        Scenario::SenderGrammar,
    );
    let page = page.expect("From-only page");
    assert_eq!(uids(&page), [502, 501]);
    assert!(!page.has_more);
    assert!(!observed.preview_requested);
    let sender = page.messages[0].from.as_deref().expect("multi-author From");
    // The frozen formatter quotes both comma-bearing display names.
    let expected = format!(
        concat!(
            "\"Keeper Mélanie, Keep\" <{literal_address}>, ",
            "\"North, Watch {quoted_word}\" <north@example.invalid>, ",
            "{adjacent_word} <west@example.invalid>",
        ),
        literal_address = LITERAL_ADDRESS,
        quoted_word = QUOTED_WORD,
        adjacent_word = ADJACENT_WORD,
    );
    assert_rows(
        &page.messages,
        [
            InboxRow {
                uid: 502,
                from: Some(expected),
                ..InboxRow::default()
            },
            InboxRow {
                uid: 501,
                from: Some("ordinary@example.invalid".into()),
                ..InboxRow::default()
            },
        ],
        "released From-only projection",
    );
    for hidden in ["alias@example.invalid", "Clé", "Jérôme"] {
        assert!(
            !sender.contains(hidden),
            "literal text was rewritten as {hidden}"
        );
    }
}

#[test]
fn sender_words_decode_only_at_the_released_comment_and_address_boundaries() {
    let messages: Vec<_> = (FIRST_BOUNDARY_UID..)
        .take(SENDER_BOUNDARIES.len())
        .collect();
    let (page, observed) = exercise(
        &messages,
        &[ListField::From],
        SENDER_BOUNDARIES.len(),
        None,
        Scenario::SenderBoundaries,
    );
    let page = page.expect("sender boundary page");
    assert!(!page.has_more);
    assert!(!observed.preview_requested);
    assert_eq!(page.messages.len(), SENDER_BOUNDARIES.len());
    for (row, uid) in page.messages.iter().zip(messages.into_iter().rev()) {
        let (label, _, _, expected) = sender_boundary(uid);
        let expected = expected.replace("{word}", QUOTED_WORD);
        assert_rows(
            std::slice::from_ref(row),
            [InboxRow {
                uid,
                from: Some(format!("{expected} {BOUNDARY_MAILBOX}")),
                ..InboxRow::default()
            }],
            label,
        );
    }
}

#[test]
fn sender_comment_only_prefixes_and_bracket_display_names_match_release_312() {
    let messages: Vec<_> = (FIRST_DISPLAY_SYNTAX_UID..)
        .take(SENDER_DISPLAY_SYNTAX.len())
        .collect();
    let (page, observed) = exercise(
        &messages,
        &[ListField::From],
        SENDER_DISPLAY_SYNTAX.len(),
        None,
        Scenario::SenderDisplaySyntax,
    );
    let page = page.expect("sender display syntax page");
    assert!(!page.has_more && !observed.preview_requested);
    assert_eq!(page.messages.len(), messages.len());
    for (row, (uid, (header, expected))) in page
        .messages
        .iter()
        .zip(messages.into_iter().zip(SENDER_DISPLAY_SYNTAX).rev())
    {
        assert_rows(
            std::slice::from_ref(row),
            [InboxRow {
                uid,
                from: expected.map(str::to_owned),
                ..InboxRow::default()
            }],
            header,
        );
    }
}

#[test]
fn listing_source_uses_current_grant_when_continuing_an_existing_page() {
    let (config, roots, username, password) = fixture_material();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback IMAPS");
    let peer_listener = listener.try_clone().expect("observe any continuation dial");
    let account = ImapAccount {
        address: listener.local_addr().expect("fixture listener address"),
        server_name: tls::SERVER_NAME,
        roots,
        username,
        password,
    };
    let active = Cell::new(true);
    let source = account.listing_source(|| {
        active.get().then(|| ListingGrant {
            scope: InboxScope {
                owner_id: "fictional-listing-owner",
                connection_id: "fictional-listing-connection",
                mailbox_id: "fictional-listing-mailbox",
            },
            revision: "fictional-listing-revision",
            permissions: InboxGrants::decode(false, Some(1 | 4), None, None)
                .expect("subject-only listing fixture grant"),
        })
    });
    let mailbox = Mailbox {
        messages: &MESSAGES,
        fields: &[ListField::Subject],
        scenario: Scenario::Stable,
        search: None,
        body_search: None,
    };
    let first = thread::scope(|scope| {
        let peer = scope.spawn(|| {
            serve(
                peer_listener,
                Arc::clone(config),
                username,
                password,
                mailbox,
            )
        });
        let first = list_inbox(&source, &KEY, "INBOX", 1, None).expect("granted first page");
        assert!(peer.join().expect("scripted first page").fetched);
        serde_json::to_value(first).expect("serializable first page")
    });
    assert_eq!(first["messages"][0]["subject"], "Fictional subject 74");
    let cursor = first["nextCursor"]
        .as_str()
        .expect("cursor for the remaining UIDs");
    active.set(false);
    assert!(
        source.current_grant().is_none(),
        "the native source cached the previous grant"
    );
    unavailable(list_inbox(&source, &KEY, "INBOX", 1, Some(cursor)));
    let error = listener
        .accept()
        .expect_err("withdrawn continuation attempted to connect");
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
}

#[test]
fn old_list_and_open_preserve_whitespace_scope_identities() {
    let (config, roots, username, password) = fixture_material();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback IMAPS");
    let account = ImapAccount {
        address: listener.local_addr().expect("fixture listener address"),
        server_name: tls::SERVER_NAME,
        roots,
        username,
        password,
    };
    let identity = || InboxScope {
        owner_id: " ",
        connection_id: "\t",
        mailbox_id: "\u{a0}",
    };
    let permissions = || InboxGrants::decode(true, Some(1 | 4), None, None).expect("list and open");
    let revision = "opaque-scope-listing-revision";
    let source = account.listing_source(|| {
        Some(ListingGrant {
            scope: identity(),
            revision,
            permissions: permissions(),
        })
    });
    let list = |cursor: Option<&str>| {
        let peer_listener = listener.try_clone().expect("scripted peer listener");
        thread::scope(|scope| {
            let peer = scope.spawn(|| {
                serve(
                    peer_listener,
                    Arc::clone(config),
                    username,
                    password,
                    Mailbox {
                        messages: &MESSAGES,
                        fields: &[ListField::Subject],
                        scenario: Scenario::Stable,
                        search: None,
                        body_search: None,
                    },
                )
            });
            let page = list_inbox(&source, &KEY, "INBOX", 1, cursor).expect("opaque scope list");
            assert!(peer.join().expect("scripted list").fetched);
            serde_json::to_value(page).expect("serializable page")
        })
    };
    let first = list(None);
    assert_eq!(first["messages"][0]["subject"], "Fictional subject 74");
    let reference = first["messages"][0]["reference"]
        .as_str()
        .expect("opaque reference");
    let opened = identity()
        .resolve_body(&KEY, reference, revision, permissions())
        .expect("opaque scope open");
    assert_eq!(opened.key, key(EPOCH, 74));
    let different = InboxScope {
        owner_id: "  ",
        ..identity()
    };
    assert!(
        different
            .resolve_body(&KEY, reference, revision, permissions())
            .is_err()
    );

    let cursor = first["nextCursor"]
        .as_str()
        .expect("continuation for older UIDs");
    assert_eq!(
        list(Some(cursor))["messages"][0]["subject"],
        "Fictional subject 58"
    );
}

#[test]
fn a_header_with_a_control_is_omitted_from_its_authorized_projection() {
    let (page, observed) = exercise(
        &[74],
        &[ListField::Subject, ListField::Read],
        1,
        None,
        Scenario::ControlHeader,
    );
    assert!(observed.fetched);
    assert_rows(
        &page
            .expect("the unaffected field remains available")
            .messages,
        [InboxRow {
            uid: 74,
            read: Some(false),
            ..InboxRow::default()
        }],
        "control in subject",
    );
}

#[test]
fn overlong_folded_subjects_are_omitted_without_losing_their_senders_or_other_rows() {
    let (page, observed) = exercise(
        &[501, 502, 503],
        &[ListField::From, ListField::Subject],
        3,
        None,
        Scenario::OversizedSubjects,
    );
    assert!(
        observed.oversized_subject_uids.contains(&502)
            && observed.oversized_subject_uids.contains(&503),
        "the peer must serve both oversized but legal Subject literals"
    );
    let page = page.expect("the valid header responses preserve the page");
    assert!(!page.has_more);
    assert_rows(
        &page.messages,
        [
            InboxRow {
                uid: 503,
                from: Some("Café Sender <sender@fixture.invalid>".into()),
                ..InboxRow::default()
            },
            InboxRow {
                uid: 502,
                from: Some("Café Sender <sender@fixture.invalid>".into()),
                ..InboxRow::default()
            },
            InboxRow {
                uid: 501,
                from: Some("Café Sender <sender@fixture.invalid>".into()),
                subject: Some("Fictional subject 501".into()),
                ..InboxRow::default()
            },
        ],
        "two oversized subjects and one normal row",
    );
}

#[test]
fn invalid_page_sizes_are_rejected_before_connecting() {
    let (_, roots, username, password) = fixture_material();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback IMAPS");
    listener.set_nonblocking(true).expect("observe any dial");
    let account = ImapAccount {
        address: listener.local_addr().expect("fixture listener address"),
        server_name: tls::SERVER_NAME,
        roots,
        username,
        password,
    };
    for limit in [0, 26, usize::MAX] {
        unavailable(account.read_page(PageRequest {
            fields: &[],
            limit,
            before: None,
        }));
    }
    let error = listener
        .accept()
        .expect_err("invalid page size attempted to connect");
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
}

#[test]
fn refuses_an_unverified_or_changed_inbox_epoch_without_disclosing_a_page() {
    let fields = &[ListField::Subject];
    for scenario in [
        Scenario::Stale,
        Scenario::NoValidity,
        Scenario::OversizedValidity,
        Scenario::ReadWrite,
    ] {
        let (result, observed) = exercise(&MESSAGES, fields, 1, Some(key(EPOCH, 91)), scenario);
        unavailable(result);
        assert!(observed.selected, "{scenario:?}");
        assert!(!observed.discovered && !observed.fetched, "{scenario:?}");
    }

    let (result, observed) = exercise(&[74], fields, 1, None, Scenario::ChangedAfterFetch);
    unavailable(result);
    assert!(
        observed.fetched,
        "the peer served a row before changing its epoch"
    );
}

#[test]
fn a_tagged_provider_failure_withholds_even_preceding_complete_rows() {
    let (result, observed) = exercise(
        &[74],
        &[ListField::Subject],
        1,
        None,
        Scenario::TaggedFailure,
    );
    unavailable(result);
    assert!(observed.fetched);
}

#[test]
fn does_not_disclose_a_preview_from_an_incorrect_partial_origin() {
    let (result, observed) = exercise(
        &[74],
        &[ListField::Preview],
        1,
        None,
        Scenario::WrongPreviewOrigin,
    );
    assert!(observed.preview_requested);
    unavailable(result);
}

#[test]
fn refuses_a_page_when_the_peer_reports_an_expunge_during_retrieval() {
    let (result, observed) = exercise(
        &[74],
        &[ListField::Subject],
        1,
        None,
        Scenario::ExpungedDuringRead,
    );
    assert!(
        observed.fetched && observed.expunged,
        "the peer must report a real in-page removal"
    );
    unavailable(result);
}

#[test]
fn preview_only_selects_bounded_non_marking_plain_text_and_omits_ineligible_content() {
    for scenario in [
        Scenario::Stable,
        Scenario::PartialEncoding,
        Scenario::LongPreview,
    ] {
        let (page, observed) = exercise(&[74], &[ListField::Preview], 1, None, scenario);
        assert!(observed.preview_requested, "{scenario:?}");
        let expected = match scenario {
            Scenario::Stable => String::from("Harbor café.\r\nNext line."),
            Scenario::PartialEncoding => String::from("Harbor café\r\nNext line.\r\n"),
            Scenario::LongPreview => "é".repeat(160),
            _ => unreachable!(),
        };
        assert_rows(
            &page.expect("preview projection").messages,
            [InboxRow {
                uid: 74,
                preview: Some(expected),
                ..InboxRow::default()
            }],
            &format!("{scenario:?}"),
        );
    }

    for scenario in [Scenario::Attachment, Scenario::InvalidEncoding] {
        let (page, observed) = exercise(&[74], &[ListField::Preview], 1, None, scenario);
        assert_rows(
            &page
                .expect("the row remains visible without a preview")
                .messages,
            [InboxRow {
                uid: 74,
                ..InboxRow::default()
            }],
            &format!("{scenario:?}"),
        );
        if scenario == Scenario::Attachment {
            assert!(
                !observed.preview_requested,
                "attachment octets were requested"
            );
        }
    }
}

#[test]
fn a_long_folded_mime_comment_preserves_the_granted_inline_preview() {
    let (page, observed) = exercise(
        &[74],
        &[ListField::Preview],
        1,
        None,
        Scenario::LongMimeComment,
    );
    assert!(
        (8194..65_537).contains(&observed.long_mime_header_octets),
        "the peer must serve the legal large MIME header within the wire bound"
    );
    assert!(
        observed.preview_requested,
        "the inline plain-text preview remains eligible"
    );
    let page = page.expect("the MIME comment does not obscure Content-Type");
    assert!(!page.has_more);
    assert_rows(
        &page.messages,
        [InboxRow {
            uid: 74,
            preview: Some("Harbor café.\r\nNext line.".into()),
            ..InboxRow::default()
        }],
        "preview under a legal folded MIME comment",
    );
}

fn key(epoch: u32, uid: u32) -> MessageKey {
    MessageKey {
        uid_validity: NonZeroU32::new(epoch).expect("test epoch"),
        uid: NonZeroU32::new(uid).expect("test UID"),
    }
}

fn uids(page: &InboxPage) -> Vec<u32> {
    page.messages.iter().map(|row| row.uid).collect()
}

fn assert_rows<const N: usize>(actual: &[InboxRow], expected: [InboxRow; N], label: &str) {
    assert_eq!(actual.len(), N, "{label}");
    for (actual, expected) in actual.iter().zip(expected) {
        assert_eq!(actual.uid, expected.uid, "{label}");
        assert_eq!(actual.from, expected.from, "{label}");
        assert_eq!(actual.subject, expected.subject, "{label}");
        assert_eq!(actual.received_at, expected.received_at, "{label}");
        assert_eq!(actual.read, expected.read, "{label}");
        assert_eq!(actual.preview, expected.preview, "{label}");
    }
}

fn unavailable<T>(result: Result<T, InboxUnavailable>) {
    let Err(error) = result else {
        panic!("the unavailable page released rows or a continuation");
    };
    assert_eq!(error.to_string(), "Inbox unavailable.");
}

fn fixture_material() -> &'static (Arc<ServerConfig>, RootCertStore, String, String) {
    static MATERIAL: OnceLock<(Arc<ServerConfig>, RootCertStore, String, String)> = OnceLock::new();
    MATERIAL.get_or_init(tls::material)
}

fn exercise(
    messages: &[u32],
    fields: &[ListField],
    limit: usize,
    before: Option<MessageKey>,
    scenario: Scenario,
) -> (Result<InboxPage, InboxUnavailable>, Observed) {
    let (config, roots, username, password) = fixture_material();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback IMAPS");
    let account = ImapAccount {
        address: listener.local_addr().expect("fixture listener address"),
        server_name: tls::SERVER_NAME,
        roots,
        username,
        password,
    };
    let mailbox = Mailbox {
        messages,
        fields,
        scenario,
        search: None,
        body_search: None,
    };
    thread::scope(|scope| {
        let peer = scope.spawn(|| serve(listener, Arc::clone(config), username, password, mailbox));
        let result = account.read_page(PageRequest {
            fields,
            limit,
            before,
        });
        (result, peer.join().expect("scripted listing peer"))
    })
}

struct Mailbox<'a> {
    messages: &'a [u32],
    fields: &'a [ListField],
    scenario: Scenario,
    search: Option<search::SearchObservation<'a>>,
    body_search: Option<body_search::BodyPeer<'a>>,
}

fn serve(
    listener: TcpListener,
    config: Arc<ServerConfig>,
    username: &str,
    password: &str,
    mailbox: Mailbox<'_>,
) -> Observed {
    serve_selected(listener, config, username, password, mailbox, "INBOX")
}

fn serve_selected(
    listener: TcpListener,
    config: Arc<ServerConfig>,
    username: &str,
    password: &str,
    mailbox: Mailbox<'_>,
    expected_path: &str,
) -> Observed {
    let socket = accept(&listener);
    let stream = StreamOwned::new(ServerConnection::new(config).expect("fixture TLS"), socket);
    let mut wire = BufReader::new(stream);
    let mut observed = Observed::default();
    let mut login = false;
    let mut private = (expected_path != "INBOX").then(PrivateFolderProof::default);
    wire.get_mut()
        .write_all(b"* OK [CAPABILITY IMAP4rev1] synthetic IMAP fixture\r\n")
        .expect("IMAP greeting");
    let command_limit = if mailbox.body_search.is_some() {
        320
    } else if mailbox.search.is_some() {
        192
    } else {
        32
    };
    for _ in 0..command_limit {
        let mut command = String::new();
        match wire.by_ref().take(2049).read_line(&mut command) {
            Ok(0) => return observed,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return observed,
            Err(error) => panic!("read fixture command: {}", error.kind()),
            Ok(_) => assert!(command.len() <= 2048 && command.ends_with("\r\n")),
        }
        let (tag, command) = command.trim_end().split_once(' ').expect("tagged command");
        let upper = command
            .split_ascii_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_uppercase();
        let (verb, arguments) = upper.split_once(' ').unwrap_or((&upper, ""));
        if observed.withdrawal_milestone.is_some() && verb != "LOGOUT" {
            observed.command_after_withdrawal = Some(verb.to_owned());
            return observed;
        }
        let reply = match verb {
            "CAPABILITY" => {
                let capabilities = match &mut private {
                    Some(proof) if login => {
                        proof.authenticated_capability = true;
                        "IMAP4rev1 ACL NAMESPACE"
                    }
                    _ => "IMAP4rev1",
                };
                format!("* CAPABILITY {capabilities}\r\n{tag} OK capabilities\r\n")
            }
            "LOGIN" => {
                let supplied = command
                    .split_ascii_whitespace()
                    .skip(1)
                    .map(|credential| credential.trim_matches('"'))
                    .collect::<Vec<_>>();
                assert!(
                    supplied == [username, password],
                    "fixture credentials differ"
                );
                assert!(!login);
                login = true;
                format!("{tag} OK LOGIN completed\r\n")
            }
            "NAMESPACE" | "LIST" | "MYRIGHTS" | "GETACL" => {
                assert!(login);
                private.as_mut().expect("private-only metadata").reply(
                    verb,
                    command,
                    tag,
                    expected_path,
                    username,
                )
            }
            "EXAMINE" => {
                assert!(login);
                if expected_path == "INBOX" {
                    assert_eq!(arguments.trim_matches('"'), expected_path);
                } else {
                    let path = command.split_once(' ').expect("EXAMINE path").1.trim();
                    let expected = format!("\"{expected_path}\"");
                    assert_eq!(path, expected);
                }
                let reply = mailbox.selection(tag, &mut observed);
                observed.selected = true;
                observed.selections += 1;
                if observed.selections == 2
                    && !matches!(mailbox.scenario, Scenario::WithdrawSearchAt(_))
                    && let Some(search) = &mailbox.search
                {
                    search.after_recheck();
                }
                reply
            }
            "UID" | "FETCH" => {
                assert!(observed.selected);
                if let Some(proof) = &private {
                    proof.assert_complete();
                }
                assert!(!matches!(
                    mailbox.scenario,
                    Scenario::Stale
                        | Scenario::NoValidity
                        | Scenario::OversizedValidity
                        | Scenario::ReadWrite
                ));
                if verb == "FETCH" {
                    mailbox.fetch(tag, arguments, false, &mut observed)
                } else if let Some(arguments) = arguments.strip_prefix("FETCH ") {
                    mailbox.fetch(tag, arguments, true, &mut observed)
                } else {
                    let criteria = arguments
                        .strip_prefix("SEARCH ")
                        .expect("authorized UID discovery");
                    assert!(mailbox.search.is_none(), "server-side UID SEARCH");
                    observed.discovered = true;
                    mailbox.search(tag, criteria, true, &observed)
                }
            }
            "SEARCH" => {
                assert!(mailbox.search.is_none(), "server-side SEARCH");
                assert!(observed.selected);
                assert!(!matches!(
                    mailbox.scenario,
                    Scenario::Stale
                        | Scenario::NoValidity
                        | Scenario::OversizedValidity
                        | Scenario::ReadWrite
                ));
                observed.discovered = true;
                mailbox.search(tag, arguments, false, &observed)
            }
            "NOOP" => {
                let expunge = mailbox.expunge_notification(&mut observed);
                let validity =
                    if observed.fetched && mailbox.scenario == Scenario::ChangedAfterFetch {
                        format!("* OK [UIDVALIDITY {}] changed epoch\r\n", EPOCH + 1)
                    } else {
                        String::new()
                    };
                format!("{expunge}{validity}{tag} OK NOOP completed\r\n")
            }
            "LOGOUT" => {
                write!(
                    wire.get_mut(),
                    "* BYE fixture done\r\n{tag} OK LOGOUT completed\r\n"
                )
                .ok();
                return observed;
            }
            _ => panic!("unexpected IMAP operation {verb}"),
        };
        if let Scenario::WithdrawSearchAt(milestone) = mailbox.scenario
            && milestone.reached(&reply, &observed)
        {
            assert!(reply.ends_with(&format!("{tag} OK FETCH completed\r\n")));
            observed.withdrawal_milestone = Some(milestone);
            mailbox
                .search
                .as_ref()
                .expect("search withdrawal")
                .withdraw();
        }
        wire.get_mut()
            .write_all(reply.as_bytes())
            .expect("write IMAP response");
    }
    panic!("client exceeded the fixture command limit");
}

#[derive(Default)]
struct PrivateFolderProof {
    authenticated_capability: bool,
    namespace: bool,
    exact_list: bool,
    rights: bool,
    owner_acl: bool,
}

impl PrivateFolderProof {
    fn reply(&mut self, verb: &str, command: &str, tag: &str, path: &str, owner: &str) -> String {
        let arguments = command
            .split_once(' ')
            .map_or("", |(_, arguments)| arguments);
        let mailbox = format!("\"{path}\"");
        let evidence = match verb {
            "NAMESPACE" => {
                assert!(arguments.is_empty());
                self.namespace = true;
                "* NAMESPACE ((\"\" \"/\")) NIL NIL\r\n".into()
            }
            "LIST" => {
                assert_eq!(arguments, format!("\"\" {mailbox}"), "exact plain LIST");
                self.exact_list = true;
                format!("* LIST (\\HasNoChildren) \"/\" {mailbox}\r\n")
            }
            "MYRIGHTS" => {
                assert_eq!(arguments, mailbox);
                self.rights = true;
                format!("* MYRIGHTS {mailbox} lr\r\n")
            }
            "GETACL" => {
                assert_eq!(arguments, mailbox);
                self.owner_acl = true;
                format!("* ACL {mailbox} \"{owner}\" lr\r\n")
            }
            _ => unreachable!("filtered private metadata commands"),
        };
        format!("{evidence}{tag} OK {verb}\r\n")
    }

    fn assert_complete(&self) {
        assert!(self.authenticated_capability, "authenticated capability");
        assert!(self.namespace, "personal namespace");
        assert!(self.exact_list, "exact LIST");
        assert!(self.rights, "current lookup and read rights");
        assert!(self.owner_acl, "owner-only mailbox ACL");
    }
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
            Err(error) => panic!("accept IMAPS: {}", error.kind()),
        }
    };
    socket.set_nonblocking(false).expect("blocking socket");
    socket.set_read_timeout(Some(LIMIT)).expect("read timeout");
    socket
        .set_write_timeout(Some(LIMIT))
        .expect("write timeout");
    socket
}

impl Mailbox<'_> {
    fn expunge_notification(&self, observed: &mut Observed) -> &'static str {
        if self.scenario == Scenario::ExpungedDuringRead && observed.fetched && !observed.expunged {
            observed.expunged = true;
            "* 1 EXPUNGE\r\n"
        } else {
            ""
        }
    }

    fn selection(&self, tag: &str, observed: &mut Observed) -> String {
        let expunge = self.expunge_notification(observed);
        let epoch = match self.scenario {
            Scenario::Stale => EPOCH + 1,
            Scenario::ChangedAfterFetch if observed.fetched => EPOCH + 1,
            _ => EPOCH,
        };
        let validity = match self.scenario {
            Scenario::NoValidity => String::new(),
            Scenario::OversizedValidity => {
                String::from("* OK [UIDVALIDITY 4294967296] invalid epoch\r\n")
            }
            _ => format!("* OK [UIDVALIDITY {epoch}] mailbox identity\r\n"),
        };
        let mode = if self.scenario == Scenario::ReadWrite {
            "READ-WRITE"
        } else {
            "READ-ONLY"
        };
        let next = self.messages.last().copied().unwrap_or(0) + 1;
        let closed = if observed.selected {
            "* OK [CLOSED] prior selection\r\n"
        } else {
            ""
        };
        format!(
            "{expunge}{closed}* FLAGS (\\Seen \\Answered)\r\n* {} EXISTS\r\n* 0 RECENT\r\n{validity}* OK [UIDNEXT {next}] next UID\r\n{tag} OK [{mode}] EXAMINE completed\r\n",
            if observed.expunged {
                0
            } else {
                self.messages.len()
            }
        )
    }

    fn search(&self, tag: &str, criteria: &str, returns_uids: bool, observed: &Observed) -> String {
        let mut result = String::from("* SEARCH");
        if observed.expunged {
            return format!("{result}\r\n{tag} OK SEARCH completed\r\n");
        }
        let explicit_uid_criterion = criteria.strip_prefix("UID ");
        let largest_uid = self.messages.last().copied().unwrap_or(1);
        let largest_sequence = u32::try_from(self.messages.len()).expect("small fixture");
        for (index, uid) in self.messages.iter().copied().enumerate() {
            let sequence = u32::try_from(index + 1).expect("small fixture");
            let matches = match explicit_uid_criterion {
                Some(uid_set) => in_set(uid, uid_set, largest_uid),
                None => criteria == "ALL" || in_set(sequence, criteria, largest_sequence),
            };
            if matches {
                let id = if returns_uids { uid } else { sequence };
                result.push_str(&format!(" {id}"));
            }
        }
        format!("{result}\r\n{tag} OK SEARCH completed\r\n")
    }

    fn fetch(&self, tag: &str, arguments: &str, by_uid: bool, observed: &mut Observed) -> String {
        if observed.expunged {
            return format!("{tag} OK FETCH completed\r\n");
        }
        let (set, items) = arguments.split_once(' ').expect("FETCH set and items");
        let mut items = items
            .strip_prefix('(')
            .and_then(|wrapped| wrapped.strip_suffix(')'))
            .unwrap_or(items);
        let mut picked = Vec::new();
        while !items.is_empty() {
            let (item, remaining) = fetch_item(items);
            if self.body_search.is_none() || body_search::BodyFetch::from_item(item).is_none() {
                self.check_grant(item);
            }
            picked.push(item);
            items = remaining.trim_start();
        }
        let has_data = picked.iter().any(|item| *item != "UID");
        let maximum = if by_uid {
            self.messages.last().copied().unwrap_or(1)
        } else {
            u32::try_from(self.messages.len()).expect("small fixture")
        };
        let mut reply = String::new();
        for (index, uid) in self.messages.iter().enumerate() {
            let sequence = u32::try_from(index + 1).expect("small fixture");
            if !in_set(if by_uid { *uid } else { sequence }, set, maximum) {
                continue;
            }
            // The mailbox sends ascending sequence order. The page uses descending UID.
            if !has_data && !observed.discovered {
                observed.initial_inventory_uids.push(*uid);
            }
            if let Some(peer) = &self.body_search {
                peer.append_interleaved_fetch(
                    *uid,
                    &picked,
                    body_search::FetchPosition::Before,
                    observed,
                    &mut reply,
                );
            }
            reply.push_str(&format!("* {sequence} FETCH (UID {uid}"));
            for item in picked.iter().filter(|item| **item != "UID") {
                if self.search.is_some() {
                    observed.accesses.push((*uid, (*item).to_owned()));
                }
                let value = self
                    .body_search
                    .as_ref()
                    .and_then(|peer| peer.fetch(item, *uid, observed))
                    .unwrap_or_else(|| self.fetch_value(item, *uid, observed));
                reply.push(' ');
                reply.push_str(&value);
            }
            reply.push_str(")\r\n");
            if let Some(peer) = &self.body_search {
                peer.append_interleaved_fetch(
                    *uid,
                    &picked,
                    body_search::FetchPosition::After,
                    observed,
                    &mut reply,
                );
            }
        }
        if !has_data {
            observed.discovered = true;
        } else if !reply.is_empty() {
            observed.fetched = true;
            if self.scenario == Scenario::ChangedAfterFetch {
                reply.push_str(&format!(
                    "* OK [UIDVALIDITY {}] changed epoch\r\n",
                    EPOCH + 1
                ));
            }
            if self.scenario == Scenario::TaggedFailure {
                return format!("{reply}{tag} NO synthetic upstream disclosure marker\r\n");
            }
            // A UID FETCH can report an EXPUNGE. For a sequence FETCH, the
            // peer can report it on NOOP or EXAMINE after the data response.
            if by_uid {
                reply.push_str(self.expunge_notification(observed));
            }
        }
        format!("{reply}{tag} OK FETCH completed\r\n")
    }

    fn check_grant(&self, item: &str) {
        let preview = self.fields.contains(&ListField::Preview);
        match item {
            "UID" => (),
            "FLAGS" => assert!(self.fields.contains(&ListField::Read), "ungranted FLAGS"),
            "INTERNALDATE" => assert!(
                self.fields.contains(&ListField::ReceivedAt),
                "ungranted INTERNALDATE"
            ),
            "BODYSTRUCTURE" | "BODY" => assert!(preview, "ungranted MIME structure"),
            _ => {
                let (section, count) = peek(item);
                if let Some(headers) = section
                    .strip_prefix("HEADER.FIELDS (")
                    .and_then(|value| value.strip_suffix(')'))
                {
                    for header in headers.split_ascii_whitespace() {
                        match header {
                            "FROM" => {
                                assert!(self.fields.contains(&ListField::From), "ungranted From")
                            }
                            "SUBJECT" => assert!(
                                self.fields.contains(&ListField::Subject),
                                "ungranted Subject"
                            ),
                            "CONTENT-TYPE"
                            | "CONTENT-TRANSFER-ENCODING"
                            | "CONTENT-DISPOSITION" => {
                                assert!(preview, "ungranted preview headers");
                            }
                            _ => panic!("ungranted header {header}"),
                        }
                    }
                } else if section == "1.MIME" {
                    assert!(preview, "ungranted MIME leaf headers");
                } else {
                    assert!(
                        preview && matches!(section, "TEXT" | "1"),
                        "ungranted body section"
                    );
                    assert!(
                        count.is_some_and(|length| (1..=4096).contains(&length)),
                        "a preview body read must have a bounded first-byte range"
                    );
                }
            }
        }
    }

    fn fetch_value(&self, item: &str, uid: u32, observed: &mut Observed) -> String {
        let encoding = match self.scenario {
            Scenario::InvalidEncoding | Scenario::PartialEncoding => "QUOTED-PRINTABLE",
            _ => "8BIT",
        };
        if item == "FLAGS" {
            return if uid == 58 {
                "FLAGS (\\Seen \\Answered)"
            } else {
                "FLAGS (\\Answered)"
            }
            .into();
        }
        if item == "INTERNALDATE" {
            let date = match (self.scenario, uid) {
                (Scenario::SearchDates, 105) => "04-Jul-2026 00:00:00 +0000",
                (Scenario::SearchDates, 91) => "02-Jul-2026 20:00:00 -0400",
                (Scenario::SearchDates, 74) => "03-Jul-2026 01:59:59 +0200",
                _ => "03-Jul-2026 14:34:56 +0200",
            };
            return format!("INTERNALDATE \"{date}\"");
        }
        if matches!(item, "BODYSTRUCTURE" | "BODY") {
            let body = self.body(uid);
            let disposition = if self.scenario == Scenario::Attachment {
                "(\"ATTACHMENT\" NIL)"
            } else {
                "NIL"
            };
            return format!(
                "{item} (\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"{encoding}\" {} {} NIL {disposition} NIL NIL)",
                body.len(),
                body.lines().count()
            );
        }
        let (section, count) = peek(item);
        if matches!(section, "TEXT" | "1") {
            observed.preview_requested = true;
            let body = self.body(uid);
            let origin = u8::from(self.scenario == Scenario::WrongPreviewOrigin);
            return literal(section, count, &body, origin);
        }

        let mut headers = String::new();
        let mut has_long_mime_comment = false;
        let requested = section
            .strip_prefix("HEADER.FIELDS (")
            .and_then(|value| value.strip_suffix(')'))
            .unwrap_or("CONTENT-TYPE CONTENT-TRANSFER-ENCODING CONTENT-DISPOSITION");
        for header in requested.split_ascii_whitespace() {
            match header {
                "FROM" if self.scenario == Scenario::SenderDisplaySyntax => {
                    let index = usize::try_from(uid - FIRST_DISPLAY_SYNTAX_UID)
                        .expect("small sender fixture");
                    let (header, _) = SENDER_DISPLAY_SYNTAX[index];
                    headers.push_str(&format!("From: {header}\r\n"));
                }
                "FROM" if self.scenario == Scenario::SenderBoundaries => {
                    let (_, phrase, separator, _) = sender_boundary(uid);
                    let phrase = phrase.replace("{word}", QUOTED_WORD);
                    headers.push_str(&format!("From: {phrase}{separator}{BOUNDARY_MAILBOX}\r\n"));
                }
                "FROM" if self.scenario == Scenario::SenderGrammar => {
                    if uid == 501 {
                        headers.push_str("From: ordinary@example.invalid\r\n");
                    } else {
                        headers.push_str(&format!(
                            "From: Keeper \t=?UTF-8?Q?M=C3=A9lanie=2C_Keep?= <{LITERAL_ADDRESS}>, \"North, Watch {QUOTED_WORD}\" <north@example.invalid>, {ADJACENT_WORD} <west@example.invalid>\r\n"
                        ));
                    }
                }
                "FROM" if self.scenario == Scenario::TextUnion => {
                    let from = if matches!(uid, 58 | 91) {
                        r#""Harbor [Beacon]" <sender@fixture.invalid>"#
                    } else {
                        "other@fixture.invalid"
                    };
                    headers.push_str(&format!("From: {from}\r\n"));
                }
                "FROM" => headers
                    .push_str("From: =?UTF-8?Q?Caf=C3=A9_Sender?= <sender@fixture.invalid>\r\n"),
                "SUBJECT" if self.scenario == Scenario::OversizedSubjects && uid != 501 => {
                    // Legal folds keep physical lines beneath 998 octets. Even
                    // without the fold whitespace, both values exceed 4096.
                    let folds = if uid == 502 { 10 } else { 12 };
                    let continuation_line = format!(" {}\r\n", "x".repeat(850));
                    headers.push_str("Subject: Synthetic folded subject\r\n");
                    headers.push_str(&continuation_line.repeat(folds));
                    if headers.len().min(count.unwrap_or(headers.len())) > 8193 {
                        observed.oversized_subject_uids.push(uid);
                    }
                }
                "SUBJECT" if self.scenario == Scenario::ControlHeader => {
                    headers.push_str("Subject: synthetic\u{0007} control marker\r\n");
                }
                "SUBJECT" if self.scenario == Scenario::TextUnion && matches!(uid, 74 | 91) => {
                    headers.push_str("Subject: Harbor [Beacon] at night\r\n");
                }
                "SUBJECT" => headers.push_str(&format!("Subject: Fictional subject {uid}\r\n")),
                "CONTENT-TYPE" if self.scenario == Scenario::LongMimeComment => {
                    has_long_mime_comment = true;
                    // CFWS after the charset parameter is a comment. Physical
                    // lines stay below 998 bytes; the selected literal exceeds 8 KiB.
                    let continuation_line = format!(" {}\r\n", "x".repeat(850));
                    headers.push_str("Content-Type: text/plain; charset=UTF-8 (Harbor log\r\n");
                    headers.push_str(&continuation_line.repeat(10));
                    headers.push_str(" )\r\n");
                }
                "CONTENT-TYPE" => headers.push_str("Content-Type: text/plain; charset=UTF-8\r\n"),
                "CONTENT-DISPOSITION" if self.scenario == Scenario::Attachment => {
                    headers.push_str("Content-Disposition: attachment\r\n");
                }
                "CONTENT-TRANSFER-ENCODING" => {
                    headers.push_str(&format!("Content-Transfer-Encoding: {encoding}\r\n"));
                }
                _ => (),
            }
        }
        headers.push_str("\r\n");
        if has_long_mime_comment {
            observed.long_mime_header_octets = headers.len().min(count.unwrap_or(headers.len()));
        }
        literal(section, count, &headers, 0)
    }

    fn body(&self, uid: u32) -> String {
        match self.scenario {
            Scenario::TextUnion if uid == 106 => "Harbor [Beacon] in the preview.".into(),
            Scenario::InvalidEncoding => "Harbor=20=FF".into(),
            Scenario::PartialEncoding => {
                // The final encoded character straddles octet 4096. Soft breaks
                // keep the preceding valid decoded text below 160 code points.
                let body = format!(
                    "Harbor=20caf=C3=A9\r\nNext line.\r\n{}=C3=A9",
                    "=\r\n".repeat(1354)
                );
                assert_eq!(&body.as_bytes()[4094..4097], b"=C3");
                body
            }
            Scenario::LongPreview => format!("{}preview tail", "é".repeat(161)),
            _ => "Harbor café.\r\nNext line.".into(),
        }
    }
}

fn sender_boundary(uid: u32) -> (&'static str, &'static str, &'static str, &'static str) {
    let index = usize::try_from(uid - FIRST_BOUNDARY_UID).expect("small sender fixture");
    SENDER_BOUNDARIES[index]
}

fn fetch_item(items: &str) -> (&str, &str) {
    // A BODY.PEEK header list contains spaces within the section brackets.
    let atom = items
        .split_ascii_whitespace()
        .next()
        .expect("nonempty fetch item");
    let end = if atom.starts_with("BODY.PEEK[") {
        let end = items.find(']').expect("closing section bracket") + 1;
        end + items[end..].find(' ').unwrap_or(items.len() - end)
    } else {
        atom.len()
    };
    items.split_at(end)
}

fn peek(item: &str) -> (&str, Option<usize>) {
    let (section, partial) = item
        .strip_prefix("BODY.PEEK[")
        .and_then(|value| value.split_once(']'))
        .expect("only non-marking section fetches are permitted");
    let count = if partial.is_empty() {
        None
    } else {
        Some(
            partial
                .strip_prefix("<0.")
                .and_then(|value| value.strip_suffix('>'))
                .expect("partial starts at the first octet")
                .parse()
                .expect("bounded count"),
        )
    };
    (section, count)
}

fn literal(section: &str, count: Option<usize>, text: &str, origin: u8) -> String {
    let end = text.len().min(count.unwrap_or(text.len()));
    let prefix = std::str::from_utf8(&text.as_bytes()[..end]).expect("UTF-8 fixture prefix");
    let origin = if count.is_some() {
        format!("<{origin}>")
    } else {
        String::new()
    };
    format!("BODY[{section}]{origin} {{{end}}}\r\n{prefix}")
}

fn in_set(id: u32, set: &str, maximum: u32) -> bool {
    let bound = |value: &str| {
        if value == "*" {
            maximum
        } else {
            let parsed = value.parse::<u32>().expect("numeric IMAP bound");
            assert!(parsed > 0);
            parsed
        }
    };
    set.split(',').any(|entry| {
        if let Some((first, last)) = entry.split_once(':') {
            let (first, last) = (bound(first), bound(last));
            (first.min(last)..=first.max(last)).contains(&id)
        } else {
            id == bound(entry)
        }
    })
}
