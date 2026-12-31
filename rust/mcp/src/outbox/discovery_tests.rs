// SPDX-License-Identifier: AGPL-3.0-only

#![cfg(unix)]

use super::discovery::{DraftCandidate, DraftHead, DraftMetadata};
use super::enrollment::Enrollment;
use super::ledger::Ledger;
use super::{Access, ClaimOutcome, Mailbox, Reference, Scope, operation_id, revision};
use crate::imap::{AppendAuthority, ImapAccount};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::num::NonZeroU32;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

#[path = "../../tests/imap/tls.rs"]
mod tls;

const KEY: [u8; 32] = [0x57; 32];
const ENROLLMENT_ID: &str = "0123456789abcdef0123456789abcdef";
const FOLDER: &str = "Private/Outbox";
const CAPABILITIES: &str = "IMAP4rev1 ACL NAMESPACE UIDPLUS";
const UID_VALIDITY: u32 = 917;
const WATCHDOG: Duration = Duration::from_secs(5);

fn uid(value: u32) -> NonZeroU32 {
    NonZeroU32::new(value).unwrap()
}

fn bound_scope(mailbox_id: &str) -> Scope {
    Scope {
        owner_id: "fixture-owner".into(),
        connection_id: "fixture-connection".into(),
        mailbox_id: mailbox_id.into(),
        folder: FOLDER.into(),
        uid_validity: uid(UID_VALIDITY),
    }
}

struct LedgerDirectory(PathBuf);

impl LedgerDirectory {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        loop {
            let directory = std::env::temp_dir().join(format!(
                "ponsonby-discovery-ledger-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::DirBuilder::new().mode(0o700).create(&directory) {
                Ok(()) => return Self(directory),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!(
                    "create the private fixture ledger directory: {}",
                    error.kind()
                ),
            }
        }
    }

    fn enrollment(&self) -> Enrollment {
        Enrollment {
            scope: bound_scope("test@example.invalid"),
            enrollment_id: ENROLLMENT_ID.into(),
            directory: self.0.clone(),
            key: KEY,
            binding: "42".repeat(32),
            provider_id: None,
            allow_legacy_session: false,
        }
    }
}

impl Drop for LedgerDirectory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("remove fixture ledger");
    }
}

fn claim(ledger: &Ledger, id: &str, at: u32, previous: Option<&Reference>) -> Reference {
    let request_id = operation_id(&KEY, ENROLLMENT_ID, id).unwrap();
    claim_id(ledger, &request_id, at, previous)
}

fn claim_id(ledger: &Ledger, request_id: &str, at: u32, previous: Option<&Reference>) -> Reference {
    let revision = revision(request_id.as_bytes());
    assert!(matches!(
        ledger.claim(request_id, &revision, previous, || true),
        ClaimOutcome::Acquired
    ));
    Reference {
        request_id: request_id.into(),
        revision,
        uid: uid(at),
    }
}

fn candidate_at(candidates: &[DraftCandidate], at: u32) -> &DraftCandidate {
    candidates
        .iter()
        .find(|candidate| candidate.uid == uid(at))
        .expect("settled candidate")
}

fn head_at(candidates: &[DraftCandidate], at: u32) -> &DraftHead {
    candidate_at(candidates, at)
        .current
        .as_ref()
        .expect("current settled head")
}

#[test]
fn protected_ledger_discovers_live_roots_and_refuses_a_stale_handoff() {
    let scratch = LedgerDirectory::new();
    let owner_uid = fs::metadata(&scratch.0).unwrap().uid();
    let enrollment = scratch.enrollment();
    Ledger::initialize(owner_uid, &enrollment)
        .ok()
        .expect("initialize protected ledger");
    let ledger = Ledger::open(owner_uid, &enrollment)
        .ok()
        .expect("open protected ledger");

    let initial = claim_id(&ledger, "external1", 100, None);
    assert!(ledger.confirm(&initial));
    drop(ledger);
    let ledger = Ledger::open(owner_uid, &enrollment)
        .ok()
        .expect("reopen the legacy root");
    let original = ledger
        .discovery_heads(None, 33)
        .ok()
        .expect("initial saved root");
    let root_reference = head_at(&original, 100).root_reference.clone();
    assert!(head_at(&original, 100).head.request_id == "external1");

    let successor = claim(&ledger, "edit-external1", 101, Some(&initial));
    assert!(ledger.confirm(&successor));
    let separate = claim(&ledger, "separate-root", 102, None);
    assert!(ledger.confirm(&separate));
    let hidden = claim(&ledger, "pending-root", 103, None);
    assert!(ledger.confirm(&hidden));
    let _pending = claim(&ledger, "pending-successor", 104, Some(&hidden));

    drop(ledger);
    let ledger = Ledger::open(owner_uid, &enrollment)
        .ok()
        .expect("reopen protected ledger");
    let candidates = ledger
        .discovery_heads(None, 33)
        .ok()
        .expect("settled candidates");
    assert_eq!(
        candidates
            .iter()
            .map(|candidate| candidate.uid.get())
            .collect::<Vec<_>>(),
        [103, 102, 101, 100]
    );
    assert!(
        candidate_at(&candidates, 100).current.is_none(),
        "historical UID must not be fetched"
    );
    assert!(
        candidate_at(&candidates, 103).current.is_none(),
        "pending successor hides the prior snapshot"
    );
    assert!(head_at(&candidates, 102).head.request_id == separate.request_id);
    let current = head_at(&candidates, 101);
    assert!(current.root_reference == root_reference);
    assert!(current.head.request_id == successor.request_id);
    assert!(current.head.revision == successor.revision);
    assert_eq!(
        ledger.with_discovery_heads(std::slice::from_ref(current), || Some(7)),
        Some(7)
    );

    let next = claim(&ledger, "second-edit-external1", 105, Some(&successor));
    assert!(
        ledger
            .with_discovery_heads::<()>(std::slice::from_ref(current), || {
                panic!("handoff ran once a pending successor hid the selected head")
            })
            .is_none()
    );
    assert!(ledger.confirm(&next));
    assert!(
        ledger
            .with_discovery_heads::<()>(std::slice::from_ref(current), || {
                panic!("handoff ran after a settled successor changed the selected head")
            })
            .is_none()
    );
}

#[test]
fn protected_ledger_classifies_only_the_first_thirty_two_entries() {
    let scratch = LedgerDirectory::new();
    let owner_uid = fs::metadata(&scratch.0).unwrap().uid();
    let enrollment = scratch.enrollment();
    Ledger::initialize(owner_uid, &enrollment)
        .ok()
        .expect("initialize protected ledger");
    let ledger = Ledger::open(owner_uid, &enrollment)
        .ok()
        .expect("open protected ledger");
    for at in 1..=33 {
        let root = claim(&ledger, &format!("fixture-root-{at}"), at, None);
        assert!(ledger.confirm(&root));
    }
    let candidates = ledger
        .discovery_heads(None, 33)
        .ok()
        .expect("first page and one lookahead");
    assert_eq!(candidates.len(), 33);
    assert!(
        candidates[..32]
            .iter()
            .all(|candidate| candidate.current.is_some())
    );
    assert_eq!(candidates[31].uid, uid(2));
    let lookahead = &candidates[32];
    assert_eq!(lookahead.uid, uid(1));
    assert!(lookahead.current.is_none());

    let continued = ledger
        .discovery_heads(Some(candidates[31].uid), 33)
        .ok()
        .expect("remaining heads");
    assert_eq!(continued.len(), 1);
    assert_eq!(continued[0].uid, lookahead.uid);
    assert_eq!(head_at(&continued, 1).head.uid, uid(1));
}

struct ReadOnly;

impl AppendAuthority for ReadOnly {
    fn enqueue(&self, _write: Box<dyn FnOnce() -> Option<()> + '_>) -> Option<()> {
        panic!("discovery requested write authority")
    }
}

enum MetadataReply<'a> {
    Missing,
    Found {
        flags: &'static str,
        headers: &'a [u8],
    },
}

#[derive(Clone, Copy)]
enum FolderProof {
    OwnerOnly,
    WrongListFolder,
    WrongAclOwner,
}

struct PeerScript<'a> {
    folder_proof: FolderProof,
    uid_validity: u32,
    replies: &'a [(u32, MetadataReply<'a>)],
    revoke_on_last_reply: bool,
}

type Wire = BufReader<StreamOwned<ServerConnection, TcpStream>>;

fn accept(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + WATCHDOG;
    let stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "client did not connect to fixture"
                );
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("accept fixture connection: {}", error.kind()),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(WATCHDOG)).unwrap();
    stream.set_write_timeout(Some(WATCHDOG)).unwrap();
    stream
}

fn fetch_section(command: &str, expected_uid: u32) -> &str {
    let fetch = command
        .strip_prefix("UID FETCH ")
        .expect("only UID FETCH is allowed");
    let (target, items) = fetch.split_once(' ').expect("UID FETCH target and fields");
    assert_eq!(target.parse::<u32>().ok(), Some(expected_uid));
    let items = items
        .strip_prefix('(')
        .and_then(|fields| fields.strip_suffix(')'))
        .expect("list of metadata fields");
    let (before, fields) = items
        .split_once("BODY.PEEK[HEADER.FIELDS (")
        .expect("scope exact header fields via BODY.PEEK");
    let (fields, after) = fields
        .split_once(")]<0.8193>")
        .expect("bound metadata read from offset zero");
    let mut header_fields = fields.split_ascii_whitespace().collect::<Vec<_>>();
    header_fields.sort_unstable();
    assert_eq!(header_fields, ["MESSAGE-ID", "SUBJECT"]);
    let mut other_fields = before
        .split_ascii_whitespace()
        .chain(after.split_ascii_whitespace())
        .collect::<Vec<_>>();
    other_fields.sort_unstable();
    assert!(other_fields == ["FLAGS"] || other_fields == ["FLAGS", "UID"]);
    fields
}

fn write_reply(wire: &mut Wire, tag: &str, uid: u32, fields: &str, reply: &MetadataReply<'_>) {
    let mut response = Vec::new();
    if let MetadataReply::Found { flags, headers } = reply {
        write!(
            response,
            "* 1 FETCH (UID {uid} FLAGS ({flags}) BODY[HEADER.FIELDS ({fields})]<0> {{{}}}\r\n",
            headers.len()
        )
        .unwrap();
        response.extend_from_slice(headers);
        response.extend_from_slice(b")\r\n");
    }
    write!(response, "{tag} OK FETCH complete\r\n").unwrap();
    wire.get_mut().write_all(&response).unwrap();
    wire.get_mut().flush().unwrap();
}

fn serve(
    listener: &TcpListener,
    config: Arc<ServerConfig>,
    username: &str,
    password: &str,
    script: PeerScript<'_>,
    current: &AtomicBool,
) {
    let mut wire = BufReader::new(StreamOwned::new(
        ServerConnection::new(config).expect("initialize fixture TLS"),
        accept(listener),
    ));
    write!(
        wire.get_mut(),
        "* OK [CAPABILITY {CAPABILITIES}] discovery fixture\r\n"
    )
    .unwrap();
    wire.get_mut().flush().unwrap();
    let mut logged_in = false;
    let mut namespace_seen = false;
    let mut listed = false;
    let mut rights_seen = false;
    let mut acl_seen = false;
    let mut selected = false;
    let mut fetched = 0;
    for _ in 0..20 {
        let mut command = String::new();
        match wire.by_ref().take(2049).read_line(&mut command) {
            Ok(0) => break,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => break,
            Ok(_) => (),
            Err(error) => panic!("read fixture command: {}", error.kind()),
        }
        assert!(command.len() <= 2048 && command.ends_with("\r\n"));
        let (tag, command) = command
            .trim_end()
            .split_once(' ')
            .expect("tagged IMAP command");
        let upper = command
            .split_ascii_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_uppercase();
        let verb = upper
            .split_ascii_whitespace()
            .next()
            .expect("IMAP operation");
        let arguments = command
            .split_once(' ')
            .map_or("", |(_, arguments)| arguments);
        if verb == "LOGOUT" {
            let _ = write!(wire.get_mut(), "* BYE\r\n{tag} OK LOGOUT complete\r\n");
            break;
        }
        assert!(
            current.load(Ordering::SeqCst),
            "provider command after revocation"
        );
        let reply = match verb {
            "CAPABILITY" => {
                assert!(arguments.is_empty());
                format!("* CAPABILITY {CAPABILITIES}\r\n{tag} OK CAPABILITY complete\r\n")
            }
            "LOGIN" => {
                let login = command
                    .split_ascii_whitespace()
                    .skip(1)
                    .map(|argument| argument.trim_matches('"'))
                    .collect::<Vec<_>>();
                assert!(login == [username, password], "wrong fixture credentials");
                assert!(!logged_in);
                logged_in = true;
                format!("{tag} OK LOGIN complete\r\n")
            }
            "NAMESPACE" => {
                assert!(logged_in && arguments.is_empty());
                namespace_seen = true;
                format!(
                    "* NAMESPACE ((\"Private/\" \"/\")) NIL NIL\r\n{tag} OK NAMESPACE complete\r\n"
                )
            }
            "LIST" => {
                assert!(logged_in);
                let (reference, pattern) = arguments.split_once(' ').expect("exact LIST query");
                assert_eq!(reference, "\"\"");
                let name = pattern
                    .strip_prefix('(')
                    .and_then(|item| item.strip_suffix(')'))
                    .unwrap_or(pattern)
                    .trim_matches('"');
                assert_eq!(name, FOLDER);
                listed = true;
                let listed_folder = match script.folder_proof {
                    FolderProof::WrongListFolder => "Private/Other",
                    FolderProof::OwnerOnly | FolderProof::WrongAclOwner => FOLDER,
                };
                format!(
                    "* LIST (\\Drafts \\HasNoChildren) \"/\" \"{listed_folder}\"\r\n{tag} OK LIST complete\r\n"
                )
            }
            "MYRIGHTS" => {
                assert!(logged_in && arguments.trim_matches('"') == FOLDER);
                rights_seen = true;
                format!("* MYRIGHTS \"{FOLDER}\" lriw\r\n{tag} OK MYRIGHTS complete\r\n")
            }
            "GETACL" => {
                assert!(logged_in && arguments.trim_matches('"') == FOLDER);
                acl_seen = true;
                let principal = match script.folder_proof {
                    FolderProof::WrongAclOwner => "other-owner@example.invalid",
                    FolderProof::OwnerOnly | FolderProof::WrongListFolder => username,
                };
                format!("* ACL \"{FOLDER}\" \"{principal}\" lriw\r\n{tag} OK GETACL complete\r\n")
            }
            "STATUS" => {
                assert!(logged_in);
                let (folder, fields) = arguments.split_once(" (").expect("exact STATUS query");
                assert_eq!(folder.trim_matches('"'), FOLDER);
                let fields = fields.strip_suffix(')').expect("STATUS fields");
                let values = fields
                    .split_ascii_whitespace()
                    .map(|field| match field.to_ascii_uppercase().as_str() {
                        "MESSAGES" => "MESSAGES 4".into(),
                        "UIDNEXT" => "UIDNEXT 750".into(),
                        "UIDVALIDITY" => format!("UIDVALIDITY {}", script.uid_validity),
                        _ => panic!("unexpected fixture STATUS field"),
                    })
                    .collect::<Vec<String>>();
                assert!(!values.is_empty());
                format!(
                    "* STATUS \"{FOLDER}\" ({})\r\n{tag} OK STATUS complete\r\n",
                    values.join(" ")
                )
            }
            "EXAMINE" => {
                assert!(
                    matches!(script.folder_proof, FolderProof::OwnerOnly),
                    "mismatched folder proof must prevent EXAMINE"
                );
                assert!(logged_in && namespace_seen && listed && rights_seen && acl_seen);
                assert_eq!(arguments.trim_matches('"'), FOLDER);
                selected = true;
                format!(
                    "* FLAGS (\\Draft \\Deleted \\Seen)\r\n* 4 EXISTS\r\n* 0 RECENT\r\n\
                     * OK [UIDVALIDITY {}] mailbox identity\r\n* OK [UIDNEXT 750] next UID\r\n\
                     {tag} OK [READ-ONLY] EXAMINE complete\r\n",
                    script.uid_validity
                )
            }
            "UID" => {
                assert!(selected);
                let (uid, reply) = script
                    .replies
                    .get(fetched)
                    .expect("only an admitted UID is fetched");
                let fields = fetch_section(&upper, *uid);
                fetched += 1;
                if script.revoke_on_last_reply && fetched == script.replies.len() {
                    current.store(false, Ordering::SeqCst);
                }
                write_reply(&mut wire, tag, *uid, fields, reply);
                continue;
            }
            _ => panic!("unexpected IMAP command or mutation"),
        };
        wire.get_mut().write_all(reply.as_bytes()).unwrap();
        wire.get_mut().flush().unwrap();
    }
    assert!(logged_in && listed);
    match script.folder_proof {
        FolderProof::OwnerOnly => assert!(selected),
        FolderProof::WrongListFolder => assert!(!selected),
        FolderProof::WrongAclOwner => assert!(acl_seen && !selected),
    }
    assert_eq!(fetched, script.replies.len());
}

fn with_mailbox(script: PeerScript<'_>, check: impl FnOnce(&mut dyn Mailbox, &Scope, &AtomicBool)) {
    static TLS: OnceLock<(Arc<ServerConfig>, rustls::RootCertStore, String, String)> =
        OnceLock::new();
    let (server, roots, username, password) = TLS.get_or_init(tls::material);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback");
    let account = ImapAccount {
        address: listener.local_addr().unwrap(),
        server_name: tls::SERVER_NAME,
        roots,
        username,
        password,
    };
    let current = AtomicBool::new(true);
    let is_live = || current.load(Ordering::SeqCst);
    thread::scope(|scope| {
        let peer = scope.spawn(|| {
            serve(
                &listener,
                Arc::clone(server),
                username,
                password,
                script,
                &current,
            )
        });
        let mut mailbox = account.draft_mailbox(None, &is_live, &ReadOnly);
        check(&mut mailbox, &bound_scope(username), &current);
        drop(mailbox);
        peer.join()
            .expect("loopback IMAP fixture checked the exchange");
    });
}

fn assert_found(
    metadata: Option<DraftMetadata>,
    expected_uid: u32,
    expected_flags: &[&str],
    expected_headers: &[u8],
) {
    let Some(DraftMetadata::Found {
        uid: actual_uid,
        flags,
        headers,
    }) = metadata
    else {
        panic!("expected admitted metadata");
    };
    assert_eq!(actual_uid, uid(expected_uid));
    assert!(flags == expected_flags);
    assert!(headers == expected_headers);
}

#[test]
fn native_mailbox_reads_exact_peek_metadata_with_flags_and_vanished_uid() {
    const ORIGINAL: &[u8] = b"Subject: First\r\nMessage-ID: <same@example.invalid>\r\n\r\n";
    const COPY: &[u8] = b"Subject: Copied\r\nMessage-ID: <same@example.invalid>\r\n\r\n";
    let script = PeerScript {
        folder_proof: FolderProof::OwnerOnly,
        uid_validity: UID_VALIDITY,
        replies: &[
            (
                707,
                MetadataReply::Found {
                    flags: "\\Draft",
                    headers: ORIGINAL,
                },
            ),
            (708, MetadataReply::Missing),
            (
                709,
                MetadataReply::Found {
                    flags: "\\Draft \\Deleted",
                    headers: COPY,
                },
            ),
        ],
        revoke_on_last_reply: false,
    };
    with_mailbox(script, |mailbox, scope, _| {
        let selection = mailbox
            .select(scope, Access::Read)
            .expect("bound read-only folder");
        assert_eq!(selection.scope.uid_validity, uid(UID_VALIDITY));
        assert_found(
            mailbox.discovery_metadata(uid(707)),
            707,
            &["\\Draft"],
            ORIGINAL,
        );
        assert!(matches!(
            mailbox.discovery_metadata(uid(708)),
            Some(DraftMetadata::Missing)
        ));
        assert_found(
            mailbox.discovery_metadata(uid(709)),
            709,
            &["\\Draft", "\\Deleted"],
            COPY,
        );
    });
}

fn long_metadata(length: usize) -> Vec<u8> {
    let mut headers = b"Subject: Length limit\r\n".to_vec();
    let fold = format!(" {}\r\n", "a".repeat(72));
    let last_header = b"\r\nMessage-ID: <limit@example.invalid>\r\n\r\n";
    while headers.len() + fold.len() + last_header.len() + 1 < length {
        headers.extend_from_slice(fold.as_bytes());
    }
    headers.push(b' ');
    headers.resize(length - last_header.len(), b'a');
    headers.extend_from_slice(last_header);
    headers
}

#[test]
fn native_mailbox_accepts_8192_complete_bytes_and_refuses_the_extra_byte() {
    let maximum = long_metadata(8192);
    let too_long = long_metadata(8193);
    let script = PeerScript {
        folder_proof: FolderProof::OwnerOnly,
        uid_validity: UID_VALIDITY,
        replies: &[
            (
                707,
                MetadataReply::Found {
                    flags: "\\Draft",
                    headers: &maximum,
                },
            ),
            (
                708,
                MetadataReply::Found {
                    flags: "\\Draft \\Deleted",
                    headers: &too_long,
                },
            ),
        ],
        revoke_on_last_reply: false,
    };
    with_mailbox(script, |mailbox, scope, _| {
        assert!(mailbox.select(scope, Access::Read).is_some());
        assert_found(
            mailbox.discovery_metadata(uid(707)),
            707,
            &["\\Draft"],
            &maximum,
        );
        assert!(mailbox.discovery_metadata(uid(708)).is_none());
    });
}

#[test]
fn native_mailbox_refuses_wrong_uidvalidity_before_fetching() {
    let script = PeerScript {
        folder_proof: FolderProof::OwnerOnly,
        uid_validity: UID_VALIDITY + 1,
        replies: &[],
        revoke_on_last_reply: false,
    };
    with_mailbox(script, |mailbox, scope, _| {
        assert!(mailbox.select(scope, Access::Read).is_none());
    });
}

#[test]
fn native_mailbox_starts_no_provider_operation_after_current_is_withdrawn() {
    const HEADERS: &[u8] = b"Message-ID: <reviewed@example.invalid>\r\n\r\n";
    let script = PeerScript {
        folder_proof: FolderProof::OwnerOnly,
        uid_validity: UID_VALIDITY,
        replies: &[(
            707,
            MetadataReply::Found {
                flags: "\\Draft",
                headers: HEADERS,
            },
        )],
        revoke_on_last_reply: true,
    };
    with_mailbox(script, |mailbox, scope, current| {
        assert!(mailbox.select(scope, Access::Read).is_some());
        let _captured_reply = mailbox.discovery_metadata(uid(707));
        assert!(!current.load(Ordering::SeqCst));
        assert!(mailbox.select(scope, Access::Read).is_none());
        assert!(mailbox.discovery_metadata(uid(708)).is_none());
    });
}

#[test]
fn native_mailbox_refuses_a_different_listed_folder_without_examine_or_fetch() {
    let script = PeerScript {
        folder_proof: FolderProof::WrongListFolder,
        uid_validity: UID_VALIDITY,
        replies: &[],
        revoke_on_last_reply: false,
    };
    with_mailbox(script, |mailbox, scope, _| {
        assert!(mailbox.select(scope, Access::Read).is_none());
    });
}

#[test]
fn native_mailbox_refuses_a_different_acl_owner_without_examine_or_fetch() {
    let script = PeerScript {
        folder_proof: FolderProof::WrongAclOwner,
        uid_validity: UID_VALIDITY,
        replies: &[],
        revoke_on_last_reply: false,
    };
    with_mailbox(script, |mailbox, scope, _| {
        assert!(mailbox.select(scope, Access::Read).is_none());
    });
}
