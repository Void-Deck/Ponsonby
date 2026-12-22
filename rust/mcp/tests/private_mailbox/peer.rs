// SPDX-License-Identifier: AGPL-3.0-only

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rustls::{ServerConfig, ServerConnection, StreamOwned};

use super::{EPOCH, MATCH_SUBJECT, MATCH_UID, PATH, PROVIDER_ID};

const TIMEOUT: Duration = Duration::from_secs(4);
const MAILBOX: &str = "\"Archive/Private Letters\"";
const SUBJECT_SECTION: &str = "HEADER.FIELDS (SUBJECT)";
const OLDER_UID: u32 = 37;
const PRIVACY_PROOF: [Operation; 5] = [
    Operation::Namespace,
    Operation::List,
    Operation::MyRights,
    Operation::GetAcl,
    Operation::Examine,
];

#[derive(Clone, Copy, Debug)]
pub(super) enum Fault {
    NoAcl,
    NoNamespace,
    SharedNamespace,
    DifferentName,
    DuplicateList,
    DraftsFlag,
    UnknownFlag,
    MissingLookup,
    MissingRead,
    WrongRightsMailbox,
    DelegatedAcl,
    WrongOwner,
    AclDenied,
    Writable,
    ExamineDrafts,
    ExamineNoselect,
    StaleEpoch,
    MissingEpoch,
    UnboundObjectId,
    WrongMailboxId,
    MissingMailboxId,
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) enum ListForm {
    #[default]
    Plain,
    SpecialUse,
    Xlist,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Withdrawal {
    MatchingFetch,
    ProofComplete,
}

#[derive(Clone, Copy, Default)]
pub(super) struct Scenario {
    pub(super) list_form: ListForm,
    pub(super) object_id: bool,
    pub(super) before_scan: Option<Fault>,
    pub(super) after_scan: Option<Fault>,
    pub(super) withdrawal: Option<Withdrawal>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Operation {
    Login,
    AuthenticatedCapability,
    Namespace,
    List,
    MyRights,
    GetAcl,
    Examine,
    FetchUid,
    FetchSubject,
}

impl Operation {
    fn is_fetch(self) -> bool {
        matches!(self, Self::FetchUid | Self::FetchSubject)
    }
}

#[derive(Default)]
pub(super) struct Observed {
    operations: Vec<Operation>,
    matched: Option<usize>,
    withdrawal: Option<Withdrawal>,
    activity_after_withdrawal: bool,
}

impl Observed {
    pub(super) fn assert_no_login(&self) {
        assert!(
            !self.operations.contains(&Operation::Login),
            "sent credentials for a mailbox outside the supported wire-name scope"
        );
    }

    pub(super) fn assert_reached(&self, operation: Operation, fault: Fault) {
        assert!(
            self.operations.contains(&operation),
            "{fault:?}: did not reach {operation:?}; observed {:?}",
            self.operations
        );
    }

    pub(super) fn assert_no_fetch(&self, fault: Fault) {
        assert!(
            !self.operations.iter().any(|operation| operation.is_fetch()),
            "{fault:?}: touched messages before proving folder privacy"
        );
    }

    pub(super) fn assert_exercised_after_match(&self, operation: Operation, fault: Fault) {
        let matching_fetch = self.matched.expect("peer supplied a matching subject");
        assert!(
            self.operations[matching_fetch + 1..].contains(&operation),
            "{fault:?}: late fault was never reached; observed {:?}",
            self.operations
        );
    }

    pub(super) fn assert_bracketed_scan(&self) {
        let first_fetch = self
            .operations
            .iter()
            .position(|operation| operation.is_fetch())
            .expect("a successful scan inspected message UIDs and subjects");
        let last_fetch = self
            .operations
            .iter()
            .rposition(|operation| operation.is_fetch())
            .expect("a successful scan fetched subjects");
        assert!(
            self.operations[..first_fetch].contains(&Operation::AuthenticatedCapability),
            "the operation relied on unauthenticated capability evidence"
        );
        for operation in PRIVACY_PROOF {
            assert!(
                self.operations[..first_fetch].contains(&operation),
                "the first fetch preceded {operation:?}; observed {:?}",
                self.operations
            );
            assert!(
                self.operations[last_fetch + 1..].contains(&operation),
                "disclosed without rechecking {operation:?}; observed {:?}",
                self.operations
            );
        }
        assert!(self.matched.is_some(), "no matching subject on the wire");
    }

    pub(super) fn assert_withdrew(&self, withdrawal: Withdrawal) {
        assert_eq!(self.withdrawal, Some(withdrawal));
        assert!(self.matched.is_some(), "no actual candidate to withhold");
        assert!(
            !self.activity_after_withdrawal,
            "continued provider work after observing withdrawal"
        );
        if withdrawal == Withdrawal::ProofComplete {
            self.assert_bracketed_scan();
        }
    }

    fn activate_withdrawal(&mut self, current: &AtomicBool, schedule: Option<Withdrawal>) {
        let Some(matching_fetch) = self.matched else {
            return;
        };
        let after_match = &self.operations[matching_fetch + 1..];
        let reached = match schedule {
            Some(Withdrawal::MatchingFetch) => after_match.is_empty(),
            Some(Withdrawal::ProofComplete) => PRIVACY_PROOF
                .iter()
                .all(|operation| after_match.contains(operation)),
            None => false,
        };
        if reached {
            self.withdrawal = schedule;
            current.store(false, Ordering::Release);
        }
    }
}

pub(super) fn serve(
    listener: TcpListener,
    config: Arc<ServerConfig>,
    username: &str,
    password: &str,
    scenario: Scenario,
    current: &AtomicBool,
    finished: &AtomicBool,
) -> Observed {
    let Some(socket) = accept(&listener, finished) else {
        return Observed::default();
    };
    let stream = StreamOwned::new(ServerConnection::new(config).expect("fixture TLS"), socket);
    let mut wire = BufReader::new(stream);
    let mut observed = Observed::default();
    let mut authenticated = false;
    wire.get_mut()
        .write_all(b"* OK [CAPABILITY IMAP4rev1 ACL NAMESPACE] fixture ready\r\n")
        .expect("fixture greeting");
    for _ in 0..64 {
        let mut line = String::new();
        match wire.by_ref().take(2049).read_line(&mut line) {
            Ok(0) => return observed,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return observed,
            Err(error) => panic!("read fixture command: {}", error.kind()),
            Ok(_) => assert!(line.len() <= 2048),
        }
        let line = line.strip_suffix("\r\n").expect("IMAP command framing");
        let (tag, command) = line.split_once(' ').expect("tagged IMAP command");
        let (verb, arguments) = command.split_once(' ').unwrap_or((command, ""));
        let verb = verb.to_ascii_uppercase();
        if verb == "LOGOUT" {
            let _ = write!(wire.get_mut(), "* BYE fixture done\r\n{tag} OK LOGOUT\r\n");
            return observed;
        }
        if observed.withdrawal.is_some() {
            observed.activity_after_withdrawal = true;
            return observed;
        }
        let reply = match verb.as_str() {
            "LOGIN" => {
                let credentials: Vec<_> = arguments
                    .split_ascii_whitespace()
                    .map(|credential| credential.trim_matches('"'))
                    .collect();
                assert!(
                    !authenticated && credentials == [username, password],
                    "fixture LOGIN"
                );
                authenticated = true;
                observed.operations.push(Operation::Login);
                format!("{tag} OK fixture login\r\n")
            }
            "CAPABILITY" if !authenticated => {
                format!("* CAPABILITY IMAP4rev1 ACL NAMESPACE\r\n{tag} OK CAPABILITY\r\n")
            }
            _ => {
                assert!(authenticated, "operation preceded LOGIN");
                scenario.reply(&verb, arguments, tag, username, &mut observed)
            }
        };
        observed.activate_withdrawal(current, scenario.withdrawal);
        wire.get_mut()
            .write_all(reply.as_bytes())
            .expect("fixture response");
    }
    panic!("client exceeded the fixture command budget");
}

impl Scenario {
    fn reply(
        self,
        verb: &str,
        arguments: &str,
        tag: &str,
        owner: &str,
        observed: &mut Observed,
    ) -> String {
        let fault = if observed.matched.is_some() {
            self.after_scan
        } else {
            self.before_scan
        };
        let (operation, payload) = match verb {
            "CAPABILITY" => (Operation::AuthenticatedCapability, self.capabilities(fault)),
            "NAMESPACE" => {
                assert!(arguments.is_empty(), "NAMESPACE must have no parameters");
                let payload = if matches!(fault, Some(Fault::SharedNamespace)) {
                    "* NAMESPACE ((\"INBOX/\" \"/\")) NIL ((\"Archive/\" \"/\"))\r\n"
                } else {
                    "* NAMESPACE ((\"Archive/\" \"/\")) NIL NIL\r\n"
                };
                (Operation::Namespace, payload.into())
            }
            "LIST" | "XLIST" => (Operation::List, self.list(verb, arguments, fault)),
            "MYRIGHTS" => (Operation::MyRights, rights(arguments, fault)),
            "GETACL" => (Operation::GetAcl, acl(arguments, owner, fault)),
            "EXAMINE" => {
                assert_exact_mailbox(arguments);
                let previously_examined = observed.operations.contains(&Operation::Examine);
                let (payload, status) = self.selection(fault, previously_examined);
                observed.operations.push(Operation::Examine);
                return format!("{payload}{tag} OK [{status}] EXAMINE\r\n");
            }
            "FETCH" => return fetch(arguments, tag, false, observed),
            "UID" => {
                let (subcommand, arguments) = arguments.split_once(' ').expect("UID subcommand");
                assert!(
                    subcommand.eq_ignore_ascii_case("FETCH"),
                    "only UID FETCH is allowed"
                );
                return fetch(arguments, tag, true, observed);
            }
            "NOOP" => return format!("{tag} OK NOOP\r\n"),
            _ => panic!("unexpected operation on the read-only private-folder session: {verb}"),
        };
        observed.operations.push(operation);
        if operation == Operation::GetAcl && matches!(fault, Some(Fault::AclDenied)) {
            return format!("{payload}{tag} NO synthetic metadata denial\r\n");
        }
        format!("{payload}{tag} OK {verb}\r\n")
    }

    fn capabilities(self, fault: Option<Fault>) -> String {
        let acl = if matches!(fault, Some(Fault::NoAcl)) {
            ""
        } else {
            " ACL"
        };
        let namespace = if matches!(fault, Some(Fault::NoNamespace)) {
            ""
        } else {
            " NAMESPACE"
        };
        let object_id = if self.object_id { " OBJECTID" } else { "" };
        let list = match self.list_form {
            ListForm::Plain => "",
            ListForm::SpecialUse => " LIST-EXTENDED SPECIAL-USE XLIST",
            ListForm::Xlist => " XLIST",
        };
        format!("* CAPABILITY IMAP4rev1{acl}{namespace}{object_id}{list}\r\n")
    }

    fn list(self, verb: &str, arguments: &str, fault: Option<Fault>) -> String {
        let arguments = arguments
            .strip_prefix("\"\" ")
            .expect("empty LIST reference");
        let suffix = arguments
            .strip_prefix(MAILBOX)
            .or_else(|| arguments.strip_prefix(&format!("({MAILBOX})")))
            .expect("LIST must target the exact approved mailbox");
        match self.list_form {
            ListForm::Plain => assert!(verb == "LIST" && suffix.is_empty(), "plain exact LIST"),
            ListForm::SpecialUse => assert!(
                verb == "LIST" && suffix.eq_ignore_ascii_case(" RETURN (SPECIAL-USE)"),
                "prefer exact LIST with SPECIAL-USE"
            ),
            ListForm::Xlist => assert!(verb == "XLIST" && suffix.is_empty(), "exact XLIST"),
        }
        let attributes = match (fault, self.list_form) {
            (Some(Fault::DraftsFlag), _) => r"\Drafts \HasNoChildren",
            (Some(Fault::UnknownFlag), _) => r"\SyntheticUnknown \HasNoChildren",
            (_, ListForm::Plain) => r"\HasNoChildren \Subscribed",
            (_, ListForm::SpecialUse | ListForm::Xlist) => r"\Archive \HasNoChildren",
        };
        let mailbox = if matches!(fault, Some(Fault::DifferentName)) {
            "\"Archive/private Letters\""
        } else {
            MAILBOX
        };
        let entry = format!("* {verb} ({attributes}) \"/\" {mailbox}\r\n");
        if matches!(fault, Some(Fault::DuplicateList)) {
            entry.repeat(2)
        } else {
            entry
        }
    }

    fn selection(self, fault: Option<Fault>, previously_examined: bool) -> (String, &'static str) {
        let list_feedback = match fault {
            Some(Fault::ExamineDrafts) => format!("* LIST (\\Drafts) \"/\" {MAILBOX}\r\n"),
            Some(Fault::ExamineNoselect) => format!("* LIST (\\Noselect) \"/\" {MAILBOX}\r\n"),
            _ => String::new(),
        };
        let mailbox_id = match (self.object_id, fault) {
            (false, _) | (_, Some(Fault::MissingMailboxId)) => String::new(),
            (_, Some(Fault::WrongMailboxId)) => {
                "* OK [MAILBOXID (m-other-mailbox)] replaced\r\n".into()
            }
            (true, _) => format!("* OK [MAILBOXID ({PROVIDER_ID})] mailbox identity\r\n"),
        };
        let epoch = match fault {
            Some(Fault::StaleEpoch) => format!("* OK [UIDVALIDITY {}] recreated\r\n", EPOCH + 1),
            Some(Fault::MissingEpoch) => String::new(),
            _ => format!("* OK [UIDVALIDITY {EPOCH}] mailbox epoch\r\n"),
        };
        let mode = if matches!(fault, Some(Fault::Writable)) {
            "READ-WRITE"
        } else {
            "READ-ONLY"
        };
        let closed = if previously_examined {
            "* OK [CLOSED] previous mailbox closed\r\n"
        } else {
            ""
        };
        let payload = format!(
            "{closed}{list_feedback}* FLAGS (\\Seen)\r\n* 2 EXISTS\r\n* 0 RECENT\r\n{epoch}{mailbox_id}* OK [UIDNEXT {}] next UID\r\n",
            MATCH_UID + 1,
        );
        (payload, mode)
    }
}

fn accept(listener: &TcpListener, finished: &AtomicBool) -> Option<TcpStream> {
    listener.set_nonblocking(true).expect("nonblocking accept");
    let deadline = Instant::now() + TIMEOUT;
    let socket = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if finished.load(Ordering::Acquire) {
                    return None;
                }
                assert!(Instant::now() < deadline, "client did not connect");
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("accept fixture connection: {}", error.kind()),
        }
    };
    socket
        .set_nonblocking(false)
        .expect("blocking fixture socket");
    socket
        .set_read_timeout(Some(TIMEOUT))
        .expect("bounded read");
    socket
        .set_write_timeout(Some(TIMEOUT))
        .expect("bounded write");
    Some(socket)
}

fn assert_exact_mailbox(arguments: &str) {
    assert!(arguments == MAILBOX, "expected the exact approved mailbox");
    assert_eq!(
        MAILBOX
            .strip_prefix('"')
            .and_then(|name| name.strip_suffix('"')),
        Some(PATH)
    );
}

fn rights(arguments: &str, fault: Option<Fault>) -> String {
    assert_exact_mailbox(arguments);
    let (mailbox, rights) = match fault {
        Some(Fault::WrongRightsMailbox) => ("\"Archive/Substitute\"", "lr"),
        Some(Fault::MissingLookup) => (MAILBOX, "r"),
        Some(Fault::MissingRead) => (MAILBOX, "l"),
        _ => (MAILBOX, "lr"),
    };
    format!("* MYRIGHTS {mailbox} {rights}\r\n")
}

fn acl(arguments: &str, owner: &str, fault: Option<Fault>) -> String {
    assert_exact_mailbox(arguments);
    let principals = match fault {
        Some(Fault::WrongOwner) => "\"other-fixture-user\" lr".into(),
        Some(Fault::DelegatedAcl) => format!("\"{owner}\" lr \"other-fixture-user\" lr"),
        _ => format!("\"{owner}\" lr"),
    };
    format!("* ACL {MAILBOX} {principals}\r\n")
}

fn fetch(arguments: &str, tag: &str, by_uid: bool, observed: &mut Observed) -> String {
    let (ids, items) = arguments
        .split_once(' ')
        .expect("FETCH range and data items");
    let items = items
        .strip_prefix('(')
        .and_then(|items| items.strip_suffix(')'))
        .unwrap_or(items);
    let items = items.to_ascii_uppercase();
    let items = items
        .strip_prefix("UID ")
        .or_else(|| items.strip_suffix(" UID"))
        .unwrap_or(&items);
    let subject = if items == "UID" {
        None
    } else {
        let section = items
            .strip_prefix("BODY.PEEK[")
            .expect("only granted non-marking section fetches");
        let (headers, count) = section.split_once(']').expect("terminated section");
        assert_eq!(headers, SUBJECT_SECTION, "the grant exposes only Subject");
        let count = if count.is_empty() {
            None
        } else {
            let count = count
                .strip_prefix("<0.")
                .and_then(|value| value.strip_suffix('>'))
                .expect("optional partial reads start at octet zero");
            Some(count.parse::<usize>().expect("valid octet count"))
        };
        Some(count)
    };
    let operation = if subject.is_some() {
        Operation::FetchSubject
    } else {
        Operation::FetchUid
    };
    observed.operations.push(operation);
    let mut reply = String::new();
    for (sequence, uid, value) in [
        (1, OLDER_UID, "Weather report"),
        (2, MATCH_UID, MATCH_SUBJECT),
    ] {
        let (id, max_id) = if by_uid {
            (uid, MATCH_UID)
        } else {
            (sequence, 2)
        };
        if !matches_set(ids, id, max_id) {
            continue;
        }
        let data = if let Some(count) = subject {
            let header = format!("Subject: {value}\r\n\r\n");
            let length = count.unwrap_or(header.len()).min(header.len());
            let origin = if count.is_some() { "<0>" } else { "" };
            if uid == MATCH_UID
                && length >= "Subject: Harbor watch".len()
                && observed.matched.is_none()
            {
                observed.matched = Some(observed.operations.len() - 1);
            }
            format!(
                " BODY[{SUBJECT_SECTION}]{origin} {{{length}}}\r\n{}",
                &header[..length]
            )
        } else {
            String::new()
        };
        reply.push_str(&format!("* {sequence} FETCH (UID {uid}{data})\r\n"));
    }
    format!("{reply}{tag} OK FETCH\r\n")
}

fn matches_set(set: &str, id: u32, max_id: u32) -> bool {
    let bound = |value: &str| {
        if value == "*" {
            max_id
        } else {
            value.parse::<u32>().expect("valid FETCH bound")
        }
    };
    set.split(',').any(|span| {
        if let Some((first, last)) = span.split_once(':') {
            let (first, last) = (bound(first), bound(last));
            (first.min(last)..=first.max(last)).contains(&id)
        } else {
            bound(span) == id
        }
    })
}
