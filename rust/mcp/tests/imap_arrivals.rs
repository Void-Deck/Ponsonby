// SPDX-License-Identifier: AGPL-3.0-only

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::num::NonZeroU32;
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use ponsonby_mcp::imap::{ImapAccount, InboxCursor, InboxObservation};
use ponsonby_mcp::mail_read::MessageUnavailable;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};

#[path = "imap/tls.rs"]
mod tls;

const EPOCH: u32 = 303;
const LIMIT: Duration = Duration::from_secs(5);

#[test]
fn baseline_starts_at_uidnext_without_searching_existing_mail() {
    let (result, wire) = exercise(Peer::at(100), |account| account.baseline_inbox());
    assert_cursor(&result.expect("baseline"), EPOCH, 100, 100);
    assert!(wire.selected);
}

#[test]
fn baseline_requires_positive_uid_metadata_and_tagged_read_only_selection() {
    let valid = Peer::at(100);
    for (label, peer) in [
        (
            "absent epoch",
            Peer {
                epoch: None,
                ..valid
            },
        ),
        (
            "zero epoch",
            Peer {
                epoch: Some(0),
                ..valid
            },
        ),
        (
            "absent next UID",
            Peer {
                uid_next: None,
                ..valid
            },
        ),
        (
            "zero next UID",
            Peer {
                uid_next: Some(0),
                ..valid
            },
        ),
        (
            "read-write selection",
            Peer {
                selection_code: "[READ-WRITE]",
                ..valid
            },
        ),
        (
            "untagged read-only only",
            Peer {
                selection_code: "",
                ..valid
            },
        ),
    ] {
        let (result, wire) = exercise(peer, |account| account.baseline_inbox());
        assert!(wire.selected, "{label}");
        assert!(result.is_err(), "accepted {label}");
    }
}

#[test]
fn returns_only_sorted_distinct_new_uids_and_survives_gaps() {
    let peer = Peer::at(105).searching(100, &[104, 101, 101]);
    let (result, wire) = watch(peer, cursor(EPOCH, 100, 100));
    assert_advanced(result, 105, 105, &[101, 104]);
    assert!(!wire.searches.is_empty());
    assert!(!wire.idled);
}

#[test]
fn empty_search_still_advances_past_vanished_uids() {
    let peer = Peer::at(105).searching(100, &[]);
    let (result, wire) = watch(peer, cursor(EPOCH, 100, 100));
    assert_advanced(result, 105, 105, &[]);
    assert!(!wire.searches.is_empty());
}

#[test]
fn large_uid_jump_publishes_only_a_bounded_window_and_remembers_the_server_bound() {
    let peer = Peer::at(900).searching(100, &[100]);
    let (result, wire) = watch(peer, cursor(EPOCH, 100, 100));
    let InboxObservation::Advanced { cursor, uids } = result.expect("first catch-up window") else {
        panic!("expected a partial advance");
    };
    let next_uid = cursor.next_uid.get();
    assert!((101..=356).contains(&next_uid));
    assert_cursor(&cursor, EPOCH, next_uid, 900);
    assert_eq!(uids, [nonzero(100)]);
    assert_eq!(wire.searches.first().map(|bounds| bounds.0), Some(100));
    assert_eq!(
        wire.searches.iter().map(|bounds| bounds.1).max(),
        Some(next_uid - 1)
    );

    let resumed_uids = [next_uid];
    let resumed_peer = Peer::at(900).searching(next_uid, &resumed_uids);
    let (resumed, resumed_wire) = watch(resumed_peer, cursor);
    let InboxObservation::Advanced { cursor, uids } = resumed.expect("resumed catch-up") else {
        panic!("expected to advance on a new connection");
    };
    let resumed_next = cursor.next_uid.get();
    assert!((next_uid + 1..=next_uid + 256).contains(&resumed_next));
    assert_cursor(&cursor, EPOCH, resumed_next, 900);
    assert_eq!(uids, [nonzero(next_uid)]);
    assert_eq!(
        resumed_wire.searches.first().map(|bounds| bounds.0),
        Some(next_uid)
    );
}

#[test]
fn epoch_change_resets_at_new_uidnext_without_delivering_arrivals() {
    let peer = Peer {
        epoch: Some(EPOCH + 1),
        ..Peer::at(14)
    };
    let (result, wire) = watch(peer, cursor(EPOCH, 100, 900));
    let InboxObservation::Reset { cursor } = result.expect("epoch reset") else {
        panic!("expected a reset");
    };
    assert_cursor(&cursor, EPOCH + 1, 14, 14);
    assert!(wire.selected);
}

#[test]
fn same_epoch_uidnext_regression_refuses_to_advance_even_mid_catch_up() {
    for (prior, uid_next) in [
        (cursor(EPOCH, 100, 100), 99),
        (cursor(EPOCH, 100, 900), 600),
    ] {
        let (result, wire) = watch(Peer::at(uid_next), prior);
        assert!(wire.selected);
        assert!(result.is_err(), "accepted regressing UIDNEXT");
    }
}

#[test]
fn cursor_with_scan_position_beyond_its_observed_uidnext_is_rejected() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("loopback listener");
    listener.set_nonblocking(true).expect("observe any dial");
    let account = account(&listener);
    let result = account.watch_inbox(cursor(EPOCH, 101, 100));
    assert!(result.is_err(), "accepted impossible cursor");
    assert_eq!(
        listener
            .accept()
            .expect_err("invalid cursor dialed peer")
            .kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn an_out_of_range_search_result_cannot_advance_the_cursor() {
    for bad_uid in [99, 105] {
        let mut peer = Peer::at(105).searching(100, &[101]);
        peer.extra_uid = Some(bad_uid);
        let (result, wire) = watch(peer, cursor(EPOCH, 100, 100));
        assert!(!wire.searches.is_empty());
        assert!(
            result.is_err(),
            "accepted SEARCH result containing UID {bad_uid}"
        );
    }
}

#[test]
fn untagged_search_data_without_completion_cannot_advance_and_can_be_retried() {
    let peer = Peer::at(104).searching(100, &[102]);
    let interrupted = Peer {
        drop_search: true,
        ..peer
    };
    let (result, wire) = watch(interrupted, cursor(EPOCH, 100, 100));
    assert!(!wire.searches.is_empty());
    assert!(
        result.is_err(),
        "advanced after the peer dropped the tagged completion"
    );

    let (result, _) = watch(peer, cursor(EPOCH, 100, 100));
    assert_advanced(result, 104, 104, &[102]);
}

#[test]
fn without_idle_an_equal_uidnext_is_unchanged() {
    let (result, wire) = watch(Peer::at(100), cursor(EPOCH, 100, 100));
    assert!(matches!(
        result.expect("caught-up watch"),
        InboxObservation::Unchanged
    ));
    assert!(wire.selected);
    assert!(!wire.idled);
}

#[test]
fn an_idle_notification_triggers_bounded_uid_discovery() {
    let mut peer = Peer::at(100).searching(100, &[103]);
    peer.idle = IdleReply::Arrival(104);
    let (result, wire) = watch(peer, cursor(EPOCH, 100, 100));
    assert_advanced(result, 104, 104, &[103]);
    assert!(wire.idled && wire.ended_idle);
    assert!(!wire.searches.is_empty());
}

#[test]
fn a_rejected_idle_rechecks_the_mailbox_without_sending_done() {
    let peer = Peer {
        idle: IdleReply::Rejected,
        ..Peer::at(100)
    };
    let (result, wire) = watch(peer, cursor(EPOCH, 100, 100));
    assert!(matches!(
        result.expect("successful authoritative recheck after IDLE rejection"),
        InboxObservation::Unchanged
    ));
    assert!(wire.idled && wire.checked_after_idle);
    assert!(!wire.ended_idle);
}

#[test]
fn quiet_idle_sends_done_after_its_deadline_and_rechecks_unchanged() {
    let peer = Peer {
        idle: IdleReply::Quiet,
        ..Peer::at(100)
    };
    let (result, wire) = watch(peer, cursor(EPOCH, 100, 100));
    assert!(matches!(
        result.expect("quiet IDLE"),
        InboxObservation::Unchanged
    ));
    assert!(wire.ended_idle && wire.sent_idle_completion && wire.checked_after_idle);
    let wait = wire.idle_wait.expect("observed quiet IDLE wait");
    assert!(
        (Duration::from_secs(7)..Duration::from_secs(18)).contains(&wait),
        "quiet IDLE did not end near its eight-second deadline: {wait:?}"
    );
}

#[test]
fn epoch_change_on_idle_recheck_resets_without_searching() {
    for notice in [
        "* 6 EXISTS\r\n",
        "* OK [UIDVALIDITY 304] metadata\r\n* 6 EXISTS\r\n",
    ] {
        let peer = Peer {
            idle: IdleReply::Notified {
                notice,
                confirmed: (EPOCH + 1, 14),
            },
            ..Peer::at(100)
        };
        let (result, wire) = watch(peer, cursor(EPOCH, 100, 100));
        assert_reset(result, EPOCH + 1, 14);
        assert!(wire.sent_idle_notice && wire.ended_idle && wire.examined_after_idle);
        assert!(wire.searches.is_empty());
    }
}

#[test]
fn epoch_change_on_search_recheck_resets_without_releasing_search_hits() {
    let peer = Peer {
        after_search: Some((EPOCH + 1, 14)),
        ..Peer::at(104).searching(100, &[102])
    };
    let (result, wire) = watch(peer, cursor(EPOCH, 100, 100));
    assert_reset(result, EPOCH + 1, 14);
    assert!(!wire.searches.is_empty() && wire.checked_after_search);
}

#[test]
fn contradictory_idle_metadata_cannot_be_hidden_by_a_later_recheck() {
    for (label, notice) in [
        (
            "different epoch",
            "* OK [UIDVALIDITY 304] metadata\r\n* 6 EXISTS\r\n",
        ),
        (
            "regressed UIDNEXT",
            "* OK [UIDNEXT 99] metadata\r\n* 6 EXISTS\r\n",
        ),
    ] {
        let peer = Peer {
            idle: IdleReply::Notified {
                notice,
                confirmed: (EPOCH, 104),
            },
            ..Peer::at(100)
        };
        let (result, wire) = watch(peer, cursor(EPOCH, 100, 100));
        assert!(wire.sent_idle_notice, "fixture did not send {label}");
        assert!(result.is_err(), "accepted {label} during IDLE");
    }
}

#[test]
fn contradictory_capability_epoch_cannot_be_hidden_by_examine() {
    let peer = Peer {
        capability_epoch: Some(EPOCH + 1),
        idle: IdleReply::Notified {
            notice: "* 6 EXISTS\r\n",
            confirmed: (EPOCH, 104),
        },
        ..Peer::at(100)
    };
    let (result, wire) = watch(peer, cursor(EPOCH, 100, 100));
    assert!(wire.authenticated && wire.selected);
    assert!(
        wire.sent_capability_notice,
        "no post-selection CAPABILITY notice"
    );
    assert!(
        wire.capability_reconfirmed,
        "no later EXAMINE confirming the original epoch"
    );
    assert!(result.is_err(), "accepted contradictory CAPABILITY epoch");
}

fn assert_reset(result: Result<InboxObservation, MessageUnavailable>, epoch: u32, uid_next: u32) {
    let InboxObservation::Reset { cursor } = result.expect("valid new epoch") else {
        panic!("expected the new epoch to reset the cursor");
    };
    assert_cursor(&cursor, epoch, uid_next, uid_next);
}

#[test]
fn debug_output_redacts_cursor_metadata_and_arrival_uids() {
    let epoch = 5_318_641;
    let first_uid = 8_831_024;
    let last_uid = first_uid + 3;
    let next_uid = last_uid + 1;
    let search_uids = [last_uid];
    let peer = Peer {
        epoch: Some(epoch),
        ..Peer::at(next_uid).searching(first_uid, &search_uids)
    };
    let (result, _) = watch(peer, cursor(epoch, first_uid, first_uid));
    let observation = result.expect("UID advance");
    let InboxObservation::Advanced {
        ref cursor,
        ref uids,
    } = observation
    else {
        panic!("expected an advance");
    };
    assert_eq!(uids, &[nonzero(last_uid)]);
    for debug in [format!("{cursor:?}"), format!("{observation:?}")] {
        for private in [epoch, next_uid, last_uid] {
            assert!(
                !debug.contains(&private.to_string()),
                "Debug exposed arrival metadata"
            );
        }
    }
}

fn assert_advanced(
    result: Result<InboxObservation, MessageUnavailable>,
    next_uid: u32,
    observed_uid_next: u32,
    expected: &[u32],
) {
    let InboxObservation::Advanced { cursor, uids } = result.expect("UID advance") else {
        panic!("expected an advance");
    };
    assert_cursor(&cursor, EPOCH, next_uid, observed_uid_next);
    assert_eq!(
        uids.iter().map(|uid| uid.get()).collect::<Vec<_>>(),
        expected
    );
}

fn assert_cursor(cursor: &InboxCursor, epoch: u32, next_uid: u32, observed_uid_next: u32) {
    assert_eq!(cursor.uid_validity.get(), epoch);
    assert_eq!(cursor.next_uid.get(), next_uid);
    assert_eq!(cursor.observed_uid_next.get(), observed_uid_next);
}

fn cursor(epoch: u32, next_uid: u32, observed_uid_next: u32) -> InboxCursor {
    InboxCursor {
        uid_validity: nonzero(epoch),
        next_uid: nonzero(next_uid),
        observed_uid_next: nonzero(observed_uid_next),
    }
}

fn nonzero(value: u32) -> NonZeroU32 {
    NonZeroU32::new(value).expect("positive fixture UID or epoch")
}

fn watch(
    peer: Peer<'_>,
    cursor: InboxCursor,
) -> (
    Result<InboxObservation, MessageUnavailable>,
    WireObservation,
) {
    exercise(peer, |account| account.watch_inbox(cursor))
}

fn exercise<T>(
    peer: Peer<'_>,
    operation: impl FnOnce(&ImapAccount<'_>) -> T,
) -> (T, WireObservation) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("loopback listener");
    let account = account(&listener);
    thread::scope(|scope| {
        let server = scope.spawn(move || peer.serve(listener));
        let result = operation(&account);
        (result, server.join().expect("scripted peer"))
    })
}

fn material() -> &'static (Arc<ServerConfig>, RootCertStore, String, String) {
    static MATERIAL: OnceLock<(Arc<ServerConfig>, RootCertStore, String, String)> = OnceLock::new();
    MATERIAL.get_or_init(tls::material)
}

fn account(listener: &TcpListener) -> ImapAccount<'static> {
    let (_, roots, username, password) = material();
    ImapAccount {
        address: listener.local_addr().expect("fixture listener address"),
        server_name: tls::SERVER_NAME,
        roots,
        username,
        password,
    }
}

#[derive(Clone, Copy)]
struct Peer<'a> {
    epoch: Option<u32>,
    uid_next: Option<u32>,
    selection_code: &'static str,
    first_search_uid: Option<u32>,
    search_uids: &'a [u32],
    extra_uid: Option<u32>,
    drop_search: bool,
    after_search: Option<(u32, u32)>,
    capability_epoch: Option<u32>,
    idle: IdleReply,
}

#[derive(Clone, Copy)]
enum IdleReply {
    NotAdvertised,
    Arrival(u32),
    Quiet,
    Notified {
        notice: &'static str,
        confirmed: (u32, u32),
    },
    Rejected,
}

#[derive(Default)]
struct WireObservation {
    authenticated: bool,
    selected: bool,
    idled: bool,
    ended_idle: bool,
    checked_after_idle: bool,
    examined_after_idle: bool,
    checked_after_search: bool,
    sent_idle_completion: bool,
    sent_idle_notice: bool,
    sent_capability_notice: bool,
    capability_reconfirmed: bool,
    idle_wait: Option<Duration>,
    searches: Vec<(u32, u32)>,
}

type Wire = BufReader<StreamOwned<ServerConnection, TcpStream>>;

impl<'a> Peer<'a> {
    fn at(uid_next: u32) -> Self {
        Self {
            epoch: Some(EPOCH),
            uid_next: Some(uid_next),
            selection_code: "[READ-ONLY]",
            first_search_uid: None,
            search_uids: &[],
            extra_uid: None,
            drop_search: false,
            after_search: None,
            capability_epoch: None,
            idle: IdleReply::NotAdvertised,
        }
    }

    fn searching(self, first: u32, uids: &'a [u32]) -> Self {
        Self {
            first_search_uid: Some(first),
            search_uids: uids,
            ..self
        }
    }

    fn serve(mut self, listener: TcpListener) -> WireObservation {
        let socket = accept(listener);
        let (config, _, username, password) = material();
        let connection = ServerConnection::new(Arc::clone(config)).expect("fixture TLS");
        let mut wire = BufReader::new(StreamOwned::new(connection, socket));
        let mut observed = WireObservation::default();
        let capabilities = match self.idle {
            IdleReply::NotAdvertised => "IMAP4rev1",
            IdleReply::Arrival(_)
            | IdleReply::Quiet
            | IdleReply::Notified { .. }
            | IdleReply::Rejected => "IMAP4rev1 IDLE",
        };
        let capability_hint = if self.capability_epoch.is_none() {
            format!(" [CAPABILITY {capabilities}]")
        } else {
            String::new()
        };
        send(&mut wire, &format!("* OK{capability_hint} welcome\r\n"));

        for _ in 0..32 {
            let Some(line) = command(&mut wire) else {
                return observed;
            };
            let (tag, command) = line.trim_end().split_once(' ').expect("tagged command");
            let mut words = command.split_ascii_whitespace();
            let verb = words.next().expect("command verb").to_ascii_uppercase();
            let reply = match verb.as_str() {
                "CAPABILITY" => {
                    let notice = if observed.selected && !observed.sent_capability_notice {
                        self.capability_epoch.map_or_else(String::new, |epoch| {
                            self.uid_next = Some(104);
                            format!("* OK [UIDVALIDITY {epoch}] metadata\r\n")
                        })
                    } else {
                        String::new()
                    };
                    send(
                        &mut wire,
                        &format!("{notice}* CAPABILITY {capabilities}\r\n{tag} OK capability\r\n"),
                    );
                    observed.sent_capability_notice |= !notice.is_empty();
                    continue;
                }
                "LOGIN" => {
                    assert!(!observed.authenticated, "repeated LOGIN");
                    assert!(
                        words
                            .map(|word| word.trim_matches('"'))
                            .eq([username.as_str(), password.as_str()]),
                        "fixture credentials differ"
                    );
                    observed.authenticated = true;
                    format!("{tag} OK{capability_hint} authenticated\r\n")
                }
                "EXAMINE" => {
                    assert!(observed.authenticated);
                    assert!(
                        words.next().is_some_and(|name| name
                            .trim_matches('"')
                            .eq_ignore_ascii_case("INBOX"))
                    );
                    assert!(words.next().is_none());
                    observed.capability_reconfirmed |= observed.sent_capability_notice
                        && self.epoch == Some(EPOCH)
                        && self.uid_next == Some(104);
                    observed.selected = true;
                    observed.examined_after_idle |= observed.idled;
                    observed.checked_after_idle |= observed.idled;
                    observed.checked_after_search |= !observed.searches.is_empty();
                    let untagged_mode = if self.selection_code.is_empty() {
                        "* OK [READ-ONLY] mailbox mode\r\n"
                    } else {
                        ""
                    };
                    format!(
                        "* 5 EXISTS\r\n* 0 RECENT\r\n{}{untagged_mode}{tag} OK {} examined\r\n",
                        self.metadata(),
                        self.selection_code
                    )
                }
                "NOOP" => {
                    observed.checked_after_idle |= observed.idled;
                    observed.checked_after_search |= !observed.searches.is_empty();
                    format!("{}{tag} OK polled\r\n", self.metadata())
                }
                "UID" => {
                    assert!(observed.selected);
                    let search = words.next().expect("UID subcommand").to_ascii_uppercase();
                    assert_eq!(search, "SEARCH", "watch may only search UIDs");
                    let bounds = self.search_bounds(words, &observed.searches);
                    observed.searches.push(bounds);
                    let hits = self
                        .search_uids
                        .iter()
                        .copied()
                        .filter(|uid| (bounds.0..=bounds.1).contains(uid))
                        .chain(self.extra_uid)
                        .map(|uid| format!(" {uid}"))
                        .collect::<String>();
                    if self.drop_search {
                        send(&mut wire, &format!("* SEARCH{hits}\r\n"));
                        return observed;
                    }
                    if let Some((epoch, uid_next)) = self.after_search.take() {
                        self.reconfirm(epoch, uid_next);
                    }
                    format!("* SEARCH{hits}\r\n{tag} OK search completed\r\n")
                }
                "IDLE" => {
                    assert!(observed.selected && !observed.idled);
                    observed.idled = true;
                    match self.idle {
                        IdleReply::NotAdvertised => panic!("IDLE must be advertised"),
                        IdleReply::Rejected => format!("{tag} BAD IDLE unavailable\r\n"),
                        IdleReply::Arrival(_) | IdleReply::Quiet | IdleReply::Notified { .. } => {
                            let notice = match self.idle {
                                IdleReply::Arrival(uid_next) => {
                                    self.uid_next = Some(uid_next);
                                    "* 6 EXISTS\r\n"
                                }
                                IdleReply::Notified { notice, .. } => notice,
                                IdleReply::Quiet => "",
                                IdleReply::NotAdvertised | IdleReply::Rejected => {
                                    unreachable!("accepted IDLE")
                                }
                            };
                            let quiet = matches!(self.idle, IdleReply::Quiet);
                            if quiet {
                                wire.get_ref()
                                    .sock
                                    .set_read_timeout(Some(Duration::from_secs(20)))
                                    .expect(
                                        "allow queued CI time beyond the client's quiet deadline",
                                    );
                            }
                            let began = Instant::now();
                            send(&mut wire, &format!("+ idling\r\n{notice}"));
                            observed.sent_idle_notice = !notice.is_empty();
                            let Some(done) = self::command(&mut wire) else {
                                return observed;
                            };
                            assert!(done.trim_end().eq_ignore_ascii_case("DONE"));
                            observed.ended_idle = true;
                            observed.idle_wait = Some(began.elapsed());
                            if quiet {
                                wire.get_ref()
                                    .sock
                                    .set_read_timeout(Some(LIMIT))
                                    .expect("restore ordinary command timeout");
                            }
                            match self.idle {
                                IdleReply::Arrival(_) => {
                                    format!("{}{tag} OK idle completed\r\n", self.metadata())
                                }
                                IdleReply::Notified {
                                    confirmed: (epoch, uid_next),
                                    ..
                                } => {
                                    self.reconfirm(epoch, uid_next);
                                    format!("{tag} OK idle completed\r\n")
                                }
                                IdleReply::Quiet => format!("{tag} OK idle completed\r\n"),
                                IdleReply::NotAdvertised | IdleReply::Rejected => {
                                    unreachable!("completed IDLE")
                                }
                            }
                        }
                    }
                }
                "LOGOUT" => {
                    let _ = wire
                        .get_mut()
                        .write_all(format!("* BYE closing\r\n{tag} OK logged out\r\n").as_bytes());
                    return observed;
                }
                _ => panic!("arrival watch used a non-metadata command"),
            };
            send(&mut wire, &reply);
            if verb == "IDLE" && observed.ended_idle {
                observed.sent_idle_completion = true;
            }
        }
        panic!("watch exceeded the fixture command limit");
    }

    fn reconfirm(&mut self, epoch: u32, uid_next: u32) {
        self.epoch = Some(epoch);
        self.uid_next = Some(uid_next);
    }

    fn metadata(self) -> String {
        [("UIDVALIDITY", self.epoch), ("UIDNEXT", self.uid_next)]
            .into_iter()
            .filter_map(|(name, value)| {
                value.map(|value| format!("* OK [{name} {value}] metadata\r\n"))
            })
            .collect()
    }

    fn search_bounds<'word>(
        self,
        words: impl Iterator<Item = &'word str>,
        previous: &[(u32, u32)],
    ) -> (u32, u32) {
        let mut numeric_set = None;
        let mut words = words.map(str::to_ascii_uppercase);
        while let Some(word) = words.next() {
            match word.as_str() {
                "ALL" => (),
                "CHARSET" => assert_eq!(words.next().as_deref(), Some("US-ASCII")),
                "UID" if numeric_set.is_none() => numeric_set = words.next(),
                _ => panic!("arrival search used a non-UID criterion"),
            }
        }
        let allowed_start = self
            .first_search_uid
            .expect("mailbox history must not be searched");
        let numeric_set = numeric_set.expect("bounded UID criterion");
        let (first, last) = numeric_set
            .split_once(':')
            .unwrap_or((&numeric_set, &numeric_set));
        let first: u32 = first.parse().expect("explicit lower UID bound");
        let last: u32 = last.parse().expect("explicit upper UID bound");
        let expected_first = previous.last().map_or(allowed_start, |bounds| bounds.1 + 1);
        assert_eq!(first, expected_first);
        assert!(last >= first);
        assert!(last < self.uid_next.expect("known UIDNEXT"));
        assert!(
            last - allowed_start < 256,
            "window exceeds 256 numeric UIDs"
        );
        (first, last)
    }
}

fn accept(listener: TcpListener) -> TcpStream {
    listener.set_nonblocking(true).expect("bounded accept");
    let deadline = Instant::now() + LIMIT;
    loop {
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nonblocking(false).expect("blocking socket");
                socket
                    .set_read_timeout(Some(LIMIT))
                    .expect("fixture read timeout");
                socket
                    .set_write_timeout(Some(LIMIT))
                    .expect("fixture write timeout");
                return socket;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "no connection to fixture");
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("accept fixture connection: {}", error.kind()),
        }
    }
}

fn command(wire: &mut Wire) -> Option<String> {
    let mut line = String::new();
    match wire.take(2049).read_line(&mut line) {
        Ok(0) => None,
        Ok(_) => {
            assert!(line.len() <= 2048 && line.ends_with("\r\n"));
            Some(line)
        }
        // A client can close with a TCP reset while refusing a reply.
        Err(error)
            if line.is_empty()
                && matches!(
                    error.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                ) =>
        {
            None
        }
        Err(error) => panic!("read fixture command: {}", error.kind()),
    }
}

fn send(wire: &mut Wire, response: &str) {
    wire.get_mut()
        .write_all(response.as_bytes())
        .expect("send fixture response");
    wire.get_mut().flush().expect("flush fixture response");
}
