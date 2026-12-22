// SPDX-License-Identifier: AGPL-3.0-only

use std::fmt::Write;
use std::sync::atomic::{AtomicBool, Ordering};

use ponsonby_mcp::imap::{SearchPage, SearchRequest};
use ponsonby_mcp::inbox_grants::SearchField;

use super::{
    Arc, Duration, EPOCH, ImapAccount, InboxGrants, InboxRow, InboxUnavailable, Ipv4Addr,
    ListField, Mailbox, Observed, Scenario, TcpListener, assert_rows, fixture_material, io, key,
    literal, peek, search::SearchObservation, serve, thread, tls, unavailable,
};

const MARKER: &str = "CAFÉ [LiTeRaL]";
const HTML: &str = concat!(
    "<p>Caf=C3=A9 &amp; tea.</p>=\r\n",
    "<style>.silenced {display:none}</style>=\r\n",
    "<span class=3D\"silenced\">hidden class marker</span>=\r\n",
    "<span aria-hidden=3D\"true\">hidden Aria marker</span>=\r\n",
    "<img src=3D\"https://tracker.invalid/image\" alt=3D\"image label marker\">"
);

#[derive(Clone, Copy, Default)]
enum BodyFixture {
    #[default]
    Plain,
    ArchiveText,
    Html,
    Alternative,
    Undecodable,
    Attachment,
    NoMatch,
    WrongSection,
}

impl BodyFixture {
    fn mime_headers(self) -> &'static str {
        match self {
            Self::Html => concat!(
                "Content-Type: text/html; charset=UTF-8\r\n",
                "Content-Transfer-Encoding: quoted-printable\r\n\r\n"
            ),
            Self::Alternative => "Content-Type: multipart/alternative; boundary=alt\r\n\r\n",
            Self::Undecodable => concat!(
                "Content-Type: text/plain; charset=UTF-8\r\n",
                "Content-Transfer-Encoding: quoted-printable\r\n\r\n"
            ),
            Self::Attachment => concat!(
                "Content-Type: text/plain; charset=UTF-8\r\n",
                "Content-Disposition: attachment; filename=decoy.txt\r\n\r\n"
            ),
            _ => {
                "Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"
            }
        }
    }

    fn text(self) -> String {
        match self {
            Self::Html => HTML.into(),
            Self::Alternative => "Preferred plain alternative.".into(),
            // This candidate contains the ASCII search term before the invalid UTF-8 byte.
            Self::Undecodable => "candidate phrase=FF".into(),
            Self::NoMatch => "The search term is absent.".into(),
            Self::Plain | Self::WrongSection | Self::ArchiveText => {
                let line = format!("{}\r\n", "x".repeat(90));
                let tail = if matches!(self, Self::ArchiveText) {
                    "Late harbor [beacon] marker."
                } else {
                    "Late café [literal] marker."
                };
                format!("{}{tail}", line.repeat(46))
            }
            Self::Attachment => panic!("the peer must not serve the attachment payload"),
        }
    }

    fn structure(self) -> String {
        if matches!(self, Self::Alternative) {
            return format!(
                concat!(
                    "((\"TEXT\" \"HTML\" (\"CHARSET\" \"UTF-8\") NIL NIL \"8BIT\" {} 1 NIL NIL NIL NIL)",
                    "(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"8BIT\" {} 1 NIL NIL NIL NIL)",
                    " \"ALTERNATIVE\" (\"BOUNDARY\" \"alt\") NIL NIL NIL)"
                ),
                "<p>Skipped HTML alternative.</p>".len(),
                self.text().len()
            );
        }
        let (subtype, encoding) = match self {
            Self::Html => ("HTML", "QUOTED-PRINTABLE"),
            Self::Undecodable => ("PLAIN", "QUOTED-PRINTABLE"),
            _ => ("PLAIN", "8BIT"),
        };
        let (bytes, lines, disposition) = if matches!(self, Self::Attachment) {
            (16, 1, "(\"ATTACHMENT\" (\"FILENAME\" \"decoy.txt\"))")
        } else {
            let text = self.text();
            (text.len(), text.lines().count(), "NIL")
        };
        format!(
            "(\"TEXT\" \"{subtype}\" (\"CHARSET\" \"UTF-8\") NIL NIL \"{encoding}\" {bytes} {lines} NIL {disposition} NIL NIL)"
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BodyFetch {
    RootHeaders,
    Structure,
    Mime,
    Payload,
}

impl BodyFetch {
    pub(super) fn from_item(item: &str) -> Option<Self> {
        if matches!(item, "BODYSTRUCTURE" | "BODY") {
            return Some(Self::Structure);
        }
        if !item.starts_with("BODY.PEEK[") {
            return None;
        }
        let (section, _) = peek(item);
        if section.ends_with(".MIME") {
            return Some(Self::Mime);
        }
        if !section.starts_with("HEADER.FIELDS (") {
            return Some(Self::Payload);
        }
        let headers = section
            .strip_prefix("HEADER.FIELDS (")
            .and_then(|value| value.strip_suffix(')'))
            .expect("a bounded header selection");
        headers
            .split_ascii_whitespace()
            .all(|name| {
                matches!(
                    name,
                    "CONTENT-TYPE" | "CONTENT-DISPOSITION" | "CONTENT-TRANSFER-ENCODING"
                )
            })
            .then_some(Self::RootHeaders)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FetchPosition {
    Before,
    After,
}

enum FetchAnchor {
    InventoryRow(u32, FetchPosition),
    BodyPayload(u32),
}

enum InterleavedData {
    Flags(Option<u32>),
    UidOnly(u32),
}

struct InterleavedFetch {
    anchor: FetchAnchor,
    sequence: u32,
    data: InterleavedData,
}

#[derive(Default)]
pub(super) struct BodyPeer<'a> {
    samples: &'a [(u32, BodyFixture)],
    after_fetch: Option<(u32, BodyFetch, &'a AtomicBool)>,
    interleaved: Option<InterleavedFetch>,
}

impl BodyPeer<'_> {
    pub(super) fn append_interleaved_fetch(
        &self,
        uid: u32,
        requested: &[&str],
        position: FetchPosition,
        observed: &mut Observed,
        reply: &mut String,
    ) {
        let Some(interleaved) = &self.interleaved else {
            return;
        };
        let is_anchor = match interleaved.anchor {
            FetchAnchor::InventoryRow(row_uid, row_position) => {
                uid == row_uid && position == row_position && requested == ["UID"]
            }
            FetchAnchor::BodyPayload(row_uid) => {
                uid == row_uid
                    && position == FetchPosition::After
                    && requested
                        .iter()
                        .any(|item| BodyFetch::from_item(item) == Some(BodyFetch::Payload))
            }
        };
        if !is_anchor || observed.interleaved_fetch_sent {
            return;
        }
        let sequence = interleaved.sequence;
        match interleaved.data {
            InterleavedData::Flags(uid) => {
                write!(reply, "* {sequence} FETCH (FLAGS (\\Seen)").expect("write to String");
                if let Some(uid) = uid {
                    write!(reply, " UID {uid}").expect("write to String");
                }
                reply.push_str(")\r\n");
            }
            InterleavedData::UidOnly(uid) => {
                write!(reply, "* {sequence} FETCH (UID {uid})\r\n").expect("write to String");
            }
        }
        observed.interleaved_fetch_sent = true;
    }

    pub(super) fn fetch(&self, item: &str, uid: u32, observed: &mut Observed) -> Option<String> {
        let fetch = BodyFetch::from_item(item)?;
        let fixture = self
            .samples
            .iter()
            .find(|(id, _)| *id == uid)
            .map(|(_, fixture)| *fixture)
            .unwrap_or_default();
        let value = if fetch == BodyFetch::Structure {
            format!("{item} {}", fixture.structure())
        } else {
            let (section, count) = peek(item);
            let maximum = if fetch == BodyFetch::Payload {
                65_537
            } else {
                8_193
            };
            assert!(count.is_some_and(|count| (1..=maximum).contains(&count)));
            match fetch {
                BodyFetch::RootHeaders => literal(section, count, fixture.mime_headers(), 0),
                BodyFetch::Mime => {
                    assert!(matches!(fixture, BodyFixture::Alternative));
                    assert_eq!(
                        section, "2.MIME",
                        "authenticate the selected plain MIME leaf"
                    );
                    literal(section, count, BodyFixture::Plain.mime_headers(), 0)
                }
                BodyFetch::Payload => {
                    let expected = if matches!(fixture, BodyFixture::Alternative) {
                        "2"
                    } else {
                        "TEXT"
                    };
                    assert_eq!(
                        section, expected,
                        "only the selected readable body may be retrieved"
                    );
                    let returned = if matches!(fixture, BodyFixture::WrongSection) {
                        "1"
                    } else {
                        section
                    };
                    literal(returned, count, &fixture.text(), 0)
                }
                BodyFetch::Structure => unreachable!(),
            }
        };
        observed.body_fetches.push((uid, fetch));
        if let Some((event_uid, event_fetch, signal)) = self.after_fetch
            && (uid, fetch) == (event_uid, event_fetch)
        {
            signal.store(true, Ordering::Release);
        }
        Some(value)
    }
}

fn request(query: &str) -> SearchRequest<'_> {
    SearchRequest {
        field: SearchField::Body,
        query,
        since: None,
        before_date: None,
        limit: 25,
        before: None,
    }
}

fn body_grants(listing: u64, search: u64) -> InboxGrants {
    InboxGrants::decode(true, Some(listing), Some(search), None).expect("valid body-search grant")
}

#[derive(Default)]
struct SearchFixture<'a> {
    body: BodyPeer<'a>,
    scenario: Scenario,
    fields: &'a [ListField],
    revoked: Option<&'a AtomicBool>,
    revoke_after_recheck: Option<&'a AtomicBool>,
    deadline_reached: Option<&'a AtomicBool>,
}

impl SearchFixture<'_> {
    fn search(
        self,
        uids: &[u32],
        request: SearchRequest<'_>,
        permissions: &InboxGrants,
    ) -> (Result<SearchPage, InboxUnavailable>, Observed) {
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
            messages: uids,
            fields: self.fields,
            scenario: self.scenario,
            search: Some(SearchObservation {
                current: self.revoke_after_recheck,
            }),
            body_search: Some(self.body),
        };
        thread::scope(|scope| {
            let peer =
                scope.spawn(|| serve(listener, Arc::clone(config), username, password, mailbox));
            let current = || {
                !self
                    .revoked
                    .is_some_and(|signal| signal.load(Ordering::Acquire))
                    && self
                        .revoke_after_recheck
                        .is_none_or(|signal| signal.load(Ordering::Acquire))
            };
            let result = match self.deadline_reached {
                Some(signal) => {
                    account.search_page_with_elapsed(request, permissions, current, || {
                        if signal.load(Ordering::Acquire) {
                            Duration::from_secs(6)
                        } else {
                            Duration::ZERO
                        }
                    })
                }
                None => account.search_page(request, permissions, current),
            };
            (result, peer.join().expect("scripted body search peer"))
        })
    }
}

fn fetched_uids(observed: &Observed, wanted: BodyFetch) -> Vec<u32> {
    observed
        .body_fetches
        .iter()
        .filter_map(|&(uid, fetch)| (fetch == wanted).then_some(uid))
        .collect()
}

fn matched_uids(page: &SearchPage) -> Vec<u32> {
    page.messages.iter().map(|row| row.uid).collect()
}

#[test]
fn requires_listing_open_and_search_grants_before_either_entry_point_dials() {
    let (_, roots, username, password) = fixture_material();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback IMAPS");
    listener
        .set_nonblocking(true)
        .expect("detect a forbidden dial");
    let account = ImapAccount {
        address: listener.local_addr().expect("fixture listener address"),
        server_name: tls::SERVER_NAME,
        roots,
        username,
        password,
    };

    for permissions in [
        InboxGrants::decode(true, None, None, None),
        InboxGrants::decode(true, Some(1), None, None),
        InboxGrants::decode(false, Some(33), Some(4), None),
    ] {
        let permissions = permissions.expect("valid independently granted permissions");
        unavailable(account.search_page(request(MARKER), &permissions, || true));
        unavailable(account.search_page_with_elapsed(
            request(MARKER),
            &permissions,
            || true,
            || Duration::ZERO,
        ));
    }
    // The typed grants also prevent callers constructing these inconsistent records.
    assert!(InboxGrants::decode(false, Some(1), Some(8), None).is_err());
    assert!(InboxGrants::decode(true, None, Some(8), None).is_err());
    let permissions = body_grants(1, 8);
    unavailable(account.search_page_with_elapsed(
        request(" leading"),
        &permissions,
        || true,
        || Duration::ZERO,
    ));
    unavailable(account.search_page(request(MARKER), &permissions, || false));
    unavailable(account.search_page_with_elapsed(
        request(MARKER),
        &permissions,
        || false,
        || Duration::ZERO,
    ));
    assert_eq!(
        listener
            .accept()
            .expect_err("body search attempted a denied dial")
            .kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn matches_unicode_and_literal_punctuation_beyond_the_preview_and_projects_only_matches() {
    let search = SearchFixture {
        body: BodyPeer {
            samples: &[(74, BodyFixture::NoMatch)],
            ..BodyPeer::default()
        },
        fields: &[ListField::Subject],
        ..SearchFixture::default()
    };
    let (page, observed) = search.search(&[58, 74], request(MARKER), &body_grants(5, 8));
    let page = page.expect("body query completed");
    assert_eq!(page.uid_validity, EPOCH);
    assert_rows(
        &page.messages,
        [InboxRow {
            uid: 58,
            subject: Some("Fictional subject 58".into()),
            ..InboxRow::default()
        }],
        "body search releases only granted list fields",
    );
    assert_eq!(fetched_uids(&observed, BodyFetch::Payload), [74, 58]);
    let subject_reads: Vec<_> = observed
        .accesses
        .iter()
        .filter_map(|(uid, item)| item.contains("SUBJECT").then_some(*uid))
        .collect();
    assert_eq!(subject_reads, [58]);
    assert!(
        observed.selections >= 2,
        "the selected epoch must be rechecked"
    );
    assert_eq!(page.next_before_uid, None);
    assert!(!page.incomplete);
}

#[test]
fn searches_rendered_html_and_the_preferred_plain_alternative_only() {
    for (fixture, query, expected) in [
        (BodyFixture::Html, "CAFÉ & TeA.", true),
        (BodyFixture::Html, "hidden", false),
        (BodyFixture::Html, "tracker.invalid", false),
        (BodyFixture::Html, "image label marker", false),
        (BodyFixture::Alternative, "preferred plain", true),
        (BodyFixture::Alternative, "skipped HTML", false),
    ] {
        let (page, observed) = SearchFixture {
            body: BodyPeer {
                samples: &[(74, fixture)],
                ..BodyPeer::default()
            },
            ..SearchFixture::default()
        }
        .search(&[74], request(query), &body_grants(1, 8));
        let page = page.expect("supported MIME search");
        if expected {
            assert_rows(
                &page.messages,
                [InboxRow {
                    uid: 74,
                    ..InboxRow::default()
                }],
                "enumeration alone exposes no body-derived list fields",
            );
        } else {
            assert!(page.messages.is_empty());
        }
        assert_eq!(page.next_before_uid, None);
        assert!(!page.incomplete);
        assert_eq!(fetched_uids(&observed, BodyFetch::Payload), [74]);
        if matches!(fixture, BodyFixture::Alternative) {
            for metadata in [BodyFetch::Structure, BodyFetch::Mime] {
                let position = observed
                    .body_fetches
                    .iter()
                    .position(|value| *value == (74, metadata))
                    .expect("verify structure and chosen leaf headers before reading");
                let payload = observed
                    .body_fetches
                    .iter()
                    .position(|value| *value == (74, BodyFetch::Payload))
                    .expect("read the chosen alternative");
                assert!(position < payload);
            }
        }
    }
}

#[test]
fn unsupported_and_undecodable_candidates_cannot_match_and_do_not_discard_other_matches() {
    let (page, observed) = SearchFixture {
        body: BodyPeer {
            samples: &[
                (91, BodyFixture::Attachment),
                (74, BodyFixture::Undecodable),
            ],
            ..BodyPeer::default()
        },
        ..SearchFixture::default()
    }
    .search(&[58, 74, 91], request("marker"), &body_grants(1, 8));
    let page = page.expect("well-framed MIME ineligibility leaves other matches available");
    assert_eq!(matched_uids(&page), [58]);
    assert_eq!(page.next_before_uid, None);
    assert!(page.incomplete);
    assert_eq!(fetched_uids(&observed, BodyFetch::Payload), [74, 58]);

    let (page, _) = SearchFixture {
        body: BodyPeer {
            samples: &[(74, BodyFixture::Undecodable)],
            ..BodyPeer::default()
        },
        ..SearchFixture::default()
    }
    .search(&[74], request("candidate phrase"), &body_grants(1, 8));
    let page = page.expect("well-framed invalid text yields an incomplete page");
    assert!(
        page.messages.is_empty(),
        "a decodable prefix of a refused body cannot match"
    );
    assert!(page.incomplete);
    assert_eq!(page.next_before_uid, None);
}

#[test]
fn dates_filter_before_body_reads_and_capacity_stops_at_the_next_date_eligible_uid() {
    let inbox = [58, 74, 91, 105];
    let permissions = body_grants(9, 24);
    let dated = || SearchRequest {
        since: Some("2026-07-03"),
        before_date: Some("2026-07-04"),
        limit: 1,
        ..request(MARKER)
    };
    let search = || SearchFixture {
        scenario: Scenario::SearchDates,
        fields: &[ListField::ReceivedAt],
        ..SearchFixture::default()
    };
    let (page, observed) = search().search(&inbox, dated(), &permissions);
    let page = page.expect("dated body search");
    assert_eq!(matched_uids(&page), [91]);
    assert_eq!(page.next_before_uid, Some(74));
    assert!(!page.incomplete);
    assert_eq!(fetched_uids(&observed, BodyFetch::RootHeaders), [91]);
    assert_eq!(fetched_uids(&observed, BodyFetch::Payload), [91]);

    let (next, observed) = search().search(
        &inbox,
        SearchRequest {
            before: page.next_before_uid.map(|uid| key(EPOCH, uid)),
            ..dated()
        },
        &permissions,
    );
    let next = next.expect("the continuation starts below the scanned date exclusion");
    assert_eq!(matched_uids(&next), [58]);
    assert_eq!(next.next_before_uid, None);
    assert_eq!(fetched_uids(&observed, BodyFetch::Payload), [58]);
}

#[test]
fn the_body_scan_window_counts_actual_messages_and_can_continue_after_no_matches() {
    let recent: Vec<_> = (1000..=1147).step_by(3).collect();
    let inbox: Vec<_> = [58].into_iter().chain(recent.iter().copied()).collect();
    let samples: Vec<_> = recent
        .iter()
        .map(|uid| (*uid, BodyFixture::NoMatch))
        .collect();
    let permissions = body_grants(1, 8);
    let (page, observed) = SearchFixture {
        body: BodyPeer {
            samples: &samples,
            ..BodyPeer::default()
        },
        ..SearchFixture::default()
    }
    .search(&inbox, request(MARKER), &permissions);
    let page = page.expect("the newest fifty actual messages");
    assert!(page.messages.is_empty());
    assert!(page.incomplete);
    assert_eq!(page.next_before_uid, Some(1000));
    assert_eq!(
        fetched_uids(&observed, BodyFetch::Payload),
        recent.into_iter().rev().collect::<Vec<_>>()
    );
    let (next, _) = SearchFixture::default().search(
        &inbox,
        SearchRequest {
            before: page.next_before_uid.map(|uid| key(EPOCH, uid)),
            ..request(MARKER)
        },
        &permissions,
    );
    let next = next.expect("older body match");
    assert_eq!(matched_uids(&next), [58]);
    assert_eq!(next.next_before_uid, None);
    assert!(!next.incomplete);
}

#[test]
fn a_budget_expiry_mid_candidate_keeps_the_cursor_on_the_previous_consumed_uid() {
    let inbox = [58, 74, 91];
    let signal = AtomicBool::new(false);
    let permissions = body_grants(1, 8);
    let (page, observed) = SearchFixture {
        body: BodyPeer {
            after_fetch: Some((74, BodyFetch::RootHeaders, &signal)),
            ..BodyPeer::default()
        },
        deadline_reached: Some(&signal),
        ..SearchFixture::default()
    }
    .search(&inbox, request(MARKER), &permissions);
    let page = page.expect("soft expiration returns the already verified match");
    assert!(signal.load(Ordering::Acquire));
    assert_eq!(matched_uids(&page), [91]);
    assert_eq!(page.next_before_uid, Some(91));
    assert!(page.incomplete);
    assert_eq!(fetched_uids(&observed, BodyFetch::RootHeaders), [91, 74]);
    assert_eq!(fetched_uids(&observed, BodyFetch::Payload), [91]);

    let (next, _) = SearchFixture::default().search(
        &inbox,
        SearchRequest {
            before: page.next_before_uid.map(|uid| key(EPOCH, uid)),
            ..request(MARKER)
        },
        &permissions,
    );
    let next = next.expect("the unfinished candidate may be retried");
    assert_eq!(matched_uids(&next), [74, 58]);
    assert_eq!(next.next_before_uid, None);
    assert!(!next.incomplete);
}

#[test]
fn an_elapsed_budget_allows_one_candidate_but_counts_excluded_dates_as_progress() {
    let expired = AtomicBool::new(true);
    let (page, observed) = SearchFixture {
        deadline_reached: Some(&expired),
        ..SearchFixture::default()
    }
    .search(&[74, 91], request(MARKER), &body_grants(1, 8));
    let page = page.expect("the first candidate can complete even when opening uses the budget");
    assert_eq!(matched_uids(&page), [91]);
    assert_eq!(page.next_before_uid, Some(91));
    assert!(page.incomplete);
    assert_eq!(fetched_uids(&observed, BodyFetch::Payload), [91]);

    let (page, observed) = SearchFixture {
        scenario: Scenario::SearchDates,
        fields: &[ListField::ReceivedAt],
        deadline_reached: Some(&expired),
        ..SearchFixture::default()
    }
    .search(
        &[91, 105],
        SearchRequest {
            before_date: Some("2026-07-04"),
            ..request(MARKER)
        },
        &body_grants(9, 24),
    );
    let page = page.expect("the excluded date consumes the first candidate");
    assert!(page.messages.is_empty());
    assert_eq!(page.next_before_uid, Some(105));
    assert!(page.incomplete);
    assert!(observed.body_fetches.is_empty());
}

#[test]
fn revocation_before_another_body_fetch_or_after_recheck_discards_the_whole_page() {
    let revoked = AtomicBool::new(false);
    let (page, observed) = SearchFixture {
        body: BodyPeer {
            after_fetch: Some((74, BodyFetch::RootHeaders, &revoked)),
            ..BodyPeer::default()
        },
        revoked: Some(&revoked),
        ..SearchFixture::default()
    }
    .search(&[74, 91], request(MARKER), &body_grants(1, 8));
    unavailable(page);
    assert!(revoked.load(Ordering::Acquire));
    assert_eq!(fetched_uids(&observed, BodyFetch::RootHeaders), [91, 74]);
    assert_eq!(fetched_uids(&observed, BodyFetch::Payload), [91]);

    let current = AtomicBool::new(true);
    let (page, observed) = SearchFixture {
        revoke_after_recheck: Some(&current),
        ..SearchFixture::default()
    }
    .search(&[91], request(MARKER), &body_grants(1, 8));
    unavailable(page);
    assert_eq!(fetched_uids(&observed, BodyFetch::Payload), [91]);
    assert!(observed.selections >= 2 && !current.load(Ordering::Acquire));
}

#[test]
fn conflicting_provider_body_identity_discards_even_a_preceding_valid_match() {
    let (page, observed) = SearchFixture {
        body: BodyPeer {
            samples: &[(74, BodyFixture::WrongSection)],
            ..BodyPeer::default()
        },
        ..SearchFixture::default()
    }
    .search(&[74, 91], request(MARKER), &body_grants(1, 8));
    unavailable(page);
    assert_eq!(fetched_uids(&observed, BodyFetch::Payload), [91, 74]);
}

#[test]
fn unsolicited_flags_with_a_conflicting_uid_invalidate_other_known_candidates() {
    // Scan the middle UID. The unsolicited update can contradict either the
    // yet-unread oldest candidate or the already matched newest candidate.
    for (sequence, conflicting_uid) in [(1, 59), (3, 90)] {
        let (page, observed) = search_with_unsolicited_flags(sequence, Some(conflicting_uid));
        assert!(observed.interleaved_fetch_sent);
        assert!(fetched_uids(&observed, BodyFetch::Payload).starts_with(&[91, 74]));
        unavailable(page);
    }
}

#[test]
fn unsolicited_flags_with_the_known_uid_or_without_a_uid_keep_the_page_valid() {
    for uid in [Some(58), None] {
        let (page, observed) = search_with_unsolicited_flags(1, uid);
        assert!(observed.interleaved_fetch_sent);
        assert_eq!(fetched_uids(&observed, BodyFetch::Payload), [91, 74, 58]);
        let page = page.expect("benign flag updates preserve the selected identity");
        assert_eq!(page.uid_validity, EPOCH);
        assert_eq!(matched_uids(&page), [91, 74, 58]);
        assert_eq!(page.next_before_uid, None);
        assert!(!page.incomplete);
    }
}

fn search_with_unsolicited_flags(
    sequence: u32,
    reported_uid: Option<u32>,
) -> (Result<SearchPage, InboxUnavailable>, Observed) {
    SearchFixture {
        body: BodyPeer {
            interleaved: Some(InterleavedFetch {
                anchor: FetchAnchor::BodyPayload(74),
                sequence,
                data: InterleavedData::Flags(reported_uid),
            }),
            ..BodyPeer::default()
        },
        ..SearchFixture::default()
    }
    .search(&[58, 74, 91], request(MARKER), &body_grants(1, 8))
}

#[test]
fn inventory_rejects_a_conflicting_uid_on_an_unsolicited_sequence_outside_the_window() {
    let newest_uids = (1000..=1144).step_by(3);
    let inbox: Vec<_> = [1, 58].into_iter().chain(newest_uids).collect();
    // The 50-message window starts at sequence 2 (UID 58). Immediately
    // after that row, an update to sequence 1 either repeats UID 58 at an
    // impossible second sequence or correctly reports UID 1.
    for (reported_uid, consistent) in [(58, false), (1, true)] {
        let (page, observed) = SearchFixture {
            body: BodyPeer {
                interleaved: Some(InterleavedFetch {
                    anchor: FetchAnchor::InventoryRow(58, FetchPosition::After),
                    sequence: 1,
                    data: InterleavedData::Flags(Some(reported_uid)),
                }),
                ..BodyPeer::default()
            },
            ..SearchFixture::default()
        }
        .search(
            &inbox,
            SearchRequest {
                limit: 1,
                ..request(MARKER)
            },
            &body_grants(1, 8),
        );
        assert!(observed.interleaved_fetch_sent);
        assert_eq!(observed.initial_inventory_uids, inbox[1..]);
        if consistent {
            let page = page.expect("consistent out-of-window flags preserve inventory");
            assert_eq!(page.uid_validity, EPOCH);
            assert_eq!(matched_uids(&page), [1144]);
            assert_eq!(page.next_before_uid, Some(1144));
            assert!(!page.incomplete);
            assert_eq!(fetched_uids(&observed, BodyFetch::Payload), [1144]);
        } else {
            unavailable(page);
            assert!(observed.body_fetches.is_empty());
        }
    }
}

#[test]
fn inventory_accepts_consistent_in_window_flags_in_both_orders() {
    for position in [FetchPosition::Before, FetchPosition::After] {
        let (page, observed) =
            search_with_in_window_fetch(position, InterleavedData::Flags(Some(74)));
        assert!(observed.interleaved_fetch_sent);
        assert_eq!(observed.initial_inventory_uids, [58, 74, 91]);
        let page = page.unwrap_or_else(|_| panic!("consistent flags {position:?} the UID row"));
        assert_eq!(page.uid_validity, EPOCH);
        assert_eq!(matched_uids(&page), [91, 74, 58]);
        assert_eq!(page.next_before_uid, None);
        assert!(!page.incomplete);
    }
}

#[test]
fn inventory_rejects_conflicting_in_window_flags_and_duplicate_uid_rows() {
    for (position, data) in [
        (FetchPosition::Before, InterleavedData::Flags(Some(75))),
        (FetchPosition::After, InterleavedData::Flags(Some(75))),
        (FetchPosition::After, InterleavedData::UidOnly(74)),
    ] {
        let (page, observed) = search_with_in_window_fetch(position, data);
        assert!(observed.interleaved_fetch_sent);
        assert_eq!(observed.initial_inventory_uids, [58, 74, 91]);
        assert!(observed.body_fetches.is_empty());
        unavailable(page);
    }
}

fn search_with_in_window_fetch(
    position: FetchPosition,
    data: InterleavedData,
) -> (Result<SearchPage, InboxUnavailable>, Observed) {
    SearchFixture {
        body: BodyPeer {
            interleaved: Some(InterleavedFetch {
                anchor: FetchAnchor::InventoryRow(74, position),
                sequence: 2,
                data,
            }),
            ..BodyPeer::default()
        },
        ..SearchFixture::default()
    }
    .search(&[58, 74, 91], request(MARKER), &body_grants(1, 8))
}

#[test]
fn archive_text_search_unites_subject_with_the_full_body_and_skips_attachment_bytes() {
    let mailbox = Mailbox {
        messages: &[21, 58, 74, 91, 106],
        fields: &[ListField::Subject],
        scenario: Scenario::TextUnion,
        search: Some(SearchObservation { current: None }),
        body_search: Some(BodyPeer {
            samples: &[
                (21, BodyFixture::Attachment),
                (58, BodyFixture::ArchiveText),
                (74, BodyFixture::NoMatch),
                (91, BodyFixture::NoMatch),
                (106, BodyFixture::Undecodable),
            ],
            ..BodyPeer::default()
        }),
    };
    let (result, observed) = super::text_search::exercise(
        mailbox,
        super::text_search::query("Harbor [Beacon]"),
        &body_grants(5, 2 | 8),
        || true,
        || Duration::ZERO,
    );
    let page = result.expect("other matches survive an unreadable body");
    assert_eq!(matched_uids(&page), [91, 74, 58]);
    assert!(page.incomplete);
    assert!(page.messages.iter().all(|row| row.preview.is_none()));
    let payloads = fetched_uids(&observed, BodyFetch::Payload);
    assert!(
        payloads.contains(&58),
        "the only body match is beyond the preview"
    );
    assert!(!payloads.contains(&21), "attachment payload fetched");
}
