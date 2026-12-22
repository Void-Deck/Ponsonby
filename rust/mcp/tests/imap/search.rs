// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::atomic::{AtomicBool, Ordering};

use ponsonby_mcp::imap::{SearchPage, SearchRequest};
use ponsonby_mcp::inbox_grants::SearchField;

use super::{
    Arc, EPOCH, ImapAccount, InboxGrants, InboxRow, InboxUnavailable, Ipv4Addr, ListField,
    MESSAGES, Mailbox, Observed, Scenario, TcpListener, assert_rows, fixture_material, io, key,
    serve, thread, tls, unavailable,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WithdrawalMilestone {
    PositionUid,
    PreviewMimeHeaders,
}

impl WithdrawalMilestone {
    pub(super) fn reached(self, reply: &str, observed: &Observed) -> bool {
        match self {
            Self::PositionUid => !observed.initial_inventory_uids.is_empty(),
            Self::PreviewMimeHeaders => {
                reply.contains("\r\nContent-Type: text/plain; charset=UTF-8\r\n")
            }
        }
    }
}

pub(super) struct SearchObservation<'a> {
    pub(super) current: Option<&'a AtomicBool>,
}

impl SearchObservation<'_> {
    pub(super) fn withdraw(&self) {
        self.current
            .expect("fixture withdrawal signal")
            .store(false, Ordering::Release);
    }

    pub(super) fn after_recheck(&self) {
        if let Some(current) = self.current {
            current.store(false, Ordering::Release);
        }
    }
}

fn grants(listing: u64, search: Option<u64>, body: bool) -> InboxGrants {
    InboxGrants::decode(body, Some(listing), search, None).expect("valid search grant fixture")
}

fn subject(query: &str) -> SearchRequest<'_> {
    SearchRequest {
        field: SearchField::Subject,
        query,
        since: None,
        before_date: None,
        limit: 25,
        before: None,
    }
}

fn exercise_search(
    messages: &[u32],
    fields: &[ListField],
    permissions: &InboxGrants,
    request: SearchRequest<'_>,
    scenario: Scenario,
    current: Option<&AtomicBool>,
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
        messages,
        fields,
        scenario,
        search: Some(SearchObservation { current }),
        body_search: None,
    };
    thread::scope(|scope| {
        let peer = scope.spawn(|| serve(listener, Arc::clone(config), username, password, mailbox));
        let result = account.search_page(request, permissions, || {
            current.is_none_or(|value| value.load(Ordering::Acquire))
        });
        (result, peer.join().expect("scripted search peer"))
    })
}

fn accessed_uids(observed: &Observed, field: &str) -> Vec<u32> {
    let mut uids: Vec<_> = observed
        .accesses
        .iter()
        .filter(|(_, item)| item.contains(field))
        .map(|(uid, _)| *uid)
        .collect();
    uids.sort_unstable();
    uids.dedup();
    uids
}

#[test]
fn invalid_requests_and_withdrawn_grants_never_dial_imaps() {
    let (_, roots, username, password) = fixture_material();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback IMAPS");
    listener.set_nonblocking(true).expect("detect any dial");
    let account = ImapAccount {
        address: listener.local_addr().expect("fixture listener address"),
        server_name: tls::SERVER_NAME,
        roots,
        username,
        password,
    };
    let searchable = grants(5, Some(2), false);
    for query in ["", " harbor", "harbor\u{a0}", "\u{feff}harbor"] {
        unavailable(account.search_page(subject(query), &searchable, || true));
    }
    let oversized = "😀".repeat(128) + "x";
    unavailable(account.search_page(subject(&oversized), &searchable, || true));
    for limit in [0, 26, usize::MAX] {
        unavailable(account.search_page(
            SearchRequest {
                limit,
                ..subject("harbor")
            },
            &searchable,
            || true,
        ));
    }
    for permissions in [
        grants(1, None, false),
        grants(5, None, false),
        grants(7, Some(1), false),
    ] {
        unavailable(account.search_page(subject("harbor"), &permissions, || true));
    }
    for permissions in [&searchable, &grants(13, Some(2), false)] {
        unavailable(account.search_page(
            SearchRequest {
                since: Some("2026-07-03"),
                ..subject("harbor")
            },
            permissions,
            || true,
        ));
    }
    let dated = grants(13, Some(18), false);
    for (since, before_date) in [
        (Some("2026-02-29"), None),
        (None, Some("2026-7-03")),
        (Some("0000-01-01"), None),
        (Some("2026-07-03"), Some("2026-07-03")),
        (Some("2026-07-04"), Some("2026-07-03")),
    ] {
        unavailable(account.search_page(
            SearchRequest {
                since,
                before_date,
                ..subject("harbor")
            },
            &dated,
            || true,
        ));
    }
    unavailable(account.search_page(
        SearchRequest {
            field: SearchField::ReceivedAt,
            ..subject("2026-07")
        },
        &dated,
        || true,
    ));
    unavailable(account.search_page(subject("harbor"), &searchable, || false));
    assert_eq!(
        listener
            .accept()
            .expect_err("a denied search connected")
            .kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn matches_case_folded_rendered_from_and_projects_only_granted_fields() {
    let permissions = grants(19, Some(1), false);
    let fields = &[ListField::From, ListField::Read];
    let (page, observed) = exercise_search(
        &[58],
        fields,
        &permissions,
        SearchRequest {
            field: SearchField::From,
            ..subject("CAFÉ sEnDeR <")
        },
        Scenario::Stable,
        None,
    );
    let page = page.expect("rendered sender matches");
    assert_eq!(page.uid_validity, EPOCH);
    assert_rows(
        &page.messages,
        [InboxRow {
            uid: 58,
            from: Some("Café Sender <sender@fixture.invalid>".into()),
            read: Some(true),
            ..InboxRow::default()
        }],
        "granted matched row",
    );
    assert_eq!(page.next_before_uid, None);
    assert!(!page.incomplete);
    assert!(
        observed.selections >= 2,
        "selected identity was not rechecked"
    );
}

#[test]
fn subject_search_is_literal_and_applies_the_utf16_and_visibility_bounds() {
    let permissions = grants(5, Some(2), false);
    let maximum = "😀".repeat(128);
    for (uid, query, scenario) in [
        (74, "fictional subject 7.", Scenario::Stable),
        (74, maximum.as_str(), Scenario::Stable),
        (502, "synthetic folded subject", Scenario::OversizedSubjects),
    ] {
        let (page, observed) = exercise_search(
            &[uid],
            &[ListField::Subject],
            &permissions,
            subject(query),
            scenario,
            None,
        );
        let page = page.expect("search completed with no matches");
        assert!(page.messages.is_empty());
        assert_eq!(page.next_before_uid, None);
        assert!(!page.incomplete);
        assert_eq!(accessed_uids(&observed, "SUBJECT"), [uid]);
    }
}

#[test]
fn filters_utc_dates_before_searching_and_projects_other_fields_only_for_matches() {
    let uids = &[1, 58, 74, 91, 105];
    let (page, observed) = exercise_search(
        uids,
        &[ListField::From, ListField::Subject, ListField::ReceivedAt],
        &grants(15, Some(18), false),
        SearchRequest {
            since: Some("2026-07-03"),
            before_date: Some("2026-07-04"),
            ..subject("subject 5")
        },
        Scenario::SearchDates,
        None,
    );
    let page = page.expect("dated search completed");
    assert_rows(
        &page.messages,
        [InboxRow {
            uid: 58,
            from: Some("Café Sender <sender@fixture.invalid>".into()),
            subject: Some("Fictional subject 58".into()),
            received_at: Some("2026-07-03T12:34:56.000Z".into()),
            ..InboxRow::default()
        }],
        "only the matching row is projected",
    );
    assert_eq!(accessed_uids(&observed, "INTERNALDATE"), *uids);
    assert_eq!(accessed_uids(&observed, "SUBJECT"), [1, 58, 91]);
    assert_eq!(accessed_uids(&observed, "FROM"), [58]);
    assert_eq!(page.next_before_uid, None);
    assert!(!page.incomplete);

    let (page, _) = exercise_search(
        uids,
        &[ListField::ReceivedAt],
        &grants(9, Some(16), false),
        SearchRequest {
            field: SearchField::ReceivedAt,
            ..subject("2026-07-03")
        },
        Scenario::SearchDates,
        None,
    );
    let page = page.expect("exact UTC day query");
    let uids: Vec<_> = page.messages.iter().map(|row| row.uid).collect();
    assert_eq!(uids, [91, 58, 1]);
    let first = page.messages.first().expect("the inclusive UTC boundary");
    assert_eq!(
        first.received_at.as_deref(),
        Some("2026-07-03T00:00:00.000Z")
    );
}

#[test]
fn preview_search_matches_only_the_bounded_visible_plain_text() {
    let permissions = grants(33, Some(4), false);
    let fields = &[ListField::Preview];
    for (scenario, query, should_read_body) in [
        (Scenario::LongPreview, "preview tail", true),
        (Scenario::Attachment, "harbor", false),
    ] {
        let (page, observed) = exercise_search(
            &[74],
            fields,
            &permissions,
            SearchRequest {
                field: SearchField::Preview,
                ..subject(query)
            },
            scenario,
            None,
        );
        let page = page.expect("withheld preview text cannot match");
        assert!(page.messages.is_empty());
        assert_eq!(page.next_before_uid, None);
        assert!(!page.incomplete);
        assert!(
            observed.fetched,
            "the peer served the candidate's MIME metadata"
        );
        assert_eq!(observed.preview_requested, should_read_body);
    }

    let (page, _) = exercise_search(
        &[74],
        fields,
        &permissions,
        SearchRequest {
            field: SearchField::Preview,
            ..subject("ÉÉ")
        },
        Scenario::LongPreview,
        None,
    );
    let page = page.expect("visible Unicode preview matched");
    assert_rows(
        &page.messages,
        [InboxRow {
            uid: 74,
            preview: Some("é".repeat(160)),
            ..InboxRow::default()
        }],
        "search returns the entire released preview",
    );
}

#[test]
fn scans_at_most_fifty_actual_messages_and_continues_after_an_empty_page() {
    let recent: Vec<u32> = (1000..=1147).step_by(3).collect();
    let messages: Vec<u32> = [1, 58].into_iter().chain(recent.iter().copied()).collect();
    let permissions = grants(5, Some(2), false);
    let fields = &[ListField::Subject];
    let (page, observed) = exercise_search(
        &messages,
        fields,
        &permissions,
        subject("SUBJECT 58"),
        Scenario::Stable,
        None,
    );
    let page = page.expect("the first window is empty");
    assert!(page.messages.is_empty());
    assert_eq!(page.next_before_uid, Some(1000));
    assert!(page.incomplete);
    assert_eq!(accessed_uids(&observed, "SUBJECT"), recent);

    // The saved UID can disappear and a new message can arrive between calls.
    let after_changes: Vec<_> = messages
        .into_iter()
        .filter(|uid| *uid != 1000)
        .chain([1199])
        .collect();
    let (page, observed) = exercise_search(
        &after_changes,
        fields,
        &permissions,
        SearchRequest {
            before: page.next_before_uid.map(|uid| key(EPOCH, uid)),
            ..subject("SUBJECT 58")
        },
        Scenario::Stable,
        None,
    );
    let page = page.expect("continues below a now-absent UID");
    assert_rows(
        &page.messages,
        [InboxRow {
            uid: 58,
            subject: Some("Fictional subject 58".into()),
            ..InboxRow::default()
        }],
        "only the older match",
    );
    assert_eq!(page.next_before_uid, None);
    assert!(!page.incomplete);
    assert_eq!(accessed_uids(&observed, "SUBJECT"), [1, 58]);
}

#[test]
fn full_page_leaves_the_next_candidate_unsearched() {
    let permissions = grants(5, Some(2), false);
    let (page, observed) = exercise_search(
        &MESSAGES,
        &[ListField::Subject],
        &permissions,
        SearchRequest {
            limit: 1,
            ..subject("fictional subject")
        },
        Scenario::Stable,
        None,
    );
    let page = page.expect("full page");
    assert_rows(
        &page.messages,
        [InboxRow {
            uid: 74,
            subject: Some("Fictional subject 74".into()),
            ..InboxRow::default()
        }],
        "newest match",
    );
    assert_eq!(page.next_before_uid, Some(74));
    assert!(!page.incomplete);
    assert_eq!(accessed_uids(&observed, "SUBJECT"), [74]);
}

#[test]
fn stale_cursor_identity_and_inflight_changes_withhold_the_page() {
    let permissions = grants(5, Some(2), false);
    let fields = &[ListField::Subject];
    let (page, observed) = exercise_search(
        &MESSAGES,
        fields,
        &permissions,
        SearchRequest {
            before: Some(key(EPOCH + 1, 91)),
            ..subject("fictional")
        },
        Scenario::Stable,
        None,
    );
    unavailable(page);
    assert!(observed.selected);
    assert!(observed.accesses.is_empty());

    for scenario in [
        Scenario::ChangedAfterFetch,
        Scenario::ExpungedDuringRead,
        Scenario::TaggedFailure,
    ] {
        let (page, observed) = exercise_search(
            &[74],
            fields,
            &permissions,
            subject("fictional"),
            scenario,
            None,
        );
        assert!(
            observed.fetched,
            "the peer served a candidate before {scenario:?}"
        );
        if scenario == Scenario::ExpungedDuringRead {
            assert!(observed.expunged, "the peer sent a sequence shift");
        }
        unavailable(page);
    }

    let current = AtomicBool::new(true);
    let (page, observed) = exercise_search(
        &[74],
        fields,
        &permissions,
        subject("fictional"),
        Scenario::Stable,
        Some(&current),
    );
    assert!(observed.fetched && observed.selections >= 2);
    assert!(!current.load(Ordering::Acquire));
    unavailable(page);
}

fn revoked_at(observed: &Observed, current: &AtomicBool, milestone: WithdrawalMilestone) {
    assert_eq!(observed.withdrawal_milestone, Some(milestone));
    assert!(!current.load(Ordering::Acquire));
    assert_eq!(
        observed.command_after_withdrawal, None,
        "the client started an IMAP command after withdrawal",
    );
}

#[test]
fn withdrawal_during_cursor_positioning_stops_before_another_mailbox_command() {
    let messages = [1, 58, 74, 91, 105, 160, 302];
    let fields = &[ListField::Subject];
    let permissions = grants(5, Some(2), false);
    let request = || SearchRequest {
        before: Some(key(EPOCH, 70)),
        ..subject("subject 58")
    };

    let (page, observed) = exercise_search(
        &messages,
        fields,
        &permissions,
        request(),
        Scenario::Stable,
        None,
    );
    assert!(!observed.initial_inventory_uids.is_empty());
    let page = page.expect("the missing cursor UID still positions before older mail");
    assert_rows(
        &page.messages,
        [InboxRow {
            uid: 58,
            subject: Some("Fictional subject 58".into()),
            ..InboxRow::default()
        }],
        "successful cursor positioning",
    );

    let current = AtomicBool::new(true);
    let milestone = WithdrawalMilestone::PositionUid;
    let (page, observed) = exercise_search(
        &messages,
        fields,
        &permissions,
        request(),
        Scenario::WithdrawSearchAt(milestone),
        Some(&current),
    );
    unavailable(page);
    revoked_at(&observed, &current, milestone);
    assert!(!observed.initial_inventory_uids.is_empty());
    assert!(
        observed.accesses.is_empty(),
        "positioning did not authorize a subject fetch"
    );
}

#[test]
fn withdrawal_after_preview_mime_headers_prevents_payload_for_matching_and_projection() {
    let fields = &[ListField::Subject, ListField::Preview];
    let permissions = grants(1 | 4 | 32, Some(2 | 4), false);
    for (field, query) in [
        (SearchField::Preview, "Harbor"),
        (SearchField::Subject, "subject 74"),
    ] {
        let request = || SearchRequest {
            field,
            ..subject(query)
        };
        let (page, observed) = exercise_search(
            &[74],
            fields,
            &permissions,
            request(),
            Scenario::Stable,
            None,
        );
        assert!(
            observed.preview_requested,
            "the positive control read preview text"
        );
        let page = page.expect("matching message with granted preview");
        assert_rows(
            &page.messages,
            [InboxRow {
                uid: 74,
                subject: Some("Fictional subject 74".into()),
                preview: Some("Harbor café.\r\nNext line.".into()),
                ..InboxRow::default()
            }],
            "project the preview for either matching field",
        );

        let current = AtomicBool::new(true);
        let milestone = WithdrawalMilestone::PreviewMimeHeaders;
        let (page, observed) = exercise_search(
            &[74],
            fields,
            &permissions,
            request(),
            Scenario::WithdrawSearchAt(milestone),
            Some(&current),
        );
        unavailable(page);
        revoked_at(&observed, &current, milestone);
        assert_eq!(accessed_uids(&observed, "CONTENT-TYPE"), [74]);
        assert!(
            !observed.preview_requested,
            "mailbox read preview payload after withdrawal"
        );
        if field == SearchField::Subject {
            assert_eq!(
                accessed_uids(&observed, "SUBJECT"),
                [74],
                "projection begins after a subject match"
            );
        }
    }
}
