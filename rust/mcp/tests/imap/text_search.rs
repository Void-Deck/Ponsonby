// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::atomic::{AtomicBool, Ordering};

use ponsonby_mcp::imap::SearchPage;
use ponsonby_mcp::universal_search::{Folder, TextRequest};

use super::{
    Arc, Duration, EPOCH, ImapAccount, InboxGrants, InboxUnavailable, Ipv4Addr, ListField, Mailbox,
    Observed, Scenario, TcpListener, fixture_material, key,
    search::{SearchObservation, WithdrawalMilestone},
    serve_selected, thread, tls, unavailable,
};

const PATH: &str = "Archive/Private Letters";
const MATCH: &str = "hARboR [bEAcOn]";
const MESSAGES: &[u32] = &[21, 58, 74, 91, 106];
const VISIBLE: &[ListField] = &[
    ListField::From,
    ListField::Subject,
    ListField::Read,
    ListField::Preview,
];

fn private_folder(epoch: u32) -> Folder<'static> {
    Folder::Private {
        key: "Letters",
        path: PATH,
        uid_validity: std::num::NonZeroU32::new(epoch).expect("fixture epoch"),
        binding: "fixture-archive-approval",
    }
}

pub(super) fn query(text: &str) -> TextRequest<'_> {
    TextRequest {
        folder: private_folder(EPOCH),
        query: text,
        limit: 25,
        before: None,
    }
}

pub(super) fn exercise(
    mailbox: Mailbox<'_>,
    request: TextRequest<'_>,
    permissions: &InboxGrants,
    current: impl Fn() -> bool,
    elapsed: impl Fn() -> Duration,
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
    thread::scope(|scope| {
        let peer = scope.spawn(|| {
            serve_selected(
                listener,
                Arc::clone(config),
                username,
                password,
                mailbox,
                PATH,
            )
        });
        let result = account.search_text(request, permissions, current, elapsed);
        (result, peer.join().expect("scripted searchable Archive"))
    })
}

fn list_fixture(scenario: Scenario, current: Option<&AtomicBool>) -> Mailbox<'_> {
    Mailbox {
        messages: MESSAGES,
        fields: VISIBLE,
        scenario,
        search: Some(SearchObservation { current }),
        body_search: None,
    }
}

fn grants(search: u64) -> InboxGrants {
    InboxGrants::decode(false, Some(1 | 2 | 4 | 16 | 32), Some(search), None)
        .expect("fixture listing and search grants")
}

fn uids(page: &SearchPage) -> Vec<u32> {
    page.messages.iter().map(|row| row.uid).collect()
}

#[test]
fn archive_search_unites_authorized_literal_fields_without_duplicates_or_flag_changes() {
    let search = grants(1 | 2 | 4);
    let (page, observed) = exercise(
        list_fixture(Scenario::TextUnion, None),
        TextRequest {
            limit: 2,
            ..query(MATCH)
        },
        &search,
        || true,
        || Duration::ZERO,
    );
    let page = page.expect("approved Archive page");
    assert_eq!(page.uid_validity, EPOCH);
    assert_eq!(uids(&page), [106, 91]);
    assert!(!page.incomplete);
    assert_eq!(page.next_before_uid, Some(91));
    assert_eq!(page.messages[0].read, Some(false));
    assert!(
        observed.selections >= 2,
        "did not recheck the Archive epoch"
    );

    let (continued, _) = exercise(
        list_fixture(Scenario::TextUnion, None),
        TextRequest {
            before: Some(key(EPOCH, 91)),
            ..query(MATCH)
        },
        &search,
        || true,
        || Duration::ZERO,
    );
    let continued = continued.expect("same Archive and epoch");
    assert_eq!(uids(&continued), [74, 58]);
    assert_eq!(continued.messages[0].read, Some(false));
    assert_eq!(continued.messages[1].read, Some(true));
    assert!(continued.next_before_uid.is_none());

    for (query_text, granted_fields, expected) in [
        (MATCH, 1, &[91, 58][..]),
        (MATCH, 2, &[91, 74][..]),
        (MATCH, 4, &[106][..]),
        ("Harbor .Beacon]", 1 | 2 | 4, &[][..]),
        ("2026-07-03", 1 | 2 | 4, &[][..]),
    ] {
        let (page, _) = exercise(
            list_fixture(Scenario::TextUnion, None),
            query(query_text),
            &grants(granted_fields),
            || true,
            || Duration::ZERO,
        );
        assert_eq!(uids(&page.expect("complete literal search")), expected);
    }
}

#[test]
fn wrong_archive_epoch_or_withdrawal_cannot_read_or_release_the_page() {
    let (result, observed) = exercise(
        list_fixture(Scenario::TextUnion, None),
        TextRequest {
            folder: private_folder(EPOCH + 1),
            ..query(MATCH)
        },
        &grants(1 | 2 | 4),
        || true,
        || Duration::ZERO,
    );
    unavailable(result);
    assert!(
        observed.selected,
        "the exact approved name was not examined"
    );
    assert!(!observed.discovered && !observed.fetched);

    for scenario in [
        Scenario::WithdrawSearchAt(WithdrawalMilestone::PositionUid),
        Scenario::Stable,
    ] {
        let current = AtomicBool::new(true);
        let (result, observed) = exercise(
            list_fixture(scenario, Some(&current)),
            query("fictional subject"),
            &grants(2),
            || current.load(Ordering::Acquire),
            || Duration::ZERO,
        );
        unavailable(result);
        assert!(
            !current.load(Ordering::Acquire),
            "withdrawal was not exercised"
        );
        assert!(observed.command_after_withdrawal.is_none());
        if matches!(scenario, Scenario::WithdrawSearchAt(_)) {
            assert!(!observed.fetched, "withdrawal before retrieval was ignored");
        } else {
            assert!(
                observed.fetched,
                "fixture must have candidate matches to withhold"
            );
        }
    }
}
