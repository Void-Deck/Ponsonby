// SPDX-License-Identifier: AGPL-3.0-only

use std::net::{Ipv4Addr, TcpListener};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Duration;

use ponsonby_mcp::imap::{ImapAccount, SearchPage};
use ponsonby_mcp::inbox_grants::InboxGrants;
use ponsonby_mcp::inbox_listing::InboxUnavailable;
use ponsonby_mcp::universal_search::{Folder, TextRequest};
use rustls::{RootCertStore, ServerConfig};

#[path = "private_mailbox/peer.rs"]
mod peer;
#[path = "imap/tls.rs"]
mod tls;

use peer::{Fault, ListForm, Observed, Operation, Scenario, Withdrawal};

const PATH: &str = "Archive/Private Letters";
const EPOCH: u32 = 303;
const PROVIDER_ID: &str = "m-fixture-private-archive";
const MATCH_UID: u32 = 51;
const MATCH_SUBJECT: &str = "Harbor watch";

#[test]
fn ambiguous_modified_utf7_mailbox_path_is_rejected_before_login() {
    for path in ["Archive/Private &- Letters", "Archive/Private &ZeVnLIqe-"] {
        let (result, observed) = exercise(Scenario::default(), path, SearchEntry::Private(None));
        assert_unavailable(result);
        observed.assert_no_login();
    }
}

#[test]
fn private_search_requires_live_metadata_and_read_only_selection_on_both_sides_of_the_scan() {
    for (list_form, provider_id) in [
        (ListForm::Plain, None),
        (ListForm::SpecialUse, Some(PROVIDER_ID)),
        (ListForm::Xlist, None),
    ] {
        let scenario = Scenario {
            list_form,
            object_id: provider_id.is_some(),
            ..Scenario::default()
        };
        let (result, observed) = search(scenario, provider_id);
        let page = result.expect("approved exact private folder");
        assert_eq!(page.uid_validity, EPOCH);
        assert!(!page.incomplete);
        assert!(page.next_before_uid.is_none());
        assert_eq!(page.messages.len(), 1);
        let row = &page.messages[0];
        assert_eq!(row.uid, MATCH_UID);
        assert_eq!(row.subject.as_deref(), Some(MATCH_SUBJECT));
        assert!(row.from.is_none());
        assert!(row.received_at.is_none());
        assert!(row.read.is_none());
        assert!(row.preview.is_none());
        observed.assert_bracketed_scan();
    }
}

#[test]
fn ambiguous_or_ineligible_private_folder_releases_no_message_and_fetches_nothing() {
    for (fault, required_operation) in [
        (Fault::NoAcl, Operation::AuthenticatedCapability),
        (Fault::NoNamespace, Operation::AuthenticatedCapability),
        (Fault::SharedNamespace, Operation::Namespace),
        (Fault::DifferentName, Operation::List),
        (Fault::DuplicateList, Operation::List),
        (Fault::DraftsFlag, Operation::List),
        (Fault::UnknownFlag, Operation::List),
        (Fault::MissingLookup, Operation::MyRights),
        (Fault::MissingRead, Operation::MyRights),
        (Fault::WrongRightsMailbox, Operation::MyRights),
        (Fault::DelegatedAcl, Operation::GetAcl),
        (Fault::WrongOwner, Operation::GetAcl),
        (Fault::AclDenied, Operation::GetAcl),
        (Fault::Writable, Operation::Examine),
        (Fault::ExamineDrafts, Operation::Examine),
        (Fault::StaleEpoch, Operation::Examine),
        (Fault::MissingEpoch, Operation::Examine),
    ] {
        let (result, observed) = search(
            Scenario {
                before_scan: Some(fault),
                ..Scenario::default()
            },
            None,
        );
        assert_unavailable(result);
        observed.assert_reached(required_operation, fault);
        observed.assert_no_fetch(fault);
    }
}

#[test]
fn advertised_object_id_without_a_pin_or_selection_continuity_denies_retrieval() {
    let (result, observed) = search(
        Scenario {
            object_id: true,
            ..Scenario::default()
        },
        None,
    );
    assert_unavailable(result);
    observed.assert_reached(Operation::AuthenticatedCapability, Fault::UnboundObjectId);
    observed.assert_no_fetch(Fault::UnboundObjectId);

    for fault in [Fault::WrongMailboxId, Fault::MissingMailboxId] {
        let (result, observed) = search(
            Scenario {
                object_id: true,
                before_scan: Some(fault),
                ..Scenario::default()
            },
            Some(PROVIDER_ID),
        );
        assert_unavailable(result);
        observed.assert_reached(Operation::Examine, fault);
        observed.assert_no_fetch(fault);
    }
}

#[test]
fn loss_of_privacy_or_identity_after_a_matching_fetch_withholds_the_entire_page() {
    for (fault, required_operation) in [
        (Fault::SharedNamespace, Operation::Namespace),
        (Fault::DuplicateList, Operation::List),
        (Fault::MissingRead, Operation::MyRights),
        (Fault::DelegatedAcl, Operation::GetAcl),
        (Fault::StaleEpoch, Operation::Examine),
        (Fault::WrongMailboxId, Operation::Examine),
        (Fault::ExamineNoselect, Operation::Examine),
    ] {
        let (result, observed) = search(
            Scenario {
                object_id: true,
                after_scan: Some(fault),
                ..Scenario::default()
            },
            Some(PROVIDER_ID),
        );
        assert_unavailable(result);
        observed.assert_exercised_after_match(required_operation, fault);
    }
}

#[test]
fn withdrawal_during_a_matching_fetch_or_final_recheck_withholds_the_page() {
    for withdrawal in [Withdrawal::MatchingFetch, Withdrawal::ProofComplete] {
        let (result, observed) = search(
            Scenario {
                withdrawal: Some(withdrawal),
                ..Scenario::default()
            },
            None,
        );
        assert_unavailable(result);
        observed.assert_withdrew(withdrawal);
    }
}

#[test]
fn generic_search_cannot_bypass_private_mailbox_acl_proof() {
    let (result, observed) = exercise(
        Scenario {
            before_scan: Some(Fault::DelegatedAcl),
            ..Scenario::default()
        },
        PATH,
        SearchEntry::Generic,
    );
    assert_unavailable(result);
    observed.assert_reached(Operation::GetAcl, Fault::DelegatedAcl);
    observed.assert_no_fetch(Fault::DelegatedAcl);
}

fn search(
    scenario: Scenario,
    provider_id: Option<&str>,
) -> (Result<SearchPage, InboxUnavailable>, Observed) {
    exercise(scenario, PATH, SearchEntry::Private(provider_id))
}

enum SearchEntry<'a> {
    Private(Option<&'a str>),
    Generic,
}

fn exercise(
    scenario: Scenario,
    path: &str,
    entry: SearchEntry<'_>,
) -> (Result<SearchPage, InboxUnavailable>, Observed) {
    static MATERIAL: OnceLock<(Arc<ServerConfig>, RootCertStore, String, String)> = OnceLock::new();
    let (tls, roots, username, password) = MATERIAL.get_or_init(tls::material);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback IMAPS");
    let account = ImapAccount {
        address: listener.local_addr().expect("loopback fixture address"),
        server_name: tls::SERVER_NAME,
        roots,
        username,
        password,
    };
    let request = TextRequest {
        folder: Folder::Private {
            key: "letters",
            path,
            uid_validity: NonZeroU32::new(EPOCH).expect("nonzero fixture epoch"),
            binding: "fictional-private-archive-binding",
        },
        query: "hArBoR wATCH",
        limit: 10,
        before: None,
    };
    let grants = InboxGrants::decode(false, Some(1 | 4), Some(2), None)
        .expect("enumerate, list subject, and search subject");
    let current = AtomicBool::new(true);
    let finished = AtomicBool::new(false);
    thread::scope(|scope| {
        let current = &current;
        let finished = &finished;
        let peer = scope.spawn(move || {
            peer::serve(
                listener,
                Arc::clone(tls),
                username,
                password,
                scenario,
                current,
                finished,
            )
        });
        let still_current = || current.load(Ordering::Acquire);
        let elapsed = || Duration::ZERO;
        let page = match entry {
            SearchEntry::Private(provider_id) => {
                account.search_private_text(request, provider_id, &grants, still_current, elapsed)
            }
            SearchEntry::Generic => account.search_text(request, &grants, still_current, elapsed),
        };
        finished.store(true, Ordering::Release);
        (page, peer.join().expect("scripted private-folder peer"))
    })
}

fn assert_unavailable(result: Result<SearchPage, InboxUnavailable>) {
    let Err(error) = result else {
        panic!("unavailable private folder released rows or cursor");
    };
    assert_eq!(error.to_string(), "Inbox unavailable.");
}
