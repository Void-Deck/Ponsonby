// SPDX-License-Identifier: AGPL-3.0-only

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::Value;

use crate::inbox_grants::InboxGrants;
use crate::inbox_listing::{
    InboxPage, InboxRow, ListingGrant, ListingSource, PageRequest, list_with_nonces,
};
use crate::inbox_reference::InboxScope;

const KEY: [u8; 32] = [0x53; 32];
const NONCES: [[u8; 12]; 3] = [[0x11; 12], [0x22; 12], [0x33; 12]];

struct Mailbox {
    has_more: bool,
}

impl ListingSource for Mailbox {
    fn current_grant(&self) -> Option<ListingGrant<'_>> {
        Some(ListingGrant {
            scope: InboxScope {
                owner_id: "fictional-replay-owner",
                connection_id: "fictional-replay-connection",
                mailbox_id: "fictional-replay-mailbox",
            },
            revision: "fictional-replay-revision",
            permissions: InboxGrants::decode(false, Some(5), None, None)
                .expect("listing and subject permission"),
        })
    }

    fn read_page(&self, _request: PageRequest<'_>) -> Option<InboxPage> {
        Some(InboxPage {
            uid_validity: 81_132,
            messages: vec![
                InboxRow {
                    uid: 74,
                    subject: Some("Fictional first row".to_owned()),
                    ..InboxRow::default()
                },
                InboxRow {
                    uid: 58,
                    subject: Some("Fictional second row".to_owned()),
                    ..InboxRow::default()
                },
            ],
            has_more: self.has_more,
        })
    }
}

fn replay(mailbox: &Mailbox, offered_nonces: &[[u8; 12]]) -> Vec<u8> {
    let mut nonces = offered_nonces.iter().copied();
    let page = list_with_nonces(mailbox, &KEY, "INBOX", 2, None, || {
        Some(nonces.next().expect("unexpected additional nonce request"))
    })
    .expect("complete listing");
    assert!(nonces.next().is_none(), "a planned nonce was not used");
    serde_json::to_vec(&page).expect("serializable listing")
}

fn assert_wire_nonce(token: &Value, expected: [u8; 12]) {
    let token = token.as_str().expect("opaque token");
    let bytes = URL_SAFE_NO_PAD
        .decode(token)
        .expect("valid base64url token");
    assert_eq!(bytes.len(), 36);
    assert_eq!(bytes.get(..12), Some(expected.as_slice()));
}

#[test]
fn replays_exact_wire_bytes_and_uses_message_nonces_before_cursor_nonce() {
    for has_more in [false, true] {
        let mailbox = Mailbox { has_more };
        let offered_nonces: &[[u8; 12]] = if has_more { &NONCES } else { &NONCES[..2] };
        let first = replay(&mailbox, offered_nonces);
        let second = replay(&mailbox, offered_nonces);
        assert!(
            first == second,
            "identical entropy schedules produced different replies"
        );

        let page: Value = serde_json::from_slice(&first).expect("listing JSON");
        let messages = page["messages"].as_array().expect("message list");
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0]["subject"], "Fictional first row");
        assert_eq!(messages[1]["subject"], "Fictional second row");
        assert_wire_nonce(&messages[0]["reference"], NONCES[0]);
        assert_wire_nonce(&messages[1]["reference"], NONCES[1]);
        if has_more {
            assert_wire_nonce(&page["nextCursor"], NONCES[2]);
        } else {
            assert!(page.get("nextCursor").is_none());
        }
    }
}

#[test]
fn nonce_refusal_mid_page_or_at_cursor_withholds_the_whole_reply() {
    let mailbox = Mailbox { has_more: true };
    let middle_refusal = [Some(NONCES[0]), None];
    let cursor_refusal = [Some(NONCES[0]), Some(NONCES[1]), None];
    for (label, schedule) in [
        ("second message", middle_refusal.as_slice()),
        ("cursor", cursor_refusal.as_slice()),
    ] {
        let mut offers = schedule.iter().copied();
        let outcome = list_with_nonces(&mailbox, &KEY, "INBOX", 2, None, || {
            offers.next().expect("unexpected additional nonce request")
        });
        assert!(offers.next().is_none(), "failure did not reach {label}");
        let Err(error) = outcome else {
            panic!("nonce refusal at {label} disclosed a listing");
        };
        assert_eq!(error.to_string(), "Inbox unavailable.");
    }
}
