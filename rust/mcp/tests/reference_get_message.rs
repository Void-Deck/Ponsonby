// SPDX-License-Identifier: AGPL-3.0-only

use std::cell::Cell;
use std::num::NonZeroU32;

use ponsonby_mcp::RequestBody;
use ponsonby_mcp::get_message::{BodyGrant, InboxAccess, handle_get_message};
use ponsonby_mcp::inbox_grants::InboxGrants;
use ponsonby_mcp::mail_read::{InboxSection, MessageKey, SectionResponse, Selection};
use ponsonby_mcp::plain_text::{Charset, PlainText, TransferEncoding};
use serde_json::Value;

const KEY: MessageKey = MessageKey {
    uid_validity: NonZeroU32::new(90_210).unwrap(),
    uid: NonZeroU32::new(42).unwrap(),
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    Available,
    Absent,
    Withdrawn,
    InvalidArguments,
}

struct FixtureSection<'a> {
    encoded: &'a [u8],
    did_read: &'a Cell<bool>,
}

impl InboxSection for FixtureSection<'_> {
    fn selection(&self) -> Option<Selection> {
        Some(Selection {
            uid_validity: KEY.uid_validity,
            read_only: true,
        })
    }

    fn peek(&mut self, uid: NonZeroU32, _max_bytes: usize) -> Option<SectionResponse> {
        if uid != KEY.uid {
            return None;
        }
        self.did_read.set(true);
        Some(SectionResponse {
            key: KEY,
            bytes: self.encoded.to_vec(),
        })
    }
}

struct FixtureInbox<'a> {
    reference: &'a str,
    access: Access,
    encoded: &'a [u8],
    did_lookup: Cell<bool>,
    did_read: &'a Cell<bool>,
    released_after_read: Cell<bool>,
}

impl<'a> InboxAccess for FixtureInbox<'a> {
    type Section = FixtureSection<'a>;

    fn resolve_body(&self, reference: &str) -> Option<BodyGrant> {
        self.did_lookup.set(true);
        if self.access == Access::Absent || reference != self.reference {
            return None;
        }
        Some(BodyGrant {
            mailbox_id: "fictional-mailbox".to_owned(),
            revision: "fictional-revision".to_owned(),
            folder_binding: None,
            key: KEY,
            permissions: InboxGrants::decode(true, None, None, None)
                .unwrap_or_else(|_| panic!("fixture body grant is valid")),
        })
    }

    fn open_plain_text(&self, _grant: &BodyGrant) -> Option<(Self::Section, PlainText)> {
        Some((
            FixtureSection {
                encoded: self.encoded,
                did_read: self.did_read,
            },
            PlainText {
                charset: Charset::Utf8,
                encoding: TransferEncoding::Base64,
            },
        ))
    }

    fn release(&self, reference: &str, enqueue: impl FnOnce(Option<BodyGrant>)) {
        if self.access == Access::Withdrawn {
            self.released_after_read.set(self.did_read.get());
            enqueue(None);
        } else {
            enqueue(self.resolve_body(reference));
        }
    }
}

#[test]
fn get_message_matches_frozen_reference_examples() {
    let fixtures: Vec<Value> = serde_json::from_str(include_str!("fixtures/read_requests.json"))
        .expect("valid shared read fixture");
    assert!(!fixtures.is_empty(), "shared read fixture contains cases");
    for fixture in fixtures {
        let name = fixture["name"].as_str().expect("fixture name");
        let access = match fixture["access"].as_str() {
            Some("available") => Access::Available,
            Some("absent") => Access::Absent,
            Some("withdrawn") => Access::Withdrawn,
            Some("invalid-arguments") => Access::InvalidArguments,
            _ => panic!("{name}: unknown fixture access"),
        };
        let did_read = Cell::new(false);
        let inbox = FixtureInbox {
            reference: fixture["reference"].as_str().expect("fixture reference"),
            access,
            encoded: fixture["encoded"]
                .as_str()
                .expect("fixture body")
                .as_bytes(),
            did_lookup: Cell::new(false),
            did_read: &did_read,
            released_after_read: Cell::new(false),
        };
        let request = serde_json::to_vec(&fixture["request"]).expect("serialize fixture request");
        let body = RequestBody::default()
            .append(&request)
            .unwrap_or_else(|_| panic!("{name}: fixture request exceeds body limit"));
        let mut sent = None;
        handle_get_message(body, Some("2025-11-25"), &inbox, |reply| {
            sent = Some(reply);
        })
        .unwrap_or_else(|_| panic!("{name}: rejected fixture request"));

        let received: Value = serde_json::from_slice(&sent.expect("fixture reply"))
            .unwrap_or_else(|_| panic!("{name}: invalid JSON reply"));
        assert!(received == fixture["expected"], "{name}: unexpected reply");
        match access {
            Access::Available => assert!(did_read.get(), "{name}: reader was skipped"),
            Access::Absent => assert!(
                inbox.did_lookup.get() && !did_read.get(),
                "{name}: expected a lookup without reading"
            ),
            Access::Withdrawn => assert!(
                inbox.released_after_read.get(),
                "{name}: release did not follow the read"
            ),
            Access::InvalidArguments => assert!(
                !inbox.did_lookup.get() && !did_read.get(),
                "{name}: invalid arguments reached the provider"
            ),
        }
    }
}
