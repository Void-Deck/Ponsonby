// SPDX-License-Identifier: AGPL-3.0-only

use std::{cell::Cell, error::Error, num::NonZeroU32};

use ponsonby_mcp::mail_read::{
    InboxSection, MessageKey, MessageUnavailable, SectionResponse, Selection, read_section,
};

const BODY_LIMIT: usize = 65_536;
const PEEK_LIMIT: usize = 65_537;
const UID_VALIDITY: NonZeroU32 = NonZeroU32::MIN.saturating_add(92);
const OTHER_UID_VALIDITY: NonZeroU32 = NonZeroU32::MIN.saturating_add(93);
const MESSAGE: MessageKey = MessageKey {
    uid_validity: UID_VALIDITY,
    uid: NonZeroU32::MIN.saturating_add(6),
};
const READ_ONLY_INBOX: Selection = Selection {
    uid_validity: UID_VALIDITY,
    read_only: true,
};
const STALE_INBOX: Selection = Selection {
    uid_validity: OTHER_UID_VALIDITY,
    read_only: true,
};
const WRITABLE_INBOX: Selection = Selection {
    read_only: false,
    ..READ_ONLY_INBOX
};

struct RecordingInbox<'a> {
    before_peek: Option<Selection>,
    after_peek: Option<Selection>,
    peeked: &'a Cell<bool>,
    peeks: Vec<(NonZeroU32, usize)>,
    response: Option<SectionResponse>,
}

impl<'a> RecordingInbox<'a> {
    fn new(peeked: &'a Cell<bool>, response: Option<SectionResponse>) -> Self {
        Self {
            before_peek: Some(READ_ONLY_INBOX),
            after_peek: Some(READ_ONLY_INBOX),
            peeked,
            peeks: Vec::new(),
            response,
        }
    }
}

impl InboxSection for RecordingInbox<'_> {
    fn selection(&self) -> Option<Selection> {
        if self.peeked.get() {
            self.after_peek
        } else {
            self.before_peek
        }
    }

    fn peek(&mut self, uid: NonZeroU32, max_bytes: usize) -> Option<SectionResponse> {
        self.peeks.push((uid, max_bytes));
        self.peeked.set(true);
        self.response.take()
    }
}

fn section(bytes: Vec<u8>) -> SectionResponse {
    SectionResponse {
        key: MESSAGE,
        bytes,
    }
}

#[test]
fn authorized_read_peeks_once_for_exact_uid_and_preserves_encoded_bytes() {
    let peeked = Cell::new(false);
    let bytes = vec![0x00, 0xff, b'=', b'\r', b'\n'];
    let mut inbox = RecordingInbox::new(&peeked, Some(section(bytes.clone())));
    let mut checked_before_peek = false;
    let mut checked_after_peek = false;

    let result = read_section(&mut inbox, MESSAGE, || {
        if peeked.get() {
            checked_after_peek = true;
        } else {
            checked_before_peek = true;
        }
        true
    });

    assert_eq!(inbox.peeks, [(MESSAGE.uid, PEEK_LIMIT)]);
    assert!(
        checked_before_peek,
        "grant must be checked before retrieving bytes"
    );
    assert!(
        checked_after_peek,
        "grant must be checked again before releasing bytes"
    );
    assert_eq!(result, Ok(bytes));
}

#[test]
fn accepts_empty_section_and_section_at_encoded_byte_limit() {
    for length in [0, BODY_LIMIT] {
        let peeked = Cell::new(false);
        let bytes = vec![0xff; length];
        let mut inbox = RecordingInbox::new(&peeked, Some(section(bytes.clone())));

        assert_eq!(
            read_section(&mut inbox, MESSAGE, || true),
            Ok(bytes),
            "length {length}"
        );
        assert_eq!(inbox.peeks, [(MESSAGE.uid, PEEK_LIMIT)]);
    }
}

#[test]
fn initial_permission_denial_prevents_any_peek() {
    let peeked = Cell::new(false);
    let mut inbox = RecordingInbox::new(&peeked, Some(section(vec![b'x'])));
    let allowed = Cell::new(false);

    // A later allow must never turn this denied request into a fetch.
    assert_eq!(
        read_section(&mut inbox, MESSAGE, || allowed.replace(true)),
        Err(MessageUnavailable),
    );
    assert!(inbox.peeks.is_empty());
}

#[test]
fn invalid_initial_selection_prevents_any_peek() {
    for (case, selection) in [
        ("no selection", None),
        ("different UIDVALIDITY", Some(STALE_INBOX)),
        ("read-write selection", Some(WRITABLE_INBOX)),
    ] {
        let peeked = Cell::new(false);
        let mut inbox = RecordingInbox::new(&peeked, Some(section(vec![b'x'])));
        inbox.before_peek = selection;

        assert_eq!(
            read_section(&mut inbox, MESSAGE, || true),
            Err(MessageUnavailable),
            "{case}"
        );
        assert!(inbox.peeks.is_empty(), "{case}");
    }
}

#[test]
fn missing_mismatched_and_oversized_responses_are_withheld_without_retry() {
    let wrong_uid = MessageKey {
        uid: NonZeroU32::MIN,
        ..MESSAGE
    };
    let wrong_validity = MessageKey {
        uid_validity: OTHER_UID_VALIDITY,
        ..MESSAGE
    };
    for (case, response) in [
        ("missing response", None),
        (
            "wrong UID",
            Some(SectionResponse {
                key: wrong_uid,
                bytes: vec![b'x'],
            }),
        ),
        (
            "wrong UIDVALIDITY",
            Some(SectionResponse {
                key: wrong_validity,
                bytes: vec![b'x'],
            }),
        ),
        (
            "one byte over the limit",
            Some(section(vec![b'x'; PEEK_LIMIT])),
        ),
        (
            "provider exceeds requested count",
            Some(section(vec![b'x'; PEEK_LIMIT + 1])),
        ),
    ] {
        let peeked = Cell::new(false);
        let mut inbox = RecordingInbox::new(&peeked, response);

        assert_eq!(
            read_section(&mut inbox, MESSAGE, || true),
            Err(MessageUnavailable),
            "{case}"
        );
        assert_eq!(inbox.peeks, [(MESSAGE.uid, PEEK_LIMIT)], "{case}");
    }
}

#[test]
fn invalidated_selection_during_peek_withholds_matching_response() {
    for (case, selection) in [
        ("selection lost", None),
        ("UIDVALIDITY changed", Some(STALE_INBOX)),
        ("selection became read-write", Some(WRITABLE_INBOX)),
    ] {
        let peeked = Cell::new(false);
        let mut inbox = RecordingInbox::new(&peeked, Some(section(vec![b'x'])));
        inbox.after_peek = selection;

        assert_eq!(
            read_section(&mut inbox, MESSAGE, || true),
            Err(MessageUnavailable),
            "{case}"
        );
        assert_eq!(inbox.peeks, [(MESSAGE.uid, PEEK_LIMIT)], "{case}");
    }
}

#[test]
fn revocation_during_peek_withholds_matching_response() {
    let peeked = Cell::new(false);
    let mut inbox = RecordingInbox::new(&peeked, Some(section(vec![b'x'])));

    // The provider flips this shared state before returning its valid response.
    let result = read_section(&mut inbox, MESSAGE, || !peeked.get());

    assert_eq!(inbox.peeks, [(MESSAGE.uid, PEEK_LIMIT)]);
    assert_eq!(result, Err(MessageUnavailable));
}

#[test]
fn unavailable_error_has_generic_display() {
    let error: &dyn Error = &MessageUnavailable;
    assert_eq!(error.to_string(), "Message unavailable.");
}
