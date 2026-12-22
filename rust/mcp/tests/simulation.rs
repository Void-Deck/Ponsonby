// SPDX-License-Identifier: AGPL-3.0-only

//! From the `rust/` directory, replay one schedule with
//! `cargo test --frozen --release --test simulation -- replay_withdraw_during_fetch --exact`.
//! To replay one event order, use
//! `cargo test --frozen --release --test simulation -- mail_order::withdraw_read_release --exact`.
//! The schedule runs synchronously within the fake provider's pending peek.

#[path = "simulation/mail_order.rs"]
mod mail_order;
#[path = "simulation/response.rs"]
mod response;
#[path = "simulation/scheduler.rs"]
mod scheduler;

use ponsonby_mcp::mail_read::{
    InboxSection, MessageKey, MessageUnavailable, SectionResponse, Selection, read_section,
};
use std::cell::{Cell, RefCell};
use std::num::NonZeroU32;

const KEY: MessageKey = MessageKey {
    uid_validity: NonZeroU32::new(7).unwrap(),
    uid: NonZeroU32::new(29).unwrap(),
};
const NEXT_EPOCH: NonZeroU32 = NonZeroU32::new(8).unwrap();
const SECTION: &[u8] = &[0x61, 0x0d, 0x0a, 0x80];
const PEEK_LIMIT: usize = 65_537;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Schedule {
    NoFault,
    RevokeBeforeFetch,
    WithdrawDuringFetch,
    EpochChangeDuringFetch,
}

#[derive(Debug, PartialEq, Eq)]
enum Event {
    AccessWithdrawn,
    PeekDispatched,
    PendingRequestDenied,
    MailboxEpochChanged,
    ResponseReleased,
    ReadSucceeded,
    ReadDenied,
    ReuseDenied,
    IndependentReadSucceeded,
}

enum FetchMode {
    Peek,
    MarkSeen,
}

struct Mailbox {
    uid_validity: Cell<NonZeroU32>,
    is_seen: Cell<bool>,
    trace: RefCell<Vec<Event>>,
}

impl Mailbox {
    fn new() -> Self {
        Self {
            uid_validity: Cell::new(KEY.uid_validity),
            is_seen: Cell::new(false),
            trace: RefCell::new(Vec::new()),
        }
    }

    fn record(&self, event: Event) {
        self.trace.borrow_mut().push(event);
    }

    fn fetch(&self, uid: NonZeroU32, max_bytes: usize, mode: FetchMode) -> SectionResponse {
        assert!(uid == KEY.uid, "unexpected peek target");
        assert!(max_bytes == PEEK_LIMIT, "unexpected peek bound");
        if let FetchMode::MarkSeen = mode {
            self.is_seen.set(true);
        }
        SectionResponse {
            key: MessageKey {
                uid_validity: self.uid_validity.get(),
                uid,
            },
            bytes: SECTION.to_vec(),
        }
    }

    fn read(
        &self,
        session: &Cell<bool>,
        while_pending: impl FnOnce(),
    ) -> Result<Vec<u8>, MessageUnavailable> {
        let mut inbox = Inbox {
            mailbox: self,
            while_pending: Some(while_pending),
        };
        read_section(&mut inbox, KEY, || session.get())
    }
}

struct Inbox<'a, Pause> {
    mailbox: &'a Mailbox,
    while_pending: Option<Pause>,
}

impl<Pause: FnOnce()> InboxSection for Inbox<'_, Pause> {
    fn selection(&self) -> Option<Selection> {
        Some(Selection {
            uid_validity: self.mailbox.uid_validity.get(),
            read_only: true,
        })
    }

    fn peek(&mut self, uid: NonZeroU32, max_bytes: usize) -> Option<SectionResponse> {
        self.mailbox.record(Event::PeekDispatched);
        // Retain the original response while nested actions change the live inputs.
        let pending = self.mailbox.fetch(uid, max_bytes, FetchMode::Peek);
        if let Some(interrupt) = self.while_pending.take() {
            interrupt();
        }
        self.mailbox.record(Event::ResponseReleased);
        Some(pending)
    }
}

fn expect_section(result: Result<Vec<u8>, MessageUnavailable>) {
    assert!(
        matches!(result, Ok(bytes) if bytes == SECTION),
        "authorized read did not return the exact section"
    );
}

fn expect_denial(result: Result<Vec<u8>, MessageUnavailable>) {
    let Err(error) = result else {
        panic!("denied read returned a result");
    };
    assert!(
        error.to_string() == "Message unavailable.",
        "denied read returned unexpected error text"
    );
}

fn replay(schedule: Schedule) -> Vec<Event> {
    let mailbox = Mailbox::new();
    let affected_session = Cell::new(true);
    let independent_session = Cell::new(true);
    assert!(!mailbox.is_seen.get(), "fixture must start unread");

    if schedule == Schedule::RevokeBeforeFetch {
        affected_session.set(false);
        mailbox.record(Event::AccessWithdrawn);
    }
    let result = mailbox.read(&affected_session, || match schedule {
        Schedule::NoFault | Schedule::RevokeBeforeFetch => {}
        Schedule::WithdrawDuringFetch => {
            affected_session.set(false);
            mailbox.record(Event::AccessWithdrawn);
            expect_denial(mailbox.read(&affected_session, || {}));
            mailbox.record(Event::PendingRequestDenied);
        }
        Schedule::EpochChangeDuringFetch => {
            mailbox.uid_validity.set(NEXT_EPOCH);
            mailbox.record(Event::MailboxEpochChanged);
        }
    });

    match schedule {
        Schedule::NoFault => {
            expect_section(result);
            mailbox.record(Event::ReadSucceeded);
            expect_section(mailbox.read(&independent_session, || {}));
            mailbox.record(Event::IndependentReadSucceeded);
        }
        Schedule::RevokeBeforeFetch | Schedule::WithdrawDuringFetch => {
            expect_denial(result);
            mailbox.record(Event::ReadDenied);
            expect_denial(mailbox.read(&affected_session, || {}));
            mailbox.record(Event::ReuseDenied);
            expect_section(mailbox.read(&independent_session, || {}));
            mailbox.record(Event::IndependentReadSucceeded);
        }
        Schedule::EpochChangeDuringFetch => {
            expect_denial(result);
            mailbox.record(Event::ReadDenied);
        }
    }

    assert!(!mailbox.is_seen.get(), "a read marked the fixture seen");
    mailbox.trace.into_inner()
}

fn assert_replay(schedule: Schedule, expected: &[Event]) {
    let trace = replay(schedule);
    assert_eq!(trace.as_slice(), expected);
    assert_eq!(replay(schedule), trace);
}

#[test]
fn replay_no_fault() {
    use Event::*;
    assert_replay(
        Schedule::NoFault,
        &[
            PeekDispatched,
            ResponseReleased,
            ReadSucceeded,
            PeekDispatched,
            ResponseReleased,
            IndependentReadSucceeded,
        ],
    );
}

#[test]
fn replay_revoke_before_fetch() {
    use Event::*;
    assert_replay(
        Schedule::RevokeBeforeFetch,
        &[
            AccessWithdrawn,
            ReadDenied,
            ReuseDenied,
            PeekDispatched,
            ResponseReleased,
            IndependentReadSucceeded,
        ],
    );
}

#[test]
fn replay_withdraw_during_fetch() {
    use Event::*;
    assert_replay(
        Schedule::WithdrawDuringFetch,
        &[
            PeekDispatched,
            AccessWithdrawn,
            PendingRequestDenied,
            ResponseReleased,
            ReadDenied,
            ReuseDenied,
            PeekDispatched,
            ResponseReleased,
            IndependentReadSucceeded,
        ],
    );
}

#[test]
fn replay_epoch_change_during_fetch() {
    use Event::*;
    assert_replay(
        Schedule::EpochChangeDuringFetch,
        &[
            PeekDispatched,
            MailboxEpochChanged,
            ResponseReleased,
            ReadDenied,
        ],
    );
}

#[test]
fn marking_fetch_changes_the_observed_flag() {
    let mailbox = Mailbox::new();
    assert!(!mailbox.is_seen.get(), "fixture must start unread");
    let _ = mailbox.fetch(KEY.uid, PEEK_LIMIT, FetchMode::MarkSeen);
    assert!(
        mailbox.is_seen.get(),
        "marking fetch left the fixture unread"
    );
}
