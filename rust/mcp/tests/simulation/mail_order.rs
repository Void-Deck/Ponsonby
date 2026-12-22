// SPDX-License-Identifier: AGPL-3.0-only

use super::scheduler::Scheduler;
use super::{Event, Mailbox, expect_denial, expect_section};
use std::cell::Cell;

use MailEvent::{ReadIndependent, Release, Withdraw};

#[derive(Clone, Copy)]
enum MailEvent {
    Release,
    Withdraw,
    ReadIndependent,
}

fn replay([first, second, last]: [MailEvent; 3]) -> Vec<Event> {
    let mailbox = Mailbox::new();
    let affected_session = Cell::new(true);
    let independent_session = Cell::new(true);
    assert!(!mailbox.is_seen.get(), "fixture must start unread");

    let mut scheduler = Scheduler::new(3);
    scheduler.schedule(2, last);
    scheduler.schedule(0, first);
    scheduler.schedule(0, second);

    let mut run_until_release = || {
        while let Some((_, event)) = scheduler
            .advance()
            .expect("mail schedule exceeded its bound")
        {
            match event {
                Release => return true,
                Withdraw => {
                    affected_session.set(false);
                    mailbox.record(Event::AccessWithdrawn);
                    expect_denial(mailbox.read(&affected_session, || {}));
                    mailbox.record(Event::ReuseDenied);
                }
                ReadIndependent => {
                    expect_section(mailbox.read(&independent_session, || {}));
                    mailbox.record(Event::IndependentReadSucceeded);
                }
            }
        }
        false
    };

    // Resume the real read and its final permission check at Release, before later events.
    let result = mailbox.read(&affected_session, || {
        assert!(run_until_release(), "missing release for pending response");
    });
    match result {
        Ok(bytes) => {
            expect_section(Ok(bytes));
            mailbox.record(Event::ReadSucceeded);
        }
        Err(error) => {
            expect_denial(Err(error));
            mailbox.record(Event::ReadDenied);
        }
    }
    assert!(
        !run_until_release(),
        "duplicate release for pending response"
    );
    expect_denial(mailbox.read(&affected_session, || {}));
    mailbox.record(Event::ReuseDenied);
    assert!(!mailbox.is_seen.get(), "a read marked the fixture seen");
    mailbox.trace.into_inner()
}

fn assert_replay(order: [MailEvent; 3], pending_outcome: Event) {
    let mut expected = vec![Event::PeekDispatched];
    let mut pending_outcome = Some(pending_outcome);
    for event in order {
        match event {
            Release => {
                expected.push(Event::ResponseReleased);
                expected.push(pending_outcome.take().expect("duplicate expected release"));
            }
            Withdraw => expected.extend([Event::AccessWithdrawn, Event::ReuseDenied]),
            ReadIndependent => expected.extend([
                Event::PeekDispatched,
                Event::ResponseReleased,
                Event::IndependentReadSucceeded,
            ]),
        }
    }
    expected.push(Event::ReuseDenied);

    let trace = replay(order);
    assert_eq!(trace, expected);
    assert_eq!(replay(order), trace);
}

#[test]
fn release_withdraw_read() {
    assert_replay([Release, Withdraw, ReadIndependent], Event::ReadSucceeded);
}

#[test]
fn release_read_withdraw() {
    assert_replay([Release, ReadIndependent, Withdraw], Event::ReadSucceeded);
}

#[test]
fn withdraw_release_read() {
    assert_replay([Withdraw, Release, ReadIndependent], Event::ReadDenied);
}

#[test]
fn withdraw_read_release() {
    assert_replay([Withdraw, ReadIndependent, Release], Event::ReadDenied);
}

#[test]
fn read_release_withdraw() {
    assert_replay([ReadIndependent, Release, Withdraw], Event::ReadSucceeded);
}

#[test]
fn read_withdraw_release() {
    assert_replay([ReadIndependent, Withdraw, Release], Event::ReadDenied);
}
