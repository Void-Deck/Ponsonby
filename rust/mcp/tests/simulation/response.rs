// SPDX-License-Identifier: AGPL-3.0-only

use std::cell::{Cell, RefCell};
use std::num::NonZeroU32;

use ponsonby_mcp::RequestBody;
use ponsonby_mcp::get_message::{BodyGrant, InboxAccess, handle_get_message};
use ponsonby_mcp::inbox_grants::InboxGrants;
use ponsonby_mcp::mail_read::{InboxSection, MessageKey, SectionResponse, Selection};
use ponsonby_mcp::plain_text::{Charset, PlainText, TransferEncoding};
use serde_json::{Value, json};

use super::scheduler::Scheduler;

const MESSAGE_BODY: &str = "A fictional message.\r\n";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Session {
    First,
    Second,
}

impl Session {
    fn reference(self) -> &'static str {
        match self {
            Self::First => "synthetic-ref-one",
            Self::Second => "synthetic-ref-two",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Withdrawal {
    DuringFetch,
    AtRelease,
    AfterEnqueue,
}

#[derive(Debug, Eq, PartialEq)]
enum Event {
    Withdraw,
    SectionReady,
}

#[derive(Debug, Eq, PartialEq)]
enum Decision {
    Body,
    Unavailable,
}

#[derive(Debug, Eq, PartialEq)]
enum Observation {
    FetchStarted(Session),
    FetchReturned(Session),
    Withdrawn,
    Enqueued(Session, Decision),
}

struct Simulation {
    withdrawal: Withdrawal,
    scheduler: RefCell<Scheduler<Event>>,
    first_active: Cell<bool>,
    release_session: Cell<Option<Session>>,
    observations: RefCell<Vec<Observation>>,
}

impl Simulation {
    fn run(withdrawal: Withdrawal) -> Vec<Observation> {
        let mut scheduler = Scheduler::new(3);
        scheduler.schedule(2, Event::SectionReady);
        let withdrawal_tick = match withdrawal {
            Withdrawal::DuringFetch => 1,
            Withdrawal::AtRelease | Withdrawal::AfterEnqueue => 3,
        };
        scheduler.schedule(withdrawal_tick, Event::Withdraw);
        let simulation = Self {
            withdrawal,
            scheduler: RefCell::new(scheduler),
            first_active: Cell::new(true),
            release_session: Cell::new(None),
            observations: RefCell::new(Vec::new()),
        };

        simulation.read(Session::First);
        if withdrawal == Withdrawal::AfterEnqueue {
            assert_eq!(simulation.next_event(), Event::Withdraw);
            simulation.withdraw();
        }
        assert!(
            !simulation.first_active.get(),
            "withdrawal must precede the replayed read"
        );
        simulation.read(Session::First);
        simulation
            .scheduler
            .borrow_mut()
            .schedule(1, Event::SectionReady);
        simulation.read(Session::Second);

        assert!(
            simulation
                .scheduler
                .into_inner()
                .advance()
                .expect("step budget")
                .is_none(),
            "the schedule must be exhausted"
        );
        simulation.observations.into_inner()
    }

    fn read(&self, session: Session) {
        let request_id = match session {
            Session::First => 47,
            Session::Second => 48,
        };
        let request = json!({
            "jsonrpc": "2.0",
            "method": "tools/call",
            "id": request_id,
            "params": {"name": "get_message", "arguments": {"reference": session.reference()}}
        });
        let bytes = serde_json::to_vec(&request).expect("serialize synthetic request");
        let body = RequestBody::default()
            .append(&bytes)
            .expect("synthetic request fits");
        let access = Access {
            simulation: self,
            session,
        };

        handle_get_message(body, None, &access, |bytes| {
            let reply: Value = serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| panic!("reply must be serialized JSON"));
            let allowed = json!({
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {"content": [{"type": "text", "text": MESSAGE_BODY}]}
            });
            let unavailable = json!({
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {"isError": true, "content": [{"type": "text", "text": "Message unavailable."}]}
            });
            let decision = if reply == allowed {
                assert_eq!(self.release_session.get(), Some(session));
                assert!(self.is_current(session), "protected body after withdrawal");
                Decision::Body
            } else {
                assert!(reply == unavailable, "unexpected reply shape or content");
                Decision::Unavailable
            };
            self.observe(Observation::Enqueued(session, decision));
        })
        .expect("synthetic request should reach the tool");
    }

    fn next_event(&self) -> Event {
        let (_, event) = self
            .scheduler
            .borrow_mut()
            .advance()
            .expect("step budget")
            .expect("scheduled event");
        event
    }

    fn withdraw(&self) {
        assert!(self.release_session.get().is_none());
        assert!(self.first_active.replace(false));
        self.observe(Observation::Withdrawn);
    }

    fn is_current(&self, session: Session) -> bool {
        match session {
            Session::First => self.first_active.get(),
            Session::Second => true,
        }
    }

    fn observe(&self, observation: Observation) {
        self.observations.borrow_mut().push(observation);
    }
}

struct Access<'a> {
    simulation: &'a Simulation,
    session: Session,
}

impl<'a> InboxAccess for Access<'a> {
    type Section = Section<'a>;

    fn resolve_body(&self, reference: &str) -> Option<BodyGrant> {
        assert_eq!(reference, self.session.reference());
        if !self.simulation.is_current(self.session) {
            return None;
        }
        // Both sessions use the same consent. Withdrawal affects only the first session.
        Some(BodyGrant {
            mailbox_id: "fictional-mailbox".to_owned(),
            revision: "synthetic-consent".to_owned(),
            folder_binding: Some("synthetic-inbox".to_owned()),
            key: message_key(),
            permissions: InboxGrants::decode(true, None, None, None).expect("body-only grant"),
        })
    }

    fn open_plain_text(&self, grant: &BodyGrant) -> Option<(Self::Section, PlainText)> {
        assert!(self.simulation.release_session.get().is_none());
        assert!(grant.key == message_key());
        Some((
            Section {
                simulation: self.simulation,
                session: self.session,
            },
            PlainText {
                charset: Charset::Utf8,
                encoding: TransferEncoding::SevenBit,
            },
        ))
    }

    fn release(&self, reference: &str, enqueue: impl FnOnce(Option<BodyGrant>)) {
        if self.simulation.withdrawal == Withdrawal::AtRelease
            && self.session == Session::First
            && self.simulation.is_current(self.session)
        {
            // Withdrawal wins before this enqueue acquires the grant.
            assert_eq!(self.simulation.next_event(), Event::Withdraw);
            self.simulation.withdraw();
        }

        assert!(
            self.simulation
                .release_session
                .replace(Some(self.session))
                .is_none()
        );
        enqueue(self.resolve_body(reference));
        self.simulation.release_session.set(None);
    }
}

struct Section<'a> {
    simulation: &'a Simulation,
    session: Session,
}

impl InboxSection for Section<'_> {
    fn selection(&self) -> Option<Selection> {
        Some(Selection {
            uid_validity: message_key().uid_validity,
            read_only: true,
        })
    }

    fn peek(&mut self, uid: NonZeroU32, max_bytes: usize) -> Option<SectionResponse> {
        assert!(self.simulation.release_session.get().is_none());
        assert_eq!(uid, message_key().uid);
        assert_eq!(max_bytes, 65_537);
        self.simulation
            .observe(Observation::FetchStarted(self.session));
        let event = self.simulation.next_event();
        if event == Event::Withdraw {
            self.simulation.withdraw();
            assert_eq!(self.simulation.next_event(), Event::SectionReady);
        }
        self.simulation
            .observe(Observation::FetchReturned(self.session));
        Some(SectionResponse {
            key: message_key(),
            bytes: MESSAGE_BODY.as_bytes().to_vec(),
        })
    }
}

fn message_key() -> MessageKey {
    MessageKey {
        uid_validity: NonZeroU32::new(7).expect("nonzero fixture"),
        uid: NonZeroU32::new(9).expect("nonzero fixture"),
    }
}

fn assert_replay(withdrawal: Withdrawal, mut expected: Vec<Observation>) {
    use Decision::{Body, Unavailable};
    use Observation::{Enqueued, FetchReturned, FetchStarted};
    use Session::{First, Second};

    expected.extend([
        Enqueued(First, Unavailable),
        FetchStarted(Second),
        FetchReturned(Second),
        Enqueued(Second, Body),
    ]);
    assert_eq!(Simulation::run(withdrawal), expected);
    assert_eq!(Simulation::run(withdrawal), expected);
}

#[test]
fn withdrawal_after_fetch_wins_at_response_release() {
    use Observation::{Enqueued, FetchReturned, FetchStarted, Withdrawn};
    use Session::First;

    assert_replay(
        Withdrawal::AtRelease,
        vec![
            FetchStarted(First),
            FetchReturned(First),
            Withdrawn,
            Enqueued(First, Decision::Unavailable),
        ],
    );
}

#[test]
fn withdrawal_during_fetch_suppresses_returning_body() {
    use Observation::{Enqueued, FetchReturned, FetchStarted, Withdrawn};
    use Session::First;

    assert_replay(
        Withdrawal::DuringFetch,
        vec![
            FetchStarted(First),
            Withdrawn,
            FetchReturned(First),
            Enqueued(First, Decision::Unavailable),
        ],
    );
}

#[test]
fn enqueue_before_withdrawal_delivers_only_while_authorized() {
    use Observation::{Enqueued, FetchReturned, FetchStarted, Withdrawn};
    use Session::First;

    assert_replay(
        Withdrawal::AfterEnqueue,
        vec![
            FetchStarted(First),
            FetchReturned(First),
            Enqueued(First, Decision::Body),
            Withdrawn,
        ],
    );
}
