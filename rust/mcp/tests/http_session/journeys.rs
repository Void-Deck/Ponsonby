// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::atomic::{AtomicI64, Ordering};

use crate::scheduler::Scheduler;

use super::*;

const EPOCH: i64 = 1_800_000_000;
const ACCESS_SECONDS: u64 = 600;
const REFRESH_SECONDS: u64 = 30 * 24 * 60 * 60;
const BOB_DELAY: u64 = 10;
const STEP_LIMIT: usize = 32;

#[derive(Clone, Copy, Debug)]
enum Holder {
    Alice,
    Bob,
}

impl Holder {
    fn consent(self) -> (Account, u8, &'static [&'static str]) {
        match self {
            Self::Alice => (ALICE, 41, LISTING),
            Self::Bob => (BOB, 42, LISTING_AND_BODY),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Event {
    Approve(Holder),
    Exchange(Holder),
    Restart,
    CheckMailbox(Holder),
    Discover(Holder),
    DenyBobAliceMessage,
    RejectBearer(Holder),
    Renew(Holder),
    RejectRefresh(Holder),
    ReplayAliceRefresh,
    WithdrawAlice,
}

struct PendingApproval {
    code: String,
    verifier: String,
}

#[derive(Default)]
struct MailboxJourney {
    approval: Option<PendingApproval>,
    session: Option<Session>,
}

struct Journey {
    fixture: BrowserFixture,
    mailboxes: [MailboxJourney; 2],
    alice_reference: Option<String>,
    previous_alice: Option<Session>,
}

impl Journey {
    fn session(&self, holder: Holder) -> &Session {
        self.mailboxes[holder as usize]
            .session
            .as_ref()
            .expect("the mailbox has exchanged its own approval")
    }

    async fn approve(&mut self, holder: Holder) {
        let (account, proof, tools) = holder.consent();
        let review = review(
            &self.fixture,
            account,
            proof,
            PasswordEntry::FirstConnection,
        )
        .await;
        let code = approve(
            &self.fixture,
            account,
            &review,
            tools,
            Some(account.password),
        )
        .await;
        self.mailboxes[holder as usize].approval = Some(PendingApproval {
            code,
            verifier: review.verifier,
        });
    }

    async fn exchange(&mut self, holder: Holder) {
        let mailbox = &mut self.mailboxes[holder as usize];
        let approval = mailbox.approval.take().expect("browser approval completed");
        let reply = exchange(self.fixture.issuer, &approval.code, &approval.verifier).await;
        assert_eq!(
            reply.status, 200,
            "exchange the reviewed authorization code"
        );
        mailbox.session = Some(Session::issued(reply));
    }

    async fn renew(&mut self, holder: Holder) {
        let session = self.session(holder);
        let reply = refresh(&self.fixture, session).await;
        assert_eq!(
            reply.status, 200,
            "renew the approved mailbox without sign-in"
        );
        let renewed = Session::issued(reply);
        assert!(
            renewed.refresh != session.refresh,
            "replace the refresh token"
        );
        assert!(
            renewed.subject == session.subject,
            "retain the mailbox subject"
        );
        let previous = self.mailboxes[holder as usize].session.replace(renewed);
        if matches!(holder, Holder::Alice) {
            self.previous_alice = previous;
        }
    }

    async fn check_mailbox(&mut self, holder: Holder) {
        let (account, _, tools) = holder.consent();
        let session = self.session(holder);
        assert_tools(&self.fixture, session, tools).await;
        let reference = list(&self.fixture, session, account).await;
        match holder {
            Holder::Alice => {
                assert_unavailable(open(&self.fixture, session, &reference).await);
                self.alice_reference = Some(reference);
            }
            Holder::Bob => assert_body(&self.fixture, session, account, &reference).await,
        }
    }

    async fn apply(&mut self, event: Event) {
        match event {
            Event::Approve(holder) => self.approve(holder).await,
            Event::Exchange(holder) => self.exchange(holder).await,
            Event::Restart => self.fixture.restart().await,
            Event::CheckMailbox(holder) => self.check_mailbox(holder).await,
            Event::Discover(holder) => {
                let (_, _, tools) = holder.consent();
                assert_tools(&self.fixture, self.session(holder), tools).await;
            }
            Event::DenyBobAliceMessage => {
                let reference = self
                    .alice_reference
                    .as_deref()
                    .expect("Alice listed her inbox");
                assert_unavailable(open(&self.fixture, self.session(Holder::Bob), reference).await);
            }
            Event::RejectBearer(holder) => {
                assert_revoked(&self.fixture, self.session(holder)).await
            }
            Event::Renew(holder) => self.renew(holder).await,
            Event::RejectRefresh(holder) => {
                assert_rejected(refresh(&self.fixture, self.session(holder)).await);
            }
            Event::ReplayAliceRefresh => {
                let previous = self.previous_alice.as_ref().expect("Alice already renewed");
                assert_rejected(refresh(&self.fixture, previous).await);
            }
            Event::WithdrawAlice => revoke(&self.fixture, self.session(Holder::Alice)).await,
        }
        self.fixture.assert_no_imap();
    }
}

async fn run(
    name: &str,
    time: &AtomicI64,
    clock: fn() -> Option<i64>,
    schedule: impl IntoIterator<Item = (u64, Event)>,
) {
    time.store(EPOCH, Ordering::SeqCst);
    let mut journey = Journey {
        fixture: BrowserFixture::launch_shared_with_clock(clock).await,
        mailboxes: [MailboxJourney::default(), MailboxJourney::default()],
        alice_reference: None,
        previous_alice: None,
    };
    let mut scheduler = Scheduler::new(STEP_LIMIT);
    for (tick, event) in schedule {
        scheduler.schedule(tick, event);
    }
    // Await each HTTP outcome before starting the next event, even at the same tick.
    while let Some((tick, event)) = scheduler.advance().expect("bounded journey schedule") {
        time.store(
            EPOCH + i64::try_from(tick).expect("represent logical seconds"),
            Ordering::SeqCst,
        );
        eprintln!("{name} at {tick}s: {event:?}");
        journey.apply(event).await;
    }
    journey.fixture.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn access_edges_and_renewal_keep_mailbox_consent() {
    use Event::*;
    use Holder::{Alice, Bob};

    // The callback is private to this test and can also be read on blocking workers.
    static TIME: AtomicI64 = AtomicI64::new(EPOCH);
    LocalSet::new()
        .run_until(run(
            "access lifetime",
            &TIME,
            || Some(TIME.load(Ordering::SeqCst)),
            [
                (0, Approve(Alice)),
                (0, Exchange(Alice)),
                (BOB_DELAY, Approve(Bob)),
                (BOB_DELAY, Exchange(Bob)),
                (ACCESS_SECONDS - 1, CheckMailbox(Alice)),
                (ACCESS_SECONDS, Restart),
                (ACCESS_SECONDS, RejectBearer(Alice)),
                (ACCESS_SECONDS, Renew(Alice)),
                (ACCESS_SECONDS + BOB_DELAY - 1, CheckMailbox(Bob)),
                (ACCESS_SECONDS + BOB_DELAY, RejectBearer(Bob)),
                (ACCESS_SECONDS + BOB_DELAY, Renew(Bob)),
                (ACCESS_SECONDS + BOB_DELAY, Restart),
                (ACCESS_SECONDS + BOB_DELAY, CheckMailbox(Alice)),
                (ACCESS_SECONDS + BOB_DELAY, CheckMailbox(Bob)),
                (ACCESS_SECONDS + BOB_DELAY, DenyBobAliceMessage),
            ],
        ))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn inactive_sessions_expire_from_each_approval_despite_refresh_and_discovery() {
    use Event::*;
    use Holder::{Alice, Bob};

    static TIME: AtomicI64 = AtomicI64::new(EPOCH);
    LocalSet::new()
        .run_until(run(
            "refresh lifetime",
            &TIME,
            || Some(TIME.load(Ordering::SeqCst)),
            [
                (0, Approve(Alice)),
                // Separate consent from token issuance to distinguish their deadlines.
                (3, Exchange(Alice)),
                (BOB_DELAY, Approve(Bob)),
                (BOB_DELAY, Exchange(Bob)),
                (700, Renew(Alice)),
                (700, Renew(Bob)),
                (REFRESH_SECONDS - 1, Renew(Alice)),
                (REFRESH_SECONDS - 1, Discover(Alice)),
                (REFRESH_SECONDS, Restart),
                (REFRESH_SECONDS, RejectRefresh(Alice)),
                (REFRESH_SECONDS + BOB_DELAY - 1, Renew(Bob)),
                (REFRESH_SECONDS + BOB_DELAY - 1, Discover(Bob)),
                (REFRESH_SECONDS + BOB_DELAY, RejectRefresh(Bob)),
            ],
        ))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn same_tick_rotation_replay_and_withdrawal_are_isolated() {
    use Event::*;
    use Holder::{Alice, Bob};

    const COLLISION_TICK: u64 = 60;
    static TIME: AtomicI64 = AtomicI64::new(EPOCH);
    LocalSet::new()
        .run_until(async {
            let first_connections = [
                (0, Approve(Alice)),
                (0, Exchange(Alice)),
                (BOB_DELAY, Approve(Bob)),
                (BOB_DELAY, Exchange(Bob)),
                (BOB_DELAY, CheckMailbox(Alice)),
                (BOB_DELAY, CheckMailbox(Bob)),
            ];
            let orders: [(&str, &[Event]); 3] = [
                (
                    "rotate then replay",
                    &[Renew(Alice), CheckMailbox(Alice), ReplayAliceRefresh],
                ),
                (
                    "rotate then withdraw",
                    &[Renew(Alice), CheckMailbox(Alice), WithdrawAlice],
                ),
                (
                    "withdraw before refresh",
                    &[WithdrawAlice, RejectRefresh(Alice)],
                ),
            ];
            let retained_effects = [
                Restart,
                RejectBearer(Alice),
                RejectRefresh(Alice),
                CheckMailbox(Bob),
                Renew(Bob),
                CheckMailbox(Bob),
            ];
            for replay in ["first run", "replay"] {
                for (order, events) in orders {
                    let schedule = first_connections.into_iter().chain(
                        events
                            .iter()
                            .copied()
                            .chain(retained_effects)
                            .map(|event| (COLLISION_TICK, event)),
                    );
                    run(
                        &format!("{order}, {replay}"),
                        &TIME,
                        || Some(TIME.load(Ordering::SeqCst)),
                        schedule,
                    )
                    .await;
                }
            }
        })
        .await;
}
