// SPDX-License-Identifier: AGPL-3.0-only

//! One running approval store binds mailbox enrollment, review and delivery.
//! Only the explicit rehearsal build can use a loopback test sink.

mod browser;
mod landing;
pub(in crate::http) mod request;

use std::{
    collections::HashMap,
    io,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::Instant;

use super::{Endpoint, OwnerPasskeys};
use crate::{
    http::send_review::{PendingReview, ReviewSite, SendReview},
    outbox::approval::{ApprovalStorage, Cancellation, SmtpEndpoint},
};

pub(in crate::http) struct Approvals {
    site: ReviewSite,
    smtp: SmtpEndpoint,
    mode: Delivery,
    state: Arc<Mutex<State>>,
}

#[derive(Clone, Copy)]
enum Delivery {
    Mailcow {
        filing_enabled: bool,
    },
    #[cfg(feature = "approval-rehearsal")]
    Rehearsal,
}

impl Delivery {
    fn permits(self, account: &crate::session_ledger::accounts::AccountAccess) -> bool {
        let mail = &account.permissions.mail;
        match self {
            Self::Mailcow { filing_enabled } => {
                mail.approved_submission() && (filing_enabled || mail.sent_destination().is_none())
            }
            #[cfg(feature = "approval-rehearsal")]
            Self::Rehearsal => {
                request::fictional_sender(&account.mailbox) && !mail.approved_submission()
            }
        }
    }

    fn accepts(self, saved: &crate::outbox::approval::SavedDraft<'_>, mailbox: &str) -> bool {
        if saved.sender() != mailbox {
            return false;
        }
        match self {
            Self::Mailcow { .. } => true,
            #[cfg(feature = "approval-rehearsal")]
            Self::Rehearsal => request::fictional_draft(saved, mailbox),
        }
    }

    fn credential<'a>(
        self,
        account: &'a crate::session_ledger::accounts::AccountAccess,
    ) -> Option<crate::outbox::approval::SmtpCredential<'a>> {
        if !self.permits(account) {
            return None;
        }
        let password = match self {
            Self::Mailcow { .. } => account.password.as_str(),
            #[cfg(feature = "approval-rehearsal")]
            Self::Rehearsal => "fictional-sink-only",
        };
        crate::outbox::approval::SmtpCredential::new(&account.mailbox, password)
    }
}

struct State {
    storage: ApprovalStorage,
    requests: HashMap<Ticket, Slot>,
}

// Redeem a link once. The new ticket selects exactly one browser preview,
// never a mailbox session. Neither ticket can authorize a decision.
#[derive(PartialEq, Eq, Hash)]
enum Ticket {
    Link(String),
    Browser(String),
}

struct Preview {
    secret: [u8; 32],
    review: SendReview,
}

struct Slot {
    pending: Arc<Pending>,
    preview: Option<Box<Preview>>,
}

// Recover current grants, pairing and draft for every preview and decision.
// Never cache bearer tokens or IMAP passwords.
struct Pending {
    card: PendingReview,
    reference: String,
    holder: String,
    scope_owner: String,
    pairing_generation: String,
    subject: String,
    access_id: String,
    starts_at: i64,
    expires_at: i64,
    deadline: Instant,
}

impl Pending {
    fn current(&self, now: i64) -> bool {
        (self.starts_at..self.expires_at).contains(&now) && Instant::now() < self.deadline
    }

    // Only a pending reservation may be withdrawn. A claim or uncertain
    // submission keeps its durable protection against a second delivery.
    fn withdraw(&self, storage: &mut ApprovalStorage, now: i64) -> bool {
        storage
            .ledger()
            .cancel(
                self.card.id(),
                &self.scope_owner,
                now,
                Cancellation::Withdraw,
            )
            .is_ok()
    }
}

impl State {
    fn retain_pairing(&mut self, holder: &str, generation: &str, now: i64) {
        self.requests.retain(|_, slot| {
            let pending = &slot.pending;
            pending.holder != holder
                || pending.pairing_generation == generation
                || !pending.withdraw(&mut self.storage, now)
        });
    }

    fn has_room(&mut self, holder: &str, now: i64) -> bool {
        self.requests
            .retain(|_, request| request.pending.current(now));
        self.requests.len() < 32
            && self
                .requests
                .values()
                .filter(|r| r.pending.holder == holder)
                .count()
                < 4
    }

    fn insert(&mut self, pending: Pending, now: i64) -> Option<()> {
        let ticket = Ticket::Link(pending.card.locator().to_owned());
        if !pending.current(now)
            || !self.has_room(&pending.holder, now)
            || self.requests.contains_key(&ticket)
        {
            return None;
        }
        self.requests.insert(
            ticket,
            Slot {
                pending: Arc::new(pending),
                preview: None,
            },
        );
        Some(())
    }
}

impl Approvals {
    fn retire(&self, ticket: &Ticket, pending: &Arc<Pending>, now: i64) {
        if let Ok(mut state) = self.state.try_lock()
            && state
                .requests
                .get(ticket)
                .is_some_and(|s| Arc::ptr_eq(&s.pending, pending))
            && pending.withdraw(&mut state.storage, now)
        {
            state.requests.remove(ticket);
        }
    }

    // Keep the checkpoint alive across shutdown, without retaining the
    // endpoint. Only a clean drain may make the ledger reusable on restart.
    pub(in crate::http) fn checkpoint(&self) -> impl FnOnce() -> io::Result<()> + use<> {
        let state = self.state.clone();
        move || {
            Arc::into_inner(state)
                .and_then(|s| s.into_inner().ok())
                .and_then(|s| s.storage.shutdown().ok())
                .ok_or_else(|| io::Error::other("Approval checkpoint unavailable."))
        }
    }
}

impl Endpoint {
    pub(in crate::http) fn sending_enabled(&self) -> bool {
        self.approvals
            .as_ref()
            .is_some_and(|a| matches!(a.mode, Delivery::Mailcow { .. }))
    }

    pub(in crate::http) fn sent_filing_enabled(&self) -> bool {
        self.approvals.as_ref().is_some_and(|a| {
            matches!(
                a.mode,
                Delivery::Mailcow {
                    filing_enabled: true
                }
            )
        })
    }

    pub(in crate::http) fn enable_approved_sending(
        &mut self,
        state: &Path,
        anchor: &Path,
        link: &Path,
        relay_uid: u32,
        filing_enabled: bool,
    ) -> Option<()> {
        let imap = &self.config.imap;
        let smtp = SmtpEndpoint::via_mailcow_link(
            &imap.server_name,
            link,
            relay_uid,
            &imap.roots,
            Duration::from_secs(15),
        )?;
        self.start_approvals(state, anchor, smtp, Delivery::Mailcow { filing_enabled })
    }

    #[cfg(feature = "approval-rehearsal")]
    pub(in crate::http) fn enable_approval_rehearsal(
        &mut self,
        state: &Path,
        anchor: &Path,
        port: u16,
    ) -> Option<()> {
        let config = &self.config;
        if config.issuer != "https://sign-in.example.test"
            || config.resource != "https://mcp.example.test/mcp"
            || config.browser.as_ref()?.origin != "https://mailcow.example.test"
            || port < 1024
        {
            return None;
        }
        let sink = SmtpEndpoint::new(
            "mailcow.example.test",
            port,
            &config.imap.roots,
            Duration::from_secs(5),
        )?;
        self.start_approvals(state, anchor, sink, Delivery::Rehearsal)
    }

    fn start_approvals(
        &mut self,
        state: &Path,
        anchor: &Path,
        smtp: SmtpEndpoint,
        mode: Delivery,
    ) -> Option<()> {
        let config = &self.config;
        if !self.sessions.mailbox_owners()
            || config.browser.is_none()
            || self.owner_passkeys.is_some()
            || self.approvals.is_some()
            || !state.is_absolute()
            || !anchor.is_absolute()
        {
            return None;
        }
        // Real decisions use the website. A compatibility test or trusted
        // widget does not authorize an embedded decision.
        let site = ReviewSite::new(&config.issuer, &config.resource, None).ok()?;
        let storage = ApprovalStorage::open(state, anchor, config.uid).ok()?;
        self.owner_passkeys = Some(OwnerPasskeys {
            store: storage.shared_pairings(),
            logins: Mutex::default(),
        });
        self.approvals = Some(Approvals {
            site,
            smtp,
            mode,
            state: Arc::new(Mutex::new(State {
                storage,
                requests: HashMap::new(),
            })),
        });
        Some(())
    }
}
