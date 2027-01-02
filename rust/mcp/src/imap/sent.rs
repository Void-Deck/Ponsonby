// SPDX-License-Identifier: AGPL-3.0-only

//! File a single private copy after the SMTP receipt is durable.

use std::{
    cell::Cell,
    net::Ipv4Addr,
    time::{Duration, Instant},
};

use imap_next::imap_types::{
    command::CommandBody,
    flag::Flag,
    response::{Code, Data},
};
use rustls::pki_types::ServerName;

use super::{
    AppendAuthority, Examination, ImapAccount, MessageUnavailable, PrivateFolder, Reply, Session,
    draft::wire_path, examine_folder, mailbox_login, valid_object_id,
};
use crate::outbox::Scope;

/// Host evidence for the exact opted-in destination and a provider that does
/// not already file sent mail. Neither a tool nor its arguments select this.
pub struct SentCopy<'a> {
    pub destination: &'a Scope,
    pub provider_id: Option<&'a str>,
    pub grant_revision: &'a str,
    pub account: &'a ImapAccount<'a>,
    pub authority: &'a dyn SentAuthority,
}

/// Check the live connection, grant generation, folder binding and provider policy.
pub trait SentAuthority: Sync {
    fn current(&self) -> bool;
    /// Recheck under the grant lock and enqueue only while still authorized.
    /// Withhold the closure and return None on denial. Never retry a write.
    fn enqueue(&self, write: Box<dyn FnOnce() -> Option<()> + '_>) -> Option<()>;
}

/// A filing failure cannot reverse acceptance or authorize a second submission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SentStatus {
    Saved,
    NotSaved,
    Unknown,
}

impl SentCopy<'_> {
    pub(crate) fn valid_for(&self, sender: &str) -> bool {
        let account = self.account;
        self.destination.is_valid()
            && (1..=512).contains(&self.grant_revision.len())
            && self
                .provider_id
                .is_none_or(|id| valid_object_id(id.as_bytes()))
            && account.username == sender
            && mailbox_login(sender)
            && account.address.ip() == Ipv4Addr::LOCALHOST
            && account.address.port() != 0
            && matches!(
                ServerName::try_from(account.server_name),
                Ok(ServerName::DnsName(_))
            )
            && !account.roots.is_empty()
            && (1..=1024).contains(&account.password.len())
            && !account.password.chars().any(char::is_control)
            && self.authority.current()
    }

    pub(crate) fn matches(&self, draft: &Scope, grant_revision: &str) -> bool {
        let sent = self.destination;
        sent.owner_id == draft.owner_id
            && sent.connection_id == draft.connection_id
            && sent.mailbox_id == draft.mailbox_id
            && !sent.folder.eq_ignore_ascii_case(&draft.folder)
            && self.grant_revision == grant_revision
            && self.authority.current()
    }

    pub(crate) fn file(&self, message: Vec<u8>) -> SentStatus {
        Filing {
            destination: self.destination,
            provider_id: self.provider_id,
            account: self.account,
            current: &|| self.authority.current(),
            enqueue: &|write| self.authority.enqueue(write),
        }
        .file(message)
    }
}

// A blocking reader keeps its consent checks on the current request thread.
// The standalone adapter also uses this same single-attempt IMAP path.
type Enqueue<'a> = dyn for<'b> Fn(Box<dyn FnOnce() -> Option<()> + 'b>) -> Option<()> + 'a;
pub(crate) struct Filing<'a> {
    pub(crate) destination: &'a Scope,
    pub(crate) provider_id: Option<&'a str>,
    pub(crate) account: &'a ImapAccount<'a>,
    pub(crate) current: &'a dyn Fn() -> bool,
    pub(crate) enqueue: &'a Enqueue<'a>,
}

impl Filing<'_> {
    fn select(&self, path: &str) -> Result<Session, MessageUnavailable> {
        let current = self.current;
        current().then_some(()).ok_or(MessageUnavailable)?;
        let account = self.account;
        let mut session = Session::login_before(
            account.address,
            account.server_name,
            account.roots,
            account.username,
            account.password,
            Instant::now() + Duration::from_secs(10),
        )?;
        session.guard_private_selection();
        PrivateFolder {
            owner: account.username,
            provider_id: self.provider_id,
        }
        .verify_sent(&mut session, path, &current)?;
        current().then_some(()).ok_or(MessageUnavailable)?;
        examine_folder(
            &mut session,
            path,
            Some(self.destination.uid_validity),
            self.provider_id,
            Examination::Initial,
        )?;
        session.require_no_pending_response()?;
        Ok(session)
    }

    pub(crate) fn file(&self, message: Vec<u8>) -> SentStatus {
        let path = wire_path(&self.destination.folder);
        let Ok(mut session) = self.select(&path) else {
            return SentStatus::NotSaved;
        };
        let Ok(command) = CommandBody::append(path, vec![Flag::Seen], None, message) else {
            return SentStatus::NotSaved;
        };
        let gate = FilingGate {
            filing: self,
            phase: Cell::new(AppendPhase::Ready),
        };
        let result = session.authorized_append(command, &gate, |reply| match reply {
            Reply::Complete(Some(Code::AppendUid { uid_validity, .. }))
                if uid_validity == self.destination.uid_validity =>
            {
                Ok(())
            }
            Reply::Data(Data::Exists(_) | Data::Recent(_)) | Reply::Untagged(None) => Ok(()),
            _ => Err(MessageUnavailable),
        });
        match result {
            Ok(()) => SentStatus::Saved,
            Err(_) if gate.phase.get() == AppendPhase::MessageReleased => SentStatus::Unknown,
            Err(_) => SentStatus::NotSaved,
        }
    }
}

// This APPEND uses a modified UTF-7 mailbox and one synchronizing literal.
// imap-next emits the command line first and holds all message bytes until
// the continuation. Only the second release can leave a copy at the server.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AppendPhase {
    Ready,
    WaitingForContinuation,
    MessageReleased,
}

struct FilingGate<'a> {
    filing: &'a Filing<'a>,
    phase: Cell<AppendPhase>,
}

impl AppendAuthority for FilingGate<'_> {
    fn enqueue(&self, write: Box<dyn FnOnce() -> Option<()> + '_>) -> Option<()> {
        (self.filing.current)().then_some(())?;
        (self.filing.enqueue)(write)
    }

    fn begin_output(&self) -> super::AppendOutput {
        match self.phase.get() {
            AppendPhase::Ready => {
                self.phase.set(AppendPhase::WaitingForContinuation);
                super::AppendOutput::Preamble
            }
            AppendPhase::WaitingForContinuation | AppendPhase::MessageReleased => {
                self.phase.set(AppendPhase::MessageReleased);
                super::AppendOutput::Mutation
            }
        }
    }
}
