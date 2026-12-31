// SPDX-License-Identifier: AGPL-3.0-only

//! Discover the live session's managed drafts through its qualified IMAPS adapter.

use super::{Access, Authority, DraftAuthority, Ledger, Outbox, StoredSession};
use crate::{
    imap::ImapAccount,
    outbox::discovery::{DiscoveryError, DraftPage, DraftPageRequest},
};

impl StoredSession<'_> {
    /// Hand off a managed metadata page while the session and returned heads
    /// are current. The caller supplies this session's trusted IMAP account.
    /// The handoff must stay local and may not re-enter the session or ledger.
    pub fn with_managed_draft_page<T>(
        &self,
        provider: &ImapAccount<'_>,
        request: DraftPageRequest<'_>,
        release: impl FnOnce(DraftPage) -> T,
    ) -> Result<T, DiscoveryError> {
        use DiscoveryError::Unavailable;

        let source = self.request.drafts.ok_or(Unavailable)?;
        let authority = self.with_decision(|decision| {
            let decision = decision?;
            let username = decision
                .account_mailbox
                .unwrap_or(source.settings.imap_user);
            if provider.username != username {
                return None;
            }
            source.with_grant(self, &decision, |enrollment, initial| {
                if !initial.read_drafts {
                    return None;
                }
                let ledger = Ledger::open(source.settings.uid, enrollment).ok()?;
                let now = self.request.now()?;
                Some((
                    DraftAuthority {
                        session: self,
                        source,
                        enrollment: enrollment.clone(),
                        ledger,
                        initial,
                        access: Access::Read,
                        original: None,
                    },
                    now,
                ))
            })
        });
        let (authority, now) = authority.ok_or(Unavailable)?;
        let current = || authority.current_grant().is_some();
        let mut mailbox = provider.draft_mailbox(
            authority.enrollment.provider_id.as_deref(),
            &current,
            &authority,
        );
        let outbox = Outbox::new(
            authority.initial.scope.clone(),
            provider.username.to_owned(),
            authority.enrollment.key,
            authority.initial.enrollment_id.clone(),
            &authority,
        )
        .ok_or(Unavailable)?;
        let (page, grant, heads) =
            outbox.discover_verified(&mut mailbox, request, now, &self.session_id)?;
        let mut released = None;
        authority.with_grant(&grant, || {
            authority.ledger.with_discovery_heads(&heads, || {
                self.request.now()?;
                released = Some(release(page));
                Some(())
            })
        });
        released.ok_or(Unavailable)
    }
}
