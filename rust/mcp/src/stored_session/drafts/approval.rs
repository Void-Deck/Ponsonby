// SPDX-License-Identifier: AGPL-3.0-only

//! Recheck the holder's exact saved draft before releasing an approval decision.

use super::{Access, Authority, Decision, DraftAuthority, DraftSource, Enrollment, Grant, Ledger};
use crate::{
    outbox::{Outbox, approval::FreshDraft},
    session_ledger::hash_fields,
    stored_session::{Principal, RequestAuthority, StoredSearch},
};

impl StoredSearch<'_> {
    fn with_send_grant<T>(
        &self,
        source: &DraftSource<'_>,
        decision: &Decision<'_>,
        use_grant: impl FnOnce(&Enrollment, Grant) -> Option<T>,
    ) -> Option<T> {
        let request = &self.session.request;
        if request.principal != Principal::Account
            || !matches!(request.authority, RequestAuthority::Bearer(_))
            || !request.inbox.sessions.mailbox_owners()
            || !source.settings.mailbox_owners
        {
            return None;
        }
        let mailbox = decision.account_mailbox?;
        let destination = decision.account_mail?.send_request_destination()?;
        if mailbox != self.imap.username {
            return None;
        }
        source.with_grant(self.session, decision, |enrollment, grant| {
            let scope = &enrollment.scope;
            let same_destination = scope.connection_id == request.inbox.scope.connection_id
                && scope.folder == destination.path
                && scope.uid_validity == destination.uid_validity
                && enrollment.provider_id == destination.provider_id;
            if !same_destination || !grant.read_drafts || !grant.write_drafts {
                return None;
            }
            use_grant(enrollment, grant)
        })
    }

    /// Local discovery check. The caller separately checks pairing and enablement.
    pub(crate) fn send_draft_identity(&self) -> Option<(String, String, String)> {
        self.with_send_draft_identity(|owner, connection, session| {
            Some((owner.to_owned(), connection.to_owned(), session.to_owned()))
        })
    }

    pub(crate) fn with_send_draft_identity<T>(
        &self,
        use_identity: impl FnOnce(&str, &str, &str) -> Option<T>,
    ) -> Option<T> {
        self.session
            .with_decision(|decision| self.with_current_send_identity(&decision?, use_identity))
    }

    pub(in crate::stored_session) fn with_current_send_identity<T>(
        &self,
        decision: &Decision<'_>,
        use_identity: impl FnOnce(&str, &str, &str) -> Option<T>,
    ) -> Option<T> {
        let source = self.drafts?;
        self.with_send_grant(source, decision, |enrollment, grant| {
            Ledger::open(source.settings.uid, enrollment).ok()?;
            self.session.request.now()?;
            use_identity(
                &grant.scope.owner_id,
                &grant.scope.connection_id,
                &self.session.session_id,
            )
        })
    }

    /// The pairing generation comes from the caller's live pairing guard. The
    /// callback must stay synchronous and local with no re-entry into these stores.
    pub(crate) fn with_send_draft<T>(
        &self,
        reference: &str,
        pairing_generation: &str,
        use_draft: impl FnOnce(FreshDraft<'_>) -> Option<T>,
    ) -> Option<T> {
        if !(1..=512).contains(&pairing_generation.len()) {
            return None;
        }
        let source = self.drafts?;
        let authority = self.session.with_decision(|decision| {
            self.with_send_grant(source, &decision?, |enrollment, initial| {
                let ledger = Ledger::open(source.settings.uid, enrollment).ok()?;
                Some(DraftAuthority {
                    session: self.session,
                    source,
                    enrollment: enrollment.clone(),
                    ledger,
                    initial,
                    access: Access::Read,
                    original: None,
                })
            })
        })?;
        let current = || authority.current_grant().is_some();
        let mut mailbox = self.imap.draft_mailbox(
            authority.enrollment.provider_id.as_deref(),
            &current,
            &authority,
        );
        let outbox = Outbox::new(
            authority.initial.scope.clone(),
            self.imap.username.to_owned(),
            authority.enrollment.key,
            authority.initial.enrollment_id.clone(),
            &authority,
        )?;
        outbox.with_saved_draft(&mut mailbox, reference, |observed, saved| {
            self.session.with_decision(|decision| {
                let decision = decision?;
                self.with_send_grant(source, &decision, |enrollment, grant| {
                    if !authority.matches_grant(enrollment, &grant) {
                        return None;
                    }
                    let grant_revision = hash_fields(&[
                        "ponsonby/outbox-send-grant/v1",
                        decision.authorization_revision,
                        pairing_generation,
                    ])
                    .ok()?;
                    authority
                        .ledger
                        .with_head(reference, |head| {
                            if head.as_ref() != Some(observed) {
                                return None;
                            }
                            use_draft(FreshDraft {
                                scope: &grant.scope,
                                session_id: &self.session.session_id,
                                enrollment_id: &grant.enrollment_id,
                                grant_revision: &grant_revision,
                                saved,
                                now: self.session.request.now()?,
                            })
                        })
                        .flatten()
                })
            })
        })
    }
}
