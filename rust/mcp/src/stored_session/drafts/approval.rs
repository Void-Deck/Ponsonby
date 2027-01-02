// SPDX-License-Identifier: AGPL-3.0-only

//! Recheck the holder's exact saved draft before releasing an approval decision.

use super::{Access, Authority, Decision, DraftAuthority, DraftSource, Enrollment, Grant, Ledger};
use crate::{
    outbox::{
        Outbox, Scope,
        approval::{EnvelopeGrant, FreshDraft, ReviewedCopy, SentAuthority, SentCopy, SentStatus},
    },
    request_budget,
    session_ledger::hash_fields,
    stored_session::{Principal, RequestAuthority, StoredSearch},
};
use std::time::{Duration, Instant};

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
        let (authority, sent) = self.session.with_decision(|decision| {
            let decision = decision?;
            let sent = decision.account_mail?.sent_destination().cloned();
            self.with_send_grant(source, &decision, |enrollment, initial| {
                let ledger = Ledger::open(source.settings.uid, enrollment).ok()?;
                Some((
                    DraftAuthority {
                        session: self.session,
                        source,
                        enrollment: enrollment.clone(),
                        ledger,
                        initial,
                        access: Access::Read,
                        original: None,
                    },
                    sent,
                ))
            })
        })?;
        let current = || authority.current_grant().is_some();
        // A grant names a single private Sent folder, never a default to be
        // re-resolved on the fly. Refuse changed provider evidence before
        // preparing the review and again before releasing SMTP data.
        if let Some(expected) = &sent {
            let deadline = request_budget::before(Instant::now() + Duration::from_secs(10))?;
            if &self.imap.discover_sent_folder(deadline, current).ok()? != expected {
                return None;
            }
        }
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
                    let grant_revision = send_revision(&decision, pairing_generation)?;
                    if decision.account_mail?.sent_destination() != sent.as_ref() {
                        return None;
                    }
                    let destination;
                    let saved = if let Some(folder) = &sent {
                        destination = Scope {
                            folder: folder.path.clone(),
                            uid_validity: folder.uid_validity,
                            ..grant.scope.clone()
                        };
                        saved.with_sent_copy(SentCopy {
                            destination: &destination,
                            provider_id: folder.provider_id.as_deref(),
                            grant_revision: &grant_revision,
                            account: self.imap,
                            authority: &ReviewOnly,
                        })?
                    } else {
                        saved
                    };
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
                                saved: &saved,
                                now: self.session.request.now()?,
                            })
                        })
                        .flatten()
                })
            })
        })
    }

    /// A provider may delay any SMTP response. Recheck the claimed
    /// connection and local head before each credential or envelope write.
    pub(crate) fn with_envelope_grant(
        &self,
        expected: &EnvelopeGrant,
        pairing_generation: &str,
        release: impl FnOnce() -> Option<()>,
    ) -> Option<()> {
        let source = self.drafts?;
        self.session.with_decision(|decision| {
            let decision = decision?;
            if self.session.session_id != expected.session
                || send_revision(&decision, pairing_generation)? != expected.grant_revision
            {
                return None;
            }
            self.with_send_grant(source, &decision, |enrollment, grant| {
                if grant.scope != expected.scope || grant.enrollment_id != expected.enrollment {
                    return None;
                }
                Ledger::open(source.settings.uid, enrollment)
                    .ok()?
                    .with_head(&expected.root, |head| {
                        if head.as_ref() != Some(&expected.head) {
                            return None;
                        }
                        self.session.request.now()?;
                        release()
                    })?
            })
        })
    }

    /// Never hold the session or pairing locks over IMAP I/O. The filing
    /// adapter asks for both locks again before each nonblocking enqueue.
    pub(crate) fn file_reviewed_copy(
        &self,
        copy: ReviewedCopy,
        pairing_generation: &str,
        while_paired: impl Fn(&mut dyn FnMut() -> Option<()>) -> Option<()>,
    ) -> SentStatus {
        let Some(source) = self.drafts else {
            return SentStatus::NotSaved;
        };
        let enqueue = |write: Box<dyn FnOnce() -> Option<()> + '_>| {
            self.session.with_decision(|decision| {
                let decision = decision?;
                let sent = decision.account_mail?.sent_destination()?;
                if sent.path != copy.destination.folder
                    || sent.uid_validity != copy.destination.uid_validity
                    || sent.provider_id != copy.provider_id
                    || send_revision(&decision, pairing_generation)? != copy.grant_revision
                {
                    return None;
                }
                self.with_send_grant(source, &decision, |_, grant| {
                    if grant.scope.owner_id != copy.destination.owner_id
                        || grant.scope.mailbox_id != copy.destination.mailbox_id
                        || grant.scope.connection_id != copy.destination.connection_id
                    {
                        return None;
                    }
                    let mut action = Some(write);
                    while_paired(&mut || {
                        self.session.request.now()?;
                        request_budget::may_dispatch_write().then_some(())?;
                        action.take()?()
                    })
                })
            })
        };
        let destination = crate::imap::sent::Filing {
            destination: &copy.destination,
            provider_id: copy.provider_id.as_deref(),
            account: self.imap,
            current: &|| enqueue(Box::new(|| Some(()))).is_some(),
            enqueue: &enqueue,
        };
        destination.file(copy.message)
    }
}

fn send_revision(decision: &Decision<'_>, pairing_generation: &str) -> Option<String> {
    hash_fields(&[
        "ponsonby/outbox-send-grant/v1",
        decision.authorization_revision,
        pairing_generation,
    ])
    .ok()
}

// Snapshot construction already holds the live grant. This view may bind the
// destination into the signed review but can never release an APPEND.
struct ReviewOnly;

impl SentAuthority for ReviewOnly {
    fn current(&self) -> bool {
        request_budget::is_active()
    }
    fn enqueue(&self, _: Box<dyn FnOnce() -> Option<()> + '_>) -> Option<()> {
        None
    }
}
