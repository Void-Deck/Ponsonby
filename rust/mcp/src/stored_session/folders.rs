// SPDX-License-Identifier: AGPL-3.0-only

//! An old selection ledger can still describe a folder that contains drafts.
//! Keep its read lock through disclosure, and never through an IMAP operation.

use super::{Decision, FolderChoice, StoredSearch};
use crate::outbox::enrollment::Exclusions;

impl StoredSearch<'_> {
    pub(super) fn with_folders<'a, T>(
        &'a self,
        decision: &Decision<'_>,
        provide: impl FnOnce(Vec<&'a FolderChoice>) -> T,
    ) -> T {
        let session = self.session;
        if session.folders.is_empty()
            || decision.is_mail_blocked
            || session.folders != decision.folders
            || !session.request.inbox.scope.has_search_identity()
        {
            return provide(Vec::new());
        }
        if let Some(mailbox) = decision.account_mailbox {
            // The account decision already checked its policy and draft
            // history while holding the grant and account session locks.
            let folders = if self.imap.username == mailbox && session.request.now().is_some() {
                session.folders.iter().collect()
            } else {
                Vec::new()
            };
            return provide(folders);
        }
        let Some(source) = self.drafts else {
            return provide(Vec::new());
        };

        // Missing or incomplete history withholds only additional folders.
        // A late verification failure cannot trigger a second handoff.
        let mut pending = Some(provide);
        let mut delivered = None;
        let _ = source.settings.with_exclusions(
            decision.drafts.map(|grant| grant.enrollment),
            |excluded: &Exclusions| {
                let allowed = session
                    .folders
                    .iter()
                    .filter(|choice| {
                        !excluded.contains(choice.folder(), choice.provider_id.as_deref())
                    })
                    .collect();
                if session.request.now().is_some() {
                    delivered = pending.take().map(|callback| callback(allowed));
                }
            },
        );
        match pending {
            Some(fallback) => fallback(Vec::new()),
            None => delivered.expect("a completed selection returns its result"),
        }
    }
}
