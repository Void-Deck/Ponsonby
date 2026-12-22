// SPDX-License-Identifier: AGPL-3.0-only

//! One scan across all permitted literal fields of a verified mailbox.

use super::{
    Identities, SelectedMailbox,
    search::{BODY_SCAN_BUDGET, WINDOW},
    valid_limit,
};
use crate::{
    imap::{ImapAccount, SearchPage, body::BodyFailure, private_folder::PrivateFolder},
    inbox_grants::{InboxGrants, SearchField},
    inbox_listing::{FIELDS, InboxRow, InboxUnavailable},
    universal_search::{TextRequest, searchable},
};
use std::time::Duration;

impl ImapAccount<'_> {
    /// A trusted caller verifies the exact folder identity and checks the
    /// grant during the scan and at disclosure. No query goes to the server.
    /// Supply monotonic elapsed time since before opening the connection.
    pub fn search_text(
        &self,
        request: TextRequest<'_>,
        grants: &InboxGrants,
        still_current: impl Fn() -> bool,
        elapsed: impl Fn() -> Duration,
    ) -> Result<SearchPage, InboxUnavailable> {
        match request.folder {
            crate::universal_search::Folder::Inbox => {
                self.scan_text(request, None, grants, still_current, elapsed)
            }
            crate::universal_search::Folder::Private { .. } => {
                self.search_private_text(request, None, grants, still_current, elapsed)
            }
        }
    }

    /// Verify a private folder on the same authenticated IMAP connection
    /// before reading and before returning. The trusted host binds this
    /// request to the enrolled account and checks current policy, consent
    /// and all draft exclusions in `still_current` and at disclosure.
    pub fn search_private_text(
        &self,
        request: TextRequest<'_>,
        provider_id: Option<&str>,
        grants: &InboxGrants,
        still_current: impl Fn() -> bool,
        elapsed: impl Fn() -> Duration,
    ) -> Result<SearchPage, InboxUnavailable> {
        if !matches!(
            request.folder,
            crate::universal_search::Folder::Private { .. }
        ) {
            return Err(InboxUnavailable);
        }
        let private = PrivateFolder {
            owner: self.username,
            provider_id,
        };
        self.scan_text(request, Some(private), grants, still_current, elapsed)
    }

    fn scan_text(
        &self,
        request: TextRequest<'_>,
        private: Option<PrivateFolder<'_>>,
        grants: &InboxGrants,
        still_current: impl Fn() -> bool,
        elapsed: impl Fn() -> Duration,
    ) -> Result<SearchPage, InboxUnavailable> {
        if !valid_limit(request.limit)
            || !request.valid()
            || !searchable(grants)
            || !still_current()
        {
            return Err(InboxUnavailable);
        }
        let session = self.login().map_err(|_| InboxUnavailable)?;
        let (mut mailbox, candidates) = SelectedMailbox::open_folder(
            session,
            request.folder,
            private,
            request.before,
            WINDOW,
            &still_current,
        )
        .map_err(|_| InboxUnavailable)?;
        let needle = request.query.to_lowercase();
        let fields = FIELDS
            .into_iter()
            .filter(|&f| grants.lists(f))
            .collect::<Vec<_>>();
        let mut remaining = candidates.iter().rev();
        let mut page = SearchPage {
            uid_validity: mailbox.epoch.get(),
            messages: Vec::new(),
            next_before_uid: None,
            incomplete: false,
        };
        let search_body = grants.searches(SearchField::Body);
        // Read no more rows per batch than fit the page. Never search
        // through display-only fields or download a body after a visible hit.
        'scan: while page.messages.len() < request.limit {
            let batch = remaining
                .by_ref()
                .take(request.limit - page.messages.len())
                .map(|(&n, &uid)| (n, uid))
                .collect::<Identities>();
            if batch.is_empty() {
                break;
            }
            let rows = mailbox
                .read_fields(&batch, &fields)
                .map_err(|_| InboxUnavailable)?;
            for ((&sequence, &uid), row) in batch.iter().rev().zip(rows) {
                let mut hit = matches_text(&row, grants, &needle);
                if !hit && search_body {
                    let before_fetch = || {
                        if !still_current() {
                            return Err(BodyFailure::Unavailable);
                        }
                        if page.next_before_uid.is_some() && elapsed() >= BODY_SCAN_BUDGET {
                            return Err(BodyFailure::Paused);
                        }
                        Ok(())
                    };
                    match mailbox.body_text(uid, sequence, &before_fetch) {
                        Ok(text) => hit = text.to_lowercase().contains(&needle),
                        Err(BodyFailure::Unreadable) => page.incomplete = true,
                        Err(BodyFailure::Paused) => {
                            page.incomplete = true;
                            break 'scan;
                        }
                        Err(BodyFailure::Unavailable) => return Err(InboxUnavailable),
                    }
                }
                if hit {
                    page.messages.push(row);
                }
                page.next_before_uid = (sequence.get() > 1).then_some(uid.get());
            }
        }
        mailbox.confirm().map_err(|_| InboxUnavailable)?;
        if !still_current() {
            return Err(InboxUnavailable);
        }
        page.incomplete |= page.next_before_uid.is_some() && page.messages.len() < request.limit;
        Ok(page)
    }
}

fn matches_text(row: &InboxRow, grants: &InboxGrants, needle: &str) -> bool {
    [
        (SearchField::From, &row.from),
        (SearchField::Subject, &row.subject),
        (SearchField::Preview, &row.preview),
    ]
    .into_iter()
    .any(|(field, value)| {
        grants.searches(field)
            && value
                .as_ref()
                .is_some_and(|s| s.to_lowercase().contains(needle))
    })
}
