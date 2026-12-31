// SPDX-License-Identifier: AGPL-3.0-only

//! Resolve an opaque message under the current session before touching IMAP.

use super::{Decision, FolderChoice, StoredSearch};
use crate::{
    get_message::{BodyGrant, InboxAccess},
    imap::SelectedSection,
    message_body::MessageBody,
};

impl StoredSearch<'_> {
    fn with_body<T>(&self, reference: &str, provide: impl FnOnce(Option<BodyGrant>) -> T) -> T {
        self.session.with_decision(|current| {
            let Some(decision) = current else {
                return provide(None);
            };
            self.with_resolved_body(&decision, reference, provide)
        })
    }

    pub(super) fn with_resolved_body<T>(
        &self,
        decision: &Decision<'_>,
        reference: &str,
        provide: impl FnOnce(Option<BodyGrant>) -> T,
    ) -> T {
        let grant = &decision.grant;
        let scope = &grant.identity.inbox;
        if let Ok(inbox) = scope.resolve_body(
            grant.reference_key,
            reference,
            grant.revision,
            grant.permissions.clone(),
        ) {
            return provide(Some(inbox));
        }
        self.with_folders(decision, |choices| {
            let resolved = choices.into_iter().find_map(|choice| {
                if !choice.permissions.can_open_body() {
                    return None;
                }
                // Universal search has its own session binding. Both kinds
                // of reference must identify the same current private target.
                let key = [choice.listing_folder(), choice.folder()]
                    .into_iter()
                    .find_map(|folder| {
                        folder.resolve_reference(scope, grant.reference_key, reference)
                    })?;
                Some(BodyGrant {
                    key,
                    folder_binding: Some(choice.binding.clone()),
                    mailbox_id: scope.mailbox_id.to_owned(),
                    revision: grant.revision.to_owned(),
                    permissions: choice.permissions.clone(),
                })
            });
            provide(resolved)
        })
    }

    fn can_open(&self, target: &FolderChoice) -> bool {
        self.session.with_decision(|current| {
            current.is_some_and(|decision| {
                self.with_folders(&decision, |choices| {
                    target.permissions.can_open_body() && choices.contains(&target)
                })
            })
        })
    }
}

impl<'a> InboxAccess for StoredSearch<'a> {
    type Section = SelectedSection<'a>;

    fn resolve_body(&self, reference: &str) -> Option<BodyGrant> {
        self.with_body(reference, |current| current)
    }

    fn open_body(&self, grant: &BodyGrant) -> Option<(Self::Section, MessageBody)> {
        let Some(binding) = &grant.folder_binding else {
            return self.imap.open_body(grant.key).ok();
        };
        let target = self
            .session
            .folders
            .iter()
            .find(|choice| &choice.binding == binding)?;
        self.imap
            .open_private_body(
                grant.key,
                target.folder(),
                target.provider_id.as_deref(),
                || self.can_open(target),
            )
            .ok()
    }

    fn release(&self, reference: &str, enqueue: impl FnOnce(Option<BodyGrant>)) {
        self.with_body(reference, enqueue);
    }
}
