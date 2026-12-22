// SPDX-License-Identifier: AGPL-3.0-only

use super::{FolderChoice, StoredSearch};
use crate::{
    discovery::DiscoveryAccess,
    imap::{SearchPage, SearchRequest},
    inbox_grants::InboxGrants,
    inbox_listing::{InboxPage, ListingGrant, ListingSource, PageRequest},
    inbox_reference::InboxScope,
    list_messages::ListAccess,
    search_messages::{FolderSearchAccess, SearchFolder, SearchSnapshot},
    universal_search::Folder,
};

pub(crate) struct StoredListing<'a> {
    access: &'a StoredSearch<'a>,
    private: Option<&'a FolderChoice>,
}

impl StoredSearch<'_> {
    pub(crate) fn listing(&self, key: &str) -> StoredListing<'_> {
        // The page handler compares the requested key with this fixed target
        // before grant lookup. An unknown key cannot fall back to INBOX.
        let private = self
            .session
            .folders
            .iter()
            .find(|choice| choice.folder().key() == key);
        StoredListing {
            access: self,
            private,
        }
    }
}

impl StoredListing<'_> {
    fn grant(&self, permissions: InboxGrants) -> ListingGrant<'_> {
        ListingGrant {
            scope: InboxScope {
                ..self.access.session.request.inbox.scope
            },
            revision: self
                .private
                .map_or(&self.access.session.operator_revision, |folder| {
                    &folder.list_revision
                }),
            permissions,
        }
    }

    fn with_grant<'a, T>(&'a self, check: impl FnOnce(Option<ListingGrant<'a>>) -> T) -> T {
        self.access.session.with_decision(|current| {
            let Some(decision) = current else {
                return check(None);
            };
            let Some(target) = self.private else {
                return check(Some(self.grant(decision.grant.permissions)));
            };
            self.access.with_folders(&decision, |folders| {
                check(
                    folders
                        .contains(&target)
                        .then(|| self.grant(target.permissions.clone())),
                )
            })
        })
    }
}

impl StoredSearch<'_> {
    fn with_search_folders<'a, T>(
        &'a self,
        selection: &str,
        check: impl FnOnce(Option<SearchSnapshot<'a>>) -> T,
    ) -> T {
        self.session.with_decision(|current| {
            let Some(decision) = current else {
                return check(None);
            };
            let mut snapshot = SearchSnapshot {
                scope: InboxScope {
                    ..self.session.request.inbox.scope
                },
                folders: Vec::new(),
            };
            if matches!(selection, "INBOX" | "all")
                && let Some(epoch) = decision.search_epoch
                && let Ok(revision) = serde_json::to_string(&(decision.operator_revision, epoch))
            {
                snapshot.folders.push(SearchFolder {
                    folder: Folder::Inbox,
                    revision: revision.into(),
                    permissions: decision.grant.permissions.clone(),
                });
            }
            if selection == "INBOX" {
                return check(Some(snapshot));
            }
            self.with_folders(&decision, |folders| {
                snapshot.folders.extend(
                    folders
                        .into_iter()
                        .filter(|choice| {
                            selection == "all" || selection == choice.listing_folder().key()
                        })
                        .map(|choice| SearchFolder {
                            folder: choice.listing_folder(),
                            revision: choice.list_revision.as_str().into(),
                            permissions: choice.permissions.clone(),
                        }),
                );
                check(self.session.request.now().map(|_| snapshot))
            })
        })
    }
}

impl FolderSearchAccess for StoredSearch<'_> {
    fn current_folders(&self, selection: &str) -> Option<SearchSnapshot<'_>> {
        self.with_search_folders(selection, |snapshot| snapshot)
    }

    fn search_folder(
        &self,
        folder: Folder<'_>,
        request: SearchRequest<'_>,
        grants: &InboxGrants,
        still_current: impl Fn() -> bool,
    ) -> Option<SearchPage> {
        match folder {
            Folder::Inbox => self.imap.search_page(request, grants, still_current).ok(),
            Folder::Private { .. } => {
                let choice = self.session.folders.iter().find(|choice| {
                    choice.listing_folder() == folder && &choice.permissions == grants
                })?;
                self.imap
                    .search_private_page(
                        folder,
                        choice.provider_id.as_deref(),
                        request,
                        grants,
                        still_current,
                    )
                    .ok()
            }
        }
    }

    fn release_folders(&self, selection: &str, enqueue: impl FnOnce(Option<SearchSnapshot<'_>>)) {
        self.with_search_folders(selection, enqueue);
    }
}

impl ListingSource for StoredListing<'_> {
    fn folder(&self) -> Folder<'_> {
        self.private
            .map_or(Folder::Inbox, FolderChoice::listing_folder)
    }

    fn current_grant(&self) -> Option<ListingGrant<'_>> {
        self.with_grant(|current| current)
    }

    fn read_page(&self, request: PageRequest<'_>) -> Option<InboxPage> {
        match self.private {
            None => self.access.imap.read_page(request).ok(),
            Some(target) => self
                .access
                .imap
                .read_private_page(
                    request,
                    target.listing_folder(),
                    target.provider_id.as_deref(),
                    || self.current_grant().is_some(),
                )
                .ok(),
        }
    }
}

impl ListAccess for StoredListing<'_> {
    fn release_page(&self, enqueue: impl FnOnce(Option<ListingGrant<'_>>)) {
        self.with_grant(enqueue);
    }
}

impl DiscoveryAccess for StoredListing<'_> {
    fn release_tools(&self, enqueue: impl FnOnce(Option<&InboxGrants>)) {
        self.with_grant(|current| enqueue(current.as_ref().map(|grant| &grant.permissions)));
    }
}
