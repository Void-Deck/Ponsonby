// SPDX-License-Identifier: AGPL-3.0-only

//! Authenticated search of approved folders, one folder per page.

use std::{borrow::Cow, fmt, num::NonZeroU32};

use serde::Serialize;
use serde_json::Value;

use crate::{
    RequestBody,
    imap::{SearchPage, SearchRequest},
    inbox_grants::{InboxGrants, SearchField},
    inbox_listing::{
        Continuation, ListedMessage, ListedPage, ListingGrant, PageRows, random_nonce,
    },
    inbox_reference::{InboxScope, Purpose, SearchBinding},
    mail_page::{PageCall, PageOptions},
    mail_read::MessageKey,
    protocol::Revision,
    universal_search::Folder,
};

pub struct SearchGrant<'a> {
    pub inbox: ListingGrant<'a>,
    pub epoch: String,
}

/// All three operations refer to one authenticated request. Check current
/// rights between fetches and hold the final decision until enqueue returns.
pub trait SearchAccess {
    fn current_search(&self) -> Option<SearchGrant<'_>>;
    fn search_page(
        &self,
        request: SearchRequest<'_>,
        grants: &InboxGrants,
        still_current: impl Fn() -> bool,
    ) -> Option<SearchPage>;
    fn release_search(&self, enqueue: impl FnOnce(Option<SearchGrant<'_>>));
}

pub(crate) trait FolderSearchAccess {
    fn current_folders(&self, selection: &str) -> Option<SearchSnapshot<'_>>;
    fn search_folder(
        &self,
        folder: Folder<'_>,
        request: SearchRequest<'_>,
        grants: &InboxGrants,
        still_current: impl Fn() -> bool,
    ) -> Option<SearchPage>;
    fn release_folders(&self, selection: &str, enqueue: impl FnOnce(Option<SearchSnapshot<'_>>));
}

#[derive(PartialEq, Eq)]
pub(crate) struct SearchSnapshot<'a> {
    pub scope: InboxScope<'a>,
    pub folders: Vec<SearchFolder<'a>>,
}

pub(crate) struct SearchFolder<'a> {
    pub folder: Folder<'a>,
    pub revision: Cow<'a, str>,
    pub permissions: InboxGrants,
}

impl PartialEq for SearchFolder<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.folder == other.folder
            && self.revision == other.revision
            && self.permissions.masks() == other.permissions.masks()
            && self.permissions.can_open_body() == other.permissions.can_open_body()
    }
}

impl Eq for SearchFolder<'_> {}

impl SearchFolder<'_> {
    fn folder_binding(&self) -> Option<&str> {
        match self.folder {
            Folder::Inbox => None,
            Folder::Private { binding, .. } => Some(binding),
        }
    }

    fn search_binding(&self, field: &'static str, query: &str, context: &str) -> SearchBinding {
        SearchBinding {
            revision: self.revision.to_string(),
            field,
            query: query.to_owned(),
            context: context.to_owned(),
        }
    }
}

struct InboxOnly<'a, A>(&'a A);

impl<A: SearchAccess> FolderSearchAccess for InboxOnly<'_, A> {
    fn current_folders(&self, _selection: &str) -> Option<SearchSnapshot<'_>> {
        self.0.current_search()?.snapshot()
    }

    fn search_folder(
        &self,
        folder: Folder<'_>,
        request: SearchRequest<'_>,
        grants: &InboxGrants,
        still_current: impl Fn() -> bool,
    ) -> Option<SearchPage> {
        (folder == Folder::Inbox).then_some(())?;
        self.0.search_page(request, grants, still_current)
    }

    fn release_folders(&self, _selection: &str, enqueue: impl FnOnce(Option<SearchSnapshot<'_>>)) {
        self.0
            .release_search(|current| enqueue(current.and_then(SearchGrant::snapshot)));
    }
}

impl<'a> SearchGrant<'a> {
    fn snapshot(self) -> Option<SearchSnapshot<'a>> {
        if self.epoch.is_empty() || self.inbox.revision.is_empty() {
            return None;
        }
        Some(SearchSnapshot {
            scope: self.inbox.scope,
            folders: vec![SearchFolder {
                folder: Folder::Inbox,
                revision: serde_json::to_string(&(self.inbox.revision, &self.epoch))
                    .ok()?
                    .into(),
                permissions: self.inbox.permissions,
            }],
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct InvalidRequest;

impl fmt::Display for InvalidRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Invalid search_messages request.")
    }
}

impl std::error::Error for InvalidRequest {}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Matches<'a> {
    messages: Vec<ListedMessage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    folder: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    incomplete: Option<bool>,
}

struct Arguments<'a> {
    options: PageOptions<'a>,
    request: SearchRequest<'a>,
}

impl<'a> Arguments<'a> {
    fn parse(params: &'a Value) -> Option<Self> {
        let options = PageOptions::parse(params, &["field", "query", "since", "before"])?;
        let args = &params["arguments"];
        let field = match args["field"].as_str()? {
            "from" => SearchField::From,
            "subject" => SearchField::Subject,
            "preview" => SearchField::Preview,
            "receivedAt" => SearchField::ReceivedAt,
            "body" => SearchField::Body,
            _ => return None,
        };
        let query = SearchRequest::normalized_query(field, args["query"].as_str()?);
        let request = SearchRequest {
            field,
            query,
            since: match args.get("since") {
                Some(day) => Some(day.as_str()?),
                None => None,
            },
            before_date: match args.get("before") {
                Some(day) => Some(day.as_str()?),
                None => None,
            },
            limit: options.limit,
            before: None,
        };
        request
            .valid_criteria()
            .then_some(Self { options, request })
    }

    fn eligible<'s>(&self, mut snapshot: SearchSnapshot<'s>) -> Option<SearchSnapshot<'s>> {
        if !snapshot.scope.has_search_identity() {
            return None;
        }
        snapshot.folders.retain(|grant| {
            (self.options.folder == "all" || self.options.folder == grant.folder.key())
                && grant.folder.valid()
                && !grant.revision.is_empty()
                && self.request.allowed(&grant.permissions)
        });
        (!snapshot.folders.is_empty()).then_some(snapshot)
    }

    fn prepare<'s>(
        &self,
        access: &'s impl FolderSearchAccess,
        key: &[u8; 32],
    ) -> Option<(SearchSnapshot<'s>, Matches<'s>)> {
        let snapshot = self.eligible(access.current_folders(self.options.folder)?)?;
        // Ponsonby authenticates the ordered eligible subset and encodes
        // omitted dates and the INBOX folder binding as JSON null.
        let traversal = snapshot
            .folders
            .iter()
            .map(|grant| {
                (
                    grant.folder.key(),
                    grant.revision.as_ref(),
                    grant.folder_binding(),
                )
            })
            .collect::<Vec<_>>();
        let context = serde_json::to_string(&(
            self.options.folder,
            self.request.since,
            self.request.before_date,
            traversal,
        ))
        .ok()?;
        let query = self.request.query.to_lowercase();
        let field = match self.request.field {
            SearchField::From => "from",
            SearchField::Subject => "subject",
            SearchField::ReceivedAt => "receivedAt",
            SearchField::Preview => "preview",
            SearchField::Body => "body",
        };
        let (index, before) = match self.options.cursor {
            None => (0, None),
            Some(cursor) => snapshot
                .folders
                .iter()
                .enumerate()
                .find_map(|(index, grant)| {
                    let binding = grant.search_binding(field, &query, &context);
                    let epoch = grant.folder.epoch();
                    if let Some(position) =
                        snapshot
                            .scope
                            .open_position(key, cursor, binding.for_folder(grant.folder))
                        && epoch.is_none_or(|epoch| epoch == position.uid_validity)
                    {
                        return Some((index, Some(position)));
                    }
                    let position = snapshot.scope.open_position(
                        key,
                        cursor,
                        Purpose::SearchFolderStart {
                            binding: grant.folder_binding()?,
                            search: &binding,
                        },
                    )?;
                    (epoch == Some(position.uid_validity) && position.uid == NonZeroU32::MIN)
                        .then_some((index, None))
                })?,
        };
        let grant = &snapshot.folders[index];
        let current = || {
            access
                .current_folders(self.options.folder)
                .and_then(|latest| self.eligible(latest))
                .is_some_and(|latest| latest == snapshot)
        };
        let request = SearchRequest {
            before,
            ..self.request
        };
        let found = access.search_folder(grant.folder, request, &grant.permissions, current)?;
        if !current() {
            return None;
        }
        let rows = PageRows {
            uid_validity: found.uid_validity,
            messages: found.messages,
        };
        let binding_for_page = grant.search_binding(field, &query, &context);
        let next = Continuation::Search {
            folder: grant.folder,
            next_before_uid: found.next_before_uid,
            binding: &binding_for_page,
        };
        let listing = ListingGrant {
            scope: InboxScope { ..snapshot.scope },
            revision: &grant.revision,
            permissions: grant.permissions.clone(),
        };
        let ListedPage {
            messages,
            mut next_cursor,
        } = rows
            .project(
                key,
                &listing,
                self.options.limit,
                before,
                next,
                random_nonce,
            )
            .ok()?;
        let folder = (self.options.folder == "all").then_some(grant.folder.key());
        if folder.is_some()
            && next_cursor.is_none()
            && let Some(next) = snapshot.folders.get(index + 1)
        {
            let uid_validity = next.folder.epoch()?;
            let position = MessageKey {
                uid_validity,
                uid: NonZeroU32::MIN,
            };
            let binding = next.search_binding(field, &query, &context);
            next_cursor = Some(snapshot.scope.seal_position(
                key,
                position,
                Purpose::SearchFolderStart {
                    binding: next.folder_binding()?,
                    search: &binding,
                },
                random_nonce()?,
            )?);
        }
        Some((
            snapshot,
            Matches {
                messages,
                folder,
                next_cursor,
                incomplete: found.incomplete.then_some(true),
            },
        ))
    }
}

pub fn handle_search_messages(
    body: RequestBody,
    protocol: Option<&str>,
    access: &impl SearchAccess,
    key: &[u8; 32],
    send: impl FnOnce(Vec<u8>),
) -> Result<(), InvalidRequest> {
    handle_folder_search_messages(body, protocol, &InboxOnly(access), key, send)
}

pub(crate) fn handle_folder_search_messages(
    body: RequestBody,
    protocol: Option<&str>,
    access: &impl FolderSearchAccess,
    key: &[u8; 32],
    send: impl FnOnce(Vec<u8>),
) -> Result<(), InvalidRequest> {
    Revision::subsequent(protocol).map_err(|_| InvalidRequest)?;
    let request: Value = serde_json::from_slice(&body.into_bytes()).map_err(|_| InvalidRequest)?;
    let call = PageCall::parse(&request, "search_messages").ok_or(InvalidRequest)?;
    let Some(args) = Arguments::parse(call.params) else {
        send(call.invalid_arguments());
        return Ok(());
    };
    let unavailable = call.unavailable();
    let Some((grant, matches)) = args.prepare(access, key) else {
        send(unavailable);
        return Ok(());
    };
    let Some(response) = call.success(&matches) else {
        send(unavailable);
        return Ok(());
    };
    access.release_folders(args.options.folder, |current| {
        send(
            if current
                .and_then(|latest| args.eligible(latest))
                .is_some_and(|latest| latest == grant)
            {
                response
            } else {
                unavailable
            },
        );
    });
    Ok(())
}
