// SPDX-License-Identifier: AGPL-3.0-only

//! Keep the message being answered distinct from the managed draft being edited.

use std::cell::OnceCell;

use serde_json::{Map, Value, json};

use super::super::{Decision, StoredSearch};
use crate::{
    get_message::BodyGrant,
    inbox_grants::ListField,
    outbox::{self, Draft, Outbox, ReplyDefaults, ReplyDraft, ReplyMode},
    universal_search::Folder,
};

pub(super) struct ReplyOptions {
    reference: String,
    mode: ReplyMode,
    defaults: ReplyDefaults,
}

impl ReplyOptions {
    pub(super) fn parse(fields: &Map<String, Value>, draft: &mut Value) -> Option<Option<Self>> {
        let mode = match fields.get("mode").map_or(Some("new"), Value::as_str)? {
            "new" if !fields.contains_key("originalReference") => return Some(None),
            "reply" => ReplyMode::Reply,
            "replyAll" => ReplyMode::ReplyAll,
            _ => return None,
        };
        let reference = fields.get("originalReference")?.as_str()?;
        if !(1..=256).contains(&reference.encode_utf16().count()) {
            return None;
        }
        let fields_in_draft = draft.as_object_mut()?;
        let default_subject = !fields_in_draft.contains_key("subject");
        let recipients = ["to", "cc", "bcc"];
        let default_recipients = recipients
            .iter()
            .all(|name| !fields_in_draft.contains_key(*name));
        // An edit must never silently restore an address that the holder removed.
        if fields.contains_key("reference") && (default_subject || default_recipients) {
            return None;
        }
        if default_subject {
            fields_in_draft.insert("subject".into(), json!(""));
        }
        if default_recipients {
            for name in recipients {
                fields_in_draft.insert(name.into(), json!([]));
            }
        }
        Some(Some(Self {
            reference: reference.to_owned(),
            mode,
            defaults: ReplyDefaults {
                subject: default_subject,
                recipients: default_recipients,
            },
        }))
    }
}

#[derive(PartialEq)]
struct SourceVersion {
    identity: String,
    headers_revision: String,
}

pub(super) struct Original<'a> {
    search: &'a StoredSearch<'a>,
    reference: String,
    grant: BodyGrant,
    prepared: OnceCell<SourceVersion>,
}

impl<'a> Original<'a> {
    pub(super) fn resolve(
        search: &'a StoredSearch<'a>,
        decision: &Decision<'_>,
        thread: &ReplyOptions,
    ) -> Option<Self> {
        let grant = search.with_resolved_body(decision, &thread.reference, |grant| grant)?;
        if !grant.permissions.lists(ListField::From) || !grant.permissions.lists(ListField::Subject)
        {
            return None;
        }
        Some(Self {
            search,
            reference: thread.reference.clone(),
            grant,
            prepared: OnceCell::new(),
        })
    }

    pub(super) fn check(&self, decision: &Decision<'_>) -> Option<()> {
        self.search
            .with_resolved_body(decision, &self.reference, |grant| {
                (grant? == self.grant).then_some(())
            })
    }

    fn read_headers(&self, current: impl Fn() -> bool) -> Option<(SourceVersion, Vec<u8>)> {
        let (folder, provider_id) = match &self.grant.folder_binding {
            None => (Folder::Inbox, None),
            Some(binding) => {
                let choice = self
                    .search
                    .session
                    .folders
                    .iter()
                    .find(|c| c.binding == *binding)?;
                (choice.folder(), choice.provider_id.as_deref())
            }
        };
        let key = self.grant.key;
        let headers = self
            .search
            .imap
            .reply_headers(key, folder, provider_id, current)?;
        // References carry random nonces. Bind an edit to the verified mailbox
        // coordinates so a fresh listing can identify the same original.
        let identity = outbox::revision(
            &serde_json::to_vec(&(
                "ponsonby/reply-original/v1",
                &self.grant.mailbox_id,
                folder.path(),
                provider_id,
                key.uid_validity,
                key.uid,
            ))
            .ok()?,
        );
        let version = SourceVersion {
            identity,
            headers_revision: outbox::revision(&headers),
        };
        Some((version, headers))
    }

    pub(super) fn recheck_headers(&self, current: impl Fn() -> bool) -> Option<()> {
        let expected = self.prepared.get()?;
        let (observed, _) = self.read_headers(current)?;
        (expected == &observed).then_some(())
    }

    pub(super) fn prepare(
        &self,
        outbox: &Outbox<'_>,
        thread: &ReplyOptions,
        draft: Draft,
        current: impl Fn() -> bool,
    ) -> Option<ReplyDraft> {
        let (version, headers) = self.read_headers(current)?;
        let mut reply = outbox.prepare_reply_with_defaults(
            thread.mode,
            &version.identity,
            &headers,
            thread.defaults,
        )?;
        reply.draft.body = draft.body;
        if !thread.defaults.subject {
            reply.draft.subject = draft.subject;
        }
        if !thread.defaults.recipients {
            reply.draft.to = draft.to;
            reply.draft.cc = draft.cc;
            reply.draft.bcc = draft.bcc;
        }
        self.prepared.set(version).ok()?;
        Some(reply)
    }
}
