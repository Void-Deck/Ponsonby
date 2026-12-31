// SPDX-License-Identifier: AGPL-3.0-only

//! Resolve and recheck the source of a reply or forward under current authority.

use std::cell::OnceCell;

use serde_json::{Map, Value, json};

use super::{
    super::{Decision, StoredSearch},
    Save,
};
use crate::{
    get_message::BodyGrant,
    imap::OriginalHeaders,
    inbox_grants::ListField,
    outbox::{self, Mailbox, Outbox, ReplyDefaults, ReplyMode, SaveOutcome},
    universal_search::Folder,
};

enum Mode {
    Reply {
        mode: ReplyMode,
        default_recipients: bool,
    },
    Forward,
}

pub(super) struct SourceOptions {
    reference: String,
    mode: Mode,
    default_subject: bool,
}

impl SourceOptions {
    pub(super) fn parse(fields: &Map<String, Value>, draft: &mut Value) -> Option<Option<Self>> {
        let mode = fields.get("mode").map_or(Some("new"), Value::as_str)?;
        if mode == "new" && !fields.contains_key("originalReference") {
            return Some(None);
        }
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
        let mode = match mode {
            "reply" => Mode::Reply {
                mode: ReplyMode::Reply,
                default_recipients,
            },
            "replyAll" => Mode::Reply {
                mode: ReplyMode::ReplyAll,
                default_recipients,
            },
            "forward" if !default_recipients => Mode::Forward,
            _ => return None,
        };
        // An edit requires the entire draft so it cannot silently restore a default.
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
            default_subject,
        }))
    }

    pub(super) fn is_forward(&self) -> bool {
        matches!(self.mode, Mode::Forward)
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
    headers: OriginalHeaders,
    prepared: OnceCell<SourceVersion>,
}

impl<'a> Original<'a> {
    pub(super) fn resolve(
        search: &'a StoredSearch<'a>,
        decision: &Decision<'_>,
        source: &SourceOptions,
    ) -> Option<Self> {
        let grant = search.with_resolved_body(decision, &source.reference, |grant| grant)?;
        if !grant.permissions.lists(ListField::Subject)
            || (!source.is_forward() && !grant.permissions.lists(ListField::From))
        {
            return None;
        }
        Some(Self {
            search,
            reference: source.reference.clone(),
            headers: match source.mode {
                Mode::Reply { .. } => OriginalHeaders::Reply,
                Mode::Forward => OriginalHeaders::Forward,
            },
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
        let headers =
            self.search
                .imap
                .original_headers(key, folder, provider_id, self.headers, current)?;
        // References carry random nonces. Bind an edit to the verified mailbox
        // coordinates so a fresh listing can identify the same original.
        let identity = outbox::revision(
            &serde_json::to_vec(&(
                match self.headers {
                    OriginalHeaders::Reply => "ponsonby/reply-original/v1",
                    OriginalHeaders::Forward => "ponsonby/forward-original/v1",
                },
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

    pub(super) fn save(
        &self,
        outbox: &Outbox<'_>,
        mailbox: &mut dyn Mailbox,
        request: &Save,
        source: &SourceOptions,
        current: impl Fn() -> bool,
    ) -> SaveOutcome {
        let Some((version, headers)) = self.read_headers(current) else {
            return SaveOutcome::Unavailable;
        };
        if self.prepared.set(version).is_err() {
            return SaveOutcome::Unavailable;
        }
        let Some(version) = self.prepared.get() else {
            return SaveOutcome::Unavailable;
        };
        let reference = request.reference.as_deref();
        let revision = request.expected_revision.as_deref();
        let draft = &request.draft;
        match source.mode {
            Mode::Reply {
                mode,
                default_recipients,
            } => {
                let Some(mut reply) = outbox.prepare_reply_with_defaults(
                    mode,
                    &version.identity,
                    &headers,
                    ReplyDefaults {
                        subject: source.default_subject,
                        recipients: default_recipients,
                    },
                ) else {
                    return SaveOutcome::Unavailable;
                };
                reply.draft.body = draft.body.clone();
                if !source.default_subject {
                    reply.draft.subject = draft.subject.clone();
                }
                if !default_recipients {
                    reply.draft.to = draft.to.clone();
                    reply.draft.cc = draft.cc.clone();
                    reply.draft.bcc = draft.bcc.clone();
                }
                outbox.save_reply(mailbox, &request.request_id, &reply, reference, revision)
            }
            Mode::Forward => {
                let Some(forward) = outbox.prepare_forward(
                    &version.identity,
                    &headers,
                    source.default_subject,
                    draft.clone(),
                ) else {
                    return SaveOutcome::Unavailable;
                };
                forward.save(mailbox, &request.request_id, reference, revision)
            }
        }
    }
}
