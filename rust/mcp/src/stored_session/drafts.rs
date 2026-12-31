// SPDX-License-Identifier: AGPL-3.0-only

//! Authorize native drafts against the active operator, holder and destination.

mod original;

use original::{Original, SourceOptions};
use serde_json::{Value, json};

use super::{Decision, StoredSearch, StoredSession};
use crate::{
    account_folders::{AccountMailOffer, AccountMailPermissions, DraftCreation, SEPARATE_DRAFTS},
    outbox::{
        self, Access, Authority, Claim, ClaimOutcome, Draft, Grant, Outbox, Reference, SaveOutcome,
        enrollment::{Enrollment, Settings},
        ledger::Ledger,
    },
    protocol::{Revision, request_id},
    session_ledger::FolderChoice,
};

mod discovery;

pub(crate) struct DraftSource<'a> {
    pub(crate) settings: Settings<'a>,
    pub(crate) client: &'a str,
    pub(crate) resource: &'a str,
}

impl DraftSource<'_> {
    pub(crate) fn can_offer_account_mail(&self) -> bool {
        self.settings.account_policy().is_some_and(|(policy, _)| {
            !policy.folders.is_empty() || !policy.drafts.folders.is_empty() || policy.drafts.create
        })
    }

    pub(crate) fn account_folder_choices(
        &self,
        mailbox: &str,
        history: &[String],
        permissions: &AccountMailPermissions,
        session: &str,
        operator_revision: &str,
    ) -> Option<Vec<FolderChoice>> {
        if permissions.folders.is_empty() {
            return Some(Vec::new());
        }
        let (policy, version) = self.settings.account_policy()?;
        let exclusions = self
            .settings
            .account_exclusions(mailbox, &policy, history)?;
        let mut folders = permissions.clone();
        folders.folders.retain(|choice| {
            policy.permits_folder(choice)
                && !exclusions.contains(
                    choice.folder.target(&choice.key),
                    choice.folder.provider_id.as_deref(),
                )
        });
        if self.settings.account_policy()?.1 != version {
            return None;
        }
        folders.folder_choices(session, operator_revision)
    }

    pub(crate) fn validate_account_mail(
        &self,
        mailbox: &str,
        history: &[String],
        offer: &AccountMailOffer,
        permissions: &AccountMailPermissions,
    ) -> Option<()> {
        if !offer.is_valid() || !permissions.is_valid() {
            return None;
        }
        let (policy, version) = self.settings.account_policy()?;
        if version != offer.policy || policy.owner_choices != offer.owner_choices {
            return None;
        }
        if !permissions.is_empty() {
            let excluded = self
                .settings
                .account_exclusions(mailbox, &policy, history)?;
            if permissions.folders.iter().any(|choice| {
                !policy.permits_folder(choice)
                    || !offer.folders.iter().any(|option| {
                        option.key == choice.key
                            && option.folder == choice.folder
                            && option.rights.includes(choice.rights)
                    })
                    || excluded.contains(
                        choice.folder.target(&choice.key),
                        choice.folder.provider_id.as_deref(),
                    )
            }) {
                return None;
            }
        }
        if let Some(draft) = &permissions.draft {
            let offered = offer.drafts.iter().any(|option| {
                option.folder == draft.folder
                    && (!draft.read || option.read)
                    && (!draft.write || option.write)
            });
            let created = policy.drafts.create
                && draft.folder.path == SEPARATE_DRAFTS
                && draft.write
                && offer.creation.is_some_and(|permission| {
                    !draft.read || permission == DraftCreation::OpenAndSave
                });
            if !policy.permits_draft(draft)
                || !(offered || created)
                || (policy.drafts.create
                    && draft.folder.path == SEPARATE_DRAFTS
                    && (created || !self.settings.can_attempt_draft_creation(mailbox)?)
                    && !self
                        .settings
                        .confirms_draft_creation(mailbox, &draft.folder))
            {
                return None;
            }
        }
        (self.settings.account_policy()?.1 == version).then_some(())
    }

    fn with_grant<T>(
        &self,
        session: &StoredSession<'_>,
        decision: &Decision<'_>,
        work: impl FnOnce(&Enrollment, Grant) -> Option<T>,
    ) -> Option<T> {
        if let Some(mailbox) = decision.account_mailbox {
            let draft = decision.account_mail?.draft.as_ref()?;
            let (policy, version) = self.settings.account_policy()?;
            let read_drafts = draft.read && policy.drafts.read;
            let write_drafts = draft.write && policy.drafts.write;
            if !(read_drafts || write_drafts)
                || !policy.permits_draft_path(&draft.folder.path)
                || (policy.drafts.create
                    && draft.folder.path == SEPARATE_DRAFTS
                    && !self.settings.can_attempt_draft_creation(mailbox)?
                    && !self
                        .settings
                        .confirms_draft_creation(mailbox, &draft.folder))
            {
                return None;
            }
            let enrollment = self.settings.account_enrollment(mailbox, draft)?;
            if self.settings.account_policy()?.1 != version {
                return None;
            }
            session.request.now()?;
            let grant = Grant {
                scope: enrollment.scope.clone(),
                enrollment_id: enrollment.enrollment_id.clone(),
                revision: decision.operator_revision.to_owned(),
                read_drafts,
                write_drafts,
            };
            return work(&enrollment, grant);
        }
        let operator = decision.drafts?;
        self.settings
            .with_current(operator.enrollment, |enrollment| {
                if !session.request.inbox.sessions.allows_drafts(
                    decision.session_grant,
                    self.client,
                    self.resource,
                    decision.operator_revision,
                    &enrollment.enrollment_id,
                    enrollment.allow_legacy_session,
                ) {
                    return None;
                }
                session.request.now()?;
                let grant = Grant {
                    scope: enrollment.scope.clone(),
                    enrollment_id: enrollment.enrollment_id.clone(),
                    revision: decision.operator_revision.to_owned(),
                    read_drafts: operator.read,
                    write_drafts: operator.write,
                };
                work(enrollment, grant)
            })
    }

    pub(super) fn with_tools<T>(
        &self,
        session: &StoredSession<'_>,
        decision: &Decision<'_>,
        use_tools: impl FnOnce(Vec<Value>) -> T,
    ) -> T {
        let mut pending = Some(use_tools);
        let result = self.with_grant(session, decision, |enrollment, grant| {
            Ledger::open(self.settings.uid, enrollment).ok()?;
            session.request.now()?;
            Some(pending.take()?(tools(&grant)))
        });
        match pending {
            Some(fallback) => fallback(Vec::new()),
            None => result.expect("a completed inventory handoff returns its result"),
        }
    }
}

struct DraftAuthority<'a> {
    session: &'a StoredSession<'a>,
    source: &'a DraftSource<'a>,
    enrollment: Enrollment,
    ledger: Ledger,
    initial: Grant,
    access: Access,
    original: Option<Original<'a>>,
}

impl DraftAuthority<'_> {
    fn with_grant<T>(&self, require: &Grant, apply: impl FnOnce() -> Option<T>) -> Option<T> {
        if &self.initial != require {
            return None;
        }
        self.session.with_decision(|decision| {
            let decision = decision?;
            if let Some(original) = &self.original {
                original.check(&decision)?;
            }
            self.source
                .with_grant(self.session, &decision, |current, grant| {
                    let original = &self.enrollment;
                    let same_destination = current.directory == original.directory
                        && current.key == original.key
                        && current.binding == original.binding
                        && current.provider_id == original.provider_id
                        && current.allow_legacy_session == original.allow_legacy_session;
                    let permission = match self.access {
                        Access::Read => grant.read_drafts,
                        Access::Write => grant.write_drafts,
                    };
                    if permission && grant == *require && same_destination {
                        apply()
                    } else {
                        None
                    }
                })
        })
    }
}

impl crate::imap::AppendAuthority for DraftAuthority<'_> {
    fn enqueue(&self, write: Box<dyn FnOnce() -> Option<()> + '_>) -> Option<()> {
        self.with_grant(&self.initial, || {
            if self.access != Access::Write || !self.ledger.check() {
                return None;
            }
            self.session.request.now()?;
            write()
        })
    }
}

impl Authority for DraftAuthority<'_> {
    fn current_grant(&self) -> Option<Grant> {
        self.with_grant(&self.initial, || {
            (self.ledger.check() && self.session.request.now().is_some())
                .then(|| self.initial.clone())
        })
    }

    fn claim(
        &self,
        grant: &Grant,
        request_id: &str,
        revision: &str,
        previous: Option<&Reference>,
    ) -> ClaimOutcome {
        if self.access != Access::Write || grant != &self.initial {
            return ClaimOutcome::Unavailable;
        }
        // The destination and any predecessor have been inspected. Recheck
        // the original before making a durable reservation. After the claim
        // the final predecessor PEEK must lead directly to the guarded APPEND.
        if let Some(original) = &self.original
            && original
                .recheck_headers(|| self.current_grant().is_some())
                .is_none()
        {
            return ClaimOutcome::Unavailable;
        }
        self.with_grant(grant, || {
            Some(self.ledger.claim(request_id, revision, previous, || {
                self.session.request.now().is_some()
            }))
        })
        .unwrap_or(ClaimOutcome::Unavailable)
    }

    fn find(&self, grant: &Grant, request_id: &str) -> Option<Claim> {
        self.with_grant(grant, || self.ledger.find(request_id))
    }

    fn confirm(&self, grant: &Grant, reference: &Reference) -> bool {
        // A recorded receipt still belongs to this pinned ledger after access is revoked.
        self.access == Access::Write && *grant == self.initial && self.ledger.confirm(reference)
    }

    fn head(&self, grant: &Grant, root_request_id: &str) -> Option<Reference> {
        self.with_grant(grant, || {
            self.ledger
                .with_head(root_request_id, |head| head)
                .flatten()
        })
    }

    fn discovery_heads(
        &self,
        grant: &Grant,
        before: Option<std::num::NonZeroU32>,
        limit: usize,
    ) -> Option<Vec<outbox::discovery::DraftCandidate>> {
        self.with_grant(grant, || self.ledger.discovery_heads(before, limit).ok())
    }

    fn confirmed_revision(
        &self,
        grant: &Grant,
        root_request_id: &str,
        revision: &str,
    ) -> Option<Reference> {
        self.with_grant(grant, || {
            self.ledger.confirmed_revision(root_request_id, revision)
        })
    }
}

struct Save {
    request_id: String,
    draft: Draft,
    source: Option<SourceOptions>,
    reference: Option<String>,
    expected_revision: Option<String>,
}

enum Call {
    Open(String),
    Save(Save),
}

impl Call {
    fn access(&self) -> Access {
        match self {
            Self::Open(_) => Access::Read,
            Self::Save(_) => Access::Write,
        }
    }

    fn parse(request: &Value) -> Option<Self> {
        let params = request.get("params")?;
        if !params
            .as_object()?
            .keys()
            .all(|key| matches!(key.as_str(), "name" | "arguments" | "_meta"))
        {
            return None;
        }
        let fields = params.get("arguments")?.as_object()?;
        let identifier = |name: &str| {
            let value = fields.get(name)?.as_str()?;
            outbox::valid_request_id(value).then(|| value.to_owned())
        };
        match params["name"].as_str()? {
            "get_draft" if fields.len() == 1 => Some(Self::Open(identifier("reference")?)),
            "save_draft"
                if fields.keys().all(|key| {
                    matches!(
                        key.as_str(),
                        "requestId"
                            | "draft"
                            | "reference"
                            | "expectedRevision"
                            | "mode"
                            | "originalReference"
                    )
                }) =>
            {
                let mut input = fields.get("draft")?.clone();
                if !input.is_object() {
                    return None;
                }
                let source = SourceOptions::parse(fields, &mut input)?;
                let draft: Draft = serde_json::from_value(input).ok()?;
                if draft.subject.encode_utf16().count() > 998
                    || draft.body.encode_utf16().count() > 32768
                    || [&draft.to, &draft.cc, &draft.bcc].iter().any(|list| {
                        list.len() > 25
                            || list.iter().any(|address| !outbox::valid_address(address))
                    })
                {
                    return None;
                }
                let optional = |name: &str| {
                    if fields.contains_key(name) {
                        identifier(name).map(Some)
                    } else {
                        Some(None)
                    }
                };
                let reference = optional("reference")?;
                let expected_revision = optional("expectedRevision")?;
                Some(Self::Save(Save {
                    request_id: identifier("requestId")?,
                    draft,
                    source,
                    reference,
                    expected_revision,
                }))
            }
            _ => None,
        }
    }
}

fn tools(grant: &Grant) -> Vec<Value> {
    let identifier =
        json!({"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9_-]+$"});
    let mut tools = Vec::new();
    if grant.read_drafts {
        tools.push(json!({
            "name":"get_draft",
            "description":"Open the latest saved version of one private Outbox draft using its draft reference.",
            "inputSchema":{"type":"object","properties":{"reference":identifier},"required":["reference"],"additionalProperties":false},
            "annotations":{"readOnlyHint":true,"destructiveHint":false,"openWorldHint":false},
            "execution":{"taskSupport":"forbidden"}
        }));
    }
    if grant.write_drafts {
        // Keep discovery usable by clients without schema union support.
        // Call::parse enforces the field combinations for each mode.
        let recipients = json!({"type":"array","maxItems":25,"items":{"type":"string","minLength":1,"maxLength":254}});
        tools.push(json!({
            "name":"save_draft",
            "description":"Save a private plain-text draft without sending. For new mail supply subject, body, to, cc and bcc. For mode reply or replyAll include originalReference from a message you can open with sender and subject visible. Supply body and optionally subject. Omit all recipient lists for reply defaults or supply all three to replace them. For mode forward, include originalReference from a message you can open with its subject visible, all three recipient lists and the body you want saved. Ponsonby can default the forward subject. To edit, include the draft reference, expectedRevision, all five fields and the original mode and source. Earlier versions stay in Outbox. Use a unique requestId per change. Retry only the exact request after a lost reply. Missing IMAP receipts stay unknown.",
            "inputSchema":{"type":"object","properties":{"requestId":identifier,"mode":{"type":"string","enum":["new","reply","replyAll","forward"]},"originalReference":{"type":"string","minLength":1,"maxLength":256},"reference":identifier,"expectedRevision":identifier,"draft":{
                "type":"object","properties":{"subject":{"type":"string","maxLength":998},"body":{"type":"string","maxLength":32768},"to":recipients,"cc":recipients,"bcc":recipients},
                "required":["body"],"additionalProperties":false}},"required":["requestId","draft"],"additionalProperties":false},
            "annotations":{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},
            "execution":{"taskSupport":"forbidden"}
        }));
    }
    tools
}

fn reply(id: &Value, status: &str, mut content: Value) -> Vec<u8> {
    content["status"] = json!(status);
    let mut result = json!({"content":[{"type":"text","text":content.to_string()}]});
    if !matches!(status, "found" | "saved") {
        result["isError"] = json!(true);
    }
    json!({"jsonrpc":"2.0","id":id,"result":result})
        .to_string()
        .into_bytes()
}

impl StoredSearch<'_> {
    pub(crate) fn draft_tool(
        &self,
        protocol: Option<&str>,
        request: &Value,
        send: impl FnOnce(Vec<u8>, bool),
    ) -> Option<()> {
        let provider = self.imap;
        Revision::subsequent(protocol).ok()?;
        let id = request_id(&request["id"])?;
        let Some(call) = Call::parse(request) else {
            send(json!({"jsonrpc":"2.0","id":id,"error":{"code":-32602,"message":"Invalid draft arguments."}}).to_string().into_bytes(), false);
            return Some(());
        };
        let access = call.access();
        let original = match &call {
            Call::Save(input) => input.source.as_ref(),
            Call::Open(_) => None,
        };
        let is_forward = original.is_some_and(SourceOptions::is_forward);
        let has_original = original.is_some();
        let denied = || match access {
            Access::Read => {
                let outcome = json!({"status":"unavailable","message":"Draft unavailable."});
                json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"text","text":outcome.to_string()}]}}).to_string().into_bytes()
            }
            Access::Write if is_forward => reply(
                &id,
                "unavailable",
                json!({"message":"Ponsonby could not verify the forward. Check access to the original message, its subject and the draft folder."}),
            ),
            Access::Write if has_original => reply(
                &id,
                "unavailable",
                json!({"message":"Ponsonby could not verify the reply. Check access to the original message and draft folder, and verify that the message has thread headers."}),
            ),
            Access::Write => reply(&id, "unavailable", json!({})),
        };
        // Ponsonby validates the two optional identifiers separately.
        // An incomplete pair is a refused edit, never a create.
        if let Call::Save(input) = &call
            && input.reference.is_some() != input.expected_revision.is_some()
        {
            send(denied(), false);
            return Some(());
        }
        let authority = self.drafts.and_then(|source| {
            self.session.with_decision(|decision| {
                let decision = decision?;
                if decision
                    .account_mailbox
                    .is_some_and(|mailbox| mailbox != provider.username)
                {
                    return None;
                }
                let original = match original {
                    Some(source) => Some(Original::resolve(self, &decision, source)?),
                    None => None,
                };
                source.with_grant(self.session, &decision, |enrollment, initial| {
                    let allowed = match access {
                        Access::Read => initial.read_drafts,
                        Access::Write => initial.write_drafts,
                    };
                    if !allowed {
                        return None;
                    }
                    let ledger = Ledger::open(source.settings.uid, enrollment).ok()?;
                    self.session.request.now()?;
                    Some(DraftAuthority {
                        session: self.session,
                        original,
                        source,
                        enrollment: enrollment.clone(),
                        ledger,
                        initial,
                        access,
                    })
                })
            })
        });
        let Some(authority) = authority else {
            send(denied(), false);
            return Some(());
        };
        let current = || authority.current_grant().is_some();
        let mut mailbox = provider.draft_mailbox(
            authority.enrollment.provider_id.as_deref(),
            &current,
            &authority,
        );
        let Some(outbox) = Outbox::new(
            authority.initial.scope.clone(),
            provider.username.to_owned(),
            authority.enrollment.key,
            authority.initial.enrollment_id.clone(),
            &authority,
        ) else {
            send(denied(), false);
            return Some(());
        };
        let mut send = Some(send);
        match call {
            Call::Open(reference) => {
                if let Some((opened, forward_binding)) =
                    outbox.open_with_forward_binding(&mut mailbox, &reference)
                {
                    let mut content = json!({"draft":opened.draft,"revision":opened.revision});
                    if let Some(context) = opened.reply {
                        content["mode"] = json!(match context.mode() {
                            outbox::ReplyMode::Reply => "reply",
                            outbox::ReplyMode::ReplyAll => "replyAll",
                        });
                        content["inReplyTo"] = json!(context.in_reply_to());
                        content["references"] = json!(context.references());
                    } else if let Some(binding) = forward_binding {
                        content["mode"] = json!("forward");
                        content["originalBinding"] = json!(binding);
                    }
                    let response = reply(&id, "found", content);
                    authority.with_grant(&authority.initial, || {
                        authority.ledger.with_head(&reference, |head| {
                            if head.is_some_and(|current| current.revision == opened.revision)
                                && self.session.request.now().is_some()
                                && let Some(send) = send.take()
                            {
                                send(response, true);
                            }
                        })
                    });
                }
            }
            Call::Save(args) => {
                let reference = args.reference.as_deref();
                let revision = args.expected_revision.as_deref();
                let outcome = match (&args.source, &authority.original) {
                    (None, None) => outbox.save(
                        &mut mailbox,
                        &args.request_id,
                        &args.draft,
                        reference,
                        revision,
                    ),
                    (Some(source), Some(original)) => {
                        original.save(&outbox, &mut mailbox, &args, source, current)
                    }
                    _ => SaveOutcome::Unavailable,
                };
                let response = match outcome {
                    SaveOutcome::Saved {
                        reference,
                        revision,
                    } => reply(
                        &id,
                        "saved",
                        json!({"reference":reference,"revision":revision}),
                    ),
                    SaveOutcome::Conflict => {
                        let message = if args.reference.is_none() {
                            "Check the original request before creating another draft."
                        } else if authority.initial.read_drafts {
                            "Reopen the draft and check its revision before editing."
                        } else {
                            "Ask the mailbox holder to check the draft before editing again."
                        };
                        reply(&id, "conflict", json!({"message":message}))
                    }
                    SaveOutcome::Unknown => reply(&id, "unknown", json!({})),
                    SaveOutcome::Unavailable => denied(),
                };
                authority.with_grant(&authority.initial, || {
                    self.session.request.now()?;
                    send.take()?(response, true);
                    Some(())
                });
            }
        }
        if let Some(send) = send {
            send(denied(), false);
        }
        Some(())
    }
}
