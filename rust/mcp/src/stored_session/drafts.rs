// SPDX-License-Identifier: AGPL-3.0-only

//! Authorize native drafts against the active operator, holder and destination.

use serde_json::{Value, json};

use super::{Decision, StoredSession};
use crate::{
    imap::ImapAccount,
    outbox::{
        self, Access, Authority, Claim, ClaimOutcome, Draft, Grant, Outbox, Reference, SaveOutcome,
        enrollment::{Enrollment, Settings},
        ledger::Ledger,
    },
    protocol::{Revision, request_id},
};

pub(crate) struct DraftSource<'a> {
    pub(crate) settings: Settings<'a>,
    pub(crate) client: &'a str,
    pub(crate) resource: &'a str,
}

impl DraftSource<'_> {
    fn with_grant<T>(
        &self,
        session: &StoredSession<'_>,
        decision: &Decision<'_>,
        work: impl FnOnce(&Enrollment, Grant) -> Option<T>,
    ) -> Option<T> {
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
}

impl DraftAuthority<'_> {
    fn with_grant<T>(&self, require: &Grant, apply: impl FnOnce() -> Option<T>) -> Option<T> {
        if &self.initial != require {
            return None;
        }
        self.session.with_decision(|decision| {
            self.source
                .with_grant(self.session, &decision?, |current, grant| {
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
        if self.access != Access::Write {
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
                        "requestId" | "draft" | "reference" | "expectedRevision"
                    )
                }) =>
            {
                let input = fields.get("draft")?;
                if !input.is_object() {
                    return None;
                }
                let draft: Draft = serde_json::from_value(input.clone()).ok()?;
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
        let recipients = json!({"type":"array","maxItems":25,"items":{"type":"string","minLength":1,"maxLength":254}});
        tools.push(json!({
            "name":"save_draft",
            "description":"Save a plain-text draft in your own private Outbox. Provide a new unique requestId for each intentional change. To edit, also supply its reference and expectedRevision. Earlier versions stay in Outbox. Retry the exact request with its original requestId after a lost reply. A missing IMAP receipt stays unknown. Saving never sends mail.",
            "inputSchema":{"type":"object","properties":{"requestId":identifier,"reference":identifier,"expectedRevision":identifier,"draft":{
                "type":"object","properties":{"subject":{"type":"string","maxLength":998},"body":{"type":"string","maxLength":32768},"to":recipients,"cc":recipients,"bcc":recipients},
                "required":["subject","body","to","cc","bcc"],"additionalProperties":false}},"required":["requestId","draft"],"additionalProperties":false},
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

impl StoredSession<'_> {
    pub(crate) fn draft_tool(
        &self,
        source: Option<&DraftSource<'_>>,
        provider: &ImapAccount<'_>,
        protocol: Option<&str>,
        request: &Value,
        send: impl FnOnce(Vec<u8>),
    ) -> Option<()> {
        Revision::subsequent(protocol).ok()?;
        let id = request_id(&request["id"])?;
        let Some(call) = Call::parse(request) else {
            send(json!({"jsonrpc":"2.0","id":id,"error":{"code":-32602,"message":"Invalid draft arguments."}}).to_string().into_bytes());
            return Some(());
        };
        let denied = || reply(&id, "unavailable", json!({}));
        // Ponsonby validates the two optional identifiers separately.
        // An incomplete pair is a refused edit, never a create.
        if let Call::Save(input) = &call
            && input.reference.is_some() != input.expected_revision.is_some()
        {
            send(denied());
            return Some(());
        }
        let access = call.access();
        let authority = source.and_then(|source| {
            self.with_decision(|decision| {
                source.with_grant(self, &decision?, |enrollment, initial| {
                    let allowed = match access {
                        Access::Read => initial.read_drafts,
                        Access::Write => initial.write_drafts,
                    };
                    if !allowed {
                        return None;
                    }
                    let ledger = Ledger::open(source.settings.uid, enrollment).ok()?;
                    self.request.now()?;
                    Some(DraftAuthority {
                        session: self,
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
            send(denied());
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
            send(denied());
            return Some(());
        };
        let mut send = Some(send);
        match call {
            Call::Open(reference) => {
                if let Some(opened) = outbox.open(&mut mailbox, &reference) {
                    let response = reply(
                        &id,
                        "found",
                        json!({"draft":opened.draft,"revision":opened.revision}),
                    );
                    authority.with_grant(&authority.initial, || {
                        authority.ledger.with_head(&reference, |head| {
                            if head.is_some_and(|current| current.revision == opened.revision)
                                && self.request.now().is_some()
                                && let Some(send) = send.take()
                            {
                                send(response);
                            }
                        })
                    });
                }
            }
            Call::Save(args) => {
                let outcome = outbox.save(
                    &mut mailbox,
                    &args.request_id,
                    &args.draft,
                    args.reference.as_deref(),
                    args.expected_revision.as_deref(),
                );
                let response = match outcome {
                    SaveOutcome::Saved {
                        reference,
                        revision,
                    } => reply(
                        &id,
                        "saved",
                        json!({"reference":reference,"revision":revision}),
                    ),
                    SaveOutcome::Conflict => reply(&id, "conflict", json!({})),
                    SaveOutcome::Unknown => reply(&id, "unknown", json!({})),
                    SaveOutcome::Unavailable => denied(),
                };
                authority.with_grant(&authority.initial, || {
                    self.request.now()?;
                    send.take()?(response);
                    Some(())
                });
            }
        }
        if let Some(send) = send {
            send(denied());
        }
        Some(())
    }
}
