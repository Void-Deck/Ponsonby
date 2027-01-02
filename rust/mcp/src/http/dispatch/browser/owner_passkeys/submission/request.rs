// SPDX-License-Identifier: AGPL-3.0-only

//! A connected holder may request a browser review of one saved draft.

use std::time::Duration;

use serde::{Deserialize, de::IgnoredAny};
use serde_json::{Value, json};
use tokio::time::Instant;

use super::{Approvals, Endpoint, OwnerPasskeys, Pending};
use crate::{
    discovery::{InventoryAccess, NotificationTools, ToolSet, client_capabilities::Metadata},
    http::{dispatch::Failure, passkey_enrollment::Pairing, send_review::ReviewSite},
    outbox::{
        approval::chat::{self, CardAccess},
        is_lowercase_hex, valid_request_id,
    },
    protocol::{Revision, request_id, valid_envelope},
    request_budget,
    session_ledger::accounts::AccountAccess,
    stored_session::{StoredSearch, VerifiedAccess},
};

pub(in crate::http) struct RequestAccess<'a> {
    approvals: &'a Approvals,
    passkeys: &'a OwnerPasskeys,
    account: &'a AccountAccess,
    issuer: &'a str,
    holder: String,
    now: fn() -> Option<i64>,
}

impl Endpoint {
    pub(in crate::http) fn send_request_access<'a>(
        &'a self,
        account: &'a AccountAccess,
    ) -> Option<RequestAccess<'a>> {
        let approvals = self.approvals.as_ref()?;
        let passkeys = self.owner_passkeys.as_ref()?;
        let issuer = &self.config.issuer;
        let origin = &self.config.browser.as_ref()?.origin;
        if !approvals.mode.permits(account) {
            return None;
        }
        let holder = super::super::holder_identity(issuer, origin, &account.mailbox).ok()?;
        Some(RequestAccess {
            approvals,
            passkeys,
            account,
            issuer,
            holder,
            now: self.now,
        })
    }
}

pub(in crate::http) struct Inventory<'a, 's> {
    pub(in crate::http) search: &'a StoredSearch<'s>,
    pub(in crate::http) approval: Option<&'a RequestAccess<'a>>,
}

impl InventoryAccess for Inventory<'_, '_> {
    const SERVES_APPS: bool = true;

    fn release_inventory(
        &self,
        notifications: NotificationTools,
        enqueue: impl FnOnce(Option<ToolSet<'_>>),
    ) {
        if let Some(approval) = self.approval {
            self.search.release_inventory_with(
                notifications,
                Some(&|owner, connection, session| approval.tool(owner, connection, session)),
                enqueue,
            );
        } else {
            self.search.release_inventory(notifications, enqueue);
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    #[serde(rename = "jsonrpc")]
    _jsonrpc: IgnoredAny,
    #[serde(rename = "method")]
    _method: IgnoredAny,
    id: Value,
    #[serde(deserialize_with = "crate::named_fields")]
    params: Call,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    name: String,
    #[serde(deserialize_with = "crate::named_fields")]
    arguments: chat::Request,
    _meta: Option<Metadata>,
}

impl RequestAccess<'_> {
    fn pairing(&self) -> Option<Pairing> {
        self.passkeys
            .store
            .stored_pairing(&self.holder, self.issuer)
            .ok()?
    }

    fn card_access<'a>(
        pairing: &'a Pairing,
        owner: &'a str,
        connection: &'a str,
        session: &'a str,
        now: i64,
    ) -> CardAccess<'a> {
        CardAccess {
            holder_id: owner,
            connection_id: connection,
            session_id: session,
            paired_key: pairing.public_key(),
            passkey: pairing.passkey(),
            enabled: true,
            now,
        }
    }

    fn tool(&self, owner: &str, connection: &str, session: &str) -> Option<Value> {
        let pairing = self.pairing()?;
        let now = (self.now)()?;
        self.approvals
            .site
            .tools(Self::card_access(&pairing, owner, connection, session, now))
            .into_iter()
            .find(|tool| tool["name"] == chat::REQUEST_TOOL)
    }

    pub(in crate::http) fn with_resource<T>(
        &self,
        search: &StoredSearch<'_>,
        release: impl FnOnce((&ReviewSite, &str)) -> T,
    ) -> Option<T> {
        search.with_send_draft_identity(|owner, connection, session| {
            let tool = self.tool(owner, connection, session)?;
            let uri = tool.pointer("/_meta/ui/resourceUri")?.as_str()?;
            Some(release((&self.approvals.site, uri)))
        })
    }

    pub(in crate::http) fn request(
        &self,
        search: &StoredSearch<'_>,
        route: &Value,
        body: &[u8],
        version: Option<&str>,
        bearer: VerifiedAccess<'_>,
        release: impl FnOnce(Vec<u8>),
    ) -> Result<(), Failure> {
        Revision::subsequent(version).map_err(|_| Failure::Invalid)?;
        if !valid_envelope(route) || route["method"] != "tools/call" {
            return Err(Failure::Invalid);
        }
        let request: Request = serde_json::from_slice(body).map_err(|_| Failure::Invalid)?;
        let id = request_id(&request.id).ok_or(Failure::Invalid)?;
        let reference = &request.params.arguments.reference;
        let revision = route["params"]["arguments"]["expectedRevision"]
            .as_str()
            .ok_or(Failure::Invalid)?;
        if request.params.name != chat::REQUEST_TOOL
            || !crate::session_ledger::tool_review::registered(chat::REQUEST_TOOL)
            || !valid_request_id(reference)
            || !is_lowercase_hex(revision, 64)
        {
            return Err(Failure::Invalid);
        }
        let arguments =
            serde_json::to_vec(&request.params.arguments).map_err(|_| Failure::Invalid)?;
        let identity = search.send_draft_identity().ok_or(Failure::Forbidden)?;
        let pairing = self.pairing().ok_or(Failure::Forbidden)?;
        let generation = pairing.generation();
        search.with_send_draft(reference, generation, |live| {
            if !self.approvals.mode.accepts(live.saved, &self.account.mailbox) {
                return None;
            }
            if live.scope.owner_id != identity.0
                || live.scope.connection_id != identity.1
                || live.session_id != identity.2
            {
                return None;
            }
            // Pairing changes take the login lock. Never wait on it or the
            // approval ledger while holding the live draft and session guards.
            let _logins = self.passkeys.logins.try_lock().ok()?;
            let pairing = self.pairing()?;
            if pairing.generation() != generation || !request_budget::is_active() {
                return None;
            }
            let expires = live.now.checked_add(chat::REVIEW_SECONDS)?.min(bearer.expires);
            if !(bearer.starts..expires).contains(&live.now) {
                return None;
            }
            let remaining = u64::try_from(expires - live.now).ok()?;
            let until = Instant::now() + Duration::from_secs(remaining);
            let access = Self::card_access(&pairing, &identity.0, &identity.1, &identity.2, live.now);
            let now = live.now;
            let mut state = self.approvals.state.try_lock().ok()?;
            state.retain_pairing(&self.holder, generation, now);
            if !state.has_room(&self.holder, now) {
                return None;
            }
            let (card, mut result) = self.approvals.site
                .request_until(state.storage.ledger(), access, &arguments, expires, || Some(live))
                .ok()?;
            state.insert(Pending {
                card,
                reference: reference.clone(),
                holder: self.holder.clone(),
                scope_owner: identity.0,
                pairing_generation: generation.to_owned(),
                subject: self.account.subject.clone(),
                access_id: bearer.access_id.to_owned(),
                starts_at: bearer.starts,
                expires_at: expires,
                deadline: until,
            }, now)?;
            result["content"] = json!([{"type":"text","text":"Review is pending with the mailbox holder. Nothing has been sent."}]);
            release(json!({"jsonrpc":"2.0","id":id,"result":result}).to_string().into_bytes());
            Some(())
        }).ok_or(Failure::Forbidden)
    }
}

#[cfg(feature = "approval-rehearsal")]
pub(super) fn fictional_sender(address: &str) -> bool {
    address.split_once('@').is_some_and(|(local, domain)| {
        !local.is_empty() && domain.eq_ignore_ascii_case("example.test")
    })
}

#[cfg(feature = "approval-rehearsal")]
pub(super) fn fictional_draft(
    saved: &crate::outbox::approval::SavedDraft<'_>,
    mailbox: &str,
) -> bool {
    if saved.sender() != mailbox || !fictional_sender(mailbox) {
        return false;
    }
    let draft = saved.draft();
    draft
        .to
        .iter()
        .chain(&draft.cc)
        .chain(&draft.bcc)
        .all(|address| {
            address.split_once('@').is_some_and(|(_, domain)| {
                matches!(domain.rsplit_once('.'), Some((_, top))
                if top.eq_ignore_ascii_case("test") || top.eq_ignore_ascii_case("invalid"))
            })
        })
}
