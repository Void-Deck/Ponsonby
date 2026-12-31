// SPDX-License-Identifier: AGPL-3.0-only

//! MCP event routing. The operator trial and renewable live subscriptions
//! have separate authorization, storage and lifetimes.
//! The reader never connects to the callback or gives the sender a bearer.

mod broker;
mod live;
pub(super) use live::RegistrationCounts;

use std::{
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, SecondsFormat};
use ring::{digest, hmac};
use serde_json::{Value, json};
use tokio::sync::{mpsc::Sender, oneshot};

use super::{Endpoint, Failure, Reply, json_bytes, reply_open};
use crate::{
    http::trial_callback::{callback_target, signing_key},
    protocol::{Revision, request_id, valid_envelope},
    stored_session::{Principal, StoredSession, VerifiedAccess},
};

const EVENT: &str = "ponsonby.test";
const MAX_MS: u64 = 300_000;

fn catalog() -> Value {
    json!({"events":[{
        "name": EVENT,
        "description": "Receive one fictional receipt when the operator triggers a temporary connection test. No mailbox data.",
        "delivery":["webhook"],
        "inputSchema":{"type":"object","properties":{"trial":{
            "type":"string","pattern":"^[0-9a-f]{32}$","description":"One-time test code supplied by the operator."
        }},"required":["trial"],"additionalProperties":false},
        "payloadSchema":{"type":"object","properties":{"receipt":{"type":"string"}},
            "required":["receipt"],"additionalProperties":false}
    }]})
}

#[derive(Default)]
pub(in crate::http) struct Trial {
    broker: Option<broker::Broker>,
    active: Mutex<Option<Slot>>,
    live: live::State,
}

impl Trial {
    pub(in crate::http) fn configured(uid: u32) -> Self {
        Self {
            broker: broker::Broker::configured(uid),
            ..Self::default()
        }
    }

    pub(super) fn available(&self) -> bool {
        self.broker.as_ref().is_some_and(broker::Broker::available)
    }
}

// A subscription ID is stable. Arc identity distinguishes concurrent attempts
// with the same ID, so a cancelled worker cannot release its successor.
struct Slot {
    id: Arc<str>,
    key_hash: digest::Digest,
    deadline: Deadline,
    // Dropping an armed slot wakes its worker immediately.
    armed: Option<oneshot::Sender<()>>,
}

struct Claim {
    endpoint: Weak<Endpoint>,
    id: Arc<str>,
}

impl Drop for Claim {
    fn drop(&mut self) {
        if let Some(endpoint) = self.endpoint.upgrade()
            && let Ok(mut active) = endpoint.trial.active.lock()
            && active
                .as_ref()
                .is_some_and(|s| Arc::ptr_eq(&self.id, &s.id))
        {
            *active = None;
        }
    }
}

#[derive(Clone, Copy)]
struct Deadline {
    utc_ms: u64,
    instant: Instant,
}

fn now_ms() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_millis()
        .try_into()
        .ok()
}

impl Deadline {
    fn new(ttl: u64, expiry: i64) -> Option<Self> {
        let instant = Instant::now();
        let now = now_ms()?;
        let bearer = u64::try_from(expiry).ok()?.checked_mul(1000)?;
        let utc_ms = bearer.min(now.checked_add(ttl.min(MAX_MS))?);
        (utc_ms > now).then(|| Self {
            utc_ms,
            instant: instant + Duration::from_millis(utc_ms - now),
        })
    }

    fn current(self) -> bool {
        Instant::now() < self.instant && now_ms().is_some_and(|now| now < self.utc_ms)
    }

    fn confirmed(self, id: &str) -> Result<Value, Failure> {
        let time =
            DateTime::from_timestamp_millis(self.utc_ms as i64).ok_or(Failure::Unavailable)?;
        Ok(
            json!({"id":id,"refreshBefore":time.to_rfc3339_opts(SecondsFormat::Millis, true),
            "cursor":null,"truncated":false}),
        )
    }
}

pub(super) struct Owner {
    principal: Principal,
    subject: String,
    session: String,
    revision: String,
    access_id: String,
    starts: i64,
    expires: i64,
}

impl Owner {
    pub(super) fn new(
        access: VerifiedAccess<'_>,
        principal: Principal,
        subject: &str,
        session: &StoredSession<'_>,
    ) -> Self {
        let (id, revision) = session.event_identity();
        Self {
            principal,
            subject: subject.into(),
            session: id.into(),
            revision: revision.into(),
            access_id: access.access_id.into(),
            starts: access.starts,
            expires: access.expires,
        }
    }

    fn subscription(&self, key: &[u8], url: &str, trial: &str) -> Arc<str> {
        let message = json!([
            "ponsonby/event-trial/v1",
            &self.subject,
            &self.session,
            EVENT,
            url,
            trial
        ]);
        let key = hmac::Key::new(hmac::HMAC_SHA256, key);
        let signature = hmac::sign(&key, message.to_string().as_bytes());
        BASE64_URL_SAFE_NO_PAD.encode(signature.as_ref()).into()
    }
}

struct Request<'a> {
    id: Value,
    session: &'a StoredSession<'a>,
    send: &'a Sender<Reply>,
}

impl Request<'_> {
    fn enqueue(&self, field: &str, value: Value) -> Result<(), Failure> {
        if !reply_open(self.send) {
            return Err(Failure::Unavailable);
        }
        let message = json!({"jsonrpc":"2.0", "id":self.id, (field):value});
        self.send
            .try_send(json_bytes(message.to_string()))
            .map_err(|_| Failure::Unavailable)
    }

    fn current<T>(&self, work: impl FnOnce() -> Result<T, Failure>) -> Result<T, Failure> {
        self.session
            .with_current_access(work)
            .ok_or(Failure::Unauthorized)?
    }

    fn reject(&self, code: i32, message: &str) -> Result<(), Failure> {
        self.enqueue("error", json!({"code":code,"message":message}))
    }
}

fn only(value: &Value, fields: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|params| params.keys().all(|k| fields.contains(&k.as_str())))
}

struct Target<'a> {
    url: &'a str,
    trial: &'a str,
}

impl<'a> Target<'a> {
    fn parse(params: &'a Value) -> Option<Self> {
        let args = &params["arguments"];
        let trial = args["trial"].as_str()?;
        let delivery = &params["delivery"];
        let url = delivery["url"].as_str()?;
        callback_target(url)?;
        (params["name"] == EVENT
            && delivery["mode"] == "webhook"
            && only(args, &["trial"])
            && trial.len() == 32
            && trial
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
        .then_some(Self { url, trial })
    }
}

impl Endpoint {
    pub(super) fn events(
        self: &Arc<Self>,
        search: &crate::stored_session::StoredSearch<'_>,
        owner: Owner,
        route: Value,
        version: Option<&str>,
        send: &Sender<Reply>,
    ) -> Result<(), Failure> {
        Revision::subsequent(version).map_err(|_| Failure::Invalid)?;
        if !valid_envelope(&route) {
            return Err(Failure::Invalid);
        }
        let request = Request {
            id: request_id(&route["id"]).ok_or(Failure::Invalid)?,
            session: search.session,
            send,
        };
        let invalid = || request.reject(-32602, "Invalid event parameters.");
        let unavailable = || request.reject(-32601, "Event method unavailable.");
        let params = &route["params"];
        let method = route["method"].as_str().ok_or(Failure::Invalid)?;
        if method == "events/list" {
            if route.get("params").is_some()
                && (!only(params, &["cursor", "_meta"]) || !params["cursor"].is_null())
            {
                return invalid();
            }
            let mut events = if self.trial.available() {
                catalog()
            } else {
                json!({"events":[]})
            };
            self.offer_catalog(search, &mut events);
            return request.current(|| request.enqueue("result", events));
        }
        if live::is_notification(params) {
            return self.change_notification(search, &request, method, params);
        }
        let Some(broker) = &self.trial.broker else {
            return unavailable();
        };
        let Some(target) = Target::parse(params) else {
            return invalid();
        };
        let id = owner.subscription(&self.config.reference_key, target.url, target.trial);
        let delivery = &params["delivery"];
        if method == "events/unsubscribe" {
            if !only(params, &["name", "arguments", "delivery", "_meta"])
                || !only(delivery, &["mode", "url"])
            {
                return invalid();
            }
            return request.current(|| {
                let mut slot = self.trial.active.lock().map_err(|_| Failure::Unavailable)?;
                if slot.as_ref().is_some_and(|s| s.id == id) {
                    *slot = None;
                }
                request.enqueue("result", json!({}))
            });
        }
        if method != "events/subscribe" || !broker.available() {
            return unavailable();
        }
        if !only(
            params,
            &["name", "arguments", "delivery", "ttlMs", "cursor", "_meta"],
        ) || !only(delivery, &["mode", "url", "secret"])
            || !params["cursor"].is_null()
        {
            return invalid();
        }
        let Some(secret) = delivery["secret"]
            .as_str()
            .filter(|secret| signing_key(secret).is_some())
        else {
            return invalid();
        };
        let ttl = match &params["ttlMs"] {
            Value::Null => MAX_MS,
            n => match n.as_u64() {
                Some(t @ 1..) => t,
                _ => return invalid(),
            },
        };
        let deadline = Deadline::new(ttl, owner.expires).ok_or(Failure::Unauthorized)?;
        let key_hash = digest::digest(&digest::SHA256, secret.as_bytes());
        let reserved = request.current(|| {
            let mut slot = self.trial.active.lock().map_err(|_| Failure::Unavailable)?;
            if let Some(existing) = slot.as_ref() {
                if existing.id == id
                    && existing.armed.is_some()
                    && existing.deadline.current()
                    && existing.deadline.utc_ms <= deadline.utc_ms
                    && existing.key_hash.as_ref() == key_hash.as_ref()
                {
                    request.enqueue("result", existing.deadline.confirmed(&id)?)?;
                } else {
                    request.reject(-32000, "Event trial already reserved.")?;
                }
                return Ok(false);
            }
            *slot = Some(Slot {
                id: Arc::clone(&id),
                key_hash,
                deadline,
                armed: None,
            });
            Ok(true)
        })?;
        if !reserved {
            return Ok(());
        }
        let claim = Claim {
            endpoint: Arc::downgrade(self),
            id,
        };
        let runtime = tokio::runtime::Handle::current();
        let Some(stream) = runtime.block_on(broker.verify(&target, secret, &claim.id, deadline))
        else {
            drop(claim);
            return request.enqueue(
                "error",
                json!({
                    "code": -32015,
                    "message": "Event callback unavailable.",
                    "data": {"reason": "challenge_failed"}
                }),
            );
        };
        let (armed, cancelled) = oneshot::channel();
        request.current(|| {
            let mut slot = self.trial.active.lock().map_err(|_| Failure::Unavailable)?;
            let s = slot
                .as_mut()
                .filter(|s| Arc::ptr_eq(&s.id, &claim.id) && deadline.current())
                .ok_or(Failure::Unavailable)?;
            s.armed = Some(armed);
            request.enqueue("result", deadline.confirmed(&claim.id)?)
        })?;
        runtime.spawn(broker::wait(stream, claim, owner, deadline, cancelled));
        Ok(())
    }
}
