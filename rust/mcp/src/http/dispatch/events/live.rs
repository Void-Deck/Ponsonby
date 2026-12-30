// SPDX-License-Identifier: AGPL-3.0-only

//! Renewable, family-scoped subscriptions. Trial routing is independent.

mod origin;
mod sender;
mod status;
pub(in crate::http::dispatch) use status::RegistrationCounts;
mod storage;
mod worker;

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, SecondsFormat};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Endpoint, Failure, Request, now_ms, only};
use crate::{
    appointment_reminder::ReminderLeadTime,
    discovery::NotificationTools,
    event_calendar::AppointmentField,
    http::trial_callback::{
        callback_target,
        notification::{Change, Kind},
        signing_key,
    },
    stored_session::{
        StoredSearch,
        notifications::{ChangeRead, NotificationAccess},
    },
};
use storage::{Projection, Subscription, SubscriptionStatus};

const ARRIVAL: &str = "ponsonby.inbox.arrived";
const REMINDER: &str = "ponsonby.appointment.reminder";
const TASK_CHANGE: &str = "ponsonby.task.changed";
const APPOINTMENT_CHANGE: &str = "ponsonby.appointment.changed";
const LIFETIME: u64 = 30 * 86_400_000;
const CHALLENGE_CACHE: u64 = 300_000;
const MAX_SUBSCRIPTIONS: usize = 32;

#[derive(Default)]
pub(super) struct State {
    records: Mutex<()>,
    writing: Mutex<BTreeMap<String, usize>>,
    registering: Mutex<BTreeMap<String, Arc<()>>>,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
enum Filter {
    Inbox,
    Appointment { minutes: u16 },
    TaskChanges,
    AppointmentChanges,
}

impl Filter {
    fn parse(params: &Value) -> Option<Self> {
        let args = &params["arguments"];
        match params["name"].as_str()? {
            name @ (ARRIVAL | TASK_CHANGE | APPOINTMENT_CHANGE)
                if params.get("arguments").is_none() || only(args, &["origin"]) =>
            {
                Some(match name {
                    TASK_CHANGE => Self::TaskChanges,
                    APPOINTMENT_CHANGE => Self::AppointmentChanges,
                    _ => Self::Inbox,
                })
            }
            REMINDER if only(args, &["minutesBefore", "origin"]) => {
                let minutes = args["minutesBefore"].as_u64()?.try_into().ok()?;
                ReminderLeadTime::new(minutes)?;
                Some(Self::Appointment { minutes })
            }
            _ => None,
        }
    }

    fn kind(self) -> Kind {
        match self {
            Self::TaskChanges => Kind::TaskChange,
            Self::AppointmentChanges => Kind::AppointmentChange,
            Self::Inbox => Kind::Arrival,
            Self::Appointment { .. } => Kind::Reminder,
        }
    }

    fn authorized(self, search: &StoredSearch<'_>) -> Option<String> {
        let grant = search.notification_access()?;
        self.permitted(&grant).then_some(grant.binding)
    }

    fn permitted(self, grant: &NotificationAccess) -> bool {
        feed_permitted(self.kind(), grant)
    }

    async fn snapshot(
        self,
        search: &StoredSearch<'_>,
        start: u64,
        read: ChangeRead,
        current: impl Fn() -> bool,
    ) -> Option<Projection> {
        match self {
            Self::TaskChanges => search.notification_tasks(read, current).await,
            Self::AppointmentChanges => {
                search
                    .notification_appointments(start.try_into().ok()?, read, current)
                    .await
            }
            Self::Inbox | Self::Appointment { .. } => None,
        }
    }

    fn id(self, binding: &str, url: &str, pairing: Option<&str>, key: &[u8; 32]) -> String {
        // Keep the original identity for subscriptions with no origin argument.
        // Transport metadata is never part of the subscription arguments.
        let input = match pairing {
            Some(tag) => json!([
                "ponsonby/paired-events/v1",
                binding,
                url,
                self.kind(),
                self,
                tag
            ]),
            None => json!(["ponsonby/events/v1", binding, url, self.kind(), self]),
        };
        let key = hmac::Key::new(hmac::HMAC_SHA256, key);
        BASE64_URL_SAFE_NO_PAD.encode(hmac::sign(&key, input.to_string().as_bytes()))
    }
}

const LIVE_FEEDS: [Kind; 4] = [
    Kind::Arrival,
    Kind::TaskChange,
    Kind::AppointmentChange,
    Kind::Reminder,
];

fn feed_permitted(kind: Kind, grant: &NotificationAccess) -> bool {
    match kind {
        Kind::Arrival => grant.inbox,
        Kind::TaskChange => grant.tasks,
        Kind::AppointmentChange => grant.appointment_changes,
        Kind::Reminder => grant.reminders,
    }
}

fn reminder_id(key: &[u8; 32], id: &str, started: u64, occurrence: &str, due: i64) -> String {
    let input = json!(["ponsonby/reminder/v1", id, started, occurrence, due]);
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    BASE64_URL_SAFE_NO_PAD.encode(hmac::sign(&key, input.to_string().as_bytes()))
}

fn random_id() -> Option<String> {
    let mut bytes = [0u8; 24];
    SystemRandom::new().fill(&mut bytes).ok()?;
    Some(BASE64_URL_SAFE_NO_PAD.encode(bytes))
}

pub(super) fn is_notification(params: &Value) -> bool {
    matches!(
        params["name"].as_str(),
        Some(ARRIVAL | REMINDER | TASK_CHANGE | APPOINTMENT_CHANGE)
    )
}

impl Endpoint {
    pub(in crate::http) fn notifications_enabled(&self) -> bool {
        self.trial
            .broker
            .as_ref()
            .and_then(|broker| broker.sender())
            .is_some()
    }

    pub(in crate::http::dispatch) fn notification_tools(&self) -> NotificationTools {
        match &self.trial.broker {
            None => NotificationTools::Disabled,
            Some(broker) if broker.sender().is_some() => NotificationTools::StatusAndPairing,
            Some(_) => NotificationTools::StatusOnly,
        }
    }

    pub(in crate::http) fn offers_notifications(&self, search: &StoredSearch<'_>) -> bool {
        self.notifications_enabled() && search.notification_access().is_some()
    }

    pub(super) fn offer_catalog(&self, search: &StoredSearch<'_>, catalog: &mut Value) {
        if !self.notifications_enabled() {
            return;
        }
        let Some(grant) = search.notification_access() else {
            return;
        };
        let Some(events) = catalog["events"].as_array_mut() else {
            return;
        };
        let payload = json!({"type":"object","properties":{"reference":{"type":"string"}},
            "required":["reference"],"additionalProperties":false});
        let origin = json!({"type":"string",
            "description":"Use the private code returned by get_notification_origin in this conversation if available."});
        if feed_permitted(Kind::Arrival, &grant) {
            events.push(json!({"name":ARRIVAL,
                "description":"Receive a reference when a new message arrives in this inbox, including a reply. Check current access before opening it.",
                "delivery":["webhook"],"inputSchema":{"type":"object","properties":{"origin":origin},"additionalProperties":false},
                "payloadSchema":payload}));
        }
        for (kind, description) in [
            (
                Kind::TaskChange,
                "Get changes to managed tasks in this calendar. No longer listed can mean a task moved or became inaccessible.",
            ),
            (
                Kind::AppointmentChange,
                "Get changes to appointments in this calendar. No longer listed can mean an appointment moved or became inaccessible.",
            ),
        ] {
            if !feed_permitted(kind, &grant) {
                continue;
            }
            let mut schema = json!({"type":"object","properties":{"reference":{"type":"string"},
                "change":{"type":"string","enum":[Change::Added,Change::Revised,Change::NoLongerListed]}},
                "required":["reference","change"],"additionalProperties":false});
            if kind == Kind::AppointmentChange {
                schema["properties"]["changedFields"] = json!({
                    "type":"array","items":{"type":"string","enum":AppointmentField::ALL},
                    "minItems":1,"maxItems":AppointmentField::ALL.len(),"uniqueItems":true,
                    "description":"Visible fields that differ from the last acknowledged version, in the listed order. Included for revisions when the comparison is available."
                });
                schema["if"] = json!({"required":["changedFields"]});
                schema["then"] = json!({"properties":{"change":{"const":Change::Revised}}});
            }
            events.push(
                json!({"name":kind,"description":description,"delivery":["webhook"],
                "inputSchema":{"type":"object","properties":{"origin":{"type":"string",
                    "description":"Use the private code returned by get_notification_origin in this conversation to identify this subscription and skip this conversation’s own confirmed changes."}},
                    "additionalProperties":false},
                "payloadSchema":schema}),
            );
        }
        if feed_permitted(Kind::Reminder, &grant) {
            events.push(json!({"name":REMINDER,
                "description":"Receive a reference before each timed appointment in the approved calendar. Choose the lead time in whole minutes. All-day appointments are excluded.",
                "delivery":["webhook"],"inputSchema":{"type":"object","properties":{"minutesBefore":{
                    "type":"integer","minimum":1,"maximum":1440,"description":"How many minutes before the appointment to send the reminder."},"origin":origin},
                    "required":["minutesBefore"],"additionalProperties":false},"payloadSchema":payload}));
        }
    }

    pub(super) fn change_notification(
        &self,
        search: &StoredSearch<'_>,
        request: &Request<'_>,
        method: &str,
        params: &Value,
    ) -> Result<(), Failure> {
        let invalid = || request.reject(-32602, "Invalid event parameters.");
        let unavailable = || request.reject(-32601, "Event method unavailable.");
        let delivery = &params["delivery"];
        let Some(filter) = Filter::parse(params) else {
            return invalid();
        };
        let Some(url) = delivery["url"]
            .as_str()
            .filter(|url| callback_target(url).is_some())
        else {
            return invalid();
        };
        if delivery["mode"] != "webhook" {
            return invalid();
        }
        let Some(binding) = filter.authorized(search) else {
            return unavailable();
        };
        let Ok(origin) = self.subscription_origin(&binding, params, method == "events/subscribe")
        else {
            return invalid();
        };
        let pairing = origin
            .as_deref()
            .filter(|_| params["arguments"].get("origin").is_some());
        let id = filter.id(&binding, url, pairing, &self.config.reference_key);
        if method == "events/unsubscribe" {
            if !only(params, &["name", "arguments", "delivery", "_meta"])
                || !only(delivery, &["mode", "url"])
            {
                return invalid();
            }
            // No callback or provider availability is required to cancel.
            {
                let mut claims = self
                    .trial
                    .live
                    .registering
                    .lock()
                    .map_err(|_| Failure::Unavailable)?;
                claims.remove(&id);
                self.subscriptions(
                    |entries, _| {
                        if filter.authorized(search)? != binding {
                            return None;
                        }
                        entries.remove(&id);
                        Some(())
                    },
                    true,
                )
                .ok_or(Failure::Unavailable)?;
            }
            return request.current(|| request.enqueue("result", json!({})));
        }
        if method != "events/subscribe" || !self.notifications_enabled() {
            return unavailable();
        }
        let Some(secret) = delivery["secret"]
            .as_str()
            .filter(|s| signing_key(s).is_some())
        else {
            return invalid();
        };
        if !only(
            params,
            &["name", "arguments", "delivery", "ttlMs", "cursor", "_meta"],
        ) || !params["cursor"].is_null()
            || !only(delivery, &["mode", "url", "secret"])
        {
            return invalid();
        }
        let ttl = match params.get("ttlMs") {
            None | Some(Value::Null) => LIFETIME,
            Some(value) => match value.as_u64() {
                Some(n @ 1..) => n.min(LIFETIME),
                _ => return invalid(),
            },
        };
        let Some(claim) = Claim::acquire(&self.trial.live, &id) else {
            return request.reject(-32000, "Subscription update in progress.");
        };
        let at_capacity = || request.reject(-32000, "Notification subscription limit reached.");
        let (start, existing, full) = self
            .subscriptions(
                |entries, now| {
                    Some((
                        now,
                        entries.get(&id).cloned(),
                        entries.len() >= MAX_SUBSCRIPTIONS,
                    ))
                },
                false,
            )
            .ok_or(Failure::Unavailable)?;
        if full && existing.is_none() {
            return at_capacity();
        }
        let expires = start.checked_add(ttl).ok_or(Failure::Invalid)?;
        let cached = existing.as_ref().is_some_and(|s| {
            s.secret == secret
                && start
                    .checked_sub(s.verified)
                    .is_some_and(|elapsed| elapsed < CHALLENGE_CACHE)
        });
        if !cached && !self.verify_callback(&id, url, secret) {
            return request.enqueue(
                "error",
                json!({"code":-32015,"message":"Event callback unavailable.",
                "data":{"reason":"challenge_failed"}}),
            );
        }
        let signing_revision = random_id().ok_or(Failure::Unavailable)?;
        let fresh = if existing.is_none() {
            if filter.authorized(search).as_deref() != Some(&binding) || !claim.active() {
                return Err(Failure::Unauthorized);
            }
            let cursor = if filter == Filter::Inbox {
                let Ok(baseline) = search.imap.baseline_inbox() else {
                    return request.reject(-32000, "Inbox baseline unavailable.");
                };
                Some(baseline)
            } else {
                None
            };
            let baseline = match filter {
                Filter::TaskChanges | Filter::AppointmentChanges => {
                    let baseline_read =
                        filter.snapshot(search, start, ChangeRead::Subscribe, || {
                            claim.active()
                                && super::reply_open(request.send)
                                && filter.authorized(search).as_deref() == Some(&binding)
                        });
                    let Some(snapshot) = tokio::runtime::Handle::current().block_on(baseline_read)
                    else {
                        return request.reject(-32000, "Calendar baseline unavailable.");
                    };
                    Some(snapshot)
                }
                Filter::Inbox | Filter::Appointment { .. } => None,
            };
            let registration = Registration {
                origin: origin.clone(),
                binding: binding.clone(),
                filter,
                url: url.into(),
                secret: secret.into(),
                started: start,
                expires,
                signing_revision: signing_revision.clone(),
            };
            Some(
                registration
                    .start(cursor, baseline)
                    .ok_or(Failure::Unavailable)?,
            )
        } else {
            None
        };
        let time = DateTime::from_timestamp_millis(expires as i64).ok_or(Failure::Invalid)?;
        {
            let claims = self
                .trial
                .live
                .registering
                .lock()
                .map_err(|_| Failure::Unavailable)?;
            if !claim.matches(&claims)
                || !self.notifications_enabled()
                || !super::reply_open(request.send)
            {
                return Err(Failure::Unavailable);
            }
            let registered = self
                .subscriptions(
                    |entries, now| {
                        if now >= expires || filter.authorized(search)? != binding {
                            return None;
                        }
                        if let Some(entry) = fresh {
                            if entries.contains_key(&id) {
                                return None;
                            }
                            if entries.len() >= MAX_SUBSCRIPTIONS {
                                return Some(false);
                            }
                            entries.insert(id.clone(), entry);
                        } else {
                            // Keep any progress made while the new challenge was in flight.
                            let current = entries.get_mut(&id)?;
                            if current.signing_revision != existing.as_ref()?.signing_revision {
                                return None;
                            }
                            if !cached {
                                current.verified = start;
                            }
                            // A renewal with no conversation evidence cannot confirm
                            // exclusive ownership for subsequent status reads.
                            if origin.is_none() && current.origin.is_some() {
                                current.status.ownership_ambiguous = true;
                            }
                            // A callback with no origin argument can be shared. Once
                            // hints disagree, keep notifications on until cancellation.
                            if origin
                                .as_ref()
                                .is_some_and(|tag| current.origin.as_ref() != Some(tag))
                                || (origin.is_none() && current.secret != secret)
                            {
                                current.origin = None;
                            }
                            current.rotate_signing_key(secret, signing_revision);
                            current.expires = expires;
                        }
                        Some(true)
                    },
                    true,
                )
                .ok_or(Failure::Unavailable)?;
            if !registered {
                drop(claims);
                return at_capacity();
            }
        }
        request.current(|| {
            request.enqueue(
                "result",
                json!({"id":id, "cursor":null, "truncated":false,
                "refreshBefore":time.to_rfc3339_opts(SecondsFormat::Millis,true)}),
            )
        })
    }
}

/// The callback was verified. Only a complete baseline for its own feed
/// can turn the registration into a durable subscription.
struct Registration {
    filter: Filter,
    binding: String,
    origin: Option<String>,
    url: String,
    secret: String,
    signing_revision: String,
    started: u64,
    expires: u64,
}

impl Registration {
    fn start(
        self,
        cursor: Option<crate::imap::InboxCursor>,
        baseline: Option<Projection>,
    ) -> Option<Subscription> {
        let complete = match self.filter {
            Filter::Inbox => cursor.is_some() && baseline.is_none(),
            Filter::TaskChanges | Filter::AppointmentChanges => {
                baseline.is_some() && cursor.is_none()
            }
            Filter::Appointment { .. } => cursor.is_none() && baseline.is_none(),
        };
        if !complete || self.expires <= self.started {
            return None;
        }
        Some(Subscription {
            filter: self.filter,
            binding: self.binding,
            origin: self.origin,
            url: self.url,
            secret: self.secret,
            signing_revision: self.signing_revision,
            started: self.started,
            verified: self.started,
            expires: self.expires,
            registration_id: None,
            cursor: cursor.map(Into::into),
            baseline,
            waiting: Vec::new(),
            delivered: BTreeMap::new(),
            failures: 0,
            next_check: self.started,
            status: SubscriptionStatus {
                reminder_observed: matches!(self.filter, Filter::Appointment { .. })
                    .then_some(false),
                ..SubscriptionStatus::default()
            },
        })
    }
}

struct Claim<'a> {
    state: &'a State,
    id: &'a str,
    token: Arc<()>,
}

impl<'a> Claim<'a> {
    fn acquire(state: &'a State, id: &'a str) -> Option<Self> {
        let mut claims = state.registering.lock().ok()?;
        if claims.contains_key(id) {
            return None;
        }
        let token = Arc::new(());
        claims.insert(id.to_owned(), Arc::clone(&token));
        Some(Self { state, id, token })
    }

    fn matches(&self, claims: &BTreeMap<String, Arc<()>>) -> bool {
        claims
            .get(self.id)
            .is_some_and(|token| Arc::ptr_eq(token, &self.token))
    }

    fn active(&self) -> bool {
        self.state
            .registering
            .lock()
            .is_ok_and(|claims| self.matches(&claims))
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        if let Ok(mut claims) = self.state.registering.lock()
            && self.matches(&claims)
        {
            claims.remove(self.id);
        }
    }
}
