// SPDX-License-Identifier: AGPL-3.0-only

//! Report only durable evidence scoped to the current family and conversation.

use chrono::{DateTime, SecondsFormat};
use serde_json::{Value, json};

use super::{
    Endpoint, Filter, Kind, LIVE_FEEDS, NotificationTools, StoredSearch, feed_permitted, now_ms,
    only,
    origin::{Pairing, conversation},
    storage::{Subscription, Subscriptions},
};
use crate::{mail_page::PageCall, protocol::Revision};

impl Endpoint {
    pub(in crate::http::dispatch) fn notification_status(
        &self,
        search: &StoredSearch<'_>,
        request: &Value,
        version: Option<&str>,
        deliver: impl Fn(Vec<u8>, bool),
    ) -> Option<()> {
        Revision::subsequent(version).ok()?;
        let call = PageCall::parse(request, "get_notification_status")?;
        if !only(call.params, &["name", "arguments", "_meta"])
            || call
                .params
                .get("arguments")
                .is_some_and(|args| !only(args, &[]))
        {
            deliver(call.invalid("Invalid notification arguments."), false);
            return Some(());
        }

        let unavailable = || call.success(&json!({"status":"unavailable","events":[]}));
        let status = match self.notification_tools() {
            NotificationTools::StatusAndPairing => "available",
            NotificationTools::StatusOnly => "senderUnavailable",
            NotificationTools::Disabled => {
                deliver(unavailable()?, false);
                return Some(());
            }
        };

        self.inspect_subscriptions(|entries| {
            search
                .with_current_notifications(|access| {
                    let chat = conversation(call.params)
                        .map(|hint| Pairing::new(self, &access.binding).fingerprint(hint));
                    let snapshot = entries.zip(chat.as_deref()).zip(now_ms());
                    let events = LIVE_FEEDS
                        .into_iter()
                        .filter(|kind| feed_permitted(*kind, &access))
                        .map(|kind| {
                            let (registration, subscriptions) = match snapshot {
                                Some(((entries, chat), now)) => {
                                    registration_status(entries, kind, &access.binding, chat, now)
                                }
                                None => ("unknown", Vec::new()),
                            };
                            json!({
                                "name":kind,
                                "registration":registration,
                                "subscriptions":subscriptions
                            })
                        })
                        .collect::<Vec<_>>();
                    let bytes = call.success(&json!({"status":status,"events":events}))?;
                    deliver(bytes, entries.is_some());
                    Some(())
                })
                .flatten()
                .or_else(|| {
                    deliver(unavailable()?, false);
                    Some(())
                })
        })
    }
}

fn registration_status(
    entries: &Subscriptions,
    kind: Kind,
    binding: &str,
    chat: &str,
    now: u64,
) -> (&'static str, Vec<Value>) {
    let mut summaries = Vec::new();
    let mut ambiguous = false;
    for entry in entries.values().filter(|entry| {
        entry.binding == binding && entry.filter.kind() == kind && entry.expires > now
    }) {
        match entry.origin.as_deref() {
            Some(owner) if !entry.status.ownership_ambiguous => {
                if owner == chat {
                    match entry.status_summary() {
                        Some(summary) => summaries.push(summary),
                        None => ambiguous = true,
                    }
                }
            }
            _ => ambiguous = true,
        }
    }
    // A partial list can look like a missed registration and invite a
    // duplicate subscription, especially when reminder lead times differ.
    if ambiguous {
        ("unknown", Vec::new())
    } else if summaries.is_empty() {
        ("missing", summaries)
    } else {
        ("registered", summaries)
    }
}

impl Subscription {
    fn status_summary(&self) -> Option<Value> {
        let (observed, minutes) = match self.filter {
            Filter::Inbox => (self.cursor.map(|_| true), None),
            Filter::TaskChanges | Filter::AppointmentChanges => {
                (self.baseline.as_ref().map(|_| true), None)
            }
            Filter::Appointment { minutes } => {
                let observed = self.status.reminder_observed.or_else(|| {
                    // Older records only prove a completed check when it found an occurrence.
                    (!self.waiting.is_empty() || !self.delivered.is_empty()).then_some(true)
                });
                (observed, Some(minutes))
            }
        };
        let monitoring = match observed {
            Some(true) => "ready",
            Some(false) => "initializing",
            None => "unknown",
        };
        let delivery = if self.status.delivery_acknowledged || !self.delivered.is_empty() {
            "acknowledged"
        } else {
            "unverified"
        };
        let deadline = DateTime::from_timestamp_millis(self.expires.try_into().ok()?)?;
        let mut summary = json!({
            "monitoring":monitoring,
            "delivery":delivery,
            "refreshBefore":deadline.to_rfc3339_opts(SecondsFormat::Millis, true)
        });
        if let Some(minutes) = minutes {
            summary["minutesBefore"] = json!(minutes);
        }
        Some(summary)
    }
}
