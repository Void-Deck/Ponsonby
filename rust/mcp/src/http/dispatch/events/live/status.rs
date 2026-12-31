// SPDX-License-Identifier: AGPL-3.0-only

//! Durable delivery evidence. MCP callers see only their conversation.
//! The signed-in mailbox holder gets aggregate counts per session.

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
    fn observation(&self) -> (Option<bool>, Option<u16>) {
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
        (observed, minutes)
    }

    fn acknowledged(&self) -> bool {
        self.status.delivery_acknowledged || !self.delivered.is_empty()
    }

    fn status_summary(&self) -> Option<Value> {
        let (observed, minutes) = self.observation();
        let monitoring = match observed {
            Some(true) => "ready",
            Some(false) => "initializing",
            None => "unknown",
        };
        let delivery = if self.acknowledged() {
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

#[derive(Default, Clone, Copy)]
pub(in crate::http::dispatch) struct RegistrationCounts {
    pub unverified: bool,
    pub total: usize,
    pub ready: usize,
    pub acknowledged: usize,
    pub retrying: usize,
}

impl Endpoint {
    // Run only after releasing the grant and session locks. A registration
    // records a subscription, not proof of continued provider access.
    pub(in crate::http::dispatch) fn registration_counts(
        &self,
        cards: &[crate::session_ledger::accounts::management::Card],
    ) -> Option<Vec<[RegistrationCounts; 4]>> {
        use crate::stored_session::{Principal, notifications::Binding};
        if matches!(self.notification_tools(), NotificationTools::Disabled) {
            return None;
        }
        self.inspect_subscriptions(|entries| {
            let now = now_ms()?;
            let mut counts = vec![[RegistrationCounts::default(); 4]; cards.len()];
            for entry in entries?.values().filter(|sub| sub.expires > now) {
                let binding = Binding::parse(&entry.binding)?;
                let Some(index) = cards.iter().position(|card| {
                    card.id == binding.session_id
                        && card.account == (binding.principal == Principal::Account)
                }) else {
                    continue;
                };
                let feed = LIVE_FEEDS
                    .iter()
                    .position(|kind| *kind == entry.filter.kind())?;
                let tally = &mut counts[index][feed];
                // Never attribute a receipt to a different approval or a
                // previous calendar at the same session. Use the worker's
                // local authority check without polling either provider.
                if self.with_notification_authority(&entry.binding, |search| {
                    entry.filter.authorized(search).as_deref() == Some(entry.binding.as_str())
                }) != Some(true)
                {
                    tally.unverified = true;
                    continue;
                }
                tally.total += 1;
                tally.ready += usize::from(entry.observation().0 == Some(true));
                tally.acknowledged += usize::from(entry.acknowledged());
                tally.retrying += usize::from(
                    entry.failures != 0
                        || entry.waiting.iter().any(|pending| pending.attempts != 0),
                );
            }
            Some(counts)
        })
    }
}
