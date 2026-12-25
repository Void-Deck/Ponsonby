// SPDX-License-Identifier: AGPL-3.0-only

//! A conversation hint can silence its own confirmed transition. It never
//! selects a mailbox, grants access or identifies an actor for authorization.

use super::{Endpoint, Filter, StoredSearch, Subscription, only};
use crate::{
    calendar_membership::MAX_REPORT_ROWS, mail_page::PageCall,
    stored_session::notifications::ConfirmedEdit,
};
use base64::prelude::{BASE64_URL_SAFE_NO_PAD as URL, Engine as _};
use ring::hmac;
use serde_json::{Value, json};

fn conversation(params: &Value) -> Option<&str> {
    let hint = params["_meta"]["openai/session"].as_str()?;
    (!hint.is_empty()
        && hint.len() <= 256
        && !hint.chars().any(|c| c.is_control() || c.is_whitespace()))
    .then_some(hint)
}

struct Pairing<'a> {
    key: hmac::Key,
    binding: &'a str,
}

impl<'a> Pairing<'a> {
    fn new(endpoint: &Endpoint, binding: &'a str) -> Self {
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, &endpoint.config.reference_key),
            binding,
        }
    }

    fn message(&self, domain: &str, value: &str) -> String {
        json!([domain, self.binding, value]).to_string()
    }

    fn fingerprint(&self, chat: &str) -> String {
        let input = self.message("ponsonby/change-origin/v1", chat);
        URL.encode(hmac::sign(&self.key, input.as_bytes()))
    }

    fn issue(&self, chat: &str) -> String {
        let tag = self.fingerprint(chat);
        let input = self.message("ponsonby/change-pairing/v1", &tag);
        let signature = URL.encode(hmac::sign(&self.key, input.as_bytes()));
        format!("{tag}.{signature}")
    }

    fn verify(&self, token: &str) -> Option<String> {
        if token.len() != 87 {
            return None;
        }
        let (tag, signature) = token.split_once('.')?;
        if tag.len() != 43 {
            return None;
        }
        let input = self.message("ponsonby/change-pairing/v1", tag);
        hmac::verify(&self.key, input.as_bytes(), &URL.decode(signature).ok()?).ok()?;
        Some(tag.to_owned())
    }
}

impl Endpoint {
    pub(super) fn subscription_origin(
        &self,
        filter: Filter,
        binding: &str,
        params: &Value,
        subscribing: bool,
    ) -> Result<Option<String>, ()> {
        if !matches!(filter, Filter::TaskChanges | Filter::AppointmentChanges) {
            return Ok(None);
        }
        let pairing = Pairing::new(self, binding);
        let automatic = conversation(params).map(|hint| pairing.fingerprint(hint));
        let Some(value) = params["arguments"].get("origin") else {
            return Ok(automatic);
        };
        let paired = pairing.verify(value.as_str().ok_or(())?).ok_or(())?;
        if subscribing && automatic.is_some_and(|tag| tag != paired) {
            return Err(());
        }
        Ok(Some(paired))
    }

    pub(in crate::http::dispatch) fn notification_origin(
        &self,
        search: &StoredSearch<'_>,
        request: &Value,
        version: Option<&str>,
        deliver: impl FnOnce(Vec<u8>, bool),
    ) -> Option<()> {
        crate::protocol::Revision::subsequent(version).ok()?;
        let call = PageCall::parse(request, "get_notification_origin")?;
        if !only(call.params, &["name", "arguments", "_meta"])
            || call
                .params
                .get("arguments")
                .is_some_and(|args| !only(args, &[]))
        {
            deliver(call.invalid("Invalid notification arguments."), false);
            return Some(());
        }
        let release = |origin: Option<String>| {
            let result = match &origin {
                Some(tag) => json!({"status":"available","origin":tag}),
                None => json!({"status":"unavailable"}),
            };
            deliver(call.success(&result)?, origin.is_some());
            Some(())
        };
        if !self.notifications_enabled() {
            return release(None);
        }
        search.with_current_notifications(|access| {
            let origin = conversation(call.params)
                .filter(|_| access.tasks || access.appointment_changes)
                .map(|hint| Pairing::new(self, &access.binding).issue(hint));
            release(origin)
        })?
    }

    pub(in crate::http::dispatch) fn acknowledge_own_change(
        &self,
        search: &StoredSearch<'_>,
        params: &Value,
        edit: ConfirmedEdit<'_>,
    ) {
        let Some(hint) = conversation(params) else {
            return;
        };
        let filter = if edit.is_task() {
            Filter::TaskChanges
        } else {
            Filter::AppointmentChanges
        };
        if !self.notifications_enabled() {
            return;
        }
        // Take the records lock before consulting current authority, as
        // registration does. A missed checkpoint leaves delivery enabled.
        self.subscriptions(
            |entries, _| {
                let binding = filter.authorized(search)?;
                let tag = Pairing::new(self, &binding).fingerprint(hint);
                let mut changed = false;
                for sub in entries.values_mut() {
                    if sub.filter == filter
                        && sub.binding == binding
                        && sub.origin.as_ref() == Some(&tag)
                    {
                        changed |= sub.acknowledge_confirmed(search, &edit).is_some();
                    }
                }
                changed.then_some(())
            },
            true,
        );
    }
}

impl Subscription {
    fn acknowledge_confirmed(
        &mut self,
        search: &StoredSearch<'_>,
        edit: &ConfirmedEdit<'_>,
    ) -> Option<()> {
        let (reference, before, after) = edit.projection(search, self.started.try_into().ok()?)?;
        if self
            .waiting
            .iter()
            .any(|pending| pending.reference == reference)
        {
            return None;
        }
        let baseline = self.baseline.as_mut()?;
        match (baseline.get(&reference), before) {
            (None, None) if baseline.len() < MAX_REPORT_ROWS => {}
            (Some(saved), Some(previous)) if saved.same_revision(&previous) => {}
            // There may be another unacknowledged change on this member.
            _ => return None,
        }
        if let Some(current) = after {
            baseline.insert(reference, current);
        } else {
            baseline.remove(&reference)?;
        }
        Some(())
    }
}

// A writable calendar can lack a managed-task claim. Defer committing
// observations for this origin until confirmed writers have advanced their
// own baselines. Never hold a records or writer lock across provider I/O.
pub(in crate::http::dispatch) struct ActiveWrite<'a> {
    endpoint: &'a Endpoint,
    tag: String,
}

impl Drop for ActiveWrite<'_> {
    fn drop(&mut self) {
        if let Ok(mut writing) = self.endpoint.trial.live.writing.lock()
            && let Some(count) = writing.get_mut(&self.tag)
        {
            *count -= 1;
            if *count == 0 {
                writing.remove(&self.tag);
            }
        }
    }
}

impl Endpoint {
    pub(in crate::http::dispatch) fn begin_notification_write(
        &self,
        search: &StoredSearch<'_>,
        params: &Value,
    ) -> Option<ActiveWrite<'_>> {
        let chat = conversation(params)?;
        if !self.notifications_enabled() {
            return None;
        }
        let access = search.notification_access()?;
        let tag = Pairing::new(self, &access.binding).fingerprint(chat);
        let mut writing = self.trial.live.writing.lock().ok()?;
        *writing.entry(tag.clone()).or_default() += 1;
        Some(ActiveWrite {
            endpoint: self,
            tag,
        })
    }

    pub(super) fn origin_writing(&self, sub: &Subscription) -> bool {
        sub.origin.as_ref().is_some_and(|tag| {
            self.trial
                .live
                .writing
                .lock()
                .is_ok_and(|writing| writing.contains_key(tag))
        })
    }
}
