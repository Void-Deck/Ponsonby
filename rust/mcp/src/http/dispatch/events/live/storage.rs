// SPDX-License-Identifier: AGPL-3.0-only

//! Small, bounded, authenticated snapshots in the existing private sessions
//! volume. Cursor and outbox are one durable transition, even on power loss.

use std::collections::BTreeMap;
use std::num::NonZeroU32;

use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    hkdf::{HKDF_SHA256, Salt},
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};

use super::{Endpoint, Filter, now_ms};
use crate::{
    imap::InboxCursor, private_storage::PrivateDirectory,
    stored_session::notifications::ChangeFingerprint,
};

const FILE: &str = "notifications.v1";
const LIMIT: usize = 8 * 1024 * 1024;

pub(super) type Subscriptions = BTreeMap<String, Subscription>;
pub(super) type Projection = BTreeMap<String, ChangeFingerprint>;

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub(super) struct Subscription {
    pub binding: String,
    // A family-scoped digest. Neither conversation IDs nor pairing codes are stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    pub filter: Filter,
    pub url: String,
    pub secret: String,
    pub started: u64,
    pub verified: u64,
    pub expires: u64,
    // New incarnation on (re)registration. Old in-flight results cannot
    // change a replacement subscription, even if the deterministic ID matches.
    #[serde(rename = "generation")]
    pub signing_revision: String,
    // An in-flight receipt survives signing-key rotation, but never an
    // unsubscribe followed by a new registration in the same millisecond.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_id: Option<String>,
    pub cursor: Option<Progress>,
    // Only scoped references and keyed digests of consented fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<Projection>,
    pub waiting: Vec<Pending>,
    // Opaque occurrence key to due instant. A backwards clock step must
    // not cause a delivered reminder to fire twice within this subscription.
    pub delivered: BTreeMap<String, i64>,
    pub failures: u8,
    pub next_check: u64,
    #[serde(default, skip_serializing_if = "SubscriptionStatus::is_empty")]
    pub status: SubscriptionStatus,
}

#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub(super) struct SubscriptionStatus {
    pub reminder_observed: Option<bool>,
    pub delivery_acknowledged: bool,
    pub ownership_ambiguous: bool,
}

impl SubscriptionStatus {
    fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

impl Subscription {
    // Replace the worker signing revision on a verified key change, retaining
    // the first signing revision for accepted receipts already on their way.
    pub(super) fn rotate_signing_key(&mut self, secret: &str, signing_revision: String) {
        if self.secret != secret {
            self.secret = secret.into();
            let prior = std::mem::replace(&mut self.signing_revision, signing_revision);
            self.registration_id.get_or_insert(prior);
        }
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
pub(super) struct Progress(NonZeroU32, NonZeroU32, NonZeroU32);

impl From<InboxCursor> for Progress {
    fn from(cursor: InboxCursor) -> Self {
        Self(
            cursor.uid_validity,
            cursor.next_uid,
            cursor.observed_uid_next,
        )
    }
}

impl From<Progress> for InboxCursor {
    fn from(cursor: Progress) -> Self {
        Self {
            uid_validity: cursor.0,
            next_uid: cursor.1,
            observed_uid_next: cursor.2,
        }
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub(super) struct Pending {
    pub id: String,
    pub reference: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<super::Change>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<ChangeFingerprint>,
    pub occurred_ms: i64,
    pub occurrence: Option<String>,
    pub attempts: u8,
    pub retry_ms: u64,
}

pub(super) struct Store<'a> {
    directory: PrivateDirectory,
    cipher: LessSafeKey,
    context: &'a str,
}

impl<'a> Store<'a> {
    fn open(endpoint: &'a Endpoint) -> Option<Self> {
        let config = &endpoint.config;
        Self::at(
            &config.session_dir,
            config.uid,
            &config.mail_key,
            &config.session_binding,
        )
    }

    pub(super) fn at(
        path: &std::path::Path,
        uid: u32,
        key: &[u8; 32],
        context: &'a str,
    ) -> Option<Self> {
        let directory = PrivateDirectory::open(path, uid).ok()?;
        let keys = Salt::new(HKDF_SHA256, b"ponsonby/notifications/v1").extract(key);
        let info = [context.as_bytes()];
        let key = keys.expand(&info, &AES_256_GCM).ok()?;
        Some(Self {
            directory,
            context,
            cipher: LessSafeKey::new(UnboundKey::from(key)),
        })
    }

    pub(super) fn load(&self) -> Option<Subscriptions> {
        let Some(mut data) = self.directory.read_bounded(FILE, LIMIT).ok()? else {
            return Some(Subscriptions::new());
        };
        let (nonce, body) = data.split_at_mut_checked(12)?;
        let plain = self
            .cipher
            .open_in_place(
                Nonce::try_assume_unique_for_key(nonce).ok()?,
                Aad::from(self.context.as_bytes()),
                body,
            )
            .ok()?;
        serde_json::from_slice(plain).ok()
    }

    pub(super) fn save(&self, entries: &Subscriptions) -> Option<()> {
        let mut nonce = [0u8; 12];
        SystemRandom::new().fill(&mut nonce).ok()?;
        let mut payload = serde_json::to_vec(entries).ok()?;
        self.cipher
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(self.context.as_bytes()),
                &mut payload,
            )
            .ok()?;
        let mut data = nonce.to_vec();
        data.append(&mut payload);
        if data.len() > LIMIT {
            return None;
        }
        self.directory
            .publish_record(FILE, ".notifications-pending", &data)
            .ok()
    }
}

impl Endpoint {
    /// Hold the same record locks as the writer through the response handoff.
    /// A status check never prunes or rewrites the store, even at expiry.
    pub(super) fn inspect_subscriptions<T>(
        &self,
        inspect: impl FnOnce(Option<&Subscriptions>) -> T,
    ) -> T {
        // A callback acknowledgment can be committing when the assistant
        // checks delivery. Serialize with that writer like other local reads.
        let Ok(_guard) = self.trial.live.records.lock() else {
            return inspect(None);
        };
        let Some(store) = Store::open(self) else {
            return inspect(None);
        };
        let Ok(_lock) = store.directory.lock_records() else {
            return inspect(None);
        };
        let entries = store.load();
        inspect(entries.as_ref())
    }

    /// Lock order: registration (if needed), records, grant, session, calendar.
    /// Never call a provider or wait for IPC while holding these locks.
    pub(super) fn subscriptions<T>(
        &self,
        work: impl FnOnce(&mut Subscriptions, u64) -> Option<T>,
        write: bool,
    ) -> Option<T> {
        let _guard = self.trial.live.records.lock().ok()?;
        let store = Store::open(self)?;
        let _lock = store.directory.lock_records().ok()?;
        let mut entries = store.load()?;
        let now = now_ms()?;
        let count = entries.len();
        entries.retain(|_, entry| entry.expires > now);
        let output = work(&mut entries, now)?;
        if write || count != entries.len() {
            store.save(&entries)?;
        }
        Some(output)
    }
}
