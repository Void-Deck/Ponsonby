// SPDX-License-Identifier: AGPL-3.0-only

use super::StoredSearch;
use crate::{event_calendar::EventWindow, universal_search::Appointment};
use base64::prelude::{BASE64_URL_SAFE_NO_PAD as B64, Engine as _};
use ring::{hkdf, hmac};
use serde::Serialize;

/// Both calendar search routes issue references in the same scope. The only
/// cleartext in a reference is the requester's own expansion window.
pub(super) struct Handles(hmac::Key);

pub(super) struct Opened {
    pub range: (i64, i64),
    pub target: String,
    pub identity: String,
}

impl Handles {
    pub(super) fn for_session(search: &StoredSearch<'_>) -> Option<Self> {
        let source = search.calendar.as_ref()?;
        let inbox = &search.session.request.inbox;
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"ponsonby/calendar-reader/v1");
        let base = salt.extract(inbox.reference_key);
        let scope = serde_json::to_vec(&(
            inbox.scope.owner_id,
            inbox.scope.connection_id,
            inbox.scope.mailbox_id,
            &search.session.authorization_revision,
            source.enrollment,
            source.collection,
            source.zone,
            source.location,
        ))
        .ok()?;
        Some(Self(hmac::Key::from(
            base.expand(&[scope.as_slice()], hmac::HMAC_SHA256).ok()?,
        )))
    }

    fn seal(&self, fields: impl Serialize) -> Option<String> {
        Some(B64.encode(hmac::sign(&self.0, &serde_json::to_vec(&fields).ok()?)))
    }

    pub(super) fn identify(
        &self,
        range: (i64, i64),
        name: &str,
        etag: &str,
        content: &[u8],
        uid: &str,
        occurrence: Option<i64>,
    ) -> Option<(String, String)> {
        let identity = self.seal(("event", name, uid, occurrence))?;
        let revision = self.seal(("revision", &identity, etag, content))?;
        Some((self.bind_reference(range, name, &identity)?, revision))
    }

    pub(super) fn reference(
        &self,
        range: (i64, i64),
        name: &str,
        uid: &str,
        occurrence: Option<i64>,
    ) -> Option<String> {
        let identity = self.seal(("event", name, uid, occurrence))?;
        self.bind_reference(range, name, &identity)
    }

    pub(super) fn reminder_identity(&self, uid: &str, occurrence: Option<i64>) -> Option<String> {
        self.seal(("appointment-reminder/v1", uid, occurrence))
    }

    fn bind_reference(&self, range: (i64, i64), name: &str, identity: &str) -> Option<String> {
        let mut bytes = range.0.to_be_bytes().to_vec();
        bytes.extend(range.1.to_be_bytes());
        bytes.extend(self.target(name)?.as_bytes());
        bytes.extend(identity.as_bytes());
        bytes.extend(hmac::sign(&self.0, &bytes).as_ref());
        Some(B64.encode(bytes))
    }

    pub(super) fn target(&self, name: &str) -> Option<String> {
        self.seal(("file", name))
    }

    pub(super) fn open(&self, reference: &str) -> Option<Opened> {
        let bytes = B64.decode(reference).ok()?;
        let (payload, signature) = bytes.split_at_checked(16 + 43 + 43)?;
        hmac::verify(&self.0, payload, signature).ok()?;
        let start = i64::from_be_bytes(payload[..8].try_into().ok()?);
        let end = i64::from_be_bytes(payload[8..16].try_into().ok()?);
        EventWindow::new(start, end)?;
        Some(Opened {
            range: (start, end),
            target: std::str::from_utf8(&payload[16..59]).ok()?.to_owned(),
            identity: std::str::from_utf8(&payload[59..]).ok()?.to_owned(),
        })
    }

    pub(super) fn page_key(
        &self,
        range: (i64, i64),
        query: &Option<String>,
        events: &[Appointment],
    ) -> Option<hmac::Key> {
        let versions: Vec<_> = events.iter().map(|e| e.revision.as_str()).collect();
        let bytes = serde_json::to_vec(&("page", range, query, versions)).ok()?;
        Some(hmac::Key::new(
            hmac::HMAC_SHA256,
            hmac::sign(&self.0, &bytes).as_ref(),
        ))
    }

    pub(super) fn cursor(key: &hmac::Key, index: usize) -> String {
        B64.encode(hmac::sign(key, &(index as u64).to_be_bytes()))
    }
}
