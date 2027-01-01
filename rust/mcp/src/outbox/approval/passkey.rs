// SPDX-License-Identifier: AGPL-3.0-only

//! A deliberately narrow WebAuthn assertion profile for a previously enrolled
//! ES256 passkey. Enrollment and device management live outside MCP.

use base64::prelude::{BASE64_URL_SAFE_NO_PAD as URL64, Engine as _};
use ring::{
    digest::{Context, SHA256, digest},
    signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey},
};
use serde::Deserialize;
use url::Url;

use super::{ApprovalError, ReviewStamp};

/// Trusted pairing evidence. Require a dedicated app origin and a distinct,
/// opaque user handle. Never obtain these fields from the pending decision.
#[derive(Clone, Copy)]
pub struct Passkey<'a> {
    pub credential_id: &'a [u8],
    pub user_handle: &'a [u8],
    pub origin: &'a str,
    /// Pinned embedding origin, required for a cross-origin card.
    pub top_origin: Option<&'a str>,
    pub backup_eligible: bool,
}

impl Passkey<'_> {
    // The caller supplies a validated enrollment. These profile checks
    // cannot establish key validity or ownership.
    pub(crate) fn has_supported_shape(self, key: &[u8]) -> bool {
        key.len() == 65 && key[0] == 4 && self.rp_id().is_some()
    }

    pub(crate) fn rp_id(self) -> Option<String> {
        if !(1..=1023).contains(&self.credential_id.len())
            || !(1..=64).contains(&self.user_handle.len())
            || self
                .top_origin
                .is_some_and(|top| top == self.origin || dns_host(top).is_none())
        {
            return None;
        }
        dns_host(self.origin)
    }

    pub(crate) fn id(self) -> String {
        URL64.encode(self.credential_id)
    }
}

pub(crate) fn dns_host(origin: &str) -> Option<String> {
    if origin.len() > 267 {
        return None;
    }
    let url = Url::parse(origin).ok()?;
    let host = url.domain()?;
    let valid = url.scheme() == "https"
        && url.origin().ascii_serialization() == origin
        && host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    valid.then(|| host.to_owned())
}

/// Snapshot the original registration as well as its full public key. Updating
/// the pairing after the preview requires starting a new review.
pub(crate) struct Registration {
    key: Vec<u8>,
    id: Vec<u8>,
    handle: Vec<u8>,
    origin: String,
    top: Option<String>,
    // An opted-in embedded review signs from this exact related origin.
    // The registered website and its RP ID stay unchanged.
    related_card_origin: Option<String>,
    backup_eligible: bool,
}

impl Registration {
    pub(crate) fn new(key: &[u8], passkey: Passkey<'_>) -> Self {
        Self {
            key: key.to_vec(),
            id: passkey.credential_id.to_vec(),
            handle: passkey.user_handle.to_vec(),
            origin: passkey.origin.to_owned(),
            top: passkey.top_origin.map(str::to_owned),
            related_card_origin: None,
            backup_eligible: passkey.backup_eligible,
        }
    }

    pub(super) fn require_chatgpt_card(&mut self, widget: &str) {
        self.related_card_origin = Some(widget.to_owned());
    }

    pub(crate) fn matches(&self, key: &[u8], passkey: Passkey<'_>) -> bool {
        self.key == key
            && self.id == passkey.credential_id
            && self.handle == passkey.user_handle
            && self.origin == passkey.origin
            && self.top.as_deref() == passkey.top_origin
            && self.backup_eligible == passkey.backup_eligible
    }

    /// WebAuthn Level 3, §7.2. Verify the original binary authenticator data
    /// and hash of the original client bytes, never re-encoded JSON.
    pub(crate) fn verify(
        &self,
        nonce: &str,
        review: Review<'_>,
        args: &[u8],
    ) -> Result<Choice, ApprovalError> {
        if !object(args, 8192) {
            return Err(ApprovalError::Denied);
        }
        let proof: Assertion = serde_json::from_slice(args).map_err(|_| ApprovalError::Denied)?;
        let choice = match proof.decision.as_str() {
            "send" => Choice::Send,
            "decline" => Choice::Decline,
            _ => return Err(ApprovalError::Denied),
        };
        if proof.nonce != nonce {
            return Err(ApprovalError::Denied);
        }
        self.verify_assertion(
            &review.challenge(choice),
            CredentialAssertion {
                credential_id: proof.credential_id,
                user_handle: proof.user_handle,
                authenticator_data: proof.authenticator_data,
                client_data_json: proof.client_data_json,
                signature: proof.signature,
            },
        )?;
        Ok(choice)
    }

    pub(crate) fn verify_assertion(
        &self,
        challenge: &str,
        proof: CredentialAssertion,
    ) -> Result<(), ApprovalError> {
        if proof.credential_id != URL64.encode(&self.id)
            || proof
                .user_handle
                .is_some_and(|handle| handle != URL64.encode(&self.handle))
        {
            return Err(ApprovalError::Denied);
        }
        let raw = decode(proof.client_data_json)?;
        let (origin, top) = match &self.related_card_origin {
            Some(widget) => (widget, Some("https://chatgpt.com")),
            None => (&self.origin, self.top.as_deref()),
        };
        check_client_data(&raw, "webauthn.get", challenge, origin, top)?;
        let auth = decode(proof.authenticator_data)?;
        self.check_authenticator(&auth)?;
        let mut signed = auth;
        signed.extend_from_slice(digest(&SHA256, &raw).as_ref());
        let signature = decode(proof.signature)?;
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &self.key)
            .verify(&signed, &signature)
            .map_err(|_| ApprovalError::Denied)
    }

    fn check_authenticator(&self, auth: &[u8]) -> Result<(), ApprovalError> {
        const PRESENCE: u8 = 0x01;
        const VERIFIED: u8 = 0x04;
        const ELIGIBLE: u8 = 0x08;
        const BACKED_UP: u8 = 0x10;
        // Only counterless credentials with no extensions. Require the exact
        // registered backup eligibility. Backup state may change for those keys.
        let required = PRESENCE | VERIFIED;
        let flags = |value| {
            if self.backup_eligible {
                value == (required | ELIGIBLE) || value == (required | ELIGIBLE | BACKED_UP)
            } else {
                value == required
            }
        };
        let rp = dns_host(&self.origin).ok_or(ApprovalError::Denied)?;
        if auth.len() != 37
            || &auth[..32] != digest(&SHA256, rp.as_bytes()).as_ref()
            || !flags(auth[32])
            || auth[33..] != [0; 4]
        {
            return Err(ApprovalError::Denied);
        }
        Ok(())
    }
}

pub(crate) fn check_client_data(
    raw: &[u8],
    ceremony: &str,
    challenge: &str,
    origin: &str,
    top: Option<&str>,
) -> Result<(), ApprovalError> {
    if !object(raw, 2048) {
        return Err(ApprovalError::Denied);
    }
    let client: ClientData = serde_json::from_slice(raw).map_err(|_| ApprovalError::Denied)?;
    if client.ceremony != ceremony
        || client.origin != origin
        || client.cross_origin != top.is_some()
        || client.top_origin.as_deref() != top
        || client.challenge != challenge
    {
        return Err(ApprovalError::Denied);
    }
    Ok(())
}

// Serde also accepts positional arrays for structs. Require named arguments.
fn object(bytes: &[u8], limit: usize) -> bool {
    bytes.len() <= limit && bytes.trim_ascii_start().starts_with(b"{")
}

fn decode(text: String) -> Result<Vec<u8>, ApprovalError> {
    URL64.decode(text).map_err(|_| ApprovalError::Denied)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Choice {
    Send,
    Decline,
}

/// A card signs the exact JSON it displayed. The holder site already has
/// a keyed stamp over the request and snapshot, plus a nonce per page.
#[derive(Clone, Copy)]
pub(crate) enum Review<'a> {
    Card {
        raw: &'a str,
        includes_copy: bool,
    },
    Browser {
        proof: &'a str,
        stamp: &'a ReviewStamp,
    },
}

impl Review<'_> {
    pub(crate) fn challenge(self, choice: Choice) -> String {
        let mut hash = Context::new(&SHA256);
        match self {
            // Older cards do not show the private copy. Their signatures
            // must not approve that additional effect.
            Self::Card {
                includes_copy: true,
                ..
            } => hash.update(b"ponsonby/chat-send/v2\n"),
            Self::Card {
                includes_copy: false,
                ..
            } => hash.update(b"ponsonby/chat-send/v1\n"),
            Self::Browser { .. } => hash.update(b"ponsonby/browser-send/v1\n"),
        }
        match choice {
            Choice::Send => hash.update(b"send\n"),
            Choice::Decline => hash.update(b"decline\n"),
        }
        match self {
            Self::Card { raw, .. } => hash.update(raw.as_bytes()),
            Self::Browser { proof, stamp } => {
                hash.update(proof.as_bytes());
                hash.update(b"\n");
                hash.update(stamp.as_str().as_bytes());
            }
        }
        URL64.encode(hash.finish().as_ref())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Assertion {
    nonce: String,
    decision: String,
    credential_id: String,
    user_handle: Option<String>,
    authenticator_data: String,
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct CredentialAssertion {
    credential_id: String,
    user_handle: Option<String>,
    authenticator_data: String,
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    signature: String,
}

// The WebAuthn client can add fields. The security-critical fields are typed
// and duplicate occurrences are refused by serde.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientData {
    #[serde(rename = "type")]
    ceremony: String,
    challenge: String,
    origin: String,
    #[serde(default)]
    cross_origin: bool,
    #[serde(default, deserialize_with = "present_origin")]
    top_origin: Option<String>,
}

// Omission is valid in a same-origin frame. Explicit null is not an origin.
fn present_origin<'de, D: serde::Deserializer<'de>>(value: D) -> Result<Option<String>, D::Error> {
    String::deserialize(value).map(Some)
}
