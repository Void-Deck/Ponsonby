// SPDX-License-Identifier: AGPL-3.0-only

//! Bind a managed Outbox traversal to one approval and selected folder.

use std::num::NonZeroU32;

use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    hkdf::{HKDF_SHA256, Salt},
    rand::{SecureRandom, SystemRandom},
};

use crate::outbox::Grant;

const PREFIX: &str = "drafts1.";
const CONTEXT: &[u8] = b"ponsonby/outbox/discovery-cursor/v1";

pub(super) struct Cursor {
    pub(super) before: NonZeroU32,
    pub(super) expires: i64,
}

impl Cursor {
    pub(super) fn has_shape(text: &str) -> bool {
        text.strip_prefix(PREFIX).is_some_and(|value| {
            value.len() == 54
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
        })
    }
}

pub(super) struct CursorBinding<'a> {
    pub(super) key: &'a [u8; 32],
    pub(super) grant: &'a Grant,
    pub(super) approval: &'a str,
    pub(super) query: Option<&'a str>,
    pub(super) limit: usize,
}

impl CursorBinding<'_> {
    fn cipher(&self) -> Option<LessSafeKey> {
        let secret = Salt::new(HKDF_SHA256, &[]).extract(self.key);
        let contexts = [CONTEXT];
        let key = secret.expand(&contexts, &AES_256_GCM).ok()?;
        Some(LessSafeKey::new(UnboundKey::from(key)))
    }

    fn aad(&self) -> Option<Vec<u8>> {
        let scope = &self.grant.scope;
        serde_json::to_vec(&(
            &scope.owner_id,
            &scope.connection_id,
            &scope.mailbox_id,
            &scope.folder,
            scope.uid_validity,
            &self.grant.enrollment_id,
            &self.grant.revision,
            self.approval,
            self.query,
            self.limit,
        ))
        .ok()
    }

    pub(super) fn seal(&self, cursor: Cursor) -> Option<String> {
        let mut nonce = [0; 12];
        SystemRandom::new().fill(&mut nonce).ok()?;
        let mut wire = [0; 40];
        wire[..12].copy_from_slice(&nonce);
        wire[12..16].copy_from_slice(&cursor.before.get().to_be_bytes());
        wire[16..24].copy_from_slice(&cursor.expires.to_be_bytes());
        let tag = self
            .cipher()?
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(self.aad()?),
                &mut wire[12..24],
            )
            .ok()?;
        wire[24..].copy_from_slice(tag.as_ref());
        Some(format!("{PREFIX}{}", BASE64_URL_SAFE_NO_PAD.encode(wire)))
    }

    pub(super) fn open(&self, text: &str, now: i64) -> Option<Cursor> {
        let mut wire = [0; 40];
        let length = BASE64_URL_SAFE_NO_PAD
            .decode_slice(text.strip_prefix(PREFIX)?, &mut wire)
            .ok()?;
        if length != wire.len() {
            return None;
        }
        let (nonce, sealed) = wire.split_at_mut(12);
        let plain = self
            .cipher()?
            .open_in_place(
                Nonce::try_assume_unique_for_key(nonce).ok()?,
                Aad::from(self.aad()?),
                sealed,
            )
            .ok()?;
        let (before, expires) = plain.split_at_checked(4)?;
        let before = NonZeroU32::new(u32::from_be_bytes(before.try_into().ok()?))?;
        let expires = i64::from_be_bytes(expires.try_into().ok()?);
        (now < expires).then_some(Cursor { before, expires })
    }
}
