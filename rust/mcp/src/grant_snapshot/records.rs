// SPDX-License-Identifier: AGPL-3.0-only

//! The two authenticated grant records share a key but have
//! distinct purposes. Validate the commitment before opening its snapshot.

use std::fmt::Write;

use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    digest::{SHA256, digest},
    hkdf::{HKDF_SHA256, Salt},
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};

use super::{GrantUnavailable, InboxGrants};

const DOMAIN: &str = "ponsonby/grant-store/v1";
const NONCE_BYTES: usize = 12;
pub(super) const RECORD_BYTES: usize = NONCE_BYTES + 256 + 16;
type Record = [u8; RECORD_BYTES];

pub(super) struct GrantKey {
    key: LessSafeKey,
    commit_context: Vec<u8>,
    snapshot_context: Vec<u8>,
    preview_context: Vec<u8>,
}

impl GrantKey {
    pub(super) fn derive(root: &[u8; 32], binding: &str) -> Result<Self, GrantUnavailable> {
        if binding.is_empty() {
            return Err(GrantUnavailable);
        }
        let secret = Salt::new(HKDF_SHA256, &[]).extract(root);
        let info = [DOMAIN.as_bytes()];
        let key = secret
            .expand(&info, &AES_256_GCM)
            .map_err(|_| GrantUnavailable)?;
        let context =
            |kind: &str| serde_json::to_vec(&[DOMAIN, kind, binding]).map_err(|_| GrantUnavailable);
        Ok(Self {
            key: LessSafeKey::new(UnboundKey::from(key)),
            commit_context: context("commit")?,
            snapshot_context: context("snapshot")?,
            preview_context: context("preview")?,
        })
    }

    fn open<T: DeserializeOwned>(
        &self,
        mut record: Record,
        context: &[u8],
    ) -> Result<T, GrantUnavailable> {
        let (nonce, sealed) = record.split_at_mut(NONCE_BYTES);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| GrantUnavailable)?;
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(context), sealed)
            .map_err(|_| GrantUnavailable)?;
        // Serde also accepts positional arrays for structs. Only release
        // The space-padded object encoding is valid here.
        let end = plain.iter().rfind(|&&byte| byte != b' ');
        if !plain.starts_with(b"{") || end != Some(&b'}') {
            return Err(GrantUnavailable);
        }
        serde_json::from_slice(plain).map_err(|_| GrantUnavailable)
    }

    pub(super) fn read(
        &self,
        record: Record,
        read_slot: impl FnOnce(&str) -> Result<Record, GrantUnavailable>,
    ) -> Result<Snapshot, GrantUnavailable> {
        self.read_committed(record, read_slot)
            .map(|(snapshot, _)| snapshot)
    }

    pub(super) fn read_committed(
        &self,
        record: Record,
        read_slot: impl FnOnce(&str) -> Result<Record, GrantUnavailable>,
    ) -> Result<(Snapshot, u8), GrantUnavailable> {
        let commit: Commit = self.open(record, &self.commit_context)?;
        let bytes = read_slot(slot_name(commit.slot)?)?;
        if digest_hex(&bytes)? != commit.digest {
            return Err(GrantUnavailable);
        }
        let stored: StoredGrant = self.open(bytes, &self.snapshot_context)?;
        Ok((stored.validate()?, commit.slot))
    }

    pub(super) fn open_preview<T: DeserializeOwned>(
        &self,
        record: Record,
    ) -> Result<T, GrantUnavailable> {
        self.open(record, &self.preview_context)
    }

    pub(super) fn seal_preview(&self, input: &impl Serialize) -> Result<Record, GrantUnavailable> {
        self.seal(input, &self.preview_context)
    }

    pub(super) fn stage(
        &self,
        snapshot: &Snapshot,
        slot: u8,
        publish: impl FnOnce(&str, &Record) -> Result<(), GrantUnavailable>,
    ) -> Result<Record, GrantUnavailable> {
        let (listing, search) = snapshot.permissions.masks();
        let (outbox, drafts) = snapshot.drafts.clone().unzip();
        let data = StoredGrant {
            enrollment_id: snapshot.enrollment_id.clone(),
            revision: snapshot.revision.clone(),
            plain_text_body: snapshot.permissions.can_open_body(),
            listing,
            search,
            read_state: snapshot.permissions.can_change_read_state(),
            drafts: drafts.unwrap_or_default(),
            outbox,
        };
        let bytes = self.seal(&data, &self.snapshot_context)?;
        let commit = self.seal(
            &Commit {
                slot,
                digest: digest_hex(&bytes)?,
            },
            &self.commit_context,
        )?;
        publish(slot_name(slot)?, &bytes)?;
        Ok(commit)
    }

    fn seal(&self, input: &impl Serialize, context: &[u8]) -> Result<Record, GrantUnavailable> {
        let json = serde_json::to_vec(input).map_err(|_| GrantUnavailable)?;
        let mut record = [0; RECORD_BYTES];
        let (nonce, sealed) = record.split_at_mut(NONCE_BYTES);
        SystemRandom::new()
            .fill(nonce)
            .map_err(|_| GrantUnavailable)?;
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| GrantUnavailable)?;
        let (plain, tag) = sealed.split_at_mut(256);
        plain.fill(b' ');
        plain
            .get_mut(..json.len())
            .ok_or(GrantUnavailable)?
            .copy_from_slice(&json);
        let sealed_tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(context), plain)
            .map_err(|_| GrantUnavailable)?;
        tag.copy_from_slice(sealed_tag.as_ref());
        Ok(record)
    }
}

fn slot_name(slot: u8) -> Result<&'static str, GrantUnavailable> {
    match slot {
        0 => Ok("grant-snapshot-0"),
        1 => Ok("grant-snapshot-1"),
        _ => Err(GrantUnavailable),
    }
}

fn digest_hex(bytes: &[u8]) -> Result<String, GrantUnavailable> {
    hex(digest(&SHA256, bytes).as_ref())
}

fn hex(bytes: &[u8]) -> Result<String, GrantUnavailable> {
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(result, "{byte:02x}").map_err(|_| GrantUnavailable)?;
    }
    Ok(result)
}

pub(super) fn new_revision() -> Result<String, GrantUnavailable> {
    let mut bytes = [0; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| GrantUnavailable)?;
    hex(&bytes)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Commit {
    slot: u8,
    digest: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StoredGrant {
    enrollment_id: String,
    revision: String,
    plain_text_body: bool,
    #[serde(default)]
    listing: u64,
    #[serde(default)]
    search: u64,
    #[serde(default)]
    read_state: bool,
    #[serde(default)]
    drafts: u8,
    #[serde(
        default,
        deserialize_with = "outbox_id",
        skip_serializing_if = "Option::is_none"
    )]
    outbox: Option<String>,
}

// An absent field denotes the original format. Explicit null is invalid.
fn outbox_id<'de, D: Deserializer<'de>>(input: D) -> Result<Option<String>, D::Error> {
    String::deserialize(input).map(Some)
}

pub(super) fn valid_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(super) struct Snapshot {
    pub enrollment_id: String,
    pub revision: String,
    pub permissions: InboxGrants,
    pub drafts: Option<(String, u8)>,
}

impl StoredGrant {
    fn validate(self) -> Result<Snapshot, GrantUnavailable> {
        let drafts = match (self.drafts, self.outbox) {
            (0, None) => None,
            (bits @ 1..=3, Some(id)) if valid_id(&id) => Some((id, bits)),
            _ => return Err(GrantUnavailable),
        };
        if !valid_id(&self.enrollment_id) || !valid_id(&self.revision) {
            return Err(GrantUnavailable);
        }
        let permissions = InboxGrants::decode(
            self.plain_text_body,
            Some(self.listing),
            Some(self.search),
            Some(self.read_state),
        )
        .map_err(|_| GrantUnavailable)?;
        Ok(Snapshot {
            enrollment_id: self.enrollment_id,
            revision: self.revision,
            permissions,
            drafts,
        })
    }
}
