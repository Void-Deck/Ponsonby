// SPDX-License-Identifier: AGPL-3.0-only

//! Saved draft destinations belong to one mailbox and one enrollment.
//! The authenticated account record still decides which entries are live.

use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};

use super::{AccountFolder, AccountHistory, PrivateDirectory, derive};
use crate::{outbox::valid_enrollment, private_storage::LOCK_WAIT};

const RECORD: &str = "folder.json";
const PENDING: &str = ".folder-pending";
const FORMAT: &[u8] = b"ponsonby/draft-destination/v1\0";
const MAX_JSON: usize = 4096;
const NONCE: usize = 12;
const RECORD_BYTES: usize = FORMAT.len() + NONCE + MAX_JSON + 16;

impl AccountHistory {
    fn record_key(&self, enrollment_id: &str) -> Option<LessSafeKey> {
        // self.key is already scoped to the installation and mailbox.
        let key = derive(&self.key, enrollment_id.as_bytes(), FORMAT)?;
        Some(LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key).ok()?))
    }

    fn seal(&self, enrollment_id: &str, folder: &AccountFolder) -> Option<Vec<u8>> {
        let mut body = serde_json::to_vec(folder).ok()?;
        if body.len() > MAX_JSON {
            return None;
        }
        // Pad to the old read bound so length cannot identify a folder choice.
        body.resize(MAX_JSON, 0);
        let mut nonce = [0; NONCE];
        SystemRandom::new().fill(&mut nonce).ok()?;
        self.record_key(enrollment_id)?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(FORMAT),
                &mut body,
            )
            .ok()?;
        Some([FORMAT, &nonce, &body].concat())
    }

    pub(super) fn initialize_destination(
        &self,
        storage: &PrivateDirectory,
        enrollment_id: &str,
        folder: &AccountFolder,
    ) -> Option<()> {
        storage
            .initialize_slot(RECORD, &self.seal(enrollment_id, folder)?)
            .ok()
    }

    /// Read a saved destination, converting verified 0.2.0 records on first use.
    pub(super) fn load_destination(
        &self,
        uid: u32,
        connection_id: &str,
        enrollment_id: &str,
    ) -> Option<AccountFolder> {
        if !valid_enrollment(enrollment_id) {
            return None;
        }
        let storage = PrivateDirectory::open(&self.path.join(enrollment_id), uid).ok()?;
        // A concurrent conversion can replace the file during the identity
        // checks in read_bounded. Only a stable sealed read needs no lock.
        let (mut record, _migration_lock) = match storage.read_bounded(RECORD, RECORD_BYTES) {
            Ok(Some(bytes)) if bytes.starts_with(FORMAT) => (bytes, None),
            Ok(None) => return None,
            _ => {
                let guard = storage.lock_records_for(LOCK_WAIT).ok()?;
                let current = storage.read_bounded(RECORD, RECORD_BYTES).ok()??;
                (current, Some(guard))
            }
        };
        if record.starts_with(FORMAT) {
            if record.len() != RECORD_BYTES {
                return None;
            }
            let (nonce, body) = record[FORMAT.len()..].split_at_mut_checked(NONCE)?;
            let plain = self
                .record_key(enrollment_id)?
                .open_in_place(
                    Nonce::try_assume_unique_for_key(nonce).ok()?,
                    Aad::from(FORMAT),
                    body,
                )
                .ok()?;
            let end = plain.iter().rposition(|&b| b != 0)? + 1;
            return self.checked_folder(connection_id, enrollment_id, &plain[..end]);
        }

        // 0.2.0 wrote canonical JSON. Its keyed directory name authenticates
        // the complete destination. Never repair an unrelated or broken file.
        let folder = self.checked_folder(connection_id, enrollment_id, &record)?;
        let sealed = self.seal(enrollment_id, &folder)?;
        storage.publish_record(RECORD, PENDING, &sealed).ok()?;
        Some(folder)
    }

    fn checked_folder(
        &self,
        connection_id: &str,
        enrollment_id: &str,
        json: &[u8],
    ) -> Option<AccountFolder> {
        if json.len() > MAX_JSON || !json.starts_with(b"{") {
            return None;
        }
        let folder: AccountFolder = serde_json::from_slice(json).ok()?;
        (serde_json::to_vec(&folder).ok()? == json
            && self.enrollment(&folder, connection_id)?.enrollment_id == enrollment_id)
            .then_some(folder)
    }
}
