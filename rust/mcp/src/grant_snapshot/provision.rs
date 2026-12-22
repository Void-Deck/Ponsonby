// SPDX-License-Identifier: AGPL-3.0-only

//! Storage for a single enrollment. A fresh initialization grants no
//! permissions. An upgrade can only inspect existing, matching stores.

use std::path::Path;

use super::{
    Database, GrantKey, GrantStore, GrantUnavailable, InboxGrants, PrivateDirectory, SCHEMA,
    SessionLedger, Snapshot, records::new_revision,
};

pub struct EnrolledStores<'a> {
    pub state: &'a Path,
    pub anchor: &'a Path,
    pub sessions: &'a Path,
    pub uid: u32,
    pub grant_key: &'a [u8; 32],
    pub grant_binding: &'a str,
    pub session_binding: &'a str,
    pub mailbox: &'a str,
    pub mail_key: &'a [u8; 32],
}

impl EnrolledStores<'_> {
    /// For offline installation only. A failure can leave partial files.
    /// Never replace them or reset an enrollment on a subsequent invocation.
    pub fn initialize(&self) -> Result<(), GrantUnavailable> {
        let state = PrivateDirectory::open(self.state, self.uid)?;
        let anchor = PrivateDirectory::open(self.anchor, self.uid)?;
        let sessions = PrivateDirectory::open(self.sessions, self.uid)?;
        state.require_separate(&anchor)?;
        state.require_separate(&sessions)?;
        anchor.require_separate(&sessions)?;
        for directory in [&state, &anchor, &sessions] {
            directory.require_empty()?;
        }

        let snapshot = Snapshot {
            enrollment_id: new_revision()?,
            revision: new_revision()?,
            permissions: InboxGrants::decode(false, None, None, None)
                .map_err(|_| GrantUnavailable)?,
            drafts: None,
        };
        let key = GrantKey::derive(self.grant_key, self.grant_binding)?;
        let commitment = key.stage(&snapshot, 0, |name, record| {
            Ok(state.initialize_slot(name, record)?)
        })?;
        SessionLedger::initialize(&sessions, self.session_binding, self.mailbox, self.mail_key)
            .map_err(|_| GrantUnavailable)?;
        // Publish the anchor last. No grant reader can use an interrupted setup.
        state.verify()?;
        sessions.verify()?;
        anchor.initialize_database(Database::GrantAnchor, |db| {
            db.execute_batch(SCHEMA)?;
            db.execute(
                "INSERT INTO grant_commit VALUES (1, ?1)",
                [commitment.as_slice()],
            )?;
            Ok(())
        })?;
        self.verify()
    }

    /// Read-only, including when the source is incomplete or uses an
    /// earlier supported consent schema. Do not migrate or reissue grants.
    pub fn verify(&self) -> Result<(), GrantUnavailable> {
        let store = GrantStore::open(
            self.state,
            self.anchor,
            self.uid,
            self.grant_key,
            self.grant_binding,
        )?;
        store.with_current(|_| {
            store
                .open_sign_in(self.sessions, self.uid, self.session_binding, self.mailbox)?
                .verify_consent(self.mail_key)
                .map_err(|_| GrantUnavailable)
        })?
    }
}
