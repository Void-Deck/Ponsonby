// SPDX-License-Identifier: AGPL-3.0-only

//! Owner changes to an existing authenticated grant, serialized by its anchor.

use std::{fmt, path::Path};

use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use rusqlite::TransactionBehavior;
use serde::{Deserialize, Deserializer, Serialize};

use super::records::{GrantKey, RECORD_BYTES, Snapshot, new_revision, valid_id};
use super::{
    GrantStore, GrantUnavailable, InboxSnapshot, check_anchor, read_commit, read_commit_row,
};
use crate::{
    inbox_grants::{InboxGrants, SearchField},
    private_storage::{DatabaseFile, PrivateDirectory, Unavailable},
};

#[derive(Debug, PartialEq, Eq)]
pub enum GrantMutationError {
    Unavailable,
    InvalidPreview,
    Stale,
    Restricted,
    Uncertain,
}

impl GrantMutationError {
    pub fn message(&self) -> &'static str {
        match self {
            Self::Unavailable => "Grant store is unavailable.",
            Self::InvalidPreview => "Grant preview is invalid.",
            Self::Stale => "Grant preview is stale.",
            Self::Restricted => "This enrollment may only restrict inbox permissions.",
            Self::Uncertain => {
                "Grant commit outcome is uncertain. Reconcile the store before making another change."
            }
        }
    }
}

impl fmt::Display for GrantMutationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for GrantMutationError {}

impl From<GrantUnavailable> for GrantMutationError {
    fn from(_: GrantUnavailable) -> Self {
        Self::Unavailable
    }
}

impl From<Unavailable> for GrantMutationError {
    fn from(_: Unavailable) -> Self {
        Self::Unavailable
    }
}

impl From<rusqlite::Error> for GrantMutationError {
    fn from(_: rusqlite::Error) -> Self {
        Self::Unavailable
    }
}

pub enum GrantSetting {
    Body,
    ReadState,
}

#[derive(Serialize)]
pub struct GrantPreview {
    pub from: bool,
    pub to: bool,
    pub revision: String,
    pub token: String,
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum PreviewRecord {
    Body(BodyPreview),
    ReadState(ReadStatePreview),
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BodyPreview {
    enrollment_id: String,
    revision: String,
    from: bool,
    to: bool,
    #[serde(
        default,
        deserialize_with = "present_mask",
        skip_serializing_if = "Option::is_none"
    )]
    listing: Option<u64>,
    #[serde(
        default,
        deserialize_with = "present_mask",
        skip_serializing_if = "Option::is_none"
    )]
    search: Option<u64>,
}

fn present_mask<'de, D: Deserializer<'de>>(input: D) -> Result<Option<u64>, D::Error> {
    u64::deserialize(input).map(Some)
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReadStatePreview {
    enrollment_id: String,
    revision: String,
    #[serde(deserialize_with = "crate::named_fields")]
    read_state: Switch,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Switch {
    from: bool,
    to: bool,
}

impl PreviewRecord {
    fn selection(self, snapshot: &Snapshot) -> Result<InboxGrants, GrantMutationError> {
        let current = &snapshot.permissions;
        let (listing, search) = current.masks();
        let (enrollment, revision, change, previous, body, listing, search, read_state) = match self
        {
            Self::Body(preview) => {
                if preview.search.is_some() && preview.listing.is_none()
                    || InboxGrants::decode(preview.to, preview.listing, preview.search, None)
                        .is_err()
                {
                    return Err(GrantMutationError::InvalidPreview);
                }
                let listing = preview.listing.unwrap_or(listing);
                let body = preview.to;
                let search = preview
                    .search
                    .unwrap_or_else(|| search & searchable_bits(listing, body));
                (
                    preview.enrollment_id,
                    preview.revision,
                    Switch {
                        from: preview.from,
                        to: preview.to,
                    },
                    current.can_open_body(),
                    body,
                    listing,
                    search,
                    current.can_change_read_state(),
                )
            }
            Self::ReadState(preview) => {
                let read_state = preview.read_state.to;
                (
                    preview.enrollment_id,
                    preview.revision,
                    preview.read_state,
                    current.can_change_read_state(),
                    current.can_open_body(),
                    listing,
                    search,
                    read_state,
                )
            }
        };
        if !valid_id(&enrollment) || !valid_id(&revision) {
            return Err(GrantMutationError::InvalidPreview);
        }
        if enrollment != snapshot.enrollment_id
            || revision != snapshot.revision
            || change.from != previous
        {
            return Err(GrantMutationError::Stale);
        }
        InboxGrants::decode(body, Some(listing), Some(search), Some(read_state))
            .map_err(|_| GrantMutationError::InvalidPreview)
    }
}

fn searchable_bits(listing: u64, body: bool) -> u64 {
    use crate::inbox_grants::ListField;
    if listing == 0 {
        return 0;
    }
    let mut bits = if body { SearchField::Body as u64 } else { 0 };
    for (visible, searchable) in [
        (ListField::From, SearchField::From),
        (ListField::Subject, SearchField::Subject),
        (ListField::Preview, SearchField::Preview),
        (ListField::ReceivedAt, SearchField::ReceivedAt),
    ] {
        if listing & visible as u64 != 0 {
            bits |= searchable as u64;
        }
    }
    bits
}

fn expands(before: &InboxGrants, after: &InboxGrants) -> bool {
    let (before_list, before_search) = before.masks();
    let (after_list, after_search) = after.masks();
    after.can_open_body() && !before.can_open_body()
        || after.can_change_read_state() && !before.can_change_read_state()
        || after_list & !before_list != 0
        || after_search & !before_search != 0
}

impl GrantStore {
    /// The caller checks current owner enrollment before issuing an expansion.
    pub fn preview(
        &self,
        setting: GrantSetting,
        to: bool,
        authorize: impl FnOnce(bool) -> Result<(), GrantMutationError>,
    ) -> Result<GrantPreview, GrantMutationError> {
        self.with_current(|snapshot| {
            let from = match setting {
                GrantSetting::Body => snapshot.permissions.can_open_body(),
                GrantSetting::ReadState => snapshot.permissions.can_change_read_state(),
            };
            authorize(to && !from)?;
            let change = Switch { from, to };
            let enrollment_id = snapshot.enrollment_id.to_owned();
            let revision = snapshot.revision.to_owned();
            let record = match setting {
                GrantSetting::Body => PreviewRecord::Body(BodyPreview {
                    enrollment_id,
                    revision: revision.clone(),
                    from,
                    to,
                    listing: None,
                    search: None,
                }),
                GrantSetting::ReadState => PreviewRecord::ReadState(ReadStatePreview {
                    enrollment_id,
                    revision: revision.clone(),
                    read_state: change,
                }),
            };
            let token = BASE64_URL_SAFE_NO_PAD.encode(self.files.key.seal_preview(&record)?);
            Ok(GrantPreview {
                from,
                to,
                revision,
                token,
            })
        })?
    }

    /// Apply an authenticated body or read-state preview from either release.
    /// Check expansion authority again while holding the writer reservation.
    pub fn apply<T>(
        &self,
        token: &str,
        authorize: impl FnOnce(bool) -> Result<(), GrantMutationError>,
        observe: impl FnOnce(InboxSnapshot<'_>) -> T,
    ) -> Result<T, GrantMutationError> {
        if token.len() != (RECORD_BYTES * 4).div_ceil(3) {
            return Err(GrantMutationError::InvalidPreview);
        }
        let invalid = |_| GrantMutationError::InvalidPreview;
        let bytes = BASE64_URL_SAFE_NO_PAD.decode(token).map_err(invalid)?;
        let bytes: [u8; RECORD_BYTES] = bytes
            .try_into()
            .map_err(|_| GrantMutationError::InvalidPreview)?;
        let preview: PreviewRecord = self
            .files
            .key
            .open_preview(bytes)
            .map_err(|_| GrantMutationError::InvalidPreview)?;
        self.write(
            |current| preview.selection(current).map(Some),
            authorize,
            observe,
        )
    }

    /// Replace the reviewed INBOX read/list/search mask. The read-state and
    /// Outbox properties are separate settings and are never modified here.
    pub fn replace_inbox<T>(
        &self,
        expected_revision: &str,
        selection: InboxGrants,
        authorize: impl FnOnce(bool) -> Result<(), GrantMutationError>,
        observe: impl FnOnce(InboxSnapshot<'_>) -> T,
    ) -> Result<T, GrantMutationError> {
        self.write(
            |current| {
                if current.revision != expected_revision {
                    return Err(GrantMutationError::Stale);
                }
                let (listing, search) = selection.masks();
                let selection = InboxGrants::decode(
                    selection.can_open_body(),
                    Some(listing),
                    Some(search),
                    Some(current.permissions.can_change_read_state()),
                )
                .map_err(|_| GrantMutationError::Unavailable)?;
                Ok((selection != current.permissions).then_some(selection))
            },
            authorize,
            observe,
        )
    }

    fn write<T>(
        &self,
        select: impl FnOnce(&Snapshot) -> Result<Option<InboxGrants>, GrantMutationError>,
        authorize: impl FnOnce(bool) -> Result<(), GrantMutationError>,
        observe: impl FnOnce(InboxSnapshot<'_>) -> T,
    ) -> Result<T, GrantMutationError> {
        let mut db = self.files.anchor.connect_grant_writer(false)?;
        check_anchor(&db, "delete")?;
        let mode: String = db.query_row("PRAGMA journal_mode=TRUNCATE", [], |row| row.get(0))?;
        if mode != "truncate" {
            return Err(GrantMutationError::Unavailable);
        }
        let transaction = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        check_anchor(&transaction, "truncate")?;
        let (mut current, slot) = self
            .files
            .key
            .read_committed(read_commit_row(&transaction)?, |name| {
                Ok(self.files.state.read_record(name)?)
            })?;
        if current.enrollment_id != self.enrollment_id {
            return Err(GrantMutationError::Stale);
        }
        let next = select(&current)?;
        authorize(
            next.as_ref()
                .is_some_and(|next| expands(&current.permissions, next)),
        )?;
        self.files.state.verify()?;
        self.files.anchor.verify_connection(&transaction)?;
        if let Some(next) = next {
            current.permissions = next;
            current.revision = new_revision()?;
            let committed = self.files.key.stage(&current, 1 - slot, |name, bytes| {
                Ok(self.files.state.publish_grant_slot(name, bytes)?)
            })?;
            if transaction.execute(
                "UPDATE grant_commit SET encrypted_record=?1 WHERE singleton=1",
                [committed.as_slice()],
            )? != 1
            {
                return Err(GrantMutationError::Unavailable);
            }
            self.files.state.verify()?;
            self.files.anchor.verify_grant_write(&transaction)?;
            transaction
                .commit()
                .map_err(|_| GrantMutationError::Uncertain)?;
        }
        Ok(observe(inbox_snapshot(&current)))
    }

    /// Allow SQLite to recover a protected rollback journal. Read and
    /// authenticate the selected record without replaying a pending change.
    pub fn reconcile<T>(
        state_dir: &Path,
        anchor_dir: &Path,
        uid: u32,
        key: &[u8; 32],
        binding: &str,
        inspect: impl FnOnce(InboxSnapshot<'_>) -> T,
    ) -> Result<T, GrantMutationError> {
        let state = PrivateDirectory::open(state_dir, uid)?;
        let anchor = DatabaseFile::open_grant_recovery(anchor_dir, uid)?;
        anchor.require_separate(&state)?;
        let key = GrantKey::derive(key, binding)?;
        let mut db = anchor.connect_grant_writer(true)?;
        let read = db.transaction()?;
        let snapshot = key.read(read_commit(&read)?, |name| Ok(state.read_record(name)?))?;
        state.verify()?;
        anchor.verify_connection(&read)?;
        Ok(inspect(inbox_snapshot(&snapshot)))
    }
}

fn inbox_snapshot(snapshot: &Snapshot) -> InboxSnapshot<'_> {
    InboxSnapshot {
        enrollment_id: &snapshot.enrollment_id,
        revision: &snapshot.revision,
        permissions: snapshot.permissions.clone(),
    }
}
