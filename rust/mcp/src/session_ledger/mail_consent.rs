// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashSet;

mod calendar;
mod folders;
#[cfg(test)]
mod history_tests;
mod review;
pub(in crate::session_ledger) use calendar::CalendarOption;
pub(crate) use calendar::{CalendarEvidence, CalendarReview, StockOffer};
pub(crate) use folders::FolderChoice;
pub(super) use review::{
    BrowserMail, MailOffer, PreviousConnection, initial_record, revoke, withdraw_suggestions,
};
pub(crate) use review::{MailProbe, MailReview, VerifiedMail, inbox_search_choices};

use crate::{inbox_grants::InboxReads, mail_read::valid_private_folder_path};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use rusqlite::Transaction;
use serde::{Deserialize, Deserializer, Serialize};
use unicode_normalization::UnicodeNormalization;

use super::{
    CalendarChoice, HolderChoices, InboxConsent, LedgerUnavailable, SearchChoice,
    accounts::valid_password,
    calendar_consent::CalendarPermissions,
    opaque_id,
    storage::{EXTENDED_MIXED, MIXED_SCHEMA},
};

const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
const MAX_RECORD_BYTES: i64 = 1_048_576;

pub(super) fn read(
    transaction: &Transaction<'_>,
    mail_key: &[u8; 32],
) -> Result<Option<SavedMail>, LedgerUnavailable> {
    let version: i64 = transaction.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    match version {
        1 | 2 => return Ok(None),
        3 | MIXED_SCHEMA | EXTENDED_MIXED => {}
        _ => return Err(LedgerUnavailable),
    }

    // Check the SQLite type and length before materializing the BLOB.
    let mut record: Vec<u8> = transaction.query_row(
        "SELECT CASE WHEN typeof(record) = 'blob' AND length(record) BETWEEN 28 AND ?1
                     THEN record END
         FROM mail_consent WHERE singleton = 1
          AND (SELECT count(*) FROM mail_consent) = 1",
        [MAX_RECORD_BYTES],
        |row| row.get(0),
    )?;
    let (nonce, sealed) = record.split_at_mut(NONCE_BYTES);
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| LedgerUnavailable)?;
    let key = UnboundKey::new(&AES_256_GCM, mail_key).map_err(|_| LedgerUnavailable)?;
    // The writer stores the authentication tag before the ciphertext.
    sealed.rotate_left(TAG_BYTES);
    let plaintext = LessSafeKey::new(key)
        .open_in_place(nonce, Aad::empty(), sealed)
        .map_err(|_| LedgerUnavailable)?;
    let text = std::str::from_utf8(plaintext).map_err(|_| LedgerUnavailable)?;
    let Object(saved) =
        serde_json::from_str::<Object<SavedMail>>(text).map_err(|_| LedgerUnavailable)?;
    if !saved.is_supported() || (version == 3 && saved.replacement_credential.is_some()) {
        return Err(LedgerUnavailable);
    }
    Ok(Some(saved))
}

/// A new password retires old message references, even when a holder
/// reuses the same password later. The installation binding stays unchanged.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ReplacementCredential {
    pub(crate) password: String,
    pub(crate) reference_id: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct SavedMail {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) replacement_credential: Option<Object<ReplacementCredential>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    inbox_limits: Vec<Object<SessionReads>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    calendar_only: Option<bool>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    mail_blocked_sessions: Option<Vec<String>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    calendar: Option<Object<CalendarGrant>>,
    // Display history only. Never consult this copy to authorize an operation.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    prior_calendar: Option<Object<CalendarGrant>>,
    revision: String,
    folders: Vec<Object<MailFolder>>,
    epoch: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    review_id: Option<String>,
    selected: Vec<Object<Selection>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    scope: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    session: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    read_state: Option<bool>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pending: Option<Object<PendingMail>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    suggestions_withdrawn: Option<True>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    previous_connection: Option<Object<review::PreviousConnection>>,
}

/// A later approval may narrow an older session, but cannot expand it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionReads {
    session: String,
    reads: Object<InboxReads>,
}

impl SavedMail {
    /// An address hint for reopening a confirmed setup claim, never a grant.
    pub(super) fn combined_targets(&self) -> [Option<String>; 2] {
        let pending = self.pending.as_ref().and_then(|p| p.0.calendar.as_ref());
        [self.calendar.as_ref(), pending].map(|grant| {
            let Object(grant) = grant?;
            grant.combined.as_ref()?;
            grant.collection.clone()
        })
    }

    fn calendar_access(&self) -> Option<CalendarChoice<'_>> {
        if self.epoch.is_empty() {
            return None;
        }
        let Object(grant) = self.calendar.as_ref()?;
        let task_categories = grant
            .tasks
            .as_ref()
            .map(|Object(tasks)| tasks.categories.is_some());
        (grant.details || grant.availability || task_categories.is_some()).then_some(
            CalendarChoice {
                availability: grant.availability,
                details: grant.details,
                enrollment: &grant.enrollment,
                collection: grant.collection.as_deref()?,
                combined: grant.combined.is_some(),
                location: grant.location,
                task_categories,
                task_write: grant
                    .tasks
                    .as_ref()
                    .is_some_and(|Object(tasks)| tasks.write),
                task_delete: grant
                    .tasks
                    .as_ref()
                    .is_some_and(|Object(tasks)| tasks.delete),
                write: grant.write,
                delete: grant.delete.is_some(),
            },
        )
    }

    pub(super) fn inbox_consent(
        &self,
        session: &str,
        revision: &str,
        operator_read_state: bool,
    ) -> (InboxConsent<'_>, HolderChoices<'_>) {
        // A holder can approve the calendar while explicitly keeping mail off.
        let exchanged =
            self.session.as_deref() == Some(session) && self.scope.as_deref() == Some(revision);
        let calendar = if exchanged {
            self.calendar_access()
        } else {
            None
        };
        let calendar_only = self.calendar_only == Some(true);
        let session_is_blocked = self
            .mail_blocked_sessions
            .as_ref()
            .is_some_and(|ids| ids.iter().any(|id| id == session));
        if calendar_only || session_is_blocked {
            return (
                InboxConsent::Blocked { epoch: &self.epoch },
                HolderChoices {
                    is_exchanged: exchanged,
                    calendar,
                    ..HolderChoices::NONE
                },
            );
        }

        let inbox = self
            .inbox_limits
            .iter()
            .find(|limit| limit.0.session == session)
            .map(|limit| limit.0.reads.0);
        let reviewed_read_state = operator_read_state && self.read_state == Some(true);
        let has_decision =
            !self.selected.is_empty() || reviewed_read_state || self.calendar.is_some();
        if exchanged && has_decision {
            return (
                InboxConsent::Reviewed { epoch: &self.epoch },
                HolderChoices {
                    is_exchanged: exchanged,
                    inbox,
                    calendar,
                    search: self.inbox_search(),
                    folders: self.folder_choices(session, revision),
                    read_state: reviewed_read_state && !self.epoch.is_empty(),
                },
            );
        }
        (
            InboxConsent::Baseline,
            HolderChoices {
                is_exchanged: exchanged,
                inbox,
                ..HolderChoices::NONE
            },
        )
    }

    fn inbox_search(&self) -> SearchChoice {
        let mut choices = self.selected.iter().filter(|item| item.0.key == "INBOX");
        let Some(Object(inbox)) = choices.next() else {
            return SearchChoice::Off;
        };
        if choices.next().is_some() || self.epoch.is_empty() {
            return SearchChoice::Off;
        }
        match inbox.choice.as_str() {
            "search" => SearchChoice::Fields,
            "full" => SearchChoice::Full,
            _ => SearchChoice::Off,
        }
    }

    fn is_supported(&self) -> bool {
        self.replacement_credential
            .as_ref()
            .is_none_or(|Object(credential)| {
                valid_password(&credential.password)
                    && credential.reference_id.len() == 32
                    && credential
                        .reference_id
                        .bytes()
                        .all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
            })
            && self.inbox_limits.len() <= 257
            && self.inbox_limits.iter().enumerate().all(|(index, limit)| {
                (1..=255).contains(&limit.0.session.len())
                    && opaque_id(&limit.0.session)
                    && !self.inbox_limits[..index]
                        .iter()
                        .any(|other| other.0.session == limit.0.session)
            })
            && valid_folders(&self.folders)
            && valid_selections(&self.selected)
            && valid_calendar(&self.calendar)
            && valid_calendar(&self.prior_calendar)
            && self.pending.as_ref().is_none_or(|pending| {
                valid_selections(&pending.0.selected) && valid_calendar(&pending.0.calendar)
            })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PendingMail {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    inbox: Option<Object<InboxReads>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    calendar: Option<Object<CalendarGrant>>,
    #[serde(
        rename = "calendarOnly",
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    is_calendar_only: Option<bool>,
    #[serde(
        rename = "linked",
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    requires_prior_link: Option<True>,
    code: String,
    scope: String,
    selected: Vec<Object<Selection>>,
    #[serde(
        rename = "readState",
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    requests_mark_permission: Option<bool>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    draft: Option<Object<PendingDraft>>,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PendingDraft {
    #[serde(rename = "path")]
    pub(crate) path: String,
    #[serde(rename = "uidValidity")]
    pub(crate) uid_validity: String,
    #[serde(
        rename = "providerId",
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) provider_id: Option<String>,
}

#[derive(Clone, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    key: String,
    choice: String,
}

fn valid_selections(selections: &[Object<Selection>]) -> bool {
    selections.len() <= 13
        && selections.iter().all(|Object(selection)| {
            valid_folder_key(&selection.key)
                && matches!(
                    selection.choice.as_str(),
                    "off" | "list" | "read" | "search" | "full"
                )
        })
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct MailFolder {
    pub(crate) key: String,
    pub(crate) path: String,
    uid_validity: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) provider_id: Option<String>,
    #[serde(rename = "privateFolder")]
    _private_folder: True,
    #[serde(rename = "uniqueFolder")]
    _unique_folder: True,
    #[serde(rename = "neverDrafts")]
    _never_drafts: True,
    #[serde(rename = "listEnabled")]
    _list_enabled: True,
    list_fields: Vec<String>,
    plain_text_body: bool,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    search_fields: Option<Vec<String>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    full_text_search: Option<bool>,
}

fn valid_folders(folders: &[Object<MailFolder>]) -> bool {
    if folders.len() > 12 {
        return false;
    }
    // The saved policy uses NFC then lowercase. Live IMAP eligibility
    // remains separate from decoding an exchanged holder decision.
    let mut keys = HashSet::new();
    let mut paths = HashSet::new();
    let mut provider_ids = HashSet::new();
    folders.iter().all(|Object(folder)| {
        folder.is_supported()
            && keys.insert(folder.key.to_ascii_lowercase())
            && paths.insert(folder.path.nfc().collect::<String>().to_lowercase())
            && folder
                .provider_id
                .as_ref()
                .is_none_or(|id| provider_ids.insert(id))
    })
}

impl MailFolder {
    fn is_supported(&self) -> bool {
        let valid_key = valid_folder_key(&self.key)
            && !self.key.eq_ignore_ascii_case("inbox")
            && !self.key.eq_ignore_ascii_case("all");
        let valid_uid_validity = self
            .uid_validity
            .as_bytes()
            .first()
            .is_some_and(|b| matches!(b, b'1'..=b'9'))
            && self.uid_validity.parse::<u32>().is_ok();
        let valid_provider_id = self
            .provider_id
            .as_ref()
            .is_none_or(|id| (1..=255).contains(&id.len()) && opaque_id(id));
        let search_fields = self.search_fields.as_deref().unwrap_or_default();
        let valid_list_fields = self.list_fields.len() <= 5
            && self.list_fields.iter().all(|field| {
                matches!(
                    field.as_str(),
                    "from" | "subject" | "receivedAt" | "read" | "preview"
                )
            })
            && unique_fields(&self.list_fields);
        let valid_search_fields = search_fields.len() <= 4
            && search_fields
                .iter()
                .all(|field| field != "read" && self.list_fields.contains(field))
            && unique_fields(search_fields);
        let valid_body_search = self.full_text_search != Some(true) || self.plain_text_body;

        valid_key
            && valid_private_folder_path(&self.path)
            && valid_uid_validity
            && valid_provider_id
            && valid_list_fields
            && valid_search_fields
            && valid_body_search
    }
}

pub(crate) fn valid_folder_key(key: &str) -> bool {
    let Some((first, rest)) = key.as_bytes().split_first() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && rest.len() <= 31
        && rest.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

fn unique_fields(fields: &[String]) -> bool {
    fields
        .iter()
        .enumerate()
        .all(|(index, field)| !fields[..index].contains(field))
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CalendarGrant {
    availability: bool,
    details: bool,
    location: bool,
    write: bool,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    delete: Option<True>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    combined: Option<True>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    tasks: Option<Object<CalendarTasks>>,
    enrollment: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    collection: Option<String>,
}

impl CalendarGrant {
    pub(super) fn permissions(&self) -> CalendarPermissions {
        let tasks = self.tasks.as_ref().map(|Object(tasks)| tasks);
        CalendarPermissions {
            availability: self.availability,
            details: self.details,
            location: self.location,
            write: self.write,
            delete: self.delete.is_some(),
            task_read: tasks.is_some(),
            task_write: tasks.is_some_and(|tasks| tasks.write),
            task_delete: tasks.is_some_and(|tasks| tasks.delete),
            task_categories: tasks.is_some_and(|tasks| tasks.categories.is_some()),
        }
    }
}

pub(super) fn valid_calendar_enrollment(value: &str) -> bool {
    value.len() == 43 && opaque_id(value)
}

pub(super) fn valid_calendar_collection(value: &str) -> bool {
    (1..=128).contains(&value.len()) && opaque_id(value)
}

fn valid_calendar(calendar: &Option<Object<CalendarGrant>>) -> bool {
    let Some(Object(calendar)) = calendar else {
        return true;
    };
    let valid_collection = calendar
        .collection
        .as_deref()
        .is_none_or(valid_calendar_collection);
    let valid_enrollment = valid_calendar_enrollment(&calendar.enrollment);
    let combined_has_collection = calendar.combined.is_none() || calendar.collection.is_some();
    valid_collection
        && valid_enrollment
        && combined_has_collection
        && calendar.permissions().valid(calendar.combined.is_some())
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct CalendarTasks {
    #[serde(rename = "read")]
    _read: True,
    write: bool,
    delete: bool,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    categories: Option<True>,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "bool", into = "bool")]
struct True;

impl From<True> for bool {
    fn from(_: True) -> Self {
        true
    }
}

impl TryFrom<bool> for True {
    type Error = &'static str;

    fn try_from(value: bool) -> Result<Self, Self::Error> {
        value.then_some(Self).ok_or("expected true")
    }
}

// A field may be omitted. A present field must have the writer's type.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

// Serde's derived struct visitor also accepts positional sequences. Require
// an object before handing its original map to the strict derived visitor.
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub(super) struct Object<T>(pub(super) T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        crate::named_fields(deserializer).map(Object)
    }
}
