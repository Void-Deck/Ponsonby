// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    io::{self, IsTerminal, Read},
    path::{Path, PathBuf},
};

use ponsonby_mcp::{
    grant_snapshot::{
        EXTERNAL_INSTALLATION_KEY_FILE, EnrolledStores, ExternalInstallationKey,
        GrantMutationError, GrantPreview, GrantSetting, GrantStore, InboxSnapshot,
        InstallationIdentity, StoreBindings,
    },
    inbox_grants::{InboxGrants, ListField, SearchField},
    session_ledger::SessionLedger,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{REFUSED_SETTINGS, StatusCommand, UNAVAILABLE_GRANT, WRITE_FAILED, settings};

pub(super) enum Command {
    Initialize,
    VerifyUpgrade,
    Preview(GrantSetting, bool),
    Apply,
    InboxAccess,
    Reconcile,
    Revoke,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WriterSettings {
    uid: u32,
    grant_dir: PathBuf,
    anchor_dir: PathBuf,
    grant_key: Option<[u8; 32]>,
    grant_key_file: Option<PathBuf>,
    session_dir: PathBuf,
    #[serde(deserialize_with = "ponsonby_mcp::named_fields")]
    enrollment: InstallationIdentity,
}

enum EnrollmentKey {
    Managed([u8; 32]),
    External(ExternalInstallationKey),
}

impl EnrollmentKey {
    fn bytes(&self) -> &[u8; 32] {
        match self {
            Self::Managed(key) => key,
            Self::External(key) => key.bytes(),
        }
    }

    fn verify(&self, uid: u32) -> Result<(), GrantMutationError> {
        match self {
            Self::Managed(_) => Ok(()),
            Self::External(key) => match ExternalInstallationKey::read(uid) {
                Ok(current) if current == *key => Ok(()),
                _ => Err(GrantMutationError::Stale),
            },
        }
    }
}

struct EnrolledOwner<'a> {
    settings: WriterSettings,
    source: &'a Path,
    key: EnrollmentKey,
    original: &'a [u8],
    bindings: StoreBindings,
}

impl EnrolledOwner<'_> {
    fn verify_settings(&self) -> Result<(), GrantMutationError> {
        if settings::read(self.source, self.settings.uid).as_deref() != Some(self.original) {
            return Err(GrantMutationError::Stale);
        }
        self.key.verify(self.settings.uid)
    }

    fn approve(&self, store: &GrantStore, expands: bool) -> Result<(), GrantMutationError> {
        self.verify_settings()?;
        if expands {
            let enrollment = &self.settings.enrollment;
            // Legacy wildcard credentials cannot expand the ceiling.
            // Server ceilings still require each holder's separate consent.
            if enrollment.mailbox().contains('*') {
                return Err(GrantMutationError::Restricted);
            }
            self.sessions(store)?;
            self.verify_settings()?;
        }
        Ok(())
    }

    fn sessions(&self, store: &GrantStore) -> Result<SessionLedger, GrantMutationError> {
        Ok(store.open_sign_in(
            &self.settings.session_dir,
            self.settings.uid,
            self.bindings.session(),
            self.settings.enrollment.mailbox(),
        )?)
    }
}

#[derive(Serialize)]
struct Preview<'a> {
    #[serde(flatten)]
    grant: GrantPreview,
    scope: PreviewScope<'a>,
    effect: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PreviewScope<'a> {
    connection_id: &'a str,
    mailbox_id: &'a str,
    folder: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    field: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    action: Option<&'static str>,
}

impl Command {
    pub(super) fn run(self, path: &Path, uid: u32, bytes: &[u8]) -> Result<Vec<u8>, &'static str> {
        let settings: WriterSettings =
            serde_json::from_slice(bytes).map_err(|_| REFUSED_SETTINGS)?;
        if settings.uid != uid {
            return Err(REFUSED_SETTINGS);
        }
        let key = match (settings.grant_key, settings.grant_key_file.as_deref()) {
            (Some(key), None) => EnrollmentKey::Managed(key),
            (None, Some(file)) if file.as_os_str() == EXTERNAL_INSTALLATION_KEY_FILE => {
                EnrollmentKey::External(
                    ExternalInstallationKey::read(uid).map_err(|_| REFUSED_SETTINGS)?,
                )
            }
            _ => return Err(REFUSED_SETTINGS),
        };
        let bindings = settings.enrollment.bindings().ok_or(REFUSED_SETTINGS)?;
        let owner = EnrolledOwner {
            settings,
            source: path,
            key,
            original: bytes,
            bindings,
        };
        let s = &owner.settings;
        let key = owner.key.bytes();
        if matches!(self, Self::Initialize | Self::VerifyUpgrade) {
            let initialize = matches!(self, Self::Initialize);
            if s.enrollment.mailbox().contains('*')
                || (initialize && s.enrollment.mailbox() != s.enrollment.mailcow_owner())
            {
                return Err(REFUSED_SETTINGS);
            }
            owner.verify_settings().map_err(|error| error.message())?;
            let mail_key = owner
                .bindings
                .mail_key(key)
                .map_err(|error| error.message())?;
            let stores = EnrolledStores {
                state: &s.grant_dir,
                anchor: &s.anchor_dir,
                sessions: &s.session_dir,
                uid,
                grant_key: key,
                grant_binding: owner.bindings.grant(),
                session_binding: owner.bindings.session(),
                mailbox: s.enrollment.mailbox(),
                mail_key: &mail_key,
            };
            let status = if initialize {
                stores.initialize().map_err(|_| UNAVAILABLE_GRANT)?;
                "initialized"
            } else {
                stores.verify().map_err(|_| UNAVAILABLE_GRANT)?;
                "verified"
            };
            owner.verify_settings().map_err(|error| error.message())?;
            return serde_json::to_vec(&json!({ "status": status })).map_err(|_| WRITE_FAILED);
        }
        let grant_json = |snapshot: InboxSnapshot<'_>| StatusCommand::Grant.encode(snapshot);
        if matches!(self, Self::Reconcile) {
            owner.verify_settings().map_err(|error| error.message())?;
            return GrantStore::reconcile(
                &s.grant_dir,
                &s.anchor_dir,
                uid,
                key,
                owner.bindings.grant(),
                grant_json,
            )
            .map_err(|error| error.message())?
            .map_err(|_| WRITE_FAILED);
        }
        let store = GrantStore::open(
            &s.grant_dir,
            &s.anchor_dir,
            uid,
            key,
            owner.bindings.grant(),
        )
        .map_err(|_| UNAVAILABLE_GRANT)?;
        let authorize = |expands| owner.approve(&store, expands);
        let output = match self {
            Self::Preview(setting, enabled) => {
                let (field, action, effect) = match (&setting, enabled) {
                    (GrantSetting::Body, true) => (
                        Some("plainTextBody"),
                        None,
                        "The enrolled MCP client can receive permitted message bodies as text, including text extracted from HTML and any names or addresses quoted in it.",
                    ),
                    (GrantSetting::Body, false) => (
                        Some("plainTextBody"),
                        None,
                        "The next body read or pending release requires a new grant. Full-text search is also disabled.",
                    ),
                    (GrantSetting::ReadState, true) => (
                        None,
                        Some("set_read_state"),
                        "The enrolled MCP client can mark one selected INBOX message read or unread per call.",
                    ),
                    (GrantSetting::ReadState, false) => (
                        None,
                        Some("set_read_state"),
                        "New requests to mark INBOX messages read or unread will be denied.",
                    ),
                };
                let grant = store
                    .preview(setting, enabled, authorize)
                    .map_err(|error| error.message())?;
                serde_json::to_vec(&Preview {
                    grant,
                    scope: PreviewScope {
                        connection_id: s.enrollment.connection_id(),
                        mailbox_id: s.enrollment.mailbox_id(),
                        folder: "INBOX",
                        field,
                        action,
                    },
                    effect,
                })
            }
            Self::Apply => {
                let invalid = GrantMutationError::InvalidPreview.message();
                let input = read_input(1024).ok_or(invalid)?;
                let token = std::str::from_utf8(&input).map_err(|_| invalid)?;
                let token = token
                    .strip_suffix("\r\n")
                    .or_else(|| token.strip_suffix('\n'))
                    .unwrap_or(token);
                store
                    .apply(token, authorize, grant_json)
                    .map_err(|error| error.message())?
            }
            Self::InboxAccess => {
                const INVALID: &str = "Invalid inbox access.";
                const VERIFY: &str = "Could not verify the applied inbox permissions. Inspect current access before requesting another change.";
                let input = read_input(4096).ok_or(INVALID)?;
                if input.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
                    return Err(INVALID);
                }
                let change: InboxAccess = serde_json::from_slice(&input).map_err(|_| INVALID)?;
                let selection = change.selection().ok_or(INVALID)?;
                let inspect =
                    |snapshot: InboxSnapshot<'_>| StatusCommand::InboxAccess.encode(snapshot);
                let committed = store
                    .replace_inbox(&change.expected_revision, selection, authorize, inspect)
                    .map_err(|error| error.message())?
                    .map_err(|_| WRITE_FAILED)?;
                let current = store
                    .with_current(inspect)
                    .map_err(|_| VERIFY)?
                    .map_err(|_| VERIFY)?;
                if current != committed {
                    return Err(VERIFY);
                }
                Ok(committed)
            }
            Self::Revoke => {
                const UNAVAILABLE_SIGN_IN: &str = "Sign-in store is unavailable.";
                owner.verify_settings().map_err(|error| error.message())?;
                let sessions = owner.sessions(&store).map_err(|_| UNAVAILABLE_SIGN_IN)?;
                let mail_key = owner
                    .bindings
                    .mail_key(key)
                    .map_err(|_| UNAVAILABLE_SIGN_IN)?;
                store
                    .with_current(|_| {
                        sessions.revoke_all(&mail_key, || owner.verify_settings().is_ok())
                    })
                    .map_err(|_| UNAVAILABLE_GRANT)?
                    .map_err(|_| UNAVAILABLE_SIGN_IN)?;
                serde_json::to_vec(&json!({ "revoked": true }))
            }
            Self::Initialize | Self::VerifyUpgrade | Self::Reconcile => {
                return Err(UNAVAILABLE_GRANT);
            }
        };
        output.map_err(|_| WRITE_FAILED)
    }
}

fn read_input(bound: u64) -> Option<Vec<u8>> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        return None;
    }
    let mut input = Vec::new();
    stdin.lock().take(bound + 1).read_to_end(&mut input).ok()?;
    (input.len() as u64 <= bound).then_some(input)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InboxAccess {
    expected_revision: String,
    list_enabled: bool,
    list_fields: Vec<VisibleField>,
    plain_text_body: bool,
    #[serde(default)]
    search_fields: Vec<SearchableField>,
    #[serde(default)]
    full_text_search: bool,
}

impl InboxAccess {
    fn selection(&self) -> Option<InboxGrants> {
        if self.expected_revision.is_empty() {
            return None;
        }
        let mut listing = u64::from(self.list_enabled);
        for field in &self.list_fields {
            let field = match field {
                VisibleField::From => ListField::From,
                VisibleField::Subject => ListField::Subject,
                VisibleField::ReceivedAt => ListField::ReceivedAt,
                VisibleField::Read => ListField::Read,
                VisibleField::Preview => ListField::Preview,
            } as u64;
            if listing & field != 0 {
                return None;
            }
            listing |= field;
        }
        let mut search = if self.full_text_search {
            SearchField::Body as u64
        } else {
            0
        };
        for field in &self.search_fields {
            let field = match field {
                SearchableField::From => SearchField::From,
                SearchableField::Subject => SearchField::Subject,
                SearchableField::ReceivedAt => SearchField::ReceivedAt,
                SearchableField::Preview => SearchField::Preview,
            } as u64;
            if search & field != 0 {
                return None;
            }
            search |= field;
        }
        InboxGrants::decode(self.plain_text_body, Some(listing), Some(search), None).ok()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum VisibleField {
    From,
    Subject,
    ReceivedAt,
    Read,
    Preview,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum SearchableField {
    From,
    Subject,
    ReceivedAt,
    Preview,
}
