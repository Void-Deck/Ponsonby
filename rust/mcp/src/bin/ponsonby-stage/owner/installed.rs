// SPDX-License-Identifier: AGPL-3.0-only

//! Offline operations on a stopped installation. Keep the accepted commands
//! separate from the mutable operator profile, even when storage is writable.

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

use ponsonby_mcp::{
    grant_snapshot::{
        InboxSnapshot, InstallationKeyStorage, set_installation_key_storage,
        verify_installation_key,
    },
    http::{
        InstalledRoute, activate_mailbox_owners, enable_multi_mailbox,
        initialize_account_calendar_storage, inspect_installed, mailbox_owners_active,
        prepare_account_calendar_policy, submission_identity,
    },
};
use serde::Serialize;

use super::{StatusCommand, owner_uid, write_reply};

pub(crate) const REFUSED: &str = "Installed owner command refused.";
pub(super) const UPGRADE_VERIFIED: &[u8] = br#"{"status":"verified","consent":"unchanged"}"#;

enum Check {
    Status(StatusCommand),
    Verify,
    Upgrade,
    Doctor,
    Route,
    ChatPasskeyOrigins,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Diagnosis<'a> {
    list_enabled: bool,
    plain_text_body: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    route: Option<(&'a str, &'a str, bool)>,
}

impl Check {
    fn parse(args: &[&str]) -> Option<Self> {
        match args {
            ["chat-passkey-origins"] => Some(Self::ChatPasskeyOrigins),
            ["verify"] => Some(Self::Verify),
            ["verify-upgrade"] => Some(Self::Upgrade),
            ["doctor-local"] => Some(Self::Doctor),
            ["doctor-local", "--route-identity"] => Some(Self::Route),
            _ => StatusCommand::parse(args).map(Self::Status),
        }
    }

    fn encode(
        self,
        snapshot: InboxSnapshot<'_>,
        route: InstalledRoute<'_>,
    ) -> serde_json::Result<Vec<u8>> {
        let body = snapshot.permissions.can_open_body();
        match self {
            Self::ChatPasskeyOrigins => serde_json::to_vec(&route.chat_passkey_origins()),
            Self::Status(command) => command.encode(snapshot),
            Self::Verify => serde_json::to_vec(&serde_json::json!({
                "status": "verified", "plainTextBody": body
            })),
            Self::Upgrade => Ok(UPGRADE_VERIFIED.to_vec()),
            Self::Doctor | Self::Route => serde_json::to_vec(&Diagnosis {
                list_enabled: snapshot.permissions.can_list(),
                plain_text_body: body,
                route: matches!(self, Self::Route).then_some((
                    route.resource,
                    route.issuer,
                    route.stable_callback,
                )),
            }),
        }
    }
}

pub(crate) fn run(mut args: impl Iterator<Item = OsString>) -> Result<(), &'static str> {
    let root = PathBuf::from(args.next().ok_or(REFUSED)?);
    let args: Vec<_> = args.take(3).collect();
    if let [command, key_file] = args.as_slice()
        && command == "verify-installation-key"
    {
        let uid = owner_uid().map_err(|_| REFUSED)?;
        verify_installation_key(&root, uid, Path::new(key_file)).map_err(|_| REFUSED)?;
        return write_reply(br#"{"status":"installation-key-verified"}"#.to_vec())
            .map_err(|_| REFUSED);
    }
    let words = args
        .iter()
        .map(|arg| arg.to_str())
        .collect::<Option<Vec<_>>>()
        .ok_or(REFUSED)?;
    let uid = owner_uid().map_err(|_| REFUSED)?;
    let storage_switch = match words.as_slice() {
        ["adopt-installation-key"] => Some((
            InstallationKeyStorage::External,
            br#"{"status":"installation-key-adopted"}"#.as_slice(),
        )),
        ["use-managed-installation-key"] => Some((
            InstallationKeyStorage::Managed,
            br#"{"status":"installation-key-managed"}"#.as_slice(),
        )),
        _ => None,
    };
    if let Some((storage, receipt)) = storage_switch {
        set_installation_key_storage(&root, uid, storage).map_err(|_| REFUSED)?;
        return write_reply(receipt.to_vec()).map_err(|_| REFUSED);
    }
    if words == ["enable-multi-mailbox"] {
        enable_multi_mailbox(&root, uid).ok_or(REFUSED)?;
        return write_reply(br#"{"status":"multi-mailbox-enabled"}"#.to_vec()).map_err(|_| REFUSED);
    }
    if words == ["submission-identity"] {
        let name = submission_identity(&root, uid).ok_or(REFUSED)?;
        let output =
            serde_json::to_vec(&serde_json::json!({"serverName": name})).map_err(|_| REFUSED)?;
        return write_reply(output).map_err(|_| REFUSED);
    }
    if words == ["mailbox-owners-status"] {
        let active = mailbox_owners_active(&root, uid).ok_or(REFUSED)?;
        let status = if active {
            "mailbox-owners-active"
        } else {
            "activation-required"
        };
        let output =
            serde_json::to_vec(&serde_json::json!({"status": status})).map_err(|_| REFUSED)?;
        return write_reply(output).map_err(|_| REFUSED);
    }
    if words == ["activate-mailbox-owners"] {
        activate_mailbox_owners(&root, uid).ok_or(REFUSED)?;
        return write_reply(br#"{"status":"mailbox-owners-active"}"#.to_vec()).map_err(|_| REFUSED);
    }
    if words == ["initialize-account-calendar-storage"] {
        let store_id = initialize_account_calendar_storage(&root, uid).ok_or(REFUSED)?;
        let output = serde_json::to_vec(&serde_json::json!({
            "status": "account-calendar-storage-initialized",
            "storeId": store_id,
        }))
        .map_err(|_| REFUSED)?;
        return write_reply(output).map_err(|_| REFUSED);
    }
    if let ["prepare-account-calendar-policy", work] = words.as_slice() {
        let policy = prepare_account_calendar_policy(&root, uid, Path::new(work)).ok_or(REFUSED)?;
        return write_reply(policy).map_err(|_| REFUSED);
    }
    let check = Check::parse(&words).ok_or(REFUSED)?;
    let output = inspect_installed(&root, uid, |snapshot, route| check.encode(snapshot, route))
        .ok_or(REFUSED)?
        .map_err(|_| REFUSED)?;
    write_reply(output).map_err(|_| REFUSED)
}
