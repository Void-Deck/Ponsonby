// SPDX-License-Identifier: AGPL-3.0-only

//! Inspect or manage the operator ceiling of the enrolled staging instance.

mod change;
mod installed;

pub(super) use installed::{REFUSED as INSTALLED_REFUSED, run as installed};

use std::{
    ffi::OsString,
    fs::File,
    io::{self, Write},
    os::fd::AsFd,
    path::{Path, PathBuf},
};

use ponsonby_mcp::{
    grant_snapshot::{GrantSetting, GrantStore, InboxSnapshot},
    http::{self, MailcowCheck},
    inbox_grants::{ListField, SearchField},
};
use serde::{Deserialize, Serialize};
use tokio::runtime::Builder;

use super::settings;

pub(super) const ENROLLMENT_REFUSED: &str = "Installed enrollment could not be verified.";
pub(super) const REVOCATION_REFUSED: &str = "Installed session revocation refused.";
pub(super) const UPGRADE_REFUSED: &str = "Installed upgrade could not be verified.";
pub(super) const SERVER_INSTALL_REFUSED: &str =
    "Installed Mailcow server routes could not be verified.";
const INVALID_ARGUMENTS: &str = "Invalid private owner arguments.";
const REFUSED_SETTINGS: &str = "Private settings were refused.";
const UNAVAILABLE_GRANT: &str = "Grant store is unavailable.";
const WRITE_FAILED: &str = "Owner status could not be written.";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OwnerSettings {
    uid: u32,
    grant_dir: PathBuf,
    anchor_dir: PathBuf,
    grant_key: [u8; 32],
    binding: String,
}

enum StatusCommand {
    Grant,
    InboxAccess,
    InboxReadState,
}

enum Command {
    Status(StatusCommand),
    Change(change::Command),
}

#[derive(Serialize)]
struct GrantStatus<'a> {
    #[serde(rename = "plainTextBody")]
    can_open_plain_text_body: bool,
    revision: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InboxAccessStatus<'a> {
    #[serde(flatten)]
    grant: GrantStatus<'a>,
    #[serde(rename = "listEnabled")]
    can_list: bool,
    list_fields: Vec<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    search_fields: Vec<&'static str>,
    #[serde(rename = "fullTextSearch", skip_serializing_if = "std::ops::Not::not")]
    can_search_body: bool,
}

#[derive(Serialize)]
struct InboxReadStateStatus<'a> {
    revision: &'a str,
    #[serde(rename = "readState")]
    can_change_read_state: bool,
}

impl StatusCommand {
    fn parse(args: &[&str]) -> Option<Self> {
        match args {
            ["status"] => Some(Self::Grant),
            ["inbox-access", "--status"] => Some(Self::InboxAccess),
            ["inbox-read-state", "status"] => Some(Self::InboxReadState),
            _ => None,
        }
    }

    fn encode(self, snapshot: InboxSnapshot<'_>) -> serde_json::Result<Vec<u8>> {
        let permissions = snapshot.permissions;
        let grant = GrantStatus {
            can_open_plain_text_body: permissions.can_open_body(),
            revision: snapshot.revision,
        };
        match self {
            Self::Grant => serde_json::to_vec(&grant),
            Self::InboxAccess => serde_json::to_vec(&InboxAccessStatus {
                grant,
                can_list: permissions.can_list(),
                list_fields: [
                    (ListField::From, "from"),
                    (ListField::Subject, "subject"),
                    (ListField::ReceivedAt, "receivedAt"),
                    (ListField::Read, "read"),
                    (ListField::Preview, "preview"),
                ]
                .into_iter()
                .filter_map(|(field, name)| permissions.lists(field).then_some(name))
                .collect(),
                search_fields: [
                    (SearchField::From, "from"),
                    (SearchField::Subject, "subject"),
                    (SearchField::Preview, "preview"),
                    (SearchField::ReceivedAt, "receivedAt"),
                ]
                .into_iter()
                .filter_map(|(field, name)| permissions.searches(field).then_some(name))
                .collect(),
                can_search_body: permissions.searches(SearchField::Body),
            }),
            Self::InboxReadState => serde_json::to_vec(&InboxReadStateStatus {
                revision: snapshot.revision,
                can_change_read_state: permissions.can_change_read_state(),
            }),
        }
    }
}

pub(super) fn run(mut args: impl Iterator<Item = OsString>) -> Result<(), &'static str> {
    let path = PathBuf::from(args.next().ok_or(INVALID_ARGUMENTS)?);
    let args = args
        .take(4)
        .map(OsString::into_string)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| INVALID_ARGUMENTS)?;
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    let command = match args.as_slice() {
        ["preview", verb @ ("enable" | "disable")] => Command::Change(change::Command::Preview(
            GrantSetting::Body,
            *verb == "enable",
        )),
        ["inbox-read-state", "preview", verb @ ("enable" | "disable")] => Command::Change(
            change::Command::Preview(GrantSetting::ReadState, *verb == "enable"),
        ),
        ["inbox-access", "--stdin-json"] => Command::Change(change::Command::InboxAccess),
        ["initialize"] => Command::Change(change::Command::Initialize),
        ["verify-upgrade"] => Command::Change(change::Command::VerifyUpgrade),
        ["apply"] => Command::Change(change::Command::Apply),
        ["reconcile"] => Command::Change(change::Command::Reconcile),
        ["auth-revoke"] => Command::Change(change::Command::Revoke),
        _ => Command::Status(StatusCommand::parse(&args).ok_or(INVALID_ARGUMENTS)?),
    };

    let uid = owner_uid()?;
    let bytes = settings::read(&path, uid).ok_or(REFUSED_SETTINGS)?;
    let output = match command {
        Command::Change(command) => command.run(&path, uid, &bytes)?,
        Command::Status(status) => report(status, &bytes)?,
    };
    write_reply(output)
}

pub(super) fn owner_uid() -> Result<u32, &'static str> {
    const NO_IDENTITY: &str = "Owner identity is unavailable.";
    let runtime = Builder::new_current_thread()
        .enable_io()
        .build()
        .map_err(|_| NO_IDENTITY)?;
    let _entered = runtime.enter();
    settings::current_uid().ok_or(NO_IDENTITY)
}

pub(super) fn verify_installed(
    mut args: impl Iterator<Item = OsString>,
) -> Result<(), &'static str> {
    let root = PathBuf::from(args.next().ok_or(ENROLLMENT_REFUSED)?);
    if args.next().is_some() {
        return Err(ENROLLMENT_REFUSED);
    }
    let uid = owner_uid().map_err(|_| ENROLLMENT_REFUSED)?;
    ponsonby_mcp::grant_snapshot::verify_installed(&root, uid).map_err(|_| ENROLLMENT_REFUSED)?;
    write_reply(br#"{"status":"verified"}"#.to_vec()).map_err(|_| ENROLLMENT_REFUSED)
}

pub(super) fn revoke_installed(
    mut args: impl Iterator<Item = OsString>,
) -> Result<(), &'static str> {
    let root = PathBuf::from(args.next().ok_or(REVOCATION_REFUSED)?);
    if args.next().is_some() {
        return Err(REVOCATION_REFUSED);
    }
    let uid = owner_uid().map_err(|_| REVOCATION_REFUSED)?;
    ponsonby_mcp::http::revoke_installed(&root, uid).ok_or(REVOCATION_REFUSED)?;
    write_reply(br#"{"revoked":true}"#.to_vec()).map_err(|_| REVOCATION_REFUSED)
}

pub(super) async fn verify_upgrade(args: Vec<OsString>) -> Result<(), &'static str> {
    let uid = settings::current_uid().ok_or(UPGRADE_REFUSED)?;
    let output: &[u8] = match args.as_slice() {
        [root] => {
            http::verify_upgrade(Path::new(root), uid, None)
                .await
                .ok_or(UPGRADE_REFUSED)?;
            installed::UPGRADE_VERIFIED
        }
        [root, flag, dir, ca] => {
            let (check, receipt): (_, &[u8]) = match flag.to_str() {
                Some("--https") => (MailcowCheck::HttpsTrust, br#"{"status":"https-verified"}"#),
                Some("--imap") => (MailcowCheck::ImapLogin, br#"{"status":"imap-verified"}"#),
                Some("--providers") => (
                    MailcowCheck::HttpsThenImap,
                    br#"{"status":"providers-verified"}"#,
                ),
                _ => return Err(UPGRADE_REFUSED),
            };
            verify_mailcow(Path::new(root), uid, Path::new(dir), Path::new(ca), check)
                .await
                .ok_or(UPGRADE_REFUSED)?;
            receipt
        }
        _ => return Err(UPGRADE_REFUSED),
    };
    write_reply(output.to_vec()).map_err(|_| UPGRADE_REFUSED)
}

pub(super) async fn verify_submission() -> Result<(), &'static str> {
    use std::io::Read;

    let uid = settings::current_uid().ok_or(SERVER_INSTALL_REFUSED)?;
    let pem = settings::trust(Path::new("/etc/ssl/certs/ca-certificates.crt"), uid)
        .ok_or(SERVER_INSTALL_REFUSED)?;
    let [destination, server_name]: [String; 2] =
        serde_json::from_reader(io::stdin().take(1024)).map_err(|_| SERVER_INSTALL_REFUSED)?;
    http::verify_submission(&destination, &server_name, &pem)
        .await
        .ok_or(SERVER_INSTALL_REFUSED)?;
    write_reply(br#"{"status":"submission-verified"}"#.to_vec()).map_err(|_| SERVER_INSTALL_REFUSED)
}

pub(super) async fn verify_server_install(args: Vec<OsString>) -> Result<(), &'static str> {
    let [root, dir, ca] = args.as_slice() else {
        return Err(SERVER_INSTALL_REFUSED);
    };
    let uid = settings::current_uid().ok_or(SERVER_INSTALL_REFUSED)?;
    verify_mailcow(
        Path::new(root),
        uid,
        Path::new(dir),
        Path::new(ca),
        MailcowCheck::ServerTrust,
    )
    .await
    .ok_or(SERVER_INSTALL_REFUSED)?;
    write_reply(br#"{"status":"providers-verified"}"#.to_vec()).map_err(|_| SERVER_INSTALL_REFUSED)
}

async fn verify_mailcow(
    root: &Path,
    uid: u32,
    dir: &Path,
    ca: &Path,
    check: MailcowCheck,
) -> Option<()> {
    super::mail_link::MailLink::verify_directory(dir)?;
    let pem = settings::trust(ca, uid)?;
    http::verify_mailcow(root, uid, dir, &pem, check).await
}

fn write_reply(mut output: Vec<u8>) -> Result<(), &'static str> {
    output.push(b'\n');
    // Stdout treats a bad descriptor as a discarded successful write. An
    // operator must only see success after the complete record was written.
    let stdout = io::stdout();
    let descriptor = stdout
        .as_fd()
        .try_clone_to_owned()
        .map_err(|_| WRITE_FAILED)?;
    File::from(descriptor)
        .write_all(&output)
        .map_err(|_| WRITE_FAILED)
}

fn report(command: StatusCommand, bytes: &[u8]) -> Result<Vec<u8>, &'static str> {
    let settings: OwnerSettings = serde_json::from_slice(bytes).map_err(|_| REFUSED_SETTINGS)?;
    let store = GrantStore::open(
        &settings.grant_dir,
        &settings.anchor_dir,
        settings.uid,
        &settings.grant_key,
        &settings.binding,
    )
    .map_err(|_| UNAVAILABLE_GRANT)?;
    store
        .with_current(|snapshot| command.encode(snapshot))
        .map_err(|_| UNAVAILABLE_GRANT)?
        .map_err(|_| WRITE_FAILED)
}
