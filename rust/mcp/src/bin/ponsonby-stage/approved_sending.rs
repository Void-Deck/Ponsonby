// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    env,
    ffi::OsString,
    path::{Path, PathBuf},
};

use ponsonby_mcp::{
    http::InstalledReader, outbox::approval::ApprovalStorage, socket_proxy::MailcowLink,
};

use super::owner;

const REFUSED: &str = "Approved sending is unavailable.";

pub(super) fn rehearsal_settings() -> [Option<OsString>; 3] {
    [
        "PONSONBY_REHEARSE_APPROVAL_STATE",
        "PONSONBY_REHEARSE_APPROVAL_ANCHOR",
        "PONSONBY_REHEARSE_SMTP_PORT",
    ]
    .map(env::var_os)
}

struct StoragePaths {
    state: PathBuf,
    anchor: PathBuf,
}

impl StoragePaths {
    fn read(args: &mut impl Iterator<Item = OsString>) -> Option<Self> {
        let state = PathBuf::from(args.next()?);
        let anchor = PathBuf::from(args.next()?);
        (state.is_absolute() && anchor.is_absolute()).then_some(Self { state, anchor })
    }
}

pub(super) struct ApprovedSending {
    storage: StoragePaths,
    provider_does_not_file_sent: bool,
}

impl ApprovedSending {
    pub(super) fn read(mut args: impl Iterator<Item = OsString>) -> Option<Self> {
        let storage = StoragePaths::read(&mut args)?;
        let provider_does_not_file_sent = match args.next() {
            None => false,
            Some(flag) if flag == "--provider-does-not-file-sent" && args.next().is_none() => true,
            Some(_) => return None,
        };
        Some(Self {
            storage,
            provider_does_not_file_sent,
        })
    }

    pub(super) fn activate(
        self,
        reader: InstalledReader,
        link: &Path,
        reader_uid: u32,
    ) -> Result<InstalledReader, &'static str> {
        if rehearsal_settings().iter().any(Option::is_some) {
            return Err(REFUSED);
        }
        let relay_uid = MailcowLink::submission_relay_uid(link, reader_uid).ok_or(REFUSED)?;
        reader
            .with_approved_sending(
                &self.storage.state,
                &self.storage.anchor,
                link,
                relay_uid,
                self.provider_does_not_file_sent,
            )
            .ok_or(REFUSED)
    }
}

pub(super) fn initialize(mut args: impl Iterator<Item = OsString>) -> Result<(), &'static str> {
    let StoragePaths { state, anchor } = StoragePaths::read(&mut args).ok_or(REFUSED)?;
    if args.next().is_some() {
        return Err(REFUSED);
    }
    ApprovalStorage::initialize(&state, &anchor, owner::owner_uid()?).map_err(|_| REFUSED)
}
