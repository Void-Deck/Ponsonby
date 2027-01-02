// SPDX-License-Identifier: AGPL-3.0-only

//! Explicit wiring for the disposable installed test. No packaged service
//! enables this feature or obtains a submission endpoint from the environment.

use ponsonby_mcp::{http::InstalledReader, outbox::approval::ApprovalStorage};
use std::{env, ffi::OsString, path::PathBuf};

use super::owner;

const REFUSED: &str = "Approval rehearsal unavailable.";

pub(super) fn initialize(args: impl Iterator<Item = OsString>) -> Result<(), &'static str> {
    let [state, anchor]: [PathBuf; 2] = args
        .map(PathBuf::from)
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| REFUSED)?;
    if !state.is_absolute() || !anchor.is_absolute() {
        return Err(REFUSED);
    }
    ApprovalStorage::initialize(&state, &anchor, owner::owner_uid()?).map_err(|_| REFUSED)
}

pub(super) fn prepare(reader: InstalledReader) -> Result<InstalledReader, &'static str> {
    match (
        env::var_os("PONSONBY_REHEARSE_APPROVAL_STATE"),
        env::var_os("PONSONBY_REHEARSE_APPROVAL_ANCHOR"),
        env::var_os("PONSONBY_REHEARSE_SMTP_PORT"),
    ) {
        (None, None, None) => Ok(reader),
        (Some(state), Some(anchor), Some(port)) => {
            let port = port
                .to_str()
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or(REFUSED)?;
            reader
                .with_approval_rehearsal(&PathBuf::from(state), &PathBuf::from(anchor), port)
                .ok_or(REFUSED)
        }
        _ => Err(REFUSED),
    }
}
