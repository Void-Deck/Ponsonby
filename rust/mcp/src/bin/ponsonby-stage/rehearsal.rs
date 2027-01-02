// SPDX-License-Identifier: AGPL-3.0-only

//! Explicit wiring for the disposable installed test. The packaged submission
//! route uses the private relay and a different startup configuration.

use ponsonby_mcp::{http::InstalledReader, outbox::approval::ApprovalStorage};
use std::{ffi::OsString, path::PathBuf};

use super::{approved_sending::rehearsal_settings, owner};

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
    match rehearsal_settings() {
        [None, None, None] => Ok(reader),
        [Some(state), Some(anchor), Some(port)] => {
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
