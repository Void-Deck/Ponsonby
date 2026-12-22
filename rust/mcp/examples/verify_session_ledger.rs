// SPDX-License-Identifier: AGPL-3.0-only
use std::{io, path::Path, process::ExitCode};

use ponsonby_mcp::session_ledger::SessionLedger;

fn main() -> ExitCode {
    let Ok(active) = probe() else {
        eprintln!("Session ledger probe failed.");
        return ExitCode::FAILURE;
    };
    println!("{}", if active { "active" } else { "inactive" });
    ExitCode::SUCCESS
}

fn probe() -> Result<bool, ()> {
    let input: (String, u32, String, String, String, String, i64) =
        serde_json::from_reader(io::stdin().lock()).map_err(|_| ())?;
    let (state_dir, owner_uid, binding, mailbox, access_id, revision, now_seconds) = input;
    let ledger = SessionLedger::open(Path::new(&state_dir), owner_uid, &binding, &mailbox)
        .map_err(|_| ())?;
    let mut calls = 0;
    let result = ledger
        .with_active(
            &access_id,
            &revision,
            || now_seconds,
            |session_id| {
                calls += 1;
                session_id.len() == 43
                    && session_id
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            },
        )
        .map_err(|_| ())?;
    match (result, calls) {
        (Some(true), 1) => Ok(true),
        (None, 0) => Ok(false),
        _ => Err(()),
    }
}
