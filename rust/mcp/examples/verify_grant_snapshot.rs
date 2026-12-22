// SPDX-License-Identifier: AGPL-3.0-only

use std::process::ExitCode;

#[cfg(unix)]
fn verify() -> Option<()> {
    use std::io::{self, Read, Write};
    use std::path::Path;

    use ponsonby_mcp::grant_snapshot::GrantStore;
    use serde_json::json;

    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [state, anchor, uid, binding] = args.as_slice() else {
        return None;
    };
    let uid = uid.to_str()?.parse().ok()?;
    let binding = binding.to_str()?;
    let mut bytes = Vec::new();
    io::stdin().lock().take(33).read_to_end(&mut bytes).ok()?;
    let key: [u8; 32] = bytes.try_into().ok()?;
    let store = GrantStore::open(Path::new(state), Path::new(anchor), uid, &key, binding).ok()?;
    let report = store
        .with_current(|snapshot| {
            let (listing, search) = snapshot.permissions.masks();
            json!({
                "enrollmentId": snapshot.enrollment_id,
                "revision": snapshot.revision,
                "plainTextBody": snapshot.permissions.can_open_body(),
                "listEnabled": snapshot.permissions.can_list(),
                "listing": listing,
                "search": search,
                "readState": snapshot.permissions.can_change_read_state(),
            })
        })
        .ok()?;
    let mut stdout = io::stdout().lock();
    serde_json::to_writer(&mut stdout, &report).ok()?;
    writeln!(stdout).ok()
}

fn main() -> ExitCode {
    #[cfg(unix)]
    if verify().is_some() {
        return ExitCode::SUCCESS;
    }
    eprintln!("Grant snapshot probe failed.");
    ExitCode::FAILURE
}
