// SPDX-License-Identifier: AGPL-3.0-only

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    match fixture_consent::verify() {
        Ok(outcome) => {
            println!("{outcome}");
            std::process::ExitCode::SUCCESS
        }
        Err(()) => {
            eprintln!("Inbox consent verification failed.");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}

#[cfg(unix)]
mod fixture_consent {
    use std::io;
    use std::os::unix::fs::MetadataExt;
    use std::path::PathBuf;

    use ponsonby_mcp::session_ledger::{InboxConsent, SessionLedger};
    use serde::Deserialize;

    // This public example accepts only the synthetic qualification fixture key.
    const FIXTURE_KEY: [u8; 32] = [0x5a; 32];

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Input {
        state_dir: PathBuf,
        binding: String,
        mailbox: String,
        access_id: String,
        revision: String,
        operator_read_state: bool,
        now_seconds: i64,
        expected_epoch: Option<String>,
    }

    pub(super) fn verify() -> Result<&'static str, ()> {
        let input: Input = serde_json::from_reader(io::stdin().lock()).map_err(|_| ())?;
        let owner = input.state_dir.metadata().map_err(|_| ())?.uid();
        let ledger = SessionLedger::open(&input.state_dir, owner, &input.binding, &input.mailbox)
            .map_err(|_| ())?;
        let outcome = ledger
            .with_inbox_consent(
                &input.access_id,
                &input.revision,
                &FIXTURE_KEY,
                input.operator_read_state,
                || input.now_seconds,
                |_, consent| match consent {
                    InboxConsent::Baseline => Ok("baseline"),
                    InboxConsent::Blocked { epoch } => classify("blocked", epoch, &input),
                    InboxConsent::Reviewed { epoch } => classify("reviewed", epoch, &input),
                },
            )
            .map_err(|_| ())?;
        outcome.unwrap_or(Ok("absent"))
    }

    fn classify(outcome: &'static str, epoch: &str, input: &Input) -> Result<&'static str, ()> {
        if input
            .expected_epoch
            .as_deref()
            .is_some_and(|expected| epoch != expected)
        {
            return Err(());
        }
        Ok(outcome)
    }
}
