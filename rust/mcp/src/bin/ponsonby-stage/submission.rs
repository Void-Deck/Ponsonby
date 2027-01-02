// SPDX-License-Identifier: AGPL-3.0-only

//! Report only the result of a bounded submission handshake and greeting.

use std::{
    io::{self, Read},
    path::Path,
    time::Duration,
};

use ponsonby_mcp::http::{SubmissionDiagnostic, SubmissionFailure};
use tokio::{task::spawn_blocking, time::timeout};

use super::{
    owner::{SERVER_INSTALL_REFUSED, write_reply},
    settings,
};

const MAX_INPUT: usize = 1024;
const INPUT_BUDGET: Duration = Duration::from_secs(5);
const VERIFIED: &[u8] = br#"{"status":"submission-verified"}"#;

#[derive(Clone, Copy)]
pub(super) enum Command {
    Verify,
    Diagnose,
}

impl Command {
    fn request(self) -> Option<SubmissionDiagnostic> {
        let mut bytes = Vec::new();
        io::stdin()
            .lock()
            .take((MAX_INPUT + 1) as u64)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() > MAX_INPUT {
            return None;
        }
        let names: Vec<String> = serde_json::from_slice(&bytes).ok()?;
        match (self, names.as_slice()) {
            (Self::Verify | Self::Diagnose, [destination, server_name]) => {
                SubmissionDiagnostic::setup(destination, server_name)
            }
            (Self::Diagnose, [server_name]) => SubmissionDiagnostic::installed(server_name),
            (Self::Verify, _) | (Self::Diagnose, _) => None,
        }
    }
}

pub(super) async fn run(command: Command) -> Result<(), &'static str> {
    let request = timeout(INPUT_BUDGET, spawn_blocking(move || command.request()))
        .await
        .map_err(|_| SERVER_INSTALL_REFUSED)?
        .map_err(|_| SERVER_INSTALL_REFUSED)?
        .ok_or(SERVER_INSTALL_REFUSED)?;
    let ca = Path::new("/etc/ssl/certs/ca-certificates.crt");
    let result = match settings::current_uid().and_then(|uid| settings::trust(ca, uid)) {
        Some(pem) => request.check(&pem).await,
        None => Err(SubmissionFailure::Unknown),
    };
    let output: &[u8] = match (command, result) {
        (Command::Verify | Command::Diagnose, Ok(())) => VERIFIED,
        (Command::Verify, Err(_)) => return Err(SERVER_INSTALL_REFUSED),
        (Command::Diagnose, Err(failure)) => match failure {
            SubmissionFailure::Dns => br#"{"status":"submission-failed","stage":"dns"}"#,
            SubmissionFailure::Tcp => br#"{"status":"submission-failed","stage":"tcp"}"#,
            SubmissionFailure::Tls => br#"{"status":"submission-failed","stage":"tls"}"#,
            SubmissionFailure::Greeting => br#"{"status":"submission-failed","stage":"greeting"}"#,
            SubmissionFailure::Unknown => br#"{"status":"submission-failed","stage":"unknown"}"#,
        },
    };
    write_reply(output.to_vec()).map_err(|_| SERVER_INSTALL_REFUSED)
}
