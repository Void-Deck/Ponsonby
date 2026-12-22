// SPDX-License-Identifier: AGPL-3.0-only

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    probe::run()
}

#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}

#[cfg(unix)]
mod probe {
    use ponsonby_mcp::authorization::consent::{Action, ConsentPost};
    use ponsonby_mcp::authorization::{BrowserClient, Issuer, LoginError, MailcowReply};
    use ponsonby_mcp::session_ledger::SessionLedger;
    use serde_json::{Value, json};
    use std::fs;
    use std::io::{self, Read, Write};
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    use std::process::ExitCode;

    const LIMIT: usize = 8_192;

    pub(super) fn run() -> ExitCode {
        if relay().is_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        }
    }

    fn relay() -> Result<(), ()> {
        let mut bytes = Vec::new();
        io::stdin()
            .lock()
            .take((LIMIT + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| ())?;
        if bytes.len() > LIMIT {
            return Err(());
        }
        let input: Value = serde_json::from_slice(&bytes).map_err(|_| ())?;
        let output = serde_json::to_vec(&exercise(&input)?).map_err(|_| ())?;
        if output.len() > LIMIT {
            return Err(());
        }
        let mut stdout = io::stdout().lock();
        stdout
            .write_all(&output)
            .and_then(|()| stdout.flush())
            .map_err(|_| ())
    }

    fn text<'a>(input: &'a Value, name: &str) -> Result<&'a str, ()> {
        input[name].as_str().ok_or(())
    }

    fn open(input: &Value) -> Result<SessionLedger, ()> {
        let directory = Path::new(text(input, "stateDirectory")?);
        let uid = fs::metadata(directory).map_err(|_| ())?.uid();
        SessionLedger::open(
            directory,
            uid,
            text(input, "binding")?,
            text(input, "mailbox")?,
        )
        .map_err(|_| ())
    }

    fn exercise(input: &Value) -> Result<Value, ()> {
        let operation = text(input, "operation")?;
        let issuer_origin = text(input, "issuer")?;
        if operation == "consent" {
            let cookies = [text(input, "cookie")?];
            let origins = [issuer_origin];
            let content_types = ["application/x-www-form-urlencoded"];
            let post = ConsentPost {
                origins: &origins,
                cookies: &cookies,
                content_types: &content_types,
                body: text(input, "form")?.as_bytes(),
            };
            return Ok(match post.parse(issuer_origin) {
                Some(submission) => json!({
                    "accepted": true,
                    "deny": matches!(submission.action(), Action::Deny),
                    "state": submission.state(),
                }),
                None => json!({ "accepted": false }),
            });
        }

        let issuer = Issuer {
            issuer: issuer_origin,
            subject: text(input, "mailbox")?,
            resource: text(input, "resource")?,
            client_id: text(input, "clientId")?,
            public_key_pem: b"",
        };
        let client = BrowserClient {
            issuer: &issuer,
            redirect_uri: text(input, "redirectUri")?,
        };
        let target = text(input, "target")?;
        let now = input["now"].as_i64().ok_or(())?;
        let ledger = open(input)?;

        match operation {
            "begin" => {
                let request = client.authorize(target).map_err(|_| ())?;
                let start = request
                    .begin(
                        &ledger,
                        text(input, "mailcow")?,
                        text(input, "mailcowClient")?,
                        || now,
                    )
                    .map_err(|_| ())?;
                Ok(json!({ "location": start.location, "setCookie": start.set_cookie }))
            }
            "consume" => {
                let cookies = [text(input, "cookie")?];
                let callback = client
                    .callback(&ledger, target, &cookies, || now)
                    .map_err(|_| ())?;
                let MailcowReply::Exchange { code, verifier } = callback.outcome else {
                    return Err(());
                };
                drop(ledger);
                let reopened = open(input)?;
                if !matches!(
                    client.callback(&reopened, target, &cookies, || now),
                    Err(LoginError::Invalid)
                ) {
                    return Err(());
                }
                Ok(json!({
                    "code": code,
                    "verifier": verifier,
                    "state": callback.state,
                    "expiresAt": callback.expires_at,
                    "request": {
                        "clientId": callback.request.client_id(),
                        "redirectUri": callback.request.redirect_uri(),
                        "resource": callback.request.resource(),
                        "codeChallenge": callback.request.code_challenge(),
                        "scope": callback.request.scope(),
                        "clientState": callback.request.client_state(),
                    },
                }))
            }
            _ => Err(()),
        }
    }
}
