// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

//! Run the isolated HTTP adapter for the lifetime of a private input pipe.

#[cfg(unix)]
fn run() -> Option<()> {
    use ponsonby_mcp::http::Listeners;
    use std::io::{self, BufRead, Read, Write};
    use std::{env, path::Path, time::SystemTime};

    fn now() -> Option<i64> {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()?
            .as_secs()
            .try_into()
            .ok()
    }

    let mut line = Vec::new();
    io::stdin()
        .lock()
        .take(65537)
        .read_until(b'\n', &mut line)
        .ok()?;
    if line.pop()? != b'\n' {
        return None;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(24)
        .build()
        .ok()?;
    runtime.block_on(async {
        let (listeners, ready) = match (
            env::var_os("PONSONBY_HTTP_SOCKET"),
            env::var_os("PONSONBY_SIGN_IN_SOCKET"),
        ) {
            (None, None) => {
                let listeners = Listeners::open(&line, now).await?;
                let (mcp, issuer) = listeners.ports().ok()?;
                (
                    listeners,
                    serde_json::json!({"mcpPort":mcp,"issuerPort":issuer}),
                )
            }
            (Some(mcp), Some(issuer)) => {
                let listeners =
                    Listeners::open_private(&line, now, Path::new(&mcp), Path::new(&issuer))
                        .await?;
                (listeners, serde_json::json!({"privateSockets":true}))
            }
            (Some(_), None) | (None, Some(_)) => return None,
        };
        drop(line);
        let (end, closed) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .spawn(move || {
                let _ = end.send(matches!(io::stdin().read(&mut [0]), Ok(0)));
            })
            .ok()?;
        writeln!(io::stdout(), "{ready}").ok()?;
        io::stdout().flush().ok()?;
        listeners
            .serve_until(async {
                match closed.await {
                    Ok(true) => Ok(()),
                    _ => Err(io::ErrorKind::InvalidInput.into()),
                }
            })
            .await
            .ok()
    })
}

fn main() -> std::process::ExitCode {
    #[cfg(unix)]
    if run().is_some() {
        return std::process::ExitCode::SUCCESS;
    }
    std::process::ExitCode::FAILURE
}
