// SPDX-License-Identifier: AGPL-3.0-only
#![forbid(unsafe_code)]

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    use ponsonby_mcp::http::InstalledReader;
    use std::io::{self, BufRead, Write};
    use std::path::Path;
    use std::process::ExitCode;

    fn now() -> Option<i64> {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs()
            .try_into()
            .ok()
    }

    fn receive(input: &mut impl BufRead, expected: &str) -> bool {
        let mut line = String::new();
        input.read_line(&mut line).is_ok() && line == expected
    }

    fn receipt(output: &mut impl Write, bytes: &[u8]) -> bool {
        output
            .write_all(bytes)
            .and_then(|()| output.flush())
            .is_ok()
    }

    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [root, uid, ca, mcp, issuer] = args.as_slice() else {
        return ExitCode::FAILURE;
    };
    let Some(uid) = uid.to_str().and_then(|text| text.parse::<u32>().ok()) else {
        return ExitCode::FAILURE;
    };
    let Ok(pem) = std::fs::read(ca) else {
        return ExitCode::FAILURE;
    };
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return ExitCode::FAILURE;
    };
    let Some(reader) = InstalledReader::prepare(Path::new(root), uid, &pem, now) else {
        return ExitCode::FAILURE;
    };

    // The independent fixture changes the stopped installation after this
    // receipt. No socket operation runs until the fixture releases the bind.
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    if !receipt(&mut output, b"prepared\n") || !receive(&mut input, "bind\n") {
        return ExitCode::FAILURE;
    }
    let listeners = runtime.block_on(reader.bind(Path::new(mcp), Path::new(issuer)));
    if let Some(listeners) = listeners {
        if !receipt(&mut output, b"bound\n") || !receive(&mut input, "finish\n") {
            return ExitCode::FAILURE;
        }
        drop(listeners);
    } else if !receipt(&mut output, b"refused\n") {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
