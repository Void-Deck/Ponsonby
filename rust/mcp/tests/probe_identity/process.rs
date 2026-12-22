// SPDX-License-Identifier: AGPL-3.0-only

use std::fs::File;
use std::io;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::net::unix::pipe::{self, Receiver};
use tokio::time::{sleep, timeout};

const PROBE_LIMIT: Duration = Duration::from_millis(2_250);
const WATCHDOG: Duration = Duration::from_secs(3);
const POLL_INTERVAL: Duration = Duration::from_millis(5);

struct ProbeChild(Child);

impl ProbeChild {
    async fn wait(&mut self) -> io::Result<ExitStatus> {
        loop {
            if let Some(status) = self.0.try_wait()? {
                return Ok(status);
            }
            sleep(POLL_INTERVAL).await;
        }
    }
}

impl Drop for ProbeChild {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let started = Instant::now();
            while started.elapsed() < WATCHDOG {
                if matches!(self.0.try_wait(), Ok(Some(_))) {
                    return;
                }
                std::thread::sleep(POLL_INTERVAL);
            }
            if !std::thread::panicking() {
                panic!("identity probe cleanup exceeded 3 seconds");
            }
        }
    }
}

fn capture_pipe() -> (Stdio, Receiver) {
    let (writer, reader) = pipe::pipe().expect("create a private capture pipe");
    let writer = writer
        .into_blocking_fd()
        .expect("make the child output descriptor blocking");
    (Stdio::from(writer), reader)
}

#[derive(Default)]
struct Capture {
    size: usize,
    prefix: Vec<u8>,
}

async fn read_capture(reader: Option<Receiver>, retain: usize) -> io::Result<Capture> {
    let mut capture = Capture::default();
    if let Some(mut reader) = reader {
        let mut buffer = [0; 4_096];
        loop {
            let length = reader.read(&mut buffer).await?;
            if length == 0 {
                break;
            }
            let retain = (retain - capture.prefix.len()).min(length);
            capture.prefix.extend_from_slice(&buffer[..retain]);
            capture.size += length;
        }
    }
    Ok(capture)
}

pub(super) async fn check_probe(
    label: &str,
    root: &Path,
    args: &[&str],
    expected: Option<&[u8]>,
    stdout_file: Option<File>,
) {
    let program = Path::new(env!("CARGO_BIN_EXE_probe-http"));
    assert!(
        program.is_absolute(),
        "Cargo must provide the absolute probe-http executable"
    );
    let (stdout, capture_out) = match stdout_file {
        Some(file) => (Stdio::from(file), None),
        None => {
            let (writer, reader) = capture_pipe();
            (writer, Some(reader))
        }
    };
    let (stderr, capture_err) = capture_pipe();
    let started = Instant::now();
    let mut child = ProbeChild(
        Command::new(program)
            .arg("identity")
            .args(args)
            .current_dir(root)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(stderr)
            .spawn()
            .unwrap_or_else(|error| panic!("{label}: spawn identity probe: {error}")),
    );
    let retain = expected.map_or(0, <[u8]>::len);
    let (status, output, diagnostics) = timeout(WATCHDOG, async {
        tokio::try_join!(
            child.wait(),
            read_capture(capture_out, retain),
            read_capture(Some(capture_err), 0),
        )
    })
    .await
    .unwrap_or_else(|_| panic!("{label}: identity probe exceeded its 3-second watchdog"))
    .unwrap_or_else(|error| panic!("{label}: observe identity probe: {error}"));

    let code = status
        .code()
        .unwrap_or_else(|| panic!("{label}: identity probe must exit normally"));
    // Include launch and observation in the scheduling allowance.
    assert!(
        started.elapsed() <= PROBE_LIMIT,
        "{label}: identity probe exceeded its total deadline"
    );
    assert_eq!(
        diagnostics.size, 0,
        "{label}: identity probe must be silent on stderr"
    );
    if let Some(expected) = expected {
        assert_eq!(code, 0, "{label}: identity probe must accept the fixture");
        assert!(
            output.size == expected.len() && output.prefix == expected,
            "{label}: expected exactly the compact identity fields in contract order"
        );
    } else {
        assert_ne!(code, 0, "{label}: identity probe must reject the fixture");
        assert_eq!(
            output.size, 0,
            "{label}: rejected responses must disclose no body or diagnostics"
        );
    }
}
