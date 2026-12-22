// SPDX-License-Identifier: AGPL-3.0-only

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{ChildStdin, ChildStdout, Command, ExitCode, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

pub type Check<T> = Result<T, &'static str>;

pub trait Stage<T> {
    fn stage(self, stage: &'static str) -> Check<T>;
}

impl<T, E> Stage<T> for Result<T, E> {
    fn stage(self, stage: &'static str) -> Check<T> {
        self.map_err(|_| stage)
    }
}

pub fn require(condition: bool, stage: &'static str) -> Check<()> {
    if condition { Ok(()) } else { Err(stage) }
}

pub fn entry(test: impl FnOnce() -> Check<()>) -> ExitCode {
    std::panic::set_hook(Box::new(|_| eprintln!("PROVIDER_PANIC")));
    let mut args = std::env::args().skip(1);
    let result = (|| {
        let receipt = args.next().ok_or("PROVIDER_INPUT")?;
        require(
            args.next().is_none()
                && (16..=128).contains(&receipt.len())
                && receipt
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
            "PROVIDER_INPUT",
        )?;
        test()?;
        writeln!(std::io::stdout().lock(), "{receipt}").stage("PROVIDER_RECEIPT")
    })();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(stage) => {
            eprintln!("{stage}");
            ExitCode::FAILURE
        }
    }
}

pub fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[expect(
        deprecated,
        reason = "match the pinned classical ring provider for the native fixture"
    )]
    let provider = rustls::crypto::ring::default_provider();
    Arc::new(provider)
}

pub fn connect(port: u16) -> std::io::Result<TcpStream> {
    let address = ([127, 0, 0, 1], port).into();
    let stream = TcpStream::connect_timeout(&address, Duration::from_secs(1))?;
    timeout(&stream)?;
    Ok(stream)
}

pub fn timeout(stream: &TcpStream) -> std::io::Result<()> {
    let interval = Some(Duration::from_secs(3));
    stream.set_read_timeout(interval)?;
    stream.set_write_timeout(interval)
}

pub fn bounded(reader: impl Read, limit: usize) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

pub fn probe<T>(
    executable: &str,
    args: &[&str],
    limit: Duration,
    stage: &'static str,
    exchange: impl FnOnce(ChildStdin, ChildStdout) -> Check<T>,
) -> Check<T> {
    let mut child = Command::new(executable)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .stage(stage)?;
    let input = child.stdin.take().ok_or(stage)?;
    let output = child.stdout.take().ok_or(stage)?;
    let child = Mutex::new(child);
    let deadline = Instant::now() + limit;
    thread::scope(|scope| {
        let (done, wait) = mpsc::channel::<()>();
        let watched = &child;
        scope.spawn(move || {
            if wait.recv_timeout(limit).is_err() {
                let _ = watched.lock().expect("child lock").kill();
            }
        });
        let result = exchange(input, output);
        let status = loop {
            let mut process = child.lock().expect("child lock");
            if result.is_err() || Instant::now() >= deadline {
                let _ = process.kill();
                let _ = process.wait();
                break Err(stage);
            }
            match process.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) => (),
                Err(_) => {
                    let _ = process.kill();
                    let _ = process.wait();
                    break Err(stage);
                }
            }
            drop(process);
            thread::sleep(Duration::from_millis(5));
        };
        let _ = done.send(());
        require(status?.success(), stage)?;
        result
    })
}
