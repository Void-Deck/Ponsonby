// SPDX-License-Identifier: AGPL-3.0-only

#[cfg(test)]
mod approval;
#[cfg(test)]
mod confirmation;
mod control;
mod delivery;
#[cfg(test)]
mod handoff;
mod service;
mod webhook;

pub(super) use service::{check_health, serve, start_trial};

use std::{
    fs,
    io::{self, Read as _, Write as _},
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::UnixListener as StdUnixListener,
    },
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::Duration,
};

use ring::rand::{SecureRandom, SystemRandom};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, pem::PemObject},
};
use serde::Deserialize;
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::oneshot,
    time::{Instant, timeout, timeout_at},
};

use webhook::Webhook;

#[cfg(target_os = "macos")]
const SYSTEM_CERTIFICATES: &str = "/etc/ssl/cert.pem";
#[cfg(not(target_os = "macos"))]
const SYSTEM_CERTIFICATES: &str = "/etc/ssl/certs/ca-certificates.crt";
const MAX_OFFER_FRAME: u64 = 16 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
const FIRE_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Offer {
    trial: String,
    url: String,
    secret: String,
    id: String,
}

pub(super) async fn run(dir: PathBuf, uid: u32) -> Result<(), &'static str> {
    control::require_terminal()?;
    let _shared_lock = service::claim(&dir, uid)?;
    let (operator, client) = UnixStream::pair().map_err(|_| "Could not open the private trial.")?;
    let roots = Arc::new(system_roots().ok_or("could not load the system trust roots")?);
    tokio::try_join!(
        conduct(&dir, uid, roots, operator),
        control::interact(client)
    )?;
    Ok(())
}

async fn conduct(
    dir: &Path,
    uid: u32,
    roots: Arc<RootCertStore>,
    operator: UnixStream,
) -> Result<(), &'static str> {
    let trial = random_hex::<16>().ok_or("could not create an event trial code")?;
    let (listener, _socket_path) =
        SocketPath::bind(dir, uid).ok_or("could not prepare the private event trial socket")?;
    let listener =
        UnixListener::from_std(listener).map_err(|_| "could not listen for the reader")?;
    let _active = service::ActiveTrial::begin(dir, uid)?;
    let mut operator = BufReader::new(operator);
    control::send(&mut operator, "trial", &trial).await?;

    let (mut reader, webhook, deadline) = tokio::select! {
        biased;
        _ = operator.fill_buf() => return Err("the private terminal disconnected"),
        result = accept_offer(listener, uid, &trial, roots) => result?,
    };
    control::authorize(&mut reader, deadline, &mut operator).await?;
    let receipt = random_hex::<8>().ok_or("could not create the event trial receipt")?;
    let outcome = if webhook.deliver(&receipt).await {
        "accepted"
    } else {
        "unknown"
    };
    control::send(&mut operator, outcome, &receipt).await
}

async fn accept_offer(
    listener: UnixListener,
    uid: u32,
    trial: &str,
    roots: Arc<RootCertStore>,
) -> Result<(BufReader<UnixStream>, Webhook, Instant), &'static str> {
    loop {
        let (peer, _) = listener
            .accept()
            .await
            .map_err(|_| "could not accept the reader")?;
        if !peer
            .peer_cred()
            .is_ok_and(|credentials| credentials.uid() == uid)
        {
            continue;
        }
        let mut reader = BufReader::new(peer);
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        if let Ok(Some(webhook)) = timeout_at(
            deadline,
            verify_offer(&mut reader, trial, Arc::clone(&roots)),
        )
        .await
        {
            return Ok((reader, webhook, deadline));
        }
    }
}

async fn confirm(
    reader: &mut BufReader<UnixStream>,
    deadline: Instant,
    prompt: impl FnOnce() -> Result<oneshot::Receiver<bool>, &'static str>,
) -> Result<(), &'static str> {
    if !matches!(timeout_at(deadline, read_frame(reader, 6)).await, Ok(Some(line)) if line == b"armed")
    {
        return Err("the reader did not arm the event trial");
    }
    if !reader.buffer().is_empty() {
        return Err("unexpected input before confirmation");
    }
    let confirmation = prompt()?;
    tokio::select! {
        biased;
        _ = reader.fill_buf() => return Err("the reader ended the event trial before confirmation"),
        result = confirmation => {
            if !matches!(result, Ok(true)) {
                return Err("the operator did not confirm delivery");
            }
        }
    }

    let authorized = timeout(FIRE_TIMEOUT, async {
        reader.get_mut().write_all(b"fire\n").await.ok()?;
        let line = read_frame(reader, 6).await?;
        (line == b"allow" && reader.buffer().is_empty()).then_some(())
    })
    .await;
    if !matches!(authorized, Ok(Some(()))) {
        return Err("the reader did not authorize delivery");
    }

    Ok(())
}

async fn verify_offer(
    reader: &mut BufReader<UnixStream>,
    trial: &str,
    roots: Arc<RootCertStore>,
) -> Option<Webhook> {
    let webhook = read_frame(reader, MAX_OFFER_FRAME)
        .await
        .and_then(|line| serde_json::from_slice::<Offer>(&line).ok())
        .filter(|offer| bool::from(offer.trial.as_bytes().ct_eq(trial.as_bytes())))
        .and_then(|offer| Webhook::new(&offer.url, &offer.secret, &offer.id, roots));
    let verified = match webhook {
        Some(webhook) if webhook.verify().await => Some(webhook),
        _ => None,
    };
    let reply: &[u8] = if verified.is_some() {
        b"verified\n"
    } else {
        b"failed\n"
    };
    reader.get_mut().write_all(reply).await.ok()?;
    verified
}

async fn read_frame(reader: &mut BufReader<UnixStream>, limit: u64) -> Option<Vec<u8>> {
    let mut line = Vec::new();
    reader.take(limit).read_until(b'\n', &mut line).await.ok()?;
    (line.pop() == Some(b'\n')).then_some(line)
}

fn system_roots() -> Option<RootCertStore> {
    let certificates: Vec<_> = CertificateDer::pem_file_iter(SYSTEM_CERTIFICATES)
        .ok()?
        .collect::<Result<_, _>>()
        .ok()?;
    let mut roots = RootCertStore::empty();
    let (accepted, _) = roots.add_parsable_certificates(certificates);
    (accepted > 0).then_some(roots)
}

fn operator_confirmation(code: String) -> Result<oneshot::Receiver<bool>, &'static str> {
    let (sender, result) = oneshot::channel();
    // Tokio cannot cancel a blocking terminal read. A detached thread keeps
    // peer disconnection and trial cancellation from delaying process exit.
    thread::Builder::new()
        .spawn(move || {
            let mut input = [0; 7];
            let confirmed = write_private(&format!(
                "When the chat is idle, enter {code} to send one fictional event."
            )) && io::stdin().lock().read_exact(&mut input).is_ok()
                && input[..6] == *code.as_bytes()
                && input[6] == b'\n';
            let _ = sender.send(confirmed);
        })
        .map_err(|_| "could not read operator confirmation")?;
    Ok(result)
}

async fn print_private(line: String) -> Result<(), &'static str> {
    let (sender, result) = oneshot::channel();
    thread::Builder::new()
        .spawn(move || {
            let _ = sender.send(write_private(&line));
        })
        .map_err(|_| "could not write to the operator terminal")?;
    if matches!(result.await, Ok(true)) {
        Ok(())
    } else {
        Err("could not write to the operator terminal")
    }
}

fn write_private(line: &str) -> bool {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{line}")
        .and_then(|()| stdout.flush())
        .is_ok()
}

fn random_hex<const BYTES: usize>() -> Option<String> {
    let mut entropy = [0; BYTES];
    SystemRandom::new().fill(&mut entropy).ok()?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(BYTES * 2);
    for byte in entropy {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0xf)]));
    }
    Some(output)
}

struct SocketPath {
    path: PathBuf,
    device: u64,
    inode: u64,
}

fn private_directory(dir: &Path, uid: u32) -> Option<fs::Metadata> {
    let canonical = dir.canonicalize().ok()?;
    if !dir.is_absolute() || dir.as_os_str() != canonical.as_os_str() {
        return None;
    }
    let metadata = fs::symlink_metadata(dir).ok()?;
    if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o7777 != 0o700 {
        return None;
    }

    Some(metadata)
}

impl SocketPath {
    fn bind(dir: &Path, uid: u32) -> Option<(StdUnixListener, Self)> {
        Self::bind_named(dir, uid, "event.sock")
    }

    fn bind_named(dir: &Path, uid: u32, name: &str) -> Option<(StdUnixListener, Self)> {
        private_directory(dir, uid)?;
        // Refuse accidental reuse of any state or configuration directory.
        for entry in fs::read_dir(dir).ok()? {
            let entry = entry.ok()?;
            if name != "event.sock"
                || entry.file_name() != ponsonby_mcp::http::trial_callback::notification::SOCKET
                || !service::private_socket(&entry.path(), uid)
            {
                return None;
            }
        }

        // The enclosing 0700 directory protects the new socket until its
        // own permissions are set. bind never replaces an existing entry.
        let path = dir.join(name);
        let listener = StdUnixListener::bind(&path).ok()?;
        let metadata = fs::symlink_metadata(&path).ok()?;
        if !metadata.file_type().is_socket() {
            return None;
        }
        let socket = Self {
            path,
            device: metadata.dev(),
            inode: metadata.ino(),
        };
        if metadata.uid() != uid {
            return None;
        }
        fs::set_permissions(&socket.path, fs::Permissions::from_mode(0o600)).ok()?;
        listener.set_nonblocking(true).ok()?;
        Some((listener, socket))
    }
}

impl Drop for SocketPath {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|metadata| {
            metadata.file_type().is_socket()
                && metadata.dev() == self.device
                && metadata.ino() == self.inode
        }) {
            let _ = fs::remove_file(&self.path);
        }
    }
}
