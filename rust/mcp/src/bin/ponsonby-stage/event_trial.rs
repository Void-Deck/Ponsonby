// SPDX-License-Identifier: AGPL-3.0-only

#[cfg(test)]
mod confirmation;
mod webhook;

use std::{
    fs,
    io::{self, IsTerminal, Read as _, Write as _},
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
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err("the event trial needs an interactive terminal");
    }
    let trial = random_hex::<16>().ok_or("could not create an event trial code")?;
    let (listener, _socket_path, roots) = tokio::task::spawn_blocking(move || {
        let roots = system_roots().ok_or("could not load the system trust roots")?;
        let (listener, socket_path) = SocketPath::bind(&dir, uid)
            .ok_or("could not prepare the private event trial socket")?;
        Ok::<_, &'static str>((listener, socket_path, Arc::new(roots)))
    })
    .await
    .map_err(|_| "could not prepare the event trial")??;
    let listener =
        UnixListener::from_std(listener).map_err(|_| "could not listen for the reader")?;
    print_private(format!("Trial code {trial}")).await?;

    let (mut reader, webhook, deadline) = loop {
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
            verify_offer(&mut reader, &trial, Arc::clone(&roots)),
        )
        .await
        {
            break (reader, webhook, deadline);
        }
    };

    drop(listener);
    confirm(&mut reader, deadline, operator_confirmation).await?;
    let receipt = random_hex::<8>().ok_or("could not create the event trial receipt")?;
    let accepted = webhook.deliver(&receipt).await;
    if accepted {
        print_private(format!("Callback accepted the event. Receipt {receipt}")).await
    } else {
        print_private(format!("Callback acceptance is unknown. Receipt {receipt}")).await?;
        Err("the callback did not confirm delivery")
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

fn operator_confirmation() -> Result<oneshot::Receiver<bool>, &'static str> {
    let (sender, result) = oneshot::channel();
    // Tokio cannot cancel a blocking terminal read. A detached thread keeps
    // peer disconnection and trial cancellation from delaying process exit.
    thread::Builder::new()
        .spawn(move || {
            let Some(code) = random_hex::<3>() else {
                return;
            };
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

impl SocketPath {
    fn bind(dir: &Path, uid: u32) -> Option<(StdUnixListener, Self)> {
        let canonical = dir.canonicalize().ok()?;
        if !dir.is_absolute() || dir.as_os_str() != canonical.as_os_str() {
            return None;
        }
        let metadata = fs::symlink_metadata(dir).ok()?;
        if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o7777 != 0o700 {
            return None;
        }

        // Refuse accidental reuse of any state or configuration directory.
        if fs::read_dir(dir).ok()?.next().is_some() {
            return None;
        }

        // The enclosing 0700 directory protects the new socket until its
        // own permissions are set. bind never replaces an existing entry.
        let path = dir.join("event.sock");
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
