// SPDX-License-Identifier: AGPL-3.0-only

//! The CLI reaches the service only through its private tmpfs. The shared
//! directory holds a persistent delivery socket and, only during an
//! operator-initiated test, a separate single-use trial socket.

use std::{
    fs::{self, File},
    io::ErrorKind,
    os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    task::JoinSet,
    time::timeout,
};

use super::{SocketPath, conduct, control, delivery, private_directory, system_roots};
use ponsonby_mcp::http::trial_callback::notification::SOCKET;

const ACTIVE: &str = "active";
const EVENT: &str = "event.sock";
const CONTROL: &str = "control.sock";
const START_FAILED: &str = "Event delivery could not start. Check the private socket directories.";
const UNAVAILABLE: &str = "Event delivery is unavailable.";
const LIMIT: Duration = Duration::from_secs(1200);

pub(super) fn private_socket(path: &Path, uid: u32) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| {
        meta.file_type().is_socket()
            && meta.uid() == uid
            && meta.mode() & 0o7777 == 0o600
            && meta.nlink() == 1
    })
}

// Hold the directory lock through shutdown. A competing instance must not
// unlink a live peer, including during a rolling Compose replacement.
pub(super) fn claim(dir: &Path, uid: u32) -> Result<File, &'static str> {
    private_directory(dir, uid).ok_or(START_FAILED)?;
    let lock = File::open(dir).map_err(|_| START_FAILED)?;
    lock.try_lock().map_err(|_| START_FAILED)?;
    Ok(lock)
}

// Discovery needs evidence of a live *trial*, independent of the
// service lock that protects startup, stale socket cleanup and shutdown.
pub(super) struct ActiveTrial {
    path: PathBuf,
    lock: File,
}

impl ActiveTrial {
    pub(super) fn begin(shared: &Path, uid: u32) -> Result<Self, &'static str> {
        let path = shared.join(ACTIVE);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|_| START_FAILED)?;
        let lock = File::open(&path).map_err(|_| START_FAILED)?;
        // Install the cleanup guard before taking the lock. A discovery
        // probe may briefly own a shared lock while this trial starts.
        let trial = Self { path, lock };
        private_directory(&trial.path, uid).ok_or(START_FAILED)?;
        trial.lock.try_lock().map_err(|_| START_FAILED)?;
        Ok(trial)
    }
}

impl Drop for ActiveTrial {
    fn drop(&mut self) {
        let Ok(owned) = self.lock.metadata() else {
            return;
        };
        if fs::symlink_metadata(&self.path)
            .is_ok_and(|current| current.dev() == owned.dev() && current.ino() == owned.ino())
        {
            let _ = fs::remove_dir(&self.path);
        }
    }
}

async fn recover(dir: &Path, name: &str, uid: u32) -> Result<(), &'static str> {
    let path = dir.join(name);
    let active = dir.join(ACTIVE);
    let mut has_socket = false;
    let mut has_marker = false;
    for entry in fs::read_dir(dir).map_err(|_| START_FAILED)? {
        let entry = entry.map_err(|_| START_FAILED)?.path();
        if entry == path {
            has_socket = true;
        } else if name == EVENT && entry == dir.join(SOCKET) {
            // A stopped daemon may leave both a trial and a sender socket.
            inactive_socket(&entry, uid).await?;
            fs::remove_file(entry).map_err(|_| START_FAILED)?;
        } else if name == EVENT && entry == active {
            has_marker = true;
        } else {
            return Err(START_FAILED);
        }
    }
    if !has_socket {
        return if has_marker {
            Err(START_FAILED)
        } else {
            Ok(())
        };
    }
    inactive_socket(&path, uid).await?;
    if has_marker {
        private_directory(&active, uid).ok_or(START_FAILED)?;
        let marker = File::open(&active).map_err(|_| START_FAILED)?;
        // Never acquire a trial's exclusive lock during recovery.
        marker.try_lock_shared().map_err(|_| START_FAILED)?;
        fs::remove_dir(&active).map_err(|_| START_FAILED)?;
    }
    fs::remove_file(path).map_err(|_| START_FAILED)
}

async fn inactive_socket(path: &Path, uid: u32) -> Result<(), &'static str> {
    // A killed bind can leave the socket at its initial mode before chmod.
    // Only recover an inactive socket in the locked private directory.
    let info = fs::symlink_metadata(path).map_err(|_| START_FAILED)?;
    if !info.file_type().is_socket() || info.uid() != uid || info.nlink() != 1 {
        return Err(START_FAILED);
    }
    if !matches!(UnixStream::connect(path).await, Err(error) if error.kind() == ErrorKind::ConnectionRefused)
    {
        return Err(START_FAILED);
    }
    Ok(())
}

pub(in super::super) async fn serve(
    shared: PathBuf,
    control: PathBuf,
    uid: u32,
    stopping: impl Future<Output = ()>,
) -> Result<(), &'static str> {
    let _shared_lock = claim(&shared, uid)?;
    let _control_lock = claim(&control, uid)?;
    recover(&shared, EVENT, uid).await?;
    recover(&control, CONTROL, uid).await?;
    let roots = Arc::new(system_roots().ok_or("Could not load the system trust roots.")?);
    let (socket, _owned_path) =
        SocketPath::bind_named(&control, uid, CONTROL).ok_or(START_FAILED)?;
    let listener = UnixListener::from_std(socket).map_err(|_| START_FAILED)?;
    let (outbound, _owned_delivery) =
        SocketPath::bind_named(&shared, uid, SOCKET).ok_or(START_FAILED)?;
    let outbound = UnixListener::from_std(outbound).map_err(|_| START_FAILED)?;
    let mut deliveries = JoinSet::new();
    let mut active = JoinSet::new();
    tokio::pin!(stopping);
    loop {
        let mut stream = tokio::select! {
            biased;
            _ = &mut stopping => break,
            Some(_) = active.join_next() => continue,
            Some(_) = deliveries.join_next() => continue,
            accepted = outbound.accept(), if deliveries.len() < 8 => {
                let peer = accepted.map_err(|_| UNAVAILABLE)?.0;
                if peer.peer_cred().is_ok_and(|cred| cred.uid() == uid) {
                    deliveries.spawn(delivery::handle(peer, Arc::clone(&roots)));
                }
                continue;
            }
            accepted = listener.accept() => accepted.map_err(|_| UNAVAILABLE)?.0,
        };
        if !stream.peer_cred().is_ok_and(|cred| cred.uid() == uid) {
            continue;
        }
        // Never queue an operator behind another trial. Health checks
        // remain independent while the trial waits for the subscription.
        let request = timeout(Duration::from_millis(500), stream.read_u8()).await;
        match request {
            Ok(Ok(b'?')) => {
                let _ = stream.write_all(b"+").await;
            }
            Ok(Ok(b'T')) if active.is_empty() => {
                let dir = shared.clone();
                let trust = Arc::clone(&roots);
                active.spawn(async move {
                    let _ = timeout(LIMIT, conduct(&dir, uid, trust, stream)).await;
                });
            }
            Ok(Ok(b'T')) => {
                let _ = stream.write_all(b"busy\n").await;
            }
            _ => {}
        }
    }
    deliveries.shutdown().await;
    active.shutdown().await;
    Ok(())
}

async fn request(control: &Path, uid: u32, command: u8) -> Result<UnixStream, &'static str> {
    private_directory(control, uid).ok_or(UNAVAILABLE)?;
    let path = control.join(CONTROL);
    if !private_socket(&path, uid) {
        return Err(UNAVAILABLE);
    }
    let mut stream = UnixStream::connect(path).await.map_err(|_| UNAVAILABLE)?;
    if stream.peer_cred().map_err(|_| UNAVAILABLE)?.uid() != uid {
        return Err(UNAVAILABLE);
    }
    stream.write_u8(command).await.map_err(|_| UNAVAILABLE)?;
    Ok(stream)
}

pub(in super::super) async fn check_health(control: &Path, uid: u32) -> Result<(), &'static str> {
    timeout(Duration::from_secs(2), async {
        let mut stream = request(control, uid, b'?').await?;
        if matches!(stream.read_u8().await, Ok(b'+')) {
            Ok(())
        } else {
            Err(UNAVAILABLE)
        }
    })
    .await
    .map_err(|_| UNAVAILABLE)?
}

pub(in super::super) async fn start_trial(control: &Path, uid: u32) -> Result<(), &'static str> {
    control::require_terminal()?;
    let stream = request(control, uid, b'T').await?;
    control::interact(stream).await
}
