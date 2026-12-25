// SPDX-License-Identifier: AGPL-3.0-only

//! The CLI reaches the service only through its private tmpfs. The shared
//! directory holds the reader socket solely during an operator-initiated trial.

use std::{
    fs::{self, File},
    io::ErrorKind,
    os::unix::fs::{FileTypeExt, MetadataExt},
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

use super::{SocketPath, conduct, control, private_directory, system_roots};

const CONTROL: &str = "control.sock";
const START_FAILED: &str = "Event delivery could not start. Check the private socket directories.";
const UNAVAILABLE: &str = "Event delivery is unavailable.";
const LIMIT: Duration = Duration::from_secs(1200);

fn private_socket(path: &Path, uid: u32) -> bool {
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

async fn recover(dir: &Path, name: &str, uid: u32) -> Result<(), &'static str> {
    let mut entries = fs::read_dir(dir).map_err(|_| START_FAILED)?;
    let Some(first) = entries.next() else {
        return Ok(());
    };
    let path = first.map_err(|_| START_FAILED)?.path();
    if path != dir.join(name) || entries.next().is_some() || !private_socket(&path, uid) {
        return Err(START_FAILED);
    }
    if !matches!(UnixStream::connect(&path).await, Err(error) if error.kind() == ErrorKind::ConnectionRefused)
    {
        return Err(START_FAILED);
    }
    fs::remove_file(path).map_err(|_| START_FAILED)
}

pub(in super::super) async fn serve(
    shared: PathBuf,
    control: PathBuf,
    uid: u32,
    stopping: impl Future<Output = ()>,
) -> Result<(), &'static str> {
    let _shared_lock = claim(&shared, uid)?;
    let _control_lock = claim(&control, uid)?;
    recover(&shared, "event.sock", uid).await?;
    recover(&control, CONTROL, uid).await?;
    let roots = Arc::new(system_roots().ok_or("Could not load the system trust roots.")?);
    let (socket, _owned_path) =
        SocketPath::bind_named(&control, uid, CONTROL).ok_or(START_FAILED)?;
    let listener = UnixListener::from_std(socket).map_err(|_| START_FAILED)?;
    let mut active = JoinSet::new();
    tokio::pin!(stopping);
    loop {
        let mut stream = tokio::select! {
            biased;
            _ = &mut stopping => break,
            Some(_) = active.join_next() => continue,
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
