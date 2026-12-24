// SPDX-License-Identifier: AGPL-3.0-only

//! The installed reader account can collect a bounded window of OAuth outcomes.

use std::{
    fs::{self, File, Permissions},
    io::{self, Write},
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

use serde::Serialize;
use tokio::{
    net::UnixDatagram,
    sync::mpsc,
    task::spawn_blocking,
    time::{sleep, timeout},
};

use crate::private_storage::{Identity, PrivateDirectory};

use super::{Event, Observation, SOCKET_NAME};

const OUTCOME_LIMIT: usize = 128;
const EVENT_BYTES_LIMIT: usize = 512;
const START_REFUSED: &str = "The private OAuth watch could not start.";
const RECEIVE_FAILED: &str = "The private OAuth watch could not receive outcomes.";
const OUTPUT_FAILED: &str = "The private OAuth watch could not write its output.";

fn is_canonical(path: &Path) -> bool {
    path.is_absolute()
        && path
            .canonicalize()
            .is_ok_and(|canonical| canonical.as_os_str() == path.as_os_str())
}

struct WatchDirectory {
    storage: PrivateDirectory,
    path: PathBuf,
    handle: File,
    identity: Identity,
}

impl WatchDirectory {
    fn lock(root: &Path, uid: u32) -> Option<Self> {
        if uid == 0 || !is_canonical(root) {
            return None;
        }
        let path = root.join("sessions");
        let storage = PrivateDirectory::open(&path, uid).ok()?;
        let handle = File::options()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&path)
            .ok()?;
        let identity = Identity::from(&handle.metadata().ok()?);
        let directory = Self {
            storage,
            path,
            handle,
            identity,
        };
        directory.current()?;
        directory.handle.try_lock().ok()?;
        Some(directory)
    }

    fn current(&self) -> Option<()> {
        self.storage.verify().ok()?;
        (is_canonical(&self.path)
            && Identity::from(&fs::symlink_metadata(&self.path).ok()?) == self.identity)
            .then_some(())
    }
}

fn socket_identity(path: &Path, uid: u32) -> Option<Identity> {
    let info = fs::symlink_metadata(path).ok()?;
    (info.file_type().is_socket() && info.uid() == uid && info.nlink() == 1)
        .then(|| Identity::from(&info))
}

struct WatchSocket {
    socket: UnixDatagram,
    directory: WatchDirectory,
    path: PathBuf,
    identity: Identity,
    uid: u32,
}

impl WatchSocket {
    fn bind(root: &Path, uid: u32) -> Option<Self> {
        let directory = WatchDirectory::lock(root, uid)?;
        let path = directory.path.join(SOCKET_NAME);
        directory.current()?;
        // bind refuses existing entries, including stale sockets from a forced exit.
        let socket = UnixDatagram::bind(&path).ok()?;
        let identity = socket_identity(&path, uid)?;
        let watch = Self {
            socket,
            directory,
            path,
            identity,
            uid,
        };
        watch.current()?;
        fs::set_permissions(&watch.path, Permissions::from_mode(0o600)).ok()?;
        watch.current()?;
        (fs::symlink_metadata(&watch.path).ok()?.mode() & 0o7777 == 0o600).then_some(watch)
    }

    fn current(&self) -> Option<()> {
        self.directory.current()?;
        (socket_identity(&self.path, self.uid)? == self.identity).then_some(())
    }
}

impl Drop for WatchSocket {
    fn drop(&mut self) {
        if self.current().is_some() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum WatchState {
    Ready,
    Stopped,
    Timeout,
    Limit,
}

#[derive(Serialize)]
#[serde(untagged)]
enum WatchLine {
    State { watch: WatchState },
    Outcome(Event),
}

fn write_lines(mut lines: mpsc::Receiver<WatchLine>) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    while let Some(line) = lines.blocking_recv() {
        serde_json::to_writer(&mut stdout, &line)?;
        stdout.write_all(b"\n")?;
        stdout.flush()?;
    }
    Ok(())
}

/// Observe typed outcomes for one reader installation, writing JSON lines to stdout.
///
/// The caller supplies its current nonroot service UID. The socket is removed
/// before the terminal line is sent, provided the installation path is still current.
pub async fn watch_oauth(
    root: &Path,
    uid: u32,
    duration: Duration,
    shutdown: impl Future<Output = ()>,
) -> Result<(), &'static str> {
    if !(Duration::from_secs(1)..=Duration::from_secs(1200)).contains(&duration) {
        return Err(START_REFUSED);
    }
    let watch = WatchSocket::bind(root, uid).ok_or(START_REFUSED)?;
    let timer = sleep(duration);
    tokio::pin!(timer, shutdown);

    // Stdout can block indefinitely on an unread pipe. Buffer at most the
    // two state lines and the whole bounded window so it cannot hold the socket open.
    let (lines, queued) = mpsc::channel(OUTCOME_LIMIT + 2);
    let mut output = spawn_blocking(move || write_lines(queued));
    let send = |line| lines.try_send(line).map_err(|_| OUTPUT_FAILED);
    send(WatchLine::State {
        watch: WatchState::Ready,
    })?;
    let mut bytes = [0; EVENT_BYTES_LIMIT + 1];
    let mut outcomes = 0;
    let ending = loop {
        let size = tokio::select! {
            biased;
            _ = &mut shutdown => break WatchState::Stopped,
            _ = &mut timer => break WatchState::Timeout,
            _ = &mut output => return Err(OUTPUT_FAILED),
            received = watch.socket.recv(&mut bytes) => received.map_err(|_| RECEIVE_FAILED)?,
        };
        // A full buffer may contain a valid prefix of a truncated datagram.
        if size == bytes.len() {
            continue;
        }
        if let Ok(fields) = serde_json::from_slice::<Observation>(&bytes[..size])
            && let Some(event) = fields.collected()
        {
            send(WatchLine::Outcome(event))?;
            outcomes += 1;
            if outcomes == OUTCOME_LIMIT {
                break WatchState::Limit;
            }
        }
    };
    drop(watch);
    send(WatchLine::State { watch: ending })?;
    drop(lines);
    match timeout(Duration::from_secs(1), output).await {
        Ok(Ok(Ok(()))) => Ok(()),
        _ => Err(OUTPUT_FAILED),
    }
}
