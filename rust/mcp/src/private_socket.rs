// SPDX-License-Identifier: AGPL-3.0-only

//! The deployment supplies stable private mounts. Only the listener may
//! change entries. Its client group gets traversal and socket access.

use std::{
    fs::{self, File, Metadata, Permissions},
    io::{self, ErrorKind},
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use tokio::{
    net::{UnixListener, UnixStream},
    time::timeout,
};

use crate::private_storage::Identity;

const SUBMISSION_SOCKET: &str = "submission.sock";
const INSTALLED_RELAY_UID: u32 = 62073;
const INSTALLED_READER_UID: u32 = 62070;

enum Entry {
    Vacant,
    Abandoned(Identity),
}

fn socket_id(entry: &Metadata, uid: u32) -> Option<Identity> {
    (entry.file_type().is_socket() && entry.uid() == uid && entry.nlink() == 1)
        .then(|| Identity::from(entry))
}

fn mail_link_directory(info: &Metadata, uid: u32) -> bool {
    submission_peers(info).is_some_and(|(relay_uid, _)| relay_uid == uid)
}

fn submission_peers(info: &Metadata) -> Option<(u32, u32)> {
    let uid = info.uid();
    if uid == 0 || !info.is_dir() {
        return None;
    }
    match info.mode() & 0o7777 {
        0o700 => Some((uid, uid)),
        0o2750 if uid == INSTALLED_RELAY_UID && info.gid() == INSTALLED_READER_UID => {
            Some((INSTALLED_RELAY_UID, INSTALLED_READER_UID))
        }
        _ => None,
    }
}

pub(crate) fn mail_link_peers(directory: &Path) -> Option<(u32, u32)> {
    if directory.canonicalize().ok()?.as_os_str() != directory.as_os_str() {
        return None;
    }
    submission_peers(&fs::symlink_metadata(directory).ok()?)
}

/// Sibling sockets hold one reservation. Release it only after the last
/// socket and request lease have finished, even during a concurrent spawn.
struct SocketDirectory {
    file: File,
}

impl Drop for SocketDirectory {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

pub(super) struct Mount {
    directory: Arc<SocketDirectory>,
    identity: Identity,
    path: PathBuf,
    uid: u32,
}

impl Mount {
    fn lock(path: &Path, name: &str, uid: u32) -> Option<Self> {
        let parent = path.parent()?;
        if !path.is_absolute()
            || path.as_os_str().len() > 100
            || parent.canonicalize().ok()?.join(name).as_os_str() != path.as_os_str()
        {
            return None;
        }
        let directory = File::options()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(parent)
            .ok()?;
        let info = directory.metadata().ok()?;
        if info.uid() != uid || info.mode() & 0o027 != 0 {
            return None;
        }
        directory.try_lock().ok()?;
        let identity = Identity::from(&info);
        Some(Self {
            directory: Arc::new(SocketDirectory { file: directory }),
            identity,
            path: path.to_owned(),
            uid,
        })
    }

    fn sibling(&self, name: &str) -> Option<Self> {
        let path = self.path.with_file_name(name);
        (path.as_os_str().len() <= 100).then_some(())?;
        Some(Self {
            directory: Arc::clone(&self.directory),
            identity: self.identity,
            path,
            uid: self.uid,
        })
    }

    fn current(&self) -> Option<()> {
        let info = fs::symlink_metadata(self.path.parent()?).ok()?;
        (info.is_dir()
            && info.uid() == self.uid
            && info.mode() & 0o027 == 0
            && Identity::from(&info) == self.identity
            && Identity::from(&self.directory.file.metadata().ok()?) == self.identity)
            .then_some(())
    }

    fn matches(&self, expected: &Identity) -> bool {
        self.current().is_some()
            && fs::symlink_metadata(&self.path)
                .ok()
                .and_then(|info| socket_id(&info, self.uid))
                .as_ref()
                == Some(expected)
    }

    async fn inspect(&self) -> Option<Entry> {
        self.current()?;
        match fs::symlink_metadata(&self.path) {
            Err(error) if error.kind() == ErrorKind::NotFound => Some(Entry::Vacant),
            Err(_) => None,
            Ok(entry) => {
                let observed = socket_id(&entry, self.uid)?;
                let answer = timeout(Duration::from_secs(2), UnixStream::connect(&self.path))
                    .await
                    .ok()?;
                match answer {
                    Err(error) if error.kind() == ErrorKind::ConnectionRefused => {
                        Some(Entry::Abandoned(observed))
                    }
                    Ok(_) | Err(_) => None,
                }
            }
        }
    }

    fn bind(self, entry: Entry) -> Option<Socket> {
        self.current()?;
        if let Entry::Abandoned(expected) = entry {
            if !self.matches(&expected) {
                return None;
            }
            fs::remove_file(&self.path).ok()?;
        }
        let listener = UnixListener::bind(&self.path).ok()?;
        let identity = socket_id(&fs::symlink_metadata(&self.path).ok()?, self.uid)?;
        let socket = Socket {
            listener,
            mount: Arc::new(self),
            identity,
        };
        if !socket.mount.matches(&socket.identity) {
            return None;
        }
        fs::set_permissions(&socket.mount.path, Permissions::from_mode(0o660)).ok()?;
        Some(socket)
    }
}

pub(super) struct Socket {
    listener: UnixListener,
    mount: Arc<Mount>,
    identity: Identity,
}

impl Socket {
    pub(super) async fn pair(
        mcp: &Path,
        issuer: &Path,
        uid: u32,
        before_bind: impl FnOnce() -> Option<()>,
    ) -> Option<(Self, Self)> {
        // Each proxy sees its entire directory. Neither can contain the other.
        let mcp_root = mcp.parent()?;
        let issuer_root = issuer.parent()?;
        if mcp_root.starts_with(issuer_root) || issuer_root.starts_with(mcp_root) {
            return None;
        }
        let resource = Mount::lock(mcp, "mcp.sock", uid)?;
        let issuer = Mount::lock(issuer, "oauth.sock", uid)?;
        if resource.identity == issuer.identity {
            return None;
        }
        // Check both namespaces before removing either abandoned entry.
        let resource_entry = resource.inspect().await?;
        let issuer_entry = issuer.inspect().await?;
        // Both locks are held. Never yield between the final check and binding.
        before_bind()?;
        Some((resource.bind(resource_entry)?, issuer.bind(issuer_entry)?))
    }

    /// Inspect every configured socket under the same exclusive directory lock
    /// before removing any stale entry or binding any listener.
    pub(super) async fn mail_link(
        directory: &Path,
        uid: u32,
        submission: bool,
    ) -> Option<MailLinkSockets> {
        if uid == 0 || directory.canonicalize().ok()?.as_os_str() != directory.as_os_str() {
            return None;
        }
        let imaps = Mount::lock(&directory.join("imaps.sock"), "imaps.sock", uid)?;
        mail_link_directory(&imaps.directory.file.metadata().ok()?, uid).then_some(())?;
        let https = imaps.sibling("https.sock")?;
        let imaps_entry = imaps.inspect().await?;
        let https_entry = https.inspect().await?;
        let submission = if submission {
            let mount = imaps.sibling(SUBMISSION_SOCKET)?;
            let entry = mount.inspect().await?;
            Some((mount, entry))
        } else {
            None
        };
        Some(MailLinkSockets {
            imaps: imaps.bind(imaps_entry)?,
            https: https.bind(https_entry)?,
            submission: match submission {
                Some((mount, entry)) => Some(mount.bind(entry)?),
                None => None,
            },
        })
    }

    pub(super) fn lease(&self) -> Arc<Mount> {
        self.mount.clone()
    }

    pub(super) async fn accept(&self) -> io::Result<UnixStream> {
        self.listener.accept().await.map(|(stream, _)| stream)
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        if self.mount.matches(&self.identity) {
            let _ = fs::remove_file(&self.mount.path);
        }
    }
}

pub(super) struct MailLinkSockets {
    pub(super) imaps: Socket,
    pub(super) https: Socket,
    pub(super) submission: Option<Socket>,
}

/// One observed socket entry. Including change time guards against inode reuse
/// between operations after replacement or removal.
#[derive(PartialEq, Eq)]
struct SocketIdentity {
    node: Identity,
    changed_at: (i64, i64),
}

impl SocketIdentity {
    fn read(path: &Path, uid: u32) -> Option<Self> {
        let info = fs::symlink_metadata(path).ok()?;
        (info.mode() & 0o7777 == 0o660).then_some(())?;
        Some(Self {
            node: socket_id(&info, uid)?,
            changed_at: (info.ctime(), info.ctime_nsec()),
        })
    }
}

/// The exact local submission route admitted by trusted reader configuration.
pub(crate) struct SubmissionSocket {
    path: PathBuf,
    directory_id: Identity,
    socket_id: SocketIdentity,
    relay_uid: u32,
}

impl SubmissionSocket {
    pub(crate) fn installed() -> Option<Self> {
        Self::new(Path::new("/run/ponsonby-mail-link"), INSTALLED_RELAY_UID)
    }

    pub(crate) fn new(directory: &Path, relay_uid: u32) -> Option<Self> {
        let directory_id = Self::directory_id(directory, relay_uid)?;
        let path = directory.join(SUBMISSION_SOCKET);
        (path.as_os_str().len() <= 100).then_some(())?;
        let socket_id = SocketIdentity::read(&path, relay_uid)?;
        Some(Self {
            path,
            directory_id,
            socket_id,
            relay_uid,
        })
    }

    fn directory_id(directory: &Path, relay_uid: u32) -> Option<Identity> {
        if directory.canonicalize().ok()?.as_os_str() != directory.as_os_str() {
            return None;
        }
        let info = fs::symlink_metadata(directory).ok()?;
        mail_link_directory(&info, relay_uid).then(|| Identity::from(&info))
    }

    fn verify(&self) -> Option<()> {
        let directory_id = Self::directory_id(self.path.parent()?, self.relay_uid)?;
        let socket_id = SocketIdentity::read(&self.path, self.relay_uid)?;
        (directory_id == self.directory_id && socket_id == self.socket_id).then_some(())
    }

    pub(crate) async fn connect(&self) -> Option<UnixStream> {
        self.verify()?;
        let stream = UnixStream::connect(&self.path).await.ok()?;
        (stream.peer_cred().ok()?.uid() == self.relay_uid).then_some(())?;
        self.verify()?;
        Some(stream)
    }
}
