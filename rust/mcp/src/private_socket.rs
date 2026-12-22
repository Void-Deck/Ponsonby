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

enum Entry {
    Vacant,
    Abandoned(Identity),
}

fn socket_id(entry: &Metadata, uid: u32) -> Option<Identity> {
    (entry.file_type().is_socket() && entry.uid() == uid && entry.nlink() == 1)
        .then(|| Identity::from(entry))
}

pub(super) struct Mount {
    directory: File,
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
            directory,
            identity,
            path: path.to_owned(),
            uid,
        })
    }

    fn current(&self) -> Option<()> {
        let info = fs::symlink_metadata(self.path.parent()?).ok()?;
        (info.is_dir()
            && info.uid() == self.uid
            && info.mode() & 0o027 == 0
            && Identity::from(&info) == self.identity
            && Identity::from(&self.directory.metadata().ok()?) == self.identity)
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

    /// Both upstreams live in the same directory and share its exclusive lock.
    pub(super) async fn mail_link(directory: &Path, uid: u32) -> Option<(Self, Self)> {
        if uid == 0 || directory.canonicalize().ok()?.as_os_str() != directory.as_os_str() {
            return None;
        }
        let imaps = Mount::lock(&directory.join("imaps.sock"), "imaps.sock", uid)?;
        let info = imaps.directory.metadata().ok()?;
        match info.mode() & 0o7777 {
            0o700 => (),
            0o2750 if info.gid() == 62070 && uid == 62073 => (),
            _ => return None,
        }
        let https = Mount {
            directory: imaps.directory.try_clone().ok()?,
            identity: Identity::from(&info),
            path: directory.join("https.sock"),
            uid,
        };
        let imaps_entry = imaps.inspect().await?;
        let https_entry = https.inspect().await?;
        Some((imaps.bind(imaps_entry)?, https.bind(https_entry)?))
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
