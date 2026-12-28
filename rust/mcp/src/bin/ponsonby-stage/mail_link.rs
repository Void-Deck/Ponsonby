// SPDX-License-Identifier: AGPL-3.0-only

//! Use the same two loopback endpoints as the installed reader. The
//! operator's relay owns both upstream sockets. TLS remains end to end.

use std::{
    fs, io,
    net::Ipv4Addr,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

use ponsonby_mcp::socket_proxy::serve;
use serde::Deserialize;
use tokio::{net::TcpListener, task::JoinSet};

const IMAPS: u16 = 1993;
const HTTPS: u16 = 1443;

#[derive(Deserialize)]
struct ProviderPorts {
    imap: PortSettings,
    calendar: Option<PortSettings>,
    browser: Option<PortSettings>,
    outbox: Option<Outbox>,
}

#[derive(Deserialize)]
struct PortSettings {
    port: u16,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Outbox {
    imap_host: String,
    imap_port: u16,
}

pub(super) struct MailLink {
    imaps: TcpListener,
    https: TcpListener,
    directory: PathBuf,
}

impl MailLink {
    pub(super) async fn open(
        directory: &Path,
        input: &[u8],
        mcp: &Path,
        sign_in: &Path,
    ) -> Option<Self> {
        let ports: ProviderPorts = serde_json::from_slice(input).ok()?;
        if ports.imap.port != IMAPS
            || [ports.calendar, ports.browser]
                .into_iter()
                .flatten()
                .any(|settings| settings.port != HTTPS)
            || ports
                .outbox
                .is_some_and(|outbox| outbox.imap_host != "127.0.0.1" || outbox.imap_port != IMAPS)
        {
            return None;
        }
        Self::fixed(directory, mcp, sign_in).await
    }

    pub(super) fn verify_directory(directory: &Path) -> Option<fs::Metadata> {
        let info = fs::symlink_metadata(directory).ok()?;
        if !info.is_dir()
            || info.permissions().mode() & 0o027 != 0
            || directory.canonicalize().ok()?.as_os_str() != directory.as_os_str()
            || directory.join("imaps.sock").as_os_str().len() > 100
        {
            return None;
        }
        Some(info)
    }

    pub(super) async fn installed(
        root: &Path,
        directory: &Path,
        mcp: &Path,
        issuer: &Path,
    ) -> Option<Self> {
        // Check the actual nodes without connecting, authenticating, or
        // sending probe traffic. A successful operation still needs TLS.
        Self::verify_directory(directory)?;
        for name in ["imaps.sock", "https.sock"] {
            let socket = fs::symlink_metadata(directory.join(name)).ok()?;
            if !socket.file_type().is_socket() || socket.nlink() != 1 {
                return None;
            }
        }
        for socket_dir in [directory, mcp.parent()?, issuer.parent()?] {
            let path = socket_dir.canonicalize().ok()?;
            if path.starts_with(root) || root.starts_with(&path) {
                return None;
            }
            for name in [
                "config",
                "reader",
                "key",
                "grants",
                "anchor",
                "sessions",
                "task-state",
                "task-anchor",
            ] {
                let state = root.join(name);
                // The reader already authenticated its configured key.
                // An external installation can omit the managed key directory.
                let absent = match name {
                    "key" => fs::symlink_metadata(&state)
                        .is_err_and(|error| error.kind() == io::ErrorKind::NotFound),
                    "task-state" | "task-anchor" => !state.try_exists().ok()?,
                    _ => false,
                };
                if absent {
                    continue;
                }
                if contains(&state, &path)? || contains(&path, &state)? {
                    return None;
                }
            }
        }
        Self::fixed(directory, mcp, issuer).await
    }

    async fn fixed(directory: &Path, mcp: &Path, sign_in: &Path) -> Option<Self> {
        let info = Self::verify_directory(directory)?;
        for listener in [mcp, sign_in] {
            let parent = listener.parent()?;
            let other = fs::metadata(parent).ok()?;
            if directory.starts_with(parent)
                || parent.starts_with(directory)
                || (info.dev(), info.ino()) == (other.dev(), other.ino())
            {
                return None;
            }
        }
        Some(Self {
            imaps: TcpListener::bind((Ipv4Addr::LOCALHOST, IMAPS)).await.ok()?,
            https: TcpListener::bind((Ipv4Addr::LOCALHOST, HTTPS)).await.ok()?,
            directory: directory.to_owned(),
        })
    }

    pub(super) fn start(self, forwards: &mut JoinSet<io::Result<()>>) {
        for (listener, name) in [(self.imaps, "imaps.sock"), (self.https, "https.sock")] {
            let target = self.directory.join(name);
            forwards.spawn(async move { serve(listener, &target, std::future::pending()).await });
        }
    }
}

// Compare the directory itself and all ancestors, including bind aliases.
fn contains(parent: &Path, child: &Path) -> Option<bool> {
    let outer = fs::metadata(parent).ok()?;
    for path in child.ancestors() {
        let inner = fs::metadata(path).ok()?;
        if (inner.dev(), inner.ino()) == (outer.dev(), outer.ino()) {
            return Some(true);
        }
    }
    Some(false)
}
