// SPDX-License-Identifier: AGPL-3.0-only

//! Use the two fixed loopback endpoints for reader access to the operator's
//! Mailcow relay. Approved submission uses a separate authenticated socket.
//! TLS remains end to end on each route.

use std::{
    env,
    ffi::OsString,
    fs, io,
    net::Ipv4Addr,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

use ponsonby_mcp::socket_proxy::{MailcowLink, serve};
use serde::Deserialize;
use tokio::{net::TcpListener, task::JoinSet};

use super::approved_sending::rehearsal_settings;

const IMAPS: u16 = 1993;
const HTTPS: u16 = 1443;

struct SubmissionDestination {
    host: String,
    port: String,
}

pub(super) struct RelayLaunch {
    directory: PathBuf,
    submission: Option<SubmissionDestination>,
}

impl RelayLaunch {
    pub(super) fn read(mut args: impl Iterator<Item = OsString>) -> Option<Self> {
        let directory = PathBuf::from(args.next()?);
        if !directory.is_absolute() {
            return None;
        }
        let submission = match args.next() {
            None => None,
            Some(flag) if flag == "--submission" => {
                let host = args.next()?.into_string().ok()?;
                let port = args.next()?.into_string().ok()?;
                if args.next().is_some() || rehearsal_settings().iter().any(Option::is_some) {
                    return None;
                }
                Some(SubmissionDestination { host, port })
            }
            Some(_) => return None,
        };
        Some(Self {
            directory,
            submission,
        })
    }

    fn targets(&self, uid: u32) -> Option<MailcowLink> {
        let relay = MailcowLink::new(
            &env::var("PONSONBY_MAILCOW_IMAPS_HOST").ok()?,
            &env::var("PONSONBY_MAILCOW_IMAPS_PORT").ok()?,
            &env::var("PONSONBY_MAILCOW_HTTPS_HOST").ok()?,
            &env::var("PONSONBY_MAILCOW_HTTPS_PORT").ok()?,
        )?;
        match &self.submission {
            Some(route) => {
                relay.with_installed_submission(&self.directory, uid, &route.host, &route.port)
            }
            None => Some(relay),
        }
    }

    pub(super) async fn serve(
        self,
        uid: u32,
        shutdown: impl Future<Output = ()>,
    ) -> Result<(), &'static str> {
        self.targets(uid)
            .ok_or("Mailcow link settings were refused.")?
            .serve(&self.directory, uid, shutdown)
            .await
            .map_err(|_| "The private Mailcow link failed.")
    }
}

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
