// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    sync::oneshot,
    time::timeout_at,
};

use super::{Claim, Deadline, Owner, Principal, Target, VerifiedAccess};

pub(super) struct Broker {
    dir: PathBuf,
    uid: u32,
}

impl Broker {
    pub(super) fn configured(uid: u32) -> Option<Self> {
        let dir = std::env::var_os("PONSONBY_EVENT_TRIAL_DIR")?.into();
        Some(Self { dir, uid })
    }

    fn locked_directory(&self, dir: &std::path::Path) -> bool {
        let Ok(info) = fs::symlink_metadata(dir) else {
            return false;
        };
        if !info.is_dir() || info.uid() != self.uid || info.mode() & 0o7777 != 0o700 {
            return false;
        }
        // A shared probe detects a live exclusive owner without creating
        // the appearance of one for a concurrent reader.
        fs::File::open(dir).is_ok_and(|directory| {
            matches!(
                directory.try_lock_shared(),
                Err(fs::TryLockError::WouldBlock)
            )
        })
    }

    pub(super) fn sender(&self) -> Option<PathBuf> {
        self.socket(crate::http::trial_callback::notification::SOCKET)
    }

    pub(super) fn uid(&self) -> u32 {
        self.uid
    }

    fn path(&self) -> Option<PathBuf> {
        if !self.locked_directory(&self.dir.join("active")) {
            return None;
        }
        self.socket("event.sock")
    }

    fn socket(&self, name: &str) -> Option<PathBuf> {
        let dir = &self.dir;
        if !dir.is_absolute() || dir.canonicalize().ok()?.as_os_str() != dir.as_os_str() {
            return None;
        }
        // Startup recovery owns the outer lock but never the trial lock.
        if !self.locked_directory(dir) {
            return None;
        }
        let path = dir.join(name);
        let info = fs::symlink_metadata(&path).ok()?;
        (info.file_type().is_socket()
            && info.uid() == self.uid
            && info.nlink() == 1
            && info.mode() & 0o7777 == 0o600)
            .then_some(path)
    }

    pub(super) fn available(&self) -> bool {
        self.path().is_some()
    }

    pub(super) async fn verify(
        &self,
        target: &Target<'_>,
        secret: &str,
        id: &str,
        deadline: Deadline,
    ) -> Option<UnixStream> {
        let path = self.path()?;
        let end = deadline
            .instant
            .min(std::time::Instant::now() + Duration::from_secs(8));
        timeout_at(end.into(), async {
            let mut stream = UnixStream::connect(path).await.ok()?;
            if stream.peer_cred().ok()?.uid() != self.uid || self.path().is_none() {
                return None;
            }
            let mut request =
                json!({"trial":target.trial,"url":target.url,"secret":secret,"id":id}).to_string();
            request.push('\n');
            stream.write_all(request.as_bytes()).await.ok()?;
            // Consume the entire denial frame, too. Closing a Unix stream
            // with unread bytes can reset the sender's connection on Linux.
            let mut verification = [0; 9];
            for byte in &mut verification {
                *byte = stream.read_u8().await.ok()?;
                if *byte == b'\n' {
                    break;
                }
            }
            (verification == *b"verified\n").then_some(stream)
        })
        .await
        .ok()?
    }
}

pub(super) async fn wait(
    mut stream: UnixStream,
    claim: Claim,
    owner: Owner,
    deadline: Deadline,
    cancelled: oneshot::Receiver<()>,
) {
    let ready = async {
        stream.write_all(b"armed\n").await.ok()?;
        let mut request = [0; 5];
        stream.read_exact(&mut request).await.ok()?;
        stream.writable().await.ok()?;
        (request == *b"fire\n").then_some(())
    };
    tokio::select! {
        biased;
        _=cancelled => return,
        result=timeout_at(deadline.instant.into(),ready) => if !matches!(result,Ok(Some(()))) { return; }
    }
    // Do not hold a storage lock, an HTTP worker, or an open ledger
    // transaction while the operator waits for the chat to become idle.
    let _ = tokio::task::spawn_blocking(move || owner.release(claim, stream)).await;
}

impl Owner {
    fn release(self, claim: Claim, stream: UnixStream) -> Option<()> {
        let endpoint = claim.endpoint.upgrade()?;
        endpoint.sessions.verify_installation().ok()?;
        let mut inbox = endpoint.inbox();
        if self.principal == Principal::Account {
            inbox.scope.owner_id = &self.subject;
            inbox.scope.mailbox_id = &self.subject;
        }
        let access = VerifiedAccess {
            access_id: &self.access_id,
            starts: self.starts,
            expires: self.expires,
        };
        let drafts = endpoint.drafts();
        let session = inbox.bind_for(access, &endpoint.now, self.principal, drafts.as_ref())?;
        if session.event_identity() != (self.session.as_str(), self.revision.as_str()) {
            return None;
        }
        // Sending this one short decision is the publication boundary.
        // Serialize it against withdrawal and unsubscribe, without waiting
        // on the peer. A partial decision cannot authorize a webhook.
        session.with_current_access(|| {
            let mut slot = endpoint.trial.active.lock().ok()?;
            let s = slot.as_ref()?;
            if !Arc::ptr_eq(&s.id, &claim.id) || s.armed.is_none() || !s.deadline.current() {
                return None;
            }
            *slot = None;
            (stream.try_write(b"allow\n").ok()? == 6).then_some(())
        })?
    }
}
