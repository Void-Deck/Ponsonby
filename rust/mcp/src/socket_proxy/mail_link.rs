// SPDX-License-Identifier: AGPL-3.0-only

//! The network side of the fixed Mailcow forwards. Only the reader
//! handles TLS, credentials and protocol data.

use std::{future::Future, io, net::IpAddr, path::Path, sync::Arc};

use tokio::{
    io::copy_bidirectional,
    net::{TcpStream, UnixStream},
    task::JoinSet,
    time::timeout,
};

use super::{IDLE, MAX_CONNECTIONS, Peer, retry_accept};
use crate::private_socket::{Socket, mail_link_peers};

struct Destination {
    host: String,
    port: u16,
}

impl Destination {
    fn new(host: &str, port: &str) -> Option<Self> {
        let dns = host.len() <= 253
            && host.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-')
            });
        if !(dns || host.parse::<IpAddr>().is_ok())
            || port.len() > 5
            || !port.bytes().all(|c| c.is_ascii_digit())
        {
            return None;
        }
        let port = port.parse::<u16>().ok()?;
        (port != 0).then(|| Self {
            host: host.to_owned(),
            port,
        })
    }

    async fn connect(&self, client: UnixStream) {
        let target = TcpStream::connect((self.host.as_str(), self.port));
        let Ok(Ok(stream)) = timeout(IDLE, target).await else {
            return;
        };
        let _ = copy_bidirectional(&mut Peer::new(client), &mut Peer::new(stream)).await;
    }
}

struct Submission {
    destination: Destination,
    reader_uid: u32,
}

/// The launch configuration fixes every destination before any listener
/// starts. A client cannot select a different upstream within a stream.
pub struct MailcowLink {
    imaps: Destination,
    https: Destination,
    submission: Option<Submission>,
}

impl MailcowLink {
    pub fn new(
        imaps_host: &str,
        imaps_port: &str,
        https_host: &str,
        https_port: &str,
    ) -> Option<Self> {
        Some(Self {
            imaps: Destination::new(imaps_host, imaps_port)?,
            https: Destination::new(https_host, https_port)?,
            submission: None,
        })
    }

    /// Add one private implicit-TLS forward. Only this reader UID can connect.
    /// The operator fixes the upstream independently of the IMAP destination.
    pub fn with_submission(mut self, host: &str, port: &str, reader_uid: u32) -> Option<Self> {
        if reader_uid == 0 {
            return None;
        }
        self.submission = Some(Submission {
            destination: Destination::new(host, port)?,
            reader_uid,
        });
        Some(self)
    }

    /// Admit the packaged relay and reader identities, or a private same-UID
    /// directory. The serving socket verifies the connecting UID each time.
    pub fn with_installed_submission(
        self,
        directory: &Path,
        relay_uid: u32,
        host: &str,
        port: &str,
    ) -> Option<Self> {
        let (expected_relay, reader_uid) = mail_link_peers(directory)?;
        (expected_relay == relay_uid).then_some(())?;
        self.with_submission(host, port, reader_uid)
    }

    /// Resolve the relay identity permitted by the installed directory layout.
    pub fn submission_relay_uid(directory: &Path, reader_uid: u32) -> Option<u32> {
        let (relay_uid, expected_reader) = mail_link_peers(directory)?;
        (expected_reader == reader_uid).then_some(relay_uid)
    }

    pub async fn serve(
        self,
        directory: &Path,
        uid: u32,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        let listeners = Socket::mail_link(directory, uid, self.submission.is_some())
            .await
            .ok_or_else(|| io::Error::other("Mailcow socket directory is unavailable"))?;
        let submission = async {
            match (listeners.submission, self.submission) {
                (Some(socket), Some(route)) => {
                    forward(socket, route.destination, Some(route.reader_uid)).await
                }
                (None, None) => std::future::pending().await,
                (Some(_), None) | (None, Some(_)) => {
                    Err(io::Error::other("Mailcow submission socket is unavailable"))
                }
            }
        };
        tokio::select! {
            biased;
            _ = shutdown => Ok(()),
            result = forward(listeners.imaps, self.imaps, None) => result,
            result = forward(listeners.https, self.https, None) => result,
            result = submission => result,
        }
    }
}

async fn forward(
    listener: Socket,
    destination: Destination,
    reader_uid: Option<u32>,
) -> io::Result<()> {
    let destination = Arc::new(destination);
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            Some(outcome) = clients.join_next() => {
                if outcome.is_err() {
                    return Err(io::Error::other("Mailcow forward failed"));
                }
            }
            accepted = listener.accept() => match accepted {
                Ok(client) => {
                    let admitted = reader_uid.is_none_or(|uid| {
                        client.peer_cred().is_ok_and(|credentials| credentials.uid() == uid)
                    });
                    if admitted && clients.len() < MAX_CONNECTIONS {
                        let target = Arc::clone(&destination);
                        clients.spawn(async move { target.connect(client).await });
                    }
                }
                Err(error) if retry_accept(&error) => tokio::task::yield_now().await,
                Err(error) => return Err(error),
            }
        }
    }
}
