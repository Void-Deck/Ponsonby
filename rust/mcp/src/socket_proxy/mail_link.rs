// SPDX-License-Identifier: AGPL-3.0-only

//! The network side of the two fixed Mailcow forwards. Only the reader
//! handles TLS, credentials and protocol data.

use std::{future::Future, io, net::IpAddr, path::Path, sync::Arc};

use tokio::{
    io::copy_bidirectional,
    net::{TcpStream, UnixStream},
    task::JoinSet,
    time::timeout,
};

use super::{IDLE, MAX_CONNECTIONS, Peer, retry_accept};
use crate::private_socket::Socket;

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

/// The launch environment determines both destinations before any listener
/// starts. A client cannot select a different upstream within a stream.
pub struct MailcowLink {
    imaps: Destination,
    https: Destination,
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
        })
    }

    pub async fn serve(
        self,
        directory: &Path,
        uid: u32,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        let (imaps, https) = Socket::mail_link(directory, uid)
            .await
            .ok_or_else(|| io::Error::other("Mailcow socket directory is unavailable"))?;
        tokio::select! {
            biased;
            _ = shutdown => Ok(()),
            result = forward(imaps, self.imaps) => result,
            result = forward(https, self.https) => result,
        }
    }
}

async fn forward(listener: Socket, destination: Destination) -> io::Result<()> {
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
                    if clients.len() < MAX_CONNECTIONS {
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
