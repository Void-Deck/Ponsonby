// SPDX-License-Identifier: AGPL-3.0-only

//! Check a submission route without SMTP commands or mailbox state.

use std::{net::Ipv4Addr, time::Duration};

use rustls::{
    RootCertStore,
    pki_types::{DnsName, ServerName},
};
use tokio::{
    io::{AsyncWriteExt, BufReader},
    net::{TcpStream, lookup_host},
    time::{Instant, timeout_at},
};

use super::{SmtpConnection, SmtpStream, SubmissionSocket, submission_tls};

const PORT: u16 = 465;
const BUDGET: Duration = Duration::from_secs(10);

/// The stage established by the available submission route observations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmissionFailure {
    Dns,
    Tcp,
    Tls,
    Greeting,
    Unknown,
}

enum Destination {
    Dns(DnsName<'static>),
    PrivateIpv4(Ipv4Addr),
}

impl Destination {
    fn parse(host: &str) -> Option<Self> {
        if let Ok(address) = host.parse::<Ipv4Addr>() {
            return (address.is_private() && address.to_string() == host)
                .then_some(Self::PrivateIpv4(address));
        }
        // Some resolvers interpret legacy hexadecimal IPv4 forms as numeric.
        let looks_numeric = host.split('.').all(|label| match label.strip_prefix("0x") {
            Some(hex) => !hex.is_empty() && hex.bytes().all(|byte| byte.is_ascii_hexdigit()),
            None => label.bytes().all(|byte| byte.is_ascii_digit()),
        });
        if looks_numeric {
            return None;
        }
        dns_name(host).map(Self::Dns)
    }

    async fn connect(self, deadline: Instant) -> Result<TcpStream, SubmissionFailure> {
        use SubmissionFailure::{Dns, Tcp};

        let stream = match self {
            Self::Dns(host) => {
                let answers = timeout_at(deadline, lookup_host((host.as_ref(), PORT)))
                    .await
                    .map_err(|_| Dns)?
                    .map_err(|_| Dns)?;
                let addresses: Vec<_> = answers.collect();
                if addresses.is_empty() {
                    return Err(Dns);
                }
                timeout_at(deadline, TcpStream::connect(addresses.as_slice())).await
            }
            Self::PrivateIpv4(address) => {
                timeout_at(deadline, TcpStream::connect((address, PORT))).await
            }
        };
        stream.map_err(|_| Tcp)?.map_err(|_| Tcp)
    }
}

fn dns_name(name: &str) -> Option<DnsName<'static>> {
    let last = name.rsplit_once('.').map_or(name, |(_, last)| last);
    let is_numeric = last.bytes().all(|byte| byte.is_ascii_digit());
    let has_valid_labels = name.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    });
    if name.len() > 253 || is_numeric || !has_valid_labels {
        return None;
    }
    DnsName::try_from(name.to_owned()).ok()
}

enum Route {
    Setup(Destination),
    Installed,
}

pub(crate) struct SubmissionProbe {
    route: Route,
    server_name: DnsName<'static>,
}

impl SubmissionProbe {
    pub(crate) fn setup(destination: &str, server_name: &str) -> Option<Self> {
        Some(Self {
            route: Route::Setup(Destination::parse(destination)?),
            server_name: dns_name(server_name)?,
        })
    }

    pub(crate) fn installed(server_name: &str) -> Option<Self> {
        Some(Self {
            route: Route::Installed,
            server_name: dns_name(server_name)?,
        })
    }

    pub(crate) async fn check(self, roots: &RootCertStore) -> Result<(), SubmissionFailure> {
        use SubmissionFailure::{Greeting, Tls, Unknown};

        let connector = submission_tls(roots).ok_or(Unknown)?;
        let deadline = Instant::now() + BUDGET;
        let (stream, incomplete_tls): (Box<dyn SmtpStream>, _) = match self.route {
            Route::Setup(destination) => (Box::new(destination.connect(deadline).await?), Tls),
            Route::Installed => {
                let relay = SubmissionSocket::installed().ok_or(Unknown)?;
                let stream = timeout_at(deadline, relay.connect())
                    .await
                    .map_err(|_| Unknown)?
                    .ok_or(Unknown)?;
                (Box::new(stream), Unknown)
            }
        };

        let handshake = connector.connect(ServerName::DnsName(self.server_name), stream);
        let tls = timeout_at(deadline, handshake)
            .await
            .map_err(|_| incomplete_tls)?
            .map_err(|error| {
                // The relay can close before making an upstream connection.
                // Only a rustls protocol error attributes that closure to TLS.
                if error
                    .get_ref()
                    .is_some_and(|source| source.is::<rustls::Error>())
                {
                    Tls
                } else {
                    incomplete_tls
                }
            })?;
        let mut connection = SmtpConnection(BufReader::new(tls));
        let reply = timeout_at(deadline, connection.reply())
            .await
            .map_err(|_| Greeting)?;
        if !reply.is_some_and(|reply| reply.code == 220) {
            return Err(Greeting);
        }
        // Send only TLS close_notify. Keep the original connection budget.
        let _ = timeout_at(deadline, connection.0.shutdown())
            .await
            .map_err(|_| Unknown)?;
        Ok(())
    }
}
