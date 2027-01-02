// SPDX-License-Identifier: AGPL-3.0-only

use std::{net::Ipv4Addr, sync::Arc, time::Duration};

use base64::prelude::*;
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{DnsName, ServerName},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::{TlsConnector, client::TlsStream};

use crate::private_socket::SubmissionSocket;

use super::{
    ApprovalError, ApprovalId, ApprovalLedger, FreshDraft, ReviewStamp, SavedDraft,
    SubmissionOutcome, message::valid_address,
};

const MAX_REPLY_LINE: u64 = 512;
const MAX_REPLY_LINES: usize = 32;

/// Authentication proves neither holder consent nor acceptance of a message.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum SmtpAccess {
    Authenticated,
    CredentialRejected,
    Unavailable,
}

/// An explicitly configured implicit TLS endpoint and trusted certificate roots.
pub struct SmtpEndpoint {
    name: DnsName<'static>,
    route: SmtpRoute,
    tls: TlsConnector,
    timeout: Duration,
}

enum SmtpRoute {
    Loopback(u16),
    MailcowLink(SubmissionSocket),
}

impl SmtpEndpoint {
    /// The operator fixes the local relay port. The enrolled Mailcow name
    /// verifies its upstream TLS peer and is never used for a network lookup.
    pub fn new(host: &str, port: u16, roots: &RootCertStore, timeout: Duration) -> Option<Self> {
        (port != 0).then_some(())?;
        Self::for_route(host, SmtpRoute::Loopback(port), roots, timeout)
    }

    /// Use the private Mailcow link without giving the reader a network interface.
    /// Verify the local relay before TLS, then verify the enrolled provider DNS
    /// name independently before authenticating with the mailbox credential.
    /// The socket must already exist. Construct a new endpoint after an
    /// authorized relay restart replaces the socket.
    pub fn via_mailcow_link(
        host: &str,
        directory: &std::path::Path,
        relay_uid: u32,
        roots: &RootCertStore,
        timeout: Duration,
    ) -> Option<Self> {
        let socket = SubmissionSocket::new(directory, relay_uid)?;
        Self::for_route(host, SmtpRoute::MailcowLink(socket), roots, timeout)
    }

    fn for_route(
        host: &str,
        route: SmtpRoute,
        roots: &RootCertStore,
        timeout: Duration,
    ) -> Option<Self> {
        if roots.is_empty() || timeout.is_zero() || timeout > Duration::from_secs(60) {
            return None;
        }
        let ServerName::DnsName(name) = ServerName::try_from(host.to_owned()).ok()? else {
            return None;
        };
        // Match the provider used by the Mailcow IMAP and HTTPS clients.
        #[expect(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .ok()?
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        Some(Self {
            name,
            route,
            tls: TlsConnector::from(Arc::new(config)),
            timeout,
        })
    }

    /// Check a holder-authorized credential without starting a mail transaction.
    /// A server outage must not prompt the holder to replace a working password.
    pub async fn check_access(&self, credential: &SmtpCredential<'_>) -> SmtpAccess {
        timeout(self.timeout, async {
            self.connect().await?.authenticate(credential).await
        })
        .await
        .ok()
        .flatten()
        .unwrap_or(SmtpAccess::Unavailable)
    }

    async fn connect(&self) -> Option<SmtpConnection> {
        let socket: Box<dyn SmtpStream> = match &self.route {
            SmtpRoute::Loopback(port) => Box::new(
                TcpStream::connect((Ipv4Addr::LOCALHOST, *port))
                    .await
                    .ok()?,
            ),
            SmtpRoute::MailcowLink(relay) => Box::new(relay.connect().await?),
        };
        let tls = self
            .tls
            .connect(ServerName::DnsName(self.name.clone()), socket)
            .await
            .ok()?;
        Some(SmtpConnection(BufReader::new(tls)))
    }
}

/// A credential explicitly authorized for SMTP by the reviewed mailbox's holder.
pub struct SmtpCredential<'a> {
    mailbox: &'a str,
    secret: &'a str,
}

impl<'a> SmtpCredential<'a> {
    pub fn new(mailbox: &'a str, secret: &'a str) -> Option<Self> {
        if !valid_address(mailbox)
            || !(1..=1024).contains(&secret.len())
            || secret.chars().any(char::is_control)
        {
            return None;
        }
        Some(Self { mailbox, secret })
    }

    fn plain_response(&self) -> String {
        // AUTH PLAIN uses an empty authorization identity and the mailbox as the login.
        let mut plain = Vec::with_capacity(2 + self.mailbox.len() + self.secret.len());
        plain.push(0);
        plain.extend_from_slice(self.mailbox.as_bytes());
        plain.push(0);
        plain.extend_from_slice(self.secret.as_bytes());
        let mut response = BASE64_STANDARD.encode(plain);
        response.push_str("\r\n");
        response
    }
}

impl ApprovalLedger {
    /// Submit only from the authenticated holder's explicit approval action.
    /// The bounded fresh check runs under the ledger lock. The caller must
    /// coordinate live edits and withdrawal at the effect boundary.
    pub async fn submit_approved<'a>(
        &mut self,
        id: &ApprovalId,
        holder_id: &str,
        review: &ReviewStamp,
        fresh: impl FnOnce() -> Option<FreshDraft<'a>>,
        endpoint: &SmtpEndpoint,
        credential: &SmtpCredential<'_>,
    ) -> Result<SubmissionOutcome, ApprovalError> {
        let (submission, saved) = self.claim_snapshot(id, holder_id, review, fresh)?;
        let mut phase = SubmissionPhase::Envelope;
        let outcome = timeout(
            endpoint.timeout,
            submit(endpoint, credential, saved, &mut phase),
        )
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| phase.without_final_reply());
        // Commit SMTP acceptance before opening IMAP. A crash or filing
        // failure must never turn an accepted send back into a retry.
        self.finish(submission, outcome)?;
        if outcome == SubmissionOutcome::Accepted
            && let Some(copy) = &saved.sent
        {
            let status = copy.file(message_data(saved, Destination::Sent));
            return Ok(SubmissionOutcome::AcceptedWithCopy(status));
        }
        Ok(outcome)
    }
}

enum SubmissionPhase {
    Envelope,
    SendingMessage,
}

impl SubmissionPhase {
    fn without_final_reply(self) -> SubmissionOutcome {
        match self {
            Self::Envelope => SubmissionOutcome::Rejected,
            Self::SendingMessage => SubmissionOutcome::Unknown,
        }
    }
}

async fn submit(
    endpoint: &SmtpEndpoint,
    credential: &SmtpCredential<'_>,
    saved: &SavedDraft<'_>,
    phase: &mut SubmissionPhase,
) -> Option<SubmissionOutcome> {
    if credential.mailbox != saved.sender() {
        return None;
    }
    let mut connection = endpoint.connect().await?;
    if connection.authenticate(credential).await? != SmtpAccess::Authenticated {
        return None;
    }

    let from = format!("MAIL FROM:<{}>\r\n", saved.sender());
    if connection.command(from.as_bytes()).await?.code != 250 {
        return None;
    }
    let draft = saved.draft();
    for recipient in draft.to.iter().chain(&draft.cc).chain(&draft.bcc) {
        let to = format!("RCPT TO:<{recipient}>\r\n");
        if !matches!(connection.command(to.as_bytes()).await?.code, 250..=252) {
            return None;
        }
    }
    let data = message_data(saved, Destination::Smtp);
    if connection.command(b"DATA\r\n").await?.code != 354 {
        return None;
    }

    // A failed or interrupted write cannot prove the server did not accept.
    *phase = SubmissionPhase::SendingMessage;
    match connection.command(&data).await?.code {
        250 => Some(SubmissionOutcome::Accepted),
        400..=599 => Some(SubmissionOutcome::Rejected),
        _ => None,
    }
}

enum Destination {
    Smtp,
    Sent,
}

fn message_data(saved: &SavedDraft<'_>, destination: Destination) -> Vec<u8> {
    let smtp = matches!(destination, Destination::Smtp);
    let mut data = Vec::with_capacity(saved.source().len() + 3);
    let mut private_header = false;
    let mut in_headers = true;
    for line in saved.source().split_inclusive(|&byte| byte == b'\n') {
        if in_headers && !matches!(line.first(), Some(b' ' | b'\t')) {
            in_headers = line != b"\r\n";
            // Only canonical managed headers can reach this boundary.
            private_header =
                line.starts_with(b"X-Ponsonby-Reply:") || (smtp && line.starts_with(b"Bcc:"));
        }
        if private_header {
            continue;
        }
        if smtp && line.starts_with(b".") {
            data.push(b'.');
        }
        data.extend_from_slice(line);
    }
    if smtp {
        data.extend_from_slice(b".\r\n");
    }
    data
}

trait SmtpStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> SmtpStream for T {}

struct SmtpConnection(BufReader<TlsStream<Box<dyn SmtpStream>>>);

impl SmtpConnection {
    async fn authenticate(&mut self, credential: &SmtpCredential<'_>) -> Option<SmtpAccess> {
        if self.reply().await?.code != 220 {
            return None;
        }
        let hello = self.command(b"EHLO ponsonby.invalid\r\n").await?;
        if hello.code != 250 || !hello.auth_plain {
            return None;
        }
        let challenge = self.command(b"AUTH PLAIN\r\n").await?;
        if challenge.code == 535 {
            return Some(SmtpAccess::CredentialRejected);
        }
        if challenge.code != 334 || !challenge.empty {
            return None;
        }
        let response = credential.plain_response();
        match self.command(response.as_bytes()).await?.code {
            235 => Some(SmtpAccess::Authenticated),
            535 => Some(SmtpAccess::CredentialRejected),
            _ => None,
        }
    }

    async fn command(&mut self, command: &[u8]) -> Option<Reply> {
        self.0.write_all(command).await.ok()?;
        self.0.flush().await.ok()?;
        self.reply().await
    }

    async fn reply(&mut self) -> Option<Reply> {
        let mut expected_code = None;
        let mut auth_plain = false;
        let mut line = Vec::with_capacity(MAX_REPLY_LINE as usize);
        for index in 0..MAX_REPLY_LINES {
            line.clear();
            (&mut self.0)
                .take(MAX_REPLY_LINE)
                .read_until(b'\n', &mut line)
                .await
                .ok()?;
            let reply = line.strip_suffix(b"\r\n")?;
            let [
                class @ b'2'..=b'5',
                tens @ b'0'..=b'5',
                units @ b'0'..=b'9',
                tail @ ..,
            ] = reply
            else {
                return None;
            };
            let code = u16::from(class - b'0') * 100
                + u16::from(tens - b'0') * 10
                + u16::from(units - b'0');
            if *expected_code.get_or_insert(code) != code {
                return None;
            }
            let (continued, text) = match tail {
                [b'-', text @ ..] => (true, text),
                [b' ', text @ ..] => (false, text),
                [] => (false, tail),
                _ => return None,
            };
            if !text.iter().all(|&byte| matches!(byte, b'\t' | b' '..=b'~')) {
                return None;
            }
            // The first EHLO line identifies the server. Extensions follow it.
            if index > 0 && advertises_plain(text) {
                auth_plain = true;
            }
            if !continued {
                // No pipelining. Surplus bytes cannot acknowledge a command
                // we have not written, especially the message after 354.
                // An exact buffer fill can leave more of the decrypted
                // record inside rustls. Inspect both without awaiting input.
                if !self.0.buffer().is_empty()
                    || self
                        .0
                        .get_mut()
                        .get_mut()
                        .1
                        .reader()
                        .into_first_chunk()
                        .is_ok_and(|bytes| !bytes.is_empty())
                {
                    return None;
                }
                return Some(Reply {
                    code,
                    auth_plain,
                    empty: index == 0 && text.is_empty(),
                });
            }
        }
        None
    }
}

struct Reply {
    code: u16,
    auth_plain: bool,
    empty: bool,
}

fn advertises_plain(text: &[u8]) -> bool {
    let mut words = text.split(|byte| *byte == b' ');
    words
        .next()
        .is_some_and(|word| word.eq_ignore_ascii_case(b"AUTH"))
        && words.any(|word| word.eq_ignore_ascii_case(b"PLAIN"))
}
