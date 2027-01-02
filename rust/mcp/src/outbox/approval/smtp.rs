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
    time::{Instant, timeout},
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
    SetupProbe(String),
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

    /// The networked setup process has no enrollment volumes. It can only
    /// read the greeting. Never expose a direct delivery route to the reader.
    pub(crate) async fn probe_submission(
        destination: &str,
        server_name: &str,
        roots: &RootCertStore,
    ) -> Option<()> {
        DnsName::try_from(destination).ok()?;
        let route = SmtpRoute::SetupProbe(destination.to_owned());
        Self::for_route(server_name, route, roots, Duration::from_secs(10))?
            .check_greeting()
            .await
            .then_some(())
    }

    /// Verify implicit TLS and read the SMTP greeting without sending a command.
    pub async fn check_greeting(&self) -> bool {
        timeout(self.timeout, async {
            let mut connection = self.connect().await.ok()?;
            let greeting = connection.reply().await?;
            let _ = connection.0.shutdown().await;
            Some(greeting.code == 220)
        })
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
    }

    /// Check a holder-authorized credential without starting a mail transaction.
    /// A server outage must not prompt the holder to replace a working password.
    pub async fn check_access(&self, credential: &SmtpCredential<'_>) -> SmtpAccess {
        let access = timeout(self.timeout, async {
            self.connect()
                .await?
                .authenticate(credential, &mut |release| {
                    release();
                    Ok(())
                })
                .await
        })
        .await;
        match access {
            Ok(Ok(())) => SmtpAccess::Authenticated,
            Ok(Err(Refusal::Authentication)) => SmtpAccess::CredentialRejected,
            Ok(Err(
                Refusal::Relay
                | Refusal::Connection
                | Refusal::Greeting
                | Refusal::AuthenticationUnavailable
                | Refusal::Sender
                | Refusal::Recipient
                | Refusal::TimedOut
                | Refusal::Cancelled
                | Refusal::Temporary
                | Refusal::BeforeData
                | Refusal::AfterData
                | Refusal::PermissionCheck
                | Refusal::Interrupted,
            ))
            | Err(_) => SmtpAccess::Unavailable,
        }
    }

    async fn connect(&self) -> Result<SmtpConnection, Refusal> {
        let socket: Box<dyn SmtpStream> = match &self.route {
            SmtpRoute::Loopback(port) => Box::new(
                TcpStream::connect((Ipv4Addr::LOCALHOST, *port))
                    .await
                    .map_err(|_| Refusal::Connection)?,
            ),
            SmtpRoute::MailcowLink(relay) => Box::new(relay.connect().await.ok_or(Refusal::Relay)?),
            SmtpRoute::SetupProbe(host) => Box::new(
                TcpStream::connect((host.as_str(), 465))
                    .await
                    .map_err(|_| Refusal::Connection)?,
            ),
        };
        let tls = self
            .tls
            .connect(ServerName::DnsName(self.name.clone()), socket)
            .await
            .map_err(|_| Refusal::Connection)?;
        Ok(SmtpConnection(BufReader::new(tls)))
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

/// These bytes can only be created by the durable one-shot claim. Release
/// the mailbox and permission locks before the provider can block on I/O.
pub(crate) struct ClaimedMail {
    submission: super::Submission,
    sender: String,
    recipients: Vec<String>,
    data: Vec<u8>,
}

impl ApprovalLedger {
    pub(crate) fn claim_mail<'a>(
        &mut self,
        id: &ApprovalId,
        holder_id: &str,
        review: &ReviewStamp,
        fresh: impl FnOnce() -> Option<FreshDraft<'a>>,
    ) -> Result<(ClaimedMail, &'a SavedDraft<'a>), ApprovalError> {
        let (submission, saved) = self.claim_snapshot(id, holder_id, review, fresh)?;
        let draft = saved.draft();
        let mail = ClaimedMail {
            submission,
            sender: saved.sender().to_owned(),
            recipients: draft
                .to
                .iter()
                .chain(&draft.cc)
                .chain(&draft.bcc)
                .cloned()
                .collect(),
            data: message_data(saved, Destination::Smtp),
        };
        Ok((mail, saved))
    }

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
        let (mail, saved) = self.claim_mail(id, holder_id, review, fresh)?;
        self.deliver_claim(mail, saved, endpoint, credential).await
    }

    pub(crate) async fn deliver_claim(
        &mut self,
        mail: ClaimedMail,
        saved: &SavedDraft<'_>,
        endpoint: &SmtpEndpoint,
        credential: &SmtpCredential<'_>,
    ) -> Result<SubmissionOutcome, ApprovalError> {
        let mut phase = SubmissionPhase::Envelope;
        let outcome = timeout(
            endpoint.timeout,
            submit(endpoint, credential, &mail, &mut phase),
        )
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| phase.without_final_reply());
        // Commit SMTP acceptance before opening IMAP. A crash or filing
        // failure must never turn an accepted send back into a retry.
        self.finish(mail.submission, outcome)?;
        if outcome == SubmissionOutcome::Accepted
            && let Some(copy) = &saved.sent
        {
            let status = copy.file(message_data(saved, Destination::Sent));
            return Ok(SubmissionOutcome::AcceptedWithCopy(status));
        }
        Ok(outcome)
    }
}

/// Only the holder's immediate receipt needs the reason. The durable ledger
/// still records the same three outcomes and never stores a server reply.
#[derive(Clone, Copy)]
pub(crate) enum SmtpReceipt {
    Accepted,
    Rejected(Refusal),
    Unknown,
}

impl SmtpReceipt {
    fn outcome(self) -> SubmissionOutcome {
        match self {
            Self::Accepted => SubmissionOutcome::Accepted,
            Self::Rejected(_) => SubmissionOutcome::Rejected,
            Self::Unknown => SubmissionOutcome::Unknown,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Refusal {
    Relay,
    Connection,
    Greeting,
    AuthenticationUnavailable,
    Authentication,
    Sender,
    Recipient,
    TimedOut,
    Cancelled,
    Temporary,
    BeforeData,
    AfterData,
    PermissionCheck,
    Interrupted,
}

/// Check the budget inside the authority guard, immediately before writing.
/// A slow approval check can exhaust the deadline even when access is valid.
fn guarded_write<T>(
    deadline: Instant,
    authorize: impl FnOnce(&mut dyn FnMut()),
    write: impl FnOnce() -> T,
) -> Result<T, Refusal> {
    let mut pending = Some(write);
    let mut result = Err(Refusal::PermissionCheck);
    authorize(&mut || {
        if let Some(write) = pending.take() {
            result = if Instant::now() >= deadline {
                Err(Refusal::TimedOut)
            } else if !crate::request_budget::may_dispatch_write() {
                Err(Refusal::Cancelled)
            } else {
                Ok(write())
            };
        }
    });
    result
}

impl ApprovalLedger {
    /// Keep the same SMTP deadline across the envelope and the message.
    /// Reopen the managed draft outside the async runtime before releasing
    /// any message data. After dispatch, settle even if the browser leaves.
    pub(crate) fn deliver_guarded(
        &mut self,
        mail: ClaimedMail,
        endpoint: &SmtpEndpoint,
        credential: &SmtpCredential<'_>,
        mut authorize_command: impl FnMut(&mut dyn FnMut()),
        authorize: impl FnOnce(&Self, &super::Submission, &mut dyn FnMut()),
    ) -> Result<SmtpReceipt, ApprovalError> {
        use crate::request_budget;
        use tokio::{runtime::Handle, time::timeout_at};
        let runtime = Handle::current();
        let deadline = Instant::now() + endpoint.timeout;
        let ready = runtime.block_on(async {
            let prepare = envelope(endpoint, credential, &mail, |write| {
                guarded_write(deadline, &mut authorize_command, write)
            });
            match request_budget::cancel_read(timeout_at(deadline, prepare)).await {
                None => Err(Refusal::Cancelled),
                Some(Err(_)) => Err(Refusal::TimedOut),
                Some(Ok(result)) => result,
            }
        });
        let receipt = match ready {
            Err(reason) => SmtpReceipt::Rejected(reason),
            Ok(mut connection) => {
                let written = guarded_write(
                    deadline,
                    |start| authorize(self, &mail.submission, start),
                    || {
                        // Begin the one irreversible write while authority is
                        // still held. Never await I/O or dispatch again here.
                        let _runtime = runtime.enter();
                        connection.start_message(&mail.data)
                    },
                );
                // Once a write was attempted, even a missing byte count is
                // uncertain. Only an explicit final refusal permits review again.
                match written.map(|count| count.and_then(|n| mail.data.get(n..))) {
                    Err(reason) => SmtpReceipt::Rejected(reason),
                    Ok(None) => SmtpReceipt::Unknown,
                    Ok(Some(remaining)) => runtime.block_on(async {
                        timeout_at(deadline, send_body(connection, remaining))
                            .await
                            .unwrap_or(SmtpReceipt::Unknown)
                    }),
                }
            }
        };
        self.finish(mail.submission, receipt.outcome())?;
        Ok(receipt)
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
    mail: &ClaimedMail,
    phase: &mut SubmissionPhase,
) -> Option<SubmissionOutcome> {
    let connection = envelope(endpoint, credential, mail, |release| {
        release();
        Ok(())
    })
    .await
    .ok()?;
    *phase = SubmissionPhase::SendingMessage;
    Some(send_body(connection, &mail.data).await.outcome())
}

async fn envelope(
    endpoint: &SmtpEndpoint,
    credential: &SmtpCredential<'_>,
    mail: &ClaimedMail,
    mut authorize: impl FnMut(&mut dyn FnMut()) -> Result<(), Refusal>,
) -> Result<SmtpConnection, Refusal> {
    if credential.mailbox != mail.sender {
        return Err(Refusal::PermissionCheck);
    }
    let mut connection = endpoint.connect().await?;
    connection.authenticate(credential, &mut authorize).await?;

    let from = format!("MAIL FROM:<{}>\r\n", mail.sender);
    match connection
        .envelope_command(from.as_bytes(), &mut authorize)
        .await?
        .code
    {
        250 => (),
        550 | 551 | 553 => return Err(Refusal::Sender),
        code => return Err(before_data(code)),
    }
    for recipient in &mail.recipients {
        let to = format!("RCPT TO:<{recipient}>\r\n");
        match connection
            .envelope_command(to.as_bytes(), &mut authorize)
            .await?
            .code
        {
            250..=252 => (),
            550 | 551 | 553 => return Err(Refusal::Recipient),
            code => return Err(before_data(code)),
        }
    }
    match connection
        .envelope_command(b"DATA\r\n", &mut authorize)
        .await?
        .code
    {
        354 => Ok(connection),
        code => Err(before_data(code)),
    }
}

// A temporary refusal such as 421 can follow any command. It does not
// identify a bad address, even when it follows RCPT TO.
fn before_data(code: u16) -> Refusal {
    match code {
        400..=499 => Refusal::Temporary,
        500..=599 => Refusal::BeforeData,
        _ => Refusal::Interrupted,
    }
}

async fn send_body(mut connection: SmtpConnection, data: &[u8]) -> SmtpReceipt {
    match connection.command(data).await.map(|reply| reply.code) {
        Some(250) => SmtpReceipt::Accepted,
        Some(400..=599) => SmtpReceipt::Rejected(Refusal::AfterData),
        _ => SmtpReceipt::Unknown,
    }
}

/// A copy may leave this process only after the caller records acceptance.
/// Capture the reviewed bytes before dropping the original draft guard.
pub(crate) struct ReviewedCopy {
    pub(crate) destination: crate::outbox::Scope,
    pub(crate) provider_id: Option<String>,
    pub(crate) grant_revision: String,
    pub(crate) message: Vec<u8>,
}

impl SavedDraft<'_> {
    pub(crate) fn reviewed_copy(&self) -> Option<ReviewedCopy> {
        let copy = self.sent.as_ref()?;
        Some(ReviewedCopy {
            destination: copy.destination.clone(),
            provider_id: copy.provider_id.map(str::to_owned),
            grant_revision: copy.grant_revision.to_owned(),
            message: message_data(self, Destination::Sent),
        })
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
    /// Give the TLS writer one nonblocking poll. Only continue after it
    /// accepted a positive prefix. Drop a stalled or failed stream and
    /// preserve the uncertain outcome rather than retry outside the guard.
    fn start_message(&mut self, data: &[u8]) -> Option<usize> {
        use std::{
            pin::Pin,
            task::{Context, Poll, Waker},
        };

        let mut context = Context::from_waker(Waker::noop());
        match Pin::new(&mut self.0).poll_write(&mut context, data) {
            Poll::Ready(Ok(n)) if n > 0 => Some(n),
            _ => None,
        }
    }

    async fn authenticate(
        &mut self,
        credential: &SmtpCredential<'_>,
        authorize: &mut impl FnMut(&mut dyn FnMut()) -> Result<(), Refusal>,
    ) -> Result<(), Refusal> {
        if self.reply().await.ok_or(Refusal::Greeting)?.code != 220 {
            return Err(Refusal::Greeting);
        }
        let hello = self
            .command(b"EHLO ponsonby.invalid\r\n")
            .await
            .ok_or(Refusal::Interrupted)?;
        if hello.code != 250 || !hello.auth_plain {
            return Err(Refusal::AuthenticationUnavailable);
        }
        let challenge = self.envelope_command(b"AUTH PLAIN\r\n", authorize).await?;
        if challenge.code == 535 {
            return Err(Refusal::Authentication);
        }
        if challenge.code != 334 || !challenge.empty {
            return Err(Refusal::AuthenticationUnavailable);
        }
        let response = credential.plain_response();
        match self
            .envelope_command(response.as_bytes(), authorize)
            .await?
            .code
        {
            235 => Ok(()),
            535 => Err(Refusal::Authentication),
            _ => Err(Refusal::AuthenticationUnavailable),
        }
    }

    /// TLS can retain ciphertext after accepting a write. Guard both
    /// writing and flushing, reacquiring authority after each network wait.
    /// Denial drops the exchange without releasing further buffered bytes.
    async fn envelope_command(
        &mut self,
        bytes: &[u8],
        authorize: &mut impl FnMut(&mut dyn FnMut()) -> Result<(), Refusal>,
    ) -> Result<Reply, Refusal> {
        use std::{future::poll_fn, pin::pin, task::Poll};

        {
            let mut send = pin!(async {
                self.0.write_all(bytes).await?;
                self.0.flush().await
            });
            poll_fn(|context| {
                let mut result = None;
                authorize(&mut || {
                    result.get_or_insert_with(|| send.as_mut().poll(context));
                })?;
                match result {
                    Some(poll) => poll.map_err(|_| Refusal::Interrupted),
                    None => Poll::Ready(Err(Refusal::PermissionCheck)),
                }
            })
            .await?;
        }
        self.reply().await.ok_or(Refusal::Interrupted)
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
