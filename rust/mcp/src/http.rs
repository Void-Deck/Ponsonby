// SPDX-License-Identifier: AGPL-3.0-only

//! Isolated direct HTTP adapter for one immutable, trusted enrollment.
//! The launcher selects a pair of private sockets or ephemeral loopback ports.

pub(crate) mod calendar;
pub use calendar::account::{initialize_account_calendar_storage, prepare_account_calendar_policy};
pub mod diagnostics;
mod dispatch;
pub use dispatch::send_review;
mod installed;
pub mod passkey_enrollment;
pub mod trial_callback;
pub use installed::{
    InstalledReader, InstalledRoute, MailcowCheck, activate_mailbox_owners, enable_multi_mailbox,
    inspect_installed, mailbox_owners_active, revoke_installed, verify_mailcow, verify_upgrade,
};
mod transport;

use std::{net::Ipv4Addr, path::PathBuf, sync::Arc};

use hyper::{Uri, header::HeaderValue};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use serde::Deserialize;
use tokio::net::TcpListener;

use crate::private_socket as socket;
use crate::{
    authorization::{INTERACTIVE, Issuer, SigningKey},
    grant_snapshot::GrantStore,
    imap::ImapAccount,
    inbox_reference::InboxScope,
    outbox::enrollment,
    session_ledger::{SessionLedger, opaque_id},
    stored_session::{DraftSource, StoredInbox},
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Settings {
    uid: u32,
    binding: String,
    session_binding: String,
    mailbox: String,
    grant_dir: PathBuf,
    anchor_dir: PathBuf,
    session_dir: PathBuf,
    grant_key: [u8; 32],
    mail_key: [u8; 32],
    reference_key: [u8; 32],
    owner_id: String,
    connection_id: String,
    mailbox_id: String,
    issuer: String,
    subject: String,
    resource: String,
    chat_passkey_origin: Option<String>,
    passkey_store: Option<dispatch::PasskeySettings>,
    client_id: String,
    public_key_pem: String,
    #[serde(default, deserialize_with = "SigningKey::deserialize")]
    signing_key_pem: Option<SigningKey>,
    secret_sha256: [u8; 32],
    imap: Imaps,
    calendar: Option<calendar::Enrollment>,
    outbox: Option<Outbox>,
    browser: Option<dispatch::Registration>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Outbox {
    config_dir: PathBuf,
    imap_host: String,
    imap_port: u16,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Imaps {
    server_name: String,
    port: u16,
    #[serde(rename = "caPem", deserialize_with = "trust_anchor")]
    roots: RootCertStore,
    username: String,
    password: String,
}

struct Endpoint {
    config: Settings,
    calendar: Option<calendar::Confirmed>,
    calendar_setup: Option<calendar::setup::Setup>,
    account_calendar_setup: Option<calendar::account::AccountSetup>,
    account_outbox: Option<Outbox>,
    calendar_picker: bool,
    grants: GrantStore,
    sessions: SessionLedger,
    trial: dispatch::Trial,
    owner_passkeys: Option<dispatch::OwnerPasskeys>,
    #[cfg(feature = "approval-rehearsal")]
    approvals: Option<dispatch::rehearsal::Approvals>,
    issuer_writer: std::sync::Mutex<()>,
    challenge: HeaderValue,
    expired_challenge: HeaderValue,
    now: fn() -> Option<i64>,
}

fn origin(uri: &Uri, path: &str) -> Option<(ServerName<'static>, u16)> {
    let authority = uri.authority()?;
    if uri.scheme_str()? != "https"
        || authority.as_str().contains('@')
        || uri.path_and_query()?.as_str() != path
        || authority.host().is_empty()
    {
        return None;
    }
    let port = if authority.as_str().len() == authority.host().len() {
        443
    } else {
        authority.port_u16().filter(|port| *port != 0)?
    };
    // Compare typed addresses, keeping the original claim strings intact.
    let host = authority.host();
    let name = if let Some(literal) = host.strip_prefix('[') {
        ServerName::from(
            literal
                .strip_suffix(']')?
                .parse::<std::net::Ipv6Addr>()
                .ok()?,
        )
    } else {
        let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
        ServerName::try_from(host).ok()?
    };
    Some((name, port))
}

fn trust_anchor<'de, D: serde::Deserializer<'de>>(input: D) -> Result<RootCertStore, D::Error> {
    let pem = String::deserialize(input)?;
    let mut certs = CertificateDer::pem_slice_iter(pem.as_bytes());
    let invalid = || serde::de::Error::custom("expected one trust anchor");
    let cert = certs.next().and_then(Result::ok).ok_or_else(invalid)?;
    if certs.next().is_some() {
        return Err(invalid());
    }
    let mut roots = RootCertStore::empty();
    roots.add(cert).map_err(|_| invalid())?;
    Ok(roots)
}

impl Settings {
    // A changed endpoint must never move the operator's trust to another card.
    fn approved_widget(&self) -> Option<&str> {
        let origin = self.chat_passkey_origin.as_deref()?;
        (self.browser.is_some()
            && origin == crate::discovery::client_capabilities::widget_origin(&self.resource))
        .then_some(origin)
    }

    // The browser issuer can offer renewal. An interactive-only request
    // remains interactive-only even when discovery advertises both scopes.
    fn requested_scope(&self) -> &'static str {
        if self.browser.is_some() {
            crate::session_ledger::OFFLINE
        } else {
            INTERACTIVE
        }
    }

    fn validate_direct(&self) -> Option<Uri> {
        if let Some(browser) = &self.browser {
            browser.validate(self)?;
        }
        let resource: Uri = self.resource.parse().ok()?;
        let issuer: Uri = self.issuer.parse().ok()?;
        if origin(&resource, "/mcp")? == origin(&issuer, "/")?
            || self.resource.contains('#')
            || self.issuer.contains('#')
            || self.imap.port == 0
        {
            return None;
        }
        Some(resource)
    }

    // The issuer identifies the client session by its enrolled subject.
    // Mailcow and the private session ledger identify the holder by login.
    fn has_opaque_subject(&self) -> bool {
        self.subject != self.mailbox
            && (1..=128).contains(&self.subject.len())
            && opaque_id(&self.subject)
    }
}

impl Endpoint {
    fn open(mut c: Settings, now: fn() -> Option<i64>) -> Option<Self> {
        let resource = c.validate_direct()?;
        if c.mailbox == crate::session_ledger::SERVER_HOLDER
            && (c.imap.username != c.mailbox
                || !c.imap.password.is_empty()
                || c.calendar.is_some()
                || c.outbox.is_some()
                || c.browser
                    .as_ref()
                    .is_none_or(|reg| reg.can_offer_private_folders))
        {
            return None;
        }
        let bearer = format!(
            "Bearer resource_metadata=\"https://{}/.well-known/oauth-protected-resource/mcp\", scope=\"{}\"",
            resource.authority()?,
            c.requested_scope()
        );
        let challenge = HeaderValue::from_str(&bearer).ok()?;
        let expired_challenge =
            HeaderValue::from_str(&format!("{bearer}, error=\"invalid_token\"")).ok()?;
        let calendar_picker = c
            .calendar
            .as_ref()
            .is_some_and(calendar::Enrollment::has_picker);
        let enrollment = c.calendar.take();
        let (calendar, calendar_setup) = match enrollment {
            Some(enrollment) if enrollment.setup.is_some() => {
                (None, calendar::setup::Setup::open(enrollment, &c))
            }
            Some(enrollment) => (enrollment.confirm(&c), None),
            None => (None, None),
        };
        let grants =
            GrantStore::open(&c.grant_dir, &c.anchor_dir, c.uid, &c.grant_key, &c.binding).ok()?;
        let sessions =
            SessionLedger::open(&c.session_dir, c.uid, &c.session_binding, &c.mailbox).ok()?;
        let owner_passkeys = match c.passkey_store.take() {
            Some(settings) => {
                if c.browser.is_none() || !sessions.mailbox_owners() {
                    return None;
                }
                Some(dispatch::OwnerPasskeys::open(settings, c.uid, &c.issuer)?)
            }
            None => None,
        };
        let endpoint = Self {
            config: c,
            calendar,
            calendar_setup,
            account_calendar_setup: None,
            account_outbox: None,
            calendar_picker,
            grants,
            sessions,
            trial: dispatch::Trial::default(),
            owner_passkeys,
            #[cfg(feature = "approval-rehearsal")]
            approvals: None,
            issuer_writer: std::sync::Mutex::new(()),
            challenge,
            expired_challenge,
            now,
        };
        if let Some(key) = &endpoint.config.signing_key_pem {
            key.check(&endpoint.issuer())?;
        }
        Some(endpoint)
    }

    fn issuer(&self) -> Issuer<'_> {
        let c = &self.config;
        Issuer {
            issuer: &c.issuer,
            subject: &c.subject,
            resource: &c.resource,
            client_id: &c.client_id,
            public_key_pem: c.public_key_pem.as_bytes(),
        }
    }

    fn inbox(&self) -> StoredInbox<'_> {
        let c = &self.config;
        StoredInbox {
            grants: &self.grants,
            sessions: &self.sessions,
            scope: InboxScope {
                owner_id: &c.owner_id,
                connection_id: &c.connection_id,
                mailbox_id: &c.mailbox_id,
            },
            reference_key: &c.reference_key,
            mail_key: &c.mail_key,
        }
    }

    fn drafts(&self) -> Option<DraftSource<'_>> {
        let c = &self.config;
        let outbox = c.outbox.as_ref().or(self.account_outbox.as_ref())?;
        Some(DraftSource {
            settings: enrollment::Settings {
                mailbox_owners: self.sessions.mailbox_owners(),
                uid: c.uid,
                config_dir: &outbox.config_dir,
                session_dir: &c.session_dir,
                grant_dir: &c.grant_dir,
                anchor_dir: &c.anchor_dir,
                reference_key: &c.reference_key,
                owner_id: &c.owner_id,
                connection_id: &c.connection_id,
                mailbox_id: &c.mailbox_id,
                imap_host: &outbox.imap_host,
                imap_port: outbox.imap_port,
                imap_server_name: &c.imap.server_name,
                imap_user: &c.imap.username,
            },
            client: &c.client_id,
            resource: &c.resource,
        })
    }

    fn original_password(
        &self,
    ) -> Result<Option<String>, crate::session_ledger::LedgerUnavailable> {
        self.sessions
            .original_credential(&self.config.mail_key)
            .map(|credential| credential.map(|c| c.password))
    }

    fn provider<'a>(&'a self, password: Option<&'a str>) -> ImapAccount<'a> {
        let c = &self.config.imap;
        ImapAccount {
            address: (Ipv4Addr::LOCALHOST, c.port).into(),
            server_name: &c.server_name,
            roots: &c.roots,
            username: &c.username,
            password: password.unwrap_or(&c.password),
        }
    }
}

#[derive(Clone, Copy)]
enum Site {
    Resource,
    Issuer,
}

/// Private qualification server. The launcher supplies the entire enrollment
/// from a trusted pipe, never request headers, environment or network input.
pub struct Listeners {
    endpoint: Endpoint,
    pair: Pair,
}

/// A reader must not report a clean stop after losing storage evidence.
/// This diagnostic is safe to show without exposing the underlying I/O error.
#[derive(Debug)]
pub struct CalendarStorageError;

impl CalendarStorageError {
    pub const MESSAGE: &'static str =
        "Calendar storage could not confirm a check. Inspect storage before upgrading.";
}

impl std::fmt::Display for CalendarStorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(Self::MESSAGE)
    }
}

impl std::error::Error for CalendarStorageError {}

struct Serving {
    observer: diagnostics::Observer,
    endpoint: Arc<Endpoint>,
    // Keep the socket leases and shutdown barrier through the last accepted
    // request or background worker, including work on blocking threads.
    _leases: Option<[Arc<socket::Mount>; 2]>,
    _active: tokio::sync::watch::Receiver<()>,
}

enum Pair {
    Loopback {
        mcp: TcpListener,
        issuer: TcpListener,
    },
    Private {
        mcp: socket::Socket,
        issuer: socket::Socket,
    },
}

impl Listeners {
    fn endpoint(input: &[u8], now: fn() -> Option<i64>) -> Option<Endpoint> {
        if input.len() > 65536 {
            return None;
        }
        Endpoint::open(serde_json::from_slice(input).ok()?, now)
    }

    pub async fn open(input: &[u8], now: fn() -> Option<i64>) -> Option<Self> {
        let endpoint = Self::endpoint(input, now)?;
        let mcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.ok()?;
        let issuer = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.ok()?;
        Some(Self {
            endpoint,
            pair: Pair::Loopback { mcp, issuer },
        })
    }

    /// Hold both directory locks through shutdown. This process must acquire
    /// them itself, without an outer flock on the same mount.
    pub async fn open_private(
        input: &[u8],
        now: fn() -> Option<i64>,
        mcp: &std::path::Path,
        issuer: &std::path::Path,
    ) -> Option<Self> {
        let endpoint = Self::endpoint(input, now)?;
        Self::bind_private(endpoint, mcp, issuer, |_| Some(())).await
    }

    async fn bind_private(
        endpoint: Endpoint,
        mcp: &std::path::Path,
        issuer: &std::path::Path,
        before_bind: impl FnOnce(&Endpoint) -> Option<()>,
    ) -> Option<Self> {
        let (mcp, issuer) =
            socket::Socket::pair(mcp, issuer, endpoint.config.uid, || before_bind(&endpoint))
                .await?;
        Some(Self {
            endpoint,
            pair: Pair::Private { mcp, issuer },
        })
    }

    pub fn ports(&self) -> std::io::Result<(u16, u16)> {
        match &self.pair {
            Pair::Loopback { mcp, issuer } => {
                Ok((mcp.local_addr()?.port(), issuer.local_addr()?.port()))
            }
            Pair::Private { .. } => Err(std::io::ErrorKind::Unsupported.into()),
        }
    }

    pub async fn serve(self) -> std::io::Result<()> {
        self.serve_until(std::future::pending()).await
    }

    /// Close both listeners and stop notification polling before draining.
    /// Accepted requests keep their deadlines and authorization checks.
    pub async fn serve_until(
        self,
        shutdown: impl Future<Output = std::io::Result<()>>,
    ) -> std::io::Result<()> {
        let checks = self.endpoint.calendar_checks();
        #[cfg(feature = "approval-rehearsal")]
        let checkpoint = self.endpoint.approvals.as_ref().map(|a| a.checkpoint());
        let (drain, active) = tokio::sync::watch::channel(());
        let result = tokio::select! {
            biased;
            result = shutdown => result,
            result = self.accept_connections(active) => result,
        };
        drain.closed().await;
        result?;
        #[cfg(feature = "approval-rehearsal")]
        if let Some(checkpoint) = checkpoint {
            checkpoint()?;
        }
        if checks.iter().flatten().any(|store| store.failed()) {
            return Err(std::io::Error::other(CalendarStorageError));
        }
        Ok(())
    }

    async fn accept_connections(
        self,
        active: tokio::sync::watch::Receiver<()>,
    ) -> std::io::Result<()> {
        let state = Arc::new(Serving {
            observer: diagnostics::Observer::start(&self.endpoint.config),
            endpoint: Arc::new(self.endpoint),
            _active: active,
            _leases: match &self.pair {
                Pair::Loopback { .. } => None,
                Pair::Private { mcp, issuer } => Some([mcp.lease(), issuer.lease()]),
            },
        });
        let _monitor = state.start_notifications();
        match self.pair {
            Pair::Loopback { mcp, issuer } => {
                serve_pair(
                    state,
                    async || mcp.accept().await.map(|(stream, _)| stream),
                    async || issuer.accept().await.map(|(stream, _)| stream),
                )
                .await
            }
            Pair::Private { mcp, issuer } => {
                serve_pair(state, || mcp.accept(), || issuer.accept()).await
            }
        }
    }
}

async fn serve_pair<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static>(
    state: Arc<Serving>,
    mcp: impl AsyncFn() -> std::io::Result<S>,
    issuer: impl AsyncFn() -> std::io::Result<S>,
) -> std::io::Result<()> {
    tokio::try_join!(
        transport::listen(mcp, state.clone(), Site::Resource, 16),
        transport::listen(issuer, state, Site::Issuer, 4)
    )?;
    Ok(())
}
