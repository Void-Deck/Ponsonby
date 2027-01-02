// SPDX-License-Identifier: AGPL-3.0-only

//! Bind the private direct reader to an activated enrollment.
//! No settings export, credential rewrite or initial authorization is involved.

use std::{
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use ring::digest::{SHA256, digest};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, pem::PemObject},
};
use tokio::{net::UnixStream, task, time::timeout};

use super::calendar::{account::AccountSetup, setup::Setup};
use super::{Endpoint, Imaps, Listeners, Outbox, Settings, SigningKey, dispatch::Registration};
use crate::{
    grant_snapshot::{EnrolledStores, GrantStore, InboxSnapshot, InstallationIdentity, installed},
    imap,
    mailcow_https::Origin,
    outbox::approval::SubmissionProbe,
    session_ledger::SERVER_HOLDER,
};

pub use crate::outbox::approval::SubmissionFailure;

fn trust(pem: &[u8]) -> Option<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(pem) {
        roots.add(certificate.ok()?).ok()?;
    }
    (!roots.is_empty()).then_some(roots)
}

fn reader(root: &Path, uid: u32, roots: RootCertStore) -> Option<(Settings, installed::Files)> {
    configured_reader(root, uid, roots, installed::load(root, uid).ok()?)
}

fn configured_reader(
    root: &Path,
    uid: u32,
    roots: RootCertStore,
    (id, files): (InstallationIdentity, installed::Files),
) -> Option<(Settings, installed::Files)> {
    let binding = id.bindings()?;
    let [client, mailcow, password] = files.credentials()?;
    let server_wide = id.is_server_wide();
    let mailbox = id.mailbox().to_owned();
    let mut browser = Registration::installed(
        id.redirect_uri,
        id.mailcow_origin,
        id.mailcow_client_id,
        mailcow.to_owned(),
        roots.clone(),
    );
    if server_wide {
        browser.can_offer_private_folders = false;
    }
    let settings = Settings {
        uid,
        binding: binding.grant().to_owned(),
        session_binding: binding.session().to_owned(),
        mailbox: mailbox.clone(),
        grant_dir: root.join("grants"),
        anchor_dir: root.join("anchor"),
        session_dir: root.join("sessions"),
        grant_key: files.grant_key,
        mail_key: binding.mail_key(&files.grant_key).ok()?,
        reference_key: binding.reference_key(&files.grant_key).ok()?,
        owner_id: id.owner_id,
        connection_id: id.connection_id,
        mailbox_id: id.mailbox_id,
        issuer: id.issuer,
        subject: id.subject,
        resource: id.resource,
        chat_passkey_origin: std::env::var("PONSONBY_CHAT_PASSKEY_ORIGIN").ok(),
        passkey_store: None,
        client_id: id.client_id,
        public_key_pem: str::from_utf8(&files.public_key).ok()?.to_owned(),
        signing_key_pem: Some(SigningKey::parse(str::from_utf8(&files.private_key).ok()?)?),
        secret_sha256: digest(&SHA256, client.as_bytes())
            .as_ref()
            .try_into()
            .ok()?,
        imap: Imaps {
            server_name: id.imap_server_name,
            port: id.imap_port,
            roots,
            username: mailbox,
            password: password.to_owned(),
        },
        browser: Some(browser),
        // The draft policy and private mail exclusions share this binding.
        // Resolve the current selection and grants at use, never at startup.
        outbox: (!server_wide).then(|| Outbox {
            config_dir: root.join("config"),
            imap_host: id.imap_host,
            imap_port: id.imap_port,
        }),
        calendar: None,
    };
    settings.validate_direct()?;
    Some((settings, files))
}

/// A checked direct enrollment with no listening sockets. The caller can
/// now reserve the two private relay ports before exposing either HTTP route.
pub struct InstalledReader {
    endpoint: Endpoint,
    root: std::path::PathBuf,
    sending: Option<SubmissionSettings>,
}

struct SubmissionSettings {
    state: PathBuf,
    anchor: PathBuf,
    link: PathBuf,
    relay_uid: u32,
    provider_does_not_file_sent: bool,
}

impl SubmissionSettings {
    fn isolated(&self, root: &Path, mcp: &Path, issuer: &Path) -> Option<()> {
        let mut protected = vec![
            root.to_owned(),
            self.link.clone(),
            mcp.parent()?.to_owned(),
            issuer.parent()?.to_owned(),
        ];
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
            let path = root.join(name);
            if path.try_exists().ok()? {
                protected.push(path);
            }
        }
        for path in [&self.state, &self.anchor] {
            if path.canonicalize().ok()?.as_os_str() != path.as_os_str() {
                return None;
            }
            for other in &protected {
                if overlaps(path, &other.canonicalize().ok()?)? {
                    return None;
                }
            }
        }
        Some(())
    }
}

// Also reject bind mounts that alias an installation or socket directory.
fn overlaps(left: &Path, right: &Path) -> Option<bool> {
    for (parent, child) in [(left, right), (right, left)] {
        let original = std::fs::metadata(parent).ok()?;
        for path in child.ancestors() {
            let entry = std::fs::metadata(path).ok()?;
            if (original.dev(), original.ino()) == (entry.dev(), entry.ino()) {
                return Some(true);
            }
        }
    }
    Some(false)
}

fn calendar_setup(root: &Path, settings: &Settings) -> Option<Option<Setup>> {
    if settings.mailbox == SERVER_HOLDER {
        return Some(None);
    }
    Setup::installed(root, settings).ok()
}

fn check_calendar(root: &Path, settings: &Settings, prepared: Option<&Setup>) -> Option<()> {
    let current = calendar_setup(root, settings)?;
    (current.is_some() == prepared.is_some() && prepared.is_none_or(Setup::installation_current))
        .then_some(())
}

fn account_calendar_setup(
    root: &Path,
    endpoint: &Endpoint,
    calendar: Option<&Setup>,
) -> Option<Option<AccountSetup>> {
    AccountSetup::installed(
        root,
        &endpoint.config,
        calendar,
        endpoint.sessions.mailbox_owners(),
    )
    .ok()
}

impl InstalledReader {
    /// Explicit operator opt-in. The socket and stopped checkpoint are checked
    /// after the private HTTP sockets have been reserved, before serving.
    pub fn with_approved_sending(
        mut self,
        state: &Path,
        anchor: &Path,
        link: &Path,
        relay_uid: u32,
        provider_does_not_file_sent: bool,
    ) -> Option<Self> {
        if self.sending.is_some()
            || self.endpoint.approvals.is_some()
            || !self.endpoint.sessions.mailbox_owners()
            || ![state, anchor, link].iter().all(|p| p.is_absolute())
        {
            return None;
        }
        self.sending = Some(SubmissionSettings {
            state: state.to_owned(),
            anchor: anchor.to_owned(),
            link: link.to_owned(),
            relay_uid,
            provider_does_not_file_sent,
        });
        Some(self)
    }

    #[cfg(feature = "approval-rehearsal")]
    pub fn with_approval_rehearsal(
        mut self,
        state: &Path,
        anchor: &Path,
        port: u16,
    ) -> Option<Self> {
        if self.sending.is_some() {
            return None;
        }
        self.endpoint
            .enable_approval_rehearsal(state, anchor, port)?;
        Some(self)
    }

    pub fn prepare(root: &Path, uid: u32, pem: &[u8], now: fn() -> Option<i64>) -> Option<Self> {
        let enrollment = installed::load(root, uid).ok()?;
        let account_outbox = enrollment.0.is_server_wide().then(|| Outbox {
            config_dir: root.join("config"),
            imap_host: enrollment.0.imap_host.clone(),
            imap_port: enrollment.0.imap_port,
        });
        let (settings, files) = configured_reader(root, uid, trust(pem)?, enrollment)?;
        let calendar = calendar_setup(root, &settings)?;
        let mut endpoint = Endpoint::open(settings, now)?;
        endpoint.trial = super::dispatch::Trial::configured(uid);
        if endpoint.sessions.accepts_accounts() {
            endpoint.account_calendar_setup =
                account_calendar_setup(root, &endpoint, calendar.as_ref())?;
            endpoint.account_outbox = account_outbox;
        }
        endpoint.calendar_picker = calendar.is_some();
        endpoint.calendar_setup = calendar;
        endpoint
            .sessions
            .pin_installation(installed::Current::pin(root, uid, &files)?);
        Some(Self {
            endpoint,
            root: root.to_path_buf(),
            sending: None,
        })
    }

    pub async fn bind(self, mcp: &Path, issuer: &Path) -> Option<Listeners> {
        // Both relay reservation and probes for abandoned sockets can yield.
        // Reject a changed installation before probing, then again under lock.
        let current = |endpoint: &Endpoint| {
            check_calendar(
                &self.root,
                &endpoint.config,
                endpoint.calendar_setup.as_ref(),
            )?;
            if endpoint.sessions.accepts_accounts() {
                let current =
                    account_calendar_setup(&self.root, endpoint, endpoint.calendar_setup.as_ref())?;
                match (current, &endpoint.account_calendar_setup) {
                    (None, None) => {}
                    (Some(now), Some(prepared)) if now.same_installation(prepared) => {}
                    _ => return None,
                }
            }
            endpoint
                .sessions
                .verify_consent(&endpoint.config.mail_key)
                .ok()
        };
        current(&self.endpoint)?;
        let mut listeners = Listeners::bind_private(self.endpoint, mcp, issuer, current).await?;
        if let Some(sending) = self.sending {
            sending.isolated(&self.root, mcp, issuer)?;
            listeners.endpoint.enable_approved_sending(
                &sending.state,
                &sending.anchor,
                &sending.link,
                sending.relay_uid,
                sending.provider_does_not_file_sent,
            )?;
        }
        Some(listeners)
    }
}

/// Only the public route identity requested by the operator's route check.
/// Neither the callback URL nor the private provider origin belongs in it.
pub struct InstalledRoute<'a> {
    pub resource: &'a str,
    pub issuer: &'a str,
    pub stable_callback: bool,
}

impl InstalledRoute<'_> {
    /// Draft a related-origin file for the operator to review. Only publishing
    /// it at the sign-in edge authorizes a browser to use the website RP.
    pub fn chat_passkey_origins(&self) -> serde_json::Value {
        let origin = crate::discovery::client_capabilities::widget_origin(self.resource);
        serde_json::json!({ "origins": [origin] })
    }
}

fn open_grants(settings: &Settings) -> Option<GrantStore> {
    GrantStore::open(
        &settings.grant_dir,
        &settings.anchor_dir,
        settings.uid,
        &settings.grant_key,
        &settings.binding,
    )
    .ok()
}

/// Inspect a stopped copy using the reader's direct-install admission. Build
/// the report from one authenticated grant snapshot. The caller must leave
/// all output until after the lock is released and the installation rechecked.
pub fn inspect_installed<T>(
    root: &Path,
    uid: u32,
    report: impl FnOnce(InboxSnapshot<'_>, InstalledRoute<'_>) -> T,
) -> Option<T> {
    let (settings, files) = reader(root, uid, RootCertStore::empty())?;
    let current = installed::Current::pin(root, uid, &files)?;
    let calendar = calendar_setup(root, &settings)?;
    // Inspection verifies the saved policy and mounts with either OAuth profile.
    let accounts = AccountSetup::installed(root, &settings, calendar.as_ref(), false).ok()?;
    let route = InstalledRoute {
        resource: &settings.resource,
        issuer: &settings.issuer,
        stable_callback: settings.browser.as_ref()?.uses_stable_callback(),
    };
    let grants = open_grants(&settings)?;
    let result = grants
        .with_current(|snapshot| report(snapshot, route))
        .ok()?;
    check_calendar(root, &settings, calendar.as_ref())?;
    if !accounts
        .as_ref()
        .is_none_or(AccountSetup::installation_current)
    {
        return None;
    }
    current.verify()?;
    Some(result)
}

/// Offline operator opt-in. The sole writable enrollment store is the
/// session ledger. Recheck the immutable configuration inside its transaction.
pub fn enable_multi_mailbox(root: &Path, uid: u32) -> Option<()> {
    let enrollment = installed::load(root, uid).ok()?;
    let (id, _) = &enrollment;
    if id.is_server_wide() || id.mailbox() != id.mailcow_owner() {
        return None;
    }
    let (settings, files) = configured_reader(root, uid, RootCertStore::empty(), enrollment)?;
    let current = installed::Current::pin(root, uid, &files)?;
    let calendar = calendar_setup(root, &settings)?;
    let stores = EnrolledStores {
        state: &settings.grant_dir,
        anchor: &settings.anchor_dir,
        sessions: &settings.session_dir,
        uid,
        grant_key: &settings.grant_key,
        grant_binding: &settings.binding,
        session_binding: &settings.session_binding,
        mailbox: &settings.mailbox,
        mail_key: &settings.mail_key,
    };
    stores
        .enable_multi_mailbox(|| current.verify().is_some())
        .ok()?;
    stores.verify().ok()?;
    check_calendar(root, &settings, calendar.as_ref())?;
    current.verify()
}

/// Return only the enrolled TLS name to the local installer. The offline
/// identity check and the networked greeting check run in separate processes.
pub fn submission_identity(root: &Path, uid: u32) -> Option<String> {
    let (settings, files) = reader(root, uid, RootCertStore::empty())?;
    let current = installed::Current::pin(root, uid, &files)?;
    open_grants(&settings)?.with_current(|_| ()).ok()?;
    current.verify()?;
    Some(settings.imap.server_name)
}

/// Match the installed reader's certificate roots and SMTP greeting parser.
pub async fn verify_submission(destination: &str, server_name: &str, pem: &[u8]) -> Option<()> {
    SubmissionDiagnostic::setup(destination, server_name)?
        .check(pem)
        .await
        .ok()
}

/// A validated read-only check of the installer or installed submission route.
pub struct SubmissionDiagnostic(SubmissionProbe);

impl SubmissionDiagnostic {
    /// The installer must admit the destination in the relay network first.
    pub fn setup(destination: &str, server_name: &str) -> Option<Self> {
        SubmissionProbe::setup(destination, server_name).map(Self)
    }

    /// The installed reader checks its fixed private submission socket.
    pub fn installed(server_name: &str) -> Option<Self> {
        SubmissionProbe::installed(server_name).map(Self)
    }

    /// Use the same certificate roots as the installed reader.
    pub async fn check(self, pem: &[u8]) -> Result<(), SubmissionFailure> {
        self.0
            .check(&trust(pem).ok_or(SubmissionFailure::Unknown)?)
            .await
    }
}

/// Check the live ledger rather than inferring the sign-in mode from the image.
/// Only expose the mode after verifying the enrolled stores and consent records.
pub fn mailbox_owners_active(root: &Path, uid: u32) -> Option<bool> {
    let (settings, files) = reader(root, uid, RootCertStore::empty())?;
    let current = installed::Current::pin(root, uid, &files)?;
    let sessions = open_grants(&settings)?
        .open_sign_in(
            &settings.session_dir,
            uid,
            &settings.session_binding,
            &settings.mailbox,
        )
        .ok()?;
    sessions.verify_consent(&settings.mail_key).ok()?;
    current.verify()?;
    Some(sessions.mailbox_owners())
}

/// Change the OAuth profile on a stopped installation. Return success only
/// after the activated profile and its consent records can be read back.
pub fn activate_mailbox_owners(root: &Path, uid: u32) -> Option<()> {
    let (settings, files) = reader(root, uid, RootCertStore::empty())?;
    let current = installed::Current::pin(root, uid, &files)?;
    let grants = open_grants(&settings)?;
    let mut sessions = grants
        .open_sign_in(
            &settings.session_dir,
            uid,
            &settings.session_binding,
            &settings.mailbox,
        )
        .ok()?;
    grants
        .activate_mailbox_owners(&mut sessions, &settings.mail_key, &current)
        .ok()?;
    let reopened = grants
        .open_sign_in(
            &settings.session_dir,
            uid,
            &settings.session_binding,
            &settings.mailbox,
        )
        .ok()?;
    if !reopened.mailbox_owners() {
        return None;
    }
    reopened.verify_consent(&settings.mail_key).ok()?;
    current.verify()
}

/// Withdraw current sessions and pending sign-ins for a direct installation.
/// No providers, listeners or optional calendar state are needed for recovery.
pub fn revoke_installed(root: &Path, uid: u32) -> Option<()> {
    let (settings, files) = reader(root, uid, RootCertStore::empty())?;
    let current = installed::Current::pin(root, uid, &files)?;
    let grants = open_grants(&settings)?;
    let sessions = grants
        .open_sign_in(
            &settings.session_dir,
            uid,
            &settings.session_binding,
            &settings.mailbox,
        )
        .ok()?;
    grants
        .revoke_sessions(&sessions, &settings.mail_key, &current)
        .ok()
}

/// Check the stored enrollment offline, or prove the saved IMAP login.
pub async fn verify_upgrade(root: &Path, uid: u32, relay: Option<(&Path, &[u8])>) -> Option<()> {
    let Some((directory, pem)) = relay else {
        let (settings, _) = reader(root, uid, RootCertStore::empty())?;
        calendar_setup(root, &settings)?;
        return Some(());
    };
    verify_mailcow(root, uid, directory, pem, MailcowCheck::ImapLogin).await
}

/// The upgrade requires both proofs in one process. The individual checks
/// are available for diagnosing a single relay on a disposable installation.
pub enum MailcowCheck {
    HttpsTrust,
    ImapLogin,
    HttpsThenImap,
    ServerTrust,
}

struct RelaySocket {
    path: PathBuf,
    identity: (u64, u64),
}

impl RelaySocket {
    fn identity(path: &Path) -> Option<(u64, u64)> {
        let entry = std::fs::symlink_metadata(path).ok()?;
        (entry.file_type().is_socket() && entry.nlink() == 1).then_some((entry.dev(), entry.ino()))
    }

    fn pin(path: PathBuf) -> Option<Self> {
        let identity = Self::identity(&path)?;
        Some(Self { path, identity })
    }

    fn verify(&self) -> Option<()> {
        (Self::identity(&self.path)? == self.identity).then_some(())
    }

    async fn connect(&self) -> Option<UnixStream> {
        self.verify()?;
        let stream = UnixStream::connect(&self.path).await.ok()?;
        self.verify()?;
        Some(stream)
    }
}

/// Check the provider routes without making an HTTP request.
/// Server enrollment also performs its IMAPS check without a login.
pub async fn verify_mailcow(
    root: &Path,
    uid: u32,
    directory: &Path,
    pem: &[u8],
    check: MailcowCheck,
) -> Option<()> {
    let (settings, files) = reader(root, uid, trust(pem)?)?;
    let enrollment = installed::Current::pin(root, uid, &files)?;
    let calendar = calendar_setup(root, &settings)?;
    let server_wide = settings.mailbox == SERVER_HOLDER;
    let https = || RelaySocket::pin(directory.join("https.sock"));
    let imap = || RelaySocket::pin(directory.join("imaps.sock"));
    let (https, imap) = match check {
        MailcowCheck::HttpsTrust => (Some(https()?), None),
        MailcowCheck::ImapLogin if !server_wide => (None, Some(imap()?)),
        MailcowCheck::HttpsThenImap if !server_wide => (Some(https()?), Some(imap()?)),
        MailcowCheck::ServerTrust if server_wide => (Some(https()?), Some(imap()?)),
        MailcowCheck::ImapLogin | MailcowCheck::HttpsThenImap | MailcowCheck::ServerTrust => {
            return None;
        }
    };
    let recheck = || {
        let (current, _) = reader(root, uid, RootCertStore::empty())?;
        check_calendar(root, &current, calendar.as_ref())?;
        enrollment.verify()?;
        for socket in https.iter().chain(&imap) {
            socket.verify()?;
        }
        Some(())
    };

    let budget = Duration::from_secs(10);
    // This installed profile uses the same validated DNS name for both TLS
    // peers. Only the legacy IMAPS proof can use the stored login.
    for socket in https.iter().chain(imap.iter().filter(|_| server_wide)) {
        let browser = settings.browser.as_ref()?;
        let origin = Origin::parse(&browser.origin)?;
        timeout(budget, async {
            let mut tls = origin
                .authenticate(socket.connect().await?, &browser.roots)
                .await?;
            if server_wide {
                tokio::io::AsyncWriteExt::shutdown(&mut tls).await.ok()?;
            }
            Some(())
        })
        .await
        .ok()??;
        recheck()?;
    }
    if let Some(socket) = imap.as_ref().filter(|_| !server_wide) {
        let replacement = crate::session_ledger::SessionLedger::open(
            &settings.session_dir,
            uid,
            &settings.session_binding,
            &settings.mailbox,
        )
        .ok()?
        .original_credential(&settings.mail_key)
        .ok()?;
        let deadline = Instant::now() + budget;
        let login = async {
            let socket = socket.connect().await?.into_std().ok()?;
            socket.set_nonblocking(false).ok()?;
            let account = settings.imap;
            task::spawn_blocking(move || {
                imap::verify_login(
                    socket,
                    &account.server_name,
                    &account.roots,
                    &account.username,
                    replacement
                        .as_ref()
                        .map_or(&account.password, |credential| &credential.password),
                    deadline,
                )
            })
            .await
            .ok()?
            .ok()
        };
        timeout(budget, login).await.ok()??;
        recheck()?;
    }
    Some(())
}
