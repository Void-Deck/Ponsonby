// SPDX-License-Identifier: AGPL-3.0-only

//! Check a stopped installation at its original mount points.
//! Configuration can attest the layout, but must never select files to open.

mod key;

use key::KeySource;
pub use key::{
    EXTERNAL_INSTALLATION_KEY_FILE, ExternalInstallationKey, InstallationKeyStorage,
    set_installation_key_storage,
};

use std::{ffi::OsStr, fs, io::ErrorKind, path::Path, str};

use ring::digest::{Digest, SHA256, digest};
use rustls::pki_types::{SubjectPublicKeyInfoDer, pem::PemObject};
use serde::Deserialize;

use super::{InstallationIdentity, InstallationSchema, present, sha256_hex};
use crate::{
    authorization::{Issuer, SigningKey},
    grant_snapshot::{EnrolledStores, GrantUnavailable},
    mailcow_https::Origin,
    private_storage::{Identity, PrivateDirectory},
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Profile {
    #[serde(default)]
    schema: InstallationSchema,
    owner_id: String,
    connection_id: String,
    mailbox_id: String,
    state_dir: String,
    anchor_dir: String,
    key_file: String,
    #[serde(deserialize_with = "crate::named_fields")]
    oauth: SignIn,
    #[serde(deserialize_with = "crate::named_fields")]
    imap: Mailbox,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SignIn {
    mode: String,
    issuer: String,
    resource: String,
    subject: String,
    client_id: String,
    public_key_file: String,
    private_key_file: String,
    client_secret_file: String,
    redirect_uri: String,
    mailcow_origin: String,
    mailcow_client_id: String,
    mailcow_client_secret_file: String,
    #[serde(default, deserialize_with = "present")]
    mailcow_owner: Option<String>,
    #[serde(deserialize_with = "crate::named_fields")]
    mailcow_connect: Relay,
    state_dir: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Relay {
    host: String,
    port: u16,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Mailbox {
    host: String,
    port: u16,
    servername: String,
    #[serde(default, deserialize_with = "present")]
    user: Option<String>,
    #[serde(default, deserialize_with = "present")]
    password_file: Option<String>,
}

impl SignIn {
    fn check_origins(&self) -> Option<()> {
        for value in [&self.issuer, &self.mailcow_origin] {
            Origin::parse(value)?;
            let hostname = value.strip_prefix("https://")?;
            if hostname.contains(':') || hostname.len() > 253 {
                return None;
            }
        }
        let resource = super::https(&self.resource)?;
        if resource.origin().ascii_serialization() == self.issuer {
            // Only the frozen tunnel resource uses the sign-in origin.
            // The tunnel configuration itself is outside this offline check.
            let id = self
                .resource
                .strip_prefix(&self.issuer)?
                .strip_prefix("/resources/")?;
            if id.len() != 64 || !id.bytes().all(|c| matches!(c,b'a'..=b'f' | b'0'..=b'9')) {
                return None;
            }
        }
        Some(())
    }
}

impl Profile {
    fn parse(bytes: &[u8]) -> Option<Self> {
        let mut input = serde_json::Deserializer::from_slice(bytes);
        let profile = crate::named_fields(&mut input).ok()?;
        input.end().ok()?;
        Some(profile)
    }

    fn identity(self, root: &Path, files: &Files) -> Option<InstallationIdentity> {
        let auth = self.oauth;
        auth.check_origins()?;
        let imap = self.imap;
        for (actual, expected) in [
            (self.state_dir, "grants"),
            (self.anchor_dir, "anchor"),
            (auth.state_dir, "sessions"),
            (auth.public_key_file, "reader/issuer.pem"),
            (auth.private_key_file, "reader/issuer-private.pem"),
            (auth.client_secret_file, "reader/client-secret"),
            (
                auth.mailcow_client_secret_file,
                "reader/mailcow-client-secret",
            ),
        ] {
            if OsStr::new(&actual) != root.join(expected).as_os_str() {
                return None;
            }
        }
        let password_path = root.join("reader/imap-password");
        match self.schema {
            InstallationSchema::Mailbox => {
                if imap.user.as_deref()?.contains('*')
                    || OsStr::new(imap.password_file.as_deref()?) != password_path.as_os_str()
                    || secret(files.imap_password.as_deref()?).is_none()
                {
                    return None;
                }
            }
            InstallationSchema::Server => {
                if imap.password_file.is_some() || files.imap_password.is_some() {
                    return None;
                }
            }
        }
        if auth.mode != "mailcow"
            || imap.host != "127.0.0.1"
            || imap.port != 1993
            || auth.mailcow_connect.host != "127.0.0.1"
            || auth.mailcow_connect.port != 1443
            || auth.mailcow_origin != format!("https://{}", imap.servername)
        {
            return None;
        }
        let issuer = Issuer {
            issuer: &auth.issuer,
            subject: &auth.subject,
            resource: &auth.resource,
            client_id: &auth.client_id,
            public_key_pem: &files.public_key,
        };
        SigningKey::parse(str::from_utf8(&files.private_key).ok()?)?.check(&issuer)?;
        let key = SubjectPublicKeyInfoDer::from_pem_slice(&files.public_key).ok()?;
        Some(InstallationIdentity {
            schema: self.schema,
            owner_id: self.owner_id,
            connection_id: self.connection_id,
            mailbox_id: self.mailbox_id,
            issuer: auth.issuer,
            resource: auth.resource,
            subject: auth.subject,
            client_id: auth.client_id,
            imap_host: imap.host,
            imap_port: imap.port,
            imap_server_name: imap.servername,
            mailbox: imap.user,
            mailcow_origin: auth.mailcow_origin,
            mailcow_owner: auth.mailcow_owner,
            mailcow_client_id: auth.mailcow_client_id,
            redirect_uri: auth.redirect_uri,
            signing_key_fingerprint: sha256_hex(key.as_ref())?,
        })
    }
}

#[derive(PartialEq)]
pub(crate) struct Files {
    config: Vec<u8>,
    pub(crate) grant_key: [u8; 32],
    external_identity: Option<Identity>,
    pub(crate) public_key: Vec<u8>,
    pub(crate) private_key: Vec<u8>,
    client_secrets: [Vec<u8>; 2],
    imap_password: Option<Vec<u8>>,
}

fn secret(bytes: &[u8]) -> Option<&str> {
    let text = str::from_utf8(bytes).ok()?;
    let line = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    (!line.is_empty() && !line.contains(['\0', '\r', '\n'])).then_some(line)
}

// Hold physical directory identities and byte fingerprints across requests.
// Rechecking static files must not reopen the ledger under a session lock.
pub(crate) struct Current {
    directories: [PrivateDirectory; 2],
    key: KeySource<'static>,
    external_identity: Option<Identity>,
    fingerprints: ([Digest; 6], Option<Digest>),
}

impl Current {
    pub(crate) fn pin(root: &Path, uid: u32, files: &Files) -> Option<Self> {
        let open = |name| PrivateDirectory::open(&root.join(name), uid).ok();
        let mode = configured_key(root, &files.config)?;
        let key = open_key(root, uid, KeySelection::Configured, mode).ok()?;
        let current = Self {
            directories: [open("config")?, open("reader")?],
            key,
            external_identity: files.external_identity,
            fingerprints: files.fingerprints(),
        };
        current.verify()?;
        Some(current)
    }

    pub(crate) fn verify(&self) -> Option<()> {
        let [config, reader] = &self.directories;
        let files = Files::read(config, reader, &self.key)?;
        if files.external_identity != self.external_identity {
            return None;
        }
        let (static_files, imap_password) = files.fingerprints();
        let (expected_files, expected_password) = &self.fingerprints;
        let static_match = expected_files
            .iter()
            .zip(&static_files)
            .all(|(a, b)| a.as_ref() == b.as_ref());
        let password_match = expected_password.as_ref().map(Digest::as_ref)
            == imap_password.as_ref().map(Digest::as_ref);
        (static_match && password_match).then_some(())
    }
}

impl Files {
    fn fingerprints(&self) -> ([Digest; 6], Option<Digest>) {
        let [client, mailcow] = &self.client_secrets;
        (
            [
                self.config.as_slice(),
                &self.grant_key,
                &self.public_key,
                &self.private_key,
                client,
                mailcow,
            ]
            .map(|bytes| digest(&SHA256, bytes)),
            self.imap_password
                .as_deref()
                .map(|bytes| digest(&SHA256, bytes)),
        )
    }

    pub(crate) fn credentials(&self) -> Option<[&str; 3]> {
        let [client, mailcow] = &self.client_secrets;
        let imap = match self.imap_password.as_deref() {
            Some(bytes) => secret(bytes)?,
            None => "",
        };
        Some([secret(client)?, secret(mailcow)?, imap])
    }

    fn read(
        config: &PrivateDirectory,
        reader: &PrivateDirectory,
        key: &KeySource<'_>,
    ) -> Option<Self> {
        const LIMIT: usize = 128 * 1024;
        let config = read_config(config)?;
        let (grant_key, external_identity) = key.read().ok()?;
        let read = |name| reader.read_bounded(name, LIMIT).ok().flatten();
        let client_secrets = [read("client-secret")?, read("mailcow-client-secret")?];
        for bytes in &client_secrets {
            secret(bytes)?;
        }
        Some(Self {
            config,
            grant_key,
            external_identity,
            public_key: read("issuer.pem")?,
            private_key: read("issuer-private.pem")?,
            client_secrets,
            imap_password: reader.read_bounded("imap-password", LIMIT).ok()?,
        })
    }

    fn identity(&self, root: &Path) -> Option<InstallationIdentity> {
        let profile = Profile::parse(&self.config)?;
        InstallationKeyStorage::from_profile(root, &profile.key_file)?;
        profile.identity(root, self)
    }
}

fn read_config(directory: &PrivateDirectory) -> Option<Vec<u8>> {
    const LIMIT: usize = 128 * 1024;
    for pending in [
        ".ponsonby-setup-intent.json",
        ".ponsonby-setup-pending.json",
        ".ponsonby-setup-generic-pending.json",
    ] {
        if directory.read_bounded(pending, LIMIT).ok()?.is_some() {
            return None;
        }
    }
    directory.read_bounded("config.json", LIMIT).ok()?
}

fn configured_key(root: &Path, config: &[u8]) -> Option<InstallationKeyStorage> {
    InstallationKeyStorage::from_profile(root, &Profile::parse(config)?.key_file)
}

#[derive(Clone, Copy)]
enum KeySelection<'a> {
    Configured,
    Managed,
    External(&'a Path),
}

fn open_key<'a>(
    root: &Path,
    uid: u32,
    selection: KeySelection<'a>,
    configured: InstallationKeyStorage,
) -> Result<KeySource<'a>, GrantUnavailable> {
    let key_dir = root.join("key");
    let managed = || Ok(KeySource::Managed(PrivateDirectory::open(&key_dir, uid)?));
    let external = |file: &'a Path| {
        if !file.is_absolute() || file.starts_with(root) {
            return Err(GrantUnavailable);
        }
        let managed = match fs::symlink_metadata(&key_dir) {
            Ok(_) => Some(PrivateDirectory::open(&key_dir, uid)?),
            Err(error)
                if error.kind() == ErrorKind::NotFound
                    && configured == InstallationKeyStorage::External =>
            {
                None
            }
            Err(_) => return Err(GrantUnavailable),
        };
        Ok(KeySource::External { file, managed, uid })
    };
    match selection {
        KeySelection::Configured => match configured {
            InstallationKeyStorage::Managed => managed(),
            InstallationKeyStorage::External => external(Path::new(EXTERNAL_INSTALLATION_KEY_FILE)),
        },
        KeySelection::Managed => managed(),
        KeySelection::External(file) => external(file),
    }
}

/// A verified external-key installation may have no managed volume. If a
/// managed directory is still mounted, it must remain separate from new stores.
pub(crate) fn require_separate_from_managed_key(
    root: &Path,
    uid: u32,
    directories: &[&PrivateDirectory],
) -> Result<(), GrantUnavailable> {
    let config = PrivateDirectory::open(&root.join("config"), uid)?;
    let profile = read_config(&config).ok_or(GrantUnavailable)?;
    let configured = configured_key(root, &profile).ok_or(GrantUnavailable)?;
    let key = open_key(root, uid, KeySelection::Configured, configured)?;
    if let Some(managed) = key.managed_directory() {
        for directory in directories {
            directory.require_separate(managed)?;
        }
    }
    Ok(())
}

/// Verify local enrollment consistency only. No contact with the providers.
pub fn verify_installed(root: &Path, uid: u32) -> Result<(), GrantUnavailable> {
    load(root, uid).map(|_| ())
}

/// Authenticate an existing enrollment with the supplied key file alone.
/// This check neither adopts the file nor changes the enrollment.
pub fn verify_installation_key(
    root: &Path,
    uid: u32,
    key_file: &Path,
) -> Result<(), GrantUnavailable> {
    load_with_key(root, uid, KeySelection::External(key_file)).map(|_| ())
}

pub(crate) fn load(
    root: &Path,
    uid: u32,
) -> Result<(InstallationIdentity, Files), GrantUnavailable> {
    load_with_key(root, uid, KeySelection::Configured)
}

fn validate_root(root: &Path, uid: u32) -> Result<(), GrantUnavailable> {
    if uid == 0
        || !root.is_absolute()
        || root
            .canonicalize()
            .map_err(|_| GrantUnavailable)?
            .as_os_str()
            != root.as_os_str()
    {
        return Err(GrantUnavailable);
    }
    Ok(())
}

fn load_with_key(
    root: &Path,
    uid: u32,
    selection: KeySelection<'_>,
) -> Result<(InstallationIdentity, Files), GrantUnavailable> {
    validate_root(root, uid)?;
    let directories = ["config", "reader", "grants", "anchor", "sessions"]
        .map(|name| PrivateDirectory::open(&root.join(name), uid))
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;
    let [config, reader, _, _, _] = directories.as_slice() else {
        return Err(GrantUnavailable);
    };
    let initial = read_config(config).ok_or(GrantUnavailable)?;
    let configured = configured_key(root, &initial).ok_or(GrantUnavailable)?;
    let key = open_key(root, uid, selection, configured)?;
    for (index, directory) in directories.iter().enumerate() {
        for other in &directories[..index] {
            directory.require_separate(other)?;
        }
        if let Some(managed) = key.managed_directory() {
            directory.require_separate(managed)?;
        }
    }
    let files = Files::read(config, reader, &key).ok_or(GrantUnavailable)?;
    if files.config != initial {
        return Err(GrantUnavailable);
    }
    let enrollment = files.identity(root).ok_or(GrantUnavailable)?;
    let bindings = enrollment.bindings().ok_or(GrantUnavailable)?;
    let mail_key = bindings
        .mail_key(&files.grant_key)
        .map_err(|_| GrantUnavailable)?;
    EnrolledStores {
        state: &root.join("grants"),
        anchor: &root.join("anchor"),
        sessions: &root.join("sessions"),
        uid,
        grant_key: &files.grant_key,
        grant_binding: bindings.grant(),
        session_binding: bindings.session(),
        mailbox: enrollment.mailbox(),
        mail_key: &mail_key,
    }
    .verify()?;
    if files != Files::read(config, reader, &key).ok_or(GrantUnavailable)? {
        return Err(GrantUnavailable);
    }
    for directory in directories {
        directory.verify()?;
    }
    Ok((enrollment, files))
}
