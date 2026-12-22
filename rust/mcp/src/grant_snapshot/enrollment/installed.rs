// SPDX-License-Identifier: AGPL-3.0-only

//! Check a stopped installation at its original mount points.
//! Configuration can attest the layout, but must never select files to open.

use std::{ffi::OsStr, path::Path, str};

use ring::digest::{Digest, SHA256, digest};
use rustls::pki_types::{SubjectPublicKeyInfoDer, pem::PemObject};
use serde::Deserialize;

use super::{InstallationIdentity, sha256_hex};
use crate::{
    authorization::{Issuer, SigningKey},
    grant_snapshot::{EnrolledStores, GrantUnavailable},
    mailcow_https::Origin,
    private_storage::PrivateDirectory,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Profile {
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
    mailcow_owner: String,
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
    user: String,
    password_file: String,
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
    fn identity(self, root: &Path, files: &Files) -> Option<InstallationIdentity> {
        let auth = self.oauth;
        auth.check_origins()?;
        let imap = self.imap;
        for (actual, expected) in [
            (self.state_dir, "grants"),
            (self.anchor_dir, "anchor"),
            (self.key_file, "key/grant.key"),
            (auth.state_dir, "sessions"),
            (auth.public_key_file, "reader/issuer.pem"),
            (auth.private_key_file, "reader/issuer-private.pem"),
            (auth.client_secret_file, "reader/client-secret"),
            (
                auth.mailcow_client_secret_file,
                "reader/mailcow-client-secret",
            ),
            (imap.password_file, "reader/imap-password"),
        ] {
            if OsStr::new(&actual) != root.join(expected).as_os_str() {
                return None;
            }
        }
        if auth.mode != "mailcow"
            || imap.user.contains('*')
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
    pub(crate) public_key: Vec<u8>,
    pub(crate) private_key: Vec<u8>,
    credentials: [Vec<u8>; 3],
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
    directories: [PrivateDirectory; 3],
    fingerprints: [Digest; 7],
}

impl Current {
    pub(crate) fn pin(root: &Path, uid: u32, files: &Files) -> Option<Self> {
        let open = |name| PrivateDirectory::open(&root.join(name), uid).ok();
        let current = Self {
            directories: [open("config")?, open("reader")?, open("key")?],
            fingerprints: files.fingerprints(),
        };
        current.verify()?;
        Some(current)
    }

    pub(crate) fn verify(&self) -> Option<()> {
        let [config, reader, key] = &self.directories;
        let files = Files::read(config, reader, key)?;
        self.fingerprints
            .iter()
            .zip(files.fingerprints())
            .all(|(a, b)| a.as_ref() == b.as_ref())
            .then_some(())
    }
}

impl Files {
    fn fingerprints(&self) -> [Digest; 7] {
        let [client, mailcow, imap] = &self.credentials;
        [
            self.config.as_slice(),
            &self.grant_key,
            &self.public_key,
            &self.private_key,
            client,
            mailcow,
            imap,
        ]
        .map(|bytes| digest(&SHA256, bytes))
    }

    pub(crate) fn credentials(&self) -> Option<[&str; 3]> {
        let [client, mailcow, imap] = &self.credentials;
        Some([secret(client)?, secret(mailcow)?, secret(imap)?])
    }

    fn read(
        config: &PrivateDirectory,
        reader: &PrivateDirectory,
        key: &PrivateDirectory,
    ) -> Option<Self> {
        const LIMIT: usize = 128 * 1024;
        for pending in [
            ".ponsonby-setup-intent.json",
            ".ponsonby-setup-pending.json",
            ".ponsonby-setup-generic-pending.json",
        ] {
            if config.read_bounded(pending, LIMIT).ok()?.is_some() {
                return None;
            }
        }
        let read = |name| reader.read_bounded(name, LIMIT).ok().flatten();
        let credentials = [
            read("client-secret")?,
            read("mailcow-client-secret")?,
            read("imap-password")?,
        ];
        for bytes in &credentials {
            secret(bytes)?;
        }
        Some(Self {
            config: config.read_bounded("config.json", LIMIT).ok()??,
            grant_key: key.read_bounded("grant.key", 32).ok()??.try_into().ok()?,
            public_key: read("issuer.pem")?,
            private_key: read("issuer-private.pem")?,
            credentials,
        })
    }

    fn identity(&self, root: &Path) -> Option<InstallationIdentity> {
        let mut input = serde_json::Deserializer::from_slice(&self.config);
        let profile: Profile = crate::named_fields(&mut input).ok()?;
        input.end().ok()?;
        profile.identity(root, self)
    }
}

/// Verify local enrollment consistency only. No contact with the providers.
pub fn verify_installed(root: &Path, uid: u32) -> Result<(), GrantUnavailable> {
    load(root, uid).map(|_| ())
}

pub(crate) fn load(
    root: &Path,
    uid: u32,
) -> Result<(InstallationIdentity, Files), GrantUnavailable> {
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
    let directories = ["config", "reader", "key", "grants", "anchor", "sessions"]
        .map(|name| PrivateDirectory::open(&root.join(name), uid))
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;
    for (index, directory) in directories.iter().enumerate() {
        for other in &directories[..index] {
            directory.require_separate(other)?;
        }
    }
    let [config, reader, key, _, _, _] = directories.as_slice() else {
        return Err(GrantUnavailable);
    };
    let files = Files::read(config, reader, key).ok_or(GrantUnavailable)?;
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
    if files != Files::read(config, reader, key).ok_or(GrantUnavailable)? {
        return Err(GrantUnavailable);
    }
    for directory in directories {
        directory.verify()?;
    }
    Ok((enrollment, files))
}
