// SPDX-License-Identifier: AGPL-3.0-only

//! The operator commands and read-only installation check must derive the same
//! identities from the same registration, in the original field order.

pub(crate) mod installed;
pub use installed::{
    EXTERNAL_INSTALLATION_KEY_FILE, ExternalInstallationKey, InstallationKeyStorage,
    set_installation_key_storage, verify_installation_key, verify_installed,
};

use ring::{
    aead::AES_256_GCM,
    digest::{SHA256, digest},
    hkdf::{HKDF_SHA256, Salt},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fmt::Write;
use url::Url;

use super::GrantMutationError;
use crate::session_ledger::SERVER_HOLDER;

#[derive(Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(try_from = "u8")]
enum InstallationSchema {
    #[default]
    Mailbox,
    Server,
}

impl TryFrom<u8> for InstallationSchema {
    type Error = &'static str;

    fn try_from(version: u8) -> Result<Self, Self::Error> {
        match version {
            2 => Ok(Self::Server),
            _ => Err("Unsupported installation schema."),
        }
    }
}

// The legacy schema requires these fields and the server schema omits them.
// In either schema a field explicitly set to null is malformed.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    input: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(input).map(Some)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstallationIdentity {
    #[serde(default)]
    schema: InstallationSchema,
    pub(crate) owner_id: String,
    pub(crate) connection_id: String,
    pub(crate) mailbox_id: String,
    pub(crate) issuer: String,
    pub(crate) resource: String,
    pub(crate) subject: String,
    pub(crate) client_id: String,
    pub(crate) imap_host: String,
    pub(crate) imap_port: u16,
    pub(crate) imap_server_name: String,
    #[serde(default, deserialize_with = "present")]
    mailbox: Option<String>,
    pub(crate) mailcow_origin: String,
    #[serde(default, deserialize_with = "present")]
    mailcow_owner: Option<String>,
    pub(crate) mailcow_client_id: String,
    pub(crate) redirect_uri: String,
    signing_key_fingerprint: String,
}

impl InstallationIdentity {
    pub fn connection_id(&self) -> &str {
        &self.connection_id
    }
    pub fn mailbox_id(&self) -> &str {
        &self.mailbox_id
    }
    pub fn mailbox(&self) -> &str {
        match self.schema {
            InstallationSchema::Mailbox => self.mailbox.as_deref().unwrap_or_default(),
            InstallationSchema::Server => SERVER_HOLDER,
        }
    }
    pub fn mailcow_owner(&self) -> &str {
        match self.schema {
            InstallationSchema::Mailbox => self.mailcow_owner.as_deref().unwrap_or_default(),
            InstallationSchema::Server => SERVER_HOLDER,
        }
    }

    pub fn is_server_wide(&self) -> bool {
        self.schema == InstallationSchema::Server
    }

    pub fn bindings(&self) -> Option<StoreBindings> {
        let grant = self.store_binding()?;
        let session = hash(&["ponsonby/sign-in/v1", &grant, &self.signing_key_fingerprint])?;
        Some(StoreBindings { grant, session })
    }

    fn store_binding(&self) -> Option<String> {
        let domain = match self.schema {
            InstallationSchema::Mailbox => {
                if self.mailbox() == SERVER_HOLDER || self.mailcow_owner() == SERVER_HOLDER {
                    return None;
                }
                "ponsonby/inbox-grant/v1"
            }
            InstallationSchema::Server => {
                if self.mailbox.is_some() || self.mailcow_owner.is_some() {
                    return None;
                }
                "ponsonby/inbox-grant/v2"
            }
        };
        if [
            self.owner_id.as_str(),
            &self.connection_id,
            &self.mailbox_id,
            &self.issuer,
            &self.resource,
            &self.subject,
            &self.client_id,
            &self.imap_host,
            &self.imap_server_name,
            self.mailbox(),
            &self.mailcow_origin,
            self.mailcow_owner(),
            &self.mailcow_client_id,
            &self.redirect_uri,
        ]
        .into_iter()
        .any(|field| {
            field.is_empty()
                || field.encode_utf16().count() > 1024
                || field.bytes().any(|b| b.is_ascii_control())
        }) || self.imap_port == 0
            || self.issuer == self.mailcow_origin
            || self.subject.len() > 128
            || !self
                .subject
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            || !self.issuer_is_valid()
            || self.signing_key_fingerprint.len() != 64
            || !self
                .signing_key_fingerprint
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return None;
        }
        hash(&json!([
            domain,
            self.owner_id,
            self.connection_id,
            self.mailbox_id,
            "INBOX",
            self.issuer,
            self.resource,
            self.subject,
            self.client_id,
            self.imap_host,
            self.imap_port,
            self.imap_server_name,
            self.mailbox(),
            "mailcow",
            self.mailcow_origin,
            self.mailcow_owner(),
            self.mailcow_client_id,
            self.redirect_uri,
        ]))
    }

    fn issuer_is_valid(&self) -> bool {
        for value in [&self.issuer, &self.mailcow_origin] {
            let Some(url) = https(value) else {
                return false;
            };
            if url.origin().ascii_serialization() != *value {
                return false;
            }
        }
        let Some(resource) = https(&self.resource) else {
            return false;
        };
        let Some(redirect) = https(&self.redirect_uri) else {
            return false;
        };
        resource.query().is_none()
            && (resource.as_str() == self.resource
                || resource.origin().ascii_serialization() == self.resource)
            && redirect.as_str() == self.redirect_uri
            && !redirect.query_pairs().any(|(key, _)| {
                matches!(
                    key.as_ref(),
                    "code" | "error" | "error_description" | "iss" | "state"
                )
            })
    }
}

fn https(value: &str) -> Option<Url> {
    let url = Url::parse(value).ok()?;
    (url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none())
    .then_some(url)
}

fn hash(value: &impl Serialize) -> Option<String> {
    let bytes = serde_json::to_vec(value).ok()?;
    sha256_hex(&bytes)
}

fn sha256_hex(bytes: &[u8]) -> Option<String> {
    let mut hex = String::with_capacity(64);
    for byte in digest(&SHA256, bytes).as_ref() {
        write!(hex, "{byte:02x}").ok()?;
    }
    Some(hex)
}

pub struct StoreBindings {
    grant: String,
    session: String,
}

impl StoreBindings {
    pub fn grant(&self) -> &str {
        &self.grant
    }
    pub fn session(&self) -> &str {
        &self.session
    }

    pub fn mail_key(&self, grant_key: &[u8; 32]) -> Result<[u8; 32], GrantMutationError> {
        Self::derive(grant_key, &self.session, b"ponsonby/sign-in/mail-policy/v1")
    }

    pub(crate) fn reference_key(
        &self,
        grant_key: &[u8; 32],
    ) -> Result<[u8; 32], GrantMutationError> {
        Self::derive(
            grant_key,
            &self.grant,
            b"ponsonby/mailbox-holder/inbox-reference/v1",
        )
    }

    fn derive(
        grant_key: &[u8; 32],
        binding: &str,
        domain: &[u8],
    ) -> Result<[u8; 32], GrantMutationError> {
        let secret = Salt::new(HKDF_SHA256, binding.as_bytes()).extract(grant_key);
        let info = [domain];
        let key = secret
            .expand(&info, &AES_256_GCM)
            .map_err(|_| GrantMutationError::Unavailable)?;
        let mut bytes = [0; 32];
        key.fill(&mut bytes)
            .map_err(|_| GrantMutationError::Unavailable)?;
        Ok(bytes)
    }
}
