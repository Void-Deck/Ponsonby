// SPDX-License-Identifier: AGPL-3.0-only

use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use rustls::pki_types::{SubjectPublicKeyInfoDer, pem::PemObject};
use serde::{Deserialize, de::DeserializeOwned};
use webpki::{RawPublicKeyEntity, ring::RSA_PKCS1_2048_8192_SHA256};

use super::{Access, INTERACTIVE, Issuer, opaque_id};

pub(super) enum Purpose {
    Read,
    Revoke,
}

pub(crate) enum AccessValidity {
    Current(Access),
    Expired,
}

// This issuer has exactly one protected header profile. In particular,
// there are no key selectors, unencoded payloads or critical extensions.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    alg: String,
    typ: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    Single(String),
    Singleton([String; 1]),
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: Audience,
    client_id: String,
    scope: String,
    jti: String,
    #[serde(deserialize_with = "unix_seconds")]
    iat: i64,
    #[serde(deserialize_with = "unix_seconds")]
    exp: i64,
    // Missing is allowed. Explicit null is not a NumericDate.
    #[serde(default, deserialize_with = "not_before")]
    nbf: Option<i64>,
}

fn unix_seconds<'de, D: serde::Deserializer<'de>>(input: D) -> Result<i64, D::Error> {
    crate::protocol::safe_integer(f64::deserialize(input)?)
        .ok_or_else(|| serde::de::Error::custom("expected whole Unix seconds"))
}

fn not_before<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Option<i64>, D::Error> {
    unix_seconds(input).map(Some)
}

impl Issuer<'_> {
    pub(super) fn signed_access(&self, token: &str, now: i64, purpose: Purpose) -> Option<Access> {
        let (subject, access) = self.verified_claims(token, now, purpose)?;
        (subject == self.subject).then_some(access)
    }

    /// The caller must bind the authenticated subject to its active session
    /// record before selecting a mailbox or withdrawing a token.
    pub(super) fn verified_claims(
        &self,
        token: &str,
        now: i64,
        purpose: Purpose,
    ) -> Option<(String, Access)> {
        let (subject, validity) = self.authenticated_claims(token, now, purpose)?;
        match validity {
            AccessValidity::Current(access) => Some((subject, access)),
            AccessValidity::Expired => None,
        }
    }

    /// Authenticate the enrolled JWT profile before reporting expiry.
    pub(super) fn authenticated_claims(
        &self,
        token: &str,
        now: i64,
        purpose: Purpose,
    ) -> Option<(String, AccessValidity)> {
        if now <= 0
            || self.issuer.is_empty()
            || self.subject.is_empty()
            || self.resource.is_empty()
            || self.client_id.is_empty()
        {
            return None;
        }
        let (signed, signature) = token.rsplit_once('.')?;
        let (header, payload) = signed.split_once('.')?;
        let header: Header = object(header)?;
        let valid_type = header.typ.eq_ignore_ascii_case("at+jwt")
            || header.typ.eq_ignore_ascii_case("application/at+jwt");
        if header.alg != "RS256" || !valid_type {
            return None;
        }

        let signature = BASE64_URL_SAFE_NO_PAD.decode(signature).ok()?;
        self.verify_signature(signed.as_bytes(), &signature)?;
        let claims: Claims = object(payload)?;
        claims.for_issuer(self, now, purpose)
    }

    pub(super) fn verify_signature(&self, signed: &[u8], signature: &[u8]) -> Option<()> {
        let mut keys = SubjectPublicKeyInfoDer::pem_slice_iter(self.public_key_pem);
        let key = keys.next()?.ok()?;
        if keys.next().is_some() {
            return None;
        }
        RawPublicKeyEntity::try_from(&key)
            .ok()?
            .verify_signature(RSA_PKCS1_2048_8192_SHA256, signed, signature)
            .ok()
    }
}

impl Claims {
    fn for_issuer(
        self,
        issuer: &Issuer<'_>,
        now: i64,
        purpose: Purpose,
    ) -> Option<(String, AccessValidity)> {
        if self.iss != issuer.issuer || self.sub.is_empty() || self.client_id != issuer.client_id {
            return None;
        }
        let audience = match (&self.aud, &purpose) {
            (Audience::Single(value), Purpose::Read | Purpose::Revoke) => value,
            (Audience::Singleton([value]), Purpose::Read) => value,
            (Audience::Singleton(_), Purpose::Revoke) => return None,
        };
        let interactive = self.scope.split(' ').any(|scope| scope == INTERACTIVE);
        if audience != issuer.resource || !interactive || !opaque_id(&self.jti) {
            return None;
        }

        // The bundled issuer generates 32 random bytes per ID. Membership
        // also accepts the older range, but withdrawal requires an issued ID.
        let valid_id_length = match purpose {
            Purpose::Read => (16..=128).contains(&self.jti.len()),
            Purpose::Revoke => self.jti.len() == 43,
        };
        if !valid_id_length || self.nbf.is_some_and(|start| start > now) {
            return None;
        }
        // A backward clock adjustment blocks reads. The credential can
        // still be withdrawn so it cannot regain access when time recovers.
        if matches!(purpose, Purpose::Read) && self.iat > now {
            return None;
        }
        let starts = self.iat.max(self.nbf.unwrap_or(self.iat));
        if now >= self.exp {
            return (self.exp > 0 && starts < self.exp)
                .then_some((self.sub, AccessValidity::Expired));
        }
        Some((
            self.sub,
            AccessValidity::Current(Access {
                id: self.jti,
                starts,
                expires: self.exp,
            }),
        ))
    }
}

fn object<T: DeserializeOwned>(segment: &str) -> Option<T> {
    let bytes = BASE64_URL_SAFE_NO_PAD.decode(segment).ok()?;
    // Serde also accepts a positional array for a struct by default.
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}
