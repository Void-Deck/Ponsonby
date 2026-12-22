// SPDX-License-Identifier: AGPL-3.0-only

//! The enrolled issuer has one fixed signing profile. Never select keys from input.

use base64::prelude::{BASE64_URL_SAFE_NO_PAD as URL, Engine as _};
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{RSA_PKCS1_SHA256, RsaKeyPair},
};
use rustls::pki_types::{PrivatePkcs8KeyDer, pem::PemObject};
use serde::Deserialize;
use serde_json::json;

use super::Issuer;

pub(crate) struct SigningKey(RsaKeyPair);

pub(crate) fn fresh_id() -> Option<String> {
    let mut bytes = [0u8; 32];
    SystemRandom::new().fill(&mut bytes).ok()?;
    Some(URL.encode(bytes))
}

impl SigningKey {
    pub(crate) fn deserialize<'de, D: serde::Deserializer<'de>>(
        input: D,
    ) -> Result<Option<SigningKey>, D::Error> {
        let pem = String::deserialize(input)?;
        let key = SigningKey::parse(&pem)
            .ok_or_else(|| serde::de::Error::custom("invalid signing key"))?;
        Ok(Some(key))
    }

    pub(crate) fn parse(pem: &str) -> Option<Self> {
        let pem = pem.trim();
        if !pem.starts_with("-----BEGIN PRIVATE KEY-----")
            || !pem.ends_with("-----END PRIVATE KEY-----")
            || pem.matches("-----BEGIN ").count() != 1
        {
            return None;
        }
        let der = PrivatePkcs8KeyDer::from_pem_slice(pem.as_bytes()).ok()?;
        Some(Self(RsaKeyPair::from_pkcs8(der.secret_pkcs8_der()).ok()?))
    }

    fn sign(&self, input: &[u8]) -> Option<Vec<u8>> {
        let mut bytes = vec![0; self.0.public().modulus_len()];
        self.0
            .sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), input, &mut bytes)
            .ok()?;
        Some(bytes)
    }

    pub(crate) fn check(&self, issuer: &Issuer<'_>) -> Option<()> {
        let probe = b"ponsonby/sign-in/signing-key/v1";
        issuer.verify_signature(probe, &self.sign(probe)?)
    }

    pub(crate) fn access(
        &self,
        issuer: &Issuer<'_>,
        scope: &str,
        id: &str,
        issued: i64,
        expiry: i64,
    ) -> Option<String> {
        let header = URL.encode(br#"{"alg":"RS256","typ":"at+jwt"}"#);
        let claims = json!({
            "iss":issuer.issuer, "sub":issuer.subject, "aud":issuer.resource,
            "client_id":issuer.client_id, "scope":scope, "jti":id, "iat":issued, "exp":expiry
        });
        let signed = format!("{header}.{}", URL.encode(claims.to_string()));
        let signature = self.sign(signed.as_bytes())?;
        let token = format!("{signed}.{}", URL.encode(signature));
        issuer.signed_access(&token, issued, super::signed_access::Purpose::Read)?;
        Some(token)
    }
}
