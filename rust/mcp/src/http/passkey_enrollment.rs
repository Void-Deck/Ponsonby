// SPDX-License-Identifier: AGPL-3.0-only

//! Passkey management after a verified mailbox-owner sign-in.
//! The HTTP adapter owns login, CSRF and the lifecycle of pending stages.

mod attestation;
mod page;
mod store;

pub use page::{
    EnrollmentPage, EnrollmentPageStep, PASSKEY_BODY_LIMIT, PASSKEY_PATH, PASSKEY_VIEW_HEADER,
};
pub use store::{Pairing, PasskeyStore};

use base64::prelude::{BASE64_URL_SAFE_NO_PAD as URL64, Engine as _};
use ring::rand::{self, SystemRandom};
use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;

use crate::outbox::approval::{
    ApprovalError,
    passkey::{CredentialAssertion, Passkey, Registration as AssertionRegistration, dns_host},
};

pub(super) const WINDOW_SECONDS: i64 = 300;

#[derive(Clone, Copy)]
pub struct EnrollmentLogin<'a> {
    /// Opaque holder identity from the verified account, never a form field.
    pub holder_id: &'a str,
    /// Private per-login random value. The adapter reauthenticates each request.
    pub browser_secret: &'a [u8; 32],
    /// Canonical origin from deployment configuration, never HTTP headers.
    pub origin: &'a str,
    pub signed_in: i64,
    pub now: i64,
}

impl EnrollmentLogin<'_> {
    fn rp_id(self) -> Result<String, ApprovalError> {
        if self.holder_id.is_empty()
            || self.holder_id.len() > 512
            || self.holder_id.chars().any(char::is_control)
            || self.browser_secret == &[0; 32]
            || self.signed_in < 0
            || self.now < self.signed_in
        {
            return Err(ApprovalError::Denied);
        }
        if self.now - self.signed_in >= WINDOW_SECONDS {
            return Err(ApprovalError::Closed);
        }
        dns_host(self.origin).ok_or(ApprovalError::Denied)
    }
}

struct Authority {
    holder: String,
    secret: [u8; 32],
    origin: String,
    signed_in: i64,
    observed: i64,
}

impl Authority {
    fn new(login: EnrollmentLogin<'_>) -> Self {
        Self {
            holder: login.holder_id.to_owned(),
            secret: *login.browser_secret,
            origin: login.origin.to_owned(),
            signed_in: login.signed_in,
            observed: login.now,
        }
    }

    fn check(&mut self, login: EnrollmentLogin<'_>) -> Result<String, ApprovalError> {
        let rp = login.rp_id()?;
        if login.holder_id != self.holder
            || login.origin != self.origin
            || login.signed_in != self.signed_in
            || !bool::from(self.secret.ct_eq(login.browser_secret))
        {
            return Err(ApprovalError::Denied);
        }
        if login.now < self.observed {
            return Err(ApprovalError::Closed);
        }
        self.observed = login.now;
        Ok(rp)
    }
}

pub enum EnrollmentAction {
    Enroll,
    Replace,
    Remove,
}

pub enum EnrollmentStart {
    Create(Registration, Value),
    Prove(Confirmation, Value),
}

struct PairingVersion {
    ceremony_epoch: String,
    generation: Option<String>,
}

struct CeremonyBinding {
    authority: Authority,
    ceremony_epoch: String,
    expected_pairing_generation: Option<String>,
}

pub struct Registration {
    binding: CeremonyBinding,
    challenge: String,
    user_handle: [u8; 32],
    previous: Option<Credential>,
}

pub struct Confirmation {
    binding: CeremonyBinding,
    change: Change,
}

enum Change {
    Enroll(ExpectedAssertion),
    Replace {
        current: ExpectedAssertion,
        new: ExpectedAssertion,
    },
    Remove(ExpectedAssertion),
}

struct ExpectedAssertion {
    credential: Credential,
    challenge: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    id: Vec<u8>,
    handle: Vec<u8>,
    origin: String,
    backup_eligible: bool,
    key: Vec<u8>,
}

impl Credential {
    fn as_passkey(&self) -> Passkey<'_> {
        Passkey {
            credential_id: &self.id,
            user_handle: &self.handle,
            origin: &self.origin,
            top_origin: None,
            backup_eligible: self.backup_eligible,
        }
    }

    fn shares_identity(&self, other: &Self) -> bool {
        self.id == other.id || self.key == other.key
    }
}

impl PasskeyStore {
    pub fn begin(
        &self,
        login: EnrollmentLogin<'_>,
        action: EnrollmentAction,
    ) -> Result<EnrollmentStart, ApprovalError> {
        self.begin_change(login, action, None)
    }

    fn begin_change(
        &self,
        login: EnrollmentLogin<'_>,
        action: EnrollmentAction,
        viewed_pairing: Option<&PairingVersion>,
    ) -> Result<EnrollmentStart, ApprovalError> {
        let rp = login.rp_id()?;
        let (ceremony_epoch, expected_pairing_generation, previous) = self.current(login)?;
        if viewed_pairing.is_some_and(|view| {
            view.ceremony_epoch != ceremony_epoch || view.generation != expected_pairing_generation
        }) {
            return Err(ApprovalError::Changed);
        }
        let binding = CeremonyBinding {
            authority: Authority::new(login),
            ceremony_epoch,
            expected_pairing_generation,
        };
        match (action, previous) {
            (EnrollmentAction::Enroll, None) => Registration::begin(binding, &rp, None),
            (EnrollmentAction::Replace, Some(current)) => {
                Registration::begin(binding, &rp, Some(current))
            }
            (EnrollmentAction::Remove, Some(current)) => {
                let confirmation = Confirmation {
                    binding,
                    change: Change::Remove(ExpectedAssertion::new(current)?),
                };
                let options = confirmation.options(&rp);
                Ok(EnrollmentStart::Prove(confirmation, options))
            }
            _ => Err(ApprovalError::Denied),
        }
    }

    pub fn confirm(
        &self,
        mut confirmation: Confirmation,
        login: EnrollmentLogin<'_>,
        response: &[u8],
    ) -> Result<(), ApprovalError> {
        confirmation.binding.authority.check(login)?;
        let assertions = object(response, 16384)?;
        let credential = confirmation.change.verify(assertions)?;
        self.commit(login, confirmation.binding, credential)
    }
}

impl Registration {
    fn begin(
        binding: CeremonyBinding,
        rp: &str,
        previous: Option<Credential>,
    ) -> Result<EnrollmentStart, ApprovalError> {
        let challenge = URL64.encode(random()?);
        let user_handle = random()?;
        let exclude: Vec<Value> = previous
            .iter()
            .map(|key| json!({"type": "public-key", "id": key.as_passkey().id()}))
            .collect();
        let options = json!({
            "challenge": challenge,
            "rp": {"id": rp, "name": "Ponsonby"},
            "user": {
                "id": URL64.encode(user_handle),
                "name": "Ponsonby mailbox",
                "displayName": "Ponsonby mailbox"
            },
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
            "authenticatorSelection": {"residentKey": "required", "userVerification": "required"},
            "attestation": "none",
            "excludeCredentials": exclude,
            "timeout": 90000
        });
        Ok(EnrollmentStart::Create(
            Self {
                binding,
                challenge,
                user_handle,
                previous,
            },
            options,
        ))
    }

    pub fn register(
        mut self,
        login: EnrollmentLogin<'_>,
        response: &[u8],
    ) -> Result<(Confirmation, Value), ApprovalError> {
        let rp = self.binding.authority.check(login)?;
        let pending = attestation::read(
            &rp,
            login.origin,
            &self.challenge,
            self.user_handle,
            response,
        )?;
        let change = match self.previous {
            Some(current) if current.shares_identity(&pending) => {
                return Err(ApprovalError::Denied);
            }
            Some(current) => Change::Replace {
                current: ExpectedAssertion::new(current)?,
                new: ExpectedAssertion::new(pending)?,
            },
            None => Change::Enroll(ExpectedAssertion::new(pending)?),
        };
        let confirmation = Confirmation {
            binding: self.binding,
            change,
        };
        let options = confirmation.options(&rp);
        Ok((confirmation, options))
    }
}

impl Confirmation {
    fn options(&self, rp: &str) -> Value {
        match &self.change {
            Change::Enroll(new) => json!({"newCredential": new.options(rp)}),
            Change::Replace { current, new } => json!({
                "currentCredential": current.options(rp),
                "newCredential": new.options(rp)
            }),
            Change::Remove(current) => json!({"currentCredential": current.options(rp)}),
        }
    }
}

impl Change {
    fn verify(self, assertions: SubmittedAssertions) -> Result<Option<Credential>, ApprovalError> {
        match (
            self,
            assertions.current_credential,
            assertions.new_credential,
        ) {
            (Self::Enroll(new), None, Some(assertion)) => new.verify(assertion).map(Some),
            (Self::Replace { current, new }, Some(current_assertion), Some(new_assertion)) => {
                current.verify(current_assertion)?;
                new.verify(new_assertion).map(Some)
            }
            (Self::Remove(current), Some(assertion), None) => {
                current.verify(assertion)?;
                Ok(None)
            }
            _ => Err(ApprovalError::Denied),
        }
    }
}

impl ExpectedAssertion {
    fn new(credential: Credential) -> Result<Self, ApprovalError> {
        Ok(Self {
            credential,
            challenge: URL64.encode(random()?),
        })
    }

    fn options(&self, rp: &str) -> Value {
        json!({
            "challenge": self.challenge,
            "rpId": rp,
            "allowCredentials": [{"type": "public-key", "id": self.credential.as_passkey().id()}],
            "userVerification": "required",
            "timeout": 90000
        })
    }

    fn verify(self, assertion: CredentialAssertion) -> Result<Credential, ApprovalError> {
        AssertionRegistration::new(&self.credential.key, self.credential.as_passkey())
            .verify_assertion(&self.challenge, assertion)?;
        Ok(self.credential)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SubmittedAssertions {
    #[serde(default, deserialize_with = "assertion_object")]
    current_credential: Option<CredentialAssertion>,
    #[serde(default, deserialize_with = "assertion_object")]
    new_credential: Option<CredentialAssertion>,
}

fn assertion_object<'de, D: Deserializer<'de>>(
    input: D,
) -> Result<Option<CredentialAssertion>, D::Error> {
    struct Visitor;
    impl<'de> de::Visitor<'de> for Visitor {
        type Value = Option<CredentialAssertion>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a passkey assertion object")
        }

        fn visit_map<M: de::MapAccess<'de>>(self, fields: M) -> Result<Self::Value, M::Error> {
            CredentialAssertion::deserialize(de::value::MapAccessDeserializer::new(fields))
                .map(Some)
        }
    }
    input.deserialize_map(Visitor)
}

fn object<'a, T: Deserialize<'a>>(bytes: &'a [u8], limit: usize) -> Result<T, ApprovalError> {
    if bytes.len() > limit || !bytes.trim_ascii_start().starts_with(b"{") {
        return Err(ApprovalError::Denied);
    }
    serde_json::from_slice(bytes).map_err(|_| ApprovalError::Denied)
}

pub(super) fn random() -> Result<[u8; 32], ApprovalError> {
    rand::generate(&SystemRandom::new())
        .map(|value| value.expose())
        .map_err(|_| ApprovalError::Unavailable)
}
