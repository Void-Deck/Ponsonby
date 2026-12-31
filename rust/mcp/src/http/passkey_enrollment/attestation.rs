// SPDX-License-Identifier: AGPL-3.0-only

//! Accept only the declared WebAuthn none-attestation and ES256 profile.

use base64::prelude::{BASE64_URL_SAFE_NO_PAD as URL64, Engine as _};
use minicbor::Decoder;
use ring::{
    agreement::{ECDH_P256, EphemeralPrivateKey, UnparsedPublicKey, agree_ephemeral},
    digest::{SHA256, digest},
    rand::SystemRandom,
};
use serde::Deserialize;

use super::{ApprovalError, Credential, object};
use crate::outbox::approval::passkey::check_client_data;

const PRESENCE: u8 = 0x01;
const VERIFIED: u8 = 0x04;
const ELIGIBLE: u8 = 0x08;
const BACKED_UP: u8 = 0x10;
const ATTESTED: u8 = 0x40;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Attestation {
    credential_id: String,
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    attestation_object: String,
}

pub(super) fn read(
    rp: &str,
    origin: &str,
    challenge: &str,
    user_handle: [u8; 32],
    response: &[u8],
) -> Result<Credential, ApprovalError> {
    let response: Attestation = object(response, 8192)?;
    let client = decode(&response.client_data_json)?;
    check_client_data(&client, "webauthn.create", challenge, origin, None)?;
    let object = decode(&response.attestation_object)?;
    let auth = authenticator_data(&object).ok_or(ApprovalError::Denied)?;
    let (id, key, backup_eligible) = credential_data(auth, rp).ok_or(ApprovalError::Denied)?;
    if response.credential_id != URL64.encode(id) {
        return Err(ApprovalError::Denied);
    }
    // Ring validates the imported point before agreement. Discard the shared value.
    let ephemeral = EphemeralPrivateKey::generate(&ECDH_P256, &SystemRandom::new())
        .map_err(|_| ApprovalError::Unavailable)?;
    let candidate = UnparsedPublicKey::new(&ECDH_P256, &key);
    agree_ephemeral(ephemeral, &candidate, |_| ()).map_err(|_| ApprovalError::Denied)?;
    Ok(Credential {
        id: id.to_vec(),
        handle: user_handle.to_vec(),
        origin: origin.to_owned(),
        backup_eligible,
        key: key.to_vec(),
    })
}

fn decode(text: &str) -> Result<Vec<u8>, ApprovalError> {
    URL64.decode(text).map_err(|_| ApprovalError::Denied)
}

fn authenticator_data(bytes: &[u8]) -> Option<&[u8]> {
    let mut input = Decoder::new(bytes);
    if input.map().ok()? != Some(3) {
        return None;
    }
    let mut format = false;
    let mut statement = false;
    let mut auth = None;
    for _ in 0..3 {
        match input.str().ok()? {
            "fmt" if !format && input.str().ok()? == "none" => format = true,
            "attStmt" if !statement && input.map().ok()? == Some(0) => statement = true,
            "authData" if auth.is_none() => auth = Some(input.bytes().ok()?),
            _ => return None,
        }
    }
    if !format || !statement || input.position() != bytes.len() {
        return None;
    }
    auth
}

fn credential_data<'a>(auth: &'a [u8], rp: &str) -> Option<(&'a [u8], [u8; 65], bool)> {
    const REQUIRED: u8 = PRESENCE | VERIFIED | ATTESTED;
    const ALLOWED: u8 = REQUIRED | ELIGIBLE | BACKED_UP;
    // The WebAuthn header is followed by a 16 byte AAGUID and the ID length.
    let (header, attested) = auth.split_at_checked(55)?;
    let flags = header[32];
    let eligible = flags & ELIGIBLE != 0;
    if &header[..32] != digest(&SHA256, rp.as_bytes()).as_ref()
        || flags & REQUIRED != REQUIRED
        || flags & !ALLOWED != 0
        || (!eligible && flags & BACKED_UP != 0)
        || header[33..37] != [0; 4]
    {
        return None;
    }
    let id_len = u16::from_be_bytes([header[53], header[54]]);
    if !(1..=1023).contains(&id_len) {
        return None;
    }
    let (id, cose) = attested.split_at_checked(id_len.into())?;
    Some((id, cose_key(cose)?, eligible))
}

fn cose_key(bytes: &[u8]) -> Option<[u8; 65]> {
    let mut input = Decoder::new(bytes);
    if input.map().ok()? != Some(5) {
        return None;
    }
    let mut kind = false;
    let mut algorithm = false;
    let mut curve = false;
    let mut x = None;
    let mut y = None;
    for _ in 0..5 {
        match input.i8().ok()? {
            1 if !kind && input.i8().ok()? == 2 => kind = true, // EC2
            3 if !algorithm && input.i8().ok()? == -7 => algorithm = true, // ES256
            -1 if !curve && input.i8().ok()? == 1 => curve = true, // P-256
            -2 if x.is_none() => x = Some(input.bytes().ok()?),
            -3 if y.is_none() => y = Some(input.bytes().ok()?),
            _ => return None,
        };
    }
    let (x, y) = (x?, y?);
    if !kind
        || !algorithm
        || !curve
        || input.position() != bytes.len()
        || x.len() != 32
        || y.len() != 32
    {
        return None;
    }
    let mut key = [4; 65];
    key[1..33].copy_from_slice(x);
    key[33..].copy_from_slice(y);
    Some(key)
}
