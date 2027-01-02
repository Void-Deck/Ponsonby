use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ponsonby_mcp::http::passkey_enrollment::{
    Confirmation, EnrollmentAction, EnrollmentLogin, EnrollmentStart, PasskeyStore, Registration,
};
use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom as _, SystemRandom},
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _},
};
use serde_json::{Value, json};
use std::{
    fs::{self, DirBuilder},
    os::unix::fs::{DirBuilderExt as _, MetadataExt as _},
    path::PathBuf,
};

pub(super) const ORIGIN: &str = "https://approve.example.test:8443";
pub(super) const RP: &str = "approve.example.test";
pub(super) const HOLDER_A: &str = "opaque-fictional-mailbox-a";
pub(super) const HOLDER_B: &str = "opaque-fictional-mailbox-b";
pub(super) const BROWSER_A: [u8; 32] = [b'A'; 32];
pub(super) const BROWSER_B: [u8; 32] = [b'B'; 32];
pub(super) const STORE_SECRET: [u8; 32] = [b'S'; 32];
pub(super) const SIGNED_IN: i64 = 20_000;
pub(super) const NOW: i64 = SIGNED_IN + 15;
pub(super) const UP: u8 = 0x01;
pub(super) const UV: u8 = 0x04;
pub(super) const BE: u8 = 0x08;
pub(super) const BS: u8 = 0x10;
pub(super) const AT: u8 = 0x40;
pub(super) const ED: u8 = 0x80;

pub(super) fn owner_a() -> EnrollmentLogin<'static> {
    EnrollmentLogin {
        holder_id: HOLDER_A,
        browser_secret: &BROWSER_A,
        origin: ORIGIN,
        signed_in: SIGNED_IN,
        now: NOW,
    }
}

pub(super) fn owner_b() -> EnrollmentLogin<'static> {
    EnrollmentLogin {
        holder_id: HOLDER_B,
        browser_secret: &BROWSER_B,
        ..owner_a()
    }
}

pub(super) struct StoreDirectory {
    pub(super) path: PathBuf,
    pub(super) uid: u32,
}

impl StoreDirectory {
    pub(super) fn new() -> Self {
        let mut random = [0; 16];
        SystemRandom::new()
            .fill(&mut random)
            .expect("fixture randomness");
        let nonce = u128::from_be_bytes(random);
        let path = std::env::temp_dir().join(format!("ponsonby-passkey-{nonce:032x}"));
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("create private fixture directory");
        let uid = fs::metadata(&path)
            .expect("fixture directory metadata")
            .uid();
        Self { path, uid }
    }

    pub(super) fn initialize(&self) -> PasskeyStore {
        PasskeyStore::initialize(&self.path, self.uid, &STORE_SECRET)
            .expect("initialize passkey store")
    }

    pub(super) fn open(&self) -> PasskeyStore {
        PasskeyStore::open(&self.path, self.uid, &STORE_SECRET).expect("reopen passkey store")
    }
}

impl Drop for StoreDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub(super) fn b64(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub(super) fn string(value: &Value) -> &str {
    value.as_str().expect("WebAuthn option string")
}

pub(super) fn decode(value: &Value) -> Vec<u8> {
    let encoded = string(value);
    let bytes = URL_SAFE_NO_PAD.decode(encoded).expect("base64url option");
    assert_eq!(b64(&bytes), encoded);
    bytes
}

pub(super) fn wire(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).expect("serialize fixture")
}

pub(super) fn client_data(kind: &str, challenge: &Value, origin: &str) -> Value {
    json!({
        "type": kind,
        "challenge": challenge,
        "origin": origin,
        "crossOrigin": false
    })
}

pub(super) fn authenticator_data(rp: &str, flags: u8, counter: u32) -> Vec<u8> {
    let mut bytes = digest(&SHA256, rp.as_bytes()).as_ref().to_vec();
    bytes.push(flags);
    bytes.extend(counter.to_be_bytes());
    bytes
}

pub(super) fn none_attestation(auth_data: &[u8]) -> Vec<u8> {
    // CBOR map of fmt, attStmt and authData with an empty statement.
    let mut bytes = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData".to_vec();
    if let Ok(length) = u8::try_from(auth_data.len()) {
        bytes.extend([0x58, length]);
    } else {
        let length = u16::try_from(auth_data.len()).expect("fixture authData length");
        bytes.push(0x59);
        bytes.extend(length.to_be_bytes());
    }
    bytes.extend(auth_data);
    bytes
}

pub(super) struct Credential {
    pub(super) id: Vec<u8>,
    key: EcdsaKeyPair,
}

impl Credential {
    pub(super) fn new(id: impl Into<Vec<u8>>) -> Self {
        let rng = SystemRandom::new();
        let key = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .expect("generate fixture signing key");
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, key.as_ref(), &rng)
            .expect("read fixture signing key");
        Self { id: id.into(), key }
    }

    pub(super) fn public_key(&self) -> &[u8] {
        self.key.public_key().as_ref()
    }

    pub(super) fn attested_data(&self, rp: &str, flags: u8, counter: u32) -> Vec<u8> {
        let mut bytes = authenticator_data(rp, flags, counter);
        bytes.extend([0; 16]); // AAGUID for none attestation
        let length = u16::try_from(self.id.len()).expect("fixture credential ID length");
        bytes.extend(length.to_be_bytes());
        bytes.extend(&self.id);

        // COSE EC2 key: kty 2, alg -7, crv 1, followed by the two P-256 coordinates.
        let point = self.public_key();
        assert_eq!(point.len(), 65);
        assert_eq!(point[0], 0x04);
        bytes.extend([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
        bytes.extend(&point[1..33]);
        bytes.extend([0x22, 0x58, 0x20]);
        bytes.extend(&point[33..]);
        bytes
    }

    pub(super) fn registration(&self, options: &Value) -> Value {
        self.registration_for(options, ORIGIN, RP)
    }

    pub(super) fn registration_for(&self, options: &Value, origin: &str, rp: &str) -> Value {
        let client = client_data("webauthn.create", &options["challenge"], origin);
        let auth_data = self.attested_data(rp, UP | UV | AT, 0);
        json!({
            "credentialId": b64(&self.id),
            "clientDataJSON": b64(wire(&client)),
            "attestationObject": b64(none_attestation(&auth_data))
        })
    }

    pub(super) fn assertion(&self, request: &Value) -> Value {
        self.assertion_for(request, ORIGIN, RP)
    }

    pub(super) fn assertion_for(&self, request: &Value, origin: &str, rp: &str) -> Value {
        let client = client_data("webauthn.get", &request["challenge"], origin);
        self.signed_assertion(&client, &authenticator_data(rp, UP | UV, 0))
    }

    pub(super) fn signed_assertion(&self, client: &Value, auth_data: &[u8]) -> Value {
        let client = wire(client);
        let mut message = auth_data.to_vec();
        message.extend(digest(&SHA256, &client).as_ref());
        let signature = self
            .key
            .sign(&SystemRandom::new(), &message)
            .expect("sign fixture assertion");
        json!({
            "credentialId": b64(&self.id),
            "clientDataJSON": b64(client),
            "authenticatorData": b64(auth_data),
            "signature": b64(signature.as_ref())
        })
    }
}

pub(super) fn begin_creation(
    store: &PasskeyStore,
    login: EnrollmentLogin<'_>,
    action: EnrollmentAction,
) -> (Registration, Value) {
    match store
        .begin(login, action)
        .expect("start credential creation")
    {
        EnrollmentStart::Create(stage, options) => (stage, options),
        EnrollmentStart::Prove(_, _) => panic!("expected creation options"),
    }
}

pub(super) fn begin_removal(
    store: &PasskeyStore,
    login: EnrollmentLogin<'_>,
) -> (Confirmation, Value) {
    match store
        .begin(login, EnrollmentAction::Remove)
        .expect("start removal")
    {
        EnrollmentStart::Create(_, _) => panic!("expected removal proof options"),
        EnrollmentStart::Prove(stage, options) => (stage, options),
    }
}

pub(super) fn register(
    starting: (Registration, Value),
    login: EnrollmentLogin<'_>,
    credential: &Credential,
) -> (Confirmation, Value) {
    let (stage, options) = starting;
    stage
        .register(login, &wire(&credential.registration(&options)))
        .expect("register fixture credential")
}

pub(super) fn enroll(
    store: &PasskeyStore,
    login: fn() -> EnrollmentLogin<'static>,
    credential: &Credential,
) {
    let (stage, options) = register(
        begin_creation(store, login(), EnrollmentAction::Enroll),
        login(),
        credential,
    );
    let body = json!({ "newCredential": credential.assertion(&options["newCredential"]) });
    store
        .confirm(stage, login(), &wire(&body))
        .expect("prove fixture credential");
}

pub(super) fn assert_request(options: &Value, credential: &Credential) {
    assert_eq!(decode(&options["challenge"]).len(), 32);
    assert_eq!(options["rpId"], RP);
    assert_eq!(options["userVerification"], "required");
    let allowed = options["allowCredentials"].as_array().expect("allowlist");
    assert_eq!(allowed.len(), 1);
    assert_eq!(allowed[0]["type"], "public-key");
    assert_eq!(decode(&allowed[0]["id"]), credential.id);
}
