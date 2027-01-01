use super::fixture::*;
use ponsonby_mcp::http::passkey_enrollment::{EnrollmentAction, EnrollmentLogin, PasskeyStore};
use serde_json::json;
use std::{
    fs,
    os::unix::fs::{MetadataExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
};

#[test]
fn enrollment_exposes_opaque_options_and_persists_only_after_possession_proof() {
    let directory = StoreDirectory::new();
    let store = directory.initialize();
    let credential = Credential::new([1, 2, 3, 4]);
    assert!(
        store
            .pairing(owner_a())
            .expect("lookup before registration")
            .is_none()
    );
    assert!(store.begin(owner_a(), EnrollmentAction::Replace).is_err());
    assert!(store.begin(owner_a(), EnrollmentAction::Remove).is_err());

    let (stage, creation) = begin_creation(&store, owner_a(), EnrollmentAction::Enroll);
    let (_, other_creation) = begin_creation(&store, owner_a(), EnrollmentAction::Enroll);
    assert_eq!(creation["rp"]["id"], RP);
    assert_eq!(creation["attestation"], "none");
    assert_eq!(
        creation["authenticatorSelection"]["userVerification"],
        "required"
    );
    assert_eq!(
        creation["pubKeyCredParams"],
        json!([{ "type": "public-key", "alg": -7 }])
    );
    assert_eq!(decode(&creation["user"]["id"]).len(), 32);
    assert_eq!(decode(&creation["challenge"]).len(), 32);
    assert_ne!(creation["user"]["id"], other_creation["user"]["id"]);
    assert_ne!(creation["challenge"], other_creation["challenge"]);
    let encoded_secret = b64(BROWSER_A);
    assert!(!creation.to_string().contains(HOLDER_A));
    assert!(!creation.to_string().contains(&encoded_secret));
    assert!(
        !creation
            .to_string()
            .contains(std::str::from_utf8(&BROWSER_A).expect("ASCII fixture"))
    );

    let (confirmation, confirmation_options) =
        register((stage, creation.clone()), owner_a(), &credential);
    assert!(confirmation_options.get("currentCredential").is_none());
    let request = &confirmation_options["newCredential"];
    assert_request(request, &credential);
    assert_ne!(creation["challenge"], request["challenge"]);
    assert!(!confirmation_options.to_string().contains(HOLDER_A));
    assert!(!confirmation_options.to_string().contains(&encoded_secret));
    assert!(
        directory
            .open()
            .pairing(owner_a())
            .expect("lookup pending registration")
            .is_none()
    );

    let mut proof = credential.assertion(request);
    proof["userHandle"] = creation["user"]["id"].clone();
    store
        .confirm(
            confirmation,
            owner_a(),
            &wire(&json!({ "newCredential": proof })),
        )
        .expect("finish verified enrollment");
    let pairing = store
        .pairing(owner_a())
        .expect("lookup pairing")
        .expect("enrolled pairing");
    assert_eq!(pairing.public_key(), credential.public_key());
    let generation = pairing.generation().to_owned();
    assert!(!generation.is_empty());
    assert!(store.begin(owner_a(), EnrollmentAction::Enroll).is_err());
    drop(store);

    let reopened = directory.open();
    let pairing = reopened
        .pairing(owner_a())
        .expect("lookup after reopen")
        .expect("persisted pairing");
    assert_eq!(pairing.public_key(), credential.public_key());
    assert_eq!(pairing.generation(), generation);
    assert!(
        reopened
            .pairing(owner_b())
            .expect("second mailbox lookup")
            .is_none()
    );

    let different_origin = EnrollmentLogin {
        origin: "https://approve.example.test:9443",
        ..owner_a()
    };
    if let Ok(pairing) = reopened.pairing(different_origin) {
        assert!(pairing.is_none(), "pairing cannot cross origins");
    }
}

#[test]
fn replacement_requires_both_keys_and_rotates_the_pairing_generation() {
    let directory = StoreDirectory::new();
    let store = directory.initialize();
    let current = Credential::new([5, 6, 7, 8]);
    let replacement = Credential::new([9, 10, 11, 12]);
    enroll(&store, owner_a, &current);
    let original_generation = store
        .pairing(owner_a())
        .expect("lookup")
        .expect("original pairing")
        .generation()
        .to_owned();

    for rejected in [
        "missing current proof",
        "swapped challenges",
        "wrong current key",
    ] {
        let (confirmation, options) = register(
            begin_creation(&store, owner_a(), EnrollmentAction::Replace),
            owner_a(),
            &replacement,
        );
        let new = &options["newCredential"];
        let old = &options["currentCredential"];
        assert_request(new, &replacement);
        assert_request(old, &current);
        assert_ne!(new["challenge"], old["challenge"]);
        let body = match rejected {
            "missing current proof" => json!({ "newCredential": replacement.assertion(new) }),
            "swapped challenges" => json!({
                "newCredential": replacement.assertion(old),
                "currentCredential": current.assertion(new)
            }),
            "wrong current key" => {
                let mut wrong_key = replacement.assertion(old);
                wrong_key["credentialId"] = json!(b64(&current.id));
                json!({
                    "newCredential": replacement.assertion(new),
                    "currentCredential": wrong_key
                })
            }
            _ => unreachable!("fixture case"),
        };
        assert!(
            store
                .confirm(confirmation, owner_a(), &wire(&body))
                .is_err(),
            "{rejected}"
        );
        let pairing = store
            .pairing(owner_a())
            .expect("lookup")
            .expect("unchanged pairing");
        assert_eq!(pairing.public_key(), current.public_key(), "{rejected}");
        assert_eq!(pairing.generation(), original_generation, "{rejected}");
    }

    let (confirmation, options) = register(
        begin_creation(&store, owner_a(), EnrollmentAction::Replace),
        owner_a(),
        &replacement,
    );
    let body = json!({
        "newCredential": replacement.assertion(&options["newCredential"]),
        "currentCredential": current.assertion(&options["currentCredential"])
    });
    store
        .confirm(confirmation, owner_a(), &wire(&body))
        .expect("prove each key");

    let reopened = directory.open();
    let pairing = reopened
        .pairing(owner_a())
        .expect("lookup")
        .expect("replaced pairing");
    assert_eq!(pairing.public_key(), replacement.public_key());
    assert_ne!(pairing.generation(), original_generation);
}

#[test]
fn a_competing_initial_grant_cannot_win_after_the_successful_grant_is_removed() {
    let directory = StoreDirectory::new();
    let store = directory.initialize();
    let competitor_store = directory.open();
    let winner = Credential::new([21, 22, 23, 24]);
    let competitor = Credential::new([25, 26, 27, 28]);

    let (while_enrolled, first_options) = register(
        begin_creation(&competitor_store, owner_a(), EnrollmentAction::Enroll),
        owner_a(),
        &competitor,
    );
    let (while_removed, second_options) = register(
        begin_creation(&competitor_store, owner_a(), EnrollmentAction::Enroll),
        owner_a(),
        &competitor,
    );
    let (after_reenrollment, third_options) = register(
        begin_creation(&competitor_store, owner_a(), EnrollmentAction::Enroll),
        owner_a(),
        &competitor,
    );
    enroll(&store, owner_a, &winner);
    let original_generation = store
        .pairing(owner_a())
        .expect("lookup")
        .expect("winning pairing")
        .generation()
        .to_owned();
    let response = |options: &serde_json::Value| {
        wire(&json!({ "newCredential": competitor.assertion(&options["newCredential"]) }))
    };
    assert!(
        competitor_store
            .confirm(while_enrolled, owner_a(), &response(&first_options))
            .is_err()
    );
    assert_eq!(
        store
            .pairing(owner_a())
            .expect("lookup")
            .expect("winning pairing")
            .public_key(),
        winner.public_key()
    );

    let (removal, options) = begin_removal(&store, owner_a());
    assert!(options.get("newCredential").is_none());
    assert_request(&options["currentCredential"], &winner);
    let mut proof = winner.assertion(&options["currentCredential"]);
    proof["userHandle"] = serde_json::Value::Null;
    store
        .confirm(
            removal,
            owner_a(),
            &wire(&json!({ "currentCredential": proof })),
        )
        .expect("withdraw current key");
    let reopened = directory.open();
    assert!(
        reopened
            .pairing(owner_a())
            .expect("lookup removed pairing")
            .is_none()
    );
    assert!(reopened.begin(owner_a(), EnrollmentAction::Remove).is_err());
    assert!(
        competitor_store
            .confirm(while_removed, owner_a(), &response(&second_options))
            .is_err()
    );
    assert!(
        reopened
            .pairing(owner_a())
            .expect("lookup after stale proof")
            .is_none()
    );

    enroll(&reopened, owner_a, &winner);
    assert!(
        competitor_store
            .confirm(after_reenrollment, owner_a(), &response(&third_options))
            .is_err()
    );
    let pairing = reopened
        .pairing(owner_a())
        .expect("lookup")
        .expect("new pairing");
    assert_eq!(pairing.public_key(), winner.public_key());
    assert_ne!(pairing.generation(), original_generation);
}

#[test]
fn two_mailboxes_keep_distinct_credentials_and_cannot_reuse_the_others_key_or_id() {
    let directory = StoreDirectory::new();
    let store = directory.initialize();
    let mut first = Credential::new([31, 32, 33, 34]);
    let duplicate_id = Credential::new(first.id.clone());
    let second = Credential::new([35, 36, 37, 38]);
    enroll(&store, owner_a, &first);

    fn accepts_enrollment(store: &PasskeyStore, credential: &Credential) -> bool {
        let (stage, options) = begin_creation(store, owner_b(), EnrollmentAction::Enroll);
        let Ok((confirmation, options)) =
            stage.register(owner_b(), &wire(&credential.registration(&options)))
        else {
            return false;
        };
        let body = json!({ "newCredential": credential.assertion(&options["newCredential"]) });
        store.confirm(confirmation, owner_b(), &wire(&body)).is_ok()
    }

    assert!(
        !accepts_enrollment(&store, &duplicate_id),
        "ID already held by first mailbox"
    );
    first.id = vec![39, 40, 41, 42];
    assert!(
        !accepts_enrollment(&store, &first),
        "signing key already held by first mailbox"
    );
    assert!(store.pairing(owner_b()).expect("lookup").is_none());
    enroll(&store, owner_b, &second);
    let reopened = directory.open();
    assert_eq!(
        reopened
            .pairing(owner_a())
            .expect("lookup")
            .expect("first owner")
            .public_key(),
        first.public_key()
    );
    assert_eq!(
        reopened
            .pairing(owner_b())
            .expect("lookup")
            .expect("second owner")
            .public_key(),
        second.public_key()
    );
}

#[test]
fn store_requires_an_existing_private_directory_and_authenticates_durable_state() {
    let directory = StoreDirectory::new();
    assert!(PasskeyStore::open(&directory.path, directory.uid, &STORE_SECRET).is_err());
    fs::set_permissions(&directory.path, fs::Permissions::from_mode(0o755))
        .expect("make directory unsafe");
    assert!(PasskeyStore::initialize(&directory.path, directory.uid, &STORE_SECRET).is_err());
    fs::set_permissions(&directory.path, fs::Permissions::from_mode(0o700))
        .expect("restore private directory");

    let store = directory.initialize();
    let credential = Credential::new([51, 52, 53, 54]);
    enroll(&store, owner_a, &credential);
    drop(store);
    assert!(PasskeyStore::open(&directory.path, directory.uid, &[42; 32]).is_err());
    let reopened = directory.open();
    assert_eq!(
        reopened
            .pairing(owner_a())
            .expect("lookup")
            .expect("untouched pairing")
            .public_key(),
        credential.public_key()
    );
    drop(reopened);

    let mut state_files = 0;
    for entry in fs::read_dir(&directory.path).expect("list store files") {
        let entry = entry.expect("store entry");
        let metadata = entry.metadata().expect("store file metadata");
        if metadata.is_file() && metadata.len() != 0 {
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
            assert_eq!(metadata.uid(), directory.uid);
            let bytes = fs::read(entry.path()).expect("read store file");
            fs::write(entry.path(), vec![0; bytes.len()]).expect("corrupt synthetic state");
            state_files += 1;
        }
    }
    assert!(state_files > 0, "expected durable private state");
    assert!(
        PasskeyStore::open(&directory.path, directory.uid, &STORE_SECRET)
            .and_then(|store| store.pairing(owner_a()).map(|_| ()))
            .is_err(),
        "corrupt state must not become an empty or trusted store"
    );
}

#[test]
fn authenticated_record_with_read_only_mode_is_rejected_during_inspection() {
    let directory = StoreDirectory::new();
    let store = directory.initialize();
    let credential = Credential::new([151, 152, 153, 154]);
    enroll(&store, owner_a, &credential);
    let reopened = directory.open();
    let original = reopened
        .pairing(owner_a())
        .expect("inspect authenticated record")
        .expect("original pairing");
    assert_eq!(original.public_key(), credential.public_key());

    let record = populated_record(&directory);
    let original_bytes = make_record_read_only(&record);
    assert!(
        store.pairing(owner_a()).is_err(),
        "an open store must reject the record after its mode changes to 0400"
    );
    assert!(
        PasskeyStore::open(&directory.path, directory.uid, &STORE_SECRET)
            .and_then(|store| store.pairing(owner_a()).map(|_| ()))
            .is_err(),
        "reopening must not expose a pairing from an authenticated 0400 record"
    );
    assert_read_only_record_unchanged(&record, &original_bytes);
}

#[test]
fn changing_record_mode_during_replacement_rejects_valid_proofs_without_a_write() {
    let directory = StoreDirectory::new();
    let store = directory.initialize();
    let current = Credential::new([155, 156, 157, 158]);
    let replacement = Credential::new([159, 160, 161, 162]);
    enroll(&store, owner_a, &current);
    let original = store
        .pairing(owner_a())
        .expect("lookup")
        .expect("original pairing");
    let (confirmation, options) = register(
        begin_creation(&store, owner_a(), EnrollmentAction::Replace),
        owner_a(),
        &replacement,
    );
    let proof = wire(&json!({
        "newCredential": replacement.assertion(&options["newCredential"]),
        "currentCredential": current.assertion(&options["currentCredential"])
    }));

    let record = populated_record(&directory);
    let original_bytes = make_record_read_only(&record);
    assert!(
        store.confirm(confirmation, owner_a(), &proof).is_err(),
        "a valid proof must not replace an authenticated 0400 record"
    );
    assert_read_only_record_unchanged(&record, &original_bytes);

    fs::set_permissions(&record, fs::Permissions::from_mode(0o600))
        .expect("restore the valid mode");
    let reopened = directory.open();
    let retained = reopened
        .pairing(owner_a())
        .expect("inspect restored record")
        .expect("retained pairing");
    assert_eq!(retained.public_key(), current.public_key());
    assert_eq!(retained.generation(), original.generation());
}

fn populated_record(directory: &StoreDirectory) -> PathBuf {
    let mut populated = fs::read_dir(&directory.path)
        .expect("list store records")
        .filter_map(|entry| {
            let entry = entry.expect("store entry");
            let metadata = entry.metadata().expect("store entry metadata");
            (metadata.is_file() && metadata.len() != 0).then(|| entry.path())
        });
    let record = populated.next().expect("authenticated fixture record");
    assert!(populated.next().is_none(), "ambiguous fixture record");
    record
}

fn make_record_read_only(record: &Path) -> Vec<u8> {
    assert_eq!(
        fs::metadata(record).expect("record metadata").mode() & 0o7777,
        0o600
    );
    let bytes = fs::read(record).expect("read authenticated record");
    fs::set_permissions(record, fs::Permissions::from_mode(0o400)).expect("set the record to 0400");
    bytes
}

fn assert_read_only_record_unchanged(record: &Path, expected_bytes: &[u8]) {
    assert_eq!(
        fs::metadata(record).expect("record metadata").mode() & 0o7777,
        0o400
    );
    assert!(
        fs::read(record).expect("read authenticated record") == expected_bytes,
        "rejected operation changed the authenticated record"
    );
}
