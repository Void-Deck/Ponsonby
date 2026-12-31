use super::fixture::*;
use ponsonby_mcp::http::passkey_enrollment::{EnrollmentAction, EnrollmentLogin};
use serde_json::json;

#[test]
fn enrollment_rejects_ineligible_holder_login_and_noncanonical_origins() {
    let directory = StoreDirectory::new();
    let store = directory.initialize();
    for origin in [
        "http://approve.example.test:8443",
        "https://approve.example.test:8443/",
        "https://Approve.example.test:8443",
        "https://approve.example.test:443",
        "https://192.0.2.7:8443",
        "https://nested@approve.example.test:8443",
        "https://approve.example.test:8443?owner=fictional",
    ] {
        let login = EnrollmentLogin {
            origin,
            ..owner_a()
        };
        assert!(
            store.begin(login, EnrollmentAction::Enroll).is_err(),
            "{origin}"
        );
    }

    assert!(
        store
            .begin(
                EnrollmentLogin {
                    holder_id: "",
                    ..owner_a()
                },
                EnrollmentAction::Enroll
            )
            .is_err()
    );
    assert!(
        store
            .begin(
                EnrollmentLogin {
                    browser_secret: &[0; 32],
                    ..owner_a()
                },
                EnrollmentAction::Enroll
            )
            .is_err()
    );
    assert!(
        store
            .begin(
                EnrollmentLogin {
                    now: SIGNED_IN - 1,
                    ..owner_a()
                },
                EnrollmentAction::Enroll
            )
            .is_err()
    );
    assert!(
        store
            .begin(
                EnrollmentLogin {
                    now: SIGNED_IN + 300,
                    ..owner_a()
                },
                EnrollmentAction::Enroll
            )
            .is_err()
    );
    assert!(
        store
            .begin(
                EnrollmentLogin {
                    now: SIGNED_IN + 299,
                    ..owner_a()
                },
                EnrollmentAction::Enroll
            )
            .is_ok()
    );
}

#[test]
fn both_stages_reject_another_login_even_with_valid_credential_evidence() {
    let directory = StoreDirectory::new();
    let store = directory.initialize();
    let credential = Credential::new([61, 62, 63, 64]);
    type LoginFixture = fn() -> EnrollmentLogin<'static>;
    let changed_logins: [(&str, LoginFixture); 6] = [
        ("holder", || EnrollmentLogin {
            holder_id: HOLDER_B,
            ..owner_a()
        }),
        ("sign-in secret", || EnrollmentLogin {
            browser_secret: &BROWSER_B,
            ..owner_a()
        }),
        ("sign-in time", || EnrollmentLogin {
            signed_in: SIGNED_IN + 1,
            ..owner_a()
        }),
        ("origin port", || EnrollmentLogin {
            origin: "https://approve.example.test:9443",
            ..owner_a()
        }),
        ("expired login", || EnrollmentLogin {
            now: SIGNED_IN + 300,
            ..owner_a()
        }),
        ("regressed clock", || EnrollmentLogin {
            now: NOW + 4,
            ..owner_a()
        }),
    ];
    let begun_login = || EnrollmentLogin {
        now: NOW + 5,
        ..owner_a()
    };
    let registered_login = || EnrollmentLogin {
        now: NOW + 6,
        ..owner_a()
    };

    for (reason, changed_login) in changed_logins {
        let (stage, options) = begin_creation(&store, begun_login(), EnrollmentAction::Enroll);
        let body = credential.registration(&options);
        assert!(
            stage.register(changed_login(), &wire(&body)).is_err(),
            "registration accepted changed {reason}"
        );

        let (stage, options) = register(
            begin_creation(&store, begun_login(), EnrollmentAction::Enroll),
            registered_login(),
            &credential,
        );
        let proof = credential.assertion(&options["newCredential"]);
        assert!(
            store
                .confirm(
                    stage,
                    changed_login(),
                    &wire(&json!({ "newCredential": proof }))
                )
                .is_err(),
            "confirmation accepted changed {reason}"
        );
        assert!(store.pairing(registered_login()).expect("lookup").is_none());
    }

    let (stage, options) = register(
        begin_creation(&store, begun_login(), EnrollmentAction::Enroll),
        registered_login(),
        &credential,
    );
    let proof = credential.assertion(&options["newCredential"]);
    assert!(
        store
            .confirm(
                stage,
                begun_login(),
                &wire(&json!({ "newCredential": proof }))
            )
            .is_err(),
        "confirmation clock must follow registration time"
    );
    assert!(store.pairing(registered_login()).expect("lookup").is_none());
}

#[test]
fn registration_rejects_unbound_client_data_and_noncanonical_response_json() {
    let directory = StoreDirectory::new();
    let store = directory.initialize();
    let credential = Credential::new([65, 66, 67, 68]);
    for reason in [
        "wrong type",
        "wrong challenge",
        "wrong port",
        "embedded",
        "top origin",
        "wrong id",
        "padding",
        "extra field",
    ] {
        let (stage, options) = begin_creation(&store, owner_a(), EnrollmentAction::Enroll);
        let mut body = credential.registration(&options);
        let mut client = client_data("webauthn.create", &options["challenge"], ORIGIN);
        match reason {
            "wrong type" => client["type"] = json!("webauthn.get"),
            "wrong challenge" => {
                let (_, other) = begin_creation(&store, owner_a(), EnrollmentAction::Enroll);
                client["challenge"] = other["challenge"].clone();
            }
            "wrong port" => client["origin"] = json!("https://approve.example.test:9443"),
            "embedded" => client["crossOrigin"] = json!(true),
            "top origin" => client["topOrigin"] = json!(ORIGIN),
            "wrong id" => body["credentialId"] = json!(b64([69, 70, 71, 72])),
            "padding" => body["credentialId"] = json!(format!("{}==", b64(&credential.id))),
            "extra field" => body["holderId"] = json!(HOLDER_B),
            _ => unreachable!("fixture case"),
        }
        body["clientDataJSON"] = json!(b64(wire(&client)));
        assert!(stage.register(owner_a(), &wire(&body)).is_err(), "{reason}");
    }

    let (stage, options) = begin_creation(&store, owner_a(), EnrollmentAction::Enroll);
    let mut oversized = wire(&credential.registration(&options));
    oversized.resize(8_193, b' ');
    assert!(
        stage.register(owner_a(), &oversized).is_err(),
        "oversized valid JSON"
    );

    let (stage, options) = begin_creation(&store, owner_a(), EnrollmentAction::Enroll);
    let clean = credential.registration(&options);
    let duplicate = format!(
        "{{\"credentialId\":{},{}",
        clean["credentialId"],
        &clean.to_string()[1..]
    );
    assert!(
        stage.register(owner_a(), duplicate.as_bytes()).is_err(),
        "duplicate registration field"
    );
    assert!(store.pairing(owner_a()).expect("lookup").is_none());
}

#[test]
fn registration_rejects_invalid_attestation_and_credential_shape() {
    let directory = StoreDirectory::new();
    let store = directory.initialize();
    let credential = Credential::new([73, 74, 75, 76]);
    for reason in [
        "wrong relying party",
        "missing presence",
        "missing verification",
        "backup without eligibility",
        "extension data",
        "counted authenticator",
        "unsupported algorithm",
        "unsupported curve",
        "coordinate length",
        "x coordinate outside the field",
        "y coordinate outside the field",
        "all-zero point",
        "nonzero point off the curve",
        "trailing CBOR",
        "duplicate CBOR key",
        "unknown CBOR key",
    ] {
        let (stage, options) = begin_creation(&store, owner_a(), EnrollmentAction::Enroll);
        let mut body = credential.registration(&options);
        let mut auth_data = match reason {
            "wrong relying party" => {
                credential.attested_data("wrong.example.test", UP | UV | AT, 0)
            }
            "missing presence" => credential.attested_data(RP, UV | AT, 0),
            "missing verification" => credential.attested_data(RP, UP | AT, 0),
            "backup without eligibility" => credential.attested_data(RP, UP | UV | AT | BS, 0),
            "extension data" => credential.attested_data(RP, UP | UV | AT | ED, 0),
            "counted authenticator" => credential.attested_data(RP, UP | UV | AT, 1),
            _ => credential.attested_data(RP, UP | UV | AT, 0),
        };
        // RP hash, flags, signature counter, AAGUID, credential ID length and credential ID.
        let cose = 32 + 1 + 4 + 16 + 2 + credential.id.len();
        let x = cose + 10;
        let y = x + 32 + 3;
        match reason {
            "unsupported algorithm" => auth_data[cose + 4] = 0x27,
            "unsupported curve" => auth_data[cose + 6] = 0x02,
            "coordinate length" => {
                auth_data[cose + 9] = 31;
                auth_data.remove(x);
            }
            "x coordinate outside the field" => auth_data[x..x + 32].fill(0xff),
            "y coordinate outside the field" => auth_data[y..y + 32].fill(0xff),
            "all-zero point" => {
                auth_data[x..x + 32].fill(0);
                auth_data[y..y + 32].fill(0);
            }
            "nonzero point off the curve" => {
                auth_data[x..x + 32].fill(0);
                auth_data[y..y + 32].fill(0);
                auth_data[x + 31] = 1;
                auth_data[y + 31] = 1;
            }
            "extension data" => auth_data.push(0xa0),
            _ => {}
        }
        let mut attestation = none_attestation(&auth_data);
        match reason {
            "trailing CBOR" => attestation.push(0),
            "duplicate CBOR key" => {
                attestation[0] = 0xa4;
                attestation.extend(b"\x63fmt\x64none");
            }
            "unknown CBOR key" => {
                attestation[0] = 0xa4;
                attestation.extend(b"\x64test\xf5");
            }
            _ => {}
        }
        body["attestationObject"] = json!(b64(attestation));
        assert!(stage.register(owner_a(), &wire(&body)).is_err(), "{reason}");
    }

    for invalid_length in [0, 1_024] {
        let (stage, options) = begin_creation(&store, owner_a(), EnrollmentAction::Enroll);
        let invalid = Credential::new(vec![0x42; invalid_length]);
        assert!(
            stage
                .register(owner_a(), &wire(&invalid.registration(&options)))
                .is_err(),
            "credential ID length {invalid_length}"
        );
    }
    assert!(store.pairing(owner_a()).expect("lookup").is_none());
}

#[test]
fn confirmation_requires_signed_exact_origin_challenge_credential_and_user_verification() {
    let directory = StoreDirectory::new();
    let store = directory.initialize();
    let credential = Credential::new([77, 78, 79, 80]);
    let other_key = Credential::new(credential.id.clone());
    for reason in [
        "review challenge",
        "wrong type",
        "wrong origin",
        "cross origin",
        "top origin",
        "wrong relying party",
        "missing presence",
        "missing verification",
        "changed eligibility",
        "backup without eligibility",
        "counter",
        "extension data",
        "attestation flag",
        "wrong key",
        "changed signature",
        "wrong credential",
        "wrong user handle",
        "extra proof field",
        "extra current proof",
    ] {
        let (stage, options) = register(
            begin_creation(&store, owner_a(), EnrollmentAction::Enroll),
            owner_a(),
            &credential,
        );
        let request = &options["newCredential"];
        let mut client = client_data("webauthn.get", &request["challenge"], ORIGIN);
        match reason {
            "review challenge" => {
                let fictional_review =
                    b"ponsonby/browser-send/v1\ndecline\nfictional-proof\nfictional-stamp";
                client["challenge"] = json!(b64(ring::digest::digest(
                    &ring::digest::SHA256,
                    fictional_review
                )
                .as_ref()));
            }
            "wrong type" => client["type"] = json!("webauthn.create"),
            "wrong origin" => client["origin"] = json!("https://approve.example.test:9443"),
            "cross origin" => client["crossOrigin"] = json!(true),
            "top origin" => client["topOrigin"] = json!(ORIGIN),
            _ => {}
        }
        let mut data = match reason {
            "wrong relying party" => authenticator_data("wrong.example.test", UP | UV, 0),
            "missing presence" => authenticator_data(RP, UV, 0),
            "missing verification" => authenticator_data(RP, UP, 0),
            "changed eligibility" => authenticator_data(RP, UP | UV | BE, 0),
            "backup without eligibility" => authenticator_data(RP, UP | UV | BS, 0),
            "counter" => authenticator_data(RP, UP | UV, 1),
            "extension data" => authenticator_data(RP, UP | UV | ED, 0),
            "attestation flag" => credential.attested_data(RP, UP | UV | AT, 0),
            _ => authenticator_data(RP, UP | UV, 0),
        };
        if reason == "extension data" {
            data.push(0xa0);
        }
        let key = if reason == "wrong key" {
            &other_key
        } else {
            &credential
        };
        let mut proof = key.signed_assertion(&client, &data);
        match reason {
            "changed signature" => {
                let mut signature = decode(&proof["signature"]);
                let last = signature.last_mut().expect("fixture signature byte");
                *last ^= 1;
                proof["signature"] = json!(b64(signature));
            }
            "wrong credential" => proof["credentialId"] = json!(b64([81, 82, 83, 84])),
            "wrong user handle" => proof["userHandle"] = json!(b64([0; 32])),
            "extra proof field" => proof["holderId"] = json!(HOLDER_A),
            _ => {}
        }
        let mut body = json!({ "newCredential": proof });
        if reason == "extra current proof" {
            body["currentCredential"] = proof;
        }
        assert!(
            store.confirm(stage, owner_a(), &wire(&body)).is_err(),
            "{reason}"
        );
        assert!(
            store.pairing(owner_a()).expect("lookup").is_none(),
            "{reason}"
        );
    }

    let (stage, options) = register(
        begin_creation(&store, owner_a(), EnrollmentAction::Enroll),
        owner_a(),
        &credential,
    );
    let proof = credential.assertion(&options["newCredential"]);
    let mut oversized = wire(&json!({ "newCredential": proof }));
    oversized.resize(16 * 1_024 + 1, b' ');
    assert!(
        store.confirm(stage, owner_a(), &oversized).is_err(),
        "oversized valid JSON"
    );

    let (stage, options) = register(
        begin_creation(&store, owner_a(), EnrollmentAction::Enroll),
        owner_a(),
        &credential,
    );
    let proof = credential.assertion(&options["newCredential"]);
    let duplicate = format!("{{\"newCredential\":{proof},\"newCredential\":{proof}}}");
    assert!(
        store
            .confirm(stage, owner_a(), duplicate.as_bytes())
            .is_err(),
        "duplicate proof field"
    );
}

#[test]
fn maximum_length_credential_can_complete_with_backup_state_and_without_user_handle() {
    let directory = StoreDirectory::new();
    let store = directory.initialize();
    let credential = Credential::new(vec![0x41; 1_023]);
    let (stage, options) = begin_creation(&store, owner_a(), EnrollmentAction::Enroll);
    let mut body = credential.registration(&options);
    let auth_data = credential.attested_data(RP, UP | UV | AT | BE | BS, 0);
    body["attestationObject"] = json!(b64(none_attestation(&auth_data)));
    let (stage, options) = stage
        .register(owner_a(), &wire(&body))
        .expect("register maximum-length ID");

    let request = &options["newCredential"];
    assert_request(request, &credential);
    let client = client_data("webauthn.get", &request["challenge"], ORIGIN);
    // Backup eligibility stays fixed when backup state changes.
    let auth_data = authenticator_data(RP, UP | UV | BE, 0);
    let proof = credential.signed_assertion(&client, &auth_data);
    store
        .confirm(stage, owner_a(), &wire(&json!({ "newCredential": proof })))
        .expect("prove backup-eligible credential");
    assert_eq!(
        store
            .pairing(owner_a())
            .expect("lookup")
            .expect("paired key")
            .public_key(),
        credential.public_key()
    );
}
