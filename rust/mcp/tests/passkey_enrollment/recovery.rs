// SPDX-License-Identifier: AGPL-3.0-only

use super::fixture::{
    Credential, StoreDirectory, begin_creation, begin_removal, enroll, owner_a, owner_b, register,
    wire,
};
use super::recovery_fixture::{
    RecoveryDirectories, assert_unavailable, copy_contents, private_directory,
};
use ponsonby_mcp::http::passkey_enrollment::EnrollmentAction;
use ponsonby_mcp::outbox::approval::ApprovalStorage;
use serde_json::json;
use std::fs;

enum PairingChange {
    Remove,
    Replace,
}

#[test]
fn restored_state_cannot_revive_a_removed_or_replaced_passkey() {
    for change in [PairingChange::Remove, PairingChange::Replace] {
        let directory = StoreDirectory::new();
        let paths = RecoveryDirectories::new(&directory.path);
        paths.initialize();
        let original = Credential::new([41, 42, 43, 44]);
        let replacement = Credential::new([45, 46, 47, 48]);
        let other_holder = Credential::new([49, 50, 51, 52]);

        let storage = paths.open();
        enroll(storage.passkeys(), owner_a, &original);
        let original_generation = storage
            .passkeys()
            .pairing(owner_a())
            .expect("look up the original pairing")
            .expect("original key is enrolled")
            .generation()
            .to_owned();
        let (old_view, old_options) = register(
            begin_creation(storage.passkeys(), owner_b(), EnrollmentAction::Enroll),
            owner_b(),
            &other_holder,
        );
        let old_body = wire(
            &json!({ "newCredential": other_holder.assertion(&old_options["newCredential"]) }),
        );
        storage
            .shutdown()
            .expect("stop before backing up the pairing");
        let stale = private_directory(&paths.root, "stale");
        copy_contents(&paths.state, &stale);

        let storage = paths.open();
        let current = storage.passkeys();
        assert_eq!(
            current
                .pairing(owner_a())
                .expect("look up the current pairing")
                .expect("a clean restart keeps the original key")
                .public_key(),
            original.public_key()
        );
        assert!(
            current.confirm(old_view, owner_b(), &old_body).is_err(),
            "a possession proof from an enrollment view opened before restart cannot enroll"
        );
        assert!(
            current
                .pairing(owner_b())
                .expect("look up the other holder")
                .is_none()
        );
        enroll(current, owner_b, &other_holder);

        match change {
            PairingChange::Remove => {
                let (stage, options) = begin_removal(current, owner_a());
                let body = wire(&json!({
                    "currentCredential": original.assertion(&options["currentCredential"])
                }));
                current
                    .confirm(stage, owner_a(), &body)
                    .expect("remove the original key");
            }
            PairingChange::Replace => {
                let (stage, options) = register(
                    begin_creation(current, owner_a(), EnrollmentAction::Replace),
                    owner_a(),
                    &replacement,
                );
                let body = wire(&json!({
                    "newCredential": replacement.assertion(&options["newCredential"]),
                    "currentCredential": original.assertion(&options["currentCredential"])
                }));
                current
                    .confirm(stage, owner_a(), &body)
                    .expect("replace the original key");
            }
        }
        storage.shutdown().expect("checkpoint the changed pairing");

        assert_unavailable(
            ApprovalStorage::open(&stale, &paths.anchor, paths.owner),
            "restoring the state with the old pairing",
        );

        let mixed = private_directory(&paths.root, "mixed");
        copy_contents(&paths.state, &mixed);
        let pairings = mixed.join("holder-passkeys");
        fs::remove_dir_all(&pairings).expect("remove the current pairings from the mixed snapshot");
        let pairings = private_directory(&mixed, "holder-passkeys");
        copy_contents(&stale.join("holder-passkeys"), &pairings);
        assert_unavailable(
            ApprovalStorage::open(&mixed, &paths.anchor, paths.owner),
            "mixing old pairings with the current ledger",
        );

        let current = paths.open();
        let pairing = current
            .passkeys()
            .pairing(owner_a())
            .expect("look up the changed pairing");
        match change {
            PairingChange::Remove => assert!(pairing.is_none(), "the removed key stays absent"),
            PairingChange::Replace => {
                let pairing = pairing.expect("the replacement key remains enrolled");
                assert_eq!(pairing.public_key(), replacement.public_key());
                assert_ne!(pairing.generation(), original_generation);
            }
        }
        assert_eq!(
            current
                .passkeys()
                .pairing(owner_b())
                .expect("look up the other holder")
                .expect("another holder's pairing survives recovery")
                .public_key(),
            other_holder.public_key()
        );
        current.shutdown().expect("stop after checking the pairing");
    }
}
