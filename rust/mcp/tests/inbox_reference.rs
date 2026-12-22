// SPDX-License-Identifier: AGPL-3.0-only

use ponsonby_mcp::inbox_grants::InboxGrants;
use ponsonby_mcp::inbox_reference::InboxScope;
use serde_json::Value;

const FIXTURE: &str = include_str!("fixtures/inbox_references_312.json");
const CURRENT_REVISION: &str = "fixture-current-revision";

fn frozen_vectors() -> Value {
    serde_json::from_str(FIXTURE).expect("valid release 312 vectors")
}

fn text(value: &Value) -> &str {
    value.as_str().expect("fixture string")
}

fn key(fixture: &Value) -> Vec<u8> {
    let hex = text(&fixture["keyHex"]);
    assert_eq!(hex.len(), 64);
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).expect("fixture key byte"))
        .collect()
}

fn named_vector<'a>(fixture: &'a Value, name: &str) -> &'a Value {
    fixture["cases"]
        .as_array()
        .expect("fixture cases")
        .iter()
        .find(|vector| text(&vector["name"]) == name)
        .expect("named fixture case")
}

fn scope(vector: &Value) -> InboxScope<'_> {
    let scope = &vector["scope"];
    InboxScope {
        owner_id: text(&scope["ownerId"]),
        connection_id: text(&scope["connectionId"]),
        mailbox_id: text(&scope["mailboxId"]),
    }
}

fn grants(body: bool, listing: u64, search: u64, read_state: bool) -> InboxGrants {
    InboxGrants::decode(body, Some(listing), Some(search), Some(read_state))
        .expect("valid fixture grants")
}

#[test]
fn opens_only_frozen_dedicated_inbox_references() {
    let fixture = frozen_vectors();
    let key = key(&fixture);
    for vector in fixture["cases"].as_array().expect("fixture cases") {
        let scope = scope(vector);
        let name = text(&vector["name"]);
        let result = scope.resolve_body(
            &key,
            text(&vector["reference"]),
            CURRENT_REVISION,
            grants(true, 3, 1, false),
        );
        let folder_binding = vector["scope"].get("folderBinding").map(text);
        if folder_binding.is_some_and(|binding| !binding.is_empty()) {
            // Only a nonempty binding identifies a separate folder in release 312.
            assert!(result.is_err(), "{name} must remain unavailable");
            continue;
        }
        let grant = result.unwrap_or_else(|_| panic!("{name} must open"));
        assert_eq!(grant.mailbox_id, scope.mailbox_id, "{name}");
        assert_eq!(grant.revision, CURRENT_REVISION, "{name}");
        assert_eq!(grant.folder_binding, None, "{name}");
        let epoch = text(&vector["uidValidity"])
            .parse::<u32>()
            .expect("fixture epoch");
        assert_eq!(grant.key.uid_validity.get(), epoch, "{name}");
        let uid = vector["uid"].as_u64().expect("fixture UID");
        assert_eq!(u64::from(grant.key.uid.get()), uid, "{name}");
        assert_eq!(grant.permissions.masks(), (3, 1), "{name}");
        assert!(grant.permissions.can_open_body(), "{name}");
        assert!(!grant.permissions.can_change_read_state(), "{name}");
    }
}

#[test]
fn old_reference_uses_current_authority_and_current_revision() {
    let fixture = frozen_vectors();
    let key = key(&fixture);
    let vector = named_vector(&fixture, "dedicated INBOX maximum");
    let scope = scope(vector);
    let reference = text(&vector["reference"]);
    let before = scope
        .resolve_body(
            &key,
            reference,
            "fixture-prior-revision",
            grants(true, 63, 31, true),
        )
        .expect("body was authorized");
    assert_eq!(before.revision, "fixture-prior-revision");
    assert_eq!(before.permissions.masks(), (63, 31));
    assert!(before.permissions.can_change_read_state());

    let current = scope
        .resolve_body(&key, reference, CURRENT_REVISION, grants(true, 3, 1, false))
        .expect("body remains authorized under narrowed grants");
    assert_eq!(current.revision, CURRENT_REVISION);
    assert_eq!(current.key.uid, before.key.uid);
    assert_eq!(current.key.uid_validity, before.key.uid_validity);
    assert_eq!(current.permissions.masks(), (3, 1));
    assert!(!current.permissions.can_change_read_state());

    assert!(
        scope
            .resolve_body(
                &key,
                reference,
                "fixture-revoked-body",
                grants(false, 3, 1, true)
            )
            .is_err(),
        "listing, searching and changing read state do not authorize body access"
    );
    assert!(
        scope
            .resolve_body(&key, reference, "", grants(true, 3, 1, false))
            .is_err(),
        "a current revision is required"
    );
}

#[test]
fn dedicated_inbox_references_do_not_cross_principals() {
    let fixture = frozen_vectors();
    let key = key(&fixture);
    let vector = named_vector(&fixture, "dedicated INBOX maximum");
    let reference = text(&vector["reference"]);
    let mismatches = [
        (
            "other owner",
            InboxScope {
                owner_id: "fixture-other-owner",
                ..scope(vector)
            },
        ),
        (
            "other connection",
            InboxScope {
                connection_id: "fixture-other-connection",
                ..scope(vector)
            },
        ),
        (
            "other mailbox",
            InboxScope {
                mailbox_id: "fixture-other-mailbox",
                ..scope(vector)
            },
        ),
        (
            "empty owner",
            InboxScope {
                owner_id: "",
                ..scope(vector)
            },
        ),
        (
            "empty connection",
            InboxScope {
                connection_id: "",
                ..scope(vector)
            },
        ),
        (
            "empty mailbox",
            InboxScope {
                mailbox_id: "",
                ..scope(vector)
            },
        ),
    ];
    for (name, scope) in mismatches {
        assert!(
            scope
                .resolve_body(&key, reference, CURRENT_REVISION, grants(true, 3, 1, false))
                .is_err(),
            "{name} must get the generic unavailable error"
        );
    }
}

#[test]
fn cursor_malformed_reference_and_wrong_key_all_remain_unavailable() {
    let fixture = frozen_vectors();
    let key = key(&fixture);
    let vector = named_vector(&fixture, "dedicated INBOX maximum");
    let scope = scope(vector);
    let reference = text(&vector["reference"]);
    assert_eq!(reference.len(), 48);
    let malformed = [
        ("empty", String::new()),
        ("truncated", reference[..47].to_owned()),
        ("extra byte", format!("{reference}A")),
        ("padding appended", format!("{reference}=")),
        ("padding within", format!("={}", &reference[1..])),
        ("non-URL alphabet", format!("+{}", &reference[1..])),
        ("whitespace", format!("{}\n", &reference[..47])),
        (
            "non-ASCII replacement, unchanged byte length",
            format!("é{}", &reference[2..]),
        ),
        ("list continuation", text(&fixture["cursor"]).to_owned()),
    ];
    for (name, invalid_reference) in malformed {
        assert!(
            scope
                .resolve_body(
                    &key,
                    &invalid_reference,
                    text(&fixture["cursorRevision"]),
                    grants(true, 3, 1, false)
                )
                .is_err(),
            "{name} must get the generic unavailable error"
        );
    }

    for (index, byte) in reference.bytes().enumerate() {
        let mut modified = reference.as_bytes().to_vec();
        modified[index] = if byte == b'A' { b'B' } else { b'A' };
        let modified = std::str::from_utf8(&modified).expect("ASCII substitution");
        assert!(
            scope
                .resolve_body(&key, modified, CURRENT_REVISION, grants(true, 3, 1, false))
                .is_err(),
            "an ASCII substitution at offset {index} must fail authentication"
        );
    }

    let mut wrong_key = key.clone();
    wrong_key[0] ^= 1;
    let longer_key = [&key[..], &[0]].concat();
    for candidate in [&key[..0], &key[..31], &longer_key, &wrong_key] {
        assert!(
            scope
                .resolve_body(
                    candidate,
                    reference,
                    CURRENT_REVISION,
                    grants(true, 3, 1, false)
                )
                .is_err(),
            "an incorrect key must get the generic unavailable error"
        );
    }
}

#[test]
fn rejects_authenticated_zero_coordinates_and_alternate_base64_alphabets() {
    let fixture = frozen_vectors();
    let key = key(&fixture);
    let vector = named_vector(&fixture, "dedicated INBOX maximum");
    let scope = scope(vector);
    let controls = &fixture["authenticatedControls"];
    let canonical = text(&controls["valid"]["reference"]);
    let grant = scope
        .resolve_body(&key, canonical, CURRENT_REVISION, grants(true, 3, 1, false))
        .expect("independently authenticated positive control opens");
    assert_eq!(grant.key.uid_validity.get(), 87);
    assert_eq!(grant.key.uid.get(), 19);

    for name in ["zeroUid", "zeroEpoch"] {
        let reference = text(&controls[name]["reference"]);
        assert!(
            scope
                .resolve_body(&key, reference, CURRENT_REVISION, grants(true, 3, 1, false))
                .is_err(),
            "{name} must stay unavailable even with valid authentication"
        );
    }

    let spellings = [
        canonical.replace('-', "+"),
        canonical.replace('_', "/"),
        canonical.replace('-', "+").replace('_', "/"),
    ];
    for alternate in spellings {
        assert_ne!(alternate, canonical);
        assert_eq!(alternate.len(), canonical.len());
        assert!(
            scope
                .resolve_body(
                    &key,
                    &alternate,
                    CURRENT_REVISION,
                    grants(true, 3, 1, false)
                )
                .is_err(),
            "the same authenticated bytes require the base64url alphabet"
        );
    }
}
