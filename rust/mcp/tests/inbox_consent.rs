// SPDX-License-Identifier: AGPL-3.0-only
#![cfg(unix)]

use std::cell::Cell;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ponsonby_mcp::session_ledger::{InboxConsent, SessionLedger};
use ring::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    digest::{SHA256, digest},
};
use rusqlite::{Connection, Error, ErrorCode, params};
use serde_json::{Value, json};

#[path = "support/tool_catalog.rs"]
mod tool_catalog;

const BINDING: &str = "fixture-consent-binding";
const MAILBOX: &str = "holder@example.test";
const ACCESS_ID: &str = "fixture-access-identifier";
const REVISION: &str = "fixture-inbox-revision";
const SESSION: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const OTHER_SESSION: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
const EPOCH: &str = "fixture-consent-epoch";
const KEY: [u8; 32] = [0x5a; 32];
const NOW: i64 = 100;
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    directory: PathBuf,
    owner_uid: u32,
}

impl Fixture {
    fn new(version: u8, access_form: &str) -> Self {
        let directory = loop {
            let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let candidate = std::env::temp_dir().join(format!(
                "ponsonby-consent-{}-{sequence}",
                std::process::id()
            ));
            match DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => break candidate,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => panic!("cannot create private ledger fixture"),
            }
        };

        let fixture = Self {
            owner_uid: fs::metadata(&directory).unwrap().uid(),
            directory,
        };
        let path = fixture.directory.join("sign-in.sqlite");
        let database = Connection::open(&path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        database
            .pragma_update(None, "journal_mode", "DELETE")
            .unwrap();
        database
            .pragma_update(None, "application_id", 0x5041_5331)
            .unwrap();
        database
            .pragma_update(None, "user_version", version)
            .unwrap();

        let schema: Value =
            serde_json::from_str(include_str!("fixtures/sign_in_schema_312.json")).unwrap();
        for name in ["v1", "v2_adds", "v3_adds"]
            .into_iter()
            .take(usize::from(version))
        {
            for statement in schema[name].as_array().unwrap() {
                database.execute_batch(statement.as_str().unwrap()).unwrap();
            }
        }

        let enrollment = hash(&["ponsonby/sign-in/v1", "enrollment", BINDING]);
        let holder = hash(&["ponsonby/sign-in/holder-consent/v1", &enrollment, MAILBOX]);
        let access = hash(&[&holder, access_form, ACCESS_ID, REVISION]);
        database
            .execute("INSERT INTO enrollment VALUES (1, ?1)", [&holder])
            .unwrap();
        // The authorization is current even in an older consent schema fixture.
        let scope = tool_catalog::reviewed_scope("offline_access ponsonby.inbox.interactive");
        database
            .execute(
                "INSERT INTO session VALUES (?1, ?2, ?3, ?4)",
                params![SESSION, "a".repeat(64), scope, NOW + 20],
            )
            .unwrap();
        database
            .execute(
                "INSERT INTO access_token VALUES (?1, ?2, ?3)",
                params![access, SESSION, NOW + 10],
            )
            .unwrap();
        fixture
    }

    fn database(&self) -> Connection {
        let database = Connection::open(self.directory.join("sign-in.sqlite")).unwrap();
        database.busy_timeout(Duration::ZERO).unwrap();
        database
    }

    fn ledger(&self) -> SessionLedger {
        SessionLedger::open(&self.directory, self.owner_uid, BINDING, MAILBOX).unwrap()
    }

    fn save_record(&self, record: &[u8]) {
        self.database()
            .execute(
                "INSERT OR REPLACE INTO mail_consent (singleton, record) VALUES (1, ?1)",
                [record],
            )
            .unwrap();
    }

    fn save(&self, state: &Value) {
        self.save_record(&encrypt(state.to_string().as_bytes()));
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn hash(parts: &[&str]) -> String {
    let bytes = serde_json::to_vec(parts).unwrap();
    let hashed = digest(&SHA256, &bytes);
    hashed
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn encrypt(plaintext: &[u8]) -> Vec<u8> {
    let mut nonce = [0; 12];
    nonce[..8].copy_from_slice(&SEQUENCE.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    let key = LessSafeKey::new(UnboundKey::new(&aead::AES_256_GCM, &KEY).unwrap());
    let mut ciphertext = plaintext.to_vec();
    let tag = key
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::empty(),
            &mut ciphertext,
        )
        .unwrap();
    let mut record = nonce.to_vec();
    record.extend_from_slice(tag.as_ref());
    record.append(&mut ciphertext);
    record
}

#[derive(Debug, PartialEq, Eq)]
enum Decision {
    Baseline,
    Blocked,
    Reviewed,
}

fn decision(ledger: &SessionLedger, operator_read_state: bool, expected_epoch: &str) -> Decision {
    let called = Cell::new(0);
    let now_sampled = Cell::new(false);
    let result = ledger
        .with_inbox_consent(
            ACCESS_ID,
            REVISION,
            &KEY,
            operator_read_state,
            || {
                now_sampled.set(true);
                NOW
            },
            |session, consent| {
                called.set(called.get() + 1);
                assert!(now_sampled.get());
                assert!(session == SESSION);
                match consent {
                    InboxConsent::Baseline => Decision::Baseline,
                    InboxConsent::Blocked { epoch } => {
                        assert!(epoch == expected_epoch);
                        Decision::Blocked
                    }
                    InboxConsent::Reviewed { epoch } => {
                        assert!(epoch == expected_epoch);
                        Decision::Reviewed
                    }
                }
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(called.get(), 1);
    result
}

fn saved_mail() -> Value {
    json!({
        "revision": "fixture-policy-revision",
        "epoch": EPOCH,
        "folders": [],
        "selected": [],
        "scope": REVISION,
        "session": SESSION
    })
}

fn calendar() -> Value {
    json!({
        "availability": true,
        "details": true,
        "location": true,
        "write": true,
        "delete": true,
        "enrollment": OTHER_SESSION,
        "collection": "fixture-calendar",
        "combined": true,
        "tasks": { "read": true, "write": true, "delete": true, "categories": true }
    })
}

#[test]
fn legacy_schema_versions_keep_baseline_for_both_holder_access_forms() {
    for version in [1, 2] {
        for access_form in ["access", "folder-aware-access"] {
            let fixture = Fixture::new(version, access_form);
            assert_eq!(decision(&fixture.ledger(), true, EPOCH), Decision::Baseline);
        }
    }
}

#[test]
fn active_holder_decisions_are_rechecked_and_preserve_the_replacement_epoch() {
    let fixture = Fixture::new(3, "folder-aware-access");
    let mut state = saved_mail();
    fixture.save(&state);
    let ledger = fixture.ledger();
    assert_eq!(decision(&ledger, true, EPOCH), Decision::Baseline);

    state["readState"] = json!(true);
    fixture.save(&state);
    assert_eq!(decision(&ledger, false, EPOCH), Decision::Baseline);
    assert_eq!(decision(&ledger, true, EPOCH), Decision::Reviewed);

    let replacement_epoch = "fixture-replacement-epoch";
    state["epoch"] = json!(replacement_epoch);
    state["readState"] = json!(false);
    state["selected"] = json!([{ "key": "Inbox", "choice": "off" }]);
    fixture.save(&state);
    assert_eq!(
        decision(&ledger, false, replacement_epoch),
        Decision::Reviewed
    );

    state["scope"] = json!("fixture-stale-revision");
    fixture.save(&state);
    assert_eq!(
        decision(&ledger, true, replacement_epoch),
        Decision::Baseline
    );

    state["scope"] = json!(REVISION);
    state["session"] = json!(OTHER_SESSION);
    fixture.save(&state);
    assert_eq!(
        decision(&ledger, true, replacement_epoch),
        Decision::Baseline
    );
}

#[test]
fn calendar_only_and_historical_blocks_take_priority_over_other_decisions() {
    let fixture = Fixture::new(3, "access");
    let mut state = saved_mail();
    state["calendar"] = calendar();
    state["calendarOnly"] = json!(true);
    state["scope"] = json!("fixture-stale-revision");
    state["session"] = json!(OTHER_SESSION);
    fixture.save(&state);
    let ledger = fixture.ledger();
    assert_eq!(decision(&ledger, true, EPOCH), Decision::Blocked);

    state["calendarOnly"] = json!(false);
    state["mailBlockedSessions"] = json!([SESSION]);
    fixture.save(&state);
    assert_eq!(decision(&ledger, false, EPOCH), Decision::Blocked);

    state["scope"] = json!(REVISION);
    state["session"] = json!(SESSION);
    fixture.save(&state);
    assert_eq!(decision(&ledger, true, EPOCH), Decision::Blocked);

    state["mailBlockedSessions"] = json!([OTHER_SESSION]);
    fixture.save(&state);
    assert_eq!(decision(&ledger, false, EPOCH), Decision::Reviewed);
}

fn folder(key: &str, path: &str, provider_id: &str) -> Value {
    json!({
        "key": key,
        "path": path,
        "uidValidity": "7",
        "providerId": provider_id,
        "privateFolder": true,
        "uniqueFolder": true,
        "neverDrafts": true,
        "listEnabled": true,
        "listFields": ["subject", "preview"],
        "plainTextBody": true,
        "searchFields": ["subject"],
        "fullTextSearch": true
    })
}

#[test]
fn authenticated_folder_policy_rejects_duplicate_keys_paths_and_provider_ids() {
    let fixture = Fixture::new(3, "folder-aware-access");
    let mut state = saved_mail();
    let archive = folder("Archive", "Archive", "fixture-archive");
    let receipts = folder("Receipts", "Receipts", "fixture-receipts");
    state["folders"] = json!([archive, receipts]);
    fixture.save(&state);
    let ledger = fixture.ledger();
    assert_eq!(decision(&ledger, true, EPOCH), Decision::Baseline);

    for (field, value, case) in [
        ("key", "aRCHIVE", "case-insensitive duplicate folder key"),
        ("path", "Archive", "duplicate folder path"),
        (
            "providerId",
            "fixture-archive",
            "duplicate provider identity",
        ),
    ] {
        let mut duplicate = receipts.clone();
        duplicate[field] = json!(value);
        state["folders"] = json!([archive, duplicate]);
        fixture.save(&state);
        assert_rejected(&ledger, &KEY, case);
    }
}

#[test]
fn stored_folder_paths_accept_unicode_and_the_utf8_byte_limits() {
    let fixture = Fixture::new(3, "folder-aware-access");
    let mut state = saved_mail();
    let longest_path = "é".repeat(127) + "a";
    state["folders"] = json!([folder("Notes", "Q", "fixture-notes")]);
    fixture.save(&state);
    let ledger = fixture.ledger();
    assert_eq!(decision(&ledger, true, EPOCH), Decision::Baseline);

    for path in [
        "Événements/東京",
        "Notes\u{00a0}2026",
        "Notes\\2026",
        "Notes\u{11db0}",
        longest_path.as_str(),
    ] {
        state["folders"] = json!([folder("Notes", path, "fixture-notes")]);
        fixture.save(&state);
        assert_eq!(decision(&ledger, true, EPOCH), Decision::Baseline);
    }
}

#[test]
fn stored_folder_paths_reject_invalid_lengths_syntax_and_unicode_categories() {
    let fixture = Fixture::new(3, "folder-aware-access");
    let mut state = saved_mail();
    fixture.save(&state);
    let ledger = fixture.ledger();
    let oversized_path = "é".repeat(128);

    for (case, path) in [
        ("empty folder path", ""),
        (
            "folder path exceeds 255 UTF-8 bytes",
            oversized_path.as_str(),
        ),
        ("leading backslash", "\\Notes"),
        ("leading ASCII space", " Notes"),
        ("trailing JavaScript trim space", "Notes\u{00a0}"),
        ("percent wildcard", "No%tes"),
        ("asterisk wildcard", "No*tes"),
        ("control character", "No\0tes"),
        ("format character", "No\u{200d}tes"),
        ("unassigned character", "No\u{0378}tes"),
        ("private-use character", "No\u{e000}tes"),
    ] {
        state["folders"] = json!([folder("Notes", path, "fixture-notes")]);
        fixture.save(&state);
        assert_rejected(&ledger, &KEY, case);
    }

    state["folders"] = json!([folder("Notes", "fixture-path-placeholder", "fixture-notes")]);
    let surrogate = state
        .to_string()
        .replace("fixture-path-placeholder", r"No\uD800tes");
    fixture.save_record(&encrypt(surrogate.as_bytes()));
    assert_rejected(&ledger, &KEY, "unpaired surrogate in folder path");
}

#[test]
fn stored_folder_paths_reject_reserved_names_with_unicode_simple_case_matching() {
    let fixture = Fixture::new(3, "folder-aware-access");
    let mut state = saved_mail();
    fixture.save(&state);
    let ledger = fixture.ledger();

    for path in [
        "iNbOx",
        "Outbox",
        "Drafts",
        "Sent",
        "Sent Items",
        "Sent Mail",
        "All",
        "All Mail",
        "Junk",
        "Spam",
        "Trash",
        "Deleted Items",
        "Flagged",
        "Important",
        "ſent",
        "JunK",
    ] {
        state["folders"] = json!([folder("Notes", path, "fixture-notes")]);
        fixture.save(&state);
        assert_rejected(&ledger, &KEY, "reserved folder path");
    }
}

#[test]
fn stored_folder_paths_must_be_unique_after_nfc_normalization_and_lowercasing() {
    let fixture = Fixture::new(3, "folder-aware-access");
    let mut state = saved_mail();
    let archive = folder("Archive", "Café", "fixture-archive");
    let receipts = folder("Receipts", "Cafés", "fixture-receipts");
    state["folders"] = json!([archive, receipts]);
    fixture.save(&state);
    let ledger = fixture.ledger();
    assert_eq!(decision(&ledger, true, EPOCH), Decision::Baseline);

    let duplicate = folder("Receipts", "CAFE\u{0301}", "fixture-receipts");
    state["folders"] = json!([archive, duplicate]);
    fixture.save(&state);
    assert_rejected(&ledger, &KEY, "folder paths equal after NFC and lowercase");
}

#[test]
fn pending_draft_folder_and_calendar_decisions_cannot_change_active_inbox_consent() {
    let fixture = Fixture::new(3, "folder-aware-access");
    let mut state = saved_mail();
    state["folders"] = json!([folder("Archive", "Archive", "fixture-archive")]);
    state["pending"] = json!({
        "code": "fixture-pending-code",
        "scope": REVISION,
        "selected": [{ "key": "Archive", "choice": "full" }],
        "calendar": calendar(),
        "calendarOnly": true,
        "linked": true,
        "readState": true,
        "draft": { "path": "Drafts", "uidValidity": "8", "providerId": "fixture-drafts" }
    });
    fixture.save(&state);
    let ledger = fixture.ledger();
    assert_eq!(decision(&ledger, true, EPOCH), Decision::Baseline);

    state["selected"] = json!([{ "key": "Archive", "choice": "list" }]);
    fixture.save(&state);
    assert_eq!(decision(&ledger, false, EPOCH), Decision::Reviewed);
}

fn assert_rejected(ledger: &SessionLedger, key: &[u8; 32], case: &str) {
    let Err(error) = ledger.with_inbox_consent(
        ACCESS_ID,
        REVISION,
        key,
        true,
        || panic!("invalid consent reached the final time sample: {case}"),
        |_, _| panic!("invalid consent reached callback: {case}"),
    ) else {
        panic!("invalid consent record did not fail closed: {case}");
    };
    let display = error.to_string();
    let debug = format!("{error:?}");
    for private in [
        MAILBOX,
        ACCESS_ID,
        SESSION,
        REVISION,
        EPOCH,
        "fixture-private-value",
    ] {
        assert!(
            !display.contains(private),
            "error display exposed private data"
        );
        assert!(!debug.contains(private), "error debug exposed private data");
    }
}

#[test]
fn missing_or_unauthenticated_version_three_state_never_downgrades_to_baseline() {
    let fixture = Fixture::new(3, "folder-aware-access");
    fixture.save(&saved_mail());
    let ledger = fixture.ledger();
    assert_eq!(decision(&ledger, true, EPOCH), Decision::Baseline);
    assert_rejected(&ledger, &[0x19; 32], "wrong key on baseline");

    let payload = saved_mail().to_string();
    let mut record = encrypt(payload.as_bytes());
    record[12] ^= 0x80;
    fixture.save_record(&record);
    assert_rejected(&ledger, &KEY, "wrong tag");
    fixture.save_record(&record[..27]);
    assert_rejected(&ledger, &KEY, "truncated frame");
    fixture.save_record(&[]);
    assert_rejected(&ledger, &KEY, "empty BLOB");

    let oversized = format!("{payload}{}", " ".repeat(1024 * 1024));
    fixture.save_record(&encrypt(oversized.as_bytes()));
    assert_rejected(&ledger, &KEY, "authenticated oversized record");

    fixture
        .database()
        .execute("DELETE FROM mail_consent", [])
        .unwrap();
    assert_rejected(&ledger, &KEY, "missing singleton");
    assert_eq!(
        ledger
            .with_active(ACCESS_ID, REVISION, || NOW, |_| 1)
            .unwrap(),
        Some(1)
    );
}

#[test]
fn extra_row_in_original_schema_fails_closed_after_the_reader_is_open() {
    let fixture = Fixture::new(3, "folder-aware-access");
    let state = saved_mail();
    fixture.save(&state);
    let ledger = fixture.ledger();
    assert_eq!(decision(&ledger, true, EPOCH), Decision::Baseline);

    let corruptor = fixture.database();
    corruptor
        .pragma_update(None, "ignore_check_constraints", true)
        .unwrap();
    let record = encrypt(state.to_string().as_bytes());
    corruptor
        .execute(
            "INSERT INTO mail_consent (singleton, record) VALUES (2, ?1)",
            [&record],
        )
        .unwrap();
    drop(corruptor);
    assert_rejected(&ledger, &KEY, "extra consent row");
}

#[test]
fn authenticated_invalid_data_and_duplicate_authority_fields_fail_closed() {
    let fixture = Fixture::new(3, "folder-aware-access");
    let state = saved_mail();
    fixture.save(&state);
    let ledger = fixture.ledger();
    for (case, plaintext) in [
        ("invalid UTF-8", vec![0xff]),
        ("invalid JSON", b"{".to_vec()),
        ("duplicate top-level grant", br#"{"revision":"policy","epoch":"opaque","folders":[],"selected":[],"calendarOnly":true,"calendarOnly":false}"#.to_vec()),
        ("duplicate selection", br#"{"revision":"policy","epoch":"opaque","folders":[],"selected":[{"key":"Inbox","choice":"off","choice":"read"}]}"#.to_vec()),
        ("duplicate pending authority", br#"{"revision":"policy","epoch":"opaque","folders":[],"selected":[],"pending":{"code":"pending","scope":"scope","selected":[],"calendarOnly":true,"calendarOnly":false}}"#.to_vec()),
    ] {
        fixture.save_record(&encrypt(&plaintext));
        assert_rejected(&ledger, &KEY, case);
    }
    for (field, invalid) in [
        ("calendarOnly", json!("true")),
        ("mailBlockedSessions", json!([false])),
        ("scope", Value::Null),
        ("fixture-private-value", json!(true)),
        ("selected", json!([{ "key": "Inbox", "choice": "write" }])),
        (
            "pending",
            json!({ "code": "pending", "scope": "scope", "selected": [], "linked": false }),
        ),
        (
            "calendar",
            json!({ "availability": true, "details": false, "location": true,
                              "write": false, "enrollment": SESSION }),
        ),
    ] {
        let mut invalid_state = state.clone();
        invalid_state[field] = invalid;
        fixture.save(&invalid_state);
        assert_rejected(&ledger, &KEY, "invalid saved field");
    }
    let mut duplicate_calendar = state;
    duplicate_calendar["calendar"] = calendar();
    let duplicate = duplicate_calendar.to_string().replace(
        r#""availability":true"#,
        r#""availability":false,"availability":true"#,
    );
    fixture.save_record(&encrypt(duplicate.as_bytes()));
    assert_rejected(&ledger, &KEY, "duplicate active calendar authority");
}

#[test]
fn inactive_access_never_reaches_the_callback_even_with_a_current_decision() {
    let fixture = Fixture::new(3, "folder-aware-access");
    let mut state = saved_mail();
    state["readState"] = json!(true);
    fixture.save(&state);
    let ledger = fixture.ledger();

    let absent = |access, revision, now| {
        assert_eq!(
            ledger
                .with_inbox_consent(
                    access,
                    revision,
                    &KEY,
                    true,
                    || now,
                    |_, _| { panic!("inactive access reached callback") }
                )
                .unwrap(),
            None::<()>
        );
    };
    absent("unknown-fixture-access", REVISION, NOW);
    absent(ACCESS_ID, "different-revision", NOW);
    absent(ACCESS_ID, REVISION, NOW + 10);

    let database = fixture.database();
    database
        .execute("UPDATE access_token SET expires_at = ?1", [NOW + 60])
        .unwrap();
    absent(ACCESS_ID, REVISION, NOW + 20);

    database.execute("DELETE FROM access_token", []).unwrap();
    absent(ACCESS_ID, REVISION, NOW);
}

#[test]
fn final_time_sample_and_callback_hold_the_sqlite_read_transaction_through_withdrawal() {
    let fixture = Fixture::new(3, "folder-aware-access");
    let mut state = saved_mail();
    state["readState"] = json!(true);
    fixture.save(&state);
    let ledger = fixture.ledger();
    let writer = fixture.database();
    let journal = fixture.directory.join("sign-in.sqlite-journal");

    let result = ledger
        .with_inbox_consent(
            ACCESS_ID,
            REVISION,
            &KEY,
            true,
            || {
                writer
                    .execute_batch("BEGIN IMMEDIATE; DELETE FROM access_token;")
                    .unwrap();
                assert!(journal.try_exists().unwrap());
                assert_commit_busy(&writer);
                writer.execute_batch("ROLLBACK;").unwrap();
                assert!(!journal.try_exists().unwrap());
                NOW
            },
            |session, consent| {
                assert!(session == SESSION);
                assert!(matches!(consent, InboxConsent::Reviewed { epoch } if epoch == EPOCH));
                writer
                    .execute_batch("BEGIN IMMEDIATE; DELETE FROM access_token;")
                    .unwrap();
                assert_commit_busy(&writer);
                "callback result"
            },
        )
        .unwrap();
    assert_eq!(result, Some("callback result"));
    writer.execute_batch("COMMIT;").unwrap();
    assert_withdrawn(&ledger);
}

#[test]
fn unresolved_rollback_journal_refuses_the_handoff_until_the_writer_resolves_it() {
    let fixture = Fixture::new(3, "folder-aware-access");
    let mut state = saved_mail();
    state["readState"] = json!(true);
    fixture.save(&state);
    let ledger = fixture.ledger();
    assert_eq!(decision(&ledger, true, EPOCH), Decision::Reviewed);
    let writer = fixture.database();
    let journal = fixture.directory.join("sign-in.sqlite-journal");
    let result = ledger.with_inbox_consent(
        ACCESS_ID,
        REVISION,
        &KEY,
        true,
        || {
            writer
                .execute_batch("BEGIN IMMEDIATE; DELETE FROM access_token;")
                .unwrap();
            assert!(journal.try_exists().unwrap());
            assert_commit_busy(&writer);
            NOW
        },
        |_, _| panic!("unresolved rollback journal reached callback"),
    );
    assert!(result.is_err());
    assert!(journal.try_exists().unwrap());
    writer.execute_batch("COMMIT;").unwrap();
    assert!(!journal.try_exists().unwrap());
    assert_withdrawn(&ledger);
}

fn assert_withdrawn(ledger: &SessionLedger) {
    assert_eq!(
        ledger
            .with_inbox_consent(
                ACCESS_ID,
                REVISION,
                &KEY,
                true,
                || NOW,
                |_, _| { panic!("withdrawn access reached callback") }
            )
            .unwrap(),
        None::<()>
    );
}

fn assert_commit_busy(writer: &Connection) {
    assert!(matches!(
        writer.execute_batch("COMMIT;"),
        Err(Error::SqliteFailure(error, _)) if error.code == ErrorCode::DatabaseBusy
    ));
    assert!(!writer.is_autocommit());
}

const MIGRATION_GRANT_KEY: [u8; 32] = [0x24; 32];

struct MigrationFixture {
    legacy: Fixture,
    state: PathBuf,
    anchor: PathBuf,
    sessions: PathBuf,
}

impl MigrationFixture {
    fn new(consent: &[u8]) -> Self {
        let legacy = Fixture::new(3, "folder-aware-access");
        legacy.save_record(consent);
        legacy
            .database()
            .execute_batch(
                "INSERT INTO browser_authorization VALUES (
                printf('%064x', 1), printf('%064x', 2), NULL, 130
            );
            INSERT INTO authorization_code VALUES (
                printf('%064x', 3), printf('%064x', 4), printf('%064x', 5),
                'ponsonby.inbox.interactive', 125,
                (SELECT session_id FROM session)
            );
            INSERT INTO refresh_token VALUES (
                printf('%064x', 6), (SELECT session_id FROM session), 0
            );
            INSERT INTO refresh_token VALUES (
                printf('%064x', 7), (SELECT session_id FROM session), 1
            );
            INSERT INTO task_authorization VALUES (printf('%064x', 3), printf('%064x', 8));
            INSERT INTO task_session VALUES (
                (SELECT session_id FROM session), printf('%064x', 9)
            );",
            )
            .unwrap();
        let root = legacy.directory.canonicalize().unwrap();
        let state = root.join("state");
        let anchor = root.join("anchor");
        let sessions = root.join("sessions");
        for dir in [&state, &anchor, &sessions] {
            DirBuilder::new().mode(0o700).create(dir).unwrap();
        }
        let fixture = Self {
            legacy,
            state,
            anchor,
            sessions,
        };
        fixture.stores(&KEY).initialize().unwrap();
        fs::rename(
            fixture.legacy.directory.join("sign-in.sqlite"),
            fixture.session_path(),
        )
        .unwrap();
        fixture
    }

    fn stores<'a>(&'a self, key: &'a [u8; 32]) -> ponsonby_mcp::grant_snapshot::EnrolledStores<'a> {
        ponsonby_mcp::grant_snapshot::EnrolledStores {
            state: &self.state,
            anchor: &self.anchor,
            sessions: &self.sessions,
            uid: self.legacy.owner_uid,
            grant_key: &MIGRATION_GRANT_KEY,
            grant_binding: BINDING,
            session_binding: BINDING,
            mailbox: MAILBOX,
            mail_key: key,
        }
    }

    fn session_path(&self) -> PathBuf {
        self.sessions.join("sign-in.sqlite")
    }

    fn ledger(&self) -> SessionLedger {
        SessionLedger::open(&self.sessions, self.legacy.owner_uid, BINDING, MAILBOX).unwrap()
    }

    fn grants(&self) -> ponsonby_mcp::grant_snapshot::GrantStore {
        ponsonby_mcp::grant_snapshot::GrantStore::open(
            &self.state,
            &self.anchor,
            self.legacy.owner_uid,
            &MIGRATION_GRANT_KEY,
            BINDING,
        )
        .unwrap()
    }
}

const LEGACY_AUTHORIZATION_TABLES: [&str; 7] = [
    "browser_authorization",
    "session",
    "authorization_code",
    "access_token",
    "refresh_token",
    "task_authorization",
    "task_session",
];

type StoredRow = Vec<(String, rusqlite::types::Value)>;

fn stored_rows(database: &Connection, table: &str) -> Vec<StoredRow> {
    let table = table.replace('"', "\"\"");
    let mut statement = database
        .prepare(&format!("SELECT * FROM \"{table}\""))
        .unwrap();
    let columns: Vec<_> = statement.column_names().map(str::to_owned).collect();
    statement
        .query_map([], |row| {
            columns
                .iter()
                .enumerate()
                .map(|(index, name)| row.get(index).map(|value| (name.clone(), value)))
                .collect()
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn all_stored_rows(database: &Connection) -> Vec<StoredRow> {
    let mut tables = database
        .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
        .unwrap();
    tables
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .flat_map(|table| stored_rows(database, &table.unwrap()))
        .collect()
}

fn assert_existing_access(ledger: &SessionLedger) {
    assert_eq!(
        ledger
            .with_active(ACCESS_ID, REVISION, || NOW, str::to_owned)
            .unwrap()
            .as_deref(),
        Some(SESSION),
    );
}

#[test]
fn enabling_multiple_mailboxes_keeps_active_legacy_consent_and_grants() {
    use ponsonby_mcp::grant_snapshot::GrantSetting;
    use ponsonby_mcp::inbox_grants::InboxGrants;
    use rusqlite::types::Value::Blob;

    let archive_listing = json!([{ "key": "Archive", "choice": "list" }]);
    for (case, selected, active_calendar, without_marking) in [
        ("read-state choice", json!([]), false, Decision::Baseline),
        (
            "folder and read-state choices",
            archive_listing.clone(),
            false,
            Decision::Reviewed,
        ),
        (
            "calendar, folder and read-state choices",
            archive_listing,
            true,
            Decision::Reviewed,
        ),
    ] {
        let mut state = saved_mail();
        state["folders"] = json!([folder("Archive", "Archive", "fixture-archive")]);
        state["selected"] = selected;
        state["readState"] = json!(true);
        if active_calendar {
            let mut calendar_choice = calendar();
            calendar_choice["enrollment"] = json!(SESSION);
            state["calendar"] = calendar_choice;
        }
        state["pending"] = json!({
            "code": "fixture-pending-code",
            "scope": REVISION,
            "selected": [{ "key": "Archive", "choice": "full" }],
            "calendar": calendar(),
            "linked": true,
            "readState": true,
            "draft": { "path": "Drafts", "uidValidity": "8", "providerId": "fixture-drafts" }
        });
        let sealed = encrypt(state.to_string().as_bytes());
        let fixture = MigrationFixture::new(&sealed);

        let grant = fixture.grants();
        let initial = grant
            .with_current(|snapshot| snapshot.revision.to_owned())
            .unwrap();
        let rights = InboxGrants::decode(true, Some(5), Some(2), None).unwrap();
        grant
            .replace_inbox(&initial, rights, |_| Ok(()), |_| ())
            .unwrap();
        let marking = grant
            .preview(GrantSetting::ReadState, true, |_| Ok(()))
            .unwrap();
        grant.apply(&marking.token, |_| Ok(()), |_| ()).unwrap();
        let observe_grant = || {
            fixture
                .grants()
                .with_current(|snapshot| {
                    assert_eq!(snapshot.permissions.masks(), (5, 2));
                    assert!(snapshot.permissions.can_open_body());
                    assert!(snapshot.permissions.can_change_read_state());
                    (
                        snapshot.enrollment_id.to_owned(),
                        snapshot.revision.to_owned(),
                    )
                })
                .unwrap()
        };
        let observe_ledger = || {
            let ledger = fixture.ledger();
            assert_existing_access(&ledger);
            assert!(
                ledger
                    .with_active(ACCESS_ID, REVISION, || NOW + 10, |_| ())
                    .unwrap()
                    .is_none()
            );
            assert_eq!(decision(&ledger, false, EPOCH), without_marking, "{case}");
            assert_eq!(decision(&ledger, true, EPOCH), Decision::Reviewed, "{case}");
        };
        let original_grant = observe_grant();
        observe_ledger();

        let original_rows: Vec<_> = {
            let legacy = Connection::open(fixture.session_path()).unwrap();
            LEGACY_AUTHORIZATION_TABLES
                .into_iter()
                .map(|table| (table, stored_rows(&legacy, table)))
                .collect()
        };
        for _ in 0..2 {
            fixture.stores(&KEY).enable_multi_mailbox(|| true).unwrap();
            assert_eq!(observe_grant(), original_grant);
            observe_ledger();

            let database = Connection::open(fixture.session_path()).unwrap();
            let rows = all_stored_rows(&database);
            assert!(
                rows.iter()
                    .flatten()
                    .any(|(_, value)| matches!(value, Blob(bytes) if bytes == &sealed)),
                "the original ciphertext is absent from live SQLite rows"
            );
            for (table, originals) in &original_rows {
                assert!(!originals.is_empty(), "empty legacy fixture table {table}");
                for original in originals {
                    assert!(
                        rows.iter()
                            .any(|row| original.iter().all(|value| row.contains(value))),
                        "legacy authorization row values changed or disappeared from {table}"
                    );
                }
            }
        }
    }
}

#[test]
fn enabling_multiple_mailboxes_refuses_bad_legacy_consent_without_writing() {
    let valid = encrypt(saved_mail().to_string().as_bytes());
    let malformed = encrypt(b"{");
    let wrong_key = [0x19; 32];
    for (case, sealed, key) in [
        ("wrong mail key", valid.as_slice(), &wrong_key),
        ("invalid authenticated consent", malformed.as_slice(), &KEY),
        ("truncated consent", &valid[..27], &KEY),
    ] {
        let fixture = MigrationFixture::new(sealed);
        let before = fs::read(fixture.session_path()).unwrap();
        assert_rejected(&fixture.ledger(), key, case);
        assert!(
            fixture.stores(key).enable_multi_mailbox(|| true).is_err(),
            "{case}"
        );
        assert_eq!(fs::read(fixture.session_path()).unwrap(), before, "{case}");
        assert_rejected(&fixture.ledger(), key, case);
        assert_existing_access(&fixture.ledger());
    }
}

#[test]
fn enabling_multiple_mailboxes_can_retry_after_sqlite_contention() {
    let mut state = saved_mail();
    state["readState"] = json!(true);
    let fixture = MigrationFixture::new(&encrypt(state.to_string().as_bytes()));
    let before = fs::read(fixture.session_path()).unwrap();
    let reader = Connection::open(fixture.session_path()).unwrap();
    reader
        .execute_batch("BEGIN; SELECT count(*) FROM session;")
        .unwrap();
    let busy = fixture.stores(&KEY).enable_multi_mailbox(|| true);
    reader.execute_batch("ROLLBACK;").unwrap();
    assert!(busy.is_err());
    assert_eq!(fs::read(fixture.session_path()).unwrap(), before);
    assert_eq!(decision(&fixture.ledger(), true, EPOCH), Decision::Reviewed);
    fixture.stores(&KEY).enable_multi_mailbox(|| true).unwrap();
    assert_eq!(decision(&fixture.ledger(), true, EPOCH), Decision::Reviewed);
}

#[test]
fn enabling_multiple_mailboxes_rolls_back_when_the_installation_changes_before_commit() {
    use ponsonby_mcp::grant_snapshot::GrantSetting;

    let mut state = saved_mail();
    state["readState"] = json!(true);
    let fixture = MigrationFixture::new(&encrypt(state.to_string().as_bytes()));
    let grants = fixture.grants();
    let marking = grants
        .preview(GrantSetting::ReadState, true, |_| Ok(()))
        .unwrap();
    grants.apply(&marking.token, |_| Ok(()), |_| ()).unwrap();
    let observe_grant = || {
        fixture
            .grants()
            .with_current(|snapshot| {
                assert!(snapshot.permissions.can_change_read_state());
                (
                    snapshot.enrollment_id.to_owned(),
                    snapshot.revision.to_owned(),
                    snapshot.permissions.masks(),
                    snapshot.permissions.can_open_body(),
                )
            })
            .unwrap()
    };
    let observe_access = || {
        let ledger = fixture.ledger();
        assert_existing_access(&ledger);
        assert_eq!(decision(&ledger, false, EPOCH), Decision::Baseline);
        assert_eq!(decision(&ledger, true, EPOCH), Decision::Reviewed);
    };
    let original_grant = observe_grant();
    observe_access();
    let original_database = fs::read(fixture.session_path()).unwrap();

    let guard_calls = Cell::new(0);
    let attempt = fixture.stores(&KEY).enable_multi_mailbox(|| {
        let previous = guard_calls.get();
        guard_calls.set(previous + 1);
        previous == 0
    });
    assert_eq!(
        guard_calls.get(),
        2,
        "check entry and recheck before commit"
    );
    assert!(attempt.is_err(), "a stale installation was activated");
    assert_eq!(fs::read(fixture.session_path()).unwrap(), original_database);
    assert_eq!(observe_grant(), original_grant);
    observe_access();

    fixture.stores(&KEY).enable_multi_mailbox(|| true).unwrap();
    assert_eq!(observe_grant(), original_grant);
    observe_access();
}
