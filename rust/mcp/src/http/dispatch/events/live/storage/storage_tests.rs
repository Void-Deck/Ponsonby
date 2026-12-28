// SPDX-License-Identifier: AGPL-3.0-only

use super::{Store, Subscriptions};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    hkdf::{HKDF_SHA256, Salt},
    rand::{SecureRandom, SystemRandom},
};
use rusqlite::{Connection, OpenFlags, params};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::{self, DirBuilder, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{self, Command},
};

const KEY: [u8; 32] = [0x46; 32];
const CONTEXT: &str = "notification-storage-fixture";
const SQLITE_HEADER: &[u8] = b"SQLite format 3\0";
const AUTHORITY: &str = "notifications.v1";
const FIXTURE_SECRET: &str = "fixture-secret-migration-retains-state";
const ABRUPT_WRITER_MARKER: &str = "PONSONBY_TEST_ABRUPT_SQLITE_WRITER";
const ABRUPT_WRITER_EXIT: i32 = 31;

struct Fixture {
    directory: PathBuf,
    uid: u32,
}

impl Fixture {
    fn new() -> Self {
        let mut random = [0; 8];
        SystemRandom::new().fill(&mut random).unwrap();
        let temp = fs::canonicalize(std::env::temp_dir()).unwrap();
        let directory = temp.join(format!(
            "ponsonby-notifications-{:016x}",
            u64::from_be_bytes(random)
        ));
        DirBuilder::new().mode(0o700).create(&directory).unwrap();
        let uid = fs::metadata(&directory).unwrap().uid();
        Self { directory, uid }
    }

    fn path(&self) -> PathBuf {
        self.directory.join(AUTHORITY)
    }

    fn store(&self) -> Store<'_> {
        Store::at(&self.directory, self.uid, &KEY, CONTEXT).unwrap()
    }

    fn save(&self, state: &Value) {
        self.store().save(&as_subscriptions(state.clone())).unwrap();
    }

    fn directory_entries(&self) -> BTreeSet<OsString> {
        fs::read_dir(&self.directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn write_private(path: &Path, bytes: &[u8]) {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
}

fn subscription_id(number: usize) -> String {
    format!("{number:042}A")
}

fn subscription(filter: Value) -> Value {
    json!({
        "binding": "fixture-mailbox-binding",
        "origin": "fixture-origin-digest",
        "filter": filter,
        "url": "https://callback.example.invalid/notifications",
        "secret": FIXTURE_SECRET,
        "started": 1_800_000_000_000_u64,
        "verified": 1_800_000_050_000_u64,
        "expires": 1_802_592_000_000_u64,
        "generation": "fixture-signing-revision",
        "registration_id": "fixture-registered-incarnation",
        "cursor": null,
        "waiting": [],
        "delivered": {},
        "failures": 0,
        "next_check": 1_800_000_065_000_u64,
        "status": {
            "reminder_observed": null,
            "delivery_acknowledged": true,
            "ownership_ambiguous": false
        }
    })
}

fn seeded_state() -> Value {
    let mut inbox = subscription(json!("Inbox"));
    inbox["cursor"] = json!([7, 71, 700]);
    inbox["waiting"] = json!([{
        "id": "fixture-pending-inbox-delivery",
        "reference": "fixture-msg-reference",
        "occurred_ms": 1_800_000_045_000_u64,
        "occurrence": null,
        "attempts": 3,
        "retry_ms": 1_800_000_067_000_u64
    }]);
    inbox["failures"] = json!(2);

    let mut reminder = subscription(json!({"Appointment": {"minutes": 15}}));
    reminder["status"]["reminder_observed"] = json!(true);
    reminder["delivered"] = json!({"fixture-reminder-occurrence": 1_800_000_030_000_u64});

    let mut changes = subscription(json!("AppointmentChanges"));
    changes["baseline"] = json!({
        "fixture-aggregate-only-reference": "fixture-keyed-aggregate",
        "fixture-field-digest-reference": {
            "aggregate": "fixture-new-keyed-aggregate",
            "fields": ["fixture-keyed-title", "fixture-keyed-start", null, null, null]
        }
    });
    json!({
        (subscription_id(1)): inbox,
        (subscription_id(2)): reminder,
        (subscription_id(3)): changes
    })
}

fn as_subscriptions(state: Value) -> Subscriptions {
    serde_json::from_value(state).unwrap()
}

fn assert_state(store: &Store<'_>, expected: &Value) {
    let actual = store.load().expect("read the complete notification store");
    assert_eq!(&serde_json::to_value(actual).unwrap(), expected);
}

fn assert_unavailable(store: Option<Store<'_>>, replacement: &Subscriptions) {
    if let Some(store) = store {
        assert!(store.load().is_none());
        assert!(store.save(replacement).is_none());
    }
}

fn legacy_file(state: &Value) -> Vec<u8> {
    let info = [CONTEXT.as_bytes()];
    let salt = Salt::new(HKDF_SHA256, b"ponsonby/notifications/v1");
    let pseudorandom_key = salt.extract(&KEY);
    let derived_key = pseudorandom_key.expand(&info, &AES_256_GCM).unwrap();
    let mut key_bytes = [0; 32];
    derived_key.fill(&mut key_bytes).unwrap();
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key_bytes).unwrap());

    let mut nonce_bytes = [0; 12];
    SystemRandom::new().fill(&mut nonce_bytes).unwrap();
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut ciphertext = serde_json::to_vec(state).unwrap();
    key.seal_in_place_append_tag(nonce, Aad::from(CONTEXT.as_bytes()), &mut ciphertext)
        .unwrap();
    let mut file = nonce_bytes.to_vec();
    file.extend(ciphertext);
    file
}

fn records(path: &Path) -> BTreeMap<String, Vec<u8>> {
    let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mut query = connection
        .prepare("SELECT id, record FROM subscription")
        .unwrap();
    query
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

#[test]
fn fresh_load_is_read_only_and_saves_to_the_original_path() {
    let fixture = Fixture::new();
    let empty_directory = fixture.directory_entries();
    assert_state(&fixture.store(), &json!({}));
    assert_eq!(fixture.directory_entries(), empty_directory);
    assert!(!fixture.path().exists());

    let state = seeded_state();
    fixture.save(&state);
    let before_read = fs::read(fixture.path()).unwrap();
    assert!(before_read.starts_with(SQLITE_HEADER));
    assert_eq!(
        fs::metadata(fixture.path()).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let entries_before_read = fixture.directory_entries();
    assert_state(&fixture.store(), &state);
    assert_eq!(fixture.directory_entries(), entries_before_read);
    assert_eq!(fs::read(fixture.path()).unwrap(), before_read);
}

#[test]
fn first_successful_save_migrates_legacy_state_and_removals_stay_removed() {
    let fixture = Fixture::new();
    let mut state = seeded_state();
    let legacy = legacy_file(&state);
    write_private(&fixture.path(), &legacy);

    let entries_before_read = fixture.directory_entries();
    assert_state(&fixture.store(), &state);
    assert_eq!(fixture.directory_entries(), entries_before_read);
    assert_eq!(fs::read(fixture.path()).unwrap(), legacy);

    let mut oversized = as_subscriptions(state.clone());
    oversized.get_mut(&subscription_id(1)).unwrap().secret = "s".repeat(8 * 1024 * 1024);
    assert!(fixture.store().save(&oversized).is_none());
    assert_eq!(fs::read(fixture.path()).unwrap(), legacy);

    state.as_object_mut().unwrap().remove(&subscription_id(2));
    let remaining = as_subscriptions(state.clone());
    assert_eq!(fixture.store().save(&remaining), Some(()));
    assert!(fs::read(fixture.path()).unwrap().starts_with(SQLITE_HEADER));
    assert_eq!(records(&fixture.path()).len(), 2);
    assert_state(&fixture.store(), &state);
    assert_eq!(fixture.store().save(&remaining), Some(()));
    assert_state(&fixture.store(), &state);

    assert_eq!(fixture.store().save(&Subscriptions::new()), Some(()));
    assert_state(&fixture.store(), &json!({}));
}

#[test]
fn status_reads_owner_read_only_legacy_state_but_migration_requires_write_mode() {
    let fixture = Fixture::new();
    let state = seeded_state();
    let legacy = legacy_file(&state);
    let authority = fixture.path();
    write_private(&authority, &legacy);
    fs::set_permissions(&authority, fs::Permissions::from_mode(0o400)).unwrap();

    let store = fixture.store();
    assert_state(&store, &state);
    assert_eq!(fs::read(&authority).unwrap(), legacy);
    assert_eq!(fs::metadata(&authority).unwrap().mode() & 0o777, 0o400);

    assert!(store.save(&as_subscriptions(state.clone())).is_none());
    assert_eq!(fs::read(&authority).unwrap(), legacy);
    assert_eq!(fs::metadata(&authority).unwrap().mode() & 0o777, 0o400);

    fs::set_permissions(&authority, fs::Permissions::from_mode(0o600)).unwrap();
    fixture.save(&state);
    assert!(fs::read(&authority).unwrap().starts_with(SQLITE_HEADER));
    assert_eq!(fs::metadata(&authority).unwrap().mode() & 0o777, 0o600);
    assert_state(&fixture.store(), &state);
}

#[test]
fn rejects_owner_read_only_sqlite_without_replacing_it() {
    let fixture = Fixture::new();
    let state = seeded_state();
    fixture.save(&state);
    let authority = fixture.path();
    let committed = fs::read(&authority).unwrap();
    fs::set_permissions(&authority, fs::Permissions::from_mode(0o400)).unwrap();

    assert_unavailable(
        Store::at(&fixture.directory, fixture.uid, &KEY, CONTEXT),
        &Subscriptions::new(),
    );
    assert_eq!(fs::read(&authority).unwrap(), committed);
    assert_eq!(fs::metadata(&authority).unwrap().mode() & 0o777, 0o400);

    fs::set_permissions(&authority, fs::Permissions::from_mode(0o600)).unwrap();
    assert_state(&fixture.store(), &state);
}

#[test]
fn blocked_migration_preserves_legacy_state_and_can_retry() {
    let fixture = Fixture::new();
    let state = seeded_state();
    let legacy = legacy_file(&state);
    write_private(&fixture.path(), &legacy);
    let store = fixture.store();
    let pending = fixture.directory.join(".notifications-pending");
    fs::create_dir(&pending).unwrap();

    let entries = as_subscriptions(state.clone());
    assert!(store.save(&entries).is_none());
    assert_eq!(fs::read(fixture.path()).unwrap(), legacy);

    fs::remove_dir(pending).unwrap();
    assert_state(&fixture.store(), &state);
    fixture.save(&state);
    assert!(fs::read(fixture.path()).unwrap().starts_with(SQLITE_HEADER));
    assert_state(&fixture.store(), &state);
}

#[test]
fn abandoned_transaction_preserves_committed_delivery_and_cursor() {
    let fixture = Fixture::new();
    let state = seeded_state();
    fixture.save(&state);
    let committed = records(&fixture.path());

    let writer = Connection::open(fixture.path()).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert!(!writer.is_autocommit());
    assert_eq!(
        writer
            .execute(
                "UPDATE subscription SET record = zeroblob(length(record))",
                []
            )
            .unwrap(),
        committed.len()
    );
    drop(writer);

    assert_eq!(records(&fixture.path()), committed);
    assert_state(&fixture.store(), &state);
}

fn abandon_notification_write(cache_settings: &str) -> ! {
    let directory = std::env::current_dir().unwrap();
    assert!(
        directory
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("ponsonby-notifications-"))
    );
    let writer =
        Connection::open_with_flags(directory.join(AUTHORITY), OpenFlags::SQLITE_OPEN_READ_WRITE)
            .unwrap();
    let journal_mode: String = writer
        .query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))
        .unwrap();
    assert_eq!(journal_mode, "delete");
    writer.execute_batch(cache_settings).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    let changed = writer
        .execute(
            "UPDATE subscription SET record = zeroblob(length(record))",
            [],
        )
        .unwrap();
    assert!(changed > 0);
    assert!(!writer.is_autocommit());
    process::exit(ABRUPT_WRITER_EXIT);
}

fn run_abrupt_notification_writer(fixture: &Fixture, test: &str) {
    let (_, module) = module_path!().split_once("::").unwrap();
    let name = format!("{module}::{test}");
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &name])
        .env(ABRUPT_WRITER_MARKER, "1")
        .current_dir(&fixture.directory)
        .output()
        .unwrap();
    assert_eq!(child.status.code(), Some(ABRUPT_WRITER_EXIT));
}

#[test]
fn resumes_committed_state_after_abrupt_sqlite_exit() {
    if std::env::var(ABRUPT_WRITER_MARKER).as_deref() == Ok("1") {
        // Keep dirty pages in memory so the abandoned rollback journal is non-hot.
        abandon_notification_write("PRAGMA cache_spill=OFF");
    }

    let fixture = Fixture::new();
    let mut state = seeded_state();
    fixture.save(&state);
    let database = fs::read(fixture.path()).unwrap();
    run_abrupt_notification_writer(&fixture, "resumes_committed_state_after_abrupt_sqlite_exit");

    let journal = fixture.directory.join("notifications.v1-journal");
    let metadata = fs::symlink_metadata(&journal).unwrap();
    assert!(metadata.is_file());
    assert_eq!(metadata.uid(), fixture.uid);
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    let journal_bytes = fs::read(&journal).unwrap();
    assert!(journal_bytes.len() > 8);
    assert_eq!(&journal_bytes[..8], &[0; 8]);

    let store = fixture.store();
    assert_state(&store, &state);
    assert_eq!(fs::read(&journal).unwrap(), journal_bytes);
    assert_eq!(fs::read(fixture.path()).unwrap(), database);

    let recovered = store.read(true).unwrap();
    assert_eq!(serde_json::to_value(recovered).unwrap(), state);
    state[subscription_id(1)]["next_check"] = json!(1_800_000_080_000_u64);
    fixture.save(&state);
    assert_state(&fixture.store(), &state);
}

#[test]
fn status_leaves_hot_journal_for_operational_recovery() {
    if std::env::var(ABRUPT_WRITER_MARKER).as_deref() == Ok("1") {
        abandon_notification_write(
            "PRAGMA cache_size=1; PRAGMA cache_spill=1; PRAGMA synchronous=FULL",
        );
    }

    let fixture = Fixture::new();
    let mut state = seeded_state();
    // The large record forces cache spill even at SQLite's largest page size.
    state[subscription_id(1)]["secret"] = json!("s".repeat(1024 * 1024));
    fixture.save(&state);
    let authority = fixture.path();
    let committed_database = fs::read(&authority).unwrap();

    run_abrupt_notification_writer(
        &fixture,
        "status_leaves_hot_journal_for_operational_recovery",
    );

    let journal = fixture.directory.join("notifications.v1-journal");
    let abandoned_database = fs::read(&authority).unwrap();
    let abandoned_journal = fs::read(&journal).unwrap();
    assert!(
        abandoned_database != committed_database,
        "the abandoned writer must have spilled dirty pages to the database"
    );
    {
        let reader =
            Connection::open_with_flags(&authority, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let read = reader.query_row("SELECT count(*) FROM subscription", [], |row| {
            row.get::<_, i64>(0)
        });
        assert!(
            matches!(read, Err(rusqlite::Error::SqliteFailure(error, _))
                if error.extended_code.get() == rusqlite::ffi::SQLITE_READONLY_ROLLBACK),
            "SQLite must require rollback before reading"
        );
    }

    let store = fixture.store();
    if let Some(status) = store.read(false) {
        assert!(
            serde_json::to_value(status).unwrap() == state,
            "status must return only the complete committed state"
        );
    }
    assert!(
        fs::read(&authority).unwrap() == abandoned_database,
        "status must leave the database bytes unchanged"
    );
    assert!(
        fs::read(&journal).unwrap() == abandoned_journal,
        "status must leave the journal bytes unchanged"
    );

    let recovered = store.read(true).expect("recover the hot journal");
    assert!(
        serde_json::to_value(recovered).unwrap() == state,
        "operational load must recover the complete committed state"
    );
    state[subscription_id(1)]["secret"] = json!(FIXTURE_SECRET);
    state[subscription_id(1)]["waiting"][0]["attempts"] = json!(4);
    fixture.save(&state);
    assert_state(&store, &state);
}

#[test]
fn updating_one_subscription_preserves_other_encrypted_records() {
    let fixture = Fixture::new();
    let mut state = seeded_state();
    fixture.save(&state);
    let before = records(&fixture.path());
    assert_eq!(before.len(), 3);
    assert!(before.values().all(|record| {
        !record
            .windows(FIXTURE_SECRET.len())
            .any(|bytes| bytes == FIXTURE_SECRET.as_bytes())
    }));

    state[subscription_id(1)]["waiting"][0]["attempts"] = json!(4);
    state[subscription_id(1)]["waiting"][0]["retry_ms"] = json!(1_800_000_080_000_u64);
    fixture.save(&state);

    let after = records(&fixture.path());
    assert!(before.keys().eq(after.keys()));
    assert_eq!(
        before
            .iter()
            .filter(|(id, record)| after.get(*id) == Some(*record))
            .count(),
        2
    );
    assert_state(&fixture.store(), &state);
}

#[test]
fn rejects_the_wrong_key_or_context_without_replacing_valid_state() {
    let fixture = Fixture::new();
    let state = seeded_state();
    fixture.save(&state);
    let prior = fs::read(fixture.path()).unwrap();

    let wrong_key = [0x32; 32];
    assert_unavailable(
        Store::at(&fixture.directory, fixture.uid, &wrong_key, CONTEXT),
        &Subscriptions::new(),
    );
    assert_unavailable(
        Store::at(
            &fixture.directory,
            fixture.uid,
            &KEY,
            "different-fixture-context",
        ),
        &Subscriptions::new(),
    );

    assert_eq!(fs::read(fixture.path()).unwrap(), prior);
    assert_state(&fixture.store(), &state);
}

#[test]
fn rejects_a_record_from_the_same_subscription_in_another_context() {
    let original = Fixture::new();
    let other = Fixture::new();
    let state = json!({(subscription_id(1)): subscription(json!("Inbox"))});
    let entries = as_subscriptions(state.clone());
    original.store().save(&entries).unwrap();
    let other_store = Store::at(
        &other.directory,
        other.uid,
        &KEY,
        "different-fixture-context",
    )
    .unwrap();
    other_store.save(&entries).unwrap();
    assert_state(&other_store, &state);

    let foreign_record = records(&other.path()).into_values().next().unwrap();
    let id = records(&original.path()).into_keys().next().unwrap();
    assert_eq!(
        Connection::open(original.path())
            .unwrap()
            .execute(
                "UPDATE subscription SET record = ?1 WHERE id = ?2",
                params![foreign_record, id],
            )
            .unwrap(),
        1
    );
    let prior = fs::read(original.path()).unwrap();
    assert_unavailable(
        Store::at(&original.directory, original.uid, &KEY, CONTEXT),
        &entries,
    );
    assert_eq!(fs::read(original.path()).unwrap(), prior);
}

#[test]
fn rejects_altered_or_missing_records_instead_of_returning_partial_state() {
    let changes = [
        "UPDATE subscription SET record = zeroblob(length(record)) WHERE id = ?1",
        "DELETE FROM subscription WHERE id = ?1",
    ];
    for change in changes {
        let fixture = Fixture::new();
        let entries = as_subscriptions(seeded_state());
        fixture.store().save(&entries).unwrap();
        let id = records(&fixture.path()).into_keys().next().unwrap();
        assert_eq!(
            Connection::open(fixture.path())
                .unwrap()
                .execute(change, [id])
                .unwrap(),
            1
        );

        let prior = fs::read(fixture.path()).unwrap();
        assert_unavailable(
            Store::at(&fixture.directory, fixture.uid, &KEY, CONTEXT),
            &entries,
        );
        assert_eq!(fs::read(fixture.path()).unwrap(), prior);
    }
}

#[test]
fn rejects_oversized_sqlite_state_without_losing_prior_deliveries() {
    let fixture = Fixture::new();
    let state = seeded_state();
    fixture.save(&state);

    let mut oversized = as_subscriptions(state.clone());
    // Each changed record fits by itself. The budget applies across all subscriptions.
    oversized.get_mut(&subscription_id(1)).unwrap().secret = "a".repeat(4 * 1024 * 1024);
    oversized.get_mut(&subscription_id(2)).unwrap().secret = "b".repeat(4 * 1024 * 1024);
    assert!(fixture.store().save(&oversized).is_none());
    assert_state(&fixture.store(), &state);
}

#[test]
fn accepts_32_subscriptions_but_refuses_a_33rd_without_truncating() {
    let fixture = Fixture::new();
    let mut entries: Subscriptions = (0..32)
        .map(|number| {
            let entry = serde_json::from_value(subscription(json!("TaskChanges"))).unwrap();
            (subscription_id(number), entry)
        })
        .collect();
    let state = serde_json::to_value(&entries).unwrap();
    fixture.store().save(&entries).unwrap();
    assert_state(&fixture.store(), &state);

    entries.insert(
        subscription_id(32),
        serde_json::from_value(subscription(json!("TaskChanges"))).unwrap(),
    );
    assert!(fixture.store().save(&entries).is_none());
    assert_state(&fixture.store(), &state);
}

#[test]
fn rejects_malformed_legacy_and_sqlite_files_without_overwriting_them() {
    let state = seeded_state();
    let entries = as_subscriptions(state.clone());
    let mut invalid_legacy = legacy_file(&state);
    let final_byte = invalid_legacy.last_mut().unwrap();
    *final_byte ^= 1;
    let malformed_files = [invalid_legacy, SQLITE_HEADER.to_vec()];

    for bytes in malformed_files {
        let fixture = Fixture::new();
        write_private(&fixture.path(), &bytes);
        assert_unavailable(
            Store::at(&fixture.directory, fixture.uid, &KEY, CONTEXT),
            &entries,
        );
        assert_eq!(fs::read(fixture.path()).unwrap(), bytes);
    }
}

#[test]
fn rejects_a_nonregular_authority_without_replacing_it() {
    let fixture = Fixture::new();
    fs::create_dir(fixture.path()).unwrap();
    let occupant = fixture.path().join("fixture-occupant");
    write_private(&occupant, b"untouched");

    assert_unavailable(
        Store::at(&fixture.directory, fixture.uid, &KEY, CONTEXT),
        &Subscriptions::new(),
    );
    assert_eq!(fs::read(occupant).unwrap(), b"untouched");
}

#[test]
fn rejects_an_authority_symlink_and_leaves_its_target_unchanged() {
    let fixture = Fixture::new();
    let target = fixture.directory.join("fixture-target");
    let state = seeded_state();
    let legacy = legacy_file(&state);
    write_private(&target, &legacy);
    symlink(&target, fixture.path()).unwrap();

    assert_unavailable(
        Store::at(&fixture.directory, fixture.uid, &KEY, CONTEXT),
        &Subscriptions::new(),
    );
    assert_eq!(fs::read_link(fixture.path()).unwrap(), target);
    assert_eq!(fs::read(target).unwrap(), legacy);
}

#[test]
fn rejects_an_unsafe_sidecar_then_recovers_prior_state_after_removal() {
    let fixture = Fixture::new();
    let state = seeded_state();
    fixture.save(&state);
    let database = fs::read(fixture.path()).unwrap();
    let target = fixture.directory.join("fixture-sidecar-target");
    write_private(&target, b"untouched");
    let sidecar = fixture.directory.join("notifications.v1-journal");
    symlink(&target, &sidecar).unwrap();

    assert_unavailable(
        Store::at(&fixture.directory, fixture.uid, &KEY, CONTEXT),
        &Subscriptions::new(),
    );
    assert_eq!(fs::read_link(&sidecar).unwrap(), target);
    assert_eq!(fs::read(target).unwrap(), b"untouched");
    assert_eq!(fs::read(fixture.path()).unwrap(), database);

    fs::remove_file(sidecar).unwrap();
    assert_state(&fixture.store(), &state);
}
