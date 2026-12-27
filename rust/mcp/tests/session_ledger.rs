// SPDX-License-Identifier: AGPL-3.0-only

#![cfg(unix)]

use std::cell::Cell;
use std::fs::{self, DirBuilder, Permissions};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ponsonby_mcp::session_ledger::{LedgerUnavailable, SessionLedger};
use ring::digest::{SHA256, digest};
use rusqlite::{Connection, Error, ErrorCode, params};

#[path = "support/tool_catalog.rs"]
mod tool_catalog;

const BINDING: &str = "fixture-enrollment-binding";
const MAILBOX: &str = "holder@example.invalid";
const FIRST_ACCESS: &str = "session-access-A";
const SECOND_ACCESS: &str = "session-access-B";
const REVISION: &str = "mail-consent-7";
const FIRST_SESSION: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const SECOND_SESSION: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA";
const INTERACTIVE: &str = "ponsonby.inbox.interactive";
const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const NOW: i64 = 100;
const LIVE: i64 = 300;

static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

struct LedgerFixture {
    root: PathBuf,
}

impl LedgerFixture {
    fn new(version: u8) -> Self {
        let fixture_number = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir()
            .canonicalize()
            .expect("system temporary directory")
            .join(format!(
                "ponsonby-session-ledger-{}-{fixture_number}",
                std::process::id()
            ));
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let fixture = Self { root };
        DirBuilder::new()
            .mode(0o700)
            .create(fixture.state_dir())
            .unwrap();

        let writer = Connection::open(fixture.database()).unwrap();
        fs::set_permissions(fixture.database(), Permissions::from_mode(0o600)).unwrap();
        writer
            .pragma_update(None, "journal_mode", "DELETE")
            .unwrap();
        writer
            .pragma_update(None, "application_id", 0x5041_5331)
            .unwrap();
        writer.pragma_update(None, "user_version", version).unwrap();
        let schema: serde_json::Value =
            serde_json::from_str(include_str!("fixtures/sign_in_schema_312.json")).unwrap();
        for group in ["v1", "v2_adds", "v3_adds"]
            .into_iter()
            .take(usize::from(version))
        {
            for declaration in schema[group].as_array().unwrap() {
                writer.execute_batch(declaration.as_str().unwrap()).unwrap();
            }
        }
        writer
            .execute(
                "INSERT INTO enrollment (singleton, binding) VALUES (1, ?1)",
                [holder_marker()],
            )
            .unwrap();
        fixture
    }

    fn state_dir(&self) -> PathBuf {
        self.root.join("private-state")
    }

    fn database(&self) -> PathBuf {
        self.state_dir().join("sign-in.sqlite")
    }

    fn owner_uid(&self) -> u32 {
        self.state_dir().metadata().unwrap().uid()
    }

    fn open(&self) -> Result<SessionLedger, LedgerUnavailable> {
        SessionLedger::open(&self.state_dir(), self.owner_uid(), BINDING, MAILBOX)
    }

    fn writer(&self) -> Connection {
        let writer = Connection::open(self.database()).unwrap();
        writer.busy_timeout(Duration::ZERO).unwrap();
        writer.pragma_update(None, "foreign_keys", true).unwrap();
        writer
    }
}

impl Drop for LedgerFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn hash_array(fields: &[&str]) -> String {
    let bytes = serde_json::to_vec(fields).unwrap();
    let fingerprint = digest(&SHA256, &bytes);
    let mut hexadecimal = String::with_capacity(64);
    for byte in fingerprint.as_ref() {
        use std::fmt::Write;
        write!(hexadecimal, "{byte:02x}").unwrap();
    }
    hexadecimal
}

fn enrollment_marker() -> String {
    hash_array(&["ponsonby/sign-in/v1", "enrollment", BINDING])
}

fn holder_marker() -> String {
    hash_array(&[
        "ponsonby/sign-in/holder-consent/v1",
        &enrollment_marker(),
        MAILBOX,
    ])
}

fn access_key(domain: &str, access: &str, revision: &str) -> String {
    hash_array(&[&holder_marker(), domain, access, revision])
}

fn insert_session(writer: &Connection, session: &str, scope: &str, expires: i64) {
    let scope = tool_catalog::reviewed_scope(scope);
    writer
        .execute(
            "INSERT INTO session (session_id, grant_hash, scope, expires_at) VALUES (?1, ?2, ?3, ?4)",
            params![session, HASH, scope, expires],
        )
        .unwrap();
}

fn insert_access(writer: &Connection, key: &str, session: &str, expires: i64) {
    writer
        .execute(
            "INSERT INTO access_token (jti_hash, session_id, expires_at) VALUES (?1, ?2, ?3)",
            params![key, session, expires],
        )
        .unwrap();
}

fn seed_two_sessions(writer: &Connection) {
    insert_session(writer, FIRST_SESSION, INTERACTIVE, LIVE);
    insert_access(
        writer,
        &access_key("folder-aware-access", FIRST_ACCESS, REVISION),
        FIRST_SESSION,
        LIVE,
    );
    insert_session(
        writer,
        SECOND_SESSION,
        "offline_access ponsonby.inbox.interactive",
        LIVE,
    );
    insert_access(
        writer,
        &access_key("access", SECOND_ACCESS, REVISION),
        SECOND_SESSION,
        LIVE,
    );
}

fn lookup(ledger: &SessionLedger, access: &str, revision: &str, now: i64) -> Option<String> {
    ledger
        .with_active(access, revision, || now, str::to_owned)
        .unwrap()
}

fn assert_absent(ledger: &SessionLedger, access: &str, revision: &str, now: i64) {
    let issued = ledger
        .with_active(
            access,
            revision,
            || now,
            |_| panic!("inactive lookup called use_session"),
        )
        .unwrap();
    assert_eq!(issued, None::<()>);
}

fn assert_unavailable(ledger: &SessionLedger, access: &str, revision: &str) {
    let result: Result<Option<()>, _> = ledger.with_active(
        access,
        revision,
        || NOW,
        |_| panic!("invalid lookup called use_session"),
    );
    assert!(result.is_err(), "invalid lookup was accepted");
}

fn assert_busy(result: Result<(), Error>) {
    match result.unwrap_err() {
        Error::SqliteFailure(error, _) => assert_eq!(error.code, ErrorCode::DatabaseBusy),
        error => panic!("expected SQLITE_BUSY, received {error}"),
    }
}

#[test]
fn reads_both_holder_key_forms_in_each_release_schema_without_writing() {
    for version in 1..=3 {
        let fixture = LedgerFixture::new(version);
        {
            let writer = fixture.writer();
            seed_two_sessions(&writer);
            if version == 3 {
                let reversed =
                    tool_catalog::reviewed_scope("ponsonby.inbox.interactive offline_access");
                writer
                    .execute(
                        "UPDATE session SET scope = ?1 WHERE session_id = ?2",
                        params![reversed, FIRST_SESSION],
                    )
                    .unwrap();
                writer
                    .execute(
                        "INSERT INTO mail_consent (singleton, record) VALUES (1, ?1)",
                        [b"synthetic-record".as_slice()],
                    )
                    .unwrap();
            }
        }
        let before = fs::read(fixture.database()).unwrap();
        let ledger = fixture.open().unwrap();
        let calls = Cell::new(0);
        let result = ledger
            .with_active(
                FIRST_ACCESS,
                REVISION,
                || NOW,
                |session| {
                    calls.set(calls.get() + 1);
                    assert_eq!(session, FIRST_SESSION);
                    42_u8
                },
            )
            .unwrap();
        assert_eq!(result, Some(42));
        assert_eq!(calls.get(), 1);
        assert_eq!(
            lookup(&ledger, SECOND_ACCESS, REVISION, NOW).as_deref(),
            Some(SECOND_SESSION)
        );
        drop(ledger);
        assert_eq!(fs::read(fixture.database()).unwrap(), before);
        assert_eq!(fs::read_dir(fixture.state_dir()).unwrap().count(), 1);
    }
}

#[test]
fn checks_distinct_access_and_session_expiry_boundaries() {
    let fixture = LedgerFixture::new(3);
    let writer = fixture.writer();
    seed_two_sessions(&writer);
    writer
        .execute(
            "UPDATE access_token SET expires_at = 200 WHERE session_id = ?1",
            [FIRST_SESSION],
        )
        .unwrap();
    writer
        .execute(
            "UPDATE session SET expires_at = 150 WHERE session_id = ?1",
            [SECOND_SESSION],
        )
        .unwrap();
    let ledger = fixture.open().unwrap();

    assert_eq!(
        lookup(&ledger, SECOND_ACCESS, REVISION, 149).as_deref(),
        Some(SECOND_SESSION)
    );
    assert_absent(&ledger, SECOND_ACCESS, REVISION, 150);
    assert_eq!(
        lookup(&ledger, FIRST_ACCESS, REVISION, 199).as_deref(),
        Some(FIRST_SESSION)
    );
    assert_absent(&ledger, FIRST_ACCESS, REVISION, 200);
}

#[test]
fn reads_a_committed_revision_change_without_a_new_handle() {
    let fixture = LedgerFixture::new(3);
    let mut writer = fixture.writer();
    seed_two_sessions(&writer);
    let ledger = fixture.open().unwrap();
    let next_revision = "mail-consent-8";
    assert_absent(&ledger, FIRST_ACCESS, next_revision, NOW);
    assert_eq!(
        lookup(&ledger, FIRST_ACCESS, REVISION, NOW).as_deref(),
        Some(FIRST_SESSION)
    );

    let renewal = writer.transaction().unwrap();
    assert_eq!(
        renewal
            .execute(
                "DELETE FROM access_token WHERE session_id = ?1",
                [FIRST_SESSION]
            )
            .unwrap(),
        1
    );
    insert_access(
        &renewal,
        &access_key("folder-aware-access", FIRST_ACCESS, next_revision),
        FIRST_SESSION,
        LIVE,
    );
    renewal.commit().unwrap();

    assert_absent(&ledger, FIRST_ACCESS, REVISION, NOW);
    assert_eq!(
        lookup(&ledger, FIRST_ACCESS, next_revision, NOW).as_deref(),
        Some(FIRST_SESSION)
    );
    assert_eq!(
        lookup(&ledger, SECOND_ACCESS, REVISION, NOW).as_deref(),
        Some(SECOND_SESSION)
    );
}

#[test]
fn a_sqlite_revocation_cannot_commit_between_the_clock_and_use_of_a_session() {
    let fixture = LedgerFixture::new(3);
    let writer = fixture.writer();
    seed_two_sessions(&writer);
    let ledger = fixture.open().unwrap();
    let clock_called = Cell::new(false);
    let result = ledger
        .with_active(
            FIRST_ACCESS,
            REVISION,
            || {
                assert_busy(writer.execute_batch("BEGIN EXCLUSIVE"));
                assert!(writer.is_autocommit());
                clock_called.set(true);
                NOW
            },
            |session| {
                assert!(clock_called.get());
                assert_eq!(session, FIRST_SESSION);
                writer.execute_batch("BEGIN IMMEDIATE").unwrap();
                assert_eq!(
                    writer
                        .execute("DELETE FROM session WHERE session_id = ?1", [FIRST_SESSION])
                        .unwrap(),
                    1
                );
                assert_busy(writer.execute_batch("COMMIT"));
                assert!(!writer.is_autocommit());
                "used"
            },
        )
        .unwrap();

    assert_eq!(result, Some("used"));
    writer.execute_batch("COMMIT").unwrap();
    assert_absent(&ledger, FIRST_ACCESS, REVISION, NOW);
    assert_eq!(
        lookup(&ledger, SECOND_ACCESS, REVISION, NOW).as_deref(),
        Some(SECOND_SESSION)
    );
}

#[test]
fn ignores_unbound_keys_and_rejects_ambiguity_across_both_holder_forms() {
    let fixture = LedgerFixture::new(3);
    let writer = fixture.writer();
    seed_two_sessions(&writer);
    let unbound_access = "U".repeat(64);
    insert_access(&writer, &unbound_access, FIRST_SESSION, LIVE);
    let ledger = fixture.open().unwrap();
    assert_absent(&ledger, &unbound_access, REVISION, NOW);
    assert_absent(&ledger, "unknown-access-JTI", REVISION, NOW);
    assert_absent(&ledger, FIRST_ACCESS, "wrong-revision", NOW);

    insert_access(
        &writer,
        &access_key("access", FIRST_ACCESS, REVISION),
        SECOND_SESSION,
        LIVE,
    );
    let mut called = false;
    let result = ledger.with_active(
        FIRST_ACCESS,
        REVISION,
        || NOW,
        |_| {
            called = true;
        },
    );
    assert!(!called, "ambiguous lookup called use_session");
    assert!(!matches!(result, Ok(Some(()))));
}

#[test]
fn rejects_ambiguity_when_only_one_of_two_holder_keys_has_a_session_family() {
    for (live_form, orphan_form) in [
        ("folder-aware-access", "access"),
        ("access", "folder-aware-access"),
    ] {
        let fixture = LedgerFixture::new(3);
        let mut writer = fixture.writer();
        insert_session(&writer, FIRST_SESSION, INTERACTIVE, LIVE);
        insert_session(&writer, SECOND_SESSION, INTERACTIVE, LIVE);
        insert_access(
            &writer,
            &access_key(live_form, FIRST_ACCESS, REVISION),
            FIRST_SESSION,
            LIVE,
        );
        let ledger = fixture.open().unwrap();
        assert_eq!(
            lookup(&ledger, FIRST_ACCESS, REVISION, NOW).as_deref(),
            Some(FIRST_SESSION)
        );

        let orphan_key = access_key(orphan_form, FIRST_ACCESS, REVISION);
        writer.pragma_update(None, "foreign_keys", false).unwrap();
        let change = writer.transaction().unwrap();
        insert_access(&change, &orphan_key, SECOND_SESSION, LIVE);
        assert_eq!(
            change
                .execute(
                    "DELETE FROM session WHERE session_id = ?1",
                    [SECOND_SESSION]
                )
                .unwrap(),
            1
        );
        change.commit().unwrap();

        let result: Result<Option<()>, _> = ledger.with_active(
            FIRST_ACCESS,
            REVISION,
            || NOW,
            |_| panic!("ambiguous lookup with a missing family called use_session"),
        );
        assert!(!matches!(result, Ok(Some(()))));

        assert_eq!(
            writer
                .execute(
                    "DELETE FROM access_token WHERE jti_hash = ?1",
                    [&orphan_key]
                )
                .unwrap(),
            1
        );
        assert_eq!(
            lookup(&ledger, FIRST_ACCESS, REVISION, NOW).as_deref(),
            Some(FIRST_SESSION)
        );
    }
}

#[test]
fn validates_jti_base64url_and_revision_utf16_at_the_declared_boundaries() {
    let fixture = LedgerFixture::new(3);
    let writer = fixture.writer();
    insert_session(&writer, FIRST_SESSION, INTERACTIVE, LIVE);
    let longest_access = format!("{}-_", "z".repeat(126));
    let longest_revision = format!("\"\\{}", "📨".repeat(63));
    for (access, revision) in [
        (FIRST_ACCESS, REVISION),
        (longest_access.as_str(), longest_revision.as_str()),
    ] {
        insert_access(
            &writer,
            &access_key("folder-aware-access", access, revision),
            FIRST_SESSION,
            LIVE,
        );
    }
    let ledger = fixture.open().unwrap();
    assert_eq!(
        lookup(&ledger, FIRST_ACCESS, REVISION, NOW).as_deref(),
        Some(FIRST_SESSION)
    );
    assert_eq!(
        lookup(&ledger, &longest_access, &longest_revision, NOW).as_deref(),
        Some(FIRST_SESSION)
    );
    assert_unavailable(&ledger, "short-access-id", REVISION);
    assert_unavailable(&ledger, &(longest_access + "z"), REVISION);
    assert_unavailable(&ledger, "session/access-A", REVISION);
    assert_unavailable(&ledger, FIRST_ACCESS, "");
    assert_unavailable(&ledger, FIRST_ACCESS, &(longest_revision + "x"));
}

#[test]
fn malformed_session_values_and_unknown_scope_never_reach_the_callback() {
    let malformed_session_id = "!".repeat(43);
    let malformed_grant_hash = HASH.to_uppercase();
    for (session, scope, grant_hash) in [
        (FIRST_SESSION, "ponsonby.inbox.interactive unknown", HASH),
        (malformed_session_id.as_str(), INTERACTIVE, HASH),
        (FIRST_SESSION, INTERACTIVE, malformed_grant_hash.as_str()),
    ] {
        // A stale tool review would mask the malformed value each case exercises.
        let scope = tool_catalog::reviewed_scope(scope);
        let fixture = LedgerFixture::new(3);
        let ledger = fixture.open().unwrap();
        let writer = fixture.writer();
        writer
            .execute(
                "INSERT INTO session (session_id, grant_hash, scope, expires_at) VALUES (?1, ?2, ?3, ?4)",
                params![session, grant_hash, scope, LIVE],
            )
            .unwrap();
        insert_access(
            &writer,
            &access_key("folder-aware-access", FIRST_ACCESS, REVISION),
            session,
            LIVE,
        );
        let result: Result<Option<()>, _> = ledger.with_active(
            FIRST_ACCESS,
            REVISION,
            || NOW,
            |_| panic!("ineligible session called use_session"),
        );
        assert!(!matches!(result, Ok(Some(()))));
    }
}

#[test]
fn rejects_non_holder_or_changed_enrollment() {
    let fixture = LedgerFixture::new(3);
    let writer = fixture.writer();
    seed_two_sessions(&writer);
    let ledger = fixture.open().unwrap();
    assert!(
        SessionLedger::open(
            &fixture.state_dir(),
            fixture.owner_uid(),
            BINDING,
            "different-holder@example.invalid"
        )
        .is_err()
    );
    writer
        .execute(
            "UPDATE enrollment SET binding = ?1 WHERE singleton = 1",
            [enrollment_marker()],
        )
        .unwrap();

    assert_unavailable(&ledger, FIRST_ACCESS, REVISION);
    assert!(fixture.open().is_err());
}

#[test]
fn rejects_wrong_application_versions_schema_and_foreign_keys() {
    for sql in [
        "PRAGMA application_id = 0x50415332",
        "PRAGMA user_version = 19",
        "PRAGMA user_version = 2",
        "CREATE TABLE unrelated (value TEXT) STRICT",
        "DROP INDEX access_by_session; CREATE INDEX access_by_session ON access_token (expires_at)",
        "PRAGMA foreign_keys = OFF;
         INSERT INTO access_token (jti_hash, session_id, expires_at)
         VALUES (printf('%064d', 0), printf('%043d', 0), 301)",
    ] {
        let fixture = LedgerFixture::new(1);
        fixture.writer().execute_batch(sql).unwrap();
        assert!(
            fixture.open().is_err(),
            "invalid schema or storage was admitted"
        );
    }
}

#[test]
fn rejects_unsafe_directory_and_database_identity_on_open() {
    let fixture = LedgerFixture::new(1);
    assert!(
        SessionLedger::open(
            &fixture.state_dir(),
            fixture.owner_uid() ^ 1,
            BINDING,
            MAILBOX
        )
        .is_err()
    );
    assert!(
        SessionLedger::open(
            std::path::Path::new("private-state"),
            fixture.owner_uid(),
            BINDING,
            MAILBOX
        )
        .is_err()
    );

    fs::set_permissions(fixture.state_dir(), Permissions::from_mode(0o750)).unwrap();
    assert!(fixture.open().is_err());
    fs::set_permissions(fixture.state_dir(), Permissions::from_mode(0o700)).unwrap();

    fs::set_permissions(fixture.database(), Permissions::from_mode(0o640)).unwrap();
    assert!(fixture.open().is_err());
    fs::set_permissions(fixture.database(), Permissions::from_mode(0o600)).unwrap();

    let alternate = fixture.root.join("alternate.sqlite");
    fs::hard_link(fixture.database(), &alternate).unwrap();
    assert!(fixture.open().is_err());
    fs::remove_file(&alternate).unwrap();
    fs::rename(fixture.database(), &alternate).unwrap();
    symlink(&alternate, fixture.database()).unwrap();
    assert!(fixture.open().is_err());
    fs::remove_file(fixture.database()).unwrap();
    fs::rename(&alternate, fixture.database()).unwrap();

    let alternate_dir = fixture.root.join("alternate-state");
    symlink(fixture.state_dir(), &alternate_dir).unwrap();
    for suffix in ["", "/", "/."] {
        let mut caller_path = alternate_dir.as_os_str().to_owned();
        caller_path.push(suffix);
        let caller_path = PathBuf::from(caller_path);
        assert!(caller_path.is_dir());
        assert!(
            SessionLedger::open(&caller_path, fixture.owner_uid(), BINDING, MAILBOX).is_err(),
            "directory symlink was admitted with suffix {suffix:?}"
        );
    }
    assert!(fixture.open().is_ok());
}

#[test]
fn rejects_sidecars_and_wal_without_replacing_or_repairing_state() {
    let fixture = LedgerFixture::new(3);
    let baseline = fs::read(fixture.database()).unwrap();
    for suffix in ["wal", "shm", "journal"] {
        let sidecar = fixture.state_dir().join(format!("sign-in.sqlite-{suffix}"));
        fs::write(&sidecar, b"unresolved-sidecar").unwrap();
        assert!(fixture.open().is_err(), "admitted {suffix} sidecar");
        assert_eq!(fs::read(&sidecar).unwrap(), b"unresolved-sidecar");
        assert_eq!(fs::read(fixture.database()).unwrap(), baseline);
        fs::remove_file(sidecar).unwrap();
    }

    {
        let writer = fixture.writer();
        let mode: String = writer
            .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
    }
    assert_eq!(fs::read_dir(fixture.state_dir()).unwrap().count(), 1);
    let wal_bytes = fs::read(fixture.database()).unwrap();
    assert!(fixture.open().is_err());
    assert_eq!(fs::read(fixture.database()).unwrap(), wal_bytes);
    assert_eq!(fs::read_dir(fixture.state_dir()).unwrap().count(), 1);
}

#[test]
fn an_open_handle_rechecks_mode_and_pins_both_inodes() {
    let fixture = LedgerFixture::new(3);
    seed_two_sessions(&fixture.writer());
    let ledger = fixture.open().unwrap();

    fs::set_permissions(fixture.database(), Permissions::from_mode(0o640)).unwrap();
    assert_unavailable(&ledger, FIRST_ACCESS, REVISION);
    fs::set_permissions(fixture.database(), Permissions::from_mode(0o600)).unwrap();

    let previous_database = fixture.root.join("previous.sqlite");
    fs::rename(fixture.database(), &previous_database).unwrap();
    fs::copy(&previous_database, fixture.database()).unwrap();
    assert_unavailable(&ledger, FIRST_ACCESS, REVISION);
    let replacement = fixture.open().unwrap();
    assert_eq!(
        lookup(&replacement, FIRST_ACCESS, REVISION, NOW).as_deref(),
        Some(FIRST_SESSION)
    );

    let previous_state = fixture.root.join("previous-state");
    fs::rename(fixture.state_dir(), &previous_state).unwrap();
    DirBuilder::new()
        .mode(0o700)
        .create(fixture.state_dir())
        .unwrap();
    fs::rename(previous_state.join("sign-in.sqlite"), fixture.database()).unwrap();
    assert_unavailable(&replacement, FIRST_ACCESS, REVISION);
    assert_eq!(
        lookup(&fixture.open().unwrap(), FIRST_ACCESS, REVISION, NOW).as_deref(),
        Some(FIRST_SESSION)
    );
}

#[test]
fn refuses_session_use_if_the_ledger_identity_changes_under_the_read_lock() {
    #[derive(Debug)]
    enum Replacement {
        Database,
        Directory,
    }

    for replacement in [Replacement::Database, Replacement::Directory] {
        let fixture = LedgerFixture::new(3);
        let writer = fixture.writer();
        seed_two_sessions(&writer);
        let ledger = fixture.open().unwrap();
        let database_inode = fixture.database().metadata().unwrap().ino();
        let directory_inode = fixture.state_dir().metadata().unwrap().ino();
        let mut clock_called = false;

        let result: Result<Option<()>, _> = ledger.with_active(
            FIRST_ACCESS,
            REVISION,
            || {
                assert_busy(writer.execute_batch("BEGIN EXCLUSIVE"));
                match replacement {
                    Replacement::Database => {
                        let copy = fixture.root.join("replacement.sqlite");
                        fs::copy(fixture.database(), &copy).unwrap();
                        fs::rename(copy, fixture.database()).unwrap();
                        assert_ne!(fixture.database().metadata().unwrap().ino(), database_inode);
                        assert_eq!(
                            fixture.state_dir().metadata().unwrap().ino(),
                            directory_inode
                        );
                    }
                    Replacement::Directory => {
                        let previous = fixture.root.join("previous-state");
                        fs::rename(fixture.state_dir(), &previous).unwrap();
                        DirBuilder::new()
                            .mode(0o700)
                            .create(fixture.state_dir())
                            .unwrap();
                        fs::rename(previous.join("sign-in.sqlite"), fixture.database()).unwrap();
                        assert_eq!(fixture.database().metadata().unwrap().ino(), database_inode);
                        assert_ne!(
                            fixture.state_dir().metadata().unwrap().ino(),
                            directory_inode
                        );
                    }
                }
                clock_called = true;
                NOW
            },
            |_| panic!("lookup used a session after replacing {replacement:?}"),
        );

        assert!(clock_called, "lookup did not reach the injected clock");
        assert!(
            result.is_err(),
            "lookup accepted a replaced {replacement:?}"
        );
        drop(writer);
        assert_eq!(
            lookup(&fixture.open().unwrap(), FIRST_ACCESS, REVISION, NOW).as_deref(),
            Some(FIRST_SESSION)
        );
    }
}

#[test]
fn corrupt_or_missing_state_fails_without_disclosing_private_inputs() {
    let fixture = LedgerFixture::new(3);
    let invalid_bytes = b"synthetic-private-ledger-content";
    fs::write(fixture.database(), invalid_bytes).unwrap();
    let error = fixture.open().err().expect("invalid ledger opened");
    let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(&error);
    while let Some(error) = cause {
        for diagnostic in [format!("{error}"), format!("{error:?}")] {
            for marker in [
                fixture.database().to_str().unwrap(),
                fixture.state_dir().to_str().unwrap(),
                "sign-in.sqlite",
                "synthetic-private-ledger-content",
                "file is not a database",
                BINDING,
                MAILBOX,
            ] {
                assert!(
                    !diagnostic.contains(marker),
                    "diagnostic disclosed a synthetic marker"
                );
            }
        }
        cause = error.source();
    }
    assert_eq!(fs::read(fixture.database()).unwrap(), invalid_bytes);
    fs::remove_file(fixture.database()).unwrap();
    assert!(fixture.open().is_err());
    assert_eq!(fs::read_dir(fixture.state_dir()).unwrap().count(), 0);
}

mod revocation {
    use std::fmt::Write as _;
    use std::fs::{self, DirBuilder, Permissions};
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};

    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use ponsonby_mcp::authorization::{Issuer, RevocationReply, RevocationRequest};
    use ponsonby_mcp::grant_snapshot::GrantStore;
    use ponsonby_mcp::session_ledger::SessionLedger;
    use ring::digest::{SHA256, digest};
    use rusqlite::{Connection, OpenFlags, params};

    use super::{
        BINDING, FIRST_ACCESS, FIRST_SESSION, HASH, LedgerFixture, MAILBOX, NOW, REVISION,
        SECOND_ACCESS, SECOND_SESSION, assert_absent, lookup, seed_two_sessions,
    };

    const CLIENT: &str = "fixture client:+/雪";
    const SECRET: &str = "fixture:+ /雪";
    const FORM: &str = "application/x-www-form-urlencoded";
    const UNKNOWN: &[u8] = b"token=fictional-unknown";
    const OLD_REFRESH: &str = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA";
    const NEW_REFRESH: &str = "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDA";
    const SIBLING_REFRESH: &str = "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEA";

    const PUBLIC_KEY: &[u8] = b"-----BEGIN PUBLIC KEY-----\n\
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAzth7lu9Z6gJjdfAJna8j\n\
sgfNozM+rDBCSmUs4d1vmYzA8QrLn3HqFv2YiFQquvzdlZqRTAVXAFnRPsz0C5g+\n\
Hf8xl3PpSvksXcmJvUdAn+Afhde/Y7AQoUE88l/c0t91HKDwx7MD1yL5NFKxHmTV\n\
bK51QxL0rEY35PrzNqiIeQMNLTBd/hpO5cKb0tDSgM03XIPR4iLC6zO43oqCt8D9\n\
I/91do9Nz4T0PvZYkkjDychNBnrtUw1eKbkHYjfs/2X/rm7JCxjXdKzFaRsryUVB\n\
ISR8ifS5/MJHOcOvowJRHn6rrAbxuXtYzHXOsucZHXLMLud9tlz6Uo1GhIYILbEw\n\
SwIDAQAB\n-----END PUBLIC KEY-----\n";

    // A fictional v1 snapshot with enrollment 11…, revision 22… and body permission.
    // The v1 anchor commits slot 0. These records use the synthetic key [0xa5; 32].
    const GRANT_SNAPSHOT: &str = concat!(
        "AgEAAAAAAAAAAAAAP+YBPkHkgCVKRkrsVqbOaSmc7RDMV2KgbtS2HvOHSCAyG0CkCq9lpn2X",
        "WNpjhY5j/iOP4FYu7zE0NZwanuNAQobdXx76cVcoip39lS2DUqwEs6agX1QtQkAmO3i+ODnY",
        "qflshCnDgp3OjrUv7rVMiMBx2w6E0C8dUfuTc4OxvCKvrWgChFs3+Wa8SAYy7mU36sY9CClQ",
        "M+07A6cQG8uTTngUX/2973XL86xZSsiWO+glmNe0lrioA2bNPfvhLITIMwjyvTuWg1NzgLpk",
        "EOkXYB1D8jCgSk7NcMKQs14qUQdVU/8s1PszINPeTw8Wmgam2zX6afujizdqVrDpFaWHLSq1",
        "qAqCPI0pmp7xrPru9lo=",
    );
    const GRANT_COMMIT: &str = concat!(
        "AQEAAAAAAAAAAAAA7+zmXC5xPGEgfTeVUacCIVvwRsmwskNxehaebRpgBfZsISEuRYO4uGCy",
        "USip71TtGfSfrSA5yFDXb4RYr8H/jVoPfinH57YteV2eLkrVDIBx1pEg6RvWhAhW0yraj+lE",
        "Hc5K4YfEZ7YpgfqHNDUFykCpM2zCItN+7b/wOIbwMqOvX6aJQSKOSSJZjnI6Rcf2HZ7XXL3v",
        "S9TXFWQaNaztK324zcts2TxYrQnxBEpFqTKP1mvE7/aYjvEPMKr5pZvWVVQMOd7ZGp6JJ6jr",
        "s7Z0gojLv3K+tz6vOfwtWjUNhydyBFbyWlUmd2VCo1V8ZLczQFhTLzUJfZMq2NIBZG6ovlvb",
        "Go5qRH+j9sp6I+c8UIA=",
    );

    struct RevocationFixture {
        ledger: SessionLedger,
        grants: GrantStore,
        files: LedgerFixture,
    }

    impl RevocationFixture {
        fn new() -> Self {
            let files = LedgerFixture::new(3);
            let state = files.root.join("grant-state");
            let anchor = files.root.join("grant-anchor");
            for directory in [&state, &anchor] {
                DirBuilder::new().mode(0o700).create(directory).unwrap();
            }
            let snapshot = state.join("grant-snapshot-0");
            fs::write(&snapshot, STANDARD.decode(GRANT_SNAPSHOT).unwrap()).unwrap();
            fs::set_permissions(&snapshot, Permissions::from_mode(0o600)).unwrap();
            let database = anchor.join("grant-anchor.sqlite");
            {
                let writer = Connection::open(&database).unwrap();
                fs::set_permissions(&database, Permissions::from_mode(0o600)).unwrap();
                writer
                    .pragma_update(None, "journal_mode", "TRUNCATE")
                    .unwrap();
                writer
                    .execute_batch(concat!(
                        "CREATE TABLE grant_commit (\n",
                        "          singleton INTEGER PRIMARY KEY CHECK (singleton = 1),\n",
                        "          encrypted_record BLOB NOT NULL\n",
                        "        ) STRICT",
                    ))
                    .unwrap();
                writer
                    .execute(
                        "INSERT INTO grant_commit VALUES (1, ?1)",
                        [STANDARD.decode(GRANT_COMMIT).unwrap()],
                    )
                    .unwrap();
            }
            fs::set_permissions(
                anchor.join("grant-anchor.sqlite-journal"),
                Permissions::from_mode(0o600),
            )
            .unwrap();
            let grants =
                GrantStore::open(&state, &anchor, files.owner_uid(), &[0xa5; 32], BINDING).unwrap();
            let ledger = files.open().unwrap();
            Self {
                ledger,
                grants,
                files,
            }
        }

        fn revoke(
            &self,
            client_id: &str,
            secret: &str,
            request: RevocationRequest<'_>,
        ) -> RevocationReply {
            let issuer = Issuer {
                issuer: "https://issuer.example.invalid",
                subject: MAILBOX,
                resource: "https://mcp.example.invalid/mcp",
                client_id,
                public_key_pem: PUBLIC_KEY,
            };
            let secret_digest = digest(&SHA256, secret.as_bytes());
            let secret_sha256: &[u8; 32] = secret_digest.as_ref().try_into().unwrap();
            issuer.revoke(request, secret_sha256, &self.grants, &self.ledger, NOW)
        }

        fn reply(
            &self,
            authorization: &[&str],
            content_type: &str,
            body: &[u8],
        ) -> RevocationReply {
            self.revoke(
                CLIENT,
                SECRET,
                RevocationRequest {
                    authorization,
                    content_type,
                    body,
                },
            )
        }
    }

    fn basic(encoded_pair: &str) -> String {
        format!("Basic {}", STANDARD.encode(encoded_pair))
    }

    fn valid_basic() -> String {
        basic("fixture+client%3A%2B%2F%E9%9B%AA:fixture%3A%2B+%2F%E9%9B%AA")
    }

    #[test]
    fn authenticates_one_canonical_bounded_basic_field() {
        let fixture = RevocationFixture::new();
        let valid = valid_basic();
        assert_eq!(fixture.reply(&[&valid], FORM, UNKNOWN), RevocationReply::Ok);
        let wrong_secret = basic("fixture+client%3A%2B%2F%E9%9B%AA:wrong");
        for fields in [
            &[][..],
            &[valid.as_str(), valid.as_str()],
            &[wrong_secret.as_str()],
            &["Bearer ignored"],
        ] {
            assert_eq!(
                fixture.reply(fields, FORM, UNKNOWN),
                RevocationReply::InvalidClient
            );
        }

        for (field, secret, expected) in [
            ("Basic YWJjOng=", "x", RevocationReply::Ok),
            ("Basic YWJjOng", "x", RevocationReply::InvalidClient),
            ("Basic YWJjOnh=", "x", RevocationReply::InvalidClient),
            ("Basic YWJjOiVaWg==", "%ZZ", RevocationReply::InvalidClient),
            ("Basic YWJjOiVGRg==", "�", RevocationReply::InvalidClient),
        ] {
            let request = RevocationRequest {
                authorization: &[field],
                content_type: FORM,
                body: UNKNOWN,
            };
            assert_eq!(fixture.revoke("abc", secret, request), expected);
        }

        // The six-byte Basic prefix and Base64 quartets make 16,382 the largest legal length.
        for (secret_length, field_length, expected) in [
            (12_278, 16_382, RevocationReply::Ok),
            (12_279, 16_386, RevocationReply::InvalidClient),
        ] {
            let secret = "s".repeat(secret_length);
            let field = basic(&format!("abc:{secret}"));
            assert_eq!(field.len(), field_length);
            let request = RevocationRequest {
                authorization: &[&field],
                content_type: FORM,
                body: UNKNOWN,
            };
            assert_eq!(fixture.revoke("abc", &secret, request), expected);
        }
    }

    #[test]
    fn validates_revocation_form_bounds_and_decoded_field_names() {
        let fixture = RevocationFixture::new();
        let field = valid_basic();
        let auth = &[field.as_str()];
        let content_type = format!("{FORM}; charset=UTF-8");
        let with_client = b"token=fictional-unknown&client_id=fixture+client%3A%2B%2F%E9%9B%AA&token_type_hint=unrecognized";
        assert_eq!(
            fixture.reply(auth, &content_type, with_client),
            RevocationReply::Ok
        );
        assert_eq!(
            fixture.reply(auth, "text/plain", UNKNOWN),
            RevocationReply::InvalidRequest
        );
        for body in [
            &b""[..],
            b"token=",
            b"token=a&%74oken=b",
            b"token=a&x=1&%78=2",
            b"token=a&x=%G0",
            b"token=a&x=%A",
            b"token=%FF",
            b"token=\xff",
            b"token=a&client_id=another",
            b"token=a&client_secret=x",
            b"token=a&client_assertion=x",
            b"token=a&client_assertion_type=x",
        ] {
            assert_eq!(
                fixture.reply(auth, FORM, body),
                RevocationReply::InvalidRequest
            );
        }

        let mut form = "token=fictional-unknown".to_owned();
        for index in 0..31 {
            write!(form, "&field{index}=x").unwrap();
        }
        assert_eq!(
            fixture.reply(auth, FORM, form.as_bytes()),
            RevocationReply::Ok
        );
        form.push_str("&extra=x");
        assert_eq!(
            fixture.reply(auth, FORM, form.as_bytes()),
            RevocationReply::InvalidRequest
        );

        let mut form = "token=fictional-unknown&padding=".to_owned();
        form.push_str(&"x".repeat(16_384 - form.len()));
        assert_eq!(
            fixture.reply(auth, FORM, form.as_bytes()),
            RevocationReply::Ok
        );
        form.push('x');
        assert_eq!(
            fixture.reply(auth, FORM, form.as_bytes()),
            RevocationReply::InvalidRequest
        );
    }

    #[test]
    fn revocation_refuses_a_held_reader_and_unsafe_sidecar_before_commit() {
        let fixture = RevocationFixture::new();
        {
            let writer = fixture.files.writer();
            seed_two_sessions(&writer);
            for (refresh, session, used) in [
                (OLD_REFRESH, FIRST_SESSION, 1),
                (NEW_REFRESH, FIRST_SESSION, 0),
                (SIBLING_REFRESH, SECOND_SESSION, 0),
            ] {
                insert_refresh(&writer, refresh, session, used);
            }
        }
        let field = valid_basic();
        let auth = &[field.as_str()];
        let form = format!("token={OLD_REFRESH}&token_type_hint=access_token");
        let revoke = || fixture.reply(auth, FORM, form.as_bytes());

        let reader =
            Connection::open_with_flags(fixture.files.database(), OpenFlags::SQLITE_OPEN_READ_ONLY)
                .unwrap();
        reader.execute_batch("BEGIN").unwrap();
        assert_eq!(count_refresh(&reader, FIRST_SESSION), 2);
        assert_eq!(revoke(), RevocationReply::Unavailable);
        reader.execute_batch("ROLLBACK").unwrap();
        assert_eq!(count_refresh(&reader, FIRST_SESSION), 2);
        assert_eq!(
            lookup(&fixture.ledger, FIRST_ACCESS, REVISION, NOW).as_deref(),
            Some(FIRST_SESSION)
        );

        let sidecar = fixture.files.state_dir().join("sign-in.sqlite-shm");
        let unrelated = fixture.files.root.join("unrelated");
        fs::write(&unrelated, b"unrelated synthetic bytes").unwrap();
        symlink(&unrelated, &sidecar).unwrap();
        assert_eq!(revoke(), RevocationReply::Unavailable);
        assert_eq!(fs::read_link(&sidecar).unwrap(), unrelated);
        assert_eq!(fs::read(&unrelated).unwrap(), b"unrelated synthetic bytes");
        fs::remove_file(sidecar).unwrap();
        assert_eq!(count_refresh(&reader, FIRST_SESSION), 2);
        assert_eq!(
            lookup(&fixture.ledger, FIRST_ACCESS, REVISION, NOW).as_deref(),
            Some(FIRST_SESSION)
        );

        assert_eq!(revoke(), RevocationReply::Ok);
        assert_eq!(revoke(), RevocationReply::Ok);
        let reopened = fixture.files.open().unwrap();
        assert_absent(&reopened, FIRST_ACCESS, REVISION, NOW);
        assert_eq!(count_refresh(&reader, FIRST_SESSION), 0);
        assert_eq!(count_refresh(&reader, SECOND_SESSION), 1);
        assert_eq!(
            lookup(&reopened, SECOND_ACCESS, REVISION, NOW).as_deref(),
            Some(SECOND_SESSION)
        );
    }

    #[test]
    fn folder_bound_refresh_revocation_requires_the_full_credential() {
        let fixture = RevocationFixture::new();
        let credential = format!("{NEW_REFRESH}.{HASH}");
        let sibling = format!("{SIBLING_REFRESH}.{HASH}");
        {
            let writer = fixture.files.writer();
            seed_two_sessions(&writer);
            insert_refresh(&writer, &credential, FIRST_SESSION, 0);
            insert_refresh(&writer, &sibling, SECOND_SESSION, 0);
        }
        let reader =
            Connection::open_with_flags(fixture.files.database(), OpenFlags::SQLITE_OPEN_READ_ONLY)
                .unwrap();
        let field = valid_basic();
        let revoke = |credential: &str| {
            let body = format!("token={credential}");
            fixture.reply(&[&field], FORM, body.as_bytes())
        };
        let wrong_suffix = format!("{NEW_REFRESH}.{}", "0".repeat(64));
        for unknown in [wrong_suffix.as_str(), NEW_REFRESH] {
            assert_eq!(revoke(unknown), RevocationReply::Ok);
            assert_eq!(count_refresh(&reader, FIRST_SESSION), 1);
            assert_eq!(
                lookup(&fixture.ledger, FIRST_ACCESS, REVISION, NOW).as_deref(),
                Some(FIRST_SESSION)
            );
        }

        assert_eq!(revoke(&credential), RevocationReply::Ok);
        let reopened = fixture.files.open().unwrap();
        assert_absent(&reopened, FIRST_ACCESS, REVISION, NOW);
        assert_eq!(count_refresh(&reader, FIRST_SESSION), 0);
        assert_eq!(count_refresh(&reader, SECOND_SESSION), 1);
        assert_eq!(
            lookup(&reopened, SECOND_ACCESS, REVISION, NOW).as_deref(),
            Some(SECOND_SESSION)
        );
    }

    fn insert_refresh(writer: &Connection, credential: &str, session: &str, used: i64) {
        let mut hash = String::with_capacity(64);
        for byte in digest(&SHA256, credential.as_bytes()).as_ref() {
            write!(hash, "{byte:02x}").unwrap();
        }
        writer
            .execute(
                "INSERT INTO refresh_token (token_hash, session_id, used) VALUES (?1, ?2, ?3)",
                params![hash, session, used],
            )
            .unwrap();
    }

    fn count_refresh(reader: &Connection, session: &str) -> i64 {
        reader
            .query_row(
                "SELECT count(*) FROM refresh_token WHERE session_id = ?1",
                [session],
                |row| row.get(0),
            )
            .unwrap()
    }
}
