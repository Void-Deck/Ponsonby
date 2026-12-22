// SPDX-License-Identifier: AGPL-3.0-only

#![cfg(unix)]

use std::fmt::Write as _;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ponsonby_mcp::grant_snapshot::{GrantStore, GrantUnavailable};
use ring::{aead, digest, hkdf};
use rusqlite::{Connection, ErrorCode};
use serde_json::json;

const KEY: [u8; 32] = [0xa5; 32];
const BINDING: &str = "fictional-enrollment/\"\n雪";
const ENROLLMENT: &str = "11111111111111111111111111111111";
const REVISION: &str = "22222222222222222222222222222222";
const NEXT_REVISION: &str = "33333333333333333333333333333333";
const OTHER_ENROLLMENT: &str = "44444444444444444444444444444444";
const OUTBOX: &str = "55555555555555555555555555555555";
const ANCHOR: &str = "grant-anchor.sqlite";
const DOMAIN: &str = "ponsonby/grant-store/v1";
const SCHEMA: &str = "CREATE TABLE grant_commit (
          singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
          encrypted_record BLOB NOT NULL
        ) STRICT";

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct GrantFixture {
    root: PathBuf,
    state: PathBuf,
    anchor: PathBuf,
}

impl GrantFixture {
    fn new() -> Self {
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "fictional-grant-{}-{}",
            std::process::id(),
            NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
        ));
        private_dir(&root);
        let state = root.join("state");
        let anchor = root.join("anchor");
        private_dir(&state);
        private_dir(&anchor);
        Self {
            root,
            state,
            anchor,
        }
    }

    fn initialized() -> Self {
        let fixture = Self::new();
        fixture.initialize(SCHEMA);
        fixture.install(0, &minimal_snapshot(ENROLLMENT, REVISION, true), 1);
        fixture
    }

    fn initialize(&self, schema: &str) {
        write_private(&self.anchor_db(), &[]);
        self.writer().execute_batch(schema).unwrap();
    }

    fn uid(&self) -> u32 {
        fs::metadata(&self.root).unwrap().uid()
    }

    fn anchor_db(&self) -> PathBuf {
        self.anchor.join(ANCHOR)
    }

    fn sidecar(&self, suffix: &str) -> PathBuf {
        self.anchor.join(format!("{ANCHOR}-{suffix}"))
    }

    fn slot(&self, slot: u8) -> PathBuf {
        self.state.join(format!("grant-snapshot-{slot}"))
    }

    fn writer(&self) -> Connection {
        let connection = Connection::open(self.anchor_db()).unwrap();
        let mode: String = connection
            .query_row("PRAGMA journal_mode = TRUNCATE", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "truncate");
        if self.sidecar("journal").exists() {
            fs::set_permissions(self.sidecar("journal"), fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        connection
    }

    fn commit(&self, record: &[u8]) {
        let mut connection = self.writer();
        let transaction = connection.transaction().unwrap();
        transaction
            .execute(
                "INSERT INTO grant_commit VALUES (1, ?1)
             ON CONFLICT (singleton) DO UPDATE SET encrypted_record = excluded.encrypted_record",
                [record],
            )
            .unwrap();
        transaction.commit().unwrap();
        fs::set_permissions(self.sidecar("journal"), fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn install(&self, slot: u8, snapshot: &str, sequence: u8) {
        let record = seal_json("snapshot", snapshot.as_bytes(), sequence);
        write_private(&self.slot(slot), &record);
        self.commit(&commit_record(slot, &record, sequence));
    }

    fn open(&self) -> Result<GrantStore, GrantUnavailable> {
        GrantStore::open(&self.state, &self.anchor, self.uid(), &KEY, BINDING)
    }
}

impl Drop for GrantFixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn private_dir(path: &Path) {
    DirBuilder::new().mode(0o700).create(path).unwrap();
}

fn write_private(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
}

fn minimal_snapshot(enrollment: &str, revision: &str, body: bool) -> String {
    json!({ "enrollmentId": enrollment, "revision": revision, "plainTextBody": body }).to_string()
}

fn seal_json(kind: &str, json: &[u8], sequence: u8) -> Vec<u8> {
    assert!(json.len() <= 256);
    let mut bytes = json.to_vec();
    bytes.resize(256, b' ');
    seal(kind, bytes, sequence)
}

fn seal(kind: &str, mut bytes: Vec<u8>, sequence: u8) -> Vec<u8> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]);
    let pseudorandom_key = salt.extract(&KEY);
    let info = [DOMAIN.as_bytes()];
    let encryption_key = pseudorandom_key.expand(&info, &aead::AES_256_GCM).unwrap();
    let mut key_bytes = [0_u8; 32];
    encryption_key.fill(&mut key_bytes).unwrap();
    let key =
        aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &key_bytes).unwrap());
    let kind_byte = if kind == "commit" { 1 } else { 2 };
    let mut nonce_prefix = [0_u8; 12];
    nonce_prefix[..2].copy_from_slice(&[kind_byte, sequence]);
    let nonce = aead::Nonce::assume_unique_for_key(nonce_prefix);
    let aad = serde_json::to_vec(&[DOMAIN, kind, BINDING]).unwrap();
    key.seal_in_place_append_tag(nonce, aead::Aad::from(aad), &mut bytes)
        .unwrap();
    let mut record = nonce_prefix.to_vec();
    record.extend(bytes);
    record
}

fn commitment_digest(record: &[u8]) -> String {
    let hash = digest::digest(&digest::SHA256, record);
    let mut hex = String::with_capacity(64);
    for byte in hash.as_ref() {
        write!(hex, "{byte:02x}").unwrap();
    }
    hex
}

fn commit_record(slot: u8, snapshot: &[u8], sequence: u8) -> Vec<u8> {
    let json = json!({ "slot": slot, "digest": commitment_digest(snapshot) }).to_string();
    seal_json("commit", json.as_bytes(), sequence)
}

fn assert_refused_at_open(result: Result<GrantStore, GrantUnavailable>, label: &str) {
    assert!(result.is_err(), "opened unavailable store: {label}");
}

fn assert_refused_at_lookup(store: &GrantStore, label: &str) {
    let result =
        store.with_current::<()>(|_| panic!("unavailable grant reached callback: {label}"));
    assert!(
        result.is_err(),
        "reported success for unavailable grant: {label}"
    );
}

#[test]
fn reads_only_the_current_snapshot_with_defaults_and_full_inbox_permissions() {
    let fixture = GrantFixture::initialized();
    let journal = fixture.sidecar("journal");
    let metadata = fs::metadata(&journal).unwrap();
    assert_eq!(metadata.len(), 0);
    assert_eq!(metadata.mode() & 0o777, 0o600);
    write_private(&fixture.slot(1), b"incomplete slot");
    let snapshot_bytes = fs::read(fixture.slot(0)).unwrap();
    let anchor_bytes = fs::read(fixture.anchor_db()).unwrap();

    let store = fixture.open().unwrap();
    let mut calls = 0;
    let result = store.with_current(|snapshot| {
        calls += 1;
        assert_eq!(snapshot.enrollment_id, ENROLLMENT);
        assert_eq!(snapshot.revision, REVISION);
        assert_eq!(snapshot.permissions.masks(), (0, 0));
        assert!(snapshot.permissions.can_open_body());
        assert!(!snapshot.permissions.can_list());
        assert!(!snapshot.permissions.can_change_read_state());
        37
    });
    assert_eq!(calls, 1);
    assert_eq!(result.unwrap(), 37);
    assert_eq!(fs::read(fixture.anchor_db()).unwrap(), anchor_bytes);
    assert_eq!(fs::read(fixture.slot(0)).unwrap(), snapshot_bytes);
    assert_eq!(fs::read(fixture.slot(1)).unwrap(), b"incomplete slot");
    assert_eq!(fs::read(&journal).unwrap(), b"");
    fs::remove_file(&journal).unwrap();
    fixture.open().unwrap().with_current(|_| ()).unwrap();
    assert!(!journal.exists());

    let expanded = json!({
        "enrollmentId": ENROLLMENT, "revision": NEXT_REVISION, "plainTextBody": true,
        "listing": 63, "search": 31, "readState": true, "drafts": 3, "outbox": OUTBOX
    });
    fixture.install(1, &expanded.to_string(), 2);
    store
        .with_current(|snapshot| {
            assert_eq!(snapshot.enrollment_id, ENROLLMENT);
            assert_eq!(snapshot.revision, NEXT_REVISION);
            assert_eq!(snapshot.permissions.masks(), (63, 31));
            assert!(snapshot.permissions.can_open_body());
            assert!(snapshot.permissions.can_list());
            assert!(snapshot.permissions.can_change_read_state());
        })
        .unwrap();
}

#[test]
fn observes_commits_without_falling_back_to_an_authenticated_older_slot() {
    let fixture = GrantFixture::initialized();
    let store = fixture.open().unwrap();
    let old = fs::read(fixture.slot(0)).unwrap();
    let staged = seal_json(
        "snapshot",
        minimal_snapshot(ENROLLMENT, NEXT_REVISION, false).as_bytes(),
        2,
    );
    write_private(&fixture.slot(1), &staged);
    store
        .with_current(|snapshot| assert_eq!(snapshot.revision, REVISION))
        .unwrap();

    fixture.commit(&commit_record(1, &staged, 2));
    store
        .with_current(|snapshot| {
            assert_eq!(snapshot.revision, NEXT_REVISION);
            assert!(!snapshot.permissions.can_open_body());
        })
        .unwrap();

    write_private(&fixture.slot(1), &old);
    assert_refused_at_lookup(&store, "authentic old snapshot against new commitment");
    assert_refused_at_open(
        fixture.open(),
        "authentic old snapshot against new commitment",
    );
    assert_eq!(fs::read(fixture.slot(0)).unwrap(), old);
    assert_eq!(fs::read(fixture.slot(1)).unwrap(), old);

    write_private(&fixture.slot(1), &staged);
    store
        .with_current(|snapshot| assert_eq!(snapshot.revision, NEXT_REVISION))
        .unwrap();
    fixture.install(0, &minimal_snapshot(OTHER_ENROLLMENT, REVISION, true), 3);
    assert_refused_at_lookup(&store, "new enrollment at original filesystem identity");
    fixture
        .open()
        .unwrap()
        .with_current(|snapshot| {
            assert_eq!(snapshot.enrollment_id, OTHER_ENROLLMENT);
        })
        .unwrap();
}

#[test]
fn rejects_authenticated_invalid_snapshot_shapes_and_authority() {
    let fixture = GrantFixture::initialized();
    let store = fixture.open().unwrap();
    let body = minimal_snapshot(ENROLLMENT, NEXT_REVISION, false);
    let cases = [
        ("unknown field", r#","syntheticUnknown":0"#),
        ("duplicate required field", r#","plainTextBody":true"#),
        (
            "duplicate optional field",
            r#","readState":false,"readState":true"#,
        ),
        ("listing null", r#","listing":null"#),
        ("search null", r#","search":null"#),
        ("read state null", r#","readState":null"#),
        ("drafts null", r#","drafts":null"#),
        ("outbox null", r#","outbox":null"#),
        ("listing not unsigned", r#","listing":-1"#),
        ("listing overflow", r#","listing":18446744073709551616"#),
        ("listing unknown bit", r#","listing":64"#),
        ("listing float", r#","listing":1.0"#),
        ("search unknown bit", r#","listing":63,"search":32"#),
        ("search on hidden list field", r#","listing":1,"search":1"#),
        ("search without body grant", r#","listing":1,"search":8"#),
        ("read state integer", r#","readState":1"#),
        (
            "drafts unknown bit",
            r#","drafts":4,"outbox":"55555555555555555555555555555555""#,
        ),
        ("drafts without outbox", r#","drafts":1"#),
        (
            "outbox without drafts",
            r#","drafts":0,"outbox":"55555555555555555555555555555555""#,
        ),
        ("invalid outbox id", r#","drafts":1,"outbox":"Short""#),
    ];
    for (index, (label, suffix)) in cases.into_iter().enumerate() {
        let invalid = format!("{}{suffix}}}", body.strip_suffix('}').unwrap());
        fixture.install(1, &invalid, u8::try_from(index + 2).unwrap());
        assert_refused_at_lookup(&store, label);
    }
    for (index, (label, invalid)) in [
        ("not an object", "[]".to_string()),
        (
            "missing body",
            json!({"enrollmentId": ENROLLMENT, "revision": REVISION}).to_string(),
        ),
        (
            "wrong body type",
            json!({"enrollmentId": ENROLLMENT, "revision": REVISION, "plainTextBody": "false"})
                .to_string(),
        ),
        (
            "short enrollment id",
            minimal_snapshot("123", REVISION, false),
        ),
        (
            "uppercase revision",
            minimal_snapshot(ENROLLMENT, &"A".repeat(32), false),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        fixture.install(1, &invalid, u8::try_from(index + 40).unwrap());
        assert_refused_at_lookup(&store, label);
    }
}

#[test]
fn rejects_commit_shape_ciphertext_and_record_length_errors() {
    let fixture = GrantFixture::initialized();
    let store = fixture.open().unwrap();
    let snapshot = fs::read(fixture.slot(0)).unwrap();
    let hash = commitment_digest(&snapshot);
    for (index, (label, body)) in [
        (
            "unknown commit field",
            format!(r#"{{"slot":0,"digest":"{hash}","extra":0}}"#),
        ),
        (
            "duplicate slot",
            format!(r#"{{"slot":0,"slot":0,"digest":"{hash}"}}"#),
        ),
        (
            "duplicate digest",
            format!(r#"{{"slot":0,"digest":"{hash}","digest":"{hash}"}}"#),
        ),
        ("unknown slot", format!(r#"{{"slot":2,"digest":"{hash}"}}"#)),
        (
            "noninteger slot",
            format!(r#"{{"slot":0.0,"digest":"{hash}"}}"#),
        ),
        ("missing digest", r#"{"slot":0}"#.to_string()),
        (
            "uppercase digest",
            format!(r#"{{"slot":0,"digest":"{}"}}"#, hash.to_uppercase()),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        fixture.commit(&seal_json(
            "commit",
            body.as_bytes(),
            u8::try_from(index + 2).unwrap(),
        ));
        assert_refused_at_lookup(&store, label);
    }

    let mut tampered_commit = commit_record(0, &snapshot, 40);
    tampered_commit[12] ^= 1;
    fixture.commit(&tampered_commit);
    assert_refused_at_lookup(&store, "commit ciphertext modified");
    fixture.commit(&commit_record(0, &snapshot, 41)[..283]);
    assert_refused_at_lookup(&store, "short commit");
    let body = format!(r#"{{"slot":0,"digest":"{hash}"}}"#);
    fixture.commit(&seal_json("snapshot", body.as_bytes(), 42));
    assert_refused_at_lookup(&store, "commit sealed for snapshot purpose");

    let mut tampered_snapshot = snapshot.clone();
    tampered_snapshot[283] ^= 1;
    let mut overlong = snapshot.clone();
    overlong.push(0);
    let mut invalid_utf8 = minimal_snapshot(ENROLLMENT, REVISION, true).into_bytes();
    invalid_utf8.push(0xff);
    let wrong_purpose = seal_json(
        "commit",
        minimal_snapshot(ENROLLMENT, REVISION, true).as_bytes(),
        43,
    );
    for (index, (label, bytes)) in [
        ("short snapshot", snapshot[..283].to_vec()),
        ("long snapshot", overlong),
        (
            "snapshot tag modified with matching digest",
            tampered_snapshot,
        ),
        ("snapshot sealed for commit purpose", wrong_purpose),
        (
            "authenticated non-UTF-8 plaintext",
            seal_json("snapshot", &invalid_utf8, 44),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        write_private(&fixture.slot(0), &bytes);
        fixture.commit(&commit_record(0, &bytes, u8::try_from(index + 50).unwrap()));
        assert_refused_at_lookup(&store, label);
    }
}

#[test]
fn requires_ascii_space_padding_in_each_authenticated_record() {
    let fixture = GrantFixture::initialized();
    let store = fixture.open().unwrap();
    let snapshot = fs::read(fixture.slot(0)).unwrap();
    let snapshot_json = minimal_snapshot(ENROLLMENT, REVISION, true);
    let commitment_json = json!({ "slot": 0, "digest": commitment_digest(&snapshot) }).to_string();
    let pad = |object: &str, padding: u8| {
        let mut plaintext = object.as_bytes().to_vec();
        plaintext.resize(256, padding);
        plaintext
    };
    store
        .with_current(|grant| assert_eq!(grant.revision, REVISION))
        .unwrap();

    for (padding, sequence) in [(b'\t', 10), (b'\n', 20)] {
        let commit = seal("commit", pad(&commitment_json, padding), sequence);
        fixture.commit(&commit);
        assert_refused_at_lookup(&store, "committed JSON followed by non-space padding");

        let invalid_snapshot = seal("snapshot", pad(&snapshot_json, padding), sequence);
        write_private(&fixture.slot(0), &invalid_snapshot);
        fixture.commit(&commit_record(0, &invalid_snapshot, sequence + 1));
        assert_refused_at_lookup(
            &store,
            "selected snapshot JSON followed by non-space padding",
        );

        write_private(&fixture.slot(0), &snapshot);
        fixture.commit(&commit_record(0, &snapshot, sequence + 2));
        store
            .with_current(|grant| assert_eq!(grant.revision, REVISION))
            .unwrap();
    }
}

#[test]
fn rejects_incompatible_sqlite_pragmas_schema_and_empty_singleton() {
    let fixture = GrantFixture::initialized();
    let store = fixture.open().unwrap();
    let writer = fixture.writer();
    for (label, change, undo) in [
        (
            "application id",
            "PRAGMA application_id = 42",
            "PRAGMA application_id = 0",
        ),
        (
            "schema version",
            "PRAGMA user_version = 1",
            "PRAGMA user_version = 0",
        ),
        (
            "extra table",
            "CREATE TABLE noise (x INTEGER)",
            "DROP TABLE noise",
        ),
        (
            "extra view",
            "CREATE VIEW noise AS SELECT 1",
            "DROP VIEW noise",
        ),
        (
            "extra index",
            "CREATE INDEX noise ON grant_commit (encrypted_record)",
            "DROP INDEX noise",
        ),
        (
            "extra trigger",
            "CREATE TRIGGER noise AFTER UPDATE ON grant_commit BEGIN SELECT 1; END",
            "DROP TRIGGER noise",
        ),
    ] {
        writer.execute_batch(change).unwrap();
        assert_refused_at_lookup(&store, label);
        writer.execute_batch(undo).unwrap();
        store.with_current(|_| ()).unwrap();
    }

    writer
        .execute_batch("PRAGMA ignore_check_constraints = ON")
        .unwrap();
    writer.execute(
        "INSERT INTO grant_commit SELECT 2, encrypted_record FROM grant_commit WHERE singleton = 1",
        [],
    ).unwrap();
    assert_refused_at_lookup(&store, "unexpected additional committed row");
    writer
        .execute_batch(
            "DELETE FROM grant_commit WHERE singleton = 2; PRAGMA ignore_check_constraints = OFF",
        )
        .unwrap();
    store.with_current(|_| ()).unwrap();

    writer.execute_batch("DELETE FROM grant_commit").unwrap();
    assert_refused_at_lookup(&store, "missing singleton");
    writer
        .execute_batch(
            "DROP TABLE grant_commit;
         CREATE TABLE grant_commit (
           singleton INTEGER PRIMARY KEY, encrypted_record BLOB NOT NULL
         ) STRICT",
        )
        .unwrap();
    let snapshot = fs::read(fixture.slot(0)).unwrap();
    fixture.commit(&commit_record(0, &snapshot, 2));
    assert_refused_at_lookup(&store, "substitute table without singleton check");
}

#[test]
fn requires_private_regular_unlinked_files_and_refuses_sqlite_sidecars() {
    let fixture = GrantFixture::initialized();
    let store = fixture.open().unwrap();
    let anchor = fixture.anchor_db();
    let snapshot = fixture.slot(0);
    let anchor_bytes = fs::read(&anchor).unwrap();
    let snapshot_bytes = fs::read(&snapshot).unwrap();
    for path in [&anchor, &snapshot] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o640)).unwrap();
        assert_refused_at_lookup(&store, "file readable by group");
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        let alias = fixture.root.join("alias");
        fs::hard_link(path, &alias).unwrap();
        assert_refused_at_lookup(&store, "file has a hard link");
        fs::remove_file(&alias).unwrap();
    }
    for suffix in ["wal", "shm"] {
        let sidecar = fixture.sidecar(suffix);
        write_private(&sidecar, &[]);
        assert_refused_at_lookup(&store, suffix);
        fs::remove_file(sidecar).unwrap();
    }
    let journal = fixture.sidecar("journal");
    write_private(&journal, b"unresolved");
    assert_refused_at_lookup(&store, "nonempty rollback journal");
    assert_eq!(fs::read(&journal).unwrap(), b"unresolved");
    assert_eq!(fs::read(&anchor).unwrap(), anchor_bytes);
    assert_eq!(fs::read(&snapshot).unwrap(), snapshot_bytes);
    write_private(&journal, b"");
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o644)).unwrap();
    assert_refused_at_lookup(&store, "nonprivate empty rollback journal");
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o600)).unwrap();

    fs::remove_file(&snapshot).unwrap();
    assert_refused_at_lookup(&store, "missing active snapshot");
    assert!(!snapshot.exists());
    let saved = fixture.root.join("saved-snapshot");
    write_private(&saved, &snapshot_bytes);
    symlink(&saved, &snapshot).unwrap();
    assert_refused_at_lookup(&store, "active slot symlink");
    fs::remove_file(&snapshot).unwrap();
    write_private(&snapshot, &snapshot_bytes);

    let saved = fixture.root.join("saved-anchor");
    fs::rename(&anchor, &saved).unwrap();
    assert_refused_at_lookup(&store, "missing anchor");
    assert!(!anchor.exists());
    symlink(&saved, &anchor).unwrap();
    assert_refused_at_open(fixture.open(), "anchor symlink");
}

#[test]
fn refuses_symlinked_nested_nonprivate_or_replaced_directories_and_anchors() {
    let fixture = GrantFixture::initialized();
    let store = fixture.open().unwrap();
    for (path, other) in [
        (&fixture.state, &fixture.anchor),
        (&fixture.anchor, &fixture.state),
    ] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o750)).unwrap();
        assert_refused_at_lookup(&store, "directory accessible by group");
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        let alias = fixture.root.join("symlink");
        symlink(path, &alias).unwrap();
        for spelling in [alias.clone(), alias.join(""), alias.join(".")] {
            let (state, anchor) = if path == &fixture.state {
                (&spelling, other)
            } else {
                (other, &spelling)
            };
            assert_refused_at_open(
                GrantStore::open(state, anchor, fixture.uid(), &KEY, BINDING),
                "directory symlink including slash and dot aliases",
            );
        }
        fs::remove_file(alias).unwrap();
    }
    assert_refused_at_open(
        GrantStore::open(
            Path::new("state"),
            &fixture.anchor,
            fixture.uid(),
            &KEY,
            BINDING,
        ),
        "relative state path",
    );

    let nested = fixture.state.join("nested-anchor");
    private_dir(&nested);
    write_private(
        &nested.join(ANCHOR),
        &fs::read(fixture.anchor_db()).unwrap(),
    );
    assert_refused_at_open(
        GrantStore::open(&fixture.state, &nested, fixture.uid(), &KEY, BINDING),
        "valid anchor nested inside valid state",
    );
    write_private(
        &fixture.state.join(ANCHOR),
        &fs::read(fixture.anchor_db()).unwrap(),
    );
    assert_refused_at_open(
        GrantStore::open(&fixture.state, &fixture.state, fixture.uid(), &KEY, BINDING),
        "valid state and anchor files in same directory",
    );
    fs::remove_dir_all(nested).unwrap();
    fs::remove_file(fixture.state.join(ANCHOR)).unwrap();

    let saved_state = fixture.root.join("saved-state");
    fs::rename(&fixture.state, &saved_state).unwrap();
    assert_refused_at_lookup(&store, "missing state directory");
    private_dir(&fixture.state);
    write_private(
        &fixture.slot(0),
        &fs::read(saved_state.join("grant-snapshot-0")).unwrap(),
    );
    fixture.open().unwrap();
    assert_refused_at_lookup(&store, "same bytes in replacement state directory");
    fs::remove_dir_all(&fixture.state).unwrap();
    fs::rename(saved_state, &fixture.state).unwrap();
    store.with_current(|_| ()).unwrap();

    let original_anchor = fixture.anchor_db();
    let saved_anchor = fixture.root.join("saved-anchor");
    fs::rename(&original_anchor, &saved_anchor).unwrap();
    write_private(&original_anchor, &fs::read(&saved_anchor).unwrap());
    fixture.open().unwrap();
    assert_refused_at_lookup(&store, "same bytes in replacement anchor file");
    fs::remove_file(&original_anchor).unwrap();
    fs::rename(saved_anchor, &original_anchor).unwrap();

    let saved_directory = fixture.root.join("saved-anchor-directory");
    fs::rename(&fixture.anchor, &saved_directory).unwrap();
    private_dir(&fixture.anchor);
    fs::rename(saved_directory.join(ANCHOR), &original_anchor).unwrap();
    fixture.open().unwrap();
    assert_refused_at_lookup(&store, "same anchor inode in replacement anchor directory");
}

#[test]
fn authenticates_at_open_and_exposes_only_sanitized_errors() {
    let fixture = GrantFixture::initialized();
    let wrong_binding = "different-synthetic-binding";
    let cases = [
        ([0x4a; 32], BINDING, fixture.uid()),
        (KEY, wrong_binding, fixture.uid()),
        (KEY, "", fixture.uid()),
        (KEY, BINDING, fixture.uid() ^ 1),
    ];
    for (key, binding, uid) in cases {
        let Err(error) = GrantStore::open(&fixture.state, &fixture.anchor, uid, &key, binding)
        else {
            panic!("invalid input authenticated a store")
        };
        assert_redacted(&error, &fixture);
    }
    let store = fixture.open().unwrap();
    fs::remove_file(fixture.slot(0)).unwrap();
    let error = store
        .with_current(|_| panic!("missing record reached callback"))
        .unwrap_err();
    assert_redacted(&error, &fixture);
}

fn assert_redacted(error: &GrantUnavailable, fixture: &GrantFixture) {
    let key = "a5".repeat(32);
    let markers = [
        fixture.root.to_str().unwrap(),
        fixture.root.file_name().unwrap().to_str().unwrap(),
        BINDING,
        "fictional-enrollment",
        "different-synthetic-binding",
        ENROLLMENT,
        REVISION,
        &key,
        ANCHOR,
        "grant-snapshot-0",
    ];
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(error) = source {
        let display = error.to_string();
        let debug = format!("{error:?}");
        assert!(!display.is_empty());
        for marker in markers {
            assert!(
                !display.contains(marker),
                "Display disclosed protected storage details"
            );
            assert!(
                !debug.contains(marker),
                "Debug disclosed protected storage details"
            );
        }
        source = error.source();
    }
}

#[test]
fn holds_the_read_transaction_through_the_callback_and_bounds_a_busy_open() {
    let fixture = GrantFixture::initialized();
    let store = fixture.open().unwrap();
    let writer = fixture.writer();
    writer.busy_timeout(Duration::ZERO).unwrap();
    let next = seal_json(
        "snapshot",
        minimal_snapshot(ENROLLMENT, NEXT_REVISION, false).as_bytes(),
        2,
    );
    write_private(&fixture.slot(1), &next);
    let commit = commit_record(1, &next, 2);

    store
        .with_current(|snapshot| {
            assert_eq!(snapshot.revision, REVISION);
            writer.execute_batch("BEGIN IMMEDIATE").unwrap();
            writer
                .execute(
                    "UPDATE grant_commit SET encrypted_record = ?1 WHERE singleton = 1",
                    [&commit],
                )
                .unwrap();
            let error = writer.execute_batch("COMMIT").unwrap_err();
            assert_eq!(error.sqlite_error_code(), Some(ErrorCode::DatabaseBusy));
            assert_eq!(snapshot.revision, REVISION);
        })
        .unwrap();
    writer.execute_batch("COMMIT").unwrap();
    store
        .with_current(|snapshot| assert_eq!(snapshot.revision, NEXT_REVISION))
        .unwrap();

    writer.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let started = Instant::now();
    let blocked = fixture.open();
    let elapsed = started.elapsed();
    writer.execute_batch("ROLLBACK").unwrap();
    assert_refused_at_open(blocked, "exclusive SQLite writer");
    // Allow scheduler overhead beyond the one-second SQLite lock budget.
    assert!(
        elapsed < Duration::from_millis(1500),
        "busy open took {elapsed:?}"
    );
    store
        .with_current(|snapshot| assert_eq!(snapshot.revision, NEXT_REVISION))
        .unwrap();
}
