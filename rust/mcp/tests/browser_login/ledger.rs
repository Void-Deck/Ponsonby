// SPDX-License-Identifier: AGPL-3.0-only

use super::{BINDING, MAILBOX, NOW};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ponsonby_mcp::session_ledger::SessionLedger;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom as _, SystemRandom};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::fs::{self, DirBuilder, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::PathBuf;

const DOMAIN: &str = "ponsonby/sign-in/v1";

// Fixed release-format vector generated from the declared byte layout with
// Node's SHA-256 and AES-256-GCM APIs. All inputs are fictional.
const HOLDER: &str = "9ab8353082a4faf3203ffe843c0269865c6978688e388aeb13a4f60e93051e20";
pub(super) const RELEASE_STATE: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
pub(super) const RELEASE_BROWSER: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI";
pub(super) const RELEASE_VERIFIER: &str = "BT0SdAIYSt3we4Qwd5-bV03F5sCGZzDFy4FrOclingI";
const RELEASE_STATE_HASH: &str = "9928f4652c890188642ab0eb4ac449c14e62a7b5218040d3f10638a05fffb646";
const RELEASE_BROWSER_HASH: &str =
    "6c1d63bbdab437c54368cbbd8886a886a79ad977297e265eebf1f5f5f01533b9";
const RELEASE_BLOB: &str = concat!(
    "BAQEBAQEBAQEBAQEEs32NRpaIwbinEIOeyhERXf7dakHjWo3vfoFlP0iGX3nQMxEYxoYOi9yuZb6yAfa",
    "rul8AQdXU9qWwO8HcEZHwYPQw90Un38p8UkCq6UFdWHabNOQDg9kejf7H049WFV6bXWU-6YQ8aQi4jGhw",
    "Rvs-5UvfKNsXty2aVSfxA2P8x-ofzFs8wveIcAr823xwpcIhIY8v9SAHndXDOKCf6k4MMEzEIemYp0jDn",
    "GalS5lj4VfBxSpfl7n57UnKFr5S1rcEVt0EZp7-IYfYhH75yu4NqhgdnNtuy8v--Td2vqhqo0jkdhTs2",
    "Kr2nEQKUCo6rj2ICEaYYBuSJGD1w"
);

pub(super) struct LedgerDirectory {
    directory: PathBuf,
}

#[derive(PartialEq, Eq)]
pub(super) struct BrowserRow {
    pub(super) state_hash: String,
    pub(super) browser_hash: String,
    pub(super) request: Option<Vec<u8>>,
    pub(super) expires_at: i64,
}

impl BrowserRow {
    pub(super) fn release() -> Self {
        Self {
            state_hash: RELEASE_STATE_HASH.to_owned(),
            browser_hash: RELEASE_BROWSER_HASH.to_owned(),
            request: Some(
                URL_SAFE_NO_PAD
                    .decode(RELEASE_BLOB)
                    .expect("decode fixed release vector"),
            ),
            expires_at: NOW + 300,
        }
    }
}

impl LedgerDirectory {
    pub(super) fn new(version: i64) -> Self {
        let mut suffix = [0; 16];
        SystemRandom::new()
            .fill(&mut suffix)
            .expect("allocate unique ledger directory");
        let directory = std::env::temp_dir()
            .canonicalize()
            .expect("canonical test parent")
            .join(format!("ponsonby-browser-login-{}", hex(&suffix)));
        DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .expect("create private ledger directory");
        let fixture = Self { directory };
        drop(
            OpenOptions::new()
                .mode(0o600)
                .write(true)
                .create_new(true)
                .open(fixture.database_path())
                .expect("create private ledger file"),
        );

        let connection = fixture.connect();
        connection
            .execute_batch("PRAGMA journal_mode=DELETE; PRAGMA application_id=0x50415331;")
            .expect("set release SQLite pragmas");
        connection
            .pragma_update(None, "user_version", version)
            .expect("set release schema version");
        let schema: Value =
            serde_json::from_str(include_str!("../fixtures/sign_in_schema_312.json"))
                .expect("read frozen release schema");
        for (minimum, name) in [(1, "v1"), (2, "v2_adds"), (3, "v3_adds")] {
            if version >= minimum {
                for statement in schema[name].as_array().expect("read release declarations") {
                    connection
                        .execute_batch(statement.as_str().expect("read SQL declaration"))
                        .expect("create frozen release schema");
                }
            }
        }
        connection
            .execute(
                "INSERT INTO enrollment(singleton, binding) VALUES (1, ?1)",
                [HOLDER],
            )
            .expect("seed fixed release enrollment");
        fixture
    }

    pub(super) fn database_path(&self) -> PathBuf {
        self.directory.join("sign-in.sqlite")
    }

    pub(super) fn open(&self) -> SessionLedger {
        self.try_open()
            .expect("open release ledger with enrolled holder")
    }

    pub(super) fn try_open(&self) -> Option<SessionLedger> {
        let uid = fs::metadata(&self.directory)
            .expect("read owner of test ledger")
            .uid();
        SessionLedger::open(&self.directory, uid, BINDING, MAILBOX).ok()
    }

    pub(super) fn connect(&self) -> Connection {
        Connection::open(self.database_path()).expect("open disposable SQLite fixture")
    }

    pub(super) fn insert(&self, row: &BrowserRow) {
        self.connect()
            .execute(
                "INSERT INTO browser_authorization
                 (state_hash, browser_hash, request, expires_at) VALUES (?1, ?2, ?3, ?4)",
                params![
                    &row.state_hash,
                    &row.browser_hash,
                    &row.request,
                    row.expires_at
                ],
            )
            .expect("insert release browser authorization");
    }

    pub(super) fn rows(&self) -> Vec<BrowserRow> {
        let connection = self.connect();
        let mut statement = connection
            .prepare(
                "SELECT state_hash, browser_hash, request, expires_at
                 FROM browser_authorization ORDER BY state_hash",
            )
            .expect("prepare release row readback");
        statement
            .query_map([], |row| {
                Ok(BrowserRow {
                    state_hash: row.get(0)?,
                    browser_hash: row.get(1)?,
                    request: row.get(2)?,
                    expires_at: row.get(3)?,
                })
            })
            .expect("read release browser authorizations")
            .collect::<Result<Vec<_>, _>>()
            .expect("decode release browser rows")
    }

    pub(super) fn assert_no_access_writes(&self) {
        let connection = self.connect();
        let version = connection
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .expect("read release schema version");
        let counts = [
            (1, "SELECT count(*) FROM session"),
            (1, "SELECT count(*) FROM authorization_code"),
            (1, "SELECT count(*) FROM access_token"),
            (1, "SELECT count(*) FROM refresh_token"),
            (2, "SELECT count(*) FROM task_session"),
            (2, "SELECT count(*) FROM task_authorization"),
            (3, "SELECT count(*) FROM mail_consent"),
        ];
        for (minimum, query) in counts {
            if version >= minimum {
                let count = connection
                    .query_row(query, [], |row| row.get::<_, i64>(0))
                    .expect("count grant and credential records");
                assert_eq!(
                    count, 0,
                    "pending sign-in wrote grant or credential records"
                );
            }
        }
    }
}

impl Drop for LedgerDirectory {
    fn drop(&mut self) {
        // This path was reserved with an exclusive, private mkdir above.
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut output, "{byte:02x}").expect("format digest");
    }
    output
}

pub(super) fn state_hash(state: &str) -> String {
    hex(digest(
        &SHA256,
        json!([HOLDER, "state", state]).to_string().as_bytes(),
    )
    .as_ref())
}

pub(super) fn browser_hash(browser_token: &str) -> String {
    hex(digest(&SHA256, browser_token.as_bytes()).as_ref())
}

pub(super) fn verifier(state: &str, browser_token: &str) -> String {
    let input = json!([DOMAIN, "pkce", state, browser_token]).to_string();
    challenge(&input)
}

pub(super) fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(digest(&SHA256, verifier.as_bytes()).as_ref())
}

pub(super) fn read_release_request(state: &str, browser_token: &str, blob: &[u8]) -> Vec<u8> {
    assert!((29..=8220).contains(&blob.len()), "release blob length");
    let (iv, tag_and_ciphertext) = blob.split_at(12);
    let (tag, ciphertext) = tag_and_ciphertext.split_at(16);
    let mut sealed = ciphertext.to_vec();
    sealed.extend_from_slice(tag);

    let label = json!([HOLDER, "authorization"]).to_string();
    let key_input = json!([DOMAIN, label, state, browser_token]).to_string();
    let key_bytes = digest(&SHA256, key_input.as_bytes());
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, key_bytes.as_ref()).expect("prepare release AES key"),
    );
    let nonce = Nonce::try_assume_unique_for_key(iv).expect("decode release IV");
    key.open_in_place(nonce, Aad::empty(), &mut sealed)
        .expect("authenticate release-format request")
        .to_vec()
}
