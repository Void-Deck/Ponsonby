// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write as _;
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use ponsonby_mcp::http::Listeners;
use ring::{rand::SystemRandom, signature};
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::task::JoinHandle;

use super::dav::DavPeer;

#[path = "../support/tool_catalog.rs"]
mod tool_catalog;

const NOW: i64 = 1_800_000_000;
static NEXT_ROOT: AtomicU64 = AtomicU64::new(0);

#[derive(Deserialize)]
struct SeedCredential {
    claims: Value,
    refresh: String,
}

pub(super) struct Credential {
    pub(super) bearer: String,
    pub(super) refresh: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Seed {
    input: Value,
    first: SeedCredential,
    second: SeedCredential,
    basic: String,
    task_name: String,
    task_uid: String,
    now: i64,
    grant_snapshots: BTreeMap<String, String>,
    stores: BTreeMap<PathBuf, Vec<String>>,
}

pub(super) struct Enrollment {
    pub(super) mcp: u16,
    pub(super) issuer: u16,
    pub(super) first: Credential,
    pub(super) second: Credential,
    pub(super) basic: String,
    listener: JoinHandle<()>,
    _scratch: Scratch,
    _unused_imap: TcpListener,
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let root = std::env::temp_dir()
            .canonicalize()
            .expect("physical temporary directory")
            .join(format!(
                "ponsonby-http-work-{}-{}",
                std::process::id(),
                NEXT_ROOT.fetch_add(1, Ordering::Relaxed)
            ));
        private_dir(&root);
        Self(root)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("remove the fixture's exact private directory");
    }
}

impl Drop for Enrollment {
    fn drop(&mut self) {
        self.listener.abort();
    }
}

impl Seed {
    pub(super) fn load() -> Self {
        // Frozen release-312 fixtures produced these logical rows and authenticated
        // snapshot bytes through their public grant, consent and managed-note APIs.
        // Rebuild SQLite files locally and generate a fresh signing key for each case.
        Self::from_json(include_str!("seed.json"))
    }

    pub(super) fn from_json(document: &str) -> Self {
        let seed: Self =
            serde_json::from_str(document).expect("synthetic release-312 task enrollment");
        assert_eq!(seed.now, NOW, "fixture OAuth issued-at clock");
        seed
    }

    pub(super) fn task_name(&self) -> &str {
        &self.task_name
    }

    pub(super) fn task_uid(&self) -> &str {
        &self.task_uid
    }

    pub(super) async fn launch(mut self, peer: &DavPeer) -> Enrollment {
        let scratch = Scratch::new();
        let root = &scratch.0;
        for (path, field) in [
            ("grant", "grantDir"),
            ("anchor", "anchorDir"),
            ("session", "sessionDir"),
        ] {
            let directory = root.join(path);
            private_dir(&directory);
            self.input[field] = path_value(&directory);
        }
        let calendar = &mut self.input["calendar"];
        for (path, field) in [("claim-state", "stateDir"), ("claim-anchor", "anchorDir")] {
            let directory = root.join(path);
            private_dir(&directory);
            calendar["creation"][field] = path_value(&directory);
        }
        calendar["port"] = peer.port.into();
        calendar["caPem"] = peer.ca_pem.clone().into();
        for (file, bytes) in self.grant_snapshots {
            write_private(
                &root.join("grant").join(file),
                &STANDARD.decode(bytes).unwrap(),
            );
        }
        for (relative_path, statements) in self.stores {
            let path = root.join(&relative_path);
            write_private(&path, &[]);
            let connection = Connection::open(path).expect("open an empty fixture SQLite file");
            // SQLite dumps stream tables in name order, including children before parents.
            connection
                .pragma_update(None, "foreign_keys", false)
                .unwrap();
            connection
                .execute_batch(&statements.join("\n"))
                .expect("restore the frozen logical fixture rows");
            if relative_path.as_path() == Path::new("session/sign-in.sqlite") {
                review_fixture_sessions(&connection);
            }
        }
        write_private(&root.join("anchor/grant-anchor.sqlite-journal"), &[]);

        let imap =
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve a local IMAP witness");
        self.input["imap"]["caPem"] = peer.ca_pem.clone().into();
        self.input["imap"]["port"] = imap.local_addr().unwrap().port().into();
        self.input["uid"] = root.metadata().expect("fixture owner").uid().into();
        let (public, key) = signing_key(root);
        self.input["publicKeyPem"] = public.into();
        let first = sign(self.first, &key);
        let second = sign(self.second, &key);

        let config = serde_json::to_vec(&self.input).expect("encode public launcher settings");
        let listeners = Listeners::open(&config, fixture_time)
            .await
            .expect("start the public reader with signed fixture sessions and confirmed task");
        let (mcp, issuer) = listeners.ports().expect("reader loopback ports");
        let listener = tokio::task::spawn_local(async move {
            listeners.serve().await.expect("run the loopback reader");
        });
        Enrollment {
            mcp,
            issuer,
            first,
            second,
            basic: self.basic,
            listener,
            _scratch: scratch,
            _unused_imap: imap,
        }
    }
}

fn review_fixture_sessions(connection: &Connection) {
    // These task fixtures start after both approvals. Stamp the restored scopes
    // without changing the frozen release data or any pre-upgrade credentials.
    let prefix = tool_catalog::reviewed_scope("");
    if prefix.is_empty() {
        return;
    }
    let updated = connection
        .execute("UPDATE session SET scope = ?1 || scope", [&prefix])
        .expect("stamp only the restored fixture session scopes as reviewed");
    assert_eq!(updated, 2, "the fixture must restore exactly two approvals");
}

fn private_dir(path: &Path) {
    DirBuilder::new()
        .mode(0o700)
        .create(path)
        .expect("create a private fixture directory");
}

fn write_private(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .expect("create a private fixture file");
    file.write_all(bytes).expect("write a private fixture file");
}

fn path_value(path: &Path) -> Value {
    path.to_str().expect("UTF-8 fixture path").into()
}

fn openssl(root: &Path, args: &[&str]) -> Vec<u8> {
    let output = Command::new("openssl")
        .args(args)
        .current_dir(root)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .expect("run the native TLS fixture's OpenSSL dependency");
    assert!(
        output.status.success(),
        "generate ephemeral fixture signing material"
    );
    output.stdout
}

fn signing_key(root: &Path) -> (String, signature::RsaKeyPair) {
    let filename = "fixture-signer.pem";
    openssl(
        root,
        &[
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            filename,
        ],
    );
    let path = root.join(filename);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let public = openssl(root, &["pkey", "-in", filename, "-pubout"]);
    let private = openssl(
        root,
        &[
            "pkcs8", "-topk8", "-nocrypt", "-in", filename, "-outform", "DER",
        ],
    );
    fs::remove_file(path).expect("remove ephemeral fixture PEM after loading");
    let key = signature::RsaKeyPair::from_pkcs8(&private).expect("RSA fixture signing key");
    (
        String::from_utf8(public).expect("fixture public key PEM"),
        key,
    )
}

fn sign(seed: SeedCredential, key: &signature::RsaKeyPair) -> Credential {
    let header = json!({"alg": "RS256", "typ": "at+jwt"});
    let encode = |value: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).unwrap());
    let input = format!("{}.{}", encode(&header), encode(&seed.claims));
    let mut signed = vec![0; key.public().modulus_len()];
    key.sign(
        &signature::RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        input.as_bytes(),
        &mut signed,
    )
    .expect("sign a fresh synthetic bearer");
    Credential {
        bearer: format!("Bearer {input}.{}", URL_SAFE_NO_PAD.encode(signed)),
        refresh: seed.refresh,
    }
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "public listener requires an optional clock reading"
)]
fn fixture_time() -> Option<i64> {
    Some(NOW)
}
