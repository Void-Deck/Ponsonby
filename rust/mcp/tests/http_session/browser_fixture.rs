// SPDX-License-Identifier: AGPL-3.0-only

use std::fs::{self, DirBuilder};
use std::io::ErrorKind;
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ponsonby_mcp::grant_snapshot::{EnrolledStores, GrantSetting, GrantStore, GrantUnavailable};
use ponsonby_mcp::http::Listeners;
use ponsonby_mcp::inbox_grants::InboxGrants;
use ponsonby_mcp::session_ledger::SessionLedger;
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom as _, SystemRandom};
use rusqlite::Connection;
use serde_json::json;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

use super::{relay::Relay, tls};

pub(super) const ISSUER: &str = "https://issuer.example.test";
pub(super) const RESOURCE: &str = "https://reader.example.test/mcp";
pub(super) const REDIRECT: &str = "https://client.example.test/callback?context=fictional";
pub(super) const MAILCOW: &str = "https://reader.imap.test:9443";
pub(super) const MAILBOX: &str = "fictional-holder@example.test";
pub(super) const SUBJECT: &str = "opaque-fictional-browser-holder";
pub(super) const CLIENT: &str = "fictional-agent";
pub(super) const SECRET: &str = "fictional-agent-client-secret";
pub(super) const UPSTREAM_CLIENT: &str = "fictional-mailcow-client";
pub(super) const UPSTREAM_SECRET: &str = "fictional-mailcow-client-secret";
pub(super) const IMAP_PASSWORD: &str = "fictional-imap-password";
const GRANT_BINDING: &str = "fictional-browser-grant-binding";
const SESSION_BINDING: &str = "fictional-browser-session-binding";
const GRANT_KEY: [u8; 32] = [71; 32];
const MAIL_KEY: [u8; 32] = [72; 32];
const REFERENCE_KEY: [u8; 32] = [73; 32];
const SERVER_HOLDER: &str = "@server";

pub(super) struct BrowserFixture {
    pub(super) mcp: u16,
    pub(super) issuer: u16,
    pub(super) mailcow: Relay,
    mailbox: &'static str,
    configuration: Vec<u8>,
    clock: fn() -> Option<i64>,
    listener: JoinHandle<()>,
    scratch: Scratch,
    imap: TcpListener,
}

impl BrowserFixture {
    pub(super) async fn launch() -> Self {
        Self::launch_with_clock(clock).await
    }

    pub(super) async fn launch_with_clock(clock: fn() -> Option<i64>) -> Self {
        Self::launch_with_enrollment(Enrollment::SingleMailbox, clock, None).await
    }

    pub(super) async fn launch_with_chat_passkey_origin(origin: &str) -> Self {
        Self::launch_with_enrollment(Enrollment::SingleMailbox, clock, Some(origin)).await
    }

    pub(super) async fn launch_shared() -> Self {
        Self::launch_shared_with_clock(clock).await
    }

    pub(super) async fn launch_shared_with_clock(clock: fn() -> Option<i64>) -> Self {
        Self::launch_with_enrollment(Enrollment::SharedServer, clock, None).await
    }

    async fn launch_with_enrollment(
        enrollment: Enrollment,
        clock: fn() -> Option<i64>,
        chat_passkey_origin: Option<&str>,
    ) -> Self {
        let (mailbox, password) = match enrollment {
            Enrollment::SingleMailbox => (MAILBOX, IMAP_PASSWORD),
            Enrollment::SharedServer => (SERVER_HOLDER, ""),
        };
        let scratch = Scratch::new();
        let state = scratch.0.join("grant");
        let anchor = scratch.0.join("anchor");
        let sessions = scratch.0.join("session");
        for path in [&state, &anchor, &sessions] {
            DirBuilder::new()
                .mode(0o700)
                .create(path)
                .expect("create a private store directory");
        }
        let uid = scratch.0.metadata().expect("fixture directory owner").uid();
        EnrolledStores {
            state: &state,
            anchor: &anchor,
            sessions: &sessions,
            uid,
            grant_key: &GRANT_KEY,
            grant_binding: GRANT_BINDING,
            session_binding: SESSION_BINDING,
            mailbox,
            mail_key: &MAIL_KEY,
        }
        .initialize()
        .expect("initialize empty registered stores");
        let grants = GrantStore::open(&state, &anchor, uid, &GRANT_KEY, GRANT_BINDING)
            .expect("open the fictional grant store");
        let revision = grants
            .with_current(|snapshot| snapshot.revision.to_owned())
            .expect("read initial grant revision");
        // Configure INBOX listing and body access independently of the marking ceiling.
        let rights =
            InboxGrants::decode(true, Some(5), None, None).expect("valid subject and body ceiling");
        grants
            .replace_inbox(&revision, rights, |_| Ok(()), |_| ())
            .expect("record the fictional operator ceiling");
        if matches!(enrollment, Enrollment::SingleMailbox) {
            let marking = grants
                .preview(GrantSetting::ReadState, true, |_| Ok(()))
                .expect("preview the independent read-state ceiling");
            assert!(
                grants
                    .apply(
                        &marking.token,
                        |_| Ok(()),
                        |observation| { observation.permissions.can_change_read_state() }
                    )
                    .expect("apply the independent read-state ceiling")
            );
            let ledger =
                Connection::open(sessions.join("sign-in.sqlite")).expect("open fixture ledger");
            let version: u8 = ledger
                .pragma_query_value(None, "user_version", |row| row.get(0))
                .expect("read fixture ledger format");
            assert_eq!(version, 3, "marking needs a version 3 holder ledger");
        }

        let mailcow = Relay::new();
        let imap =
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve an unused IMAP peer");
        imap.set_nonblocking(true)
            .expect("enable immediate IMAP witness readback");
        let private = openssl(
            &scratch,
            &[
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ],
        );
        let key = scratch.0.join("signer.pem");
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&key)
            .expect("open private fixture signer")
            .write_all(private.as_bytes())
            .expect("write fixture signer");
        let public = openssl(&scratch, &["pkey", "-in", "signer.pem", "-pubout"]);
        fs::remove_file(key).expect("remove the ephemeral signer file");
        let mut configuration = json!({
            "uid": uid,
            "binding": GRANT_BINDING,
            "sessionBinding": SESSION_BINDING,
            "mailbox": mailbox,
            "ownerId": "fictional-browser-owner",
            "connectionId": "fictional-browser-connection",
            "mailboxId": "fictional-browser-mailbox",
            "grantDir": state,
            "anchorDir": anchor,
            "sessionDir": sessions,
            "grantKey": GRANT_KEY,
            "mailKey": MAIL_KEY,
            "referenceKey": REFERENCE_KEY,
            "issuer": ISSUER,
            "subject": SUBJECT,
            "resource": RESOURCE,
            "clientId": CLIENT,
            "secretSha256": digest(&SHA256, SECRET.as_bytes()).as_ref(),
            "publicKeyPem": public,
            "signingKeyPem": private,
            "imap": {
                "serverName": tls::SERVER_NAME,
                "port": imap.local_addr().unwrap().port(),
                "caPem": tls::ca_pem(),
                "username": mailbox,
                "password": password,
            },
            "browser": {
                "origin": MAILCOW,
                "port": mailcow.port(),
                "caPem": tls::ca_pem(),
                "clientId": UPSTREAM_CLIENT,
                "clientSecret": UPSTREAM_SECRET,
                "redirectUri": REDIRECT,
            },
        });
        if let Some(origin) = chat_passkey_origin {
            configuration["chatPasskeyOrigin"] = json!(origin);
        }
        let configuration =
            serde_json::to_vec(&configuration).expect("encode the public launcher configuration");
        let (mcp, issuer, listener) = start(&configuration, clock).await;
        Self {
            mcp,
            issuer,
            mailcow,
            mailbox,
            configuration,
            clock,
            listener,
            scratch,
            imap,
        }
    }

    pub(super) fn passkey_configuration(&self, directory: &Path, key: [u8; 32]) -> Vec<u8> {
        let mut configuration: serde_json::Value =
            serde_json::from_slice(&self.configuration).expect("decode the fixture configuration");
        configuration["passkeyStore"] = json!({"directory": directory, "key": key});
        serde_json::to_vec(&configuration).expect("encode the fixture passkey store")
    }

    pub(super) async fn enable_passkey_store(&mut self, directory: &Path, key: [u8; 32]) {
        self.configuration = self.passkey_configuration(directory, key);
        self.restart().await;
    }

    pub(super) async fn restart(&mut self) {
        self.stop().await;
        (self.mcp, self.issuer, self.listener) = start(&self.configuration, self.clock).await;
    }

    pub(super) async fn enable_multi_mailbox(
        &mut self,
        mailbox: &str,
    ) -> Result<(), GrantUnavailable> {
        self.stop().await;
        let root = &self.scratch.0;
        let result = EnrolledStores {
            state: &root.join("grant"),
            anchor: &root.join("anchor"),
            sessions: &root.join("session"),
            uid: root.metadata().expect("fixture directory owner").uid(),
            grant_key: &GRANT_KEY,
            grant_binding: GRANT_BINDING,
            session_binding: SESSION_BINDING,
            mailbox,
            mail_key: &MAIL_KEY,
        }
        .enable_multi_mailbox(|| true);
        (self.mcp, self.issuer, self.listener) = start(&self.configuration, self.clock).await;
        result
    }

    // Seed this profile only on a fresh mixed fixture before any sign-in or consent.
    pub(super) async fn seed_mailbox_owners_fixture(&mut self) {
        self.stop().await;
        let root = &self.scratch.0;
        let sessions = root.join("session");
        {
            let ledger = Connection::open_with_flags(
                sessions.join("sign-in.sqlite"),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
            )
            .expect("open the stopped fixture ledger");
            let version: u8 = ledger
                .pragma_query_value(None, "user_version", |row| row.get(0))
                .expect("read the mixed fixture ledger version");
            let owner_version = match version {
                5 => 9,
                7 => 11,
                _ => panic!("expected a mixed fixture ledger, found version {version}"),
            };
            ledger
                .pragma_update(None, "user_version", owner_version)
                .expect("seed the empty mailbox-owners fixture profile");
        }
        let uid = root.metadata().expect("fixture directory owner").uid();
        let ledger = SessionLedger::open(&sessions, uid, SESSION_BINDING, self.mailbox)
            .expect("reopen the seeded fixture ledger");
        assert!(
            ledger.mailbox_owners(),
            "seeded fixture uses mailbox owners"
        );
        (self.mcp, self.issuer, self.listener) = start(&self.configuration, self.clock).await;
    }

    pub(super) async fn stop(&mut self) {
        self.listener.abort();
        assert!(
            (&mut self.listener)
                .await
                .expect_err("fixture listener aborted")
                .is_cancelled()
        );
    }

    pub(super) fn assert_no_imap(&self) {
        assert!(
            matches!(self.imap.accept(), Err(error) if error.kind() == ErrorKind::WouldBlock),
            "sign-in, exchange and discovery must not inspect the mailbox",
        );
    }

    pub(super) fn imap_listener(&self) -> tokio::net::TcpListener {
        let listener = self
            .imap
            .try_clone()
            .expect("share only the fictional IMAP socket");
        tokio::net::TcpListener::from_std(listener).expect("use the fixture's nonblocking socket")
    }

    pub(super) async fn withdraw_offline(&self) {
        let root = self.scratch.0.clone();
        let mailbox = self.mailbox;
        let withdrawal = tokio::task::spawn_blocking(move || {
            let uid = root.metadata().expect("fixture directory owner").uid();
            let grant = GrantStore::open(
                &root.join("grant"),
                &root.join("anchor"),
                uid,
                &GRANT_KEY,
                GRANT_BINDING,
            )
            .expect("open the enrolled grant without HTTP");
            let sessions =
                SessionLedger::open(&root.join("session"), uid, SESSION_BINDING, mailbox)
                    .expect("open the enrolled sessions without HTTP");
            grant
                .with_current(|_| sessions.revoke_all(&MAIL_KEY, || true))
                .expect("hold the enrolled grant through offline withdrawal")
                .expect("withdraw the fictional sessions without provider progress");
        });
        timeout(Duration::from_secs(5), withdrawal)
            .await
            .expect("offline withdrawal finished while the peer still withheld data")
            .expect("offline withdrawal worker completed");
    }

    pub(super) fn hold_ledger_reader(&self) -> LedgerReader {
        let path = self.scratch.0.join("session/sign-in.sqlite");
        let journal = path.with_extension("sqlite-journal");
        assert!(
            !journal.exists(),
            "fixture begins without a pending issuer write"
        );
        let connection = Connection::open(path).expect("open the disposable issuer ledger");
        connection
            .execute_batch("BEGIN; SELECT count(*) FROM session;")
            .expect("reserve a read transaction that delays commit");
        LedgerReader {
            connection,
            journal,
        }
    }
}

enum Enrollment {
    SingleMailbox,
    SharedServer,
}

pub(super) struct LedgerReader {
    connection: Connection,
    journal: PathBuf,
}

impl LedgerReader {
    pub(super) async fn reached_write(&self) {
        timeout(Duration::from_secs(4), async {
            while !self.journal.exists() {
                sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("the complete issuer request began its private write transaction");
    }

    pub(super) async fn finish(self) {
        self.connection
            .execute_batch("ROLLBACK;")
            .expect("release the fixture read transaction");
        timeout(Duration::from_secs(4), async {
            while self.journal.exists() {
                sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("the issuer finished without leaving a pending transaction");
    }
}

impl Drop for BrowserFixture {
    fn drop(&mut self) {
        self.listener.abort();
    }
}

pub(super) fn basic(client: &str, secret: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{client}:{secret}")))
}

async fn start(configuration: &[u8], clock: fn() -> Option<i64>) -> (u16, u16, JoinHandle<()>) {
    let listeners = Listeners::open(configuration, clock)
        .await
        .expect("open fixture HTTP listeners");
    let (mcp, issuer) = listeners.ports().expect("separate loopback HTTP ports");
    assert_ne!(mcp, issuer);
    let listener = tokio::task::spawn_local(async move {
        listeners
            .serve()
            .await
            .expect("serve native reader and issuer");
    });
    (mcp, issuer, listener)
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "public listener accepts an optional trusted clock reading"
)]
fn clock() -> Option<i64> {
    Some(1_800_000_000)
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let mut nonce = [0; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .expect("unique fixture directory");
        let path = std::env::temp_dir()
            .canonicalize()
            .expect("physical temporary root")
            .join(format!(
                "ponsonby-native-login-{}",
                STANDARD.encode(nonce).replace('/', "_")
            ));
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("create private browser fixture");
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("remove the exact fixture directory");
    }
}

fn openssl(scratch: &Scratch, args: &[&str]) -> String {
    let output = Command::new("openssl")
        .args(args)
        .current_dir(&scratch.0)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .expect("run the native test fixture's OpenSSL dependency");
    assert!(
        output.status.success(),
        "generate the ephemeral signing pair"
    );
    String::from_utf8(output.stdout).expect("PEM text")
}
