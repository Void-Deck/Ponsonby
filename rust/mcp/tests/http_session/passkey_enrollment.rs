// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, Ordering};

use ponsonby_mcp::http::Listeners;
use scraper::{ElementRef, Html, Selector};
use serde_json::{Value, json};
use tokio::task::LocalSet;

use super::account_imap::BOB;
use super::browser::{
    browser_cookie, form, parameter, provider_json, redirect, serve_provider_profile,
};
use super::browser_fixture::{BrowserFixture, ISSUER, MAILBOX, MAILCOW};
use super::client::{Response, receive, send_to_host};

#[path = "../passkey_enrollment/fixture.rs"]
#[allow(
    dead_code,
    reason = "HTTP tests share the separate component suite's synthetic credentials and store directory"
)]
mod fixture;

use fixture::{Credential, STORE_SECRET, StoreDirectory, b64};

const CONNECTIONS: &str = "/authorize?view=connections";
const PASSKEYS: &str = "/passkeys";
const COOKIE_NAME: &str = "__Host-ponsonby-passkeys";
const VIEW_HEADER: &str = "x-ponsonby-passkey-view";
const ISSUER_HOST: &str = "issuer.example.test";
const CODE: &str = "fictional-holder-passkey-profile-code";
const TOKEN: &str = "fictional-holder-passkey-profile-token";
const EPOCH: i64 = 1_800_000_000;

#[tokio::test(flavor = "current_thread")]
async fn verified_mailboxes_with_no_connections_can_manage_independent_pairings() {
    LocalSet::new()
        .run_until(async {
            let directory = StoreDirectory::new();
            let fixture = launch(&directory, || Some(EPOCH)).await;
            let alice = sign_in(&fixture, MAILBOX).await;
            let bob = sign_in(&fixture, BOB.mailbox).await;
            assert_ne!(alice.cookie, bob.cookie);
            let first = Credential::new([171, 172, 173, 174]);
            let replacement = Credential::new([175, 176, 177, 178]);
            let other = Credential::new([179, 180, 181, 182]);

            let enrollment = prepare_registration(&fixture, &alice, "enroll", &first).await;
            assert!(
                enrollment.options["prove"]
                    .get("currentCredential")
                    .is_none()
            );
            let first_proof = enrollment.new_credential_proof(&first);
            assert_finished(enrollment.post(&fixture, &alice, &first_proof).await);
            assert_refused(
                &enrollment.post(&fixture, &alice, &first_proof).await,
                "replayed completed enrollment",
            );

            let bob_enrollment = prepare_registration(&fixture, &bob, "enroll", &other).await;
            let bob_proof = bob_enrollment.new_credential_proof(&other);
            assert_finished(bob_enrollment.post(&fixture, &bob, &bob_proof).await);

            for absent in ["currentCredential", "newCredential"] {
                let change = prepare_registration(&fixture, &alice, "replace", &replacement).await;
                let mut proofs = replacement_proofs(&change, &first, &replacement);
                proofs
                    .as_object_mut()
                    .expect("replacement proofs")
                    .remove(absent);
                assert_refused(&change.post(&fixture, &alice, &proofs).await, absent);
            }
            let change = prepare_registration(&fixture, &alice, "replace", &replacement).await;
            let proofs = replacement_proofs(&change, &first, &replacement);
            assert_finished(change.post(&fixture, &alice, &proofs).await);

            let remove = start_action(&fixture, &alice, "remove").await;
            let current = &remove.options["prove"]["currentCredential"];
            assert_allowlist(current, &replacement);
            assert!(remove.options["prove"].get("newCredential").is_none());
            let removed_key = json!({"currentCredential": assertion(&first, current)});
            assert_refused(
                &remove.post(&fixture, &alice, &removed_key).await,
                "removed key",
            );

            let remove = start_action(&fixture, &alice, "remove").await;
            let current = &remove.options["prove"]["currentCredential"];
            assert_allowlist(current, &replacement);
            assert_finished(
                remove
                    .post(
                        &fixture,
                        &alice,
                        &json!({"currentCredential": assertion(&replacement, current)}),
                    )
                    .await,
            );

            let available = start_action(&fixture, &alice, "enroll").await;
            assert_eq!(available.options["create"]["rp"]["id"], ISSUER_HOST);
            let untouched = start_action(&fixture, &bob, "remove").await;
            assert_allowlist(&untouched.options["prove"]["currentCredential"], &other);
            fixture.assert_no_imap();
            fixture.mailcow.assert_no_connection();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn passkey_routes_bind_mailcow_authority_origin_and_current_view() {
    LocalSet::new()
        .run_until(async {
            let directory = StoreDirectory::new();
            let fixture = launch(&directory, || Some(EPOCH)).await;
            let passive = get(
                fixture.issuer,
                ISSUER_HOST,
                "/authorize?view=passkey-test",
                &[],
            )
            .await;
            assert_eq!(passive.status, 200);
            assert!(passive.headers("set-cookie").next().is_none());
            let pending = begin_sign_in(&fixture, None).await;
            let denied = complete_sign_in(
                &fixture,
                &pending,
                json!({
                    "success": true, "active": true, "username": MAILBOX, "email": BOB.mailbox
                }),
            )
            .await;
            assert!(!denied.headers("set-cookie").any(is_active_passkey_cookie));

            let alice = sign_in(&fixture, MAILBOX).await;
            let bob = sign_in(&fixture, BOB.mailbox).await;
            for (port, host, cookie, reason) in [
                (fixture.issuer, ISSUER_HOST, None, "no signed-in holder"),
                (
                    fixture.issuer,
                    ISSUER_HOST,
                    Some(pending.cookie.as_str()),
                    "Mailcow transaction cookie",
                ),
                (
                    fixture.issuer,
                    "reader.example.test",
                    Some(alice.cookie.as_str()),
                    "different Host",
                ),
                (
                    fixture.mcp,
                    ISSUER_HOST,
                    Some(alice.cookie.as_str()),
                    "MCP listener",
                ),
            ] {
                let headers: Vec<_> = cookie.into_iter().map(|value| ("Cookie", value)).collect();
                assert_refused(&get(port, host, PASSKEYS, &headers).await, reason);
            }

            let credential = Credential::new([183, 184, 185, 186]);
            let pending = prepare_registration(&fixture, &alice, "enroll", &credential).await;
            let proof = pending.new_credential_proof(&credential);
            for (port, host, cookie, reason) in [
                (
                    fixture.issuer,
                    ISSUER_HOST,
                    "",
                    "registration evidence without a holder",
                ),
                (
                    fixture.issuer,
                    ISSUER_HOST,
                    bob.cookie.as_str(),
                    "other holder's cookie",
                ),
                (
                    fixture.mcp,
                    ISSUER_HOST,
                    alice.cookie.as_str(),
                    "mutation on MCP listener",
                ),
            ] {
                let reply = submit(port, host, cookie, ISSUER, &pending.view, &proof).await;
                assert_refused(&reply, reason);
            }

            let opened_later = alice.view(&fixture).await;
            assert_ne!(opened_later, pending.view);
            assert_refused(
                &pending.post(&fixture, &alice, &proof).await,
                "superseded pending view",
            );
            let pending = prepare_registration(&fixture, &alice, "enroll", &credential).await;
            let proof = pending.new_credential_proof(&credential);
            let cross_origin = submit(
                fixture.issuer,
                ISSUER_HOST,
                &alice.cookie,
                MAILCOW,
                &pending.view,
                &proof,
            )
            .await;
            assert_refused(
                &cross_origin,
                "cross-origin confirmation with a valid proof",
            );
            let pending = prepare_registration(&fixture, &alice, "enroll", &credential).await;
            let proof = pending.new_credential_proof(&credential);
            assert_finished(pending.post(&fixture, &alice, &proof).await);
            fixture.assert_no_imap();
            fixture.mailcow.assert_no_connection();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn zero_connection_sign_out_and_restarted_sign_in_revoke_old_views() {
    LocalSet::new()
        .run_until(async {
            let directory = StoreDirectory::new();
            let fixture = launch(&directory, || Some(EPOCH)).await;
            let alice = sign_in(&fixture, MAILBOX).await;
            let credential = Credential::new([187, 188, 189, 190]);
            let pending = prepare_registration(&fixture, &alice, "enroll", &credential).await;
            let proof = pending.new_credential_proof(&credential);
            let wrong_origin = alice
                .sign_out(&fixture, MAILCOW, &alice.sign_out_check)
                .await;
            assert_refused(&wrong_origin, "cross-origin sign out");
            let wrong_check = alice
                .sign_out(&fixture, ISSUER, "fictional-wrong-check")
                .await;
            assert_refused(&wrong_check, "invalid sign-out check");
            let signed_out = alice
                .sign_out(&fixture, ISSUER, &alice.sign_out_check)
                .await;
            assert!(
                (200..400).contains(&signed_out.status),
                "submit the rendered sign-out form"
            );
            assert_refused(&alice.get_page(&fixture).await, "signed-out cookie");
            assert_refused(
                &pending.post(&fixture, &alice, &proof).await,
                "signed-out pending view",
            );

            let alice = sign_in(&fixture, MAILBOX).await;
            let pending = prepare_registration(&fixture, &alice, "enroll", &credential).await;
            let proof = pending.new_credential_proof(&credential);
            let fresh = begin_sign_in(&fixture, Some(&alice.cookie)).await;
            assert_refused(
                &alice.get_page(&fixture).await,
                "old cookie after sign-in restart",
            );
            assert_refused(
                &pending.post(&fixture, &alice, &proof).await,
                "old view after sign-in restart",
            );
            let fresh = complete_sign_in(&fixture, &fresh, active_profile(MAILBOX)).await;
            let fresh = SignedIn::from_overview(&fresh, MAILBOX);
            assert_ne!(alice.cookie, fresh.cookie);
            let new_view = start_action(&fixture, &fresh, "enroll").await;
            assert_eq!(new_view.options["create"]["rp"]["id"], ISSUER_HOST);
            fixture.assert_no_imap();
            fixture.mailcow.assert_no_connection();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn pending_enrollment_does_not_outlive_the_original_mailcow_deadline() {
    static NOW: AtomicI64 = AtomicI64::new(EPOCH);
    LocalSet::new()
        .run_until(async {
            let directory = StoreDirectory::new();
            let fixture = launch(&directory, || Some(NOW.load(Ordering::SeqCst))).await;
            let pending = begin_sign_in(&fixture, None).await;
            NOW.store(EPOCH + 290, Ordering::SeqCst);
            let overview = complete_sign_in(&fixture, &pending, active_profile(MAILBOX)).await;
            let alice = SignedIn::from_overview(&overview, MAILBOX);
            let credential = Credential::new([191, 192, 193, 194]);
            NOW.store(EPOCH + 299, Ordering::SeqCst);
            let pending = prepare_registration(&fixture, &alice, "enroll", &credential).await;
            let proof = pending.new_credential_proof(&credential);
            NOW.store(EPOCH + 300, Ordering::SeqCst);
            assert_refused(
                &pending.post(&fixture, &alice, &proof).await,
                "original deadline reached",
            );
            let fresh = sign_in(&fixture, MAILBOX).await;
            let available = start_action(&fixture, &fresh, "enroll").await;
            assert_eq!(available.options["create"]["rp"]["id"], ISSUER_HOST);
            fixture.assert_no_imap();
            fixture.mailcow.assert_no_connection();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn passkey_management_is_absent_without_configuration_for_activated_mailbox_owners() {
    LocalSet::new()
        .run_until(async {
            let mut fixture = BrowserFixture::launch().await;
            fixture
                .enable_multi_mailbox(MAILBOX)
                .await
                .expect("enable legacy multi-mailbox mode");
            fixture.seed_mailbox_owners_fixture().await;

            let pending = begin_sign_in(&fixture, None).await;
            let overview = complete_sign_in(&fixture, &pending, active_profile(MAILBOX)).await;
            assert_eq!(overview.status, 200, "verified connections overview");
            let cookie_prefix = format!("{COOKIE_NAME}=");
            assert!(
                !overview
                    .headers("set-cookie")
                    .any(|header| header.starts_with(&cookie_prefix)),
                "the omitted configuration issues no passkey cookie"
            );
            let links = Selector::parse("a[href='/passkeys']").expect("management link selector");
            assert!(html(&overview).select(&links).next().is_none());

            for headers in [&[][..], &[("Content-Encoding", "gzip")][..]] {
                for (method, body) in [("GET", &[][..]), ("POST", &b"{}"[..])] {
                    let reply = receive(
                        send_to_host(fixture.issuer, ISSUER_HOST, method, PASSKEYS, headers, body)
                            .await,
                    )
                    .await;
                    assert_eq!(reply.status, 404, "unconfigured {method} with {headers:?}");
                }
            }
            fixture.assert_no_imap();
            fixture.mailcow.assert_no_connection();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn holder_expiry_after_staging_preserves_the_current_pairing() {
    struct StagingWatch {
        directory: PathBuf,
        original_entries: BTreeSet<PathBuf>,
        observed: bool,
    }

    fn directory_entries(directory: &Path) -> BTreeSet<PathBuf> {
        fs::read_dir(directory)
            .expect("list the private passkey fixture directory")
            .map(|entry| entry.expect("passkey fixture directory entry").path())
            .collect()
    }

    static NOW: AtomicI64 = AtomicI64::new(EPOCH);
    static WATCH: Mutex<Option<StagingWatch>> = Mutex::new(None);

    LocalSet::new()
        .run_until(async {
            let directory = StoreDirectory::new();
            let fixture = launch(&directory, || {
                let mut watch = WATCH.lock().expect("read staging watch");
                if let Some(watch) = watch.as_mut() {
                    let entries = directory_entries(&watch.directory);
                    for staged in entries.difference(&watch.original_entries) {
                        let metadata =
                            fs::symlink_metadata(staged).expect("staged fixture metadata");
                        if metadata.is_file() && metadata.permissions().mode() & 0o077 == 0 {
                            watch.observed = true;
                            NOW.store(EPOCH + 300, Ordering::SeqCst);
                            break;
                        }
                    }
                }
                Some(NOW.load(Ordering::SeqCst))
            })
            .await;

            let holder = sign_in(&fixture, MAILBOX).await;
            let original = Credential::new([195, 196, 197, 198]);
            let pending = prepare_registration(&fixture, &holder, "enroll", &original).await;
            let proof = pending.new_credential_proof(&original);
            assert_finished(pending.post(&fixture, &holder, &proof).await);

            let replacement = Credential::new([199, 200, 201, 202]);
            let pending = prepare_registration(&fixture, &holder, "replace", &replacement).await;
            let proof = replacement_proofs(&pending, &original, &replacement);
            let original_entries = directory_entries(&directory.path);
            let mut records = original_entries.iter().filter(|path| {
                let metadata = fs::symlink_metadata(path).expect("original fixture metadata");
                metadata.is_file() && metadata.len() != 0
            });
            let record = records
                .next()
                .expect("original holder-passkeys record")
                .clone();
            assert!(records.next().is_none(), "ambiguous holder-passkeys record");
            let original_bytes = fs::read(&record).expect("read original holder-passkeys record");
            *WATCH.lock().expect("arm staging watch") = Some(StagingWatch {
                directory: directory.path.clone(),
                original_entries,
                observed: false,
            });

            let reply = pending.post(&fixture, &holder, &proof).await;
            let watch = WATCH
                .lock()
                .expect("disarm staging watch")
                .take()
                .expect("staging watch");
            assert!(
                watch.observed,
                "confirmation rechecks time while the replacement is staged"
            );
            assert_refused(&reply, "holder expires while replacement is staged");
            assert_eq!(
                fs::read(record).expect("read retained record"),
                original_bytes
            );

            let fresh = sign_in(&fixture, MAILBOX).await;
            let remove = start_action(&fixture, &fresh, "remove").await;
            assert_allowlist(&remove.options["prove"]["currentCredential"], &original);
            fixture.assert_no_imap();
            fixture.mailcow.assert_no_connection();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn passkey_qualification_requires_an_initialized_private_store_and_active_mailbox_owners() {
    LocalSet::new()
        .run_until(async {
            let directory = StoreDirectory::new();
            directory.initialize();
            let mut fixture = BrowserFixture::launch().await;
            let refused = Listeners::open(
                &fixture.passkey_configuration(&directory.path, STORE_SECRET),
                || Some(EPOCH),
            )
            .await;
            assert!(
                refused.is_none(),
                "mailbox-owners support must be activated"
            );
            fixture
                .enable_multi_mailbox(MAILBOX)
                .await
                .expect("enable legacy multi-mailbox mode");
            let refused = Listeners::open(
                &fixture.passkey_configuration(&directory.path, STORE_SECRET),
                || Some(EPOCH),
            )
            .await;
            assert!(
                refused.is_none(),
                "legacy multi-mailbox mode must be refused"
            );
            fixture.seed_mailbox_owners_fixture().await;

            let uninitialized = StoreDirectory::new();
            for (path, key, reason) in [
                (&uninitialized.path, STORE_SECRET, "uninitialized store"),
                (&directory.path, [88; 32], "incorrect store key"),
            ] {
                let refused =
                    Listeners::open(&fixture.passkey_configuration(path, key), || Some(EPOCH))
                        .await;
                assert!(refused.is_none(), "{reason}");
            }
            fs::set_permissions(&directory.path, fs::Permissions::from_mode(0o750))
                .expect("set invalid fixture directory mode");
            let refused = Listeners::open(
                &fixture.passkey_configuration(&directory.path, STORE_SECRET),
                || Some(EPOCH),
            )
            .await;
            fs::set_permissions(&directory.path, fs::Permissions::from_mode(0o700))
                .expect("restore fixture directory mode");
            assert!(refused.is_none(), "group-accessible store");
            fixture
                .enable_passkey_store(&directory.path, STORE_SECRET)
                .await;
            let alice = sign_in(&fixture, MAILBOX).await;
            alice.view(&fixture).await;
            fixture.assert_no_imap();
        })
        .await;
}

async fn launch(directory: &StoreDirectory, clock: fn() -> Option<i64>) -> BrowserFixture {
    directory.initialize();
    let mut fixture = BrowserFixture::launch_with_clock(clock).await;
    fixture
        .enable_multi_mailbox(MAILBOX)
        .await
        .expect("enable legacy multi-mailbox mode");
    fixture.seed_mailbox_owners_fixture().await;
    fixture
        .enable_passkey_store(&directory.path, STORE_SECRET)
        .await;
    fixture
}

struct PendingSignIn {
    state: String,
    challenge: String,
    cookie: String,
}

async fn begin_sign_in(fixture: &BrowserFixture, previous_cookie: Option<&str>) -> PendingSignIn {
    let headers: Vec<_> = previous_cookie
        .into_iter()
        .map(|cookie| ("Cookie", cookie))
        .collect();
    let reply = get(fixture.issuer, ISSUER_HOST, CONNECTIONS, &headers).await;
    let location = redirect(&reply);
    assert_eq!(location.origin().ascii_serialization(), MAILCOW);
    assert_eq!(location.path(), "/oauth/authorize");
    assert_eq!(parameter(&location, "scope"), "profile");
    assert_eq!(
        parameter(&location, "redirect_uri"),
        format!("{ISSUER}/callback")
    );
    assert_eq!(parameter(&location, "code_challenge_method"), "S256");
    PendingSignIn {
        state: parameter(&location, "state"),
        challenge: parameter(&location, "code_challenge"),
        cookie: browser_cookie(&reply),
    }
}

async fn complete_sign_in(
    fixture: &BrowserFixture,
    pending: &PendingSignIn,
    profile: Value,
) -> Response {
    let peer = serve_provider_profile(fixture, &pending.challenge, CODE, TOKEN, move || {
        provider_json(&profile)
    });
    let path = format!(
        "/callback?{}",
        form(&[("state", &pending.state), ("code", CODE)])
    );
    let reply = get(
        fixture.issuer,
        ISSUER_HOST,
        &path,
        &[("Cookie", &pending.cookie)],
    )
    .await;
    fixture.mailcow.finish(peer).await;
    reply
}

fn active_profile(mailbox: &str) -> Value {
    json!({"success": true, "active": true, "username": mailbox, "email": mailbox})
}

async fn sign_in(fixture: &BrowserFixture, mailbox: &'static str) -> SignedIn {
    let pending = begin_sign_in(fixture, None).await;
    let reply = complete_sign_in(fixture, &pending, active_profile(mailbox)).await;
    SignedIn::from_overview(&reply, mailbox)
}

struct SignedIn {
    mailbox: &'static str,
    cookie: String,
    path: String,
    sign_out_check: String,
}

impl SignedIn {
    fn from_overview(reply: &Response, mailbox: &'static str) -> Self {
        assert_eq!(reply.status, 200, "verified connections overview");
        let mut cookie_headers = reply
            .headers("set-cookie")
            .filter(|header| is_active_passkey_cookie(header));
        let cookie_header = cookie_headers
            .next()
            .expect("browser holder session cookie");
        assert!(cookie_headers.next().is_none());
        let (pair, attributes) = cookie_header
            .split_once(';')
            .expect("holder cookie attributes");
        let (_, value) = pair.split_once('=').expect("holder cookie value");
        assert!(!value.is_empty());
        for expected in ["Secure", "HttpOnly", "SameSite=Strict", "Path=/"] {
            assert!(
                attributes
                    .split(';')
                    .any(|value| value.trim().eq_ignore_ascii_case(expected)),
                "missing cookie attribute {expected}"
            );
        }
        assert!(
            attributes
                .split(';')
                .all(|attribute| !attribute.trim().to_ascii_lowercase().starts_with("domain="))
        );
        let document = html(reply);
        let links = Selector::parse("a[href='/passkeys']").expect("management link selector");
        let mut links = document.select(&links);
        let path = links
            .next()
            .expect("rendered passkey enrollment link")
            .value()
            .attr("href")
            .expect("management href");
        assert!(links.next().is_none());

        let terms = Selector::parse("dt").expect("session count term selector");
        let count_label = document
            .select(&terms)
            .find(|term| term.text().collect::<String>().trim() == "Unexpired sessions")
            .expect("show unexpired session count");
        let count = count_label
            .next_siblings()
            .find_map(ElementRef::wrap)
            .expect("unexpired session count value");
        assert_eq!(count.value().name(), "dd");
        assert_eq!(count.text().collect::<String>().trim(), "0");

        let forms = Selector::parse("form[method=post][action='/authorize?view=connections']")
            .expect("connections form selector");
        let button = Selector::parse("button[name=action][value=close-passkeys]")
            .expect("sign-out button selector");
        let field = Selector::parse("input[type=hidden][name=check]")
            .expect("sign-out check field selector");
        let mut matches = document
            .select(&forms)
            .filter(|form| form.select(&button).next().is_some());
        let sign_out = matches
            .next()
            .expect("rendered sign-out control for a zero-connection holder");
        assert!(matches.next().is_none());
        let check = sign_out
            .select(&field)
            .next()
            .expect("rendered sign-out check")
            .value()
            .attr("value")
            .expect("sign-out check value");
        assert!(!check.is_empty());
        Self {
            mailbox,
            cookie: pair.to_owned(),
            path: path.to_owned(),
            sign_out_check: check.to_owned(),
        }
    }

    async fn sign_out(&self, fixture: &BrowserFixture, origin: &str, check: &str) -> Response {
        let headers = [
            ("Cookie", self.cookie.as_str()),
            ("Origin", origin),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ];
        let fields = form(&[("action", "close-passkeys"), ("check", check)]);
        receive(
            send_to_host(
                fixture.issuer,
                ISSUER_HOST,
                "POST",
                CONNECTIONS,
                &headers,
                fields.as_bytes(),
            )
            .await,
        )
        .await
    }

    async fn get_page(&self, fixture: &BrowserFixture) -> Response {
        get(
            fixture.issuer,
            ISSUER_HOST,
            &self.path,
            &[("Cookie", &self.cookie)],
        )
        .await
    }

    async fn view(&self, fixture: &BrowserFixture) -> String {
        let reply = self.get_page(fixture).await;
        assert_eq!(reply.status, 200, "verified holder enrollment page");
        let document = html(&reply);
        let mailbox = Selector::parse("bdi").expect("mailbox selector");
        let addresses: Vec<_> = document
            .select(&mailbox)
            .map(|value| value.text().collect::<String>())
            .collect();
        assert_eq!(addresses, [self.mailbox]);
        let main = Selector::parse("main[data-path='/passkeys'][data-view]")
            .expect("passkey view selector");
        let main = document
            .select(&main)
            .next()
            .expect("view rendered for browser script");
        let view = main.value().attr("data-view").expect("view proof");
        assert!(!view.is_empty());
        view.to_owned()
    }
}

struct Stage {
    view: String,
    options: Value,
}

impl Stage {
    fn next(reply: &Response, prior_view: &str) -> Self {
        assert_eq!(reply.status, 200, "advance passkey stage");
        let body = reply.json();
        let view = body["view"].as_str().expect("next stage view");
        assert!(!view.is_empty());
        assert_ne!(view, prior_view);
        let options = body["options"].clone();
        assert_eq!(options.as_object().expect("stage options").len(), 1);
        Self {
            view: view.to_owned(),
            options,
        }
    }

    fn new_credential_proof(&self, credential: &Credential) -> Value {
        let request = &self.options["prove"]["newCredential"];
        assert_allowlist(request, credential);
        json!({"newCredential": assertion(credential, request)})
    }

    async fn post(&self, fixture: &BrowserFixture, holder: &SignedIn, body: &Value) -> Response {
        submit(
            fixture.issuer,
            ISSUER_HOST,
            &holder.cookie,
            ISSUER,
            &self.view,
            body,
        )
        .await
    }
}

async fn start_action(fixture: &BrowserFixture, holder: &SignedIn, action: &str) -> Stage {
    let view = holder.view(fixture).await;
    let reply = submit(
        fixture.issuer,
        ISSUER_HOST,
        &holder.cookie,
        ISSUER,
        &view,
        &json!({"action": action}),
    )
    .await;
    Stage::next(&reply, &view)
}

async fn prepare_registration(
    fixture: &BrowserFixture,
    holder: &SignedIn,
    action: &str,
    credential: &Credential,
) -> Stage {
    let create = start_action(fixture, holder, action).await;
    let options = &create.options["create"];
    assert_eq!(options["rp"]["id"], ISSUER_HOST);
    let registration = credential.registration_for(options, ISSUER, ISSUER_HOST);
    Stage::next(
        &create.post(fixture, holder, &registration).await,
        &create.view,
    )
}

fn assert_allowlist(request: &Value, credential: &Credential) {
    assert_eq!(request["rpId"], ISSUER_HOST);
    let allowed = request["allowCredentials"]
        .as_array()
        .expect("credential allowlist");
    assert_eq!(allowed.len(), 1);
    assert_eq!(allowed[0]["type"], "public-key");
    assert_eq!(allowed[0]["id"], b64(&credential.id));
}

fn assertion(credential: &Credential, request: &Value) -> Value {
    credential.assertion_for(request, ISSUER, ISSUER_HOST)
}

fn replacement_proofs(stage: &Stage, current_key: &Credential, new_key: &Credential) -> Value {
    let current = &stage.options["prove"]["currentCredential"];
    let new = &stage.options["prove"]["newCredential"];
    assert_allowlist(current, current_key);
    assert_allowlist(new, new_key);
    json!({"currentCredential": assertion(current_key, current), "newCredential": assertion(new_key, new)})
}

fn is_active_passkey_cookie(header: &str) -> bool {
    let mut parts = header.split(';');
    let pair = parts.next().unwrap_or_default();
    pair.split_once('=')
        .is_some_and(|(name, value)| name == COOKIE_NAME && !value.is_empty())
        && !parts.any(|attribute| attribute.trim().eq_ignore_ascii_case("max-age=0"))
}

fn html(reply: &Response) -> Html {
    Html::parse_document(std::str::from_utf8(&reply.body).expect("UTF-8 page"))
}

async fn get(port: u16, host: &str, path: &str, headers: &[(&str, &str)]) -> Response {
    receive(send_to_host(port, host, "GET", path, headers, &[]).await).await
}

async fn submit(
    port: u16,
    host: &str,
    cookie: &str,
    origin: &str,
    view: &str,
    body: &Value,
) -> Response {
    let mut headers = vec![
        ("Origin", origin),
        ("Content-Type", "application/json"),
        ("Sec-Fetch-Site", "same-origin"),
        (VIEW_HEADER, view),
    ];
    if !cookie.is_empty() {
        headers.push(("Cookie", cookie));
    }
    let payload = serde_json::to_vec(body).expect("encode signed fixture request");
    receive(send_to_host(port, host, "POST", PASSKEYS, &headers, &payload).await).await
}

fn assert_refused(reply: &Response, reason: &str) {
    assert!(
        (400..500).contains(&reply.status),
        "{reason} must be refused, got {}",
        reply.status
    );
}

fn assert_finished(reply: Response) {
    assert_eq!(reply.status, 200, "complete verified passkey change");
    assert_eq!(reply.json(), json!({"done": true}));
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "run through tests/holder_passkey_browser.mjs with Chromium"]
async fn browser_passkey_setup_and_cancel() {
    use std::time::Duration;
    use tokio::time::{sleep, timeout};

    fn publish(directory: &Path, name: &str, bytes: &[u8]) {
        let staging = directory.join("fixture-staging");
        fs::write(&staging, bytes).expect("write browser fixture message");
        fs::rename(staging, directory.join(name)).expect("publish browser fixture message");
    }

    async fn receive_file(directory: &Path, name: &str) -> Vec<u8> {
        timeout(Duration::from_secs(25), async {
            loop {
                match fs::read(directory.join(name)) {
                    Ok(bytes) => return bytes,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        sleep(Duration::from_millis(25)).await;
                    }
                    Err(_) => panic!("read browser fixture message"),
                }
            }
        })
        .await
        .expect("browser fixture message deadline")
    }

    LocalSet::new()
        .run_until(async {
            let exchange = PathBuf::from(
                std::env::var_os("PONSONBY_HOLDER_BROWSER_DIR")
                    .expect("private browser fixture directory"),
            );
            let directory = StoreDirectory::new();
            let fixture = launch(&directory, || Some(EPOCH)).await;
            publish(
                &exchange,
                "issuer-port",
                fixture.issuer.to_string().as_bytes(),
            );

            let challenge = receive_file(&exchange, "profile-challenge").await;
            assert!(
                challenge.len() == 43
                    && challenge.iter().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_')
                    }),
                "invalid synthetic PKCE challenge"
            );
            let peer = serve_provider_profile(
                &fixture,
                std::str::from_utf8(&challenge).expect("ASCII challenge"),
                CODE,
                TOKEN,
                || provider_json(&active_profile(MAILBOX)),
            );
            publish(&exchange, "profile-ready", b"ready");
            assert!(receive_file(&exchange, "journey-complete").await == b"done");
            fixture.mailcow.finish(peer).await;
            fixture.assert_no_imap();
            fixture.mailcow.assert_no_connection();
        })
        .await;
}
