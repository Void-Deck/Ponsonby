// SPDX-License-Identifier: AGPL-3.0-only

#![cfg(unix)]

#[path = "browser_login/ledger.rs"]
mod ledger;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use form_urlencoded::Serializer;
use ledger::{
    BrowserRow, LedgerDirectory, RELEASE_BROWSER, RELEASE_STATE, RELEASE_VERIFIER, browser_hash,
    challenge, read_release_request, state_hash, verifier,
};
use ponsonby_mcp::authorization::{
    AuthorizationRequest, BrowserClient, Issuer, LoginCallback, LoginError, LoginStart,
    MailcowReply,
};
use ponsonby_mcp::session_ledger::SessionLedger;
use rusqlite::params;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::sync::Barrier;
use std::thread;

const NOW: i64 = 1_800_000_000;
const BINDING: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const MAILBOX: &str = "holder@example.invalid";
const ISSUER: &str = "https://issuer.example.invalid";
const RESOURCE: &str = "https://resource.example.invalid/mcp";
const CLIENT_ID: &str = "synthetic-downstream";
const REDIRECT: &str = "https://connector.example.invalid/return?existing=1";
const CHALLENGE: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM";
const SCOPE: &str = "ponsonby.inbox.interactive offline_access";
const CLIENT_STATE: &str = r#"client state + " \ end"#;
const MAILCOW: &str = "https://mailcow.example.invalid";
const MAILCOW_CLIENT: &str = "synthetic-upstream";
const COOKIE_PREFIX: &str = "__Host-ponsonby-signin-";
const COOKIE_ATTRIBUTES: &str = "HttpOnly; Secure; SameSite=Lax";

fn issuer() -> Issuer<'static> {
    Issuer {
        issuer: ISSUER,
        subject: MAILBOX,
        resource: RESOURCE,
        client_id: CLIENT_ID,
        public_key_pem: b"",
    }
}

fn client<'a>(issuer: &'a Issuer<'a>) -> BrowserClient<'a> {
    BrowserClient {
        issuer,
        redirect_uri: REDIRECT,
    }
}

fn authorize<'a>(
    client: &BrowserClient<'a>,
    client_state: Option<&str>,
) -> AuthorizationRequest<'a> {
    let mut form = Serializer::new(String::new());
    form.append_pair("response_type", "code")
        .append_pair("client_id", CLIENT_ID)
        .append_pair("redirect_uri", REDIRECT)
        .append_pair("resource", RESOURCE)
        .append_pair("code_challenge_method", "S256")
        .append_pair("code_challenge", CHALLENGE)
        .append_pair("scope", "offline_access ponsonby.inbox.interactive");
    if let Some(state) = client_state {
        form.append_pair("state", state);
    }
    client
        .authorize(&format!("/authorize?{}", form.finish()))
        .unwrap_or_else(|_| panic!("admit configured downstream request"))
}

fn begin(client: &BrowserClient<'_>, ledger: &SessionLedger, now: i64) -> LoginStart {
    authorize(client, Some(CLIENT_STATE))
        .begin(ledger, MAILCOW, MAILCOW_CLIENT, || now)
        .unwrap_or_else(|_| panic!("start pending browser sign-in"))
}

fn cookie_pair(state: &str, browser_token: &str) -> String {
    format!("{COOKIE_PREFIX}{state}={browser_token}")
}

fn assert_cleared(cookie: &str, state: &str) {
    let empty_pair = cookie_pair(state, "");
    assert!(
        cookie == format!("{empty_pair}; Path=/; Max-Age=0; {COOKIE_ATTRIBUTES}"),
        "clear exactly the matching browser cookie"
    );
}

fn assert_32_url_bytes(value: &str) {
    assert_eq!(value.len(), 43, "base64url length for 32 bytes");
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .unwrap_or_else(|_| panic!("decode base64url value"));
    assert_eq!(bytes.len(), 32);
    assert!(
        URL_SAFE_NO_PAD.encode(bytes) == value,
        "canonical base64url"
    );
}

struct UpstreamRequest {
    state: String,
    browser_token: String,
}

impl UpstreamRequest {
    fn read(start: &LoginStart) -> Self {
        let (origin_path, query) = start.location.split_once('?').expect("Mailcow query");
        assert!(origin_path == format!("{MAILCOW}/oauth/authorize"));
        assert!(!query.contains('#'), "Mailcow URL has no fragment");
        let entries: Vec<_> = form_urlencoded::parse(query.as_bytes()).collect();
        assert_eq!(entries.len(), 7, "only the seven upstream fields");
        let fields: BTreeMap<_, _> = entries.into_iter().collect();
        assert_eq!(fields.len(), 7, "unique upstream fields");
        assert!(
            fields
                .get("client_id")
                .is_some_and(|value| value.as_ref() == MAILCOW_CLIENT)
        );
        assert!(
            fields
                .get("response_type")
                .is_some_and(|value| value.as_ref() == "code")
        );
        assert!(
            fields
                .get("redirect_uri")
                .is_some_and(|value| value.as_ref() == format!("{ISSUER}/callback"))
        );
        assert!(
            fields
                .get("scope")
                .is_some_and(|value| value.as_ref() == "profile")
        );
        assert!(
            fields
                .get("code_challenge_method")
                .is_some_and(|value| value.as_ref() == "S256")
        );

        let state = fields.get("state").expect("Mailcow state");
        assert_32_url_bytes(state);
        let prefix = cookie_pair(state, "");
        let suffix = format!("; Path=/; Max-Age=300; {COOKIE_ATTRIBUTES}");
        let browser_token = start
            .set_cookie
            .strip_prefix(prefix.as_str())
            .and_then(|value| value.strip_suffix(suffix.as_str()))
            .expect("exact host-only browser cookie attributes");
        assert_32_url_bytes(browser_token);
        assert!(
            state.as_ref() != browser_token,
            "state and browser token are independent"
        );
        let expected_challenge = challenge(&verifier(state, browser_token));
        assert!(
            fields
                .get("code_challenge")
                .is_some_and(|value| value.as_ref() == expected_challenge.as_str()),
            "Mailcow challenge matches the release-format verifier"
        );
        Self {
            state: state.to_string(),
            browser_token: browser_token.to_owned(),
        }
    }

    fn cookie(&self) -> String {
        cookie_pair(&self.state, &self.browser_token)
    }
}

fn callback_target(state: &str, name: &str, value: &str) -> String {
    let mut form = Serializer::new(String::new());
    form.append_pair("state", state).append_pair(name, value);
    format!("/callback?{}", form.finish())
}

fn assert_error<Success>(result: Result<Success, LoginError>, expected: LoginError, case: &str) {
    assert_eq!(result.err(), Some(expected), "{case}");
}

fn assert_request(request: &AuthorizationRequest<'_>, state: Option<&str>) {
    assert!(request.client_id() == CLIENT_ID, "downstream client");
    assert!(request.redirect_uri() == REDIRECT, "downstream redirect");
    assert!(request.resource() == RESOURCE, "downstream resource");
    assert!(
        request.code_challenge() == CHALLENGE,
        "downstream challenge"
    );
    assert!(request.scope() == SCOPE, "canonical downstream scope");
    assert!(request.client_state() == state, "downstream state");
}

fn assert_exchange(callback: LoginCallback<'_>, code: &str, expected_verifier: &str) {
    match callback.outcome {
        MailcowReply::Exchange {
            code: actual,
            verifier,
        } => {
            assert!(actual == code, "upstream code");
            assert!(verifier == expected_verifier, "release-format verifier");
        }
        MailcowReply::Denied => panic!("expected an upstream code exchange"),
    }
}

#[test]
fn rust_start_commits_release_format_with_fresh_credentials_and_no_access() {
    let fixture = LedgerDirectory::new(3);
    let ledger = fixture.open();
    let issuer = issuer();
    let client = client(&issuer);
    let first = UpstreamRequest::read(&begin(&client, &ledger, NOW));
    let second_start = authorize(&client, None)
        .begin(&ledger, MAILCOW, MAILCOW_CLIENT, || NOW + 1)
        .unwrap_or_else(|_| panic!("start independent browser sign-in"));
    let second = UpstreamRequest::read(&second_start);
    let distinct_values = [
        &first.state,
        &first.browser_token,
        &second.state,
        &second.browser_token,
    ];
    let distinct_count = distinct_values
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    assert_eq!(
        distinct_count, 4,
        "independent state and browser token for each start"
    );

    drop(ledger);
    let rows = fixture.rows();
    assert_eq!(rows.len(), 2);
    let mut ivs = Vec::new();
    for (upstream, state, expiry) in [
        (&first, Some(CLIENT_STATE), NOW + 300),
        (&second, None, NOW + 301),
    ] {
        let row = rows
            .iter()
            .find(|row| row.state_hash == state_hash(&upstream.state))
            .expect("find release state hash after begin returns");
        assert!(
            row.browser_hash == browser_hash(&upstream.browser_token),
            "hashed browser token"
        );
        assert_eq!(row.expires_at, expiry, "300 seconds from start");
        let blob = row.request.as_ref().expect("pending encrypted request");
        let bytes = read_release_request(&upstream.state, &upstream.browser_token, blob);
        let expected = json!([CLIENT_ID, REDIRECT, CHALLENGE, RESOURCE, SCOPE, state]).to_string();
        assert!(
            bytes == expected.as_bytes(),
            "exact release 312 UTF-8 JSON bytes"
        );
        ivs.push(&blob[..12]);
    }
    assert!(ivs[0] != ivs[1], "fresh authenticated encryption IV");
    fixture.assert_no_access_writes();
}

#[test]
fn release_bytes_complete_after_reopen_and_replay_stays_spent() {
    let issuer = issuer();
    let client = client(&issuer);
    let code = "mailcow-code+%?=";
    let target = callback_target(RELEASE_STATE, "code", code);
    let cookie = cookie_pair(RELEASE_STATE, RELEASE_BROWSER);

    for version in 1..=3 {
        let fixture = LedgerDirectory::new(version);
        let original = BrowserRow::release();
        fixture.insert(&original);
        let ledger = fixture.open();
        let callback = client
            .callback(
                &ledger,
                &target,
                &["other=first", &format!("{cookie}; another=second")],
                || NOW + 299,
            )
            .unwrap_or_else(|_| panic!("consume release-format request before expiration"));
        assert_request(&callback.request, Some(CLIENT_STATE));
        assert!(callback.state == RELEASE_STATE, "upstream callback state");
        assert_eq!(callback.expires_at, NOW + 300);
        assert_cleared(&callback.set_cookie, RELEASE_STATE);
        assert_exchange(callback, code, RELEASE_VERIFIER);

        drop(ledger);
        let rows = fixture.rows();
        assert_eq!(rows.len(), 1);
        assert!(
            rows[0].state_hash == original.state_hash,
            "spent state hash"
        );
        assert!(
            rows[0].browser_hash == original.browser_hash,
            "spent browser hash"
        );
        assert_eq!(rows[0].expires_at, original.expires_at);
        assert!(rows[0].request.is_none(), "release-compatible spent marker");

        let reopened = fixture.open();
        assert_error(
            client.callback(&reopened, &target, &[&cookie], || NOW + 299),
            LoginError::Invalid,
            "replay after reopening SQLite",
        );
        fixture.assert_no_access_writes();
    }
}

#[test]
fn callback_after_clock_rollback_preserves_original_expiry_and_spends_once() {
    let fixture = LedgerDirectory::new(3);
    let ledger = fixture.open();
    let issuer = issuer();
    let client = client(&issuer);
    let pending = UpstreamRequest::read(&begin(&client, &ledger, NOW));
    let target = callback_target(&pending.state, "code", "upstream");
    let cookie = pending.cookie();

    let callback = client
        .callback(&ledger, &target, &[&cookie], || NOW - 1)
        .unwrap_or_else(|_| panic!("accept a valid callback after the clock moves back"));
    assert_eq!(callback.expires_at, NOW + 300, "original absolute expiry");
    assert_exchange(
        callback,
        "upstream",
        &verifier(&pending.state, &pending.browser_token),
    );

    drop(ledger);
    let reopened = fixture.open();
    assert_error(
        client.callback(&reopened, &target, &[&cookie], || NOW - 1),
        LoginError::Invalid,
        "replay after the same clock adjustment",
    );
}

#[test]
fn wrong_callback_inputs_and_registrations_do_not_consume() {
    let fixture = LedgerDirectory::new(3);
    fixture.insert(&BrowserRow::release());
    let ledger = fixture.open();
    let issuer = issuer();
    let client = client(&issuer);
    let cookie = cookie_pair(RELEASE_STATE, RELEASE_BROWSER);
    let target = callback_target(RELEASE_STATE, "code", "ok");
    let oversized_target = format!(
        "{target}&padding={}",
        "y".repeat(16_385 - target.len() - "&padding=".len())
    );
    let non_unique_fields = format!("{target}&%73tate={RELEASE_STATE}");
    let mut too_many_fields = target.clone();
    for index in 0..31 {
        use std::fmt::Write as _;
        write!(&mut too_many_fields, "&extension{index}=1").expect("append callback field");
    }
    let invalid_targets = [
        (
            "wrong route",
            target.replacen("/callback?", "/authorize?", 1),
        ),
        ("absolute target", format!("{ISSUER}{target}")),
        ("fragment", format!("{target}#fragment")),
        ("duplicate percent-decoded name", non_unique_fields),
        ("duplicate code", format!("{target}&code=other")),
        (
            "wrong state",
            callback_target(RELEASE_BROWSER, "code", "ok"),
        ),
        (
            "short state",
            callback_target(&RELEASE_STATE[..42], "code", "ok"),
        ),
        (
            "non-base64url character",
            callback_target(&format!("+{}", &RELEASE_STATE[1..]), "code", "ok"),
        ),
        ("missing state", "/callback?code=ok".to_owned()),
        (
            "unknown outcome",
            callback_target(RELEASE_STATE, "message", "ok"),
        ),
        ("both outcomes", format!("{target}&error=access_denied")),
        ("empty code", callback_target(RELEASE_STATE, "code", "")),
        (
            "code too long",
            callback_target(RELEASE_STATE, "code", &"x".repeat(1025)),
        ),
        (
            "code contains space",
            callback_target(RELEASE_STATE, "code", "not visible"),
        ),
        (
            "code contains DEL",
            callback_target(RELEASE_STATE, "code", "\u{7f}"),
        ),
        (
            "non-ASCII code",
            callback_target(RELEASE_STATE, "code", "é"),
        ),
        ("empty error", callback_target(RELEASE_STATE, "error", "")),
        (
            "error too long",
            callback_target(RELEASE_STATE, "error", &"x".repeat(65)),
        ),
        (
            "error has punctuation",
            callback_target(RELEASE_STATE, "error", "access-denied"),
        ),
        ("truncated escape", format!("{target}&extension=%A")),
        ("nonhex escape", format!("{target}&extension=%GG")),
        ("invalid UTF-8", format!("{target}&extension=%FF")),
        ("more than 32 form entries", too_many_fields),
        ("oversized callback request", oversized_target),
    ];
    for (case, invalid) in invalid_targets {
        assert_error(
            client.callback(&ledger, &invalid, &[&cookie], || NOW),
            LoginError::Invalid,
            case,
        );
    }

    let wrong_cookie = cookie_pair(RELEASE_STATE, RELEASE_STATE);
    let shortened_cookie = cookie_pair(RELEASE_STATE, &RELEASE_BROWSER[..42]);
    let unrelated_cookie = cookie_pair(RELEASE_BROWSER, RELEASE_BROWSER);
    let same_field_duplicates = format!("{cookie}; {cookie}");
    let oversized_cookie = format!(
        "unrelated={}",
        "x".repeat(16_383 - cookie.len() - "unrelated=".len())
    );
    assert_eq!(cookie.len() + 2 + oversized_cookie.len(), 16_385);
    for (case, cookies) in [
        ("no cookie", vec![]),
        ("wrong browser token", vec![wrong_cookie.as_str()]),
        ("short browser token", vec![&shortened_cookie]),
        ("wrong cookie name", vec![&unrelated_cookie]),
        (
            "matching duplicates within one field",
            vec![&same_field_duplicates],
        ),
        ("matching duplicates across fields", vec![&cookie, &cookie]),
        (
            "sum exceeds cookie limit only with separator",
            vec![&cookie, &oversized_cookie],
        ),
    ] {
        assert_error(
            client.callback(&ledger, &target, &cookies, || NOW),
            LoginError::Invalid,
            case,
        );
    }

    let other_id = Issuer {
        client_id: "another-downstream",
        ..issuer
    };
    let other_resource = Issuer {
        resource: "https://other.example.invalid/mcp",
        ..issuer
    };
    for (case, replacement) in [
        (
            "changed client ID",
            BrowserClient {
                issuer: &other_id,
                redirect_uri: REDIRECT,
            },
        ),
        (
            "changed resource",
            BrowserClient {
                issuer: &other_resource,
                redirect_uri: REDIRECT,
            },
        ),
        (
            "changed redirect",
            BrowserClient {
                issuer: &issuer,
                redirect_uri: "https://connector.example.invalid/different",
            },
        ),
    ] {
        assert_error(
            replacement.callback(&ledger, &target, &[&cookie], || NOW),
            LoginError::Invalid,
            case,
        );
    }

    assert!(
        fixture.rows() == [BrowserRow::release()],
        "invalid callbacks preserve the stored request"
    );
    let callback = client
        .callback(&ledger, &target, &[&cookie], || NOW)
        .unwrap_or_else(|_| panic!("complete the original request after invalid callbacks"));
    assert_exchange(callback, "ok", RELEASE_VERIFIER);
    fixture.assert_no_access_writes();
}

#[test]
fn exact_callback_limits_accept_a_valid_exchange_and_a_denial_is_single_use() {
    let fixture = LedgerDirectory::new(3);
    fixture.insert(&BrowserRow::release());
    let ledger = fixture.open();
    let issuer = issuer();
    let client = client(&issuer);
    let cookie = cookie_pair(RELEASE_STATE, RELEASE_BROWSER);
    let code = "x".repeat(1024);
    let mut target = callback_target(RELEASE_STATE, "code", &code);
    // state, code, 29 independent extensions and the padding field total 32 entries.
    for index in 0..29 {
        use std::fmt::Write as _;
        write!(&mut target, "&extension{index}=1").expect("append callback field");
    }
    target.push_str("&padding=");
    target.push_str(&"y".repeat(16_384 - target.len()));
    let unrelated = format!(
        "other={}",
        "b".repeat(16_384 - 2 - "other=".len() - cookie.len())
    );
    assert_eq!(target.len(), 16_384);
    assert_eq!(unrelated.len() + 2 + cookie.len(), 16_384);
    let callback = client
        .callback(&ledger, &target, &[&unrelated, &cookie], || NOW)
        .unwrap_or_else(|_| panic!("accept callback exactly at all three limits"));
    assert_exchange(callback, &code, RELEASE_VERIFIER);

    let next = UpstreamRequest::read(&begin(&client, &ledger, NOW));
    let denial = callback_target(&next.state, "error", &"Denied_0".repeat(8));
    let cookie = next.cookie();
    let callback = client
        .callback(&ledger, &denial, &[&cookie], || NOW)
        .unwrap_or_else(|_| panic!("consume valid denial at error length limit"));
    assert!(matches!(callback.outcome, MailcowReply::Denied));
    assert_request(&callback.request, Some(CLIENT_STATE));
    assert!(
        callback.state == next.state,
        "denial carries upstream state"
    );
    assert_eq!(callback.expires_at, NOW + 300);
    assert_cleared(&callback.set_cookie, &next.state);
    let code_after_denial = callback_target(&next.state, "code", "other");
    assert_error(
        client.callback(&ledger, &code_after_denial, &[&cookie], || NOW),
        LoginError::Invalid,
        "a denial spends the same pending request as a code",
    );
    let rows = fixture.rows();
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter().all(|row| row.request.is_none()),
        "denial leaves only a spent marker"
    );
    fixture.assert_no_access_writes();
}

#[test]
fn expiration_and_capacity_keep_live_rows_and_count_spent_markers() {
    let fixture = LedgerDirectory::new(3);
    let original = BrowserRow::release();
    fixture.insert(&original);
    let mut expired = BrowserRow::release();
    expired.state_hash = browser_hash("synthetic already expired row");
    expired.request = None;
    expired.expires_at = NOW;
    fixture.insert(&expired);
    {
        let mut connection = fixture.connect();
        let seed = connection.transaction().expect("begin fixture population");
        for index in 0..254 {
            seed.execute(
                "INSERT INTO browser_authorization (state_hash, browser_hash, request, expires_at)
                 VALUES (?1, ?2, NULL, ?3)",
                params![
                    browser_hash(&format!("synthetic spent state {index}")),
                    browser_hash(&format!("synthetic spent browser {index}")),
                    NOW + 200,
                ],
            )
            .expect("insert spent marker");
        }
        seed.commit().expect("commit fixture population");
    }
    let ledger = fixture.open();
    let issuer = issuer();
    let client = client(&issuer);
    let before_overflow = fixture.rows();
    assert_eq!(before_overflow.len(), 256);
    assert_error(
        authorize(&client, None).begin(&ledger, MAILCOW, MAILCOW_CLIENT, || i64::MAX - 299),
        LoginError::Unavailable,
        "expiry computation overflows",
    );
    assert!(
        fixture.rows() == before_overflow,
        "overflow leaves the entire ledger unchanged"
    );

    let pending = UpstreamRequest::read(&begin(&client, &ledger, NOW));
    let full = fixture.rows();
    assert_eq!(full.len(), 256, "purge before applying capacity");
    assert!(
        !full.iter().any(|row| row.state_hash == expired.state_hash),
        "expired at equality"
    );
    assert!(
        full.contains(&original),
        "capacity cleanup preserves unrelated live request"
    );
    assert_error(
        authorize(&client, None).begin(&ledger, MAILCOW, MAILCOW_CLIENT, || NOW + 1),
        LoginError::Unavailable,
        "the 257th live record is refused",
    );
    assert!(
        fixture.rows() == full,
        "failed start preserves all live rows"
    );

    let denial = callback_target(&pending.state, "error", "access_denied");
    let callback = client
        .callback(&ledger, &denial, &[&pending.cookie()], || NOW + 1)
        .unwrap_or_else(|_| panic!("consume one entry in the full ledger"));
    assert!(matches!(callback.outcome, MailcowReply::Denied));
    assert_error(
        authorize(&client, None).begin(&ledger, MAILCOW, MAILCOW_CLIENT, || NOW + 1),
        LoginError::Unavailable,
        "a spent marker still counts until its original deadline",
    );

    let _new = begin(&client, &ledger, NOW + 200);
    let rows = fixture.rows();
    assert_eq!(
        rows.len(),
        3,
        "expired markers are purged together at equality"
    );
    assert!(
        rows.contains(&original),
        "original live row remains byte-for-byte"
    );
    let target = callback_target(RELEASE_STATE, "code", "late");
    let cookie = cookie_pair(RELEASE_STATE, RELEASE_BROWSER);
    assert_error(
        client.callback(&ledger, &target, &[&cookie], || NOW + 300),
        LoginError::Invalid,
        "callback expires at equality even before a new begin",
    );
    assert!(
        !fixture
            .rows()
            .iter()
            .any(|row| row.state_hash == original.state_hash),
        "the expiry callback clears the pending entry in its transaction",
    );
    assert_error(
        client.callback(&ledger, &target, &[&cookie], || NOW + 299),
        LoginError::Invalid,
        "moving the clock back cannot restore an expired login",
    );
    drop(ledger);
    let reopened = fixture.open();
    assert_error(
        client.callback(&reopened, &target, &[&cookie], || NOW + 299),
        LoginError::Invalid,
        "the expired login stays cleared after reopening SQLite",
    );
    fixture.assert_no_access_writes();
}

#[test]
fn authenticated_corruption_and_missing_store_fail_closed_without_consuming() {
    let fixture = LedgerDirectory::new(3);
    let original = BrowserRow::release();
    let mut damaged = BrowserRow::release();
    damaged.request.as_mut().expect("release-format blob")[12] ^= 1;
    fixture.insert(&damaged);
    let ledger = fixture.open();
    let issuer = issuer();
    let client = client(&issuer);
    let cookie = cookie_pair(RELEASE_STATE, RELEASE_BROWSER);
    let target = callback_target(RELEASE_STATE, "code", "upstream");
    assert_error(
        client.callback(&ledger, &target, &[&cookie], || NOW),
        LoginError::Unavailable,
        "authentication tag mismatch is storage failure",
    );
    assert!(
        fixture.rows() == [damaged],
        "no spent marker after failed authentication"
    );

    fixture
        .connect()
        .execute(
            "UPDATE browser_authorization SET request = ?1 WHERE state_hash = ?2",
            params![&original.request, &original.state_hash],
        )
        .expect("restore intact test vector");
    let database = fixture.database_path();
    let parked = database.with_extension("parked");
    fs::rename(&database, &parked).expect("simulate unavailable database");
    assert_error(
        authorize(&client, None).begin(&ledger, MAILCOW, MAILCOW_CLIENT, || NOW),
        LoginError::Unavailable,
        "begin cannot write its pending record",
    );
    assert_error(
        client.callback(&ledger, &target, &[&cookie], || NOW),
        LoginError::Unavailable,
        "callback cannot open its enrolled ledger",
    );
    assert!(
        !database.exists(),
        "failed open cannot create a replacement ledger"
    );

    fs::rename(&parked, &database).expect("restore test database");
    assert!(
        fixture.rows() == [original],
        "no successful mutation happened while unavailable"
    );
    let reopened = fixture.open();
    let callback = client
        .callback(&reopened, &target, &[&cookie], || NOW)
        .unwrap_or_else(|_| panic!("complete the restored fixture"));
    assert_exchange(callback, "upstream", RELEASE_VERIFIER);
    fixture.assert_no_access_writes();
}

#[test]
fn concurrent_callbacks_can_consume_only_once() {
    let fixture = LedgerDirectory::new(3);
    fixture.insert(&BrowserRow::release());
    let ready = Barrier::new(2);
    let cookie = cookie_pair(RELEASE_STATE, RELEASE_BROWSER);
    let race = |name, value| {
        let ledger = fixture.try_open();
        let issuer = issuer();
        let client = client(&issuer);
        let target = callback_target(RELEASE_STATE, name, value);
        ready.wait();
        let ledger = ledger.expect("open each independent callback ledger");
        client
            .callback(&ledger, &target, &[&cookie], || NOW)
            .map(|_| ())
    };
    let results = thread::scope(|scope| {
        let first = scope.spawn(|| race("code", "ok"));
        let second = scope.spawn(|| race("error", "access_denied"));
        [
            first.join().expect("first callback completes"),
            second.join().expect("second callback completes"),
        ]
    });
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    let fixture_rows = fixture.rows();
    assert_eq!(fixture_rows.len(), 1);
    assert!(
        fixture_rows[0].request.is_none(),
        "exactly one durable spent marker"
    );

    let reopened = fixture.open();
    let issuer = issuer();
    let client = client(&issuer);
    let target = callback_target(RELEASE_STATE, "code", "retry");
    assert_error(
        client.callback(&reopened, &target, &[&cookie], || NOW),
        LoginError::Invalid,
        "no later replay succeeds after the concurrent claim",
    );
    fixture.assert_no_access_writes();
}
