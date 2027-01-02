use super::fixture::*;
use super::recovery_fixture::RecoveryDirectories;
use hyper::{
    Method, Request, Response, Uri,
    header::{
        CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_SECURITY_POLICY, CONTENT_TYPE,
        HOST, HeaderValue, ORIGIN as ORIGIN_HEADER, TRANSFER_ENCODING,
    },
};
use ponsonby_mcp::http::passkey_enrollment::{
    EnrollmentLogin, EnrollmentPage, EnrollmentPageStep, PASSKEY_BODY_LIMIT, PASSKEY_PATH,
    PASSKEY_VIEW_HEADER, PasskeyStore,
};
use scraper::{Html, Selector};
use serde_json::{Value, json};

const HOST_WITH_PORT: &str = "approve.example.test:8443";
const MAILBOX_LABEL: &str = "Fictional mailbox";

fn open(store: &PasskeyStore) -> EnrollmentPage {
    EnrollmentPage::open(store, owner_a(), MAILBOX_LABEL)
        .expect("open trusted enrollment page")
        .0
}

fn request(view: &str, method: Method, body: Vec<u8>) -> Request<Vec<u8>> {
    Request::builder()
        .method(method)
        .uri(PASSKEY_PATH)
        .header(HOST, HOST_WITH_PORT)
        .header(ORIGIN_HEADER, ORIGIN)
        .header(CONTENT_TYPE, "application/json")
        .header(PASSKEY_VIEW_HEADER, view)
        .body(body)
        .expect("fixture HTTP request")
}

fn action_request(page: &EnrollmentPage, action: &str) -> Request<Vec<u8>> {
    request(
        page.view(),
        Method::POST,
        wire(&json!({ "action": action })),
    )
}

fn response_json(response: &Response<String>) -> Value {
    assert!(
        response.status().is_success(),
        "expected a successful response"
    );
    serde_json::from_str(response.body()).expect("parse stage response as JSON")
}

fn awaiting(step: EnrollmentPageStep) -> (EnrollmentPage, Value) {
    match step {
        EnrollmentPageStep::Awaiting(page, response) => {
            let body = response_json(&response);
            assert_eq!(body["view"], page.view());
            assert!(!page.view().is_empty());
            assert_eq!(body.as_object().expect("stage response object").len(), 2);
            let options = &body["options"];
            assert_eq!(options.as_object().expect("stage options object").len(), 1);
            (page, options.clone())
        }
        EnrollmentPageStep::Finished(_) => panic!("expected another passkey step"),
    }
}

fn finished(step: EnrollmentPageStep) {
    match step {
        EnrollmentPageStep::Awaiting(_, _) => panic!("expected passkey flow to finish"),
        EnrollmentPageStep::Finished(response) => {
            assert_eq!(response_json(&response), json!({ "done": true }));
        }
    }
}

fn post_request(page: &EnrollmentPage, body: &Value) -> Request<Vec<u8>> {
    let mut request = request(page.view(), Method::POST, wire(body));
    let length = HeaderValue::from_str(&request.body().len().to_string()).expect("fixture length");
    request.headers_mut().insert(CONTENT_LENGTH, length);
    request
        .headers_mut()
        .insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
    request
}

fn post(store: &PasskeyStore, page: EnrollmentPage, body: &Value) -> EnrollmentPageStep {
    let old_view = page.view().to_owned();
    let request = post_request(&page, body);
    let step = page
        .advance(store, owner_a(), &request)
        .expect("accept valid passkey request");
    if let EnrollmentPageStep::Awaiting(next, _) = &step {
        assert_ne!(
            old_view,
            next.view(),
            "each accepted mutation replaces the view"
        );
    }
    step
}

fn start(store: &PasskeyStore, action: &str) -> (EnrollmentPage, Value) {
    awaiting(post(store, open(store), &json!({ "action": action })))
}

#[test]
fn rendered_passkey_page_escapes_the_mailbox_and_forbids_caching_and_framing() {
    assert_eq!(PASSKEY_PATH, "/passkeys");
    assert_eq!(PASSKEY_BODY_LIMIT, 16_384);
    assert_eq!(PASSKEY_VIEW_HEADER, "x-ponsonby-passkey-view");
    let directory = StoreDirectory::new();
    let store = directory.initialize();
    let mailbox = r#"Fictional & <mark id="fixture-mailbox">Holder</mark>"#;

    let (page, response) =
        EnrollmentPage::open(&store, owner_a(), mailbox).expect("render passkey page");
    assert!(response.status().is_success());
    let cache = response.headers()[CACHE_CONTROL]
        .to_str()
        .expect("cache policy");
    assert!(
        cache
            .split(',')
            .any(|directive| directive.trim().eq_ignore_ascii_case("no-store"))
    );
    let csp = response.headers()[CONTENT_SECURITY_POLICY]
        .to_str()
        .expect("frame policy");
    assert!(csp.split(';').any(|directive| {
        directive
            .split_ascii_whitespace()
            .eq(["frame-ancestors", "'none'"])
    }));
    let html = Html::parse_document(response.body());
    let visible_text = html.root_element().text().collect::<String>();
    assert!(
        visible_text.contains(mailbox),
        "show the exact mailbox label as text"
    );
    let marker = Selector::parse("#fixture-mailbox").expect("fixture CSS selector");
    assert!(
        html.select(&marker).next().is_none(),
        "mailbox label must not inject HTML"
    );

    assert!(!page.view().is_empty());
    assert_ne!(
        page.view(),
        open(&store).view(),
        "independently opened views differ"
    );
    assert!(!response.body().contains(HOLDER_A));
    assert!(!response.body().contains(&b64(BROWSER_A)));
    assert!(
        EnrollmentPage::open(
            &store,
            EnrollmentLogin {
                now: SIGNED_IN + 300,
                ..owner_a()
            },
            mailbox,
        )
        .is_err()
    );
}

#[test]
fn rendered_flow_enrolls_replaces_and_removes_only_after_expected_signed_proofs() {
    let directory = StoreDirectory::new();
    let store = directory.initialize();
    let first = Credential::new([91, 92, 93, 94]);
    let second = Credential::new([95, 96, 97, 98]);

    let (page, options) = start(&store, "enroll");
    assert_eq!(options["create"]["rp"]["id"], RP);
    let (page, options) = awaiting(post(&store, page, &first.registration(&options["create"])));
    let new = &options["prove"]["newCredential"];
    assert_request(new, &first);
    assert!(options["prove"].get("currentCredential").is_none());
    assert!(
        directory
            .open()
            .pairing(owner_a())
            .expect("lookup before commit")
            .is_none()
    );
    finished(post(
        &store,
        page,
        &json!({ "newCredential": first.assertion(new) }),
    ));

    let store = directory.open();
    let enrolled = store
        .pairing(owner_a())
        .expect("lookup")
        .expect("first pairing");
    assert_eq!(enrolled.public_key(), first.public_key());
    let generation = enrolled.generation().to_owned();
    assert!(
        store
            .pairing(owner_b())
            .expect("other mailbox lookup")
            .is_none()
    );

    let (page, options) = start(&store, "replace");
    let (page, options) = awaiting(post(&store, page, &second.registration(&options["create"])));
    let current = &options["prove"]["currentCredential"];
    let new = &options["prove"]["newCredential"];
    assert_request(current, &first);
    assert_request(new, &second);
    assert_ne!(current["challenge"], new["challenge"]);
    let pending = store
        .pairing(owner_a())
        .expect("lookup")
        .expect("pending replacement");
    assert_eq!(
        pending.generation(),
        generation,
        "registration alone leaves the first pairing live"
    );
    finished(post(
        &store,
        page,
        &json!({
            "currentCredential": first.assertion(current),
            "newCredential": second.assertion(new)
        }),
    ));
    let replaced = store
        .pairing(owner_a())
        .expect("lookup")
        .expect("replacement pairing");
    assert_eq!(replaced.public_key(), second.public_key());
    assert_ne!(replaced.generation(), generation);

    let (page, options) = start(&store, "remove");
    let current = &options["prove"]["currentCredential"];
    assert_request(current, &second);
    assert!(options["prove"].get("newCredential").is_none());
    finished(post(
        &store,
        page,
        &json!({ "currentCredential": second.assertion(current) }),
    ));
    assert!(
        directory
            .open()
            .pairing(owner_a())
            .expect("lookup withdrawn pairing")
            .is_none()
    );
}

#[derive(Debug)]
enum EnrollmentStage {
    Choice,
    Registration,
    Confirmation,
}

#[test]
fn reopening_approval_storage_revokes_every_pending_browser_enrollment_stage() {
    for stage in [
        EnrollmentStage::Choice,
        EnrollmentStage::Registration,
        EnrollmentStage::Confirmation,
    ] {
        let directory = StoreDirectory::new();
        let paths = RecoveryDirectories::new(&directory.path);
        paths.initialize();
        let storage = paths.open();
        let store = storage.passkeys();
        let credential = Credential::new([149, 150, 151, 152]);
        let (page, body) = match stage {
            EnrollmentStage::Choice => (open(store), json!({ "action": "enroll" })),
            EnrollmentStage::Registration => {
                let (page, options) = start(store, "enroll");
                (page, credential.registration(&options["create"]))
            }
            EnrollmentStage::Confirmation => {
                let (page, options) = start(store, "enroll");
                let (page, options) = awaiting(post(
                    store,
                    page,
                    &credential.registration(&options["create"]),
                ));
                let proof = credential.assertion(&options["prove"]["newCredential"]);
                (page, json!({ "newCredential": proof }))
            }
        };
        let request = post_request(&page, &body);
        storage
            .shutdown()
            .expect("stop with the enrollment view open");

        let reopened = paths.open();
        let store = reopened.passkeys();
        assert!(
            page.advance(store, owner_a(), &request).is_err(),
            "the pre-restart {stage:?} POST must not advance or return a challenge"
        );
        assert!(
            store.pairing(owner_a()).expect("look up holder").is_none(),
            "a stale view must not enroll the holder"
        );

        let (page, options) = start(store, "enroll");
        let (page, options) = awaiting(post(
            store,
            page,
            &credential.registration(&options["create"]),
        ));
        let proof = credential.assertion(&options["prove"]["newCredential"]);
        finished(post(store, page, &json!({ "newCredential": proof })));
        assert_eq!(
            store
                .pairing(owner_a())
                .expect("look up holder")
                .expect("a fresh browser flow can enroll after restart")
                .public_key(),
            credential.public_key()
        );
        reopened
            .shutdown()
            .expect("stop after the fresh enrollment");
    }
}

#[test]
fn mutation_requires_the_exact_route_and_unambiguous_same_origin_http_metadata() {
    let directory = StoreDirectory::new();
    let store = directory.initialize();
    for mismatch in [
        "wrong origin",
        "no origin",
        "extra origin",
        "wrong host",
        "no port",
        "extra host",
        "cross-site fetch",
        "wrong view",
        "no view",
        "extra view",
        "wrong media type",
        "encoded body",
        "chunked body",
        "wrong length",
        "query",
        "wrong method",
    ] {
        let page = open(&store);
        let mut request = action_request(&page, "enroll");
        let alternative_view = open(&store);
        let headers = request.headers_mut();
        match mismatch {
            "wrong origin" => {
                headers.insert(
                    ORIGIN_HEADER,
                    HeaderValue::from_static("https://approve.example.test:9443"),
                );
            }
            "no origin" => {
                headers.remove(ORIGIN_HEADER);
            }
            "extra origin" => {
                headers.append(ORIGIN_HEADER, HeaderValue::from_static(ORIGIN));
            }
            "wrong host" => {
                headers.insert(HOST, HeaderValue::from_static("wrong.example.test:8443"));
            }
            "no port" => {
                headers.insert(HOST, HeaderValue::from_static(RP));
            }
            "extra host" => {
                headers.append(HOST, HeaderValue::from_static(HOST_WITH_PORT));
            }
            "cross-site fetch" => {
                headers.insert("sec-fetch-site", HeaderValue::from_static("same-site"));
            }
            "wrong view" => {
                headers.insert(
                    PASSKEY_VIEW_HEADER,
                    HeaderValue::from_str(alternative_view.view()).expect("header-safe view"),
                );
            }
            "no view" => {
                headers.remove(PASSKEY_VIEW_HEADER);
            }
            "extra view" => {
                headers.append(
                    PASSKEY_VIEW_HEADER,
                    HeaderValue::from_str(page.view()).expect("header-safe view"),
                );
            }
            "wrong media type" => {
                headers.insert(
                    CONTENT_TYPE,
                    HeaderValue::from_static("application/json; charset=utf-8"),
                );
            }
            "encoded body" => {
                headers.insert(CONTENT_ENCODING, HeaderValue::from_static("identity"));
            }
            "chunked body" => {
                headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
            }
            "wrong length" => {
                headers.insert(CONTENT_LENGTH, HeaderValue::from_static("1"));
            }
            "query" => *request.uri_mut() = Uri::from_static("/passkeys?ignored"),
            "wrong method" => *request.method_mut() = Method::GET,
            _ => unreachable!("fixture mismatch"),
        }
        assert!(
            page.advance(&store, owner_a(), &request).is_err(),
            "{mismatch}"
        );
    }

    for invalid in [
        r#"{"action":"enroll|replace|remove"}"#,
        r#"{"action":"enroll","mailbox":"opaque-fictional-mailbox-b"}"#,
        r#"{"action":"enroll","origin":"https://approve.example.test:8443"}"#,
        r#"{"action":"enroll","action":"enroll"}"#,
    ] {
        let page = open(&store);
        let request = request(page.view(), Method::POST, invalid.as_bytes().to_vec());
        assert!(
            page.advance(&store, owner_a(), &request).is_err(),
            "reject invalid begin payload"
        );
    }
    let page = open(&store);
    let mut oversized = wire(&json!({ "action": "enroll" }));
    oversized.resize(PASSKEY_BODY_LIMIT + 1, b' ');
    let request = request(page.view(), Method::POST, oversized);
    assert!(
        page.advance(&store, owner_a(), &request).is_err(),
        "reject oversized valid JSON"
    );
    assert!(store.pairing(owner_a()).expect("lookup").is_none());
}

#[test]
fn post_and_delete_require_an_origin_form_target_without_even_an_empty_query() {
    let directory = StoreDirectory::new();
    let store = directory.initialize();
    let credential = Credential::new([145, 146, 147, 148]);
    enroll(&store, owner_a, &credential);
    let original = store
        .pairing(owner_a())
        .expect("lookup")
        .expect("original pairing");
    let empty_query = Uri::from_static("/passkeys?");
    assert_eq!(empty_query.query(), Some(""));
    let absolute_target = Uri::from_static("https://approve.example.test:8443/passkeys");
    let authority_target = Uri::from_static(HOST_WITH_PORT);
    assert!(authority_target.authority().is_some());

    for target in [empty_query, absolute_target, authority_target] {
        let (page, _) = start(&store, "remove");
        let mut cancel = request(page.view(), Method::DELETE, Vec::new());
        *cancel.uri_mut() = target.clone();
        assert!(
            page.advance(&store, owner_a(), &cancel).is_err(),
            "DELETE accepted {target}"
        );

        let (page, options) = start(&store, "remove");
        let proof = credential.assertion(&options["prove"]["currentCredential"]);
        let mut confirmation = request(
            page.view(),
            Method::POST,
            wire(&json!({ "currentCredential": proof })),
        );
        *confirmation.uri_mut() = target.clone();
        assert!(
            page.advance(&store, owner_a(), &confirmation).is_err(),
            "POST accepted {target}"
        );

        let retained = store
            .pairing(owner_a())
            .expect("lookup")
            .expect("retained pairing");
        assert_eq!(retained.generation(), original.generation());
        assert_eq!(retained.public_key(), original.public_key());
    }
}

#[test]
fn stale_views_and_changed_logins_cannot_commit_a_valid_enrollment_proof() {
    let directory = StoreDirectory::new();
    let store = directory.initialize();
    let credential = Credential::new([101, 102, 103, 104]);
    for denied in [
        "old view",
        "second mailbox",
        "new sign-in secret",
        "expired login",
        "regressed clock",
    ] {
        let (page, options) = start(&store, "enroll");
        let previous_view = page.view().to_owned();
        let (page, options) = awaiting(post(
            &store,
            page,
            &credential.registration(&options["create"]),
        ));
        let valid_proof = json!({
            "newCredential": credential.assertion(&options["prove"]["newCredential"])
        });
        let (view, login) = match denied {
            "old view" => (previous_view.as_str(), owner_a()),
            "second mailbox" => (page.view(), owner_b()),
            "new sign-in secret" => (
                page.view(),
                EnrollmentLogin {
                    browser_secret: &BROWSER_B,
                    ..owner_a()
                },
            ),
            "expired login" => (
                page.view(),
                EnrollmentLogin {
                    now: SIGNED_IN + 300,
                    ..owner_a()
                },
            ),
            "regressed clock" => (
                page.view(),
                EnrollmentLogin {
                    now: NOW - 1,
                    ..owner_a()
                },
            ),
            _ => unreachable!("fixture denial"),
        };
        let request = request(view, Method::POST, wire(&valid_proof));
        assert!(page.advance(&store, login, &request).is_err(), "{denied}");
        assert!(
            store.pairing(owner_a()).expect("lookup").is_none(),
            "{denied}"
        );
        assert!(
            store
                .pairing(owner_b())
                .expect("other mailbox lookup")
                .is_none(),
            "{denied}"
        );
    }
}

#[test]
fn cancel_consumes_a_pending_removal_and_a_new_page_cannot_replay_its_proof() {
    let directory = StoreDirectory::new();
    let store = directory.initialize();
    let credential = Credential::new([105, 106, 107, 108]);
    enroll(&store, owner_a, &credential);
    let before = store
        .pairing(owner_a())
        .expect("lookup")
        .expect("enrolled pairing");
    let generation = before.generation().to_owned();

    let (page, _) = start(&store, "remove");
    let invalid_cancel = request(page.view(), Method::DELETE, b"{}".to_vec());
    assert!(
        page.advance(&store, owner_a(), &invalid_cancel).is_err(),
        "cancel requires an empty body"
    );

    let (page, options) = start(&store, "remove");
    let mut replay = request(
        page.view(),
        Method::POST,
        wire(
            &json!({ "currentCredential": credential.assertion(&options["prove"]["currentCredential"]) }),
        ),
    );
    let cancel = request(page.view(), Method::DELETE, Vec::new());
    finished(
        page.advance(&store, owner_a(), &cancel)
            .expect("cancel pending removal"),
    );

    let reopened = directory.open();
    let (page, _) = start(&reopened, "remove");
    assert!(
        page.advance(&reopened, owner_a(), &replay).is_err(),
        "cancelled view cannot affect a fresh page"
    );
    let (page, options_after_cancel) = start(&reopened, "remove");
    assert_ne!(
        options_after_cancel["prove"]["currentCredential"]["challenge"],
        options["prove"]["currentCredential"]["challenge"]
    );
    replay.headers_mut().insert(
        PASSKEY_VIEW_HEADER,
        HeaderValue::from_str(page.view()).expect("header-safe view"),
    );
    assert!(
        page.advance(&reopened, owner_a(), &replay).is_err(),
        "cancelled proof cannot be reused with a fresh view"
    );
    let retained = reopened
        .pairing(owner_a())
        .expect("lookup")
        .expect("retained pairing");
    assert_eq!(retained.generation(), generation);
    assert_eq!(retained.public_key(), credential.public_key());
}
