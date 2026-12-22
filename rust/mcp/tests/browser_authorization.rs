// SPDX-License-Identifier: AGPL-3.0-only

#![cfg(unix)]

use ponsonby_mcp::authorization::{
    AuthorizationError, AuthorizationRequest, BrowserClient, Issuer,
};
use serde_json::json;

const ISSUER_URL: &str = "https://sign-in.example.invalid";
const RESOURCE: &str = "https://mcp.example.invalid/enrolled";
const CLIENT_ID: &str = "synthetic-client";
const CALLBACK: &str = "https://chatgpt.com/connector_platform_oauth_redirect";
const CALLBACK_WITH_QUERY: &str =
    "https://client.example.invalid/callback?tenant=one%2Btwo&mode=old";
const INTERACTIVE: &str = "ponsonby.inbox.interactive";
const OFFLINE: &str = "offline_access";
const CHALLENGE: &str = "__________________________________________8";
const MAILCOW_ORIGIN: &str = "https://mail.example.invalid:8443";
const MAILCOW_CLIENT_ID: &str = "mailcow-client + fixture";
const MAILCOW_STATE: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
// RFC 7636 Appendix B provides the verifier and SHA-256 challenge independently.
const MAILCOW_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const MAILCOW_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

const ISSUER: Issuer<'static> = Issuer {
    issuer: ISSUER_URL,
    subject: "synthetic subject",
    resource: RESOURCE,
    client_id: CLIENT_ID,
    public_key_pem: b"synthetic key placeholder for an already verified enrollment",
};

const STABLE_CLIENT: BrowserClient<'static> = BrowserClient {
    issuer: &ISSUER,
    redirect_uri: CALLBACK,
};

fn target(redirect_uri: &str) -> String {
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("response_type", "code"),
            ("client_id", CLIENT_ID),
            ("redirect_uri", redirect_uri),
            ("resource", RESOURCE),
            ("scope", INTERACTIVE),
            ("code_challenge", CHALLENGE),
            ("code_challenge_method", "S256"),
        ])
        .finish();
    format!("/authorize?{query}")
}

fn admitted<'a>(client: &BrowserClient<'a>, target: &str) -> AuthorizationRequest<'a> {
    client
        .authorize(target)
        .unwrap_or_else(|_| panic!("the enrolled request should be admitted"))
}

fn assert_local(client: &BrowserClient<'_>, target: &str, case: &str) {
    assert!(
        matches!(client.authorize(target), Err(AuthorizationError::Local)),
        "{case} should fail locally"
    );
}

fn error_location(client: &BrowserClient<'_>, target: &str, case: &str) -> String {
    let Err(AuthorizationError::Redirect(location)) = client.authorize(target) else {
        panic!("{case} should redirect with an OAuth error");
    };
    location
}

fn assert_form(query: &str, expected: &[(&str, &str)]) {
    assert!(
        !query
            .bytes()
            .any(|byte| byte == b'#' || byte.is_ascii_whitespace()),
        "the error form must encode whitespace and fragment delimiters"
    );
    let pairs: Vec<_> = form_urlencoded::parse(query.as_bytes()).collect();
    assert_eq!(pairs.len(), expected.len());
    for ((name, value), &(expected_name, expected_value)) in pairs.iter().zip(expected) {
        assert_eq!(name.as_ref(), expected_name);
        assert!(
            value.as_ref() == expected_value,
            "unexpected {expected_name}"
        );
    }
}

#[test]
fn discovery_advertises_only_the_enrolled_issuer_profile() {
    let mut expected = json!({
        "issuer": ISSUER_URL,
        "authorization_endpoint": "https://sign-in.example.invalid/authorize",
        "token_endpoint": "https://sign-in.example.invalid/token",
        "revocation_endpoint": "https://sign-in.example.invalid/revoke",
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "scopes_supported": [INTERACTIVE, OFFLINE],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic"],
        "revocation_endpoint_auth_methods_supported": ["client_secret_basic"],
    });
    for redirect_uri in [
        CALLBACK_WITH_QUERY,
        "https://chatgpt.com/connector_platform_oauth_redirect?tenant=existing",
    ] {
        let client = BrowserClient {
            issuer: &ISSUER,
            redirect_uri,
        };
        assert_eq!(client.metadata(), expected);
    }
    expected["authorization_response_iss_parameter_supported"] = json!(true);
    assert_eq!(STABLE_CLIENT.metadata(), expected);
}

#[test]
fn accepts_form_encoding_and_normalizes_scope_order() {
    let target = target(CALLBACK).replace("synthetic-client", "%73ynthetic-client");
    let default = admitted(&STABLE_CLIENT, &target);
    assert_eq!(default.client_id(), CLIENT_ID);
    assert_eq!(default.redirect_uri(), CALLBACK);
    assert_eq!(default.resource(), RESOURCE);
    assert_eq!(default.scope(), INTERACTIVE);
    assert_eq!(default.code_challenge(), CHALLENGE);
    assert!(default.client_state().is_none());

    for scope in [
        "offline_access+ponsonby.inbox.interactive",
        "ponsonby.inbox.interactive%20offline_access",
    ] {
        let target = format!(
            "{}&response_mode=query&ui_locales=fr&state=one+two%2B%26%3D%23%25",
            target.replace(INTERACTIVE, scope)
        );
        let request = admitted(&STABLE_CLIENT, &target);
        assert_eq!(request.scope(), "ponsonby.inbox.interactive offline_access");
        assert!(request.client_state() == Some("one two+&=#%"));
    }
}

#[test]
fn refuses_bad_targets_and_ambiguous_form_fields_locally() {
    let valid = target(CALLBACK);
    for (case, target) in [
        ("absent query", "/authorize".to_owned()),
        (
            "different path",
            valid.replacen("/authorize", "/authorize/", 1),
        ),
        ("absolute URL", format!("{ISSUER_URL}{valid}")),
        ("fragment", format!("{valid}#fragment")),
        ("nonhex escape", format!("{valid}&ui_locales=%GG")),
        ("truncated escape", format!("{valid}&ui_locales=%C")),
        ("ill-formed UTF-8 value", format!("{valid}&ui_locales=%FF")),
        ("ill-formed UTF-8 key", format!("{valid}&%FF=extension")),
        (
            "decoded duplicate",
            format!("{valid}&client%5fid={CLIENT_ID}"),
        ),
        ("extension duplicate", format!("{valid}&x=one&%78=two")),
    ] {
        assert_local(&STABLE_CLIENT, &target, case);
    }
}

#[test]
fn checks_exact_client_and_callback_before_redirecting_an_error() {
    for (case, target) in [
        (
            "missing client",
            target(CALLBACK).replace("&client_id=synthetic-client", ""),
        ),
        (
            "different client case",
            target(CALLBACK).replace(CLIENT_ID, "Synthetic-client"),
        ),
        (
            "different callback host case",
            target("https://CHATGPT.COM/connector_platform_oauth_redirect"),
        ),
        (
            "added default port",
            target("https://chatgpt.com:443/connector_platform_oauth_redirect"),
        ),
        (
            "added callback query",
            target("https://chatgpt.com/connector_platform_oauth_redirect?x=1"),
        ),
        (
            "unregistered callback",
            target("https://other.example.invalid/callback"),
        ),
    ] {
        let target = target.replace("response_type=code", "response_type=token");
        assert_local(&STABLE_CLIENT, &target, case);
    }
}

#[test]
fn checks_exact_target_length_field_count_and_state_boundaries() {
    let valid = target(CALLBACK);
    let extension = format!("{valid}&ui_locales=");
    let limit = format!("{extension}{}", "x".repeat(16_384 - extension.len()));
    assert_eq!(limit.len(), 16_384);
    admitted(&STABLE_CLIENT, &limit);
    assert_local(&STABLE_CLIENT, &format!("{limit}x"), "16,385 bytes");

    let mut limit = valid.clone();
    for index in 0..25 {
        use std::fmt::Write as _;
        write!(limit, "&extension{index}=x").expect("string formatting");
    }
    admitted(&STABLE_CLIENT, &limit);
    assert_local(&STABLE_CLIENT, &format!("{limit}&last=x"), "33 fields");

    for state in ["+", "%7E", &"x".repeat(512)] {
        admitted(&STABLE_CLIENT, &format!("{valid}&state={state}"));
    }
    for (case, state) in [
        ("empty state", ""),
        ("overlength state", &"x".repeat(513)),
        ("control byte in state", "%0D"),
        ("DEL in state", "%7F"),
        ("non-ASCII state", "%C3%A9"),
    ] {
        let invalid = valid.replace("response_type=code", "response_type=token");
        assert_local(&STABLE_CLIENT, &format!("{invalid}&state={state}"), case);
    }
}

#[test]
fn returns_only_the_safe_error_fields_in_order() {
    let invalid = target(CALLBACK)
        .replace("response_type=code", "response_type=token")
        .replace("enrolled", "different");
    let invalid = format!("{invalid}&state=one+two%2B%26error%3Dfake%23");
    let location = error_location(&STABLE_CLIENT, &invalid, "unsupported response type");
    let (destination, query) = location.split_once('?').expect("error query");
    assert_eq!(destination, CALLBACK);
    assert_form(
        query,
        &[
            ("error", "unsupported_response_type"),
            ("state", "one two+&error=fake#"),
            ("iss", ISSUER_URL),
        ],
    );

    let client = BrowserClient {
        issuer: &ISSUER,
        redirect_uri: CALLBACK_WITH_QUERY,
    };
    let invalid = target(CALLBACK_WITH_QUERY).replace("response_type=code", "response_type=token");
    let location = error_location(
        &client,
        &invalid,
        "error for registered callback with query",
    );
    let query = location
        .strip_prefix(CALLBACK_WITH_QUERY)
        .and_then(|rest| rest.strip_prefix('&'))
        .expect("the exact registered query must remain intact");
    assert_form(query, &[("error", "unsupported_response_type")]);
}

#[test]
fn target_and_scope_errors_precede_other_request_errors() {
    let all_wrong = format!(
        "{}&response_mode=fragment",
        target(CALLBACK).replace(INTERACTIVE, "mail.read")
    );
    let wrong_resource = all_wrong.replace("enrolled", "different");
    let missing_resource =
        all_wrong.replace("&resource=https%3A%2F%2Fmcp.example.invalid%2Fenrolled", "");
    let wrong_response_type = wrong_resource.replace("response_type=code", "response_type=token");
    for (request, error) in [
        (wrong_response_type.as_str(), "unsupported_response_type"),
        (wrong_resource.as_str(), "invalid_target"),
        (missing_resource.as_str(), "invalid_target"),
        (all_wrong.as_str(), "invalid_scope"),
    ] {
        let location = error_location(&STABLE_CLIENT, request, error);
        let query = location
            .strip_prefix(CALLBACK)
            .and_then(|rest| rest.strip_prefix('?'))
            .expect("stable callback error query");
        assert_form(query, &[("error", error), ("iss", ISSUER_URL)]);
    }
}

#[test]
fn rejects_scope_aliases_extra_permissions_and_repeated_scopes() {
    let valid = target(CALLBACK);
    let missing_scope = valid.replace("&scope=ponsonby.inbox.interactive", "");
    let invalid_scopes = [
        "offline_access",
        "Ponsonby.inbox.interactive",
        "ponsonby.inbox.interactive+mail.read",
        "ponsonby.inbox.interactive+offline_access+offline_access",
        "ponsonby.inbox.interactive+ponsonby.inbox.interactive",
        "ponsonby.inbox.interactive++offline_access",
        "ponsonby.inbox.interactive%09offline_access",
        "+ponsonby.inbox.interactive",
        "",
    ];
    for request in invalid_scopes
        .map(|scope| valid.replace(INTERACTIVE, scope))
        .iter()
        .chain(std::iter::once(&missing_scope))
    {
        let location = error_location(&STABLE_CLIENT, request, "unapproved scope");
        let (_, query) = location.split_once('?').expect("error query");
        assert_form(query, &[("error", "invalid_scope"), ("iss", ISSUER_URL)]);
    }
}

#[test]
fn refuses_unsupported_modes_credentials_and_noncanonical_pkce() {
    let valid = target(CALLBACK);
    let mut invalid = vec![
        valid.replace("code_challenge_method=S256", "code_challenge_method=plain"),
        valid.replace("&code_challenge_method=S256", ""),
        valid.replace(&format!("&code_challenge={CHALLENGE}"), ""),
        valid.replace(CHALLENGE, &format!("{CHALLENGE}%3D")),
        valid.replace(CHALLENGE, &CHALLENGE[..42]),
        valid.replace(CHALLENGE, &CHALLENGE.replace('_', "%2F")),
        valid.replace(CHALLENGE, &format!("{}9", &CHALLENGE[..42])),
    ];
    for field in [
        "response_mode=form_post",
        "request=",
        "request_uri=",
        "client_secret=",
        "client_assertion=",
        "access_token=",
    ] {
        invalid.push(format!("{valid}&{field}"));
    }
    for request in invalid {
        let location = error_location(&STABLE_CLIENT, &request, "invalid authorization request");
        let (_, query) = location.split_once('?').expect("error query");
        assert_form(query, &[("error", "invalid_request"), ("iss", ISSUER_URL)]);
    }
}

#[test]
fn mailcow_authorization_has_only_upstream_values_and_a_fresh_proof() {
    let target = target(CALLBACK_WITH_QUERY)
        .replace(INTERACTIVE, "offline_access+ponsonby.inbox.interactive");
    let target = format!("{target}&state=synthetic-downstream-state");
    let client = BrowserClient {
        issuer: &ISSUER,
        redirect_uri: CALLBACK_WITH_QUERY,
    };
    let request = admitted(&client, &target);
    let location = request
        .mailcow_url(
            MAILCOW_ORIGIN,
            MAILCOW_CLIENT_ID,
            MAILCOW_STATE,
            MAILCOW_VERIFIER,
        )
        .expect("canonical upstream credentials");
    let query = location
        .strip_prefix("https://mail.example.invalid:8443/oauth/authorize?")
        .expect("exact upstream authorize endpoint");
    assert!(
        !query
            .bytes()
            .any(|byte| byte == b'#' || byte.is_ascii_whitespace()),
        "the upstream form must encode whitespace and fragment delimiters"
    );
    let mut fields: Vec<_> = form_urlencoded::parse(query.as_bytes()).collect();
    fields.sort_unstable();
    let expected = [
        ("client_id", MAILCOW_CLIENT_ID),
        ("code_challenge", MAILCOW_CHALLENGE),
        ("code_challenge_method", "S256"),
        ("redirect_uri", "https://sign-in.example.invalid/callback"),
        ("response_type", "code"),
        ("scope", "profile"),
        ("state", MAILCOW_STATE),
    ];
    assert_eq!(fields.len(), expected.len());
    for ((name, value), (expected_name, expected_value)) in fields.iter().zip(expected) {
        assert_eq!(name.as_ref(), expected_name);
        assert!(
            value.as_ref() == expected_value,
            "unexpected upstream {expected_name}"
        );
    }
}

#[test]
fn rejects_invalid_upstream_state_and_verifier_independently() {
    let request = admitted(&STABLE_CLIENT, &target(CALLBACK));
    let noncanonical_tail = format!("{}9", &MAILCOW_STATE[..42]);
    let padded = format!("{MAILCOW_STATE}=");
    for invalid in ["", &MAILCOW_STATE[..42], &noncanonical_tail, &padded] {
        assert!(
            request
                .mailcow_url(MAILCOW_ORIGIN, MAILCOW_CLIENT_ID, invalid, MAILCOW_VERIFIER)
                .is_none(),
            "invalid upstream state must prevent an upstream URL"
        );
        assert!(
            request
                .mailcow_url(MAILCOW_ORIGIN, MAILCOW_CLIENT_ID, MAILCOW_STATE, invalid)
                .is_none(),
            "invalid upstream verifier must prevent an upstream URL"
        );
    }
}
