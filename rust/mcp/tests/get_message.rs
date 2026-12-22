// SPDX-License-Identifier: AGPL-3.0-only

use std::cell::{Cell, RefCell};
use std::num::NonZeroU32;
use std::rc::Rc;

use ponsonby_mcp::RequestBody;
use ponsonby_mcp::get_message::{BodyGrant, InboxAccess, InvalidRequest, handle_get_message};
use ponsonby_mcp::inbox_grants::InboxGrants;
use ponsonby_mcp::mail_read::{InboxSection, MessageKey, SectionResponse, Selection};
use ponsonby_mcp::plain_text::{Charset, PlainText, TransferEncoding};
use serde_json::{Value, json};

const REFERENCE: &str = "synthetic-reference";
const BODY: &str = "\u{feff}synthetic-body\r\n<example>🛰\t\"literal\"</example>";

#[derive(Clone, Copy)]
struct GrantFixture {
    mailbox: &'static str,
    revision: &'static str,
    folder: Option<&'static str>,
    key: MessageKey,
    body: bool,
}

impl GrantFixture {
    fn body_grant(self) -> BodyGrant {
        let (listing, read_state) = if self.body {
            (None, None)
        } else {
            (Some(1), Some(true))
        };
        let permissions = InboxGrants::decode(self.body, listing, None, read_state)
            .unwrap_or_else(|_| panic!("valid fixture permissions"));
        BodyGrant {
            mailbox_id: self.mailbox.to_owned(),
            revision: self.revision.to_owned(),
            folder_binding: self.folder.map(str::to_owned),
            key: self.key,
            permissions,
        }
    }
}

fn authorized_grant() -> GrantFixture {
    GrantFixture {
        mailbox: "synthetic-mailbox",
        revision: "revision-a",
        folder: Some("folder-a"),
        key: MessageKey {
            uid_validity: NonZeroU32::new(41).expect("nonzero UIDVALIDITY"),
            uid: NonZeroU32::new(19).expect("nonzero UID"),
        },
        body: true,
    }
}

type PeekRequests = Rc<RefCell<Vec<(NonZeroU32, usize)>>>;

struct SectionFixture {
    key: MessageKey,
    bytes: Option<Vec<u8>>,
    requests: PeekRequests,
}

impl InboxSection for SectionFixture {
    fn selection(&self) -> Option<Selection> {
        Some(Selection {
            uid_validity: self.key.uid_validity,
            read_only: true,
        })
    }

    fn peek(&mut self, uid: NonZeroU32, max_bytes: usize) -> Option<SectionResponse> {
        self.requests.borrow_mut().push((uid, max_bytes));
        self.bytes.take().map(|bytes| SectionResponse {
            key: self.key,
            bytes,
        })
    }
}

struct AccessFixture<'a> {
    expected_reference: &'a str,
    initial_grant: Option<GrantFixture>,
    current_grant_at_release: Option<GrantFixture>,
    plain_text: Option<PlainText>,
    bytes: Option<Vec<u8>>,
    opens: Cell<usize>,
    resolutions: Cell<usize>,
    releases: Cell<usize>,
    in_release: Cell<bool>,
    requests: PeekRequests,
}

impl AccessFixture<'_> {
    fn authorized() -> Self {
        let grant = authorized_grant();
        Self {
            expected_reference: REFERENCE,
            initial_grant: Some(grant),
            current_grant_at_release: Some(grant),
            plain_text: Some(PlainText {
                charset: Charset::Utf8,
                encoding: TransferEncoding::EightBit,
            }),
            bytes: Some(BODY.as_bytes().to_vec()),
            opens: Cell::default(),
            resolutions: Cell::default(),
            releases: Cell::default(),
            in_release: Cell::default(),
            requests: Rc::default(),
        }
    }

    fn assert_untouched(&self) {
        assert_eq!(self.resolutions.get(), 0);
        assert_eq!(self.opens.get(), 0);
        assert!(self.requests.borrow().is_empty());
        assert_eq!(self.releases.get(), 0);
    }
}

impl InboxAccess for AccessFixture<'_> {
    type Section = SectionFixture;

    fn resolve_body(&self, reference: &str) -> Option<BodyGrant> {
        assert_eq!(reference, self.expected_reference);
        self.resolutions.set(self.resolutions.get() + 1);
        self.initial_grant.map(GrantFixture::body_grant)
    }

    fn open_plain_text(&self, grant: &BodyGrant) -> Option<(Self::Section, PlainText)> {
        assert!(!self.in_release.get(), "keep provider I/O outside release");
        self.opens.set(self.opens.get() + 1);
        self.plain_text.map(|plain_text| {
            (
                SectionFixture {
                    key: grant.key,
                    bytes: self.bytes.clone(),
                    requests: Rc::clone(&self.requests),
                },
                plain_text,
            )
        })
    }

    fn release(&self, reference: &str, enqueue: impl FnOnce(Option<BodyGrant>)) {
        assert_eq!(reference, self.expected_reference);
        self.releases.set(self.releases.get() + 1);
        assert!(!self.in_release.replace(true));
        enqueue(self.current_grant_at_release.map(GrantFixture::body_grant));
        self.in_release.set(false);
    }
}

#[derive(Debug)]
struct Reply {
    raw: String,
    inside_release: bool,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_str(&self.raw).expect("JSON reply")
    }
}

fn invoke(
    access: &AccessFixture<'_>,
    protocol: Option<&str>,
    request: &[u8],
) -> (Result<(), InvalidRequest>, Vec<Reply>) {
    let body = RequestBody::default()
        .append(request)
        .unwrap_or_else(|_| panic!("fixture fits request cap"));
    let mut replies = Vec::new();
    let outcome = handle_get_message(body, protocol, access, |bytes| {
        replies.push(Reply {
            raw: String::from_utf8(bytes).expect("UTF-8 response"),
            inside_release: access.in_release.get(),
        });
    });
    (outcome, replies)
}

fn one_reply(access: &AccessFixture<'_>, protocol: Option<&str>, request: &[u8]) -> Reply {
    let (outcome, replies) = invoke(access, protocol, request);
    outcome.expect("supported tool call");
    let [reply] = replies.try_into().expect("exactly one reply");
    reply
}

fn call(id: Value, arguments: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": { "name": "get_message", "arguments": arguments }
    })
}

fn valid_call() -> String {
    call(json!("request-1"), json!({ "reference": REFERENCE })).to_string()
}

fn success(id: Value, text: &str) -> Value {
    json!({
        "jsonrpc": "2.0", "id": id,
        "result": { "content": [{ "type": "text", "text": text }] }
    })
}

fn assert_unavailable(reply: &Reply) {
    assert_eq!(
        reply.json(),
        json!({
            "jsonrpc": "2.0", "id": "request-1",
            "result": {
                "isError": true,
                "content": [{ "type": "text", "text": "Message unavailable." }]
            }
        })
    );
    for private_fixture in [REFERENCE, "synthetic-body", "synthetic-mailbox"] {
        assert!(!reply.raw.contains(private_fixture));
    }
}

#[test]
fn supported_revisions_release_one_exact_text_reply_within_the_guard() {
    let mut request = call(json!("rpc-🛰"), json!({ "reference": REFERENCE }));
    request["trace"] = json!({ "source": "client" });
    request["params"]["_meta"] = json!({ "anything": ["opaque"] });
    let request = format!("{request}\r\n\t ");

    for protocol in [
        None,
        Some("2025-03-26"),
        Some("2025-06-18"),
        Some("2025-11-25"),
    ] {
        let access = AccessFixture::authorized();
        let reply = one_reply(&access, protocol, request.as_bytes());
        assert_eq!(reply.json(), success(json!("rpc-🛰"), BODY));
        assert!(reply.inside_release);
        assert_eq!(access.releases.get(), 1);
        let key = authorized_grant().key;
        assert_eq!(access.requests.borrow().as_slice(), &[(key.uid, 65_537)]);
    }
}

#[test]
fn accepts_safe_integral_numeric_ids_with_their_semantic_value() {
    for (spelling, expected) in [
        ("9007199254740991", 9_007_199_254_740_991.0),
        ("-9007199254740991", -9_007_199_254_740_991.0),
        ("9007199254740991.0", 9_007_199_254_740_991.0),
        ("-9007199254740991.0", -9_007_199_254_740_991.0),
        ("9.007199254740991e15", 9_007_199_254_740_991.0),
        ("-9.007199254740991e15", -9_007_199_254_740_991.0),
        ("90071992547409910e-1", 9_007_199_254_740_991.0),
        ("-90071992547409910e-1", -9_007_199_254_740_991.0),
        ("0", 0.0),
        ("1.0", 1.0),
        ("1e0", 1.0),
    ] {
        let request = valid_call().replace("\"request-1\"", spelling);
        let reply = one_reply(&AccessFixture::authorized(), None, request.as_bytes());
        let mut response = reply.json();
        assert_eq!(response["id"].as_f64(), Some(expected), "{spelling}");
        response["id"] = Value::Null;
        assert_eq!(response, success(Value::Null, BODY));
    }
}

fn assert_outside_route(protocol: Option<&str>, request: &[u8]) {
    let access = AccessFixture::authorized();
    let (outcome, replies) = invoke(&access, protocol, request);
    let error = outcome.expect_err("request outside dedicated route");
    for diagnostic in [error.to_string(), format!("{error:?}")] {
        assert!(!diagnostic.contains(REFERENCE));
    }
    assert!(replies.is_empty());
    access.assert_untouched();
}

#[test]
fn refuses_malformed_unsupported_and_notification_envelopes_before_access() {
    let valid = valid_call();
    for protocol in ["", "2025-11-26", " 2025-11-25", "2025-11-25,2025-06-18"] {
        assert_outside_route(Some(protocol), valid.as_bytes());
    }

    for spelling in [
        "null",
        "false",
        "[]",
        "{}",
        "1.5",
        "1e-1",
        "9007199254740992",
        "-9007199254740992",
        "9007199254740992.0",
        "-9007199254740992.0",
        "9.007199254740992e15",
        "-9.007199254740992e15",
        "90071992547409920e-1",
        "-90071992547409920e-1",
        "1e400",
    ] {
        let request = valid.replace("\"request-1\"", spelling);
        assert_outside_route(None, request.as_bytes());
    }

    for (field, value) in [
        ("jsonrpc", json!("1.0")),
        ("jsonrpc", json!(2.0)),
        ("method", json!("tools/list")),
        ("params", json!([])),
        (
            "params",
            json!({"name": "list_messages", "arguments": {"reference": REFERENCE}}),
        ),
        ("params", json!({"arguments": {"reference": REFERENCE}})),
    ] {
        let mut request = call(json!("request-1"), json!({ "reference": REFERENCE }));
        request[field] = value;
        assert_outside_route(None, request.to_string().as_bytes());
    }

    let mut notification = call(json!("request-1"), json!({ "reference": REFERENCE }));
    notification
        .as_object_mut()
        .expect("fixture object")
        .remove("id")
        .expect("original request ID");
    assert_outside_route(None, notification.to_string().as_bytes());
    assert_outside_route(None, format!("[{valid}]").as_bytes());
    assert_outside_route(None, format!("{valid}{{}}").as_bytes());
    assert_outside_route(None, &valid.as_bytes()[..valid.len() - 1]);

    let mut invalid_utf8 = valid.into_bytes();
    let index = invalid_utf8
        .windows(REFERENCE.len())
        .position(|window| window == REFERENCE.as_bytes())
        .expect("reference in request");
    invalid_utf8[index] = 0xff;
    assert_outside_route(None, &invalid_utf8);
}

#[test]
fn ignores_protocol_metadata_only_within_the_json_depth_limit() {
    let request = valid_call();
    let nested = format!("{}0{}", "[".repeat(140), "]".repeat(140));
    let deep_request = format!(
        "{},\"_meta\":{nested}}}",
        request.strip_suffix('}').expect("fixture object")
    );
    assert_outside_route(None, deep_request.as_bytes());
}

fn assert_invalid_arguments(request: &Value) {
    let access = AccessFixture::authorized();
    let reply = one_reply(&access, None, request.to_string().as_bytes());
    assert_eq!(
        reply.json(),
        json!({
            "jsonrpc": "2.0", "id": "request-1",
            "error": { "code": -32602, "message": "Invalid mail arguments." }
        })
    );
    assert!(!reply.raw.contains(REFERENCE));
    access.assert_untouched();
}

#[test]
fn invalid_arguments_receive_a_fixed_rpc_error_without_provider_access() {
    for arguments in [
        Value::Null,
        json!([]),
        json!({}),
        json!({ "reference": "" }),
        json!({ "reference": 7 }),
        json!({ "reference": ["synthetic-reference"] }),
        json!({ "reference": REFERENCE, "uid": 19 }),
        json!({ "reference": REFERENCE, "_meta": {} }),
        json!({ "reference": format!("{}a", "🚲".repeat(128)) }),
        json!({ "reference": "a".repeat(257) }),
    ] {
        assert_invalid_arguments(&call(json!("request-1"), arguments));
    }

    let mut missing = call(json!("request-1"), json!({ "reference": REFERENCE }));
    missing["params"]
        .as_object_mut()
        .expect("params object")
        .remove("arguments")
        .expect("original arguments");
    assert_invalid_arguments(&missing);
}

#[test]
fn passes_reference_verbatim_and_counts_utf16_code_units() {
    for reference in [
        "é".repeat(256),
        "🚲".repeat(128),
        format!("{}ab", "🚲".repeat(127)),
        " \tre\u{301}f\\\n🚲\0 ".to_owned(),
        " \t".to_owned(),
    ] {
        let access = AccessFixture {
            expected_reference: &reference,
            ..AccessFixture::authorized()
        };
        let request = call(
            json!("request-1"),
            json!({ "reference": reference.as_str() }),
        );
        let reply = one_reply(&access, None, request.to_string().as_bytes());
        assert_eq!(reply.json(), success(json!("request-1"), BODY));
        assert!(reply.inside_release);
    }
}

#[test]
fn missing_or_invalid_initial_body_rights_never_open_the_section() {
    let grant = authorized_grant();
    let mut request = call(json!("request-1"), json!({ "reference": REFERENCE }));
    request["params"]["permissions"] = json!({ "body": true });
    request["mailbox"] = json!("synthetic-mailbox");
    let request = request.to_string();
    for initial_grant in [
        None,
        Some(GrantFixture {
            body: false,
            ..grant
        }),
        Some(GrantFixture {
            mailbox: "",
            ..grant
        }),
        Some(GrantFixture {
            revision: "",
            ..grant
        }),
        Some(GrantFixture {
            folder: Some(""),
            ..grant
        }),
    ] {
        let access = AccessFixture {
            initial_grant,
            ..AccessFixture::authorized()
        };
        assert_unavailable(&one_reply(&access, None, request.as_bytes()));
        assert!(access.resolutions.get() > 0);
        assert_eq!(access.opens.get(), 0);
        assert!(access.requests.borrow().is_empty());
    }
}

#[test]
fn legacy_folder_binding_and_empty_decoded_body_can_succeed() {
    let legacy = GrantFixture {
        folder: None,
        ..authorized_grant()
    };
    let access = AccessFixture {
        initial_grant: Some(legacy),
        current_grant_at_release: Some(legacy),
        plain_text: Some(PlainText {
            charset: Charset::UsAscii,
            encoding: TransferEncoding::Base64,
        }),
        bytes: Some(b" \t\r\n".to_vec()),
        ..AccessFixture::authorized()
    };
    let reply = one_reply(&access, None, valid_call().as_bytes());
    assert_eq!(reply.json(), success(json!("request-1"), ""));
    assert!(reply.inside_release);
}

#[test]
fn provider_and_decode_failures_are_indistinguishable_and_never_retry() {
    let missing_section = AccessFixture {
        plain_text: None,
        ..AccessFixture::authorized()
    };
    let missing_fetch = AccessFixture {
        bytes: None,
        ..AccessFixture::authorized()
    };
    let invalid_body = AccessFixture {
        bytes: Some(b"synthetic-body\xff".to_vec()),
        ..AccessFixture::authorized()
    };

    let request = valid_call();
    for (access, expected_peeks) in [(missing_section, 0), (missing_fetch, 1), (invalid_body, 1)] {
        let reply = one_reply(&access, None, request.as_bytes());
        assert_unavailable(&reply);
        assert_eq!(access.opens.get(), 1);
        assert_eq!(access.requests.borrow().len(), expected_peeks);
    }
}

#[test]
fn release_requires_current_body_right_and_all_original_binding_fields() {
    let grant = authorized_grant();
    let other_uid = MessageKey {
        uid: NonZeroU32::new(20).expect("nonzero UID"),
        ..grant.key
    };
    let other_validity = MessageKey {
        uid_validity: NonZeroU32::new(42).expect("nonzero UIDVALIDITY"),
        ..grant.key
    };

    let request = valid_call();
    for current_grant_at_release in [
        None,
        Some(GrantFixture {
            body: false,
            ..grant
        }),
        Some(GrantFixture {
            mailbox: "mailbox-b",
            ..grant
        }),
        Some(GrantFixture {
            revision: "revision-b",
            ..grant
        }),
        Some(GrantFixture {
            folder: Some("folder-b"),
            ..grant
        }),
        Some(GrantFixture {
            folder: None,
            ..grant
        }),
        Some(GrantFixture {
            key: other_uid,
            ..grant
        }),
        Some(GrantFixture {
            key: other_validity,
            ..grant
        }),
    ] {
        let access = AccessFixture {
            current_grant_at_release,
            ..AccessFixture::authorized()
        };
        assert_unavailable(&one_reply(&access, None, request.as_bytes()));
        assert_eq!(access.releases.get(), 1);
        assert_eq!(access.requests.borrow().len(), 1);
    }
}

#[test]
fn release_cannot_replace_an_absent_legacy_folder_binding() {
    let access = AccessFixture {
        initial_grant: Some(GrantFixture {
            folder: None,
            ..authorized_grant()
        }),
        ..AccessFixture::authorized()
    };
    assert_unavailable(&one_reply(&access, None, valid_call().as_bytes()));
    assert_eq!(access.releases.get(), 1);
    assert_eq!(access.requests.borrow().len(), 1);
}
