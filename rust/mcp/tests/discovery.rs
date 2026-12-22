// SPDX-License-Identifier: AGPL-3.0-only

use std::cell::Cell;

use ponsonby_mcp::{
    RequestBody,
    discovery::{DiscoveryAccess, DiscoveryReply, handle_discovery},
    inbox_grants::InboxGrants,
};
use serde_json::{Value, json};

struct ReleaseAccess<'a> {
    current_grants: Option<&'a InboxGrants>,
    decisions: Cell<usize>,
    inside_release: Cell<bool>,
}

impl<'a> ReleaseAccess<'a> {
    fn new(current_grants: Option<&'a InboxGrants>) -> Self {
        Self {
            current_grants,
            decisions: Cell::new(0),
            inside_release: Cell::new(false),
        }
    }
}

impl DiscoveryAccess for ReleaseAccess<'_> {
    fn release_tools(&self, enqueue: impl FnOnce(Option<&InboxGrants>)) {
        self.decisions.set(self.decisions.get() + 1);
        self.inside_release.set(true);
        enqueue(self.current_grants);
        self.inside_release.set(false);
    }
}

fn request_body(bytes: &[u8]) -> RequestBody {
    bytes.chunks(1).fold(RequestBody::default(), |body, chunk| {
        body.append(chunk)
            .unwrap_or_else(|_| panic!("fictional discovery request exceeds the body limit"))
    })
}

fn body_grant(allowed: bool) -> InboxGrants {
    InboxGrants::decode(allowed, None, None, None)
        .unwrap_or_else(|_| panic!("valid body grant rejected"))
}

fn assert_json_reply(reply: DiscoveryReply, expected: &Value, name: &str) {
    let DiscoveryReply::Json(bytes) = reply else {
        panic!("{name}: expected JSON reply");
    };
    let mut actual: Value = serde_json::from_slice(&bytes).expect("reply must be valid JSON");
    if expected["id"].is_number() {
        // JSON clients observe integral decimal and exponent spellings as numbers.
        assert_eq!(actual["id"].as_f64(), expected["id"].as_f64(), "{name}");
        actual["id"] = expected["id"].clone();
    }
    assert_eq!(&actual, expected, "{name}");
}

#[test]
fn matches_frozen_reference_discovery() {
    let scenarios: Vec<Value> =
        serde_json::from_str(include_str!("fixtures/discovery_requests.json"))
            .expect("valid reference discovery fixtures");
    for scenario in scenarios {
        let name = scenario["name"].as_str().expect("fixture name");
        let request = scenario["request"].as_str().expect("fixture request");
        let protocol = scenario["protocol"].as_str();
        let grants = body_grant(scenario["bodyGrant"].as_bool().expect("fixture grant"));
        let access = ReleaseAccess::new(Some(&grants));
        let is_list = scenario["reply"]["result"]["tools"].is_array();
        let did_send = Cell::new(false);
        let result = handle_discovery(
            request_body(request.as_bytes()),
            protocol,
            &access,
            |reply| {
                did_send.set(true);
                assert_eq!(access.inside_release.get(), is_list, "{name}");
                match scenario["status"].as_u64() {
                    Some(200) => assert_json_reply(reply, &scenario["reply"], name),
                    Some(202) => assert!(matches!(reply, DiscoveryReply::Accepted), "{name}"),
                    _ => panic!("{name}: unsupported fixture status"),
                }
            },
        );
        assert!(result.is_ok(), "{name}");
        assert!(did_send.get(), "{name}");
        assert_eq!(
            access.decisions.get(),
            if is_list { 1 } else { 0 },
            "{name}"
        );
    }
}

fn list_at_release(grants: Option<&InboxGrants>) -> DiscoveryReply {
    let access = ReleaseAccess::new(grants);
    let request = br#"{"jsonrpc":"2.0","id":"discovery","method":"tools/list"}"#;
    let response = Cell::new(None);
    let result = handle_discovery(request_body(request), None, &access, |reply| {
        assert!(access.inside_release.get());
        response.set(Some(reply));
    });
    assert!(result.is_ok());
    assert_eq!(access.decisions.get(), 1);
    response.into_inner().expect("tools/list reply")
}

#[test]
fn uses_current_permissions_at_release_and_withholds_unsupported_tools() {
    let other_grants = InboxGrants::decode(false, Some(3), Some(1), Some(true))
        .unwrap_or_else(|_| panic!("valid non-body grants rejected"));
    let body_and_other_grants = InboxGrants::decode(true, Some(3), Some(1), Some(true))
        .unwrap_or_else(|_| panic!("valid combined grants rejected"));

    let DiscoveryReply::Json(bytes) = list_at_release(Some(&body_and_other_grants)) else {
        panic!("expected authorized JSON reply");
    };
    let actual: Value = serde_json::from_slice(&bytes).expect("valid discovery reply");
    let tools = actual["result"]["tools"]
        .as_array()
        .expect("tool inventory");
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0]["name"], "get_message");

    assert_json_reply(
        list_at_release(Some(&other_grants)),
        &json!({"jsonrpc":"2.0","id":"discovery","result":{"tools":[]}}),
        "body grant withdrawn",
    );
    assert!(matches!(
        list_at_release(None),
        DiscoveryReply::Unauthorized
    ));
}

#[test]
fn rejects_requests_outside_the_supported_subset_without_releasing_a_reply() {
    let valid_list = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    let cases: &[(&str, &[u8], Option<&str>)] = &[
        ("unsupported protocol header", valid_list, Some("2099-01-01")),
        (
            "notification with unsupported header",
            br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            Some("2099-01-01"),
        ),
        ("invalid UTF-8", b"{\"jsonrpc\":\"2.0\",\"id\":\"\xff\",\"method\":\"tools/list\"}", None),
        ("incomplete JSON", b"{", None),
        ("nonobject", b"null", None),
        ("batch", br#"[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]"#, None),
        ("wrong JSON-RPC version", br#"{"jsonrpc":"1.0","id":1,"method":"tools/list"}"#, None),
        ("missing method", br#"{"jsonrpc":"2.0","id":1}"#, None),
        ("unknown method", br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#, None),
        ("missing request ID", br#"{"jsonrpc":"2.0","method":"tools/list"}"#, None),
        ("null request ID", br#"{"jsonrpc":"2.0","id":null,"method":"tools/list"}"#, None),
        ("boolean ID", br#"{"jsonrpc":"2.0","id":false,"method":"tools/list"}"#, None),
        ("object ID", br#"{"jsonrpc":"2.0","id":{},"method":"tools/list"}"#, None),
        ("fractional ID", br#"{"jsonrpc":"2.0","id":1.5,"method":"tools/list"}"#, None),
        ("above safe integer range", br#"{"jsonrpc":"2.0","id":9007199254740992,"method":"tools/list"}"#, None),
        ("below safe integer range", br#"{"jsonrpc":"2.0","id":-9007199254740992,"method":"tools/list"}"#, None),
        ("ID on notification", br#"{"jsonrpc":"2.0","id":1,"method":"notifications/initialized"}"#, None),
        ("array params", br#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":[]}"#, None),
        ("null params", br#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":null}"#, None),
        ("pagination cursor", br#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"fictional-page"}}"#, None),
        ("missing initialize params", br#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#, None),
        ("missing protocol version", br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{},"clientInfo":{"name":"Fictional","version":"1"}}}"#, None),
        ("nonstring protocol version", br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1,"capabilities":{},"clientInfo":{"name":"Fictional","version":"1"}}}"#, None),
        ("nonobject capabilities", br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":[],"clientInfo":{"name":"Fictional","version":"1"}}}"#, None),
        ("missing client name", br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"version":"1"}}}"#, None),
        ("nonstring client version", br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"Fictional","version":1}}}"#, None),
    ];
    let grants = body_grant(true);
    for (name, request, protocol) in cases {
        assert_rejected(request, *protocol, &grants, name);
    }
}

#[test]
fn rejects_invalid_envelopes_metadata_and_initialize_parameters() {
    let scenarios: Vec<Value> =
        serde_json::from_str(include_str!("fixtures/discovery_invalid_requests.json"))
            .expect("valid reference discovery rejection fixtures");
    let grants = body_grant(true);
    for scenario in scenarios {
        let name = scenario["name"].as_str().expect("fixture name");
        let request = scenario["request"].as_str().expect("fixture request");
        assert_rejected(request.as_bytes(), None, &grants, name);
    }
}

fn assert_rejected(request: &[u8], protocol: Option<&str>, grants: &InboxGrants, name: &str) {
    let access = ReleaseAccess::new(Some(grants));
    let result = handle_discovery(request_body(request), protocol, &access, |_| {
        panic!("{name}: rejected input sent a reply");
    });
    assert!(result.is_err(), "{name}");
    assert_eq!(access.decisions.get(), 0, "{name}");
}
