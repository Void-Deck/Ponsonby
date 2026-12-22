// SPDX-License-Identifier: AGPL-3.0-only

use std::cell::Cell;
use std::num::NonZeroU32;

use ponsonby_mcp::RequestBody;
use ponsonby_mcp::inbox_grants::{InboxGrants, ListField};
use ponsonby_mcp::inbox_listing::{InboxPage, InboxRow, ListingGrant, ListingSource, PageRequest};
use ponsonby_mcp::inbox_reference::InboxScope;
use ponsonby_mcp::list_messages::{ListAccess, handle_list_messages};
use ponsonby_mcp::mail_read::MessageKey;
use serde_json::{Value, json};

const KEY: [u8; 32] = [0x58; 32];
const ID: &str = "list-📨";
const SUBJECT: &str = "Fictional subject \"with quotes\"";
const SUBJECT_AND_READ: u64 = 1 | 4 | 16;

#[derive(Clone, Copy)]
struct Grant {
    owner: &'static str,
    connection: &'static str,
    mailbox: &'static str,
    revision: &'static str,
    listing: Option<u64>,
}

const GRANT: Grant = Grant {
    owner: "fictional-owner",
    connection: "fictional-connection",
    mailbox: "fictional-mailbox",
    revision: "fictional-original-revision",
    listing: Some(SUBJECT_AND_READ),
};

impl Grant {
    fn scope(self) -> InboxScope<'static> {
        InboxScope {
            owner_id: self.owner,
            connection_id: self.connection,
            mailbox_id: self.mailbox,
        }
    }

    fn listing(self) -> ListingGrant<'static> {
        ListingGrant {
            scope: self.scope(),
            revision: self.revision,
            permissions: InboxGrants::decode(true, self.listing, None, None)
                .expect("valid fixture grant"),
        }
    }
}

#[derive(PartialEq, Debug)]
struct ProviderRequest {
    limit: usize,
    fields: Vec<ListField>,
    before: Option<MessageKey>,
}

struct Access {
    initial: Option<Grant>,
    final_grant: Option<Grant>,
    page: Option<InboxPage>,
    observed: Cell<Option<ProviderRequest>>,
    inside_release: Cell<bool>,
}

impl Access {
    fn authorized() -> Self {
        Self {
            initial: Some(GRANT),
            final_grant: Some(GRANT),
            page: Some(InboxPage {
                uid_validity: 55,
                messages: vec![InboxRow {
                    uid: 19,
                    from: Some("withheld@example.invalid".to_owned()),
                    subject: Some(SUBJECT.to_owned()),
                    received_at: Some("2026-01-01T00:00:00.000Z".to_owned()),
                    read: Some(false),
                    preview: Some("Withheld fictional preview".to_owned()),
                }],
                has_more: true,
            }),
            observed: Cell::default(),
            inside_release: Cell::default(),
        }
    }
}

impl ListingSource for Access {
    fn current_grant(&self) -> Option<ListingGrant<'_>> {
        self.initial.map(Grant::listing)
    }

    fn read_page(&self, request: PageRequest<'_>) -> Option<InboxPage> {
        assert!(
            !self.inside_release.get(),
            "provider work cannot hold the release guard"
        );
        assert!(
            self.observed
                .replace(Some(ProviderRequest {
                    limit: request.limit,
                    fields: request.fields.to_vec(),
                    before: request.before,
                }))
                .is_none(),
            "provider work cannot be retried"
        );
        self.page.as_ref().map(|page| InboxPage {
            uid_validity: page.uid_validity,
            messages: page.messages.clone(),
            has_more: page.has_more,
        })
    }
}

impl ListAccess for Access {
    fn release_page(&self, enqueue: impl FnOnce(Option<ListingGrant<'_>>)) {
        assert!(!self.inside_release.replace(true));
        enqueue(self.final_grant.map(Grant::listing));
        self.inside_release.set(false);
    }
}

#[derive(Debug)]
struct Reply {
    json: Value,
    inside_release: bool,
}

fn request_body(request: &[u8]) -> RequestBody {
    RequestBody::default()
        .append(request)
        .expect("bounded request")
}

fn call(arguments: Value) -> Value {
    json!({
        "jsonrpc": "2.0", "id": ID, "method": "tools/call",
        "params": {"name": "list_messages", "arguments": arguments}
    })
}

fn reply(access: &Access, request: &str, protocol: Option<&str>) -> Reply {
    let mut reply = None;
    handle_list_messages(
        request_body(request.as_bytes()),
        protocol,
        access,
        &KEY,
        |bytes| {
            assert!(
                reply
                    .replace(Reply {
                        json: serde_json::from_slice(&bytes).expect("JSON reply"),
                        inside_release: access.inside_release.get(),
                    })
                    .is_none(),
                "exactly one reply"
            );
        },
    )
    .expect("valid tool envelope");
    reply.expect("one reply")
}

fn unavailable() -> Value {
    json!({
        "jsonrpc": "2.0", "id": ID,
        "result": {"isError": true, "content": [{"type": "text", "text": "Inbox unavailable."}]}
    })
}

fn assert_page(reply: &Reply) {
    assert!(
        reply.inside_release,
        "permission withdrawal must serialize with enqueue"
    );
    let text = reply.json["result"]["content"][0]["text"]
        .as_str()
        .expect("JSON page text");
    assert_eq!(
        reply.json,
        json!({
            "jsonrpc": "2.0", "id": ID, "result": {"content": [{"type": "text", "text": text}]}
        })
    );
    let page: Value = serde_json::from_str(text).expect("page");
    let reference = page["messages"][0]["reference"]
        .as_str()
        .expect("opaque reference");
    let cursor = page["nextCursor"].as_str().expect("opaque continuation");
    assert!(!reference.is_empty() && !cursor.is_empty() && cursor != reference);
    assert_eq!(
        page,
        json!({
            "messages": [{"reference": reference, "subject": SUBJECT, "read": false}],
            "nextCursor": cursor,
        })
    );
    let body = GRANT
        .scope()
        .resolve_body(&KEY, reference, GRANT.revision, GRANT.listing().permissions)
        .expect("reference accepted by the body tool");
    assert_eq!(body.key.uid_validity, NonZeroU32::new(55).unwrap());
    assert_eq!(body.key.uid, NonZeroU32::new(19).unwrap());
}

#[test]
fn only_granted_fields_are_requested_and_released_with_an_opaque_reference() {
    let omitted = json!({
        "jsonrpc": "2.0", "id": ID, "method": "tools/call", "params": {"name": "list_messages"}
    })
    .to_string();
    for (request, protocol, limit) in [
        (omitted, None, 10),
        (call(json!({})).to_string(), Some("2025-03-26"), 10),
        (
            call(json!({"folder": "INBOX", "limit": 1.0})).to_string(),
            Some("2025-06-18"),
            1,
        ),
        (
            call(json!({"limit": 25})).to_string(),
            Some("2025-11-25"),
            25,
        ),
    ] {
        let access = Access::authorized();
        assert_page(&reply(&access, &request, protocol));
        assert_eq!(
            access.observed.take(),
            Some(ProviderRequest {
                limit,
                fields: vec![ListField::Subject, ListField::Read],
                before: None,
            })
        );
    }
}

#[test]
fn an_authorized_empty_page_is_not_an_unavailable_error() {
    let access = Access {
        page: Some(InboxPage {
            uid_validity: 55,
            messages: vec![],
            has_more: false,
        }),
        ..Access::authorized()
    };
    let reply = reply(&access, &call(json!({})).to_string(), None);
    assert!(reply.inside_release);
    assert_eq!(
        reply.json,
        json!({
            "jsonrpc": "2.0", "id": ID,
            "result": {"content": [{"type": "text", "text": "{\"messages\":[]}"}]}
        })
    );
}

#[test]
fn invalid_arguments_are_fixed_rpc_errors_and_inaccessible_targets_never_open_imap() {
    let access = Access::authorized();
    for arguments in [
        Value::Null,
        json!([]),
        json!({"limit": 0}),
        json!({"limit": 26}),
        json!({"limit": 1.5}),
        json!({"limit": "1"}),
        json!({"cursor": ""}),
        json!({"cursor": format!("{}a", "📨".repeat(128))}),
        json!({"folder": " INBOX"}),
        json!({"folder": null}),
        json!({"uid": 19}),
        json!({"_meta": {}}),
    ] {
        assert_eq!(
            reply(&access, &call(arguments).to_string(), None).json,
            json!({
                "jsonrpc": "2.0", "id": ID,
                "error": {"code": -32602, "message": "Invalid mail arguments."}
            })
        );
    }
    for arguments in [
        json!({"folder": "Archive"}),
        json!({"folder": "inbox"}),
        json!({"cursor": "malformed"}),
        json!({"cursor": "📨".repeat(128)}),
    ] {
        assert_eq!(
            reply(&access, &call(arguments).to_string(), None).json,
            unavailable()
        );
    }
    assert!(access.observed.take().is_none());
}

#[test]
fn invalid_envelopes_never_send_or_open_imap() {
    let access = Access::authorized();
    let valid = call(json!({})).to_string();
    let cases = [
        (Some("2099-01-01"), valid.clone()),
        (None, format!("[{valid}]")),
        (None, valid.replace("list_messages", "get_message")),
        (None, valid.replace("tools/call", "tools/list")),
        (None, valid.replace(&json!(ID).to_string(), "1.5")),
        (None, valid.replace(&json!(ID).to_string(), "null")),
    ];
    for (protocol, request) in cases {
        assert!(
            handle_list_messages(
                request_body(request.as_bytes()),
                protocol,
                &access,
                &KEY,
                |_| { panic!("outside list route") }
            )
            .is_err()
        );
    }
    assert!(access.observed.take().is_none());
}

#[test]
fn no_listing_grant_is_indistinguishable_from_no_page_without_provider_access() {
    let missing = Access {
        page: None,
        ..Access::authorized()
    };
    let request = call(json!({})).to_string();
    assert_eq!(reply(&missing, &request, None).json, unavailable());
    assert!(missing.observed.take().is_some());
    for grant in [
        None,
        Some(Grant {
            listing: None,
            ..GRANT
        }),
    ] {
        let denied = Access {
            initial: grant,
            final_grant: grant,
            ..Access::authorized()
        };
        assert_eq!(reply(&denied, &request, None).json, unavailable());
        assert!(denied.observed.take().is_none());
    }
}

#[test]
fn successful_provider_page_requires_the_original_grant_at_enqueue() {
    let request = call(json!({"limit": 1})).to_string();
    for final_grant in [
        None,
        Some(Grant {
            listing: None,
            ..GRANT
        }),
        Some(Grant {
            listing: Some(1 | 4),
            ..GRANT
        }),
        Some(Grant {
            listing: Some(SUBJECT_AND_READ | 2),
            ..GRANT
        }),
        Some(Grant {
            revision: "fictional-replacement-revision",
            ..GRANT
        }),
        Some(Grant {
            owner: "other-owner",
            ..GRANT
        }),
        Some(Grant {
            connection: "other-connection",
            ..GRANT
        }),
        Some(Grant {
            mailbox: "other-mailbox",
            ..GRANT
        }),
    ] {
        let changed = Access {
            final_grant,
            ..Access::authorized()
        };
        let reply = reply(&changed, &request, None);
        assert_eq!(reply.json, unavailable());
        assert!(
            changed.observed.take().is_some(),
            "fixture supplied a complete page"
        );
    }
}
