// SPDX-License-Identifier: AGPL-3.0-only

use std::cell::Cell;
use std::num::NonZeroU32;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ponsonby_mcp::RequestBody;
use ponsonby_mcp::imap::{SearchPage, SearchRequest};
use ponsonby_mcp::inbox_grants::{InboxGrants, SearchField};
use ponsonby_mcp::inbox_listing::{InboxRow, ListingGrant};
use ponsonby_mcp::inbox_reference::InboxScope;
use ponsonby_mcp::mail_read::MessageKey;
use ponsonby_mcp::search_messages::{SearchAccess, SearchGrant, handle_search_messages};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use serde_json::{Value, json};

const KEY: [u8; 32] = [0x29; 32];
const SUBJECT: &str = "Fictional departure notice";
const ID: &str = "search-📨";
const QUERY: &str = "CAfÉ ΟΣ \"Pier\"";
const UID_VALIDITY: u32 = 4003;
const LISTING: u64 = 1 | 4 | 8 | 16;
const SEARCH: u64 = 2 | 16;
const SINCE: &str = "2024-02-29";
const BEFORE: &str = "2024-03-02";

#[derive(Clone, Copy)]
struct Grant {
    owner: &'static str,
    connection: &'static str,
    mailbox: &'static str,
    revision: &'static str,
    epoch: &'static str,
    listing: u64,
    search: u64,
    body: bool,
}

const GRANT: Grant = Grant {
    owner: "fictional-\"owner\"",
    connection: "fictional-connection",
    mailbox: "fictional-mailbox",
    revision: "operator-\\-revision",
    epoch: "holder-🗝",
    listing: LISTING,
    search: SEARCH,
    body: true,
};

impl Grant {
    fn scope(self) -> InboxScope<'static> {
        InboxScope {
            owner_id: self.owner,
            connection_id: self.connection,
            mailbox_id: self.mailbox,
        }
    }

    fn permissions(self) -> InboxGrants {
        InboxGrants::decode(self.body, Some(self.listing), Some(self.search), None)
            .expect("valid fixture permissions")
    }

    fn search(self) -> SearchGrant<'static> {
        SearchGrant {
            inbox: ListingGrant {
                scope: self.scope(),
                permissions: self.permissions(),
                revision: self.revision,
            },
            epoch: self.epoch.to_owned(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Observed {
    field: SearchField,
    query: String,
    since: Option<String>,
    before_date: Option<String>,
    limit: usize,
    before: Option<MessageKey>,
    masks: (u64, u64),
}

struct Access {
    current: Cell<Option<Grant>>,
    change_during_fetch: Option<Option<Grant>>,
    release_grant: Option<Grant>,
    page: Option<SearchPage>,
    observed: Cell<Option<Observed>>,
    inside_release: Cell<bool>,
}

impl Access {
    fn authorized() -> Self {
        Self {
            current: Cell::new(Some(GRANT)),
            change_during_fetch: None,
            release_grant: Some(GRANT),
            page: Some(page(&[71, 63], Some(59), true)),
            observed: Cell::default(),
            inside_release: Cell::default(),
        }
    }
}

impl SearchAccess for Access {
    fn current_search(&self) -> Option<SearchGrant<'_>> {
        self.current.get().map(Grant::search)
    }

    fn search_page(
        &self,
        request: SearchRequest<'_>,
        grants: &InboxGrants,
        still_current: impl Fn() -> bool,
    ) -> Option<SearchPage> {
        assert!(
            !self.inside_release.get(),
            "provider ran under the release guard"
        );
        assert!(
            still_current(),
            "the original grant must authorize this fetch"
        );
        assert!(
            self.observed
                .replace(Some(Observed {
                    field: request.field,
                    query: request.query.to_owned(),
                    since: request.since.map(str::to_owned),
                    before_date: request.before_date.map(str::to_owned),
                    limit: request.limit,
                    before: request.before,
                    masks: grants.masks(),
                }))
                .is_none(),
            "search must not be retried"
        );
        if let Some(changed) = self.change_during_fetch {
            self.current.set(changed);
            assert!(
                !still_current(),
                "provider cancellation must see withdrawal"
            );
        }
        self.page.as_ref().map(|page| SearchPage {
            uid_validity: page.uid_validity,
            messages: page.messages.clone(),
            next_before_uid: page.next_before_uid,
            incomplete: page.incomplete,
        })
    }

    fn release_search(&self, enqueue: impl FnOnce(Option<SearchGrant<'_>>)) {
        assert!(!self.inside_release.replace(true), "nested release guard");
        enqueue(self.release_grant.map(Grant::search));
        self.inside_release.set(false);
    }
}

fn page(uids: &[u32], next_before_uid: Option<u32>, incomplete: bool) -> SearchPage {
    SearchPage {
        uid_validity: UID_VALIDITY,
        messages: uids
            .iter()
            .map(|uid| InboxRow {
                uid: *uid,
                from: Some("private-sender@fixture.invalid".into()),
                subject: Some(SUBJECT.into()),
                read: Some(false),
                preview: Some("Private fictional preview".into()),
                ..InboxRow::default()
            })
            .collect(),
        next_before_uid,
        incomplete,
    }
}

fn request_body(request: &Value) -> RequestBody {
    RequestBody::default()
        .append(request.to_string().as_bytes())
        .expect("bounded fixture request")
}

fn call(args: Value) -> Value {
    json!({
        "jsonrpc": "2.0", "id": ID, "method": "tools/call",
        "params": {"name": "search_messages", "arguments": args}
    })
}

fn invoke(access: &Access, args: Value, protocol: Option<&str>) -> (Value, bool) {
    let mut reply = None;
    handle_search_messages(request_body(&call(args)), protocol, access, &KEY, |bytes| {
        assert!(
            reply
                .replace((
                    serde_json::from_slice(&bytes).expect("JSON-RPC response"),
                    access.inside_release.get(),
                ))
                .is_none(),
            "expected one reply"
        );
    })
    .expect("valid tool envelope");
    reply.expect("one response")
}

fn unavailable() -> Value {
    json!({
        "jsonrpc": "2.0", "id": ID,
        "result": {"isError": true, "content": [{"type": "text", "text": "Inbox unavailable."}]}
    })
}

fn invalid_args() -> Value {
    json!({"jsonrpc": "2.0", "id": ID, "error": {"code": -32602, "message": "Invalid mail arguments."}})
}

fn read_page((reply, under_release): (Value, bool)) -> Value {
    assert!(
        under_release,
        "successful enqueue must be ordered with withdrawal"
    );
    let text = reply["result"]["content"][0]["text"]
        .as_str()
        .expect("page content");
    assert_eq!(
        reply,
        json!({"jsonrpc": "2.0", "id": ID, "result": {"content": [{"type": "text", "text": text}]}})
    );
    serde_json::from_str(text).expect("JSON search page")
}

fn described_aad(
    grant: Grant,
    field: &str,
    lower_query: &str,
    since: Option<&str>,
    before: Option<&str>,
) -> String {
    let revision = json!([grant.revision, grant.epoch]).to_string();
    let context = json!(["INBOX", since, before, [["INBOX", revision, null]]]).to_string();
    json!([
        "ponsonby/inbox-search-cursor/v1",
        grant.owner,
        grant.connection,
        grant.mailbox,
        "INBOX",
        revision,
        field,
        lower_query,
        context
    ])
    .to_string()
}

fn cursor_key() -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &KEY).expect("valid fixture key"))
}

fn mint_fixture(aad: &str, validity: u32, uid: u32) -> String {
    let nonce = [0x19; 12];
    let mut sealed = [validity.to_be_bytes(), uid.to_be_bytes()].concat();
    cursor_key()
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut sealed,
        )
        .expect("seal fixture");
    URL_SAFE_NO_PAD.encode([nonce.as_slice(), &sealed].concat())
}

fn open_fixture(aad: &str, token: &str) -> Option<(u32, u32)> {
    let wire = URL_SAFE_NO_PAD.decode(token).ok()?;
    let (nonce, ciphertext) = wire.split_at_checked(12)?;
    let mut sealed = ciphertext.to_vec();
    let plain = cursor_key()
        .open_in_place(
            Nonce::try_assume_unique_for_key(nonce).ok()?,
            Aad::from(aad),
            &mut sealed,
        )
        .ok()?;
    Some((
        u32::from_be_bytes(plain.get(..4)?.try_into().ok()?),
        u32::from_be_bytes(plain.get(4..)?.try_into().ok()?),
    ))
}

fn key(validity: u32, uid: u32) -> MessageKey {
    MessageKey {
        uid_validity: NonZeroU32::new(validity).expect("fixture epoch"),
        uid: NonZeroU32::new(uid).expect("fixture position"),
    }
}

#[test]
fn returns_only_the_list_projection_and_standard_open_references() {
    for protocol in [
        None,
        Some("2025-03-26"),
        Some("2025-06-18"),
        Some("2025-11-25"),
    ] {
        let access = Access::authorized();
        let received = read_page(invoke(
            &access,
            json!({
                "field": "subject", "query": format!("\u{feff}\u{a0}{QUERY}\u{2029}"),
                "since": SINCE, "before": BEFORE,
            }),
            protocol,
        ));
        assert_eq!(
            access.observed.take(),
            Some(Observed {
                field: SearchField::Subject,
                query: QUERY.to_owned(),
                since: Some(SINCE.to_owned()),
                before_date: Some(BEFORE.to_owned()),
                limit: 10,
                before: None,
                masks: (LISTING, SEARCH)
            })
        );
        let newest = received["messages"][0]["reference"]
            .as_str()
            .expect("first opaque reference");
        let older = received["messages"][1]["reference"]
            .as_str()
            .expect("second opaque reference");
        for (reference, uid) in [(newest, 71), (older, 63)] {
            assert_eq!(reference.len(), 48);
            let opened = GRANT
                .scope()
                .resolve_body(&KEY, reference, GRANT.revision, GRANT.permissions())
                .expect("ordinary INBOX reference");
            assert_eq!(opened.key, key(UID_VALIDITY, uid));
        }
        let cursor = received["nextCursor"].as_str().expect("search cursor");
        assert_eq!(cursor.len(), 48);
        let aad = described_aad(
            GRANT,
            "subject",
            "café ος \"pier\"",
            Some(SINCE),
            Some(BEFORE),
        );
        assert_eq!(open_fixture(&aad, cursor), Some((UID_VALIDITY, 59)));
        assert_eq!(
            received,
            json!({
                "messages": [{"reference": newest, "subject": SUBJECT, "read": false},
                             {"reference": older, "subject": SUBJECT, "read": false}],
                "nextCursor": cursor, "incomplete": true,
            })
        );
        assert!(
            GRANT
                .scope()
                .resolve_body(&KEY, cursor, GRANT.revision, GRANT.permissions())
                .is_err()
        );
    }
}

#[test]
fn cursor_accepts_release_312_binding_and_limit_changes_but_not_other_authority_or_purposes() {
    let args = json!({"field": "subject", "query": "\u{a0}CAfÉ ΟΣ \"Pier\" ", "since": SINCE, "before": BEFORE, "limit": 1});
    let aad = described_aad(
        GRANT,
        "subject",
        "café ος \"pier\"",
        Some(SINCE),
        Some(BEFORE),
    );
    let mut continuation = args.clone();
    continuation["cursor"] = json!(mint_fixture(&aad, UID_VALIDITY, 90));
    let access = Access {
        page: Some(page(&[71], None, false)),
        ..Access::authorized()
    };
    let once = read_page(invoke(&access, continuation.clone(), None));
    let first = access.observed.take().expect("cursor reached provider");
    assert_eq!(first.before, Some(key(UID_VALIDITY, 90)));
    assert_eq!(first.limit, 1);
    assert_eq!(once.as_object().expect("page object").len(), 1);
    let reference = once["messages"][0]["reference"]
        .as_str()
        .expect("open reference");
    continuation["limit"] = json!(25);
    continuation["query"] = json!("café ος \"pier\"");
    read_page(invoke(&access, continuation.clone(), None));
    let second = access.observed.take().expect("cursor reached provider");
    assert_eq!(second.before, first.before);
    assert_eq!(second.limit, 25);

    let list_aad = json!([
        "ponsonby/inbox-cursor/v1",
        GRANT.owner,
        GRANT.connection,
        GRANT.mailbox,
        "INBOX",
        GRANT.revision
    ])
    .to_string();
    for (name, replacement) in [
        ("cursor", json!(reference)),
        ("cursor", json!(mint_fixture(&list_aad, UID_VALIDITY, 90))),
        ("cursor", json!(mint_fixture(&aad, 0, 90))),
        ("cursor", json!(mint_fixture(&aad, UID_VALIDITY, 0))),
        ("field", json!("receivedAt")),
        ("query", json!("different literal")),
        ("since", json!("2024-02-28")),
        ("before", json!("2024-03-03")),
    ] {
        let mut changed = continuation.clone();
        changed[name] = replacement;
        if name == "field" {
            changed["query"] = json!("2024-03-01");
        }
        assert_eq!(invoke(&access, changed, None).0, unavailable(), "{name}");
    }

    for grant in [
        Grant {
            epoch: "other-holder-epoch",
            ..GRANT
        },
        Grant {
            revision: "different-operator-revision",
            ..GRANT
        },
        Grant {
            owner: "other-owner",
            ..GRANT
        },
        Grant {
            connection: "other-connection",
            ..GRANT
        },
        Grant {
            mailbox: "other-mailbox",
            ..GRANT
        },
    ] {
        access.current.set(Some(grant));
        assert_eq!(invoke(&access, continuation.clone(), None).0, unavailable());
    }
    assert!(
        access.observed.take().is_none(),
        "invalid/foreign cursors reached the provider"
    );
}

#[test]
fn empty_partial_pages_can_continue_and_continuations_use_fresh_nonces() {
    let access = Access {
        page: Some(page(&[], Some(65), true)),
        ..Access::authorized()
    };
    let args = json!({"field": "subject", "query": "pier"});
    let aad = described_aad(GRANT, "subject", "pier", None, None);
    let first = read_page(invoke(&access, args.clone(), None));
    access.observed.take().expect("first search");
    let second = read_page(invoke(&access, args, None));
    let cursor = |value: &Value| {
        value["nextCursor"]
            .as_str()
            .expect("continuation")
            .to_owned()
    };
    assert_ne!(cursor(&first), cursor(&second));
    for result in [first, second] {
        let token = cursor(&result);
        assert_eq!(token.len(), 48);
        assert_eq!(open_fixture(&aad, &token), Some((UID_VALIDITY, 65)));
        assert_eq!(
            result,
            json!({"messages": [], "incomplete": true, "nextCursor": token})
        );
    }
}

#[test]
fn invalid_envelopes_are_refused_without_sending_or_searching() {
    let access = Access::authorized();
    let valid = call(json!({"field": "subject", "query": "pier"}));
    let mut wrong_method = valid.clone();
    wrong_method["method"] = json!("tools/list");
    let mut wrong_tool = valid.clone();
    wrong_tool["params"]["name"] = json!("list_messages");
    let mut missing_id = valid.clone();
    missing_id
        .as_object_mut()
        .expect("request object")
        .remove("id");
    for (request, protocol) in [
        (wrong_tool, None),
        (wrong_method, None),
        (missing_id, None),
        (json!([valid]), None),
        (valid, Some("2099-01-01")),
    ] {
        assert!(
            handle_search_messages(request_body(&request), protocol, &access, &KEY, |_| panic!(
                "invalid envelope sent a response"
            ))
            .is_err()
        );
    }
    assert!(access.observed.take().is_none());
}

#[test]
fn rejects_invalid_arguments_and_never_dials_for_unsupported_folders() {
    let access = Access::authorized();
    for args in [
        Value::Null,
        json!([]),
        json!({}),
        json!({"field":"subject"}),
        json!({"query":"pier"}),
    ] {
        assert_eq!(invoke(&access, args, None).0, invalid_args());
    }
    let args = json!({"field": "subject", "query": "pier"});
    for (name, value) in [
        ("field", json!("text")),
        ("query", json!("\u{feff}\u{a0}")),
        ("query", json!("📨".repeat(128) + "a")),
        ("query", json!(13)),
        ("folder", json!("Archive/Team")),
        ("folder", json!(null)),
        ("limit", json!(0)),
        ("limit", json!(26)),
        ("limit", json!(1.5)),
        ("limit", json!("1")),
        ("cursor", json!("")),
        ("cursor", json!("📨".repeat(128) + "a")),
        ("cursor", json!(null)),
        ("since", json!("0000-01-01")),
        ("since", json!("2023-02-29")),
        ("before", json!("2024-3-01")),
        ("before", json!("2024-03-01T00:00:00Z")),
        ("privateFilter", json!("discarded")),
    ] {
        let mut changed = args.clone();
        changed[name] = value;
        assert_eq!(invoke(&access, changed, None).0, invalid_args(), "{name}");
    }
    for args in [
        json!({"field":"subject","query":"pier","since":"2024-03-01","before":"2024-03-01"}),
        json!({"field":"subject","query":"pier","since":"2024-03-02","before":"2024-03-01"}),
        json!({"field":"receivedAt","query":" 2024-03-01 "}),
        json!({"field":"receivedAt","query":"2024-02-30"}),
    ] {
        assert_eq!(invoke(&access, args, None).0, invalid_args());
    }
    for folder in ["ArchiveA", "inbox"] {
        assert_eq!(
            invoke(
                &access,
                json!({"field": "subject", "query":"pier", "folder":folder}),
                None
            )
            .0,
            unavailable()
        );
    }
    assert!(access.observed.take().is_none());

    let mut combined = json!({"field": "subject", "query": "pier", "folder": "all"});
    let first = read_page(invoke(&access, combined.clone(), None));
    let observed = access
        .observed
        .take()
        .expect("combined INBOX provider request");
    assert_eq!(observed.field, SearchField::Subject);
    assert_eq!(observed.query, "pier");
    assert_eq!(observed.masks, (LISTING, SEARCH));
    assert_eq!(observed.before, None);
    let newest = first["messages"][0]["reference"]
        .as_str()
        .expect("first INBOX result reference");
    let older = first["messages"][1]["reference"]
        .as_str()
        .expect("second INBOX result reference");
    let cursor = first["nextCursor"].as_str().expect("more INBOX candidates");
    assert_eq!(cursor.len(), 48);
    assert_eq!(
        first,
        json!({
            "folder": "INBOX",
            "messages": [{"reference": newest, "subject": SUBJECT, "read": false},
                         {"reference": older, "subject": SUBJECT, "read": false}],
            "nextCursor": cursor, "incomplete": true,
        })
    );

    let terminal = Access {
        page: Some(page(&[47], None, false)),
        ..Access::authorized()
    };
    combined["cursor"] = json!(cursor);
    let last = read_page(invoke(&terminal, combined, None));
    assert_eq!(
        terminal
            .observed
            .take()
            .expect("continued INBOX request")
            .before,
        Some(key(UID_VALIDITY, 59))
    );
    let reference = last["messages"][0]["reference"]
        .as_str()
        .expect("final INBOX result reference");
    assert_eq!(
        last,
        json!({"folder": "INBOX", "messages": [{"reference": reference, "subject": SUBJECT, "read": false}]})
    );

    let bound = "📨".repeat(128);
    read_page(invoke(
        &access,
        json!({"field":"subject", "query":format!(" {bound}\u{feff}")}),
        None,
    ));
    assert_eq!(
        access
            .observed
            .take()
            .expect("256 UTF-16 units accepted")
            .query,
        bound
    );
}

#[test]
fn an_effective_grant_must_authorize_the_requested_field_and_date_filter() {
    let access = Access::authorized();
    let subject = json!({"field": "subject", "query": "pier"});
    for grant in [
        None,
        Some(Grant {
            owner: " ",
            ..GRANT
        }),
        Some(Grant {
            connection: "",
            ..GRANT
        }),
        Some(Grant {
            mailbox: "",
            ..GRANT
        }),
        Some(Grant {
            revision: "",
            ..GRANT
        }),
        Some(Grant { epoch: "", ..GRANT }),
        Some(Grant {
            listing: 0,
            search: 0,
            ..GRANT
        }),
        Some(Grant {
            search: 16,
            ..GRANT
        }),
    ] {
        access.current.set(grant);
        assert_eq!(invoke(&access, subject.clone(), None).0, unavailable());
    }
    access.current.set(Some(Grant { search: 2, ..GRANT }));
    assert_eq!(
        invoke(
            &access,
            json!({"field":"subject","query":"pier","since": SINCE}),
            None
        )
        .0,
        unavailable()
    );
    assert_eq!(
        invoke(
            &access,
            json!({"field":"receivedAt","query":"2024-02-29"}),
            None
        )
        .0,
        unavailable()
    );
    assert_eq!(
        invoke(&access, json!({"field":"body","query":"secret"}), None).0,
        unavailable()
    );
    assert!(access.observed.take().is_none());

    access.current.set(Some(GRANT));
    read_page(invoke(
        &access,
        json!({
            "field": "receivedAt", "query": "2024-02-29", "since": "0001-01-01", "before": "9999-12-31",
        }),
        None,
    ));
    let date = access.observed.take().expect("authorized UTC date search");
    assert_eq!(date.field, SearchField::ReceivedAt);
    assert_eq!(date.query, "2024-02-29");
    assert_eq!(date.since.as_deref(), Some("0001-01-01"));
    assert_eq!(date.before_date.as_deref(), Some("9999-12-31"));

    let grant = Grant {
        listing: 1,
        search: 8,
        ..GRANT
    };
    let full = Access {
        current: Cell::new(Some(grant)),
        release_grant: Some(grant),
        page: Some(page(&[31], None, false)),
        ..Access::authorized()
    };
    let result = read_page(invoke(
        &full,
        json!({"field":"body","query":"secret"}),
        None,
    ));
    let reference = result["messages"][0]["reference"]
        .as_str()
        .expect("body result reference");
    assert_eq!(result, json!({"messages": [{"reference": reference}]}));
    assert_eq!(
        full.observed.take().expect("authorized body search").field,
        SearchField::Body
    );
}

#[test]
fn malformed_provider_pages_never_disclose_any_rows_or_continuation() {
    let aad = described_aad(GRANT, "subject", "pier", None, None);
    let cursor = mint_fixture(&aad, UID_VALIDITY, 90);
    let args = json!({"field":"subject", "query":"pier", "cursor":cursor, "limit":2});
    let zero_epoch = SearchPage {
        uid_validity: 0,
        ..page(&[73], None, false)
    };
    let replaced_epoch = SearchPage {
        uid_validity: UID_VALIDITY + 1,
        ..page(&[73], None, false)
    };
    for malformed in [
        None,
        Some(zero_epoch),
        Some(replaced_epoch),
        Some(page(&[73, 71, 63], None, false)),
        Some(page(&[73, 0], None, false)),
        Some(page(&[73, 73], None, false)),
        Some(page(&[73, 81], None, false)),
        Some(page(&[90], None, false)),
        Some(page(&[91], None, false)),
        Some(page(&[73], Some(0), true)),
        Some(page(&[73, 71], Some(72), true)),
        Some(page(&[], Some(90), true)),
        Some(page(&[], Some(91), true)),
    ] {
        let access = Access {
            page: malformed,
            ..Access::authorized()
        };
        assert_eq!(invoke(&access, args.clone(), None).0, unavailable());
        assert!(
            access.observed.take().is_some(),
            "provider boundary should be reached"
        );
    }
}

#[test]
fn discards_complete_results_after_mid_fetch_or_final_grant_changes() {
    let args = json!({"field":"subject","query":"pier"});
    for changed in [
        None,
        Some(Grant {
            revision: "new-operator",
            ..GRANT
        }),
        Some(Grant {
            epoch: "replacement-holder",
            ..GRANT
        }),
        Some(Grant {
            owner: "different-owner",
            ..GRANT
        }),
        Some(Grant {
            connection: "different-connection",
            ..GRANT
        }),
        Some(Grant {
            mailbox: "different-mailbox",
            ..GRANT
        }),
        Some(Grant {
            listing: LISTING | 2,
            ..GRANT
        }),
        Some(Grant { search: 2, ..GRANT }),
    ] {
        let mid_fetch = Access {
            change_during_fetch: Some(changed),
            release_grant: changed,
            ..Access::authorized()
        };
        let before_enqueue = Access {
            release_grant: changed,
            ..Access::authorized()
        };
        for access in [mid_fetch, before_enqueue] {
            assert_eq!(invoke(&access, args.clone(), None).0, unavailable());
            assert!(
                access.observed.take().is_some(),
                "fixture returned a complete candidate"
            );
        }
    }
}
