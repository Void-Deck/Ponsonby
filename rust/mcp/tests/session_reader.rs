// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    num::NonZeroU32,
};

use ponsonby_mcp::{
    RequestBody,
    discovery::DiscoveryReply,
    inbox_grants::InboxGrants,
    inbox_reference::InboxScope,
    mail_read::{InboxSection, MessageKey, MessageUnavailable, SectionResponse, Selection},
    message_body::MessageBody,
    plain_text::{Charset, PlainText, TransferEncoding},
    session_reader::{InboxProvider, SessionGrant, SessionIdentity, SessionReader, SessionStore},
};
use serde_json::Value;

const FIRST: &str = "fixture-session-one";
const SECOND: &str = "fixture-session-two";
const PROTOCOL: &str = "2025-11-25";
const BODY: &[u8] = "Café \"ok\"\\\r\n".as_bytes();

struct ReleaseFixture {
    references: Value,
    reference_key: [u8; 32],
    read_cases: Vec<Value>,
    discovery_cases: Vec<Value>,
}

impl ReleaseFixture {
    fn load() -> Self {
        let references: Value =
            serde_json::from_str(include_str!("fixtures/inbox_references_312.json"))
                .expect("release 312 references");
        let key_hex = references["keyHex"].as_str().expect("fictional key");
        let reference_key = std::array::from_fn(|index| {
            let start = index * 2;
            u8::from_str_radix(&key_hex[start..start + 2], 16).expect("fictional key byte")
        });
        Self {
            references,
            reference_key,
            read_cases: serde_json::from_str(include_str!("fixtures/read_requests.json"))
                .expect("release 312 read cases"),
            discovery_cases: serde_json::from_str(include_str!("fixtures/discovery_requests.json"))
                .expect("release 312 discovery cases"),
        }
    }

    fn reference_case(&self, name: &str) -> &Value {
        case_named(
            self.references["cases"]
                .as_array()
                .expect("reference cases"),
            name,
        )
    }

    fn inbox(&self) -> InboxScope<'_> {
        let scope = &self.reference_case("dedicated INBOX maximum")["scope"];
        InboxScope {
            owner_id: scope["ownerId"].as_str().expect("fictional owner"),
            connection_id: scope["connectionId"]
                .as_str()
                .expect("fictional connection"),
            mailbox_id: scope["mailboxId"].as_str().expect("fictional mailbox"),
        }
    }

    fn identity(&self, session_id: &'static str) -> SessionIdentity<'_> {
        SessionIdentity {
            session_id,
            inbox: self.inbox(),
        }
    }

    fn reference(&self, name: &str) -> &str {
        self.reference_case(name)["reference"]
            .as_str()
            .expect("fictional reference")
    }

    fn inbox_reference(&self) -> &str {
        self.reference("dedicated INBOX maximum")
    }

    fn message(&self) -> MessageKey {
        let reference = self.reference_case("dedicated INBOX maximum");
        MessageKey {
            uid_validity: reference["uidValidity"]
                .as_str()
                .expect("fictional epoch")
                .parse()
                .expect("nonzero epoch"),
            uid: NonZeroU32::try_from(
                u32::try_from(reference["uid"].as_u64().expect("fictional UID"))
                    .expect("32-bit UID"),
            )
            .expect("nonzero UID"),
        }
    }

    fn grant(&self, session_id: &'static str) -> EffectiveGrant<'_> {
        EffectiveGrant {
            identity: self.identity(session_id),
            revision: "fixture-grant-1",
            can_read_body: true,
            reference_key: &self.reference_key,
        }
    }
}

fn case_named<'a>(cases: &'a [Value], name: &str) -> &'a Value {
    cases
        .iter()
        .find(|case| case["name"] == name)
        .expect("named release 312 case")
}

struct EffectiveGrant<'a> {
    identity: SessionIdentity<'a>,
    revision: &'static str,
    can_read_body: bool,
    reference_key: &'a [u8; 32],
}

#[derive(Clone, Copy)]
enum GrantChange {
    Withdraw,
    Renew,
}

#[derive(Default)]
struct GrantStore<'a> {
    grants: RefCell<HashMap<&'static str, EffectiveGrant<'a>>>,
    check_count: Cell<usize>,
    active_check: Cell<Option<usize>>,
    change_before_check: Cell<Option<(usize, GrantChange)>>,
}

impl<'a> GrantStore<'a> {
    fn install(&self, session_id: &'static str, grant: EffectiveGrant<'a>) {
        self.grants.borrow_mut().insert(session_id, grant);
    }

    fn withdraw(&self, session_id: &str) {
        self.grants.borrow_mut().remove(session_id);
    }
}

impl SessionStore for GrantStore<'_> {
    fn with_current<T>(
        &self,
        session_id: &str,
        check: impl FnOnce(Option<SessionGrant<'_>>) -> T,
    ) -> T {
        let check_number = self.check_count.get() + 1;
        self.check_count.set(check_number);
        if let Some((target, change)) = self.change_before_check.get()
            && target == check_number
        {
            self.change_before_check.set(None);
            match change {
                GrantChange::Withdraw => self.withdraw(session_id),
                GrantChange::Renew => {
                    self.grants
                        .borrow_mut()
                        .get_mut(session_id)
                        .expect("active grant to renew")
                        .revision = "fixture-renewed-at-release";
                }
            }
        }
        // Keep the grant borrowed for the whole callback, ordering updates after it.
        let grants = self.grants.borrow();
        let current = grants.get(session_id).map(|grant| SessionGrant {
            identity: SessionIdentity {
                session_id: grant.identity.session_id,
                inbox: InboxScope {
                    owner_id: grant.identity.inbox.owner_id,
                    connection_id: grant.identity.inbox.connection_id,
                    mailbox_id: grant.identity.inbox.mailbox_id,
                },
            },
            revision: grant.revision,
            permissions: InboxGrants::decode(grant.can_read_body, None, None, None)
                .expect("fictional body grant"),
            reference_key: grant.reference_key,
        });
        let previous = self.active_check.replace(Some(check_number));
        let result = check(current);
        self.active_check.set(previous);
        result
    }
}

#[derive(Clone, Copy)]
enum MailResponse {
    Body,
    OpenUnavailable,
    WrongMessage,
    MalformedBody,
}

#[derive(Default)]
struct MailRequests {
    opens: RefCell<Vec<MessageKey>>,
    peeks: RefCell<Vec<(NonZeroU32, usize)>>,
}

impl MailRequests {
    fn assert_untouched(&self) {
        assert!(self.opens.borrow().is_empty(), "opened the provider");
        assert!(self.peeks.borrow().is_empty(), "fetched a body");
    }

    fn assert_one_read(&self, key: MessageKey) {
        assert!(
            self.opens.borrow().as_slice() == [key],
            "opened the wrong message or retried"
        );
        assert_eq!(self.peeks.borrow().as_slice(), &[(key.uid, 64 * 1024 + 1)]);
    }
}

#[derive(Clone, Copy)]
struct SyntheticInbox<'a> {
    active_check: &'a Cell<Option<usize>>,
    requests: &'a MailRequests,
    message: MessageKey,
    response: MailResponse,
    before_response: Option<&'a dyn Fn()>,
}

impl<'a> SyntheticInbox<'a> {
    fn new(
        fixture: &ReleaseFixture,
        store: &'a GrantStore<'_>,
        requests: &'a MailRequests,
    ) -> Self {
        Self {
            active_check: &store.active_check,
            requests,
            message: fixture.message(),
            response: MailResponse::Body,
            before_response: None,
        }
    }
}

impl<'a> InboxProvider for SyntheticInbox<'a> {
    type Section = SyntheticSection<'a>;

    fn open_body(
        &self,
        key: MessageKey,
    ) -> Result<(Self::Section, MessageBody), MessageUnavailable> {
        assert!(
            self.active_check.get().is_none(),
            "provider opened under the grant callback"
        );
        self.requests.opens.borrow_mut().push(key);
        if matches!(self.response, MailResponse::OpenUnavailable) {
            return Err(MessageUnavailable);
        }
        Ok((
            SyntheticSection(*self),
            MessageBody::Plain(PlainText {
                charset: Charset::Utf8,
                encoding: TransferEncoding::EightBit,
            }),
        ))
    }
}

struct SyntheticSection<'a>(SyntheticInbox<'a>);

impl InboxSection for SyntheticSection<'_> {
    fn selection(&self) -> Option<Selection> {
        assert!(
            self.0.active_check.get().is_none(),
            "provider inspected under the grant callback"
        );
        Some(Selection {
            uid_validity: self.0.message.uid_validity,
            read_only: true,
        })
    }

    fn peek(&mut self, uid: NonZeroU32, max_bytes: usize) -> Option<SectionResponse> {
        assert!(
            self.0.active_check.get().is_none(),
            "provider fetched under the grant callback"
        );
        self.0.requests.peeks.borrow_mut().push((uid, max_bytes));
        if let Some(before_response) = self.0.before_response.take() {
            before_response();
        }
        let mut key = self.0.message;
        let bytes = match self.0.response {
            MailResponse::Body => BODY.to_vec(),
            MailResponse::OpenUnavailable => panic!("unavailable provider returned a section"),
            MailResponse::WrongMessage => {
                key.uid = NonZeroU32::MIN;
                BODY.to_vec()
            }
            MailResponse::MalformedBody => [BODY, b"\xff"].concat(),
        };
        Some(SectionResponse { key, bytes })
    }
}

type Reader<'reader, 'grant, 'inbox> =
    SessionReader<'reader, GrantStore<'grant>, SyntheticInbox<'inbox>>;

fn body(bytes: &[u8]) -> RequestBody {
    RequestBody::default()
        .append(bytes)
        .expect("bounded request")
}

fn read(
    fixture: &ReleaseFixture,
    reader: &Reader<'_, '_, '_>,
    reference: &str,
) -> (Value, Option<usize>) {
    let case = case_named(&fixture.read_cases, "fixed UTF-8 text preserves escaping");
    let mut request = case["request"].clone();
    request["params"]["arguments"]["reference"] = Value::from(reference);
    let input = serde_json::to_vec(&request).expect("serialize fictional request");
    let mut reply = None;
    assert!(
        reader
            .get_message(body(&input), Some(PROTOCOL), |bytes| {
                reply = Some((parse_reply(&bytes), reader.store.active_check.get()));
            })
            .is_ok(),
        "valid tools/call rejected"
    );
    reply.expect("synchronous read response")
}

fn parse_reply(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).expect("JSON-RPC response")
}

fn assert_message(fixture: &ReleaseFixture, reply: (Value, Option<usize>)) {
    let expected =
        &case_named(&fixture.read_cases, "fixed UTF-8 text preserves escaping")["expected"];
    assert_eq!(&reply.0, expected);
    assert!(
        reply.1.is_some(),
        "message enqueued outside the grant callback"
    );
}

fn assert_unavailable(fixture: &ReleaseFixture, reply: (Value, Option<usize>)) {
    let mut expected =
        case_named(&fixture.read_cases, "missing grant withholds text")["expected"].clone();
    expected["id"] =
        case_named(&fixture.read_cases, "fixed UTF-8 text preserves escaping")["request"]["id"]
            .clone();
    assert_eq!(reply.0, expected);
}

fn discover(reader: &Reader<'_, '_, '_>, case: &Value) -> (DiscoveryReply, bool) {
    let request = case["request"]
        .as_str()
        .expect("fictional discovery request");
    let mut reply = None;
    assert!(
        reader
            .discover(
                body(request.as_bytes()),
                case["protocol"].as_str(),
                |output| {
                    reply = Some((output, reader.store.active_check.get().is_some()));
                }
            )
            .is_ok(),
        "valid discovery request rejected"
    );
    reply.expect("synchronous discovery response")
}

fn assert_list(reader: &Reader<'_, '_, '_>, case: &Value) {
    let (reply, inside_check) = discover(reader, case);
    let DiscoveryReply::Json(bytes) = reply else {
        panic!("active session did not receive a tool list");
    };
    assert_eq!(parse_reply(&bytes), case["reply"]);
    assert!(
        inside_check,
        "tool list enqueued outside the grant callback"
    );
}

#[test]
fn withdrawal_while_body_is_pending_denies_one_session_and_preserves_the_other() {
    let fixture = ReleaseFixture::load();
    let reference = fixture.inbox_reference();
    let store = GrantStore::default();
    store.install(FIRST, fixture.grant(FIRST));
    store.install(SECOND, fixture.grant(SECOND));
    let first_requests = MailRequests::default();
    let second_requests = MailRequests::default();
    let first_inbox = SyntheticInbox::new(&fixture, &store, &first_requests);
    let second_inbox = SyntheticInbox::new(&fixture, &store, &second_requests);
    let first = SessionReader {
        identity: fixture.identity(FIRST),
        store: &store,
        provider: &first_inbox,
    };
    let second = SessionReader {
        identity: fixture.identity(SECOND),
        store: &store,
        provider: &second_inbox,
    };
    let list = case_named(
        &fixture.discovery_cases,
        "tools list permits parameter and metadata extensions",
    );
    assert_list(&first, list);
    assert_list(&second, list);
    first_requests.assert_untouched();
    second_requests.assert_untouched();

    let withdraw_before_response = || {
        first_requests.assert_one_read(fixture.message());
        store.withdraw(FIRST);
        assert_unavailable(&fixture, read(&fixture, &first, reference));
        assert!(matches!(
            discover(&first, list).0,
            DiscoveryReply::Unauthorized
        ));
        assert_message(&fixture, read(&fixture, &second, reference));
        first_requests.assert_one_read(fixture.message());
        second_requests.assert_one_read(fixture.message());
    };
    let pending_inbox = SyntheticInbox {
        before_response: Some(&withdraw_before_response),
        ..first_inbox
    };
    let pending = SessionReader {
        identity: fixture.identity(FIRST),
        store: &store,
        provider: &pending_inbox,
    };

    assert_unavailable(&fixture, read(&fixture, &pending, reference));
    assert_unavailable(&fixture, read(&fixture, &first, reference));
    first_requests.assert_one_read(fixture.message());
    second_requests.assert_one_read(fixture.message());
}

#[test]
fn regrant_does_not_release_a_read_started_under_an_earlier_revision() {
    let fixture = ReleaseFixture::load();
    let store = GrantStore::default();
    store.install(FIRST, fixture.grant(FIRST));
    let pending_requests = MailRequests::default();
    let regrant_before_response = || {
        store.withdraw(FIRST);
        store.install(
            FIRST,
            EffectiveGrant {
                revision: "fixture-grant-2",
                ..fixture.grant(FIRST)
            },
        );
    };
    let pending_inbox = SyntheticInbox {
        before_response: Some(&regrant_before_response),
        ..SyntheticInbox::new(&fixture, &store, &pending_requests)
    };
    let pending = SessionReader {
        identity: fixture.identity(FIRST),
        store: &store,
        provider: &pending_inbox,
    };
    assert_unavailable(
        &fixture,
        read(&fixture, &pending, fixture.inbox_reference()),
    );
    pending_requests.assert_one_read(fixture.message());

    let fresh_requests = MailRequests::default();
    let fresh_inbox = SyntheticInbox::new(&fixture, &store, &fresh_requests);
    let fresh = SessionReader {
        identity: fixture.identity(FIRST),
        store: &store,
        provider: &fresh_inbox,
    };
    assert_message(&fixture, read(&fixture, &fresh, fixture.inbox_reference()));
    fresh_requests.assert_one_read(fixture.message());
}

#[test]
fn withdrawal_at_final_grant_check_withholds_the_buffered_reply() {
    assert_final_grant_change_withholds_reply(GrantChange::Withdraw);
}

#[test]
fn renewal_at_final_grant_check_withholds_the_buffered_reply() {
    assert_final_grant_change_withholds_reply(GrantChange::Renew);
}

fn assert_final_grant_change_withholds_reply(change: GrantChange) {
    let fixture = ReleaseFixture::load();
    let run = |scheduled_change| {
        let store = GrantStore::default();
        store.install(FIRST, fixture.grant(FIRST));
        store.change_before_check.set(scheduled_change);
        let requests = MailRequests::default();
        let inbox = SyntheticInbox::new(&fixture, &store, &requests);
        let reader = SessionReader {
            identity: fixture.identity(FIRST),
            store: &store,
            provider: &inbox,
        };
        let reply = read(&fixture, &reader, fixture.inbox_reference());
        requests.assert_one_read(fixture.message());
        assert!(
            store.change_before_check.get().is_none(),
            "scheduled grant change was missed"
        );
        reply
    };

    // Use the callback that handed off the successful reply, regardless of earlier checks.
    let control = run(None);
    let release_check = control.1.expect("protected reply handoff");
    assert_message(&fixture, control);
    assert_unavailable(&fixture, run(Some((release_check, change))));
}

#[test]
fn active_no_body_grant_gets_an_empty_list_and_never_opens_mail() {
    let fixture = ReleaseFixture::load();
    let store = GrantStore::default();
    store.install(
        FIRST,
        EffectiveGrant {
            can_read_body: false,
            ..fixture.grant(FIRST)
        },
    );
    let requests = MailRequests::default();
    let inbox = SyntheticInbox::new(&fixture, &store, &requests);
    let reader = SessionReader {
        identity: fixture.identity(FIRST),
        store: &store,
        provider: &inbox,
    };

    assert_list(
        &reader,
        case_named(
            &fixture.discovery_cases,
            "latest list without body permission",
        ),
    );
    assert_unavailable(&fixture, read(&fixture, &reader, fixture.inbox_reference()));
    requests.assert_untouched();
}

#[test]
fn invalid_session_authority_is_lost_and_never_opens_mail() {
    let fixture = ReleaseFixture::load();
    let store = GrantStore::default();
    let requests = MailRequests::default();
    let inbox = SyntheticInbox::new(&fixture, &store, &requests);
    let list = case_named(
        &fixture.discovery_cases,
        "tools list permits parameter and metadata extensions",
    );
    let reader = SessionReader {
        identity: fixture.identity(FIRST),
        store: &store,
        provider: &inbox,
    };

    let assert_lost = |reader: &Reader<'_, '_, '_>| {
        assert!(matches!(
            discover(reader, list).0,
            DiscoveryReply::Unauthorized
        ));
        assert_unavailable(&fixture, read(&fixture, reader, fixture.inbox_reference()));
        requests.assert_untouched();
    };
    assert_lost(&reader);

    let wrong_identities = [
        fixture.identity(SECOND),
        SessionIdentity {
            session_id: FIRST,
            inbox: InboxScope {
                owner_id: "other-fixture-owner",
                ..fixture.inbox()
            },
        },
        SessionIdentity {
            session_id: FIRST,
            inbox: InboxScope {
                connection_id: "other-fixture-connection",
                ..fixture.inbox()
            },
        },
        SessionIdentity {
            session_id: FIRST,
            inbox: InboxScope {
                mailbox_id: "other-fixture-mailbox",
                ..fixture.inbox()
            },
        },
    ];
    for identity in wrong_identities {
        store.install(
            FIRST,
            EffectiveGrant {
                identity,
                ..fixture.grant(FIRST)
            },
        );
        assert_lost(&reader);
    }

    store.install(
        FIRST,
        EffectiveGrant {
            revision: "",
            ..fixture.grant(FIRST)
        },
    );
    assert_lost(&reader);

    store.install("", fixture.grant(""));
    assert_lost(&SessionReader {
        identity: fixture.identity(""),
        store: &store,
        provider: &inbox,
    });
}

#[test]
fn foreign_folder_foreign_principal_and_malformed_references_never_open_mail() {
    let fixture = ReleaseFixture::load();
    let store = GrantStore::default();
    store.install(FIRST, fixture.grant(FIRST));
    let requests = MailRequests::default();
    let inbox = SyntheticInbox::new(&fixture, &store, &requests);
    let reader = SessionReader {
        identity: fixture.identity(FIRST),
        store: &store,
        provider: &inbox,
    };
    let references = [
        fixture.reference("bound maximum"),
        fixture.reference("dedicated INBOX Unicode identities"),
        fixture.references["cursor"]
            .as_str()
            .expect("fictional cursor"),
        "malformed-reference",
    ];
    for reference in references {
        assert_unavailable(&fixture, read(&fixture, &reader, reference));
        requests.assert_untouched();
    }

    let replaced_key = [0; 32];
    store.install(
        FIRST,
        EffectiveGrant {
            reference_key: &replaced_key,
            ..fixture.grant(FIRST)
        },
    );
    assert_unavailable(&fixture, read(&fixture, &reader, fixture.inbox_reference()));
    requests.assert_untouched();
}

#[test]
fn unreadable_or_wrong_mail_gives_the_fixed_unavailable_reply() {
    let fixture = ReleaseFixture::load();
    let store = GrantStore::default();
    store.install(FIRST, fixture.grant(FIRST));

    for response in [
        MailResponse::OpenUnavailable,
        MailResponse::WrongMessage,
        MailResponse::MalformedBody,
    ] {
        let requests = MailRequests::default();
        let inbox = SyntheticInbox {
            response,
            ..SyntheticInbox::new(&fixture, &store, &requests)
        };
        let reader = SessionReader {
            identity: fixture.identity(FIRST),
            store: &store,
            provider: &inbox,
        };
        assert_unavailable(&fixture, read(&fixture, &reader, fixture.inbox_reference()));
        if matches!(response, MailResponse::OpenUnavailable) {
            assert!(requests.opens.borrow().as_slice() == [fixture.message()]);
            assert!(requests.peeks.borrow().is_empty());
        } else {
            requests.assert_one_read(fixture.message());
        }
    }
}
