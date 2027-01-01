// SPDX-License-Identifier: AGPL-3.0-only

use std::cell::{Cell, RefCell};
use std::future::{Future, ready};
use std::num::NonZeroU32;
use std::task::{Context, Poll, Waker};

use ponsonby_mcp::RequestBody;
use ponsonby_mcp::event_calendar::{EventDetails, EventOccurrence};
use ponsonby_mcp::imap::SearchPage;
use ponsonby_mcp::inbox_grants::InboxGrants;
use ponsonby_mcp::inbox_listing::InboxRow;
use ponsonby_mcp::inbox_reference::InboxScope;
use ponsonby_mcp::mail_read::MessageKey;
use ponsonby_mcp::universal_search::{
    Appointment, CalendarGrant, CalendarRequest, Folder, Grants, MailGrant, SearchAccess,
    TextRequest, handle_search, tool,
};
use serde_json::{Value, json};

const KEY: [u8; 32] = [0x35; 32];
const NOW: i64 = 43_200_530;
const ID: &str = "fixture-search";
const EPOCH: u32 = 310;
const ARCHIVE_EPOCH: NonZeroU32 = NonZeroU32::new(580).expect("fixture epoch");
const ARCHIVE: Folder<'static> = Folder::Private {
    key: "Letters",
    path: "Archive/Private Letters",
    uid_validity: ARCHIVE_EPOCH,
    binding: "private-binding-one",
};
const SECOND: Folder<'static> = Folder::Private {
    key: "Filed",
    path: "Filed correspondence",
    uid_validity: ARCHIVE_EPOCH,
    binding: "private-binding-two",
};
const CALENDAR: CalendarGrant<'static> = CalendarGrant {
    collection: "/private-calendar-fixture/",
    zone: "America/New_York",
    location: false,
};
const START: &str = "1969-12-31T19:00:00-05:00";
const END: &str = "1970-01-01T01:00:00Z";

#[derive(Clone, Copy)]
struct View {
    owner: &'static str,
    revision: &'static str,
    folders: &'static [Folder<'static>],
    listing: u64,
    search: u64,
    body: bool,
    inbox_date_only: bool,
    calendar: Option<CalendarGrant<'static>>,
}

const FULL: View = View {
    owner: "fixture-owner",
    revision: "fixture-live-revision",
    folders: &[Folder::Inbox, ARCHIVE, SECOND],
    listing: 1 | 4 | 16,
    search: 2,
    body: false,
    inbox_date_only: false,
    calendar: Some(CALENDAR),
};

impl View {
    fn grants(self) -> Grants<'static> {
        Grants {
            scope: InboxScope {
                owner_id: self.owner,
                connection_id: "fixture-connection",
                mailbox_id: "fixture-mailbox",
            },
            revision: self.revision,
            mail: self
                .folders
                .iter()
                .map(|&folder| {
                    let (listing, search) = if self.inbox_date_only && folder == Folder::Inbox {
                        (1 | 8, 16)
                    } else {
                        (self.listing, self.search)
                    };
                    MailGrant {
                        folder,
                        permissions: InboxGrants::decode(
                            self.body,
                            Some(listing),
                            Some(search),
                            None,
                        )
                        .expect("fixture grant"),
                    }
                })
                .collect(),
            calendar: self.calendar,
        }
    }
}

struct ObservedMail {
    folder: Folder<'static>,
    before: Option<MessageKey>,
    query: String,
    limit: usize,
    masks: (u64, u64),
}

struct Access {
    current: Cell<Option<View>>,
    at_release: Option<Option<View>>,
    during_mail: Option<Option<View>>,
    during_calendar: Option<Option<View>>,
    mail: RefCell<Option<SearchPage>>,
    calendar: RefCell<Option<Vec<Appointment>>>,
    mail_calls: RefCell<Vec<ObservedMail>>,
    calendar_calls: RefCell<Vec<(i64, i64)>>,
    in_release: Cell<bool>,
}

impl Access {
    fn new(view: View) -> Self {
        Self {
            current: Cell::new(Some(view)),
            at_release: None,
            during_mail: None,
            during_calendar: None,
            mail: RefCell::new(Some(mail_page(EPOCH, &[70], None, false))),
            calendar: RefCell::new(Some(Vec::new())),
            mail_calls: RefCell::default(),
            calendar_calls: RefCell::default(),
            in_release: Cell::default(),
        }
    }

    fn assert_unread(&self) {
        assert!(self.mail_calls.borrow().is_empty(), "unexpected mail call");
        assert!(
            self.calendar_calls.borrow().is_empty(),
            "unexpected calendar call"
        );
    }
}

impl SearchAccess for Access {
    fn current(&self) -> Option<Grants<'_>> {
        self.current.get().map(View::grants)
    }

    fn messages(
        &self,
        request: TextRequest<'_>,
        grants: &InboxGrants,
        still_current: impl Fn() -> bool,
    ) -> Option<SearchPage> {
        assert!(!self.in_release.get());
        assert!(still_current(), "mail work must have current authority");
        let folder = self
            .current
            .get()
            .expect("live mail grant")
            .folders
            .iter()
            .copied()
            .find(|folder| *folder == request.folder)
            .expect("provider queried an unapproved folder");
        self.mail_calls.borrow_mut().push(ObservedMail {
            folder,
            before: request.before,
            query: request.query.to_owned(),
            limit: request.limit,
            masks: grants.masks(),
        });
        if let Some(changed) = self.during_mail {
            self.current.set(changed);
            assert!(
                !still_current(),
                "mail provider guard missed changed grants"
            );
        }
        self.mail.take()
    }

    fn appointments(
        &self,
        request: CalendarRequest<'_>,
        still_current: impl Fn() -> bool,
    ) -> impl Future<Output = Option<Vec<Appointment>>> {
        assert!(!self.in_release.get());
        assert!(still_current(), "calendar work must have current authority");
        assert!(
            self.current.get().expect("live calendar grant").calendar == Some(request.calendar),
            "provider received a different calendar grant"
        );
        self.calendar_calls
            .borrow_mut()
            .push((request.start_ms, request.end_ms));
        if let Some(changed) = self.during_calendar {
            self.current.set(changed);
            assert!(!still_current(), "calendar guard missed changed grants");
        }
        ready(self.calendar.take())
    }

    fn release(&self, enqueue: impl FnOnce(Option<Grants<'_>>)) {
        assert!(!self.in_release.replace(true));
        enqueue(
            self.at_release
                .unwrap_or_else(|| self.current.get())
                .map(View::grants),
        );
        self.in_release.set(false);
    }
}

fn mail_page(epoch: u32, uids: &[u32], next: Option<u32>, incomplete: bool) -> SearchPage {
    SearchPage {
        uid_validity: epoch,
        messages: uids
            .iter()
            .map(|&uid| InboxRow {
                uid,
                from: Some("hidden-sender@fixture.invalid".into()),
                subject: Some("Synthetic fixture letters".into()),
                read: Some(false),
                preview: Some("Hidden mail preview marker".into()),
                ..InboxRow::default()
            })
            .collect(),
        next_before_uid: next,
        incomplete,
    }
}

fn appointment(
    reference: &str,
    start_ms: i64,
    end_ms: i64,
    title: &str,
    location: Option<&str>,
) -> Appointment {
    Appointment {
        reference: reference.to_owned(),
        revision: format!("rev-{reference}"),
        event: EventOccurrence {
            start_ms,
            end_ms,
            busy: true,
            all_day: false,
            details: Some(EventDetails {
                title: title.to_owned(),
                location: location.map(str::to_owned),
            }),
        },
    }
}

fn envelope(arguments: Value) -> Value {
    json!({
        "jsonrpc": "2.0", "id": ID, "method": "tools/call",
        "params": {"name": "search", "arguments": arguments}
    })
}

fn request(value: &Value) -> RequestBody {
    RequestBody::default()
        .append(value.to_string().as_bytes())
        .expect("bounded fixture input")
}

fn ready_result<T>(future: impl Future<Output = T>) -> T {
    match std::pin::pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("in-memory search fixture has no external wake source"),
    }
}

fn call(access: &Access, arguments: Value) -> (Value, bool) {
    let mut reply = None;
    ready_result(handle_search(
        request(&envelope(arguments)),
        Some("2025-06-18"),
        access,
        &KEY,
        NOW,
        |bytes| {
            assert!(
                reply
                    .replace((
                        serde_json::from_slice(&bytes).expect("JSON-RPC reply"),
                        access.in_release.get(),
                    ))
                    .is_none()
            );
        },
    ))
    .expect("valid envelope");
    reply.expect("one response")
}

fn page(access: &Access, arguments: Value) -> Value {
    let (reply, guarded) = call(access, arguments);
    assert!(guarded, "release was not ordered against revocation");
    let text = reply["result"]["content"][0]["text"]
        .as_str()
        .expect("page text");
    assert_eq!(
        reply,
        json!({"jsonrpc":"2.0","id":ID,"result":{"content":[{"type":"text","text":text}]}})
    );
    serde_json::from_str(text).expect("JSON result page")
}

fn unavailable(access: &Access, arguments: Value) {
    let baseline = Access::new(FULL);
    baseline.current.set(None);
    let absent = call(&baseline, json!({"query":"other query"})).0;
    let message = absent["result"]["content"][0]["text"]
        .as_str()
        .expect("generic tool error");
    assert!(!message.is_empty());
    assert_eq!(
        absent,
        json!({"jsonrpc":"2.0","id":ID,"result":{
            "isError":true,"content":[{"type":"text","text":message}]
        }})
    );
    assert_eq!(call(access, arguments).0, absent);
}

fn token<'a>(value: &'a Value, field: &str) -> &'a str {
    let token = value[field].as_str().expect("opaque result handle");
    assert!(!token.is_empty());
    assert!(!token.contains("fixture"));
    assert!(!token.contains("Archive"));
    token
}

#[test]
fn advertises_only_sources_with_text_access_and_refuses_bad_envelopes() {
    let access = Access::new(FULL);
    let entry = tool(&FULL.grants()).expect("search available");
    assert_eq!(entry["name"], "search");
    assert_eq!(entry["annotations"]["readOnlyHint"], true);
    let cursor = entry["inputSchema"]["properties"]["cursor"]
        .as_object()
        .expect("advertised opaque cursor");
    assert_eq!(cursor.get("type"), Some(&json!("string")));
    for restriction in ["minLength", "maxLength", "pattern"] {
        assert!(
            !cursor.contains_key(restriction),
            "advertised cursor must leave {restriction} validation to the call handler"
        );
    }
    let received_only = View {
        listing: 1 | 8,
        search: 16,
        calendar: None,
        ..FULL
    };
    assert!(tool(&received_only.grants()).is_none());
    assert!(
        tool(
            &View {
                folders: &[],
                ..FULL
            }
            .grants()
        )
        .is_some()
    );
    for (value, protocol) in [
        (json!([]), None),
        (
            json!({"jsonrpc":"2.0","method":"tools/call","params":{"name":"search"}}),
            None,
        ),
        (envelope(json!({"query":"Pier"})), Some("future-version")),
    ] {
        assert!(
            ready_result(handle_search(
                request(&value),
                protocol,
                &access,
                &KEY,
                NOW,
                |_| panic!("invalid envelope sent a reply"),
            ))
            .is_err()
        );
    }
    access.assert_unread();
}

#[test]
fn validates_query_source_limit_and_calendar_range_before_provider_work() {
    let access = Access::new(FULL);
    for arguments in [
        Value::Null,
        json!({}),
        json!({"query":"  "}),
        json!({"query":"A\u{0085}B"}),
        json!({"query":"A\u{200d}B"}),
        json!({"query":format!("{}a", "📨".repeat(128))}),
        json!({"query":"x","source":"tasks"}),
        json!({"query":"x","folder":"Archive/Private Letters"}),
        json!({"query":"x","limit":0}),
        json!({"query":"x","limit":26}),
        json!({"query":"x","limit":2.5}),
        json!({"query":"x","limit":"2"}),
        json!({"query":"x","start":START}),
        json!({"query":"x","start":START,"end":START}),
        json!({"query":"x","start":END,"end":START}),
        json!({"query":"x","start":"1970-01-01T00:00:00","end":END}),
        json!({"query":"x","start":"1970-01-01T00:00:00.0001Z","end":END}),
        json!({"query":"x","start":START,"end":"1970-04-04T00:00:00.001Z"}),
        json!({"query":"x","source":"mail","start":START,"end":END}),
    ] {
        assert_eq!(
            call(&access, arguments.clone()).0["error"]["code"],
            -32602,
            "{arguments}"
        );
    }
    access.assert_unread();
    let bound = "📨".repeat(128);
    page(
        &access,
        json!({"query":format!(" {bound} "),"source":"mail","limit":25}),
    );
    let calls = access.mail_calls.borrow();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].query, bound);
    assert_eq!(calls[0].limit, 25);
}

#[test]
fn unauthentic_cursor_strings_are_unavailable_and_non_strings_are_invalid_arguments() {
    let access = Access::new(FULL);
    for cursor in [
        String::new(),
        "not-an-authenticated-cursor".into(),
        "a".repeat(257),
        "a".repeat(12_000),
    ] {
        unavailable(&access, json!({"query":"Pier","cursor":cursor}));
    }
    for cursor in [Value::Null, json!(42), json!([]), json!({}), json!(false)] {
        assert_eq!(
            call(&access, json!({"query":"Pier","cursor":cursor})).0["error"]["code"],
            -32602
        );
    }
    access.assert_unread();
}

#[test]
fn chooses_only_available_sources_and_refuses_excluded_source_without_provider_work() {
    let access = Access::new(View {
        folders: &[],
        ..FULL
    });
    unavailable(&access, json!({"query":"letters","source":"mail"}));
    access.assert_unread();
    let result = page(&access, json!({"query":"letters"}));
    assert_eq!(
        result,
        json!({"calendar":{"start":"1969-12-01T00:00:00Z","end":"1970-03-04T00:00:00Z","events":[]}})
    );
    assert_eq!(
        *access.calendar_calls.borrow(),
        [(-2_678_400_000, 5_356_800_000)]
    );

    let mail_only = Access::new(View {
        calendar: None,
        ..FULL
    });
    unavailable(&mail_only, json!({"query":"letters","source":"calendar"}));
    mail_only.assert_unread();
    let result = page(&mail_only, json!({"query":"letters"}));
    assert!(result.get("calendar").is_none());
    assert_eq!(mail_only.mail_calls.borrow().len(), 1);
}

#[test]
fn mail_pages_follow_approved_order_preserving_projection_and_position() {
    let access = Access::new(FULL);
    access
        .mail
        .replace(Some(mail_page(EPOCH, &[], Some(65), true)));
    let first = page(&access, json!({"query":" Letters ","limit":1}));
    let inbox_cursor = token(&first["mail"], "nextCursor");
    assert_eq!(
        first["mail"],
        json!({"folder":"INBOX","messages":[],"incomplete":true,"nextCursor":inbox_cursor})
    );
    assert!(first.get("calendar").is_some());

    access
        .mail
        .replace(Some(mail_page(EPOCH, &[60], None, false)));
    let second = page(
        &access,
        json!({"query":"Letters","limit":2,"cursor":inbox_cursor}),
    );
    assert!(second.get("calendar").is_none());
    let archive_cursor = token(&second["mail"], "nextCursor");
    let ordinary = token(&second["mail"]["messages"][0], "reference");
    assert_eq!(ordinary.len(), 48);
    assert_eq!(
        second,
        json!({"mail":{"folder":"INBOX","messages":[{
            "reference":ordinary,"subject":"Synthetic fixture letters","read":false
        }],"nextCursor":archive_cursor}})
    );
    assert_eq!(
        access.mail_calls.borrow()[1].before,
        Some(MessageKey {
            uid_validity: NonZeroU32::new(EPOCH).expect("fixture epoch"),
            uid: NonZeroU32::new(65).expect("fixture position")
        })
    );

    for cursor_change in [
        json!({"query":"different","cursor":archive_cursor}),
        json!({"query":"LETTERS","cursor":archive_cursor}),
        json!({"query":"Letters","source":"mail","cursor":archive_cursor}),
        json!({"query":"Letters","source":"calendar","cursor":archive_cursor}),
        json!({"query":"Letters","cursor":ordinary}),
        json!({"query":"Letters","cursor":format!("{archive_cursor}x")}),
    ] {
        unavailable(&access, cursor_change);
    }
    assert_eq!(access.mail_calls.borrow().len(), 2);
    assert_eq!(access.calendar_calls.borrow().len(), 1);

    access
        .mail
        .replace(Some(mail_page(ARCHIVE_EPOCH.get(), &[55], None, false)));
    let third = page(&access, json!({"query":"Letters","cursor":archive_cursor}));
    assert_eq!(third["mail"]["folder"], "Letters");
    let private_first = token(&third["mail"]["messages"][0], "reference");
    assert_eq!(private_first.len(), 48);
    let final_cursor = token(&third["mail"], "nextCursor");

    access
        .mail
        .replace(Some(mail_page(ARCHIVE_EPOCH.get(), &[55], None, false)));
    let fourth = page(&access, json!({"query":"Letters","cursor":final_cursor}));
    assert_eq!(fourth["mail"]["folder"], "Filed");
    assert!(fourth["mail"].get("nextCursor").is_none());
    let private_second = token(&fourth["mail"]["messages"][0], "reference");
    assert_eq!(private_second.len(), 48);
    assert_ne!(private_first, private_second);
    let calls = access.mail_calls.borrow();
    assert_eq!(calls.len(), 4);
    assert!(calls[0].folder == Folder::Inbox);
    assert!(calls[1].folder == Folder::Inbox);
    assert!(calls[2].folder == ARCHIVE);
    assert!(calls[3].folder == SECOND);
    assert_eq!(calls[0].query, "Letters");
    assert_eq!(calls[1].limit, 2);
    assert_eq!(calls[2].limit, 10);
    assert!(calls[2].before.is_none());
    assert_eq!(calls[2].masks, (FULL.listing, FULL.search));
}

#[test]
fn does_not_search_date_only_or_unapproved_folders_when_a_later_folder_has_text() {
    let access = Access::new(View {
        calendar: None,
        inbox_date_only: true,
        ..FULL
    });
    access
        .mail
        .replace(Some(mail_page(ARCHIVE_EPOCH.get(), &[59], None, false)));
    let result = page(&access, json!({"query":"letters"}));
    assert_eq!(result["mail"]["folder"], "Letters");
    assert_eq!(access.mail_calls.borrow().len(), 1);
    assert!(access.calendar_calls.borrow().is_empty());
}

#[test]
fn mail_references_bind_scope_exact_folder_and_epoch() {
    let access = Access::new(View {
        folders: &[ARCHIVE],
        calendar: None,
        ..FULL
    });
    let mut references = Vec::new();
    for _ in 0..2 {
        access
            .mail
            .replace(Some(mail_page(ARCHIVE_EPOCH.get(), &[55], None, false)));
        let result = page(&access, json!({"query":"Letters"}));
        references.push(token(&result["mail"]["messages"][0], "reference").to_owned());
    }
    assert_ne!(references[0], references[1], "fresh reference required");
    let scope = FULL.grants().scope;
    let reference = &references[0];
    assert_eq!(
        ARCHIVE.resolve_reference(&scope, &KEY, reference),
        Some(MessageKey {
            uid_validity: ARCHIVE_EPOCH,
            uid: NonZeroU32::new(55).expect("fixture UID"),
        })
    );
    for folder in [
        Folder::Inbox,
        SECOND,
        Folder::Private {
            key: "Letters",
            path: "Archive/Private Letters",
            uid_validity: NonZeroU32::new(ARCHIVE_EPOCH.get() + 1).expect("new fixture epoch"),
            binding: "private-binding-one",
        },
    ] {
        assert!(folder.resolve_reference(&scope, &KEY, reference).is_none());
    }
    let other = View {
        owner: "other-fixture-owner",
        ..FULL
    };
    assert!(
        ARCHIVE
            .resolve_reference(&other.grants().scope, &KEY, reference)
            .is_none()
    );
}

#[test]
fn calendar_matches_nfc_literals_and_granted_locations_in_half_open_range() {
    let access = Access::new(FULL);
    access.calendar.replace(Some(vec![
        appointment("late", 5000, 9000, "CAFÉ [East]", None),
        appointment("tie-z", 4000, 8500, "Café [TA]", None),
        appointment("tie-a", 4000, 8500, "Café [TB]", None),
        appointment(
            "hidden-location-match",
            3000,
            6000,
            "Different",
            Some("Café [X]"),
        ),
        appointment("longer", 4000, 9000, "Café [Longer]", None),
        appointment("touches-end", 3_600_000, 3_601_000, "CAFÉ [X]", None),
        appointment("point-at-end", 3_600_000, 3_600_000, "CAFÉ [X]", None),
        appointment("touches-start", -5000, 0, "CAFÉ [X]", None),
        appointment(
            "point-at-start",
            0,
            0,
            "Café [Start]",
            Some("Hidden coordinates"),
        ),
        appointment("crosses-start", -500, 500, "Café [Boundary]", None),
        appointment("no-bracket", 100, 200, "Café X", None),
    ]));
    let result = page(
        &access,
        json!({"query":"CAFE\u{301} [","source":"calendar","start":START,"end":END}),
    );
    assert!(access.mail_calls.borrow().is_empty());
    assert_eq!(*access.calendar_calls.borrow(), [(0, 3_600_000)]);
    assert_eq!(result["calendar"]["start"], "1970-01-01T00:00:00Z");
    assert_eq!(result["calendar"]["end"], END);
    let events = result["calendar"]["events"].as_array().expect("events");
    let references: Vec<_> = events.iter().map(|event| &event["reference"]).collect();
    assert_eq!(
        references,
        [
            "crosses-start",
            "point-at-start",
            "tie-a",
            "tie-z",
            "longer",
            "late"
        ]
    );
    assert_eq!(
        events[1],
        json!({
            "reference":"point-at-start","revision":"rev-point-at-start",
            "start":"1970-01-01T00:00:00Z","end":"1970-01-01T00:00:00Z",
            "title":"Café [Start]","allDay":false
        })
    );
    assert!(result["calendar"].get("nextCursor").is_none());

    let granted = Access::new(View {
        calendar: Some(CalendarGrant {
            location: true,
            ..CALENDAR
        }),
        ..FULL
    });
    let mut event = appointment(
        "location-match",
        0,
        86_400_000,
        "Day meeting",
        Some("Café [Harbor]"),
    );
    event.event.all_day = true;
    granted.calendar.replace(Some(vec![event]));
    let result = page(
        &granted,
        json!({"query":"CAFE\u{301} [","source":"calendar","start":START,
               "end":"1970-04-04T00:00:00Z"}),
    );
    assert_eq!(
        result["calendar"]["events"],
        json!([{
            "reference":"location-match","revision":"rev-location-match","title":"Day meeting",
            "start":"1970-01-01T00:00:00Z","end":"1970-01-02T00:00:00Z",
            "location":"Café [Harbor]","allDay":true
        }])
    );
}

fn calendar_rows() -> Vec<Appointment> {
    vec![
        appointment("late", 4000, 5000, "Pier Review", None),
        appointment("early", 1000, 2000, "Pier Visit", None),
        appointment("middle", 2500, 3400, "Pier Tour", None),
    ]
}

#[test]
fn calendar_cursor_resumes_only_calendar_and_rejects_changed_matching_rows() {
    let access = Access::new(FULL);
    access.calendar.replace(Some(calendar_rows()));
    let args = json!({"query":"Pier","start":START,"end":END,"limit":1});
    let first = page(&access, args.clone());
    assert!(first.get("mail").is_some());
    assert_eq!(first["calendar"]["events"][0]["reference"], "early");
    let cursor = token(&first["calendar"], "nextCursor");
    let resumed = json!({"query":"Pier","start":START,"end":END,"limit":25,"cursor":cursor});
    for args in [
        json!({"query":"Tour","start":START,"end":END,"cursor":cursor}),
        json!({"query":"PIER","start":START,"end":END,"cursor":cursor}),
        json!({"query":"Pier","start":START,"end":"1970-01-01T02:00:00Z","cursor":cursor}),
        json!({"query":"Pier","source":"calendar","start":START,"end":END,"cursor":cursor}),
    ] {
        unavailable(&access, args);
    }
    assert_eq!(access.calendar_calls.borrow().len(), 1);
    assert_eq!(access.mail_calls.borrow().len(), 1);

    access.calendar.replace(Some(calendar_rows()));
    let reply = page(&access, resumed.clone());
    assert!(reply.get("mail").is_none());
    let ids: Vec<_> = reply["calendar"]["events"]
        .as_array()
        .expect("calendar page")
        .iter()
        .map(|row| row["reference"].as_str().expect("event reference"))
        .collect();
    assert_eq!(ids, ["middle", "late"]);
    assert!(reply["calendar"].get("nextCursor").is_none());

    let mut changed = calendar_rows();
    changed[0].revision = "different-event-revision".into();
    access.calendar.replace(Some(changed));
    unavailable(&access, resumed);
    assert_eq!(access.calendar_calls.borrow().len(), 3);
    assert_eq!(access.mail_calls.borrow().len(), 1);
}

#[test]
fn calendar_pages_sort_by_instant_at_mixed_second_and_millisecond_precision() {
    let access = Access::new(FULL);
    let rows = [
        ("later", 2000, 2000),
        ("fractional-start", 1151, 1551),
        ("b-equal-end", 1000, 1251),
        ("z-earlier-end", 1000, 1000),
        ("earliest", 901, 951),
        ("a-equal-end", 1000, 1251),
    ];
    let expected = [
        [
            (
                "earliest",
                "1970-01-01T00:00:00.901Z",
                "1970-01-01T00:00:00.951Z",
            ),
            (
                "z-earlier-end",
                "1970-01-01T00:00:01Z",
                "1970-01-01T00:00:01Z",
            ),
        ],
        [
            (
                "a-equal-end",
                "1970-01-01T00:00:01Z",
                "1970-01-01T00:00:01.251Z",
            ),
            (
                "b-equal-end",
                "1970-01-01T00:00:01Z",
                "1970-01-01T00:00:01.251Z",
            ),
        ],
        [
            (
                "fractional-start",
                "1970-01-01T00:00:01.151Z",
                "1970-01-01T00:00:01.551Z",
            ),
            ("later", "1970-01-01T00:00:02Z", "1970-01-01T00:00:02Z"),
        ],
    ];
    let mut args = json!({"query":"Pier","source":"calendar","start":START,"end":END,"limit":2});
    for (index, expected_page) in expected.into_iter().enumerate() {
        access.calendar.replace(Some(
            rows.iter()
                .cycle()
                .skip(index)
                .take(rows.len())
                .map(|&(reference, start, end)| appointment(reference, start, end, "Pier", None))
                .collect(),
        ));
        let result = page(&access, args.clone());
        let calendar = &result["calendar"];
        let events = calendar["events"].as_array().expect("event page");
        assert_eq!(events.len(), expected_page.len());
        for (event, (reference, start, end)) in events.iter().zip(expected_page) {
            assert_eq!(event["reference"], reference);
            assert_eq!(event["start"], start);
            assert_eq!(event["end"], end);
        }
        if index == 2 {
            assert!(calendar.get("nextCursor").is_none());
        } else {
            args["cursor"] = json!(token(calendar, "nextCursor"));
        }
    }
    assert_eq!(access.calendar_calls.borrow().len(), 3);
    assert!(access.mail_calls.borrow().is_empty());
}

#[test]
fn malformed_or_denied_source_evidence_discloses_no_results_or_diagnostics() {
    let args = json!({"query":"Fixture letters","limit":2});
    for bad in [
        None,
        Some(mail_page(0, &[71], None, false)),
        Some(mail_page(EPOCH, &[71, 72], None, false)),
        Some(mail_page(EPOCH, &[71, 71], None, false)),
        Some(mail_page(EPOCH, &[71, 0], None, false)),
        Some(mail_page(EPOCH, &[71, 69, 63], None, false)),
        Some(mail_page(EPOCH, &[71, 69], Some(70), true)),
    ] {
        let access = Access::new(FULL);
        access.mail.replace(bad);
        unavailable(&access, args.clone());
        assert_eq!(access.mail_calls.borrow().len(), 1);
    }
    let archive = Access::new(View {
        folders: &[ARCHIVE, SECOND],
        ..FULL
    });
    archive
        .mail
        .replace(Some(mail_page(ARCHIVE_EPOCH.get() + 1, &[71], None, false)));
    unavailable(&archive, args.clone());
    assert_eq!(archive.mail_calls.borrow().len(), 1);

    let mut missing_details = appointment("missing-details", 1, 2, "Other", None);
    missing_details.event.details = None;
    let too_many = (0..4097)
        .map(|id| appointment(&format!("unique-{id}"), 1, 2, "Other", None))
        .collect();
    for invalid in [
        None,
        Some(vec![missing_details]),
        Some(vec![appointment("wrong-order", 2, 1, "Other", None)]),
        Some(vec![appointment("private/path", 1, 2, "Other", None)]),
        Some(
            vec![appointment("invalid-revision", 1, 2, "Other", None)]
                .into_iter()
                .map(|mut row| {
                    row.revision = "raw email@fixture.invalid".to_owned();
                    row
                })
                .collect(),
        ),
        Some(too_many),
    ] {
        let access = Access::new(FULL);
        access.calendar.replace(invalid);
        unavailable(&access, args.clone());
        assert_eq!(access.calendar_calls.borrow().len(), 1);
    }
}

#[test]
fn current_identity_and_full_grants_are_checked_during_work_and_final_release() {
    let args = json!({"query":"Pier"});
    let rebound = Folder::Private {
        key: "Letters",
        path: "Archive/Private Letters",
        uid_validity: ARCHIVE_EPOCH,
        binding: "new-private-binding",
    };
    let rebound_folders: &'static [Folder<'static>] =
        Box::leak(vec![Folder::Inbox, rebound, SECOND].into_boxed_slice());
    let changes = [
        None,
        Some(View {
            owner: "other-owner",
            ..FULL
        }),
        Some(View {
            revision: "new-approval",
            ..FULL
        }),
        Some(View {
            folders: &[Folder::Inbox, SECOND],
            ..FULL
        }),
        Some(View {
            folders: rebound_folders,
            ..FULL
        }),
        Some(View {
            listing: FULL.listing | 2,
            ..FULL
        }),
        Some(View {
            search: FULL.search | 1,
            listing: FULL.listing | 2,
            ..FULL
        }),
        Some(View { body: true, ..FULL }),
        Some(View {
            calendar: Some(CalendarGrant {
                location: true,
                ..CALENDAR
            }),
            ..FULL
        }),
        Some(View {
            calendar: Some(CalendarGrant {
                collection: "/another-calendar/",
                ..CALENDAR
            }),
            ..FULL
        }),
        Some(View {
            calendar: Some(CalendarGrant {
                zone: "UTC",
                ..CALENDAR
            }),
            ..FULL
        }),
    ];
    for changed in changes {
        let during_mail = Access {
            during_mail: Some(changed),
            ..Access::new(FULL)
        };
        unavailable(&during_mail, args.clone());
        assert_eq!(during_mail.mail_calls.borrow().len(), 1);

        let at_release = Access {
            at_release: Some(changed),
            ..Access::new(FULL)
        };
        unavailable(&at_release, args.clone());
        assert_eq!(at_release.mail_calls.borrow().len(), 1);
        assert_eq!(at_release.calendar_calls.borrow().len(), 1);
    }
    let during_calendar = Access {
        during_calendar: Some(None),
        ..Access::new(FULL)
    };
    unavailable(&during_calendar, args);
    assert_eq!(during_calendar.calendar_calls.borrow().len(), 1);
}

#[test]
fn stale_mail_cursor_cannot_survive_same_folder_reapproval() {
    let access = Access::new(View {
        folders: &[ARCHIVE],
        ..FULL
    });
    access
        .mail
        .replace(Some(mail_page(ARCHIVE_EPOCH.get(), &[50], Some(50), false)));
    let first = page(
        &access,
        json!({"query":"Letters","source":"mail","limit":1}),
    );
    let cursor = token(&first["mail"], "nextCursor");
    access.current.set(Some(View {
        folders: &[ARCHIVE],
        revision: "later-archive-grant",
        ..FULL
    }));
    unavailable(
        &access,
        json!({"query":"Letters","source":"mail","cursor":cursor}),
    );
    assert_eq!(access.mail_calls.borrow().len(), 1);
}

#[test]
fn invalid_approved_folder_evidence_prevents_search() {
    const FORBIDDEN: Folder<'static> = Folder::Private {
        key: "Reserved",
        path: "Archive/*",
        uid_validity: ARCHIVE_EPOCH,
        binding: "fixture-wildcard",
    };
    const SIBLING: Folder<'static> = Folder::Private {
        key: "Other",
        path: "archive/private letters",
        uid_validity: ARCHIVE_EPOCH,
        binding: "different-binding",
    };
    const RESERVED: Folder<'static> = Folder::Private {
        key: "aLL",
        path: "Archive/approved",
        uid_validity: ARCHIVE_EPOCH,
        binding: "fixture-reserved-key",
    };
    const NO_BINDING: Folder<'static> = Folder::Private {
        key: "Other",
        path: "Approved Elsewhere",
        uid_validity: ARCHIVE_EPOCH,
        binding: " ",
    };
    const DUPLICATE_BINDING: Folder<'static> = Folder::Private {
        key: "Other",
        path: "Different Path",
        uid_validity: ARCHIVE_EPOCH,
        binding: "private-binding-one",
    };
    for folders in [
        &[FORBIDDEN][..],
        &[ARCHIVE, SIBLING],
        &[RESERVED],
        &[NO_BINDING],
        &[ARCHIVE, DUPLICATE_BINDING],
    ] {
        let access = Access::new(View { folders, ..FULL });
        unavailable(&access, json!({"query":"Letters"}));
        access.assert_unread();
    }
}

#[test]
fn calendar_search_preserves_signed_millisecond_bounds_with_offsets() {
    let start_ms = -375;
    let end_ms = 426;
    let title = "Epoch review";

    for (start, end) in [
        ("1969-12-31T23:59:59.625Z", "1970-01-01T00:00:00.426Z"),
        (
            "1970-01-01T05:29:59.625+05:30",
            "1969-12-31T17:00:00.426-07:00",
        ),
    ] {
        let access = Access::new(FULL);
        *access.calendar.borrow_mut() = Some(vec![
            appointment("ends-at-start", -500, start_ms, title, None),
            appointment("starts-at-start", start_ms, 100, title, None),
            appointment("starts-at-end", end_ms, 600, title, None),
        ]);

        let response = page(
            &access,
            json!({
                "query": title,
                "source": "calendar",
                "start": start,
                "end": end,
            }),
        );

        let calendar_calls = access.calendar_calls.borrow();
        assert!(
            !calendar_calls.is_empty(),
            "calendar search for {start} to {end}"
        );
        for &bounds in calendar_calls.iter() {
            assert_eq!(
                bounds,
                (start_ms, end_ms),
                "provider bounds for {start} to {end}"
            );
        }

        let events = response["calendar"]["events"]
            .as_array()
            .expect("calendar events array");
        let references: Vec<&Value> = events.iter().map(|event| &event["reference"]).collect();
        assert_eq!(
            references,
            [&json!("starts-at-start")],
            "calendar matches for {start} to {end}"
        );
    }
}
