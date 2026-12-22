// SPDX-License-Identifier: AGPL-3.0-only

use std::cell::{Cell, RefCell};
use std::num::NonZeroU32;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ponsonby_mcp::inbox_grants::{InboxGrants, ListField};
use ponsonby_mcp::inbox_listing::{
    InboxPage, InboxRow, InboxUnavailable, ListingGrant, ListingSource, PageRequest, list_inbox,
};
use ponsonby_mcp::inbox_reference::InboxScope;
use ponsonby_mcp::mail_read::MessageKey;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use serde_json::{Value, json};

const KEY: [u8; 32] = [0x35; 32];
const EPOCH: u32 = 90_210;
const NEW_EPOCH: u32 = 90_211;
const INBOX: &str = "INBOX";
const REFERENCE_PURPOSE: &str = "ponsonby/inbox-reference/v1";
const CURSOR_PURPOSE: &str = "ponsonby/inbox-cursor/v1";

const LIST_ENABLED: u64 = 1;
const SUBJECT_AND_READ: u64 = LIST_ENABLED | 4 | 16;
const ALL_LIST_FIELDS: u64 = LIST_ENABLED | 2 | 4 | 8 | 16 | 32;

#[derive(Clone, Copy)]
struct Grant {
    owner: &'static str,
    connection: &'static str,
    mailbox: &'static str,
    revision: &'static str,
    body: bool,
    listing: Option<u64>,
}

impl Grant {
    fn scope(self) -> InboxScope<'static> {
        InboxScope {
            owner_id: self.owner,
            connection_id: self.connection,
            mailbox_id: self.mailbox,
        }
    }

    fn permissions(self) -> InboxGrants {
        InboxGrants::decode(self.body, self.listing, None, None).expect("valid grant fixture")
    }
}

const GRANT: Grant = Grant {
    owner: "fictional-listing-owner",
    connection: "fictional-listing-connection",
    mailbox: "fictional-listing-mailbox",
    revision: "fictional-listing-revision",
    body: false,
    listing: Some(SUBJECT_AND_READ),
};

#[derive(Clone, Copy)]
enum GrantAfterRead {
    Unchanged,
    Replace(Option<Grant>),
}

enum ProviderAnswer {
    Unavailable,
    Page(InboxPage),
    Mailbox {
        uid_validity: u32,
        rows: Vec<InboxRow>,
    },
}

struct ObservedRequest {
    limit: usize,
    fields: Vec<ListField>,
    before: Option<MessageKey>,
}

struct InboxFixture {
    grant: Cell<Option<Grant>>,
    answer: RefCell<ProviderAnswer>,
    grant_after_read: Cell<GrantAfterRead>,
    requests: RefCell<Vec<ObservedRequest>>,
}

impl InboxFixture {
    fn new(grant: Option<Grant>) -> Self {
        Self {
            grant: Cell::new(grant),
            answer: RefCell::new(ProviderAnswer::Unavailable),
            grant_after_read: Cell::new(GrantAfterRead::Unchanged),
            requests: RefCell::new(Vec::new()),
        }
    }

    fn reply(&self, uid_validity: u32, messages: Vec<InboxRow>, has_more: bool) {
        self.answer.replace(ProviderAnswer::Page(InboxPage {
            uid_validity,
            messages,
            has_more,
        }));
    }

    fn set_mailbox(&self, uid_validity: u32, rows: Vec<InboxRow>) {
        self.answer
            .replace(ProviderAnswer::Mailbox { uid_validity, rows });
    }
}

impl ListingSource for InboxFixture {
    fn current_grant(&self) -> Option<ListingGrant<'_>> {
        self.grant.get().map(|grant| ListingGrant {
            scope: grant.scope(),
            revision: grant.revision,
            permissions: grant.permissions(),
        })
    }

    fn read_page(&self, request: PageRequest<'_>) -> Option<InboxPage> {
        self.requests.borrow_mut().push(ObservedRequest {
            limit: request.limit,
            fields: request.fields.to_vec(),
            before: request.before,
        });
        if let GrantAfterRead::Replace(grant) =
            self.grant_after_read.replace(GrantAfterRead::Unchanged)
        {
            self.grant.set(grant);
        }
        match &*self.answer.borrow() {
            ProviderAnswer::Unavailable => None,
            ProviderAnswer::Page(page) => Some(InboxPage {
                uid_validity: page.uid_validity,
                messages: page.messages.clone(),
                has_more: page.has_more,
            }),
            ProviderAnswer::Mailbox { uid_validity, rows } => {
                let remaining: Vec<_> = rows
                    .iter()
                    .filter(|row| {
                        request
                            .before
                            .is_none_or(|before| row.uid < before.uid.get())
                    })
                    .take(request.limit + 1)
                    .cloned()
                    .collect();
                let has_more = remaining.len() > request.limit;
                Some(InboxPage {
                    uid_validity: *uid_validity,
                    messages: remaining.into_iter().take(request.limit).collect(),
                    has_more,
                })
            }
        }
    }
}

fn newest() -> InboxRow {
    InboxRow {
        uid: 74,
        from: Some("sender@example.invalid".to_owned()),
        subject: Some("Fictional newest subject".to_owned()),
        received_at: Some("2026-07-03T12:00:00.000Z".to_owned()),
        read: Some(false),
        preview: Some("Fictional preview only".to_owned()),
    }
}

fn older() -> InboxRow {
    InboxRow {
        uid: 58,
        subject: Some("Fictional older subject".to_owned()),
        read: Some(true),
        ..InboxRow::default()
    }
}

fn row(uid: u32) -> InboxRow {
    InboxRow {
        uid,
        ..InboxRow::default()
    }
}

fn position(epoch: u32, uid: u32) -> MessageKey {
    MessageKey {
        uid_validity: NonZeroU32::new(epoch).expect("nonzero fixture epoch"),
        uid: NonZeroU32::new(uid).expect("nonzero fixture UID"),
    }
}

fn page(fixture: &InboxFixture, limit: usize, cursor: Option<&str>) -> Value {
    let result = list_inbox(fixture, &KEY, INBOX, limit, cursor).expect("listing available");
    serde_json::to_value(result).expect("serializable listing")
}

fn token(value: &Value) -> &str {
    let token = value.as_str().expect("opaque token string");
    assert_eq!(token.len(), 48);
    assert!(
        token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'),
        "token differs from the v1 base64url encoding"
    );
    token
}

fn open_v1(token: &str, aad: &[&str]) -> Option<(u32, u32)> {
    let wire = URL_SAFE_NO_PAD.decode(token).ok()?;
    let (nonce, ciphertext) = wire.split_at_checked(12)?;
    let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &KEY).ok()?);
    let aad = serde_json::to_vec(aad).ok()?;
    let mut ciphertext = ciphertext.to_vec();
    let plaintext = key
        .open_in_place(nonce, Aad::from(aad), &mut ciphertext)
        .ok()?;
    let (epoch, uid) = plaintext.split_at_checked(4)?;
    Some((
        u32::from_be_bytes(epoch.try_into().ok()?),
        u32::from_be_bytes(uid.try_into().ok()?),
    ))
}

fn unavailable<T>(result: Result<T, InboxUnavailable>, case: &str) {
    let Err(error) = result else {
        panic!("unexpected disclosure in case {case}");
    };
    assert_eq!(error.to_string(), "Inbox unavailable.", "{case}");
}

#[test]
fn projection_and_body_permission_are_independent() {
    let projection_cases: [(u64, &[ListField], Value); 4] = [
        (LIST_ENABLED, &[], json!({})),
        (
            SUBJECT_AND_READ,
            &[ListField::Subject, ListField::Read],
            json!({"subject": "Fictional newest subject", "read": false}),
        ),
        (
            LIST_ENABLED | 32,
            &[ListField::Preview],
            json!({"preview": "Fictional preview only"}),
        ),
        (
            ALL_LIST_FIELDS,
            &[
                ListField::From,
                ListField::Subject,
                ListField::ReceivedAt,
                ListField::Read,
                ListField::Preview,
            ],
            json!({
                "from": "sender@example.invalid",
                "subject": "Fictional newest subject",
                "receivedAt": "2026-07-03T12:00:00.000Z",
                "read": false,
                "preview": "Fictional preview only",
            }),
        ),
    ];
    for (mask, fields, mut expected_row) in projection_cases {
        let grant = Grant {
            listing: Some(mask),
            ..GRANT
        };
        let source = InboxFixture::new(Some(grant));
        // A noisy provider must not widen requests or disclosures.
        source.reply(EPOCH, vec![newest()], false);
        let result = page(&source, 1, None);
        let reference = token(&result["messages"][0]["reference"]);
        expected_row["reference"] = json!(reference);
        assert!(
            result == json!({"messages": [expected_row]}),
            "wire projection for {mask}"
        );

        let requests = source.requests.borrow();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].limit, 1);
        assert_eq!(requests[0].before, None);
        assert_eq!(requests[0].fields.len(), fields.len());
        assert!(
            fields
                .iter()
                .all(|field| requests[0].fields.contains(field))
        );

        let scope = grant.scope();
        let aad = [
            REFERENCE_PURPOSE,
            grant.owner,
            grant.connection,
            grant.mailbox,
            INBOX,
        ];
        assert_eq!(open_v1(reference, &aad), Some((EPOCH, 74)));
        let wrong_folder_aad = [
            REFERENCE_PURPOSE,
            grant.owner,
            grant.connection,
            grant.mailbox,
            "fictional-archive",
        ];
        assert_eq!(open_v1(reference, &wrong_folder_aad), None);
        let archive_aad = [
            REFERENCE_PURPOSE,
            grant.owner,
            grant.connection,
            grant.mailbox,
            INBOX,
            "mail-folder/v1",
            "fictional-archive",
        ];
        assert_eq!(open_v1(reference, &archive_aad), None);
        assert!(
            scope
                .resolve_body(&KEY, reference, grant.revision, grant.permissions())
                .is_err()
        );
        let body_grant = Grant {
            body: true,
            listing: None,
            ..grant
        };
        let opened = scope
            .resolve_body(&KEY, reference, grant.revision, body_grant.permissions())
            .expect("separately authorized body");
        assert_eq!(opened.key, position(EPOCH, 74));
        let other_scope = Grant {
            connection: "fictional-other-connection",
            ..grant
        }
        .scope();
        assert!(
            other_scope
                .resolve_body(&KEY, reference, grant.revision, body_grant.permissions())
                .is_err()
        );
    }
}

#[test]
fn omitted_provider_fields_and_empty_page_have_no_placeholders() {
    let grant = Grant {
        listing: Some(ALL_LIST_FIELDS),
        ..GRANT
    };
    let source = InboxFixture::new(Some(grant));
    source.reply(EPOCH, vec![older()], false);
    let result = page(&source, 1, None);
    let reference = token(&result["messages"][0]["reference"]);
    assert!(
        result
            == json!({"messages": [{
                "reference": reference,
                "subject": "Fictional older subject",
                "read": true,
            }]}),
        "missing fields must be absent"
    );
    source.reply(EPOCH, vec![], false);
    assert_eq!(page(&source, 1, None), json!({"messages": []}));
}

#[test]
fn rejects_invalid_scope_limit_or_key_before_provider_access() {
    let source = InboxFixture::new(Some(GRANT));
    for folder in ["", "inbox", "INBOX ", "fictional-archive"] {
        unavailable(list_inbox(&source, &KEY, folder, 1, None), "foreign folder");
    }
    for limit in [0, 26, usize::MAX] {
        unavailable(
            list_inbox(&source, &KEY, INBOX, limit, None),
            "invalid page limit",
        );
    }
    for key in [&KEY[..31], &[0x35; 33][..]] {
        unavailable(list_inbox(&source, key, INBOX, 1, None), "wrong key size");
    }
    for grant in [
        None,
        Some(Grant {
            body: true,
            listing: None,
            ..GRANT
        }),
        Some(Grant { owner: "", ..GRANT }),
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
    ] {
        source.grant.set(grant);
        unavailable(
            list_inbox(&source, &KEY, INBOX, 1, None),
            "unusable listing grant",
        );
    }
    assert!(source.requests.borrow().is_empty());

    source.grant.set(Some(GRANT));
    source.reply(EPOCH, (1..=25).rev().map(row).collect(), false);
    assert_eq!(
        page(&source, 25, None)["messages"].as_array().map(Vec::len),
        Some(25)
    );
    assert_eq!(source.requests.borrow()[0].limit, 25);
}

#[test]
fn continuation_stays_below_previous_page_after_new_arrival() {
    let source = InboxFixture::new(Some(GRANT));
    source.set_mailbox(EPOCH, vec![newest(), older(), row(42)]);
    let first = page(&source, 2, None);
    assert_eq!(first["messages"][0]["subject"], "Fictional newest subject");
    assert_eq!(first["messages"][1]["subject"], "Fictional older subject");
    let cursor = token(&first["nextCursor"]);
    let aad = [
        CURSOR_PURPOSE,
        GRANT.owner,
        GRANT.connection,
        GRANT.mailbox,
        INBOX,
        GRANT.revision,
    ];
    assert_eq!(open_v1(cursor, &aad), Some((EPOCH, 58)));

    let arrival = InboxRow {
        uid: 91,
        subject: Some("Fictional later arrival".to_owned()),
        ..InboxRow::default()
    };
    source.set_mailbox(EPOCH, vec![arrival, newest(), older(), row(42)]);
    let second = page(&source, 2, Some(cursor));
    let reference = token(&second["messages"][0]["reference"]);
    assert!(second == json!({"messages": [{"reference": reference}]}));

    let fresh = page(&source, 2, None);
    assert_eq!(fresh["messages"][0]["subject"], "Fictional later arrival");

    let requests = source.requests.borrow();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0].before, None);
    assert_eq!(requests[1].limit, 2);
    assert_eq!(requests[1].before, Some(position(EPOCH, 58)));
    assert_eq!(requests[2].before, None);
}

#[test]
fn cursor_authenticates_the_grant_scope_revision_and_purpose() {
    let source = InboxFixture::new(Some(GRANT));
    source.reply(EPOCH, vec![newest()], true);
    let first = page(&source, 1, None);
    let cursor = token(&first["nextCursor"]);
    let reference = token(&first["messages"][0]["reference"]);

    for foreign in [
        Grant {
            owner: "fictional-other-owner",
            ..GRANT
        },
        Grant {
            connection: "fictional-other-connection",
            ..GRANT
        },
        Grant {
            mailbox: "fictional-other-mailbox",
            ..GRANT
        },
        Grant {
            revision: "fictional-replacement-revision",
            ..GRANT
        },
    ] {
        source.grant.set(Some(foreign));
        unavailable(
            list_inbox(&source, &KEY, INBOX, 1, Some(cursor)),
            "foreign or retired cursor",
        );
    }

    source.grant.set(Some(GRANT));
    let padded = format!("{cursor}=");
    let tampered_prefix = if cursor.starts_with('A') { 'B' } else { 'A' };
    let tampered = format!("{tampered_prefix}{}", &cursor[1..]);
    for invalid in ["", reference, &padded, &tampered, &cursor[..47]] {
        unavailable(
            list_inbox(&source, &KEY, INBOX, 1, Some(invalid)),
            "invalid cursor",
        );
    }
    unavailable(
        list_inbox(&source, &[0x34; 32], INBOX, 1, Some(cursor)),
        "other key",
    );
    assert_eq!(source.requests.borrow().len(), 1);

    assert!(
        GRANT
            .scope()
            .resolve_body(
                &KEY,
                cursor,
                GRANT.revision,
                Grant {
                    body: true,
                    ..GRANT
                }
                .permissions()
            )
            .is_err(),
        "a cursor cannot open a body"
    );
}

#[test]
fn accepts_independent_v1_cursor_and_rejects_authenticated_zero_position() {
    let grant = Grant {
        owner: "fictional-\"owner\"",
        mailbox: "fictional-listing-mailbox-例",
        revision: "fictional\\revision",
        ..GRANT
    };
    let source = InboxFixture::new(Some(grant));
    // Node crypto AES-256-GCM over BE (90210, 74), (0, 74) and (90210, 0).
    // Compact JSON AAD uses the fixture's escaped owner and revision and UTF-8 mailbox.
    let compatible = "AQEBAQEBAQEBAQEBq6oc9wqyY59pp-epx5cO6GMbCm5pbIrD";
    let zero_epoch = "AgICAgICAgICAgICYlf5lLwX5-x6t6vksbDcWfhi5nfxsS2E";
    let zero_uid = "AwMDAwMDAwMDAwMDhlMhqA-fMGi_v_k9o4WohYcRtMvNNahu";
    for invalid in [zero_epoch, zero_uid] {
        unavailable(
            list_inbox(&source, &KEY, INBOX, 1, Some(invalid)),
            "authenticated zero position",
        );
    }
    assert!(source.requests.borrow().is_empty());

    source.reply(EPOCH, vec![older()], false);
    let result = page(&source, 1, Some(compatible));
    let reference = token(&result["messages"][0]["reference"]);
    let aad = [
        REFERENCE_PURPOSE,
        grant.owner,
        grant.connection,
        grant.mailbox,
        INBOX,
    ];
    assert_eq!(open_v1(reference, &aad), Some((EPOCH, 58)));
    assert_eq!(result["messages"][0]["subject"], "Fictional older subject");
    assert_eq!(
        source.requests.borrow()[0].before,
        Some(position(EPOCH, 74))
    );
}

#[test]
fn changed_epoch_withholds_even_a_well_ordered_page() {
    let source = InboxFixture::new(Some(GRANT));
    source.reply(EPOCH, vec![newest()], true);
    let first = page(&source, 1, None);
    let old_cursor = token(&first["nextCursor"]);

    source.reply(NEW_EPOCH, vec![older()], false);
    unavailable(
        list_inbox(&source, &KEY, INBOX, 1, Some(old_cursor)),
        "stale mailbox epoch",
    );

    source.reply(NEW_EPOCH, vec![newest()], true);
    let current = page(&source, 1, None);
    let current_cursor = token(&current["nextCursor"]);
    let fresh_reference = token(&current["messages"][0]["reference"]);
    let aad = [
        REFERENCE_PURPOSE,
        GRANT.owner,
        GRANT.connection,
        GRANT.mailbox,
        INBOX,
    ];
    assert_eq!(open_v1(fresh_reference, &aad), Some((NEW_EPOCH, 74)));

    source.reply(NEW_EPOCH, vec![older()], false);
    let next = page(&source, 1, Some(current_cursor));
    let reference = token(&next["messages"][0]["reference"]);
    assert_eq!(open_v1(reference, &aad), Some((NEW_EPOCH, 58)));
    assert!(
        next == json!({"messages": [{
            "reference": reference,
            "subject": "Fictional older subject",
            "read": true,
        }]})
    );
    let requests = source.requests.borrow();
    assert_eq!(requests[1].before, Some(position(EPOCH, 74)));
    assert_eq!(requests[3].before, Some(position(NEW_EPOCH, 74)));
}

#[test]
fn revoked_or_changed_listing_grant_withholds_page_and_cursor() {
    let changes = [
        None,
        Some(Grant {
            owner: "fictional-other-owner",
            ..GRANT
        }),
        Some(Grant {
            connection: "fictional-other-connection",
            ..GRANT
        }),
        Some(Grant {
            mailbox: "fictional-other-mailbox",
            ..GRANT
        }),
        Some(Grant {
            revision: "fictional-replacement-revision",
            ..GRANT
        }),
        Some(Grant {
            listing: Some(LIST_ENABLED),
            ..GRANT
        }),
        Some(Grant {
            listing: Some(ALL_LIST_FIELDS),
            ..GRANT
        }),
        Some(Grant {
            listing: None,
            ..GRANT
        }),
    ];
    for changed in changes {
        let source = InboxFixture::new(Some(GRANT));
        source.reply(EPOCH, vec![newest()], true);
        source
            .grant_after_read
            .set(GrantAfterRead::Replace(changed));
        unavailable(
            list_inbox(&source, &KEY, INBOX, 1, None),
            "grant changed before provider returned",
        );
        assert_eq!(source.requests.borrow().len(), 1);
    }

    let body_granted = Grant {
        body: true,
        ..GRANT
    };
    let source = InboxFixture::new(Some(body_granted));
    source.reply(EPOCH, vec![newest()], true);
    source
        .grant_after_read
        .set(GrantAfterRead::Replace(Some(GRANT)));
    let result = page(&source, 1, None);
    assert_eq!(result["messages"][0]["subject"], "Fictional newest subject");
    token(&result["nextCursor"]);
}

#[test]
fn malformed_or_missing_provider_page_is_unavailable() {
    let source = InboxFixture::new(Some(GRANT));
    unavailable(
        list_inbox(&source, &KEY, INBOX, 2, None),
        "provider unavailable",
    );

    for (epoch, messages, has_more, case) in [
        (0, vec![newest()], false, "zero mailbox epoch"),
        (EPOCH, vec![row(0)], false, "zero UID"),
        (EPOCH, vec![row(74), row(74)], false, "duplicate UID"),
        (EPOCH, vec![older(), newest()], false, "ascending UIDs"),
        (
            EPOCH,
            vec![row(91), newest(), older()],
            false,
            "oversized provider page",
        ),
        (EPOCH, vec![], true, "empty but more"),
    ] {
        source.reply(epoch, messages, has_more);
        unavailable(list_inbox(&source, &KEY, INBOX, 2, None), case);
    }

    source.reply(EPOCH, vec![newest()], true);
    let first = page(&source, 1, None);
    let cursor = token(&first["nextCursor"]);
    for wrong_uid in [74, 91] {
        source.reply(EPOCH, vec![row(wrong_uid)], false);
        unavailable(
            list_inbox(&source, &KEY, INBOX, 1, Some(cursor)),
            "provider did not continue below UID",
        );
    }
}
