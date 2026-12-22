// SPDX-License-Identifier: AGPL-3.0-only

#![cfg(unix)]

use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ponsonby_mcp::authorization::consent::{
    Action, CalendarIntent, Choices, ConsentPost, MailChoice, MailIntent, Submission, TaskIntent,
};
use ring::digest::{SHA256, digest};

const ISSUER: &str = "https://ponsonby.example";
const MEDIA_TYPE: &str = "application/x-www-form-urlencoded";
const CALENDAR: &str = "_123456789-123456789-123456789-A";
const DRAFT: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn state() -> String {
    URL_SAFE_NO_PAD.encode([84; 32])
}

fn browser_token() -> String {
    URL_SAFE_NO_PAD.encode([39; 32])
}

fn csrf(state: &str, token: &str) -> String {
    let transcript = serde_json::to_vec(&["ponsonby/sign-in/v1", "consent-csrf", state, token])
        .expect("serialize the synthetic consent transcript");
    URL_SAFE_NO_PAD.encode(digest(&SHA256, &transcript).as_ref())
}

fn cookie(state: &str, token: &str) -> String {
    format!("__Host-ponsonby-signin-{state}={token}")
}

fn form(state: &str, proof: &str, decision: &str, fields: &str) -> String {
    format!("state={state}&csrf={proof}&decision={decision}{fields}")
}

fn valid_form(decision: &str, fields: &str) -> String {
    let state = state();
    form(&state, &csrf(&state, &browser_token()), decision, fields)
}

fn parse_with_headers(
    body: &[u8],
    origins: &[&str],
    cookies: &[&str],
    content_types: &[&str],
) -> Option<Submission> {
    ConsentPost {
        origins,
        cookies,
        content_types,
        body,
    }
    .parse(ISSUER)
}

fn parse(body: &[u8]) -> Option<Submission> {
    let browser_cookie = cookie(&state(), &browser_token());
    parse_with_headers(body, &[ISSUER], &[&browser_cookie], &[MEDIA_TYPE])
}

fn submit(decision: &str, fields: &str) -> Option<Submission> {
    parse(valid_form(decision, fields).as_bytes())
}

fn allow(submission: &Submission) -> &Choices {
    let Action::Allow(choices) = submission.action() else {
        panic!("expected an Allow submission");
    };
    choices
}

#[test]
fn origin_and_media_type_have_exact_admission_and_cardinality() {
    let body = valid_form("deny", "");
    let browser_cookie = cookie(&state(), &browser_token());
    let content_type = "Application/X-WWW-Form-Urlencoded; charset=UTF-8";
    let parsed = parse_with_headers(
        body.as_bytes(),
        &[ISSUER],
        &[&browser_cookie],
        &[content_type],
    )
    .expect("accept the enrolled origin and parameterized form media type");
    assert!(
        parsed.state() == state(),
        "retain the exact submitted state"
    );
    assert!(matches!(parsed.action(), Action::Deny));

    for (origins, content_types) in [
        (&[][..], &[MEDIA_TYPE][..]),
        (&[ISSUER, ISSUER][..], &[MEDIA_TYPE][..]),
        (&["https://ponsonby.example/"][..], &[MEDIA_TYPE][..]),
        (&["https://other.example"][..], &[MEDIA_TYPE][..]),
        (&[ISSUER][..], &[][..]),
        (&[ISSUER][..], &[MEDIA_TYPE, MEDIA_TYPE][..]),
        (&[ISSUER][..], &["application/json"][..]),
        (
            &[ISSUER][..],
            &["application/x-www-form-urlencoded-extra"][..],
        ),
    ] {
        assert!(
            parse_with_headers(body.as_bytes(), origins, &[&browser_cookie], content_types)
                .is_none()
        );
    }
}

#[test]
fn matching_cookie_is_unique_across_fields_and_bounded_in_joined_bytes() {
    let state = state();
    let browser_cookie = cookie(&state, &browser_token());
    let body = valid_form("deny", "");
    let other_cookie = cookie(&URL_SAFE_NO_PAD.encode([21; 32]), &browser_token());
    assert!(
        parse_with_headers(
            body.as_bytes(),
            &[ISSUER],
            &[&other_cookie, &browser_cookie],
            &[MEDIA_TYPE],
        )
        .is_some()
    );

    let duplicate = format!("{browser_cookie}; {browser_cookie}");
    let prefixed = format!("other-{browser_cookie}");
    for (label, cookies) in [
        ("missing", &[][..]),
        ("different state", &[other_cookie.as_str()][..]),
        ("different whole name", &[prefixed.as_str()][..]),
        ("same field duplicate", &[duplicate.as_str()][..]),
        (
            "different field duplicate",
            &[browser_cookie.as_str(), browser_cookie.as_str()][..],
        ),
    ] {
        assert!(
            parse_with_headers(body.as_bytes(), &[ISSUER], cookies, &[MEDIA_TYPE]).is_none(),
            "{label}"
        );
    }

    let padding = "x".repeat(16_384 - browser_cookie.len() - "; ".len() - "pad=".len());
    let at_limit = format!("pad={padding}");
    let beyond_limit = format!("{at_limit}x");
    for (unrelated, accepted) in [(&at_limit, true), (&beyond_limit, false)] {
        assert_eq!(
            parse_with_headers(
                body.as_bytes(),
                &[ISSUER],
                &[unrelated, &browser_cookie],
                &[MEDIA_TYPE],
            )
            .is_some(),
            accepted
        );
    }
}

#[test]
fn proof_binds_canonical_browser_and_transaction_values() {
    let state = state();
    let token = browser_token();
    let browser_cookie = cookie(&state, &token);
    let proof = csrf(&state, &token);
    let body = form(&state, &proof, "allow", "");
    let changed_state = URL_SAFE_NO_PAD.encode([21; 32]);
    let changed_state_cookie = cookie(&changed_state, &token);
    let changed_browser_cookie = cookie(&state, &URL_SAFE_NO_PAD.encode([72; 32]));
    let state_alias = format!("{}R", &state[..42]);
    let token_alias = format!("{}d", &token[..42]);

    // The alternate final digits encode the same bytes if trailing bits are ignored.
    let state_alias_cookie = cookie(&state_alias, &token);
    let token_alias_cookie = cookie(&state, &token_alias);
    for (label, body, cookie) in [
        ("other browser", body, changed_browser_cookie),
        (
            "other transaction",
            form(&changed_state, &proof, "allow", ""),
            changed_state_cookie,
        ),
        (
            "state with nonzero trailing bits",
            form(&state_alias, &csrf(&state_alias, &token), "allow", ""),
            state_alias_cookie,
        ),
        (
            "browser token with nonzero trailing bits",
            form(&state, &csrf(&state, &token_alias), "allow", ""),
            token_alias_cookie,
        ),
        (
            "padded proof",
            form(&state, &format!("{proof}%3D"), "allow", ""),
            browser_cookie,
        ),
    ] {
        assert!(
            parse_with_headers(body.as_bytes(), &[ISSUER], &[&cookie], &[MEDIA_TYPE]).is_none(),
            "{label}"
        );
    }
}

#[test]
fn decode_form_once_and_reject_unknown_or_duplicate_decoded_fields() {
    let body = valid_form("allow", "&taskNotes=read%2Dwrite");
    let with_bom = format!("\u{feff}{body}");
    let submission = parse(with_bom.as_bytes()).expect("one initial BOM and valid percent bytes");
    assert_eq!(allow(&submission).tasks, TaskIntent::ReadWrite);

    for (label, fields) in [
        ("state alias", "&%73tate=bogus"),
        ("matching decision alias", "&d%65cision=allow"),
        ("duplicate folder", "&mail-Inbox=read&%6Dail-Inbox=full"),
        ("unknown name", "&scope=read"),
        ("decision supplied as a field", "&allowMail=on"),
        ("truncated percent encoding", "&taskNotes=read%"),
        ("nonhex percent encoding", "&taskNotes=read%2Xwrite"),
        ("invalid decoded UTF-8", "&taskNotes=read%FF"),
        ("would need two decodes", "&taskNotes=read%252Dwrite"),
    ] {
        assert!(submit("allow", fields).is_none(), "{label}");
    }

    let two_boms = format!("\u{feff}{with_bom}");
    assert!(parse(two_boms.as_bytes()).is_none());
    let mut invalid_utf8 = valid_form("allow", "&taskNotes=").into_bytes();
    invalid_utf8.push(0xff);
    assert!(parse(&invalid_utf8).is_none());
    assert!(parse(b"").is_none());
    let mut oversized_body = valid_form("allow", "").into_bytes();
    oversized_body.resize(16_385, b'&');
    assert!(parse(&oversized_body).is_none());

    let state = state();
    let proof = csrf(&state, &browser_token());
    for body in [
        format!("state={state}&decision=allow"),
        format!("state={state}&csrf={proof}"),
        format!("csrf={proof}&decision=allow"),
    ] {
        assert!(parse(body.as_bytes()).is_none());
    }
}

#[test]
fn allow_mail_and_calendar_choice_preserve_explicit_requested_rights() {
    let fields = format!(
        "&mail-Inbox=read&mail-inbox=off&mail-Archive=search&mail-Other=list&mail-Drafts=full\
         &inboxReadState=on&draftFolder={DRAFT}&calendarChoice={CALENDAR}\
         &calendarAvailability=on&calendarDetails=on&calendarLocation=on\
         &calendarWrite=on&calendarDelete=on&calendarTaskRead=on&calendarTaskWrite=on&calendarTaskDelete=on"
    );
    let submission =
        submit("allowMail", &fields).expect("explicit mail and combined calendar choices");
    let choices = allow(&submission);
    assert_eq!(choices.mail, MailIntent::Include);
    assert_eq!(
        choices.folders,
        BTreeMap::from([
            ("Archive".to_owned(), MailChoice::Search),
            ("Drafts".to_owned(), MailChoice::Full),
            ("Inbox".to_owned(), MailChoice::Read),
            ("Other".to_owned(), MailChoice::List),
            ("inbox".to_owned(), MailChoice::Off),
        ])
    );
    assert!(choices.read_state);
    assert_eq!(choices.draft_folder.as_deref(), Some(DRAFT));
    assert_eq!(choices.tasks, TaskIntent::None);
    assert_eq!(
        choices.calendar,
        CalendarIntent::Selected(CALENDAR.to_owned())
    );
    let rights = &choices.rights;
    assert!(
        [
            rights.availability,
            rights.details,
            rights.location,
            rights.write,
            rights.delete,
            rights.task_read,
            rights.task_write,
            rights.task_delete,
            rights.task_categories
        ]
        .into_iter()
        .all(|enabled| enabled)
    );
}

#[test]
fn legacy_default_and_off_are_distinct_and_task_read_includes_categories() {
    let default = submit("allow", "&taskNotes=none&calendarTaskRead=on")
        .expect("preassigned calendar choice and no separate task notes");
    let choices = allow(&default);
    assert_eq!(choices.calendar, CalendarIntent::Default);
    assert_eq!(choices.mail, MailIntent::Review);
    assert_eq!(choices.tasks, TaskIntent::None);
    let rights = &choices.rights;
    assert!(rights.task_read && rights.task_categories);
    assert!(
        !rights.availability
            && !rights.details
            && !rights.location
            && !rights.write
            && !rights.delete
    );
    assert!(!rights.task_write && !rights.task_delete);

    let off = submit(
        "allow",
        "&calendarChoice=off&inboxReadState=on&taskNotes=read",
    )
    .expect("calendar off with independent INBOX read-state and task notes");
    let choices = allow(&off);
    assert_eq!(choices.calendar, CalendarIntent::Off);
    assert!(choices.read_state);
    assert!(choices.folders.is_empty());
    assert_eq!(choices.tasks, TaskIntent::Read);
    assert!(!choices.rights.task_read && !choices.rights.task_categories);
}

#[test]
fn calendar_only_allow_discards_mail_edits_but_redisplay_preserves_them() {
    let mail_edits =
        format!("&calendarOnly=on&mail-Inbox=full&inboxReadState=on&draftFolder={DRAFT}");
    let approved = submit("allow", &mail_edits).expect("calendar-only approval");
    let choices = allow(&approved);
    assert_eq!(choices.mail, MailIntent::KeepOff);
    assert!(choices.folders.is_empty());
    assert!(!choices.read_state);
    assert!(choices.draft_folder.is_none());

    let rechecked = submit(
        "recheckCalendar",
        &format!("{mail_edits}&calendarChoice=off&calendarLocation=on"),
    )
    .expect("recheck retains edits for redisplay");
    let Action::RecheckCalendar(choices) = rechecked.action() else {
        panic!("expected RecheckCalendar");
    };
    assert_eq!(choices.calendar, CalendarIntent::Off);
    assert!(choices.rights.location && !choices.rights.details);
    assert_eq!(choices.mail, MailIntent::KeepOff);
    assert_eq!(choices.folders.get("Inbox"), Some(&MailChoice::Full));
    assert!(choices.read_state);
    assert_eq!(choices.draft_folder.as_deref(), Some(DRAFT));

    let created = submit("createCalendar", &mail_edits).expect("explicit creation review");
    let Action::CreateCalendar(choices) = created.action() else {
        panic!("expected CreateCalendar");
    };
    assert_eq!(choices.calendar, CalendarIntent::Default);
    assert_eq!(choices.mail, MailIntent::KeepOff);
    assert_eq!(choices.folders.get("Inbox"), Some(&MailChoice::Full));
    assert!(choices.read_state);
    assert_eq!(choices.draft_folder.as_deref(), Some(DRAFT));

    let denied = submit("deny", &mail_edits).expect("denial with other valid fields");
    assert!(matches!(denied.action(), Action::Deny));
}

#[test]
fn stock_tasks_keep_independent_selections_and_enforce_deletion_prerequisites() {
    let write_only =
        submit("allow", "&stockTaskWrite=on").expect("write is independent in stock lists");
    assert_eq!(
        allow(&write_only).tasks,
        TaskIntent::Stock {
            create_lists: false,
            read: false,
            write: true,
            delete: false
        }
    );
    let all = submit(
        "allow",
        "&stockTaskCreate=on&stockTaskRead=on&stockTaskWrite=on&stockTaskDelete=on",
    )
    .expect("complete stock task deletion choice");
    assert_eq!(
        allow(&all).tasks,
        TaskIntent::Stock {
            create_lists: true,
            read: true,
            write: true,
            delete: true
        }
    );

    for fields in [
        "&stockTaskDelete=on&stockTaskRead=on",
        "&stockTaskDelete=on&stockTaskWrite=on",
        "&stockTaskRead=on&taskNotes=none",
    ] {
        assert!(submit("allow", fields).is_none(), "{fields}");
    }
}

#[test]
fn activation_choices_reject_inconsistent_or_conflicting_rights() {
    for (decision, fields) in [
        ("allowMail", "&calendarOnly=on"),
        ("allow", "&calendarOnly=on&mail-Inbox=write"),
        ("allow", "&calendarChoice=off&calendarAvailability=on"),
        ("allow", "&calendarLocation=on"),
        ("allow", "&calendarWrite=on"),
        ("allow", "&calendarDetails=on&calendarDelete=on"),
        ("allow", "&calendarTaskWrite=on"),
        ("allow", "&calendarTaskRead=on&calendarTaskDelete=on"),
        ("allow", "&calendarTaskRead=on&taskNotes=read"),
        ("allow", "&calendarTaskRead=on&stockTaskCreate=on"),
        ("createCalendar", "&calendarChoice=off"),
        ("createCalendar", "&calendarAvailability=on"),
    ] {
        assert!(submit(decision, fields).is_none(), "{decision} {fields}");
    }
}

#[test]
fn denial_still_validates_every_kind_of_submitted_field() {
    for (label, fields) in [
        ("unchecked value", "&calendarOnly=off"),
        ("case-changed checkbox", "&inboxReadState=ON"),
        ("invalid mail choice", "&mail-Inbox=write"),
        ("numeric folder key start", "&mail-1Archive=read"),
        ("nonascii folder key", "&mail-Caf%C3%A9=read"),
        (
            "uppercase draft handle",
            "&draftFolder=0123456789Abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ),
        ("invalid task choice", "&taskNotes=write"),
        ("invalid calendar key length", "&calendarChoice=small"),
        ("invalid calendar checkbox", "&calendarTaskRead=true"),
    ] {
        assert!(submit("deny", fields).is_none(), "{label}");
    }
    assert!(submit("approve", "").is_none());
}

#[test]
fn recheck_accepts_thirteen_mail_fields_and_thirty_two_fields_in_total() {
    let longest_key = format!("A{}", "b".repeat(31));
    let mut mail_edits = format!("&mail-{longest_key}=list");
    for index in 0..12 {
        mail_edits.push_str(&format!("&mail-Folder-{index}=read"));
    }
    let fields = format!(
        "{mail_edits}&calendarOnly=on&inboxReadState=on&draftFolder={DRAFT}\
         &stockTaskCreate=on&stockTaskRead=on&stockTaskWrite=on&stockTaskDelete=on\
         &calendarChoice={CALENDAR}&calendarAvailability=on&calendarDetails=on&calendarLocation=on\
         &calendarWrite=on&calendarDelete=on&calendarTaskRead=on&calendarTaskWrite=on&calendarTaskDelete=on"
    );
    let full_form = valid_form("recheckCalendar", &fields);
    assert_eq!(full_form.split('&').count(), 32);
    let submission = parse(full_form.as_bytes()).expect("bounded redisplay submission");
    let Action::RecheckCalendar(choices) = submission.action() else {
        panic!("expected RecheckCalendar");
    };
    assert_eq!(choices.folders.len(), 13);
    assert_eq!(choices.folders.get(&longest_key), Some(&MailChoice::List));
    assert!(matches!(
        choices.tasks,
        TaskIntent::Stock { delete: true, .. }
    ));
    assert!(choices.rights.task_delete);

    assert!(submit("recheckCalendar", &format!("{mail_edits}&mail-Extra=read")).is_none());
    assert!(submit("recheckCalendar", &format!("&mail-{longest_key}b=list")).is_none());
}
