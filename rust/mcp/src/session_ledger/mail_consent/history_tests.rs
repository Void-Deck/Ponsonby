// SPDX-License-Identifier: AGPL-3.0-only

use super::calendar::{CalendarEvidence, ReviewedCalendar};
use super::review::{BrowserMail, MailReview, initial_record, withdraw_suggestions};
use super::{VerifiedMail, read};
use crate::inbox_grants::InboxGrants;
use crate::session_ledger::calendar_consent::CalendarPermissions;
use rusqlite::{Connection, Transaction, params};
use std::collections::BTreeMap;

const MAIL_KEY: [u8; 32] = [0x2b; 32];
const ENROLLMENT: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const SESSION: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA";
const REVISION: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const NEW_REVISION: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const CALENDAR_ID: &str = "11111111111111111111111111111111";
const OTHER_ID: &str = "22222222222222222222222222222222";
const SCOPE: &str = "ponsonby.inbox.interactive offline_access";

#[test]
fn holder_calendar_deletion_history_tracks_exchanged_choices_after_withdrawal() {
    let mut db = Connection::open_in_memory().unwrap();
    db.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
    db.execute_batch(include_str!("../schema.sql")).unwrap();
    db.execute_batch(include_str!("../accounts/migrate.sql"))
        .unwrap();
    db.execute_batch(include_str!("../accounts/tables.sql"))
        .unwrap();
    db.execute(
        "INSERT INTO mail_consent (singleton, record) VALUES (1, ?1)",
        [initial_record(&MAIL_KEY).unwrap()],
    )
    .unwrap();

    let calendar = evidence("Appointments", "calendar1");
    let other = evidence("Other appointments", "calendar2");
    let verified = [
        (&calendar, CALENDAR_ID.to_owned()),
        (&other, OTHER_ID.to_owned()),
    ];

    let transaction = db.transaction().unwrap();
    let mut holder = browser_mail(&transaction);
    let review = review_calendars(&holder, &transaction, 1, REVISION, &verified);
    assert_deletion_history(&review, CALENDAR_ID, false);
    let grant = calendar.grant(appointment_rights(true));
    holder
        .confirm(
            review,
            &BTreeMap::new(),
            false,
            REVISION,
            "a".repeat(64),
            None,
        )
        .unwrap();
    holder
        .confirm_calendar(&transaction, 1, Some(grant), true)
        .unwrap();
    holder.save(&transaction, &MAIL_KEY).unwrap();

    // The session row exists at successful exchange and is bound to this policy revision.
    transaction
        .execute(
            "INSERT INTO session (session_id, grant_hash, scope, expires_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![SESSION, REVISION, SCOPE, 1000],
        )
        .unwrap();
    let mut holder = browser_mail(&transaction);
    holder.activate(&transaction, 2, SESSION).unwrap();
    holder.save(&transaction, &MAIL_KEY).unwrap();
    transaction.commit().unwrap();

    let transaction = db.transaction().unwrap();
    assert_session_deletion(&transaction, true);
    let mut holder = browser_mail(&transaction);
    let review = review_calendars(&holder, &transaction, 3, REVISION, &verified);
    assert_deletion_history(&review, CALENDAR_ID, true);
    assert_deletion_history(&review, OTHER_ID, false);
    let revised = review_calendars(&holder, &transaction, 3, NEW_REVISION, &verified);
    assert_deletion_history(&revised, CALENDAR_ID, false);

    let grant = calendar.grant(appointment_rights(false));
    holder
        .confirm(
            review,
            &BTreeMap::new(),
            false,
            REVISION,
            "b".repeat(64),
            None,
        )
        .unwrap();
    holder
        .confirm_calendar(&transaction, 3, Some(grant), true)
        .unwrap();
    holder.save(&transaction, &MAIL_KEY).unwrap();
    transaction.commit().unwrap();

    let transaction = db.transaction().unwrap();
    assert_session_deletion(&transaction, false);
    let holder = browser_mail(&transaction);
    let review = review_calendars(&holder, &transaction, 4, REVISION, &verified);
    assert_deletion_history(&review, CALENDAR_ID, true);
    assert_deletion_history(&review, OTHER_ID, false);
    withdraw_suggestions(&transaction, &MAIL_KEY, SESSION).unwrap();
    transaction.commit().unwrap();

    let transaction = db.transaction().unwrap();
    let holder = browser_mail(&transaction);
    let review = review_calendars(&holder, &transaction, 5, REVISION, &verified);
    assert_deletion_history(&review, CALENDAR_ID, false);
}

fn appointment_rights(delete: bool) -> CalendarPermissions {
    CalendarPermissions {
        availability: false,
        details: true,
        location: false,
        write: true,
        delete,
        task_read: false,
        task_write: false,
        task_delete: false,
        task_categories: false,
    }
}

fn evidence(name: &str, collection: &str) -> CalendarEvidence {
    CalendarEvidence {
        name: name.to_owned(),
        ceiling: appointment_rights(true),
        enrollment: ENROLLMENT.to_owned(),
        collection: collection.to_owned(),
        combined: false,
        requires_creation_claim: false,
        stock: None,
    }
}

fn browser_mail(transaction: &Transaction<'_>) -> BrowserMail {
    read(transaction, &MAIL_KEY)
        .unwrap()
        .expect("the migrated mail record exists")
        .into_browser_mail(false, true, None)
        .expect("the migrated original holder can review calendar access")
}

fn review_calendars(
    holder: &BrowserMail,
    transaction: &Transaction<'_>,
    now: i64,
    revision: &str,
    calendars: &[(&CalendarEvidence, String)],
) -> MailReview {
    let no_inbox = InboxGrants::decode(false, None, None, None).unwrap();
    let mut review = holder
        .review(
            transaction,
            now,
            revision,
            &no_inbox,
            &VerifiedMail::default(),
        )
        .unwrap();
    holder.add_calendar_review(revision, &mut review, calendars);
    review
}

fn calendar_named<'a>(review: &'a MailReview, id: &str) -> &'a ReviewedCalendar {
    review
        .calendar
        .as_ref()
        .expect("the holder can select a verified calendar")
        .calendars
        .iter()
        .find(|calendar| calendar.id == id)
        .expect("the verified calendar is offered")
}

fn assert_deletion_history(review: &MailReview, id: &str, previously_granted: bool) {
    let calendar = calendar_named(review, id);
    assert!(
        !calendar.selected.delete,
        "appointment deletion requires a fresh choice"
    );
    assert!(
        !calendar.selected.task_delete,
        "task deletion requires a fresh choice"
    );
    assert_eq!(
        calendar.previously_approved_deletion.appointments,
        previously_granted
    );
    assert!(
        !calendar.previously_approved_deletion.tasks,
        "task deletion was never granted"
    );
}

fn assert_session_deletion(transaction: &Transaction<'_>, can_delete: bool) {
    let saved = read(transaction, &MAIL_KEY)
        .unwrap()
        .expect("the migrated mail record exists");
    let (_, rights) = saved.inbox_consent(SESSION, REVISION, false);
    let calendar = rights
        .calendar
        .expect("the active session retains the calendar");
    assert!(
        calendar.details,
        "the existing session retains appointment reading"
    );
    assert_eq!(
        calendar.delete, can_delete,
        "the existing session's effective deletion right"
    );
}
