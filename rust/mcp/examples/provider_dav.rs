// SPDX-License-Identifier: AGPL-3.0-only

use std::fs;
use std::io::{self, Read};
use std::process::ExitCode;

use ponsonby_mcp::caldav::{CalDavAccount, CalendarIssue, DiscoveryPolicy, ManagedTask};
use ponsonby_mcp::calendar_membership::Component;
use ponsonby_mcp::event_calendar::{
    EventAccess, EventWindow, availability, parse_event, parse_occurrences, parse_utc_event,
};
use ponsonby_mcp::task_calendar::{CategoryAccess, TaskStatus, parse_managed_task};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde::Deserialize;

const INPUT_LIMIT: u64 = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Expectation {
    port: u16,
    options: Vec<ExpectedChoice>,
    semantic_issues: Vec<String>,
    confirmed_combined: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedChoice {
    collection: String,
    name: String,
    combined: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InventoryExpectation {
    port: u16,
    collection: String,
    appointment: ExpectedMember,
    task: ExpectedMember,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedMember {
    name: String,
    current_etag: String,
    stale_etag: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EventReportExpectation {
    port: u16,
    collection: String,
    event: ExpectedEvent,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedEvent {
    name: String,
    etag: String,
    uid: String,
    task_uid: String,
    start: String,
    end: String,
    start_ms: i64,
    end_ms: i64,
    summary: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskReportExpectation {
    port: u16,
    collection: String,
    task: ExpectedTask,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedTask {
    name: String,
    etag: String,
    uid: String,
    summary: String,
    category: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    username: String,
    password: String,
}

fn load_fixture() -> Option<(Fixture, RootCertStore)> {
    let fixture: Fixture =
        serde_json::from_slice(&fs::read("/fixture/dav-settings.json").ok()?).ok()?;
    if fixture.username != "fixture-owner@example.invalid" {
        return None;
    }
    let ca = fs::read("/fixture/dav-ca.pem").ok()?;
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(&ca).ok()?).ok()?;
    Some((fixture, roots))
}

async fn verify_picker(mut expected: Expectation, account: CalDavAccount<'_>) -> Option<()> {
    let policy = DiscoveryPolicy {
        unrestricted_history: true,
        write: false,
        confirmed_combined: expected.confirmed_combined.as_deref(),
    };
    let mut found = account.discover(policy, || true).await.ok()?;
    let proved_eligibility = if let Some(collection) = expected.confirmed_combined.as_deref() {
        found
            .options
            .iter()
            .any(|choice| choice.collection == collection && choice.combined)
    } else {
        // An empty picker or malformed-row warning alone does not establish
        // recognition of eligibility metadata from stock SOGo.
        found.issues.iter().any(|issue| {
            let name = match issue {
                CalendarIssue::Sharing => "sharing",
                CalendarIssue::FreeBusy => "freeBusy",
                CalendarIssue::Alarms => "alarms",
                CalendarIssue::Notifications => "notifications",
                CalendarIssue::Permissions => "permissions",
                CalendarIssue::Tasks => "tasks",
                CalendarIssue::Metadata | CalendarIssue::Duplicates => return false,
            };
            expected
                .semantic_issues
                .iter()
                .any(|expected| expected == name)
        })
    };
    if !proved_eligibility || found.options.len() != expected.options.len() {
        return None;
    }
    found
        .options
        .sort_by(|a, b| a.collection.cmp(&b.collection));
    expected
        .options
        .sort_by(|a, b| a.collection.cmp(&b.collection));
    found
        .options
        .iter()
        .zip(expected.options)
        .all(|(actual, expected)| {
            actual.collection == expected.collection
                && actual.name == expected.name
                && actual.combined == expected.combined
        })
        .then_some(())
}

async fn verify_inventory(
    expected: InventoryExpectation,
    account: CalDavAccount<'_>,
) -> Option<()> {
    let policy = DiscoveryPolicy {
        unrestricted_history: true,
        write: false,
        confirmed_combined: Some(&expected.collection),
    };
    let snapshot = account
        .inventory(policy, &expected.collection, || true)
        .await
        .ok()?;
    for (member, component) in [
        (expected.appointment, Component::Appointment),
        (expected.task, Component::Task),
    ] {
        if member.current_etag == member.stale_etag
            || snapshot.component(&member.name, &member.current_etag) != Some(component)
            || snapshot
                .component(&member.name, &member.stale_etag)
                .is_some()
        {
            return None;
        }
    }
    Some(())
}

async fn verify_event_report(
    expected: EventReportExpectation,
    account: CalDavAccount<'_>,
) -> Option<()> {
    let policy = DiscoveryPolicy {
        unrestricted_history: true,
        write: false,
        confirmed_combined: Some(&expected.collection),
    };
    let mut calls = 0;
    let result = account
        .event_report(
            policy,
            &expected.collection,
            || true,
            |name, etag, body| {
                calls += 1;
                let event = &expected.event;
                if name != event.name || etag != event.etag || body.contains(&event.task_uid) {
                    return None;
                }
                let (uid, occurrence) = parse_utc_event(body, EventAccess::DetailsWithLocation)?;
                let occurrence = occurrence?;
                let details = occurrence.details?;
                if uid != event.uid
                    || occurrence.start_ms != event.start_ms
                    || occurrence.end_ms != event.end_ms
                    || !occurrence.busy
                    || details.title != event.summary
                    || details.location.is_some()
                {
                    return None;
                }
                // UTC values must keep their instants under a non-UTC calendar default.
                let (uid, occurrence) =
                    parse_event(body, EventAccess::DetailsWithLocation, "America/New_York")?;
                let occurrence = occurrence?;
                let details = occurrence.details?;
                if uid != event.uid
                    || occurrence.start_ms != event.start_ms
                    || occurrence.end_ms != event.end_ms
                    || occurrence.all_day
                    || !occurrence.busy
                    || details.title != event.summary
                    || details.location.is_some()
                {
                    return None;
                }
                let query_start = event.start_ms.checked_add(1)?;
                let query_end = event.end_ms.checked_sub(1)?;
                let window = EventWindow::new(query_start, query_end)?;
                let (uid, occurrences) =
                    parse_occurrences(body, EventAccess::Availability, "America/New_York", window)?;
                let [occurrence] = occurrences.as_slice() else {
                    return None;
                };
                if uid != event.uid
                    || (occurrence.start_ms, occurrence.end_ms) != (event.start_ms, event.end_ms)
                    || occurrence.all_day
                    || !occurrence.busy
                    || occurrence.details.is_some()
                    || availability(window, &occurrences)?.as_slice() != [(query_start, query_end)]
                {
                    return None;
                }
                // Retain the exact wire checks alongside the native projection.
                let body = body
                    .replace("\r\n", "\n")
                    .replace("\n ", "")
                    .replace("\n\t", "");
                let has_task = body.lines().any(|line| line == "BEGIN:VTODO");
                let fields = [
                    "BEGIN:VCALENDAR".to_owned(),
                    "END:VCALENDAR".to_owned(),
                    "BEGIN:VEVENT".to_owned(),
                    "END:VEVENT".to_owned(),
                    "CLASS:PRIVATE".to_owned(),
                    format!("SUMMARY:{}", event.summary),
                    format!("UID:{}", event.uid),
                    format!("DTSTART:{}", event.start),
                    format!("DTEND:{}", event.end),
                ];
                let matches_fixture = fields
                    .iter()
                    .all(|field| body.lines().filter(|line| *line == field.as_str()).count() == 1);
                (!has_task && matches_fixture).then_some(())
            },
        )
        .await
        .ok()?;
    (calls == 1 && result == [()]).then_some(())
}

async fn verify_task_report(
    expected: TaskReportExpectation,
    account: CalDavAccount<'_>,
) -> Option<()> {
    let policy = DiscoveryPolicy {
        unrestricted_history: true,
        write: false,
        confirmed_combined: Some(&expected.collection),
    };
    let task = &expected.task;
    let target = ManagedTask {
        name: &task.name,
        uid: &task.uid,
    };
    let mut calls = 0;
    account
        .task_report(
            policy,
            &expected.collection,
            target,
            || true,
            |name, etag, body| {
                calls += 1;
                if name != task.name || etag != task.etag {
                    return None;
                }
                let (uid, fields) = parse_managed_task(body, CategoryAccess::Granted)?;
                // Keep the probe's native component and privacy checks on the wire fixture.
                let fixture = body
                    .replace("\r\n", "\n")
                    .replace("\n ", "")
                    .replace("\n\t", "");
                let components = fixture
                    .lines()
                    .filter(|line| line.starts_with("BEGIN:") || line.starts_with("END:"));
                let has_expected_components = components.eq([
                    "BEGIN:VCALENDAR",
                    "BEGIN:VTODO",
                    "END:VTODO",
                    "END:VCALENDAR",
                ]);
                let is_private = fixture
                    .lines()
                    .filter(|line| *line == "CLASS:PRIVATE")
                    .count()
                    == 1;
                let has_expected_category = matches!(
                    fields.categories.as_slice(),
                    [category] if category == &task.category
                );
                (has_expected_components
                    && is_private
                    && fields.title == task.summary
                    && fields.status == TaskStatus::Open
                    && fields.due.is_none()
                    && fields.due_time_zone.is_none()
                    && fields.progress.is_none()
                    && has_expected_category)
                    .then_some((uid, ()))
            },
        )
        .await
        .ok()?;
    (calls == 1).then_some(())
}

async fn verify() -> Option<()> {
    let mut input = Vec::new();
    io::stdin().take(INPUT_LIMIT).read_to_end(&mut input).ok()?;
    if u64::try_from(input.len()).ok()? == INPUT_LIMIT {
        return None;
    }
    let (fixture, roots) = load_fixture()?;
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [] => {
            let expected: Expectation = serde_json::from_slice(&input).ok()?;
            let origin = format!("https://fixture.invalid:{}", expected.port);
            let account = fixture_account(&fixture, &roots, &origin, expected.port)?;
            verify_picker(expected, account).await
        }
        [mode] if mode == "inventory" => {
            let expected: InventoryExpectation = serde_json::from_slice(&input).ok()?;
            let origin = format!("https://fixture.invalid:{}", expected.port);
            let account = fixture_account(&fixture, &roots, &origin, expected.port)?;
            verify_inventory(expected, account).await
        }
        [mode] if mode == "event-report" => {
            let expected: EventReportExpectation = serde_json::from_slice(&input).ok()?;
            let origin = format!("https://fixture.invalid:{}", expected.port);
            let account = fixture_account(&fixture, &roots, &origin, expected.port)?;
            verify_event_report(expected, account).await
        }
        [mode] if mode == "task-report" => {
            let expected: TaskReportExpectation = serde_json::from_slice(&input).ok()?;
            let origin = format!("https://fixture.invalid:{}", expected.port);
            let account = fixture_account(&fixture, &roots, &origin, expected.port)?;
            verify_task_report(expected, account).await
        }
        _ => None,
    }
}

fn fixture_account<'a>(
    fixture: &'a Fixture,
    roots: &'a RootCertStore,
    origin: &'a str,
    port: u16,
) -> Option<CalDavAccount<'a>> {
    (port != 0).then_some(CalDavAccount {
        origin,
        port,
        roots,
        username: &fixture.username,
        password: &fixture.password,
    })
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    if verify().await.is_some() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
