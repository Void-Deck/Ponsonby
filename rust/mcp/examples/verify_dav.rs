// SPDX-License-Identifier: AGPL-3.0-only
#![forbid(unsafe_code)]

// The raw DAV client, TLS forwarding witness, and SMTP sink belong only to this fixture.
#[path = "provider_fixture/dav_wire.rs"]
mod dav_wire;
mod provider_fixture;

use std::fs::{self, File};
use std::io::{Read, Write};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use dav_wire::{CALDAV, DAV, HOME, MailSink, Proxy, Request, Response};
use provider_fixture::{Check, Stage, bounded, entry, probe, require};
use roxmltree::Document;
use serde_json::{Value, json};

const USERNAME: &str = "fixture-owner@example.invalid";
const CALENDAR: &str = "Ponsonby fixture";
const TASK_NAME: &str = "task.ics";
const EVENT_NAME: &str = "appointment.ics";
const EVENT_UID: &str = "ponsonbyDisposableNativeEvent@example.invalid";
const START: &str = "20261123T140000Z";
const END: &str = "20261123T143000Z";
const START_MS: i64 = 1_795_442_400_000;
const END_MS: i64 = START_MS + 30 * 60 * 1000;
const RESOURCE_TYPE: &str =
    r#"<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/></D:prop></D:propfind>"#;
const SETTINGS: &str = r#"
<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"
                  xmlns:I="urn:inverse:params:xml:ns:inverse-dav">
  <D:set><D:prop>
    <C:schedule-calendar-transp><C:transparent/></C:schedule-calendar-transp>
    <I:calendar-show-alarms>true</I:calendar-show-alarms>
    <I:notify-on-personal-modifications>false</I:notify-on-personal-modifications>
    <I:notify-on-external-modifications>false</I:notify-on-external-modifications>
    <I:notify-user-on-personal-modifications>false</I:notify-user-on-personal-modifications>
  </D:prop></D:set>
</D:propertyupdate>"#;
const SETTINGS_READBACK: &str = r#"
<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"
            xmlns:I="urn:inverse:params:xml:ns:inverse-dav">
  <D:prop>
    <D:displayname/><C:schedule-calendar-transp/><C:supported-calendar-component-set/>
    <I:calendar-show-alarms/><I:notify-on-personal-modifications/>
    <I:notify-on-external-modifications/><I:notify-user-on-personal-modifications/>
  </D:prop>
</D:propfind>"#;
const INVERSE: &str = "urn:inverse:params:xml:ns:inverse-dav";

struct CalendarComponent {
    kind: &'static str,
    name: &'static str,
    other_name: &'static str,
}

const TASK: CalendarComponent = CalendarComponent {
    kind: "VTODO",
    name: TASK_NAME,
    other_name: EVENT_NAME,
};
const EVENT: CalendarComponent = CalendarComponent {
    kind: "VEVENT",
    name: EVENT_NAME,
    other_name: TASK_NAME,
};

struct Dav {
    authorization: String,
    port: u16,
}

impl Dav {
    fn request(&self, method: &str, path: &str, depth: &str, body: &str) -> Check<Response> {
        dav_wire::direct(
            method,
            path,
            self.port,
            &[
                ("authorization", &self.authorization),
                ("content-type", "application/xml; charset=utf-8"),
                ("depth", depth),
            ],
            body,
        )
    }

    fn put(&self, path: &str, body: &str, prior_etag: Option<&str>) -> Check<()> {
        let (condition, value) =
            prior_etag.map_or(("if-none-match", "*"), |etag| ("if-match", etag));
        let result = dav_wire::direct(
            "PUT",
            path,
            self.port,
            &[
                ("authorization", &self.authorization),
                ("content-type", "text/calendar; charset=utf-8"),
                (condition, value),
            ],
            body,
        )?;
        let allowed: &[_] = if prior_etag.is_some() {
            &[200, 204]
        } else {
            &[201]
        };
        require(allowed.contains(&result.status), "DAV_CONDITIONAL_PUT")
    }

    fn report(
        &self,
        path: &str,
        component: &CalendarComponent,
        uid: Option<&str>,
        expected_fields: &[&str],
        other_uid: &str,
    ) -> Check<String> {
        const STAGE: &str = "DAV_INDEPENDENT_REPORT";
        let CalendarComponent {
            kind,
            name,
            other_name,
        } = *component;
        let constraint = uid.map_or_else(String::new, |uid| format!(
            r#"<C:prop-filter name="UID"><C:text-match collation="i;octet">{uid}</C:text-match></C:prop-filter>"#,
        ));
        let xml = format!(
            r#"<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
                <D:prop><D:getetag/><C:calendar-data/></D:prop>
                <C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="{kind}">{constraint}</C:comp-filter>
                </C:comp-filter></C:filter></C:calendar-query>"#,
        );
        let response = self.request("REPORT", path, "1", &xml)?;
        let document = xml_response(&response, STAGE)?;
        let body = std::str::from_utf8(&response.body).stage(STAGE)?;
        require(
            !body.contains(other_name) && !body.contains(other_uid),
            STAGE,
        )?;
        let rows: Vec<_> = document
            .root_element()
            .children()
            .filter(|node| node.has_tag_name((DAV, "response")))
            .collect();
        let [row] = rows.as_slice() else {
            return Err(STAGE);
        };
        let href = row
            .children()
            .find(|node| node.has_tag_name((DAV, "href")))
            .and_then(|node| node.text())
            .ok_or(STAGE)?;
        require(href.ends_with(&format!("/{name}")), STAGE)?;
        let properties = row
            .children()
            .find(|node| node.has_tag_name((DAV, "propstat")))
            .ok_or(STAGE)?;
        let status = properties
            .children()
            .find(|node| node.has_tag_name((DAV, "status")))
            .and_then(|node| node.text())
            .ok_or(STAGE)?;
        require(status.split_ascii_whitespace().nth(1) == Some("200"), STAGE)?;
        let values = properties
            .children()
            .find(|node| node.has_tag_name((DAV, "prop")))
            .ok_or(STAGE)?;
        let content = values
            .children()
            .find(|node| node.has_tag_name((CALDAV, "calendar-data")))
            .and_then(|node| node.text())
            .ok_or(STAGE)?;
        let content = content
            .replace("\r\n", "\n")
            .replace("\n ", "")
            .replace("\n\t", "");
        for item in expected_fields {
            require(
                content.lines().filter(|line| line == item).count() == 1,
                STAGE,
            )?;
        }
        let actual_components: Vec<_> = content
            .lines()
            .filter(|line| line.starts_with("BEGIN:") || line.starts_with("END:"))
            .collect();
        require(
            actual_components
                == [
                    "BEGIN:VCALENDAR",
                    &format!("BEGIN:{kind}"),
                    &format!("END:{kind}"),
                    "END:VCALENDAR",
                ],
            STAGE,
        )?;
        let etag = values
            .children()
            .find(|node| node.has_tag_name((DAV, "getetag")))
            .and_then(|node| node.text())
            .ok_or(STAGE)?;
        require(
            !etag.is_empty() && etag.len() <= 256 && !etag.contains(['\r', '\n']),
            STAGE,
        )?;
        Ok(etag.to_owned())
    }
}

fn xml_response<'a>(response: &'a Response, stage: &'static str) -> Check<Document<'a>> {
    require(response.status == 207, stage)?;
    Document::parse(std::str::from_utf8(&response.body).stage(stage)?).stage(stage)
}

fn random_bytes<const N: usize>() -> Check<[u8; N]> {
    let mut entropy = [0; N];
    File::open("/dev/urandom")
        .stage("DAV_FIXTURE_ID")?
        .read_exact(&mut entropy)
        .stage("DAV_FIXTURE_ID")?;
    Ok(entropy)
}

fn fixture_id() -> Check<String> {
    Ok(format!(
        "check-{}",
        random_bytes::<12>()?
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
    ))
}

fn ready(dav: &Dav) -> Check<()> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match dav.request("PROPFIND", HOME, "0", RESOURCE_TYPE) {
            Ok(response) if response.status == 207 => return Ok(()),
            Ok(response) if !matches!(response.status, 502 | 503) => {
                return Err("DAV_READY_STATUS");
            }
            _ => (),
        }
        require(Instant::now() < deadline, "DAV_READY_TIMEOUT")?;
        thread::sleep(Duration::from_millis(250));
    }
}

fn calendar(component: &str, properties: &[&str]) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Ponsonby Fixture//Provider Check//EN\r\n\
         BEGIN:{component}\r\nDTSTAMP:20261122T120000Z\r\nCLASS:PRIVATE\r\n{}\r\n\
         END:{component}\r\nEND:VCALENDAR\r\n",
        properties.join("\r\n"),
    )
}

fn task_properties(title: &str, uid: &str) -> [String; 3] {
    [
        format!("UID:{uid}"),
        format!("SUMMARY:{title}"),
        "STATUS:NEEDS-ACTION".to_owned(),
    ]
}

fn event_properties(title: &str) -> [String; 4] {
    [
        format!("UID:{EVENT_UID}"),
        format!("SUMMARY:{title}"),
        format!("DTSTART:{START}"),
        format!("DTEND:{END}"),
    ]
}

fn expect_task(
    dav: &Dav,
    path: &str,
    title: &str,
    categories: &str,
    exact: bool,
    uid: &str,
) -> Check<String> {
    let properties = task_properties(title, uid);
    let expected_categories = format!("CATEGORIES:{categories}");
    let mut expected = vec![
        "CLASS:PRIVATE",
        properties[0].as_str(),
        properties[1].as_str(),
    ];
    if exact {
        expected.push(&expected_categories);
    }
    dav.report(path, &TASK, exact.then_some(uid), &expected, EVENT_UID)
}

fn expect_event(dav: &Dav, path: &str, title: &str, task_uid: &str) -> Check<String> {
    let properties = event_properties(title);
    let mut expected = vec!["CLASS:PRIVATE"];
    expected.extend(properties.iter().map(String::as_str));
    dav.report(path, &EVENT, None, &expected, task_uid)
}

fn task(title: &str, categories: &str, uid: &str) -> String {
    let properties = task_properties(title, uid);
    let categories = format!("CATEGORIES:{categories}");
    let mut fields: Vec<_> = properties.iter().map(String::as_str).collect();
    fields.push(&categories);
    calendar("VTODO", &fields)
}

fn event(title: &str) -> String {
    let properties = event_properties(title);
    calendar("VEVENT", &properties.each_ref().map(String::as_str))
}

fn native(
    proxy: &Proxy,
    mode: &[&str],
    script: &[Request],
    input: Value,
    stage: &'static str,
) -> Check<()> {
    proxy.script(script)?;
    probe(
        "/probe/dav",
        mode,
        Duration::from_secs(17),
        stage,
        |mut writer, reader| {
            writer
                .write_all(input.to_string().as_bytes())
                .stage(stage)?;
            drop(writer);
            require(bounded(reader, 1024).stage(stage)?.is_empty(), stage)
        },
    )?;
    proxy.complete()
}

fn privacy(dav: &Dav, path: &str) -> Check<()> {
    const STAGE: &str = "DAV_PRIVACY";
    let change = dav.request("PROPPATCH", path, "0", SETTINGS)?;
    let change = xml_response(&change, STAGE)?;
    let readback = dav.request("PROPFIND", path, "0", SETTINGS_READBACK)?;
    let readback = xml_response(&readback, STAGE)?;
    let changed = change
        .descendants()
        .filter(|node| node.has_tag_name((DAV, "propstat")))
        .collect::<Vec<_>>();
    require(
        !changed.is_empty()
            && changed.iter().all(|node| {
                node.children()
                    .find(|node| node.has_tag_name((DAV, "status")))
                    .and_then(|node| node.text())
                    .is_some_and(|status| status.split_ascii_whitespace().nth(1) == Some("200"))
            }),
        STAGE,
    )?;
    for (namespace, name, expected_text) in [
        (DAV, "displayname", Some(CALENDAR)),
        (CALDAV, "schedule-calendar-transp", None),
        (CALDAV, "supported-calendar-component-set", None),
        (INVERSE, "calendar-show-alarms", Some("true")),
        (INVERSE, "notify-on-personal-modifications", Some("false")),
        (INVERSE, "notify-on-external-modifications", Some("false")),
        (
            INVERSE,
            "notify-user-on-personal-modifications",
            Some("false"),
        ),
    ] {
        let nodes: Vec<_> = readback
            .descendants()
            .filter(|node| node.has_tag_name((namespace, name)))
            .collect();
        let [found] = nodes.as_slice() else {
            return Err(STAGE);
        };
        if let Some(text) = expected_text {
            let value = found.text().map(str::trim);
            // DAV implementations may serialize boolean values in either XML Schema form.
            let numeric =
                (text == "true" && value == Some("1")) || (text == "false" && value == Some("0"));
            require(value == Some(text) || numeric, STAGE)?;
        }
        if name == "schedule-calendar-transp" {
            require(
                found
                    .children()
                    .any(|node| node.has_tag_name((CALDAV, "transparent"))),
                STAGE,
            )?;
        }
        if name == "supported-calendar-component-set" {
            for component in ["VEVENT", "VTODO"] {
                require(
                    found.children().any(|node| {
                        node.has_tag_name((CALDAV, "comp"))
                            && node.attribute("name") == Some(component)
                    }),
                    STAGE,
                )?;
            }
        }
    }
    Ok(())
}

fn verify() -> Check<()> {
    let config = fs::read("/fixture/dav-settings.json").stage("DAV_FIXTURE")?;
    let fixture: Value = serde_json::from_slice(&config).stage("DAV_FIXTURE")?;
    let password = fixture["password"].as_str().ok_or("DAV_FIXTURE")?;
    require(
        fixture["username"] == USERNAME
            && password.len() == 48
            && password.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "DAV_FIXTURE",
    )?;
    let authorization = format!(
        "Basic {}",
        STANDARD.encode(format!("{USERNAME}:{password}"))
    );
    // Managed tasks require a generated 32-byte UID encoded as unpadded base64url.
    let task_uid = URL_SAFE_NO_PAD.encode(random_bytes::<32>()?);
    let id = fixture_id()?;
    let path = format!("{HOME}{id}/");
    let proxy = Proxy::start(path.clone(), &task_uid, authorization.clone())?;
    let port = proxy.port();
    let dav = Dav {
        authorization,
        port,
    };
    let sink = MailSink::start()?;
    sink.calibrate()?;
    ready(&dav)?;
    let create = format!(
        r#"<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
           <D:set><D:prop><D:displayname>{CALENDAR}</D:displayname></D:prop></D:set></C:mkcalendar>"#,
    );
    let response = dav.request("MKCALENDAR", &path, "0", &create)?;
    require(response.status == 201, "DAV_CREATE")?;
    let mail_before = sink.counts()?;
    let task_path = format!("{path}{TASK_NAME}");
    let event_path = format!("{path}{EVENT_NAME}");
    dav.put(
        &task_path,
        &task("Fictional task", "Cars,Trips", &task_uid),
        None,
    )?;
    dav.put(&event_path, &event("Fictional appointment"), None)?;
    let initial_task = expect_task(&dav, &path, "Fictional task", "Cars,Trips", true, &task_uid)?;
    require(
        initial_task == expect_task(&dav, &path, "Fictional task", "", false, &task_uid)?,
        "DAV_TASK_LIST_ETAG",
    )?;
    let initial_event = expect_event(&dav, &path, "Fictional appointment", &task_uid)?;
    dav.put(
        &task_path,
        &task("Edited task", "Trips", &task_uid),
        Some(&initial_task),
    )?;
    dav.put(
        &event_path,
        &event("Edited appointment"),
        Some(&initial_event),
    )?;
    let edited_task = expect_task(&dav, &path, "Edited task", "Trips", true, &task_uid)?;
    let edited_event = expect_event(&dav, &path, "Edited appointment", &task_uid)?;
    require(
        edited_task != initial_task && edited_event != initial_event,
        "DAV_REVISIONS",
    )?;
    thread::sleep(Duration::from_millis(400));
    require(sink.counts()? == mail_before, "DAV_SMTP_OBSERVATION")?;

    native(
        &proxy,
        &[],
        &[Request::Home],
        json!({
            "port": port, "options": [], "confirmed_combined": null,
            "semantic_issues": ["sharing", "freeBusy", "alarms", "notifications", "permissions", "tasks"],
        }),
        "DAV_PICKER_UNCONFIRMED",
    )?;
    privacy(&dav, &path)?;
    native(
        &proxy,
        &[],
        &[Request::Home],
        json!({
            "port": port, "options": [{"collection": id, "name": CALENDAR, "combined": true}],
            "confirmed_combined": id, "semantic_issues": [],
        }),
        "DAV_PICKER_CONFIRMED",
    )?;
    native(
        &proxy,
        &["inventory"],
        &[
            Request::Home,
            Request::EventMetadata,
            Request::TaskMetadata,
            Request::Inventory,
            Request::Home,
        ],
        json!({
            "port": port, "collection": id,
            "appointment": {"name": EVENT_NAME, "current_etag": edited_event, "stale_etag": initial_event},
            "task": {"name": TASK_NAME, "current_etag": edited_task, "stale_etag": initial_task},
        }),
        "DAV_NATIVE_INVENTORY",
    )?;
    native(
        &proxy,
        &["event-report"],
        &[
            Request::Home,
            Request::EventContent,
            Request::TaskMetadata,
            Request::Inventory,
            Request::Home,
        ],
        json!({
            "port": port, "collection": id,
            "event": {"name": EVENT_NAME, "etag": edited_event, "uid": EVENT_UID, "task_uid": task_uid,
                      "start": START, "end": END, "start_ms": START_MS, "end_ms": END_MS, "summary": "Edited appointment"},
        }),
        "DAV_NATIVE_EVENT",
    )?;
    native(
        &proxy,
        &["task-report"],
        &[
            Request::Home,
            Request::TaskMetadata,
            Request::TaskContent,
            Request::Home,
        ],
        json!({
            "port": port, "collection": id,
            "task": {"name": TASK_NAME, "etag": edited_task, "uid": task_uid, "summary": "Edited task", "category": "Trips"},
        }),
        "DAV_NATIVE_TASK",
    )?;

    require(
        dav.request("DELETE", &path, "0", "")?.status == 204,
        "DAV_DELETE",
    )?;
    require(
        dav.request("PROPFIND", &path, "0", RESOURCE_TYPE)?.status == 404,
        "DAV_ABSENCE",
    )
}

fn main() -> ExitCode {
    entry(verify)
}
