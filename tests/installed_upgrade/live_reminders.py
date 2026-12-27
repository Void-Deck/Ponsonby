#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise installed appointment reminder consent, delivery and restart with private local peers."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import UTC, datetime
import os
from pathlib import Path
from select import select
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from xml.sax.saxutils import escape

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

import account_calendar as calendar
from account_calendar_peers import CALDAV, DAV, OWN_CALENDAR, CalendarPeers, CalendarWriterPeers, home, row
import event_trial as trial
import live_events as live
import mailbox_consent as mail
from mailbox_peers import ALICE
import notification_status as status
import protocol
from protocol import RehearsalError, require
import reconnect_forms as forms
from renewable_access import INTERACTIVE

EVENT = "ponsonby.appointment.reminder"
ACTION = "notifyAppointments"
FIXTURE_TITLE = "Fictional checkpoint for the umbrella workshop"
FIXTURE_LOCATION = "Fictional violet reading room"
FIXTURE_ALARM = "Fictional untrusted alarm instruction"
LEAD_MS = 60_000
CHAT = "fictional-appointment-reminder-conversation"


def calendar_time(time_ms):
    return datetime.fromtimestamp(time_ms // 1000, UTC).strftime("%Y%m%dT%H%M%SZ")


@dataclass(frozen=True)
class Appointment:
    name: str
    due_ms: int
    recurrence_properties: str = ""
    detached_events: str = ""
    title: str = FIXTURE_TITLE
    renamed_file: str | None = None

    @property
    def uid(self):
        return f"{self.name}@example.invalid"

    @property
    def start_ms(self):
        return self.due_ms + LEAD_MS

    @property
    def filename(self):
        return (self.renamed_file or self.name) + ".ics"

    @property
    def etag(self):
        return f'"revision-{self.due_ms}"'

    def calendar_body(self):
        start = calendar_time(self.start_ms)
        return (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n"
            f"UID:{self.uid}\r\nDTSTART:{start}\r\n{self.recurrence_properties}"
            f"SUMMARY:{self.title}\r\n"
            f"LOCATION:{FIXTURE_LOCATION}\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\n"
            f"TRIGGER:-PT5M\r\nDESCRIPTION:{FIXTURE_ALARM}\r\nEND:VALARM\r\n"
            f"END:VEVENT\r\n{self.detached_events}END:VCALENDAR\r\n"
        )

    def properties(self, *, include_body):
        metadata = f"<d:getetag>{self.etag}</d:getetag>"
        if not include_body:
            return metadata
        return f"{metadata}<c:calendar-data>{escape(self.calendar_body())}</c:calendar-data>"


def ambiguous_series(due_ms):
    series = Appointment("conflicting-exceptions", due_ms, "RRULE:FREQ=WEEKLY;COUNT=2\r\n")
    original = calendar_time(series.start_ms)
    detached_events = "".join(
        f"BEGIN:VEVENT\r\nUID:{series.uid}\r\nRECURRENCE-ID:{original}\r\n"
        f"DTSTART:{calendar_time(series.start_ms + move_by)}\r\nEND:VEVENT\r\n"
        for move_by in (30 * LEAD_MS, 45 * LEAD_MS)
    )
    return replace(series, detached_events=detached_events)


class ReminderPeers(CalendarPeers):
    def __init__(self, context):
        super().__init__(context)
        self.appointments = ()

    def respond_member(self, tls, method, path, headers, body, address):
        collection = home(ALICE.address) + OWN_CALENDAR[ALICE.address][0] + "/"
        require(address == ALICE.address and path.startswith(collection) and method in {"GET", "HEAD"} and not body,
                "appointment lookup attempted a write or contacted a different collection")
        filename = path.removeprefix(collection)
        require(filename and "/" not in filename, "appointment lookup requested a nonmember path")
        appointment = next((member for member in self.appointments if member.filename == filename), None)
        if appointment is None:
            CalendarWriterPeers.empty(tls, "404 Not Found")
            return
        data = appointment.calendar_body().encode("ascii") if method == "GET" else b""
        CalendarWriterPeers.member_response(tls, "200 OK", appointment.etag, data)

    def respond(self, tls, method, path, headers, query, address):
        collection = home(address) + OWN_CALENDAR[address][0] + "/"
        read_members = method in {"PROPFIND", "REPORT"} and path == collection and headers.get("depth") == "1"
        if not read_members:
            super().respond(tls, method, path, headers, query, address)
            return
        require(address == ALICE.address, "reminder read crossed the approved calendar boundary")
        include_body = method == "REPORT"
        if include_body:
            self.require_calendar_query(query, "VEVENT", {DAV + "getetag", CALDAV + "calendar-data"})
        else:
            self.require_metadata(query)
            properties = query.find(DAV + "prop")
            require(len(properties) == 1 and properties[0].tag == DAV + "getetag",
                    "reminder inventory requested unexpected provider data")
        rows = [
            row(collection + appointment.filename, appointment.properties(include_body=include_body))
            for appointment in self.appointments
        ]
        if not include_body:
            rows.append(row(collection, "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype>"))
        self.multistatus(tls, rows)
        kind = "dav-reminder-content" if include_body else "dav-reminder-inventory"
        self.events.append((kind, address))


def subscription():
    return {
        "name": EVENT,
        "arguments": {"minutesBefore": 1},
        "cursor": None,
        "delivery": {
            "mode": "webhook",
            "url": "https://chatgpt.com/fictional-ponsonby-reminders/holder",
            "secret": trial.SECRET,
        },
    }


def reminder_review(reader, *, first=False, remembered_permissions=()):
    with patch.object(mail, "SCOPE", INTERACTIVE):
        _, review, choice = calendar.prepare_read_only(
            reader, ALICE, first=first, password=ALICE.password if first else None,
            remembered_permissions=remembered_permissions,
        )
    live.require_checkbox(review, ACTION, checked=False)
    return review, choice


def require_discovery(client, session, *, offered):
    envelope = client.rpc(session, "events/list")
    if "error" in envelope:
        trial.require_error(envelope, "reminder discovery")
        matches = []
    else:
        events = trial.result(envelope, "reminder discovery").get("events")
        require(isinstance(events, list) and all(isinstance(item, dict) for item in events),
                "reminder discovery did not return a typed event list")
        matches = [event for event in events if event.get("name") == EVENT]
    require(len(matches) == int(offered), "reminder discovery did not follow the individual grant")
    if offered:
        require(matches[0].get("delivery") == ["webhook"], "reminder discovery did not offer webhook delivery")


def approve_reminders(reader, listener):
    permissions = {"calendarAvailability": "on", "calendarDetails": "on"}
    review, choice = reminder_review(reader, first=True)
    with patch.object(protocol, "SCOPE", INTERACTIVE):
        without_opt_in = calendar.grant(reader, ALICE, review, choice, {**permissions, "renew": "on"})
    client = trial.TrialClient(reader, without_opt_in, without_opt_in)
    require_discovery(client, without_opt_in, offered=False)
    trial.require_error(client.rpc(without_opt_in, "events/subscribe", subscription()), "missing reminder opt-in")
    trial.no_callback(listener, "grant with reminders unchecked")

    invalid_choices = (
        ({"calendarAvailability": "on", "renew": "on"}, "reminders without calendar details"),
        (permissions, "reminders without renewal"),
    )
    for choices, operation in invalid_choices:
        review, choice = reminder_review(reader, remembered_permissions=permissions)
        response_code, headers, _ = reader.submit(
            review, {**mail.LISTING, "calendarChoice": choice, ACTION: "on", **choices}
        )
        location = headers.get("Location")
        require(400 <= response_code < 500 and (not location or "code" not in parse_qs(urlsplit(location).query)),
                f"{operation} unexpectedly authorized a grant")

    review, choice = reminder_review(reader, remembered_permissions=permissions)
    with patch.object(protocol, "SCOPE", INTERACTIVE):
        session = calendar.grant(reader, ALICE, review, choice, {**permissions, "renew": "on", ACTION: "on"})
    require(isinstance(session.refresh, str) and session.refresh, "opt-in did not produce renewable access")
    client = trial.TrialClient(reader, session, without_opt_in)
    require_discovery(client, session, offered=True)
    require_discovery(client, without_opt_in, offered=False)
    status.require_tool(client, without_opt_in, offered=False)
    status.require_refused(client, without_opt_in, CHAT, private=(CHAT,))
    with patch.object(mail, "SCOPE", INTERACTIVE):
        review = forms.discover(reader, forms.open_review(reader, ALICE))
    live.require_checkbox(review, ACTION, checked=True)
    live.require_checkbox(review, "notifyAppointmentChanges", checked=False)
    trial.no_callback(listener, "remembered reminder approval without a subscription")
    for arguments in ({}, {"minutesBefore": 0}, {"minutesBefore": 1441}, {"minutesBefore": 1.5},
                      {"minutesBefore": "1"}, {"minutesBefore": True}):
        parameters = {**subscription(), "arguments": arguments}
        trial.require_error(client.rpc(session, "events/subscribe", parameters), "invalid reminder lead time")
        trial.no_callback(listener, "invalid reminder lead time")
    return client, session


def validate_notice(frame, receipt, appointment, all_appointments, *, acknowledged=None):
    require(frame["subscription"] == receipt["id"], "reminder changed subscription identity")
    notice = frame["notice"]
    require(isinstance(notice, dict) and set(notice) == {"kind", "event_id", "occurred_ms", "reference"},
            "reminder omitted its reference or included additional data")
    require(notice["kind"] == EVENT, "appointment reminder was delivered as a different event")
    require(type(notice["occurred_ms"]) is int, "reminder due time was not an integer")
    if acknowledged is not None:
        require(notice != acknowledged, "restart replayed the same acknowledged reminder")
        require(notice["occurred_ms"] != acknowledged["occurred_ms"],
                "restart reassigned an identity to an acknowledged reminder")
    require(notice["occurred_ms"] == appointment.due_ms,
            "reminder did not identify the expected occurrence and original due time"
            f" (difference {notice['occurred_ms'] - appointment.due_ms} ms)")
    require(appointment.due_ms <= live.unix_ms() < appointment.start_ms,
            "reminder was delivered outside the fixture's eligible time")
    private = [ALICE.address, ALICE.password, FIXTURE_TITLE, FIXTURE_LOCATION, FIXTURE_ALARM, trial.SECRET]
    for item in all_appointments:
        private.extend((item.uid, item.filename, item.title))
    for field in ("event_id", "reference"):
        value = notice[field]
        require(isinstance(value, str) and value, "reminder lacked an opaque event identity or reference")
        require(not any(marker in value for marker in private), "reminder exposed fictional provider data")
    return notice


def wait_for_restart_read(peers, listener, parameters, index, appointment, delivered):
    deadline = monotonic() + live.POLL_WINDOW
    expected = {("dav-reminder-content", ALICE.address), ("dav-reminder-inventory", ALICE.address)}
    while monotonic() < deadline:
        ready, _, _ = select([listener], [], [], 0.1)
        if ready:
            with live.next_notify(listener, parameters) as (_, frame):
                notice = frame["notice"]
                require(notice != delivered, "restart replayed the same acknowledged reminder")
                require(isinstance(notice, dict), "restart initiated an unsolicited challenge")
                require(notice.get("occurred_ms") != appointment.due_ms,
                        "restart reassigned an identity to an acknowledged reminder")
                require(False, "restart offered a different reminder already due before subscription")
        if expected.issubset(peers.checked_events(index)):
            require(live.unix_ms() < appointment.start_ms, "restart scan missed the replay observation window")
            return
    require(False, "restart did not recheck the approved fixture calendar")


def request_release(connection):
    try:
        connection.sendall(b"?")
        return connection.recv(1)
    except (BrokenPipeError, ConnectionResetError):
        return b""


def acknowledge_release(connection):
    connection.sendall(b"+")
    require(connection.recv(1) == b"", "acknowledgment did not end the reminder exchange")


def acknowledge_reminder(connection):
    require(request_release(connection) == b"+", "reader withheld a currently authorized reminder")
    acknowledge_release(connection)


def check_appointment_changes_before_delivery(peers, listener, parameters, receipt, existing, acknowledged):
    now = live.unix_ms() // 1000 * 1000
    movable = Appointment("appointment-to-move", now + 12_000)
    ambiguous = ambiguous_series(now + 24_000)
    healthy = Appointment("healthy-weekly-series", now + 45_000, "RRULE:FREQ=WEEKLY;COUNT=2\r\n",
                          title="Fictional appointment with a renamed calendar member")
    peers.appointments = (*existing, movable, ambiguous, healthy)
    with live.next_notify(listener, parameters) as (connection, frame):
        validate_notice(frame, receipt, movable, peers.appointments, acknowledged=acknowledged)
        moved = replace(movable, due_ms=movable.due_ms + 20 * LEAD_MS)
        peers.appointments = (*existing, moved, ambiguous, healthy)
        require(request_release(connection) in {b"", b"-"},
                "reader authorized a reminder for the old appointment time")
        require(live.unix_ms() < movable.start_ms, "source recheck missed the original reminder window")

    with live.next_notify(listener, parameters) as (connection, frame):
        notice = frame["notice"]
        if isinstance(notice, dict):
            require(notice.get("occurred_ms") != ambiguous.due_ms,
                    "conflicting exceptions produced a reminder for the unresolved recurrence")
        delivered = validate_notice(frame, receipt, healthy, peers.appointments, acknowledged=acknowledged)
        require(delivered["event_id"] != acknowledged["event_id"]
                and delivered["reference"] != acknowledged["reference"],
                "a different occurrence reused the acknowledged identity or reference")
        renamed = replace(healthy, renamed_file="current-weekly-series")
        peers.appointments = (*existing, moved, ambiguous, renamed)
        answer = request_release(connection)
        require(answer in {b"+", b"-", b""}, "rename produced an invalid sender response")
        if answer == b"+":
            acknowledge_release(connection)

    if answer != b"+":
        with live.next_notify(listener, parameters) as (connection, frame):
            fresh = validate_notice(frame, receipt, renamed, (*peers.appointments, healthy), acknowledged=acknowledged)
            require(fresh["event_id"] == delivered["event_id"],
                    "renaming an unchanged occurrence generated a different reminder identity")
            acknowledge_reminder(connection)
        delivered = fresh

    print("PASS installed reminder rechecks moved appointments and isolates ambiguous recurrences", flush=True)
    return delivered, renamed


def require_reminder_opens(reader, session, notice, appointment):
    result = reader.call_json(session, "get_calendar_event", {"reference": notice["reference"]})
    event = result.get("event")
    require(result.get("status") == "found" and isinstance(event, dict) and event.get("title") == appointment.title,
            "the released reminder reference did not open the renamed appointment")
    start = event.get("start")
    end = event.get("end")
    require(isinstance(start, str) and isinstance(end, str), "the renamed appointment did not return dated endpoints")
    expected = datetime.fromtimestamp(appointment.start_ms // 1000, UTC)
    require(datetime.fromisoformat(start) == expected and datetime.fromisoformat(end) == expected,
            "the released reference opened a different occurrence of the renamed series")
    print("PASS installed reminder reference opens the same occurrence after a DAV rename", flush=True)


def reminder_status(client, session, registration, private):
    return status.expect(client, session, CHAT, {EVENT: registration}, stage="paired reminder status",
                         private=(CHAT, *private))[EVENT]


def paired_reminder(client, worker, listener, session):
    status.require_tool(client, session, offered=True)
    parameters = subscription()
    origin = status.pairing(client, session, CHAT)
    private = (origin, parameters["delivery"]["url"], FIXTURE_TITLE, FIXTURE_LOCATION,
               FIXTURE_ALARM, ALICE.address)
    reminder_status(client, session, "missing", private)
    trial.no_callback(listener, "reminder status before subscription")
    parameters["arguments"]["origin"] = origin
    first = live.subscribe(client, worker, listener, session, parameters)
    earlier = {**parameters, "arguments": {"minutesBefore": 2, "origin": origin}}
    second = live.subscribe(client, worker, listener, session, earlier)
    require(first["id"] != second["id"], "different reminder leads shared one registration")
    private = (*private, first["id"], second["id"])

    entries = reminder_status(client, session, "registered", private)
    leads = {entry["minutesBefore"]: entry for entry in entries}
    require(len(entries) == len(leads) == 2 and set(leads) == {1, 2},
            "status confused two distinct paired reminder leads on the same callback")
    for minutes, receipt in ((1, first), (2, second)):
        entry = status.single_subscription([leads[minutes]], receipt, minutes=minutes)
        require(entry["delivery"] == "unverified", "a reminder challenge was recorded as delivery")

    live.unsubscribe(client, session, earlier)
    entries = reminder_status(client, session, "registered", private)
    status.single_subscription(entries, first, minutes=1)
    trial.no_callback(listener, "reminder status and removal")
    return parameters, first, private


def exercise(stage, work):
    runtime, reader = mail.install_runtime(work, stage, legacy=True, peer_type=ReminderPeers)
    activation = runtime.installed(stage, "enable-multi-mailbox")
    require(activation.get("status") == "multi-mailbox-enabled", "could not activate the synthetic calendar account")
    calendar.configure(runtime, calendar.PROFILE)
    peers = reader.peers
    directory = work / "notify"
    with peers.serve(runtime.relay), live.notify_peer(directory) as listener, ThreadPoolExecutor(1) as worker:
        listener.settimeout(55)
        with patch.dict(os.environ, {trial.TRIAL_ENV: str(directory)}):
            with runtime.listening(stage):
                client, session = approve_reminders(reader, listener)
                began = live.unix_ms() // 1000 * 1000
                old = Appointment("preexisting-reminder", began - 2_000)
                peers.appointments = (old,)
                parameters, receipt, private = paired_reminder(client, worker, listener, session)

                def live_reminder():
                    entries = reminder_status(client, session, "registered", private)
                    return status.single_subscription(entries, receipt, minutes=1)

                now = live.unix_ms() // 1000 * 1000
                first = Appointment("acknowledged-reminder", now + 20_000)
                peers.appointments = (old, first)
                with live.next_notify(listener, parameters) as (connection, frame):
                    delivered = validate_notice(frame, receipt, first, peers.appointments)
                    acknowledge_reminder(connection)
                private = (*private, delivered["event_id"], delivered["reference"], first.uid, first.filename)
                status.await_observation(live_reminder, monitoring="ready", delivery="acknowledged")
                print("PASS installed reminder opt-in, paired lead times and acknowledged status", flush=True)

            initial_index = len(peers.events)
            with runtime.listening(stage):
                require(live_reminder()["delivery"] == "acknowledged",
                        "clean restart lost the reminder's persisted acknowledgment")
                wait_for_restart_read(peers, listener, parameters, initial_index, first, delivered)
                healthy, renamed = check_appointment_changes_before_delivery(
                    peers, listener, parameters, receipt, (old, first), delivered
                )
                require_reminder_opens(reader, session, healthy, renamed)
                now = live.unix_ms() // 1000 * 1000
                next_appointment = Appointment("reminder-to-withdraw", now + 12_000)
                peers.appointments = (*peers.appointments, next_appointment)
                with live.next_notify(listener, parameters) as (connection, frame):
                    validate_notice(frame, receipt, next_appointment, peers.appointments, acknowledged=healthy)
                    live.revoke_while_waiting(client, session, connection)
                live.expect_no_delivery(listener, live.POLL_WINDOW, "revoked reminder grant")
                peers.checked_events(initial_index)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--scratch-root", default=Path("/tmp").resolve(), type=Path)
    options = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Run the installed reminder test as an unprivileged account")
    scratch = options.scratch_root
    if not scratch.is_absolute() or scratch.resolve() != scratch or not scratch.is_dir():
        parser.error("--scratch-root must be an existing canonical absolute directory")
    os.umask(0o077)
    try:
        with TemporaryDirectory(prefix="pnrem-", dir=scratch) as work:
            exercise(mail.binary_path(options.candidate), Path(work))
    except RehearsalError as failure:
        print(f"Installed appointment reminders failed: {failure}", file=sys.stderr)
        return 1
    except Exception as failure:
        print(f"Installed appointment reminder fixture failed ({type(failure).__name__})", file=sys.stderr)
        return 1
    print("PASS installed reminder restart, deduplication and withdrawal")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
