#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise saved appointment references during an installed reminder check."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
import os
from pathlib import Path
from select import select
import sys
from tempfile import TemporaryDirectory
from threading import Event, Lock
from unittest.mock import patch
from uuid import uuid4

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

import account_calendar as calendar
from account_calendar_peers import CalendarWriterPeers
import event_trial as trial
import live_events as live
from live_reminders import ACTION, acknowledge_reminder, require_discovery, subscription
import mailbox_consent as mail
from mailbox_peers import BOB
import protocol
from protocol import RehearsalError, require
from renewable_access import INTERACTIVE

GET = "get_calendar_event"
SEARCH = "search_calendar_events"
DELETE = "delete_calendar_event"
TARGET = "Fictional umbrella workshop"
CONTROL = "Fictional compass workshop"
CHANGING = "Fictional telescope workshop"
REVISED = "Fictional revised telescope workshop"
BARRIER_SECONDS = 4
RESPONSE_OBSERVATION_SECONDS = 1
REMINDER_DELAY_SECONDS = 20
REFUSED_READ = "dav-fixture-read-unavailable"


class ReminderWritePeers(CalendarWriterPeers):
    def __init__(self, context):
        super().__init__(context)
        self.read_lock = Lock()
        self.next_read = None
        self.dav_requests = 0
        self.delete_requests = []
        self.lose_delete_response = None
        self.fail_calendar_reads = False

    def accept(self, listener, name, protocol, stop):
        if name != "https":
            super().accept(listener, name, protocol, stop)
            return
        # A held DAV response must not prevent the peer from serving a separate exchange.
        accept_connection = super().accept
        with ThreadPoolExecutor(max_workers=3) as workers:
            futures = [workers.submit(accept_connection, listener, name, protocol, stop) for _ in range(3)]
            for future in futures:
                future.result()

    def dav(self, tls, line, stream):
        with self.read_lock:
            self.dav_requests += 1
        super().dav(tls, line, stream)

    @contextmanager
    def hold_next_calendar_read(self):
        started, release, released = Event(), Event(), Event()
        with self.read_lock:
            require(self.next_read is None, "a calendar read was already armed")
            self.next_read = started, release, released
        try:
            yield started, release, released
        finally:
            release.set()
            with self.read_lock:
                if not started.is_set():
                    self.next_read = None

    def respond(self, tls, method, path, headers, query, address):
        if (address == self.managed_address and path == self.created and headers.get("depth") == "1"
                and method in {"PROPFIND", "REPORT"}):
            if self.fail_calendar_reads:
                self.refuse_read(tls, address)
                return
            with self.read_lock:
                held, self.next_read = self.next_read, None
                if held is not None:
                    held[0].set()
            if held is not None:
                _, release, released = held
                allowed = release.wait(BARRIER_SECONDS)
                released.set()
                require(allowed, "fixture did not release the reminder read within its deadline")
        super().respond(tls, method, path, headers, query, address)

    def respond_member(self, tls, method, path, headers, body, address):
        if (self.fail_calendar_reads and method in {"GET", "HEAD"} and address == self.managed_address
                and path in self.members):
            self.refuse_read(tls, address)
            return
        if method == "DELETE":
            match = headers.get("if-match")
            self.delete_requests.append((path, match))
            member = self.members.get(path)
            require(address == self.managed_address and self.private and not body and match is not None,
                    "deletion targeted the wrong calendar or omitted its precondition")
            if member is not None and match != member.etag:
                self.empty(tls, "412 Precondition Failed")
                return
            if path == self.lose_delete_response:
                require(member is not None, "the lost-response delete did not target an existing appointment")
                del self.members[path]
                self.deleted[path] = member.kind
                self.lose_delete_response = None
                self.events.append(("dav-delete-unknown-VEVENT", address))
                return
        super().respond_member(tls, method, path, headers, body, address)

    def refuse_read(self, tls, address):
        self.events.append((REFUSED_READ, address))
        self.empty(tls, "503 Service Unavailable")

    def member_path(self, title):
        summary = f"SUMMARY:{title}".encode("ascii")
        matches = [path for path, member in self.members.items() if summary in member.body.splitlines()]
        require(len(matches) == 1, "provider did not store exactly one appointment with the fictional title")
        return matches[0]


def grant(reader):
    with patch.object(mail, "SCOPE", INTERACTIVE):
        _, review, _ = calendar.prepare(reader, BOB, first=True, password=BOB.password)
    review = calendar.create_task_calendar(reader, review, account=BOB, task_writes=True)
    flags = ("calendarAvailability", "calendarDetails", "calendarWrite", "calendarDelete",
             "calendarTaskRead", "calendarTaskWrite", ACTION)
    require(all(calendar.checkbox_offered(review.controls, flag) for flag in flags),
            "managed calendar did not offer appointment/reminder access and managed tasks")
    choices = {flag: "on" for flag in flags}
    with patch.object(protocol, "SCOPE", INTERACTIVE):
        session = calendar.grant(reader, BOB, review, review.controls.choice_for("Ponsonby"),
                                 {**choices, "renew": "on"})
    tools = reader.rpc(session.access, "tools/list").get("tools")
    require(isinstance(tools, list) and {GET, SEARCH, DELETE} <= {entry.get("name") for entry in tools},
            "the approved session lacks appointment details or deletion")
    return session


def call(reader, session, tool, arguments, *, on_sent=None):
    envelope = reader.call_envelope(session, tool, arguments, on_sent=on_sent)
    result = envelope.get("result")
    require(isinstance(result, dict), f"{tool} did not return an appointment outcome")
    return reader.tool_json(result)


def save(reader, session, title, times):
    result = call(reader, session, "save_calendar_event", {**times, "title": title, "requestId": str(uuid4())})
    require(result.get("status") == "saved", "the managed calendar did not save the fictional appointment")
    return calendar.item_revision(result.get("event"), title)


def call_during_reminder(reader, session, tool, arguments):
    with reader.peers.hold_next_calendar_read() as (started, release, released):
        # No other foreground request is pending when the background check reaches the peer.
        require(started.wait(live.WAIT), "active subscription did not read the approved managed calendar")

        def after_send(connection):
            require(not released.is_set(), "the reminder read ended before the appointment request was sent")
            # Observe an immediate response if one is ready. A serialized service can wait for release.
            select([connection], [], [], RESPONSE_OBSERVATION_SECONDS)
            release.set()

        result = call(reader, session, tool, arguments, on_sent=after_send)
        require(released.wait(BARRIER_SECONDS), "the reminder read did not resume after the overlapping request")
        return result


def check_open(reader, session, saved, title, operation, *, during_reminder=False):
    fetch = call_during_reminder if during_reminder else call
    result = fetch(reader, session, GET, {"reference": saved["reference"]})
    require(result.get("status") == "found", f"{operation} did not find the same appointment")
    opened = calendar.item_revision(result.get("event"), title)
    require(opened["revision"] == saved["revision"], f"{operation} changed the original revision")


def search(reader, session, title, window):
    result = call(reader, session, SEARCH, {"query": title, **window})
    events = result.get("events")
    require(result.get("status") == "listed" and isinstance(events, list),
            "appointment search did not return a result list")
    return events


def check_provider_read_failure(reader, session, saved):
    peers = reader.peers
    start = len(peers.events)
    peers.fail_calendar_reads = True
    try:
        outcome = call(reader, session, GET, {"reference": saved["reference"]})
    finally:
        peers.fail_calendar_reads = False
    require((REFUSED_READ, peers.managed_address) in peers.checked_events(start),
            "the provider failure control did not reach the approved synthetic DAV calendar")
    require(outcome == {"status": "unavailable"}, "a temporary provider failure did not report sanitized unavailability")
    check_open(reader, session, saved, TARGET, "opening after the provider recovered")


def check_limited_approval(reader, saved):
    with patch.object(mail, "SCOPE", INTERACTIVE):
        _, review, _ = calendar.prepare(reader, BOB)
    require(calendar.checkbox_offered(review.controls, "calendarAvailability"),
            "the same managed calendar did not offer availability")
    choice = review.controls.choice_for("Ponsonby")
    with patch.object(protocol, "SCOPE", INTERACTIVE):
        limited = calendar.grant(reader, BOB, review, choice, {"calendarAvailability": "on", "renew": "on"})
    tools = reader.rpc(limited.access, "tools/list").get("tools")
    require(isinstance(tools, list), "the limited approval did not return a tool list")
    names = {entry.get("name") for entry in tools}
    require(calendar.AVAILABILITY in names and GET not in names,
            "the limited approval did not separate availability from appointment details")

    before = reader.peers.dav_requests
    reader.denied_call(limited, GET, {"reference": saved["reference"]}, unavailable_status=True)
    require(reader.peers.dav_requests == before, "the denied appointment read reached the synthetic DAV provider")
    print("PASS availability-only approval refused the saved reference before contacting DAV", flush=True)


def check_search_window(reader, session, saved, bounds):
    matches = search(reader, session, TARGET, bounds)
    require(len(matches) == 1, "the unchanged appointment did not appear exactly once in the search window")
    found = calendar.item_revision(matches[0], TARGET)
    require(found["revision"] == saved["revision"], "search changed the unchanged appointment revision")
    check_open(reader, session, found, TARGET, "opening a search reference")


def acknowledge_target_reminder(listener, parameters, receipt, due, start):
    with live.next_notify(listener, parameters) as (connection, frame):
        notice = frame["notice"]
        require(frame["subscription"] == receipt["id"] and isinstance(notice, dict)
                and notice.get("kind") == parameters["name"], "the target reminder did not reach its subscription")
        require(notice.get("occurred_ms") == int(due.timestamp()) * 1000,
                "the callback did not belong to the target appointment's due time")
        require(due <= datetime.now(UTC) < start, "the reminder arrived outside its eligible window")
        reference = notice.get("reference")
        require(isinstance(reference, str) and reference, "the callback did not carry an appointment reference")
        acknowledge_reminder(connection)
        return reference


def check_lost_response(reader, session, peers, saved, window):
    path = peers.member_path(CHANGING)
    original = peers.members[path]
    revised = replace(original, etag='"revised-fictional-appointment"',
                      body=original.body.replace(CHANGING.encode("ascii"), REVISED.encode("ascii")))
    peers.members[path] = revised
    initial_requests = len(peers.delete_requests)
    outcome = call(reader, session, DELETE, saved)
    require(outcome.get("status") == "conflict", "a changed provider revision did not stop deletion")
    stale_requests = peers.delete_requests[initial_requests:]
    require(peers.members.get(path) == revised and stale_requests in ([], [(path, original.etag)]),
            "refusing the stale revision changed provider state or repeated a conditional request")

    matching = search(reader, session, REVISED, window)
    require(len(matching) == 1, "the revised appointment did not appear exactly once")
    fresh = calendar.item_revision(matching[0], REVISED)
    require(fresh["revision"] != saved["revision"], "search did not return the changed provider revision")
    before_unknown = len(peers.delete_requests)
    peers.lose_delete_response = path
    outcome = call(reader, session, DELETE, fresh)
    require(outcome.get("status") == "unknown", "an interrupted deletion did not report its unknown outcome")
    require(path not in peers.members, "lost-response fixture did not commit the provider write")
    require(search(reader, session, REVISED, window) == [], "provider readback still found the deleted appointment")
    require(peers.delete_requests[before_unknown:] == [(path, revised.etag)],
            "the service repeated a deletion whose response was lost")
    print("PASS changed revisions stop deletion and a lost response never repeats a provider write", flush=True)


def window(start, end):
    return {"start": utc_timestamp(start), "end": utc_timestamp(end)}


def utc_timestamp(instant):
    return instant.strftime("%Y-%m-%dT%H:%M:%SZ")


def exercise(stage, work):
    runtime, reader = calendar.install_tasks(stage, work, ReminderWritePeers, task_writes=True)
    peers = reader.peers
    directory = work / "notify"
    parameters = subscription()
    with (peers.serve(runtime.relay), live.notify_peer(directory) as listener,
          ThreadPoolExecutor(max_workers=1) as worker, patch.dict(os.environ, {trial.TRIAL_ENV: str(directory)}),
          runtime.listening(stage)):
        session = grant(reader)
        client = trial.TrialClient(reader, session, session)
        require_discovery(client, session, offered=True)

        later = datetime.now(UTC).replace(microsecond=0) + timedelta(hours=1)
        later_end = later + timedelta(minutes=20)
        later_times = window(later, later_end)
        later_search = window(later - timedelta(minutes=5), later_end + timedelta(minutes=5))
        control = save(reader, session, CONTROL, later_times)
        changing = save(reader, session, CHANGING, later_times)

        due = datetime.now(UTC).replace(microsecond=0) + timedelta(seconds=REMINDER_DELAY_SECONDS)
        start = due + timedelta(minutes=parameters["arguments"]["minutesBefore"])
        end = start + timedelta(minutes=20)
        windows = (window(start - timedelta(minutes=5), end + timedelta(minutes=5)),
                   window(start - timedelta(minutes=15), end + timedelta(minutes=30)))
        saved = save(reader, session, TARGET, window(start, end))
        target_path = peers.member_path(TARGET)
        target_etag = peers.members[target_path].etag
        control_path = peers.member_path(CONTROL)
        original_control = peers.members[control_path]
        check_open(reader, session, saved, TARGET, "opening before subscription")
        check_provider_read_failure(reader, session, saved)

        for bounds in windows:
            check_search_window(reader, session, saved, bounds)

        receipt = live.subscribe(client, worker, listener, session, parameters)
        require(datetime.now(UTC) < due, "subscription setup missed the target appointment's due time")
        check_open(reader, session, saved, TARGET, "opening during a reminder read", during_reminder=True)

        listener.settimeout(REMINDER_DELAY_SECONDS + 2 * live.POLL_WINDOW)
        reminder = acknowledge_target_reminder(listener, parameters, receipt, due, start)
        check_open(reader, session, {**saved, "reference": reminder}, TARGET, "opening the delivered reminder")
        check_open(reader, session, saved, TARGET, "opening the saved reference after reminder delivery")
        check_search_window(reader, session, saved, windows[1])
        outcome = call_during_reminder(reader, session, DELETE, saved)
        require(outcome.get("status") == "deleted", "the unchanged appointment was not deleted during a reminder read")

        require(peers.delete_requests == [(target_path, target_etag)] and target_path not in peers.members,
                "foreground deletion did not make exactly one conditional write to the intended appointment")
        trial.no_callback(listener, "the acknowledged target and later appointments")
        live.unsubscribe(client, session, parameters)
        require(search(reader, session, TARGET, windows[0]) == [], "the deleted appointment reappeared in search")
        check_open(reader, session, control, CONTROL, "opening the unaffected appointment")
        print("PASS the original saved reference opens, searches and deletes across reminder delivery", flush=True)

        check_lost_response(reader, session, peers, changing, later_search)
        require(peers.members == {control_path: original_control}, "deletion affected another calendar member")
        check_limited_approval(reader, control)
        peers.checked_events(0)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--scratch-root", default=Path("/tmp").resolve(), type=Path)
    options = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Run the installed appointment test as an unprivileged account")
    scratch = options.scratch_root
    if not scratch.is_absolute() or scratch.resolve() != scratch or not scratch.is_dir():
        parser.error("--scratch-root must be an existing canonical absolute directory")
    os.umask(0o077)
    try:
        with TemporaryDirectory(prefix="pncal-", dir=scratch) as work:
            exercise(mail.binary_path(options.candidate), Path(work))
    except RehearsalError as failure:
        parser.exit(1, f"Installed appointment overlap failed: {failure}\n")
    except OSError as failure:
        parser.exit(1, f"Installed appointment fixture failed ({type(failure).__name__})\n")


if __name__ == "__main__":
    main()
