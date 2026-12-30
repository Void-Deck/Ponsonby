#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Check installed task and appointment change feeds with disposable OAuth and CalDAV peers."""

from argparse import ArgumentParser
from base64 import b64decode
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from datetime import UTC, datetime
import json
import os
from pathlib import Path
from select import select
import socket
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

import account_calendar as calendar
from account_calendar_peers import OWN_CALENDAR
import event_trial as trial
from live_change_peers import (
    ChangePeers, HeldAppointmentReport, PRIVATE_LOCATION, PRIVATE_NOTE, PRIVATE_UID, appointment, collection_for,
    revise, unmanaged_task,
)
import live_events as live
from local_privacy import LocalPrivacy
import live_reminders as reminders
from live_reminders import acknowledge_release, request_release
import mailbox_consent as mail
from mailbox_folders import ALICE_PROJECT, FolderPeers
from mailbox_peers import ALICE, BOB, HOLDER
import notification_status as status
from oauth_diagnostics import exchange_rendered_approval
import protocol
from protocol import PeerFailure, ReaderLifetime, RehearsalError, require
import reconnect_forms as forms
from renewable_access import ConsentText, INTERACTIVE, require_renewable

TASK = "ponsonby.task.changed"
APPOINTMENT = "ponsonby.appointment.changed"
TASK_OPT_IN = "notifyTaskChanges"
APPOINTMENT_OPT_IN = "notifyAppointmentChanges"
CHANGE_KINDS = {"added", "revised", "noLongerListed"}
APPOINTMENT_FIELDS = {"title", "start", "end", "allDay", "location"}
OMIT_LEGACY_FIELDS = object()
POLL_DEADLINE = 65
QUIET_GRACE = 2
DETAILS = {"calendarDetails": "on"}
TASK_READ = {"calendarTaskRead": "on"}
TASK_WRITE = {**TASK_READ, "calendarTaskWrite": "on"}
RENEW = {"renew": "on"}


def prepare(reader, account, *, first=False):
    _, review, _ = calendar.prepare(reader, account, first=first, password=account.password if first else None)
    return review


def approve_unenrolled_holder(reader, listener):
    # The original mailbox's direct consent has no enrolled calendar in this installation.
    review = forms.open_review(reader, HOLDER)
    require(not any(calendar.checkbox_offered(review.controls, name)
                    for name in (TASK_OPT_IN, APPOINTMENT_OPT_IN)),
            "original mailbox review offered calendar notifications without an enrolled calendar")
    tokens = exchange_rendered_approval(reader, review, {"listing": True, "renew": True})
    require(tokens.get("scope") == INTERACTIVE, "original mailbox renewal changed the interactive scope")
    session = require_renewable(tokens, "original mailbox without an enrolled calendar")
    client = trial.TrialClient(reader, session, session)
    require_discovery(client, session, set())
    for name in (TASK, APPOINTMENT):
        require_ineligible(client, listener, session, parameters(name, "unenrolled-holder"),
                           "original mailbox without an enrolled calendar")


def require_unchecked(review, name):
    live.require_checkbox(review, name, checked=False)


def parameters(name, path):
    return {"name": name, "arguments": {}, "cursor": None, "delivery": {
        "mode": "webhook",
        "url": f"https://chatgpt.com/fictional-ponsonby-changes/{path}",
        "secret": trial.SECRET,
    }}


def require_discovery(client, session, expected):
    envelope = client.rpc(session, "events/list")
    if "error" in envelope:
        trial.require_error(envelope, "change discovery")
        events = []
    else:
        events = trial.result(envelope, "change discovery").get("events")
    require(isinstance(events, list) and all(isinstance(event, dict) for event in events),
            "change discovery did not return typed event descriptors")
    changes = [event for event in events if event.get("name") in {TASK, APPOINTMENT}]
    require({event["name"] for event in changes} == expected and len(changes) == len(expected),
            "change discovery did not follow the connection's own component consent")
    for event in changes:
        require(event.get("delivery") == ["webhook"], "change event omitted webhook delivery")
        inputs = event.get("inputSchema")
        payload = event.get("payloadSchema")
        arguments = inputs.get("properties") if isinstance(inputs, dict) else None
        require(isinstance(inputs, dict) and inputs.get("type") == "object"
                and isinstance(arguments, dict) and set(arguments) == {"origin"}
                and isinstance(arguments["origin"], dict) and arguments["origin"].get("type") == "string"
                and inputs.get("required", []) == [],
                "change discovery did not offer only the optional origin string")
        properties = {"reference", "change"}
        is_appointment = event["name"] == APPOINTMENT
        if is_appointment:
            properties.add("changedFields")
        require(isinstance(payload, dict) and payload.get("type") == "object"
                and isinstance(payload.get("properties"), dict)
                and set(payload["properties"]) == properties
                and set(payload.get("required", [])) == {"reference", "change"},
                "discovered change payload did not expose exactly the approved fields")
        if is_appointment:
            field_list = payload["properties"]["changedFields"]
            items = field_list.get("items", {})
            require(field_list.get("type") == "array" and set(items.get("enum", [])) == APPOINTMENT_FIELDS,
                    "appointment payload did not declare the approved changed field names")
        reference = payload["properties"]["reference"]
        change = payload["properties"]["change"]
        require(isinstance(reference, dict) and reference.get("type") == "string"
                and isinstance(change, dict) and set(change.get("enum", [])) == CHANGE_KINDS,
                "discovered payload did not declare the opaque reference and three change kinds")


def require_ineligible(client, listener, session, request, operation):
    trial.require_error(client.rpc(session, "events/subscribe", request), operation)
    trial.no_callback(listener, operation)


def remembered_calendar_choice(review, title):
    control = review.controls.form.control("calendarChoice", "select")
    choice = control.default()
    matches = [option for option in control.options if not option.disabled and option.value == choice]
    require(len(matches) == 1 and matches[0].text.strip() == title,
            "remembered notification choices did not select the verified calendar")
    return choice


def discover_without_calendar(reader, account, review, edits=()):
    start = len(reader.peers.events)
    with patch.object(reader.peers, "withheld_calendars", {account.address}):
        unavailable = forms.discover(reader, review, edits)
    events = reader.peers.checked_events(start)
    require(("dav-calendar-omitted", account.address) in events
            and all(address == account.address for _, address in events),
            "discovery did not verify the mailbox with the previous calendar omitted")
    require(not calendar.selectable(unavailable.controls) and unavailable.controls.defaults_off(APPOINTMENT_OPT_IN),
            "the missing calendar was still offered with remembered alerts")
    return unavailable


def rediscover_calendar(reader, account, unavailable):
    start = len(reader.peers.events)
    restored = forms.discover(reader, unavailable)
    events = reader.peers.checked_events(start)
    require(("dav-home", account.address) in events and all(address == account.address for _, address in events),
            "discovery did not verify the same mailbox with its calendar restored")
    return restored


def require_appointment_alert_review(review, account, *, checked):
    remembered_calendar_choice(review, OWN_CALENDAR[account.address][1])
    live.require_checkbox(review, "renew", checked=True)
    live.require_checkbox(review, "calendarDetails", checked=True)
    live.require_checkbox(review, APPOINTMENT_OPT_IN, checked=checked)
    require_unchecked(review, reminders.ACTION)


def check_calendar_return_during_review(reader, account):
    initial = forms.open_review(reader, account)
    live.require_checkbox(initial, "renew", checked=True)
    unavailable = discover_without_calendar(reader, account, initial)
    restored = rediscover_calendar(reader, account, unavailable)
    require_appointment_alert_review(restored, account, checked=True)

    edited = forms.discover(reader, restored, {APPOINTMENT_OPT_IN: False})
    require_appointment_alert_review(edited, account, checked=False)


def check_alert_edits_during_calendar_outage(reader, account):
    for edits, expected_checked in (({APPOINTMENT_OPT_IN: False}, False), ({}, True)):
        prepared = forms.discover(reader, forms.open_review(reader, account))
        require_appointment_alert_review(prepared, account, checked=True)

        unavailable = discover_without_calendar(reader, account, prepared, edits)
        restored = rediscover_calendar(reader, account, unavailable)
        require_appointment_alert_review(restored, account, checked=expected_checked)

        fresh = forms.discover(reader, forms.open_review(reader, account))
        require_appointment_alert_review(fresh, account, checked=True)


def check_remembered_calendar_choices(reader, client, listener, bob):
    initial = forms.open_review(reader, BOB)
    require(not calendar.selectable(initial.controls), "initial review offered an unverified calendar")
    for name in (TASK_OPT_IN, APPOINTMENT_OPT_IN, reminders.ACTION):
        require(initial.controls.defaults_off(name),
                f"unverified calendar preselected {name} before Check folders and calendars")

    start = len(reader.peers.events)
    rendered = forms.discover(reader, initial)
    events = reader.peers.checked_events(start)
    require(("dav-home", BOB.address) in events and all(address == BOB.address for _, address in events),
            "Check folders and calendars did not use the additional mailbox's provider identity")
    for name in (TASK_OPT_IN, APPOINTMENT_OPT_IN, reminders.ACTION, "renew"):
        live.require_checkbox(rendered, name, checked=True)
    require_unchecked(rendered, "calendarTaskDelete")
    remembered_calendar_choice(rendered, "Ponsonby")
    for name in ("calendarTaskRead", "calendarDetails"):
        live.require_checkbox(rendered, name, checked=True)

    start = len(reader.peers.events)
    tokens = exchange_rendered_approval(reader, rendered, {TASK_OPT_IN: False})
    events = reader.peers.checked_events(start)
    require(("dav-choice", BOB.address) in events and all(address == BOB.address for _, address in events),
            "allowing remembered notifications did not reverify the selected mailbox's calendar")
    narrowed = require_renewable(tokens, "approval with the task alert cleared")
    for session, can_delete in ((bob, True), (narrowed, False)):
        tools = reader.rpc(session.access, "tools/list").get("tools")
        require(isinstance(tools, list)
                and any(tool.get("name") == "delete_task" for tool in tools) == can_delete,
                "the previous permanent-deletion approval did not require a fresh checkbox selection")
    require_discovery(client, narrowed, {APPOINTMENT})
    reminders.require_discovery(client, narrowed, offered=True)
    require_discovery(client, bob, {TASK, APPOINTMENT})
    reminders.require_discovery(client, bob, offered=True)
    html = live.open_connection_overview(reader, BOB, private=(
        bob.access, bob.refresh, narrowed.access, narrowed.refresh, ALICE.address, BOB.subject, BOB.body,
    ))
    overview = live.ConnectionOverviewDetails(html)
    require(any({"Read tasks", "Read appointments", "Permanently delete tasks"} <= choices
                for choices in overview.saved_permission_choices()),
            "the reviewed calendar connection omitted its approved task, appointment or deletion permission")

    prepared = forms.discover(reader, forms.open_review(reader, BOB))
    require_unchecked(prepared, TASK_OPT_IN)
    live.require_checkbox(prepared, APPOINTMENT_OPT_IN, checked=True)
    live.require_checkbox(prepared, reminders.ACTION, checked=True)
    trial.no_callback(listener, "calendar approval without a subscription")


def approve_connections(reader, listener):
    approve_unenrolled_holder(reader, listener)
    alice_title = OWN_CALENDAR[ALICE.address][1]
    review = prepare(reader, ALICE, first=True)
    require_unchecked(review, APPOINTMENT_OPT_IN)
    alice_old = calendar.grant(reader, ALICE, review, review.controls.choice_for(alice_title),
                               {**DETAILS, **RENEW})

    review = prepare(reader, BOB, first=True)
    review = calendar.create_task_calendar(reader, review, account=BOB, task_writes=True)
    require_unchecked(review, TASK_OPT_IN)
    require_unchecked(review, APPOINTMENT_OPT_IN)
    bob_old = calendar.grant(reader, BOB, review, review.controls.choice_for("Ponsonby"),
                             {**DETAILS, **TASK_WRITE, **RENEW})

    incompatible = (
        (ALICE, alice_title, {"calendarAvailability": "on", **RENEW, APPOINTMENT_OPT_IN: "on"},
         "availability with appointment changes"),
        (ALICE, alice_title, {**DETAILS, APPOINTMENT_OPT_IN: "on"}, "appointment changes without renewal"),
        (ALICE, alice_title, {**DETAILS, **RENEW, TASK_OPT_IN: "on"}, "task changes on an ordinary calendar"),
        (BOB, "Ponsonby", {**DETAILS, **RENEW, TASK_OPT_IN: "on"}, "task changes without task read"),
        (BOB, "Ponsonby", {**TASK_READ, TASK_OPT_IN: "on"}, "task changes without renewal"),
        (BOB, "Ponsonby", {**TASK_READ, **RENEW, APPOINTMENT_OPT_IN: "on"},
         "appointment changes without appointment details"),
    )
    for account, title, choices, operation in incompatible:
        review = prepare(reader, account)
        selected = {"calendarChoice": review.controls.choice_for(title), **choices, **mail.LISTING}
        status, headers, _ = reader.submit(review, selected)
        location = headers.get("Location")
        require(400 <= status < 500 and (not location or "code" not in parse_qs(urlsplit(location).query)),
                f"{operation} unexpectedly authorized a grant")

    review = prepare(reader, ALICE)
    require_unchecked(review, APPOINTMENT_OPT_IN)
    alice = calendar.grant(reader, ALICE, review, review.controls.choice_for(alice_title),
                           {**DETAILS, **RENEW, APPOINTMENT_OPT_IN: "on"})
    review = prepare(reader, BOB)
    require_unchecked(review, TASK_OPT_IN)
    require_unchecked(review, APPOINTMENT_OPT_IN)
    task_only = calendar.grant(reader, BOB, review, review.controls.choice_for("Ponsonby"),
                               {**TASK_READ, **RENEW, TASK_OPT_IN: "on"})
    task_client = trial.TrialClient(reader, alice, task_only)
    require_discovery(task_client, task_only, {TASK})
    require_ineligible(task_client, listener, task_only, parameters(APPOINTMENT, "additional-appointment"),
                       "task grant used for appointment changes")

    review = forms.discover(reader, forms.open_review(reader, BOB))
    live.require_checkbox(review, TASK_OPT_IN, checked=True)
    require_unchecked(review, APPOINTMENT_OPT_IN)
    require_unchecked(review, reminders.ACTION)
    require(calendar.checkbox_offered(review.controls, "calendarLocation"),
            "the managed calendar did not offer approved location access")
    bob = calendar.grant(reader, BOB, review, remembered_calendar_choice(review, "Ponsonby"),
                         {**DETAILS, **TASK_WRITE, **RENEW, "calendarLocation": "on", "calendarTaskDelete": "on",
                          TASK_OPT_IN: "on", APPOINTMENT_OPT_IN: "on", reminders.ACTION: "on"})
    require(all(isinstance(session.refresh, str) and session.refresh for session in (alice, bob)),
            "change consent did not produce a renewable connection")

    client = trial.TrialClient(reader, alice, bob)
    alice_appointment = parameters(APPOINTMENT, "alice")
    bob_task = parameters(TASK, "additional-task")
    bob_appointment = parameters(APPOINTMENT, "additional-appointment")
    require_discovery(client, alice_old, set())
    require_discovery(client, bob_old, set())
    require_discovery(client, alice, {APPOINTMENT})
    require_discovery(client, bob, {TASK, APPOINTMENT})
    check_remembered_calendar_choices(reader, client, listener, bob)
    alice_review = forms.discover(reader, forms.open_review(reader, ALICE))
    live.require_checkbox(alice_review, APPOINTMENT_OPT_IN, checked=True)
    require_unchecked(alice_review, reminders.ACTION)
    check_calendar_return_during_review(reader, ALICE)
    check_alert_edits_during_calendar_outage(reader, ALICE)
    require_discovery(client, alice, {APPOINTMENT})
    for session, request, operation in (
        (alice_old, alice_appointment, "first additional mailbox's previous renewable approval"),
        (bob_old, bob_task, "additional mailbox's previous renewable approval"),
        (alice, bob_task, "appointment grant used for task changes"),
        (alice, {**alice_appointment, "arguments": {"limit": 1}}, "appointment change filter"),
        (bob, {**bob_task, "arguments": {"filter": "title"}}, "task change filter"),
    ):
        require_ineligible(client, listener, session, request, operation)
    print("PASS calendar alert defaults, independent edits, renewable read prerequisites and event catalog",
          flush=True)
    return client, alice, bob


def save_task(reader, session, list_ref, title, request_id):
    reply = reader.call_json(session, "create_task", {"listRef": list_ref, "title": title, "requestId": request_id})
    require(reply.get("status") == "saved", "fictional task setup did not save through the granted tool")
    calendar.item_revision(reply.get("task"), title)
    paths = [path for path, member in reader.peers.members.copy().items()
             if f"SUMMARY:{title}\r\n".encode("ascii") in member.body]
    require(len(paths) == 1, "fictional task setup did not record one real managed member")
    return paths[0]


def wait_for_reads(peers, listener, since, expected, operation):
    wait_for_calendar_reads(lambda: peers.checked_events(since), listener, expected, operation)


def wait_for_fresh_reads(peers, listener, expected, operation):
    with peers.observe_calendar_reads() as completed_reads:
        wait_for_calendar_reads(completed_reads, listener, expected, operation)


def wait_for_calendar_reads(completed_reads, listener, expected, operation):
    deadline = monotonic() + POLL_DEADLINE
    expected_kinds = set(expected)
    sequence = list(expected) if isinstance(expected, tuple) else None
    missing = expected_kinds
    while monotonic() < deadline:
        reads = completed_reads()
        missing = expected_kinds.difference(reads)
        ordered = sequence is None or any(reads[index:index + len(sequence)] == sequence
                                         for index in range(len(reads) - len(sequence) + 1))
        if not missing and ordered:
            live.expect_no_delivery(listener, QUIET_GRACE, operation)
            completed_reads()
            return
        ready, _, _ = select([listener], [], [], max(0, min(0.1, deadline - monotonic())))
        require(not ready, f"{operation} started an unexpected notification exchange")
    if missing:
        raise RehearsalError(f"{operation} missed {len(missing)} of {len(expected_kinds)} expected provider reads")
    raise RehearsalError(f"{operation} did not complete the expected provider read sequence")


def change_notice(frame, request, receipt, change, private, *, fields=None):
    require(frame["subscription"] == receipt["id"], "change switched subscriptions")
    notice = frame["notice"]
    required = {"kind", "event_id", "occurred_ms", "reference", "change"}
    is_appointment_revision = request["name"] == APPOINTMENT and change == "revised"
    require(is_appointment_revision == (fields is not None),
            "appointment revisions require an exact field list or an explicit legacy omission")
    expects_fields = is_appointment_revision and fields is not OMIT_LEGACY_FIELDS
    if expects_fields:
        required.add("changed_fields")
    require(isinstance(notice, dict) and set(notice) == required,
            "change notice omitted a required field or exposed additional data")
    if expects_fields:
        require(notice["changed_fields"] == fields,
                "appointment notice did not list exactly the changed visible fields in order")
    require(notice["kind"] == request["name"] and notice["change"] == change,
            f"expected a {change} delivery on {request['name']}")
    require(type(notice["occurred_ms"]) is int and 0 < notice["occurred_ms"] <= live.unix_ms(),
            "change notice omitted a plausible observation time")
    for field in ("event_id", "reference"):
        value = notice[field]
        require(isinstance(value, str) and value and not any(marker in value for marker in private),
                "change notice exposed a fixture credential, provider coordinate or private content")
    return notice


@contextmanager
def next_change(listener, request, receipt, change, private, *, fields=None):
    with live.next_notify(listener, request) as (connection, frame):
        yield connection, change_notice(frame, request, receipt, change, private, fields=fields)


def receive_change(listener, request, receipt, change, private, *, fields=None):
    with next_change(listener, request, receipt, change, private, fields=fields) as (connection, notice):
        require(request_release(connection) == b"+", "reader withheld an authorized current change")
        acknowledge_release(connection)
        return notice


def open_change(reader, session, notice, title, *, list_ref=None, start_at=datetime(2091, 7, 2, 14, tzinfo=UTC),
                location=None):
    arguments = {"reference": notice["reference"]}
    tool, key = "get_calendar_event", "event"
    if list_ref is not None:
        arguments["listRef"] = list_ref
        tool, key = "get_task", "task"
    reply = reader.call_json(session, tool, arguments)
    item = reply.get(key)
    require(reply.get("status") == "found" and isinstance(item, dict) and item.get("title") == title,
            f"active {key} notification reference did not resolve to its current fixture")
    if key == "event":
        start = item.get("start")
        require(isinstance(start, str) and datetime.fromisoformat(start) == start_at
                and item.get("location") == location,
                "appointment reference did not resolve to the expected date and permitted location")
    return reply


def verify_cross_mailbox_reference(reader, session, notice):
    reply = reader.call_envelope(session, "get_calendar_event", {"reference": notice["reference"]})
    result = reply.get("result", {})
    refused = isinstance(reply.get("error"), dict) or result.get("isError") is True
    if not refused:
        refused = reader.tool_json(result) == {"status": "unavailable"}
    require(refused, "a separate mailbox opened a notification reference from the wrong account")


def mark_disappearance(notice, previous):
    require(notice["reference"] == previous["reference"]
            and notice["event_id"] != previous["event_id"],
            "calendar disappearance did not retain the old reference with a distinct event identity")


def observe_incomplete_then_disappearance(peers, listener, request, receipt, path, previous, private,
                                          *, account, component):
    incomplete = (account.address, component)
    peers.incomplete_reports.add(incomplete)
    del peers.members[path]
    wait_for_fresh_reads(peers, listener, {(f"changes-incomplete-{component}", account.address)},
                         f"incomplete {component} inventory")
    peers.incomplete_reports.remove(incomplete)
    gone = receive_change(listener, request, receipt, "noLongerListed", private)
    mark_disappearance(gone, previous)


def calendar_paths(peers):
    return {
        "alice-baseline": collection_for(ALICE.address) + "fixture-alice-baseline.ics",
        "alice-added": collection_for(ALICE.address) + "fixture-alice-new.ics",
        "bob-added": peers.created + "fixture-additional-new.ics",
        "bob-unmanaged": peers.created + "fixture-foreign-task.ics",
    }


def verify_retired_backlog(connection):
    ready, _, _ = select([connection], [], [], 5)
    require(ready, "unaccepted connection remained open after its listener was closed")
    try:
        remaining = connection.recv(1)
    except ConnectionResetError:
        # Closing a listener can reset a connection that was never accepted.
        return
    require(remaining == b"", "the unaccepted connection received data before closing")


@contextmanager
def calendar_reader(runtime, stage, peers, final_report_account=None, *, check_backlog=False, privacy=None):
    report = None if final_report_account is None else HeldAppointmentReport(final_report_account.address)
    stop = Event()
    number = peers.reader_lifetime.number + 1
    peers.reader_lifetime = ReaderLifetime(number, "starting")
    stopped_cleanly = False
    listening = runtime.listening if privacy is None else privacy.listening
    with ExitStack() as backlog, ExitStack() as relay:
        queued = None
        relay.enter_context(peers.serve(runtime.relay, stop=stop))
        try:
            with listening(stage):
                peers.reader_lifetime = ReaderLifetime(number, "running")
                try:
                    yield
                    if report is not None:
                        peers.restart_report = report
                        report.require_open(POLL_DEADLINE)
                        if check_backlog:
                            queued = backlog.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
                            queued.settimeout(5)
                            queued.connect(str(runtime.relay / "https.sock"))
                            require(not select([queued], [], [], 0)[0],
                                    "backlog control was already readable while the HTTPS peer was held")
                except BaseException as failure:
                    if report is not None:
                        peers.restart_report = None
                        report.abandon()
                    peers.reader_lifetime = ReaderLifetime(number, "draining")
                    # Give relay cleanup the primary failure before the reader is stopped.
                    relay.__exit__(type(failure), failure, failure.__traceback__)
                    raise

                if report is None:
                    # Let accepted exchanges finish while the reader can still send their requests.
                    peers.reader_lifetime = ReaderLifetime(number, "draining")
                    relay.close()
                else:
                    # The HTTPS worker is still inside the validated report.
                    stop.set()
                peers.reader_lifetime = ReaderLifetime(number, "stopping")
            stopped_cleanly = True
        finally:
            peers.reader_lifetime = ReaderLifetime(number, "stopped" if stopped_cleanly else "unverified-stop")
            if report is not None:
                report.shutdown_finished.set()

        if report is not None:
            cancelled = report.cancelled.wait(6)
            peers.checked_events(0)
            require(cancelled, "held appointment report cancellation was not observed")

        relay.close()
        for peer in ("https.sock", "imaps.sock"):
            path = runtime.relay / peer
            require(stat.S_ISSOCK(path.lstat().st_mode), "retired relay listener path was replaced")
            path.unlink()
        if queued is not None:
            verify_retired_backlog(queued)
    if report is not None:
        print(f"PASS a held appointment report closed during reader {number} shutdown", flush=True)


def exercise(stage, work):
    runtime, reader = mail.install_runtime(work, stage, legacy=True, peer_type=ChangePeers)
    activation = runtime.installed(stage, "enable-multi-mailbox")
    require(activation.get("status") == "multi-mailbox-enabled", "could not activate the fictional second mailbox")
    for directory in calendar.STORAGE_DIRECTORIES:
        (runtime.install.data / directory).mkdir(mode=0o700)
    storage = runtime.installed(stage, calendar.INITIALIZE)
    calendar.configure(runtime, {**calendar.PROFILE, "write": True, "allowCreation": True, "taskRead": True,
                                 "taskWrite": True, "taskDelete": True, "location": True,
                                 "storeId": storage["storeId"]})
    peers = reader.peers
    directory = work / "notify"
    privacy = LocalPrivacy(runtime)
    with live.notify_peer(directory) as listener, ThreadPoolExecutor(1) as worker:
        listener.settimeout(POLL_DEADLINE)
        with patch.dict(os.environ, {trial.TRIAL_ENV: str(directory)}):
            with calendar_reader(runtime, stage, peers, ALICE, check_backlog=True, privacy=privacy):
                with patch.object(mail, "SCOPE", INTERACTIVE), patch.object(protocol, "SCOPE", INTERACTIVE):
                    client, alice, bob = approve_connections(reader, listener)
                list_ref = calendar.native_task_list_ref(reader, bob)
                paths = calendar_paths(peers)
                original_title = "Fictional task baseline"
                baseline_task = save_task(reader, bob, list_ref, original_title,
                                          "73744926-674b-4d2e-8552-49d2718cff01")
                baseline_title = "Fictional categorized task baseline"
                task_category = "Fictional category for the indigo sextant"
                peers.members[baseline_task] = revise(
                    peers.members[baseline_task], "categorized-baseline",
                    before=f"SUMMARY:{original_title}\r\n",
                    after=f"SUMMARY:{baseline_title}\r\nCATEGORIES:{task_category}\r\n",
                )
                listed = reader.call_json(bob, "list_tasks", {"listRef": list_ref})
                rows = listed.get("tasks")
                require(listed.get("status") == "listed" and isinstance(rows, list) and len(rows) == 1
                        and isinstance(rows[0], dict) and rows[0].get("title") == baseline_title
                        and isinstance(rows[0].get("reference"), str) and rows[0]["reference"],
                        "the provider's categorized task revision was not listed")
                lookup = reader.call_json(bob, "get_task", {"listRef": list_ref, "reference": rows[0]["reference"]})
                categorized = lookup.get("task")
                require(lookup.get("status") == "found" and isinstance(categorized, dict)
                        and categorized.get("title") == baseline_title,
                        "the categorized task could not be opened by its listed reference")
                categories = categorized.get("categories")
                require(isinstance(categories, list) and task_category in categories,
                        "the approved task lookup did not return the provider's category")
                baseline_event = appointment("fixture-alice-baseline@example.invalid", "baseline-appt",
                                             "Fictional alice baseline")
                peers.members[paths["alice-baseline"]] = baseline_event
                alice_request = parameters(APPOINTMENT, "alice")
                task_request = parameters(TASK, "additional-task")
                bob_request = parameters(APPOINTMENT, "additional-appointment")

                since = len(peers.events)
                alice_receipt = live.subscribe(client, worker, listener, alice, alice_request)
                task_receipt = live.subscribe(client, worker, listener, bob, task_request)
                bob_receipt = live.subscribe(client, worker, listener, bob, bob_request)
                inventories = {("changes-inventory", ALICE.address), ("changes-inventory", BOB.address),
                               ("changes-report-VEVENT", ALICE.address), ("changes-report-VEVENT", BOB.address),
                               ("changes-report-VTODO", BOB.address)}
                wait_for_reads(peers, listener, since, inventories, "quiet baseline with existing members")

                deadlines = trial.inactivity_deadlines(runtime)
                since = len(peers.events)
                peers.members[paths["alice-baseline"]] = revise(
                    baseline_event, "hidden-change", before=PRIVATE_LOCATION, after="Fictional hidden annex",
                )
                base = peers.members[baseline_task]
                peers.members[baseline_task] = revise(base, "etag-only-change")
                peers.members[paths["bob-unmanaged"]] = unmanaged_task()
                wait_for_reads(peers, listener, since, inventories, "hidden fields, ETag-only change and unmanaged task")
                require(trial.inactivity_deadlines(runtime) == deadlines,
                        "background observations extended an OAuth inactivity deadline")

                task_title = "Fictional task to inventory compasses"
                task_path = save_task(reader, bob, list_ref, task_title, "f908a34e-905c-430d-b793-1deb2d49002d")
                event_title = "Fictional alice distant appointment"
                event = appointment("fixture-alice-change@example.invalid", "fixture-appt-first", event_title)
                bob_title = "Fictional mixed calendar appointment"
                bob_event = appointment("fixture-additional-change@example.invalid", "mixed-appt-first", bob_title)
                private = (
                    ALICE.address, BOB.address, ALICE.password, BOB.password, PRIVATE_LOCATION, PRIVATE_NOTE,
                    PRIVATE_UID, trial.SECRET, base.uid, peers.members[task_path].uid, baseline_event.uid, event.uid,
                    bob_event.uid, event_title, bob_title, task_title, *paths.values(), task_path, baseline_task,
                    baseline_title, task_category, "Fictional hidden annex", "fixture-appt-first", "hidden-change",
                    "etag-only-change",
                )
                task = receive_change(listener, task_request, task_receipt, "added", private)
                open_change(reader, bob, task, task_title, list_ref=list_ref)

                peers.members[paths["bob-added"]] = bob_event
                mixed = receive_change(listener, bob_request, bob_receipt, "added", private)
                open_change(reader, bob, mixed, bob_title, location=PRIVATE_LOCATION)
                verify_cross_mailbox_reference(reader, alice, mixed)

                peers.members[paths["alice-added"]] = event
                with next_change(listener, alice_request, alice_receipt, "added", private) as (connection, first):
                    require(request_release(connection) == b"+", "reader withheld the first authorized attempt")
                    # Lose the acknowledgment after release so the sender retries the same event.
                added = receive_change(listener, alice_request, alice_receipt, "added", private)
                require(added == first, "lost acknowledgment changed the event identity or payload")
                open_change(reader, alice, added, event_title)
                verify_cross_mailbox_reference(reader, bob, added)
                print("PASS task and appointment additions, mixed components, reference resolution and same-ID retry",
                      flush=True)

                task_revised_title = "Fictional revised task to inventory compasses"
                peers.members[task_path] = revise(peers.members[task_path], "revised-task",
                                                  before=task_title, after=task_revised_title)
                revised_task = receive_change(listener, task_request, task_receipt, "revised",
                                              (*private, task_revised_title))
                require(revised_task["event_id"] != task["event_id"], "task revision reused the addition's event ID")
                reopened = open_change(reader, bob, revised_task, task_revised_title, list_ref=list_ref)
                require(reopened.get("changedFields") == ["title"],
                        "change polling advanced the last-open task comparison")
                repeated = open_change(reader, bob, revised_task, task_revised_title, list_ref=list_ref)
                require(repeated.get("changedFields") == [],
                        "a user open did not advance the last-open task comparison")

                stale_title = "Fictional superseded appointment title"
                stale = revise(event, "stale-revision", before=event_title, after=stale_title)
                rescheduled = revise(event, "rescheduled-start", before="20910702T140000Z", after="20910702T150000Z")
                rescheduled = revise(rescheduled, "rescheduled-end",
                                     before="20910702T143000Z", after="20910702T153000Z")
                peers.members[paths["alice-added"]] = stale
                with next_change(listener, alice_request, alice_receipt, "revised",
                                 (*private, stale_title), fields=["title"]) as (connection, _):
                    # The title returns to the last acknowledged value before the first revision can be sent.
                    peers.members[paths["alice-added"]] = rescheduled
                    require(request_release(connection) in {b"", b"-"},
                            "reader released a stale appointment revision after verified replacement")
                rescheduled_private = (*private, "20910702T150000Z", "20910702T153000Z",
                                       "2091-07-02T15:00:00", "2091-07-02T15:30:00")
                with next_change(listener, alice_request, alice_receipt, "revised",
                                 rescheduled_private, fields=["start", "end"]) as (connection, first_reschedule):
                    require(request_release(connection) == b"+", "reader withheld a current reschedule")
                reschedule = receive_change(listener, alice_request, alice_receipt, "revised",
                                            rescheduled_private, fields=["start", "end"])
                require(reschedule == first_reschedule and reschedule["event_id"] != added["event_id"],
                        "lost acknowledgment changed the reschedule notice or reused the addition's event ID")
                new_start = datetime(2091, 7, 2, 15, tzinfo=UTC)
                open_change(reader, alice, reschedule, event_title, start_at=new_start)
                print("PASS visible revisions, stale title withholding and exact reschedule retry", flush=True)
                markers = (baseline_title, task_category, task_title, task_revised_title,
                           event_title, bob_title, PRIVATE_LOCATION,
                           trial.SECRET, b64decode(trial.SECRET.removeprefix("whsec_")),
                           ALICE.password, BOB.password, *alice, *bob)
                privacy.require_absent(markers, "active task and appointment delivery", running=True)

            privacy.require_absent(markers, "calendar reader shutdown before restart")
            print("CHECK restart-overlap: quiet baseline after acknowledged changes", flush=True)
            with calendar_reader(runtime, stage, peers, BOB, privacy=privacy):
                wait_for_fresh_reads(peers, listener, inventories, "restart after acknowledged changes")
                print("CHECK restart-overlap: revised appointment delivery and reopen", flush=True)
                new_title = "Fictional revised remote appointment"
                hidden_location = "Fictional hidden second annex"
                combined = revise(rescheduled, "combined-title", before=event_title, after=new_title)
                combined = revise(combined, "combined-end", before="20910702T153000Z", after="20910702T160000Z")
                peers.members[paths["alice-added"]] = revise(
                    combined, "combined-hidden-location", before=PRIVATE_LOCATION, after=hidden_location,
                )
                combined_private = (*rescheduled_private, new_title, hidden_location,
                                    "20910702T160000Z", "2091-07-02T16:00:00")
                fresh = receive_change(listener, alice_request, alice_receipt, "revised",
                                       combined_private, fields=["title", "end"])
                require(fresh["reference"] == reschedule["reference"] and fresh["event_id"] != reschedule["event_id"],
                        "the restarted subscription did not report a distinct revision of the same appointment")
                opened = open_change(reader, alice, fresh, new_title, start_at=new_start)
                end = opened["event"].get("end")
                require(isinstance(end, str) and datetime.fromisoformat(end) == datetime(2091, 7, 2, 16, tzinfo=UTC),
                        "the appointment did not reopen with its updated end time")
                print("CHECK restart-overlap: incomplete appointment report and disappearance", flush=True)
                observe_incomplete_then_disappearance(
                    peers, listener, alice_request, alice_receipt, paths["alice-added"], fresh, combined_private,
                    account=ALICE, component="VEVENT",
                )
                print("CHECK restart-overlap: incomplete task report and disappearance", flush=True)
                observe_incomplete_then_disappearance(
                    peers, listener, task_request, task_receipt, task_path, revised_task, private,
                    account=BOB, component="VTODO",
                )
                print("PASS restart, incomplete report refusal and both disappearance references", flush=True)

                print("CHECK restart-overlap: pending subscription cancellation and surviving feed", flush=True)
                peers.members[baseline_task] = revise(peers.members[baseline_task], "cancel-task",
                                                      before=baseline_title, after="Fictional canceled task")
                with next_change(listener, task_request, task_receipt, "revised",
                                 (*private, "Fictional canceled task")) as (connection, _):
                    live.unsubscribe(client, bob, task_request)
                    require(request_release(connection) in {b"", b"-"},
                            "reader released a task change after subscription cancellation")

                still_allowed = "Fictional mixed appointment after task cancellation"
                renamed = revise(bob_event, "mixed-appt-title", before=bob_title, after=still_allowed)
                peers.members[paths["bob-added"]] = renamed
                title_notice = receive_change(listener, bob_request, bob_receipt, "revised",
                                             (*private, still_allowed), fields=["title"])
                open_change(reader, bob, title_notice, still_allowed, location=PRIVATE_LOCATION)

                all_day_title = "Fictional all-day appointment"
                visible_location = "Fictional open courtyard"
                all_day = revise(renamed, "mixed-all-day-title", before=still_allowed, after=all_day_title)
                all_day = revise(all_day, "mixed-all-day-start", before="DTSTART:20910702T140000Z",
                                 after="DTSTART;VALUE=DATE:20910703")
                all_day = revise(all_day, "mixed-all-day-end", before="DTEND:20910702T143000Z",
                                 after="DTEND;VALUE=DATE:20910704")
                peers.members[paths["bob-added"]] = revise(
                    all_day, "mixed-all-day-location", before=PRIVATE_LOCATION, after=visible_location,
                )
                notice = receive_change(listener, bob_request, bob_receipt, "revised",
                                        (*private, all_day_title, visible_location, "20910703", "20910704",
                                         "2091-07-03", "2091-07-04"),
                                        fields=["title", "start", "end", "allDay", "location"])
                result = reader.call_json(bob, "get_calendar_event", {"reference": notice["reference"]})
                appointment_now = result.get("event", {})
                require(result.get("status") == "found" and appointment_now.get("title") == all_day_title
                        and appointment_now.get("allDay") is True and appointment_now.get("location") == visible_location,
                        "approved lookup did not return the updated all-day appointment and its location")

                print("CHECK restart-overlap: pending OAuth withdrawal", flush=True)
                withdrawn_title = "Fictional appointment revision before withdrawal"
                path = paths["alice-baseline"]
                peers.members[path] = revise(peers.members[path], "withdrawn-appt",
                                             before="Fictional alice baseline", after=withdrawn_title)
                with next_change(listener, alice_request, alice_receipt, "revised",
                                 (*private, withdrawn_title), fields=["title"]) as (connection, _):
                    live.revoke_while_waiting(client, alice, connection)
                live.expect_no_delivery(listener, live.POLL_WINDOW, "withdrawn appointment and canceled task change")
                peers.checked_events(0)
                markers = (*markers, new_title, all_day_title, visible_location)
                privacy.require_absent(markers, "active calendar reader after restart", running=True)
                print("PASS pending cancellation, OAuth withdrawal and independent surviving appointment feed", flush=True)
            privacy.require_absent(markers, "calendar reader shutdown after restart")


class PrivateMailCalendarPeers(ChangePeers, FolderPeers):
    """Offer the same synthetic mailbox a private IMAP folder and a private calendar."""


def install_additional_calendar(stage, work, *, private_mail=False, peer_type=ChangePeers):
    runtime, reader = mail.install_runtime(work, stage, legacy=True, private_mail=private_mail, peer_type=peer_type)
    activation = runtime.installed(stage, "enable-multi-mailbox")
    require(activation.get("status") == "multi-mailbox-enabled", "could not activate the fictional mailbox")
    calendar.configure(runtime, calendar.PROFILE)
    return runtime, reader


def check_private_mail_policy_change(stage, work):
    runtime, reader = install_additional_calendar(
        stage, work, private_mail=True, peer_type=PrivateMailCalendarPeers,
    )
    policy = runtime.install.data / "config" / "account-mail-policy.json"
    title = OWN_CALENDAR[ALICE.address][1]
    directory = work / "notify"
    with (reader.peers.serve(runtime.relay), live.notify_peer(directory),
          patch.dict(os.environ, {trial.TRIAL_ENV: str(directory)}), patch.object(mail, "SCOPE", INTERACTIVE)):
        with runtime.listening(stage):
            initial = forms.open_review(reader, ALICE, first=True)
            prepared = forms.discover(reader, initial, {"password": ALICE.password, "renew": True})
            control = prepared.controls.form.control("calendarChoice", "select")
            choice = [option.value for option in control.options if not option.disabled and option.text.strip() == title]
            require(len(choice) == 1, "first approval did not offer the expected private calendar")
            edits = {"listing": True, "renew": True, forms.PRIVATE_FOLDER: "read", "calendarChoice": choice[0],
                     "calendarDetails": True, APPOINTMENT_OPT_IN: True, reminders.ACTION: True}
            tokens = exchange_rendered_approval(reader, prepared, edits)
            earlier = require_renewable(tokens, "approval of both the private folder and calendar alerts")
            reader.private_reference(earlier, ALICE_PROJECT)
            client = trial.TrialClient(reader, earlier, earlier)
            require_discovery(client, earlier, {APPOINTMENT})
            reminders.require_discovery(client, earlier, offered=True)

            before = forms.discover(reader, forms.open_review(reader, ALICE))
            remembered_calendar_choice(before, title)
            require(before.controls.form.control(forms.PRIVATE_FOLDER, "select").default() == "read",
                    "first reconnect did not remember the combined private approval")
            live.require_checkbox(before, APPOINTMENT_OPT_IN, checked=True)
            live.require_checkbox(before, reminders.ACTION, checked=True)

        policy.unlink()

        with runtime.listening(stage):
            initial = forms.open_review(reader, ALICE)
            prepared = forms.discover(reader, initial, {"renew": True})
            live.require_checkbox(prepared, "renew", checked=True)
            require(not prepared.controls.offers(forms.PRIVATE_FOLDER, "read"),
                    "discovery still offered a folder removed from the private-mail policy")
            control = prepared.controls.form.control("calendarChoice", "select")
            require(any(not option.disabled and option.text.strip() == title for option in control.options),
                    "private-mail policy removal also hid the otherwise eligible calendar")
            require_unchecked(prepared, APPOINTMENT_OPT_IN)
            require_unchecked(prepared, reminders.ACTION)
    print("PASS removed private-mail policy invalidated remembered calendar notifications", flush=True)


def saved_appointment_status(client, session, conversation, receipt, private, *, stage, outcome="available"):
    feeds = {live.EVENT: "missing", APPOINTMENT: "registered"}
    entries = status.expect(client, session, conversation, feeds, stage=stage, outcome=outcome, private=private)
    return status.single_subscription(entries[APPOINTMENT], receipt)


def check_sender_unavailable(client, session, conversation):
    status.require_tool(client, session, offered=True)
    pairing = {"name": status.PAIRING_TOOL, "arguments": {}, "_meta": {"openai/session": conversation}}
    envelope = client.rpc(session, "tools/call", pairing)
    if "error" in envelope:
        trial.require_error(envelope, "pairing during sender outage")
    else:
        result = trial.result(envelope, "pairing during sender outage")
        require(result.get("isError") is True or client.reader.tool_json(result) == {"status": "unavailable"},
                "sender outage allowed conversation pairing")

    for request in (live.subscription("sender-outage"), parameters(APPOINTMENT, "sender-outage")):
        trial.require_error(client.rpc(session, "events/subscribe", request), "subscription during sender outage")



DELIVERY_UNAVAILABLE_NOTICE = "Notification delivery is currently unavailable."


def review_connection_during_outage(reader, account, html, headers, *, private):
    path = "/authorize?view=connections"
    forms_on_page = forms.RenderedForms(html.encode("utf-8")).forms
    matches = [
        form for form in forms_on_page if any(
            control.name == "action" and control.kind == "submit"
            and control.default() == "review" and not control.disabled
            for control in form.controls
        )
    ]
    require(len(matches) == 1, "expected one rendered connection review")
    form, = matches
    require(form.attrs.get("action") == path and form.attrs.get("method", "").lower() == "post",
            "connection review did not target the local issuer")
    fields = {name: form.control(name, "hidden").default() for name in ("view", "check", "choice")}
    require(all(fields.values()), "connection review omitted a browser proof value")
    controls = [header.split(";", 1)[0] for header in headers.get_all("Set-Cookie", [])
                if header.startswith("__Host-ponsonby-controls=")]
    require(len(controls) == 1 and controls[0].partition("=")[2],
            "connection overview did not issue a browser controls cookie")

    status_code, headers, page = protocol.request(
        reader.issuer, "POST", path, headers={"Origin": protocol.ISSUER, "Cookie": controls[0]},
        form={**fields, "action": "review"},
    )
    require(status_code == 200 and headers.get("Location") is None and
            headers.get("Cache-Control") == "no-store",
            "connection review did not return a private local confirmation")
    visible = " ".join(" ".join(ConsentText(page).parts).split())
    require("Disconnect this connection?" in visible and account.address in visible and
            DELIVERY_UNAVAILABLE_NOTICE in visible,
            "confirmation omitted the mailbox, reviewed action or sender availability")
    html = page.decode("utf-8")
    require(not any(marker and marker != account.address and marker in html for marker in private),
            "connection confirmation exposed private mailbox or notification data")
    rows = live.ConnectionFeedRows(html, "Appointment changes", article_only=False).states
    live.require_connection_registration(rows, acknowledged=True)


def require_browser_delivery_history(reader, account, approved, private, *, sender_unavailable):
    private = (*private, approved.access, approved.refresh, BOB.address, BOB.subject, BOB.body)
    html, headers = live.request_connection_overview(reader, account, private=private)
    rows = live.ConnectionFeedRows(html, "Appointment changes").states
    live.require_connection_registration(rows, acknowledged=True)
    choices = live.ConnectionOverviewDetails(html).saved_permission_choices()
    require(len(choices) == 1 and "Read appointments" in choices[0] and
            {"Read tasks", "Permanently delete tasks", "Permanently delete appointments"}.isdisjoint(choices[0]),
            "the appointment-only connection did not show just its approved calendar access")
    visible = " ".join(" ".join(ConsentText(html.encode("utf-8")).parts).split())
    require((DELIVERY_UNAVAILABLE_NOTICE in visible) == sender_unavailable,
            "connection overview did not report the current availability of notification delivery")
    if sender_unavailable:
        review_connection_during_outage(reader, account, html, headers, private=private)


def check_sender_outage(stage, work):
    runtime, reader = install_additional_calendar(stage, work)
    peers = reader.peers
    directory = work / "notify"
    alert_names = {live.ACTION, TASK_OPT_IN, APPOINTMENT_OPT_IN, reminders.ACTION}
    conversation = "fictional-sender-outage-conversation"
    private = (conversation, ALICE.address, str(directory))
    missing = {live.EVENT: "missing", APPOINTMENT: "missing"}
    with (patch.dict(os.environ, {trial.TRIAL_ENV: str(directory)}),
          patch.object(mail, "SCOPE", INTERACTIVE), patch.object(protocol, "SCOPE", INTERACTIVE),
          ExitStack() as sender, ThreadPoolExecutor(1) as worker):
        listener = sender.enter_context(live.notify_peer(directory))
        listener.settimeout(POLL_DEADLINE)
        with calendar_reader(runtime, stage, peers):
            print("CHECK sender-outage: approval and quiet subscription baseline", flush=True)
            initial = prepare(reader, ALICE, first=True)
            choice = initial.controls.choice_for(OWN_CALENDAR[ALICE.address][1])
            approved = calendar.grant(reader, ALICE, initial, choice,
                                      {**DETAILS, **RENEW, live.ACTION: "on", APPOINTMENT_OPT_IN: "on"})
            require(approved.refresh, "approval of inbox and calendar alerts did not issue renewal")
            client = trial.TrialClient(reader, approved, approved)
            live.discover(client, approved, expected=True)
            require_discovery(client, approved, {APPOINTMENT})
            status.require_tool(client, approved, offered=True)
            status.expect(client, approved, conversation, missing, stage="before subscribing", private=private)
            origin = status.pairing(client, approved, conversation)
            paired = parameters(APPOINTMENT, "sender-outage-control")
            paired["arguments"]["origin"] = origin
            since = len(reader.peers.events)
            receipt = live.subscribe(client, worker, listener, approved, paired)
            private = (*private, origin, paired["delivery"]["url"], receipt["id"])
            inventories = {("changes-inventory", ALICE.address), ("changes-report-VEVENT", ALICE.address)}
            wait_for_reads(reader.peers, listener, since, inventories, "paired control's quiet baseline")

            def saved_status(stage, *, outcome="available"):
                return saved_appointment_status(client, approved, conversation, receipt, private,
                                                stage=stage, outcome=outcome)

            print("CHECK sender-outage: initial delivery and recorded acknowledgment", flush=True)
            status.await_observation(lambda: saved_status("paired registration before delivery"),
                                     monitoring="ready", delivery="unverified")
            title = "Fictional sender outage control appointment"
            appointment_path = collection_for(ALICE.address) + "outage-control.ics"
            member = appointment("sender-outage-control@example.invalid", "outage-control", title)
            private = (*private, title, appointment_path, member.uid, PRIVATE_NOTE, PRIVATE_LOCATION)
            reader.peers.members[appointment_path] = member
            delivered = receive_change(listener, paired, receipt, "added", private)
            private = (*private, delivered["event_id"], delivered["reference"])
            before = status.await_observation(lambda: saved_status("acknowledged registration before outage"),
                                              monitoring="ready", delivery="acknowledged")
            require_browser_delivery_history(reader, ALICE, approved, private, sender_unavailable=False)

            cleared = {live.ACTION: False, APPOINTMENT_OPT_IN: False}
            quiet_poll = (("dav-home", ALICE.address), ("changes-report-VEVENT", ALICE.address),
                          ("changes-inventory", ALICE.address), ("dav-home", ALICE.address))
            for attempt, (edits, checked) in enumerate((({}, True), (cleared, False)), start=1):
                print(f"CHECK sender-outage {attempt}: prepared review and fresh quiet provider check", flush=True)
                prepared = forms.discover(reader, forms.open_review(reader, ALICE))
                require_appointment_alert_review(prepared, ALICE, checked=True)
                live.require_checkbox(prepared, live.ACTION, checked=True)
                trial.no_callback(listener, "notification review without a new appointment change")
                wait_for_fresh_reads(peers, listener, quiet_poll, "quiet provider check before sender interruption")

                print(f"CHECK sender-outage {attempt}: sender unavailable with saved registration", flush=True)
                sender.close()
                (directory / "notify.sock").unlink()
                directory.rmdir()
                check_sender_unavailable(client, approved, conversation)
                require(saved_status("saved registration during configured sender outage", outcome="senderUnavailable")
                        == before,
                        "sender outage changed the saved registration's monitoring, acknowledgment or deadline")
                require_browser_delivery_history(reader, ALICE, approved, private, sender_unavailable=True)
                require(saved_status("saved registration after the browser review", outcome="senderUnavailable")
                        == before, "reviewing a planned disconnect changed the existing registration")
                unavailable = forms.discover(reader, prepared, edits)
                remembered_calendar_choice(unavailable, OWN_CALENDAR[ALICE.address][1])
                for name in ("renew", "listing", "calendarDetails"):
                    live.require_checkbox(unavailable, name, checked=True)
                require(not any(control.name in alert_names and control.kind == "checkbox" and not control.disabled
                                for control in unavailable.controls.form.controls),
                        "Check folders and calendars offered notifications while the sender was stopped")

                print(f"CHECK sender-outage {attempt}: sender recovery and preserved review", flush=True)
                listener = sender.enter_context(live.notify_peer(directory))
                require(saved_status("saved registration after sender recovery") == before,
                        "sender recovery changed the saved registration's monitoring, acknowledgment or deadline")
                require_browser_delivery_history(reader, ALICE, approved, private, sender_unavailable=False)
                recovered = forms.discover(reader, unavailable)
                require_appointment_alert_review(recovered, ALICE, checked=checked)
                live.require_checkbox(recovered, live.ACTION, checked=checked)

                fresh = forms.discover(reader, forms.open_review(reader, ALICE))
                require_appointment_alert_review(fresh, ALICE, checked=True)
                live.require_checkbox(fresh, live.ACTION, checked=True)

            live.discover(client, approved, expected=True)
            require_discovery(client, approved, {APPOINTMENT})
            trial.no_callback(listener, "sender recovery without a new appointment change")
            live.unsubscribe(client, approved, paired)
            status.expect(client, approved, conversation, missing, stage="after removing the paired registration",
                          private=private)
        with patch.dict(os.environ):
            os.environ.pop(trial.TRIAL_ENV, None)
            with calendar_reader(runtime, stage, peers):
                print("CHECK sender-outage: restarted reader with sender unconfigured", flush=True)
                status.require_tool(client, approved, offered=False)
                status.require_refused(client, approved, conversation, private=private)
    print("PASS sender outage preserved the acknowledged registration and unfinished review", flush=True)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--scratch-root", default=Path("/tmp").resolve(), type=Path)
    parser.add_argument("--case", choices=("sender-outage", "restart-overlap"), help="run only the selected fixture")
    options = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Run the installed change test as an unprivileged account")
    scratch = options.scratch_root
    if not scratch.is_absolute() or scratch.resolve() != scratch or not scratch.is_dir():
        parser.error("--scratch-root must be an existing canonical absolute directory")
    os.umask(0o077)
    try:
        stage = mail.binary_path(options.candidate)
        cases = (exercise, check_private_mail_policy_change, check_sender_outage)
        if options.case == "sender-outage":
            cases = (check_sender_outage,)
        elif options.case == "restart-overlap":
            cases = (exercise,)
        else:
            controls = subprocess.run((sys.executable, "-I", "-B", str(SOURCE / "live_change_shutdown.py"),
                                       "--scratch-root", str(scratch)), check=False, timeout=45)
            require(controls.returncode == 0, "calendar shutdown controls failed")
        for case in cases:
            with TemporaryDirectory(prefix="pnchg-", dir=scratch) as work:
                case(stage, Path(work))
    except Exception as failure:
        if isinstance(failure, RehearsalError):
            print(f"Installed calendar changes failed: {failure}", file=sys.stderr)
        else:
            print(f"Installed calendar change fixture failed ({type(failure).__name__})", file=sys.stderr)
        peer_failure = getattr(failure, "coincident_peer_failure", None)
        if isinstance(peer_failure, PeerFailure):
            print(f"Coincident {peer_failure.safe_diagnostic()}", file=sys.stderr)
        return 1
    if options.case is None:
        print("PASS installed calendar change feeds")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
