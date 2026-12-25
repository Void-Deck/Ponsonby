#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Check installed task and appointment change feeds with disposable OAuth and CalDAV peers."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime
import json
import os
from pathlib import Path
from select import select
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

import account_calendar as calendar
from account_calendar_peers import OWN_CALENDAR
import event_trial as trial
from live_change_peers import (
    ChangePeers, PRIVATE_LOCATION, PRIVATE_NOTE, PRIVATE_UID, appointment, collection_for, revise, unmanaged_task,
)
import live_events as live
from live_reminders import acknowledge_release, request_release
import mailbox_consent as mail
from mailbox_peers import ALICE, BOB, HOLDER
from oauth_diagnostics import exchange_rendered_approval
import protocol
from protocol import RehearsalError, require
import reconnect_forms as forms
from renewable_access import INTERACTIVE, require_renewable

TASK = "ponsonby.task.changed"
APPOINTMENT = "ponsonby.appointment.changed"
TASK_OPT_IN = "notifyTaskChanges"
APPOINTMENT_OPT_IN = "notifyAppointmentChanges"
CHANGE_KINDS = {"added", "revised", "noLongerListed"}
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
    matches = [field for field in review.controls.fields if field.get("name") == name
               and field.get("type") == "checkbox" and "disabled" not in field]
    require(len(matches) == 1 and matches[0].get("value", "on") == "on" and "checked" not in matches[0],
            f"{name} was not rendered as a distinct unchecked opt-in")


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
        require(isinstance(inputs, dict) and inputs.get("type") == "object"
                and inputs.get("properties", {}) == {} and inputs.get("required", []) == [],
                "change discovery offered filter arguments")
        require(isinstance(payload, dict) and payload.get("type") == "object"
                and isinstance(payload.get("properties"), dict)
                and set(payload["properties"]) == {"reference", "change"}
                and set(payload.get("required", [])) == {"reference", "change"},
                "discovered change payload included data beyond the reference and change")
        reference = payload["properties"]["reference"]
        change = payload["properties"]["change"]
        require(isinstance(reference, dict) and reference.get("type") == "string"
                and isinstance(change, dict) and set(change.get("enum", [])) == CHANGE_KINDS,
                "discovered payload did not declare the opaque reference and three change kinds")


def require_ineligible(client, listener, session, request, operation):
    trial.require_error(client.rpc(session, "events/subscribe", request), operation)
    trial.no_callback(listener, operation)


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

    review = prepare(reader, BOB)
    require_unchecked(review, TASK_OPT_IN)
    require_unchecked(review, APPOINTMENT_OPT_IN)
    bob = calendar.grant(reader, BOB, review, review.controls.choice_for("Ponsonby"),
                         {**DETAILS, **TASK_WRITE, **RENEW, TASK_OPT_IN: "on", APPOINTMENT_OPT_IN: "on"})
    review = prepare(reader, BOB)
    require_unchecked(review, TASK_OPT_IN)
    require_unchecked(review, APPOINTMENT_OPT_IN)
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
    for session, request, operation in (
        (alice_old, alice_appointment, "first additional mailbox's previous renewable approval"),
        (bob_old, bob_task, "additional mailbox's previous renewable approval"),
        (alice, bob_task, "appointment grant used for task changes"),
        (alice, {**alice_appointment, "arguments": {"limit": 1}}, "appointment change filter"),
        (bob, {**bob_task, "arguments": {"filter": "title"}}, "task change filter"),
    ):
        require_ineligible(client, listener, session, request, operation)
    print("PASS independently unchecked consent, renewable read prerequisites, prior grants and event catalog",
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
    deadline = monotonic() + POLL_DEADLINE
    while monotonic() < deadline:
        if expected.issubset(peers.checked_events(since)):
            live.expect_no_delivery(listener, QUIET_GRACE, operation)
            return
        ready, _, _ = select([listener], [], [], 0.1)
        require(not ready, f"{operation} started an unexpected notification exchange")
    require(False, f"{operation} did not reach the expected provider reads")


@contextmanager
def next_change(listener, request, receipt, change, private):
    with live.next_notify(listener, request) as (connection, frame):
        require(frame["subscription"] == receipt["id"], "change switched subscriptions")
        notice = frame["notice"]
        require(isinstance(notice, dict)
                and set(notice) == {"kind", "event_id", "occurred_ms", "reference", "change"},
                "change notice omitted a required field or exposed additional data")
        require(notice["kind"] == request["name"] and notice["change"] == change,
                f"expected a {change} delivery on {request['name']}")
        require(type(notice["occurred_ms"]) is int and 0 < notice["occurred_ms"] <= live.unix_ms(),
                "change notice omitted a plausible observation time")
        for field in ("event_id", "reference"):
            value = notice[field]
            require(isinstance(value, str) and value and not any(marker in value for marker in private),
                    "change notice exposed a fixture credential, provider coordinate or private content")
        yield connection, notice


def receive_change(listener, request, receipt, change, private):
    with next_change(listener, request, receipt, change, private) as (connection, notice):
        require(request_release(connection) == b"+", "reader withheld an authorized current change")
        acknowledge_release(connection)
        return notice


def open_change(reader, session, notice, title, *, list_ref=None):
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
        require(isinstance(start, str) and datetime.fromisoformat(start) == datetime(2091, 7, 2, 14, tzinfo=UTC)
                and item.get("location") is None,
                "appointment reference lost the distant one-off date or revealed unapproved location")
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
    since = len(peers.events)
    del peers.members[path]
    wait_for_reads(peers, listener, since, {(f"changes-incomplete-{component}", account.address)},
                   f"incomplete {component} inventory")
    peers.incomplete_reports.remove(incomplete)
    gone = receive_change(listener, request, receipt, "noLongerListed", private)
    mark_disappearance(gone, previous)


def calendar_paths(peers):
    return {
        "alice-baseline": collection_for(ALICE.address) + "fixture-alice-baseline.ics",
        "alice-added": collection_for(ALICE.address) + "fixture-alice-new.ics",
        "alice-withdrawn": collection_for(ALICE.address) + "fixture-alice-withdrawn.ics",
        "bob-added": peers.created + "fixture-additional-new.ics",
        "bob-unmanaged": peers.created + "fixture-foreign-task.ics",
    }


def exercise(stage, work):
    runtime, reader = mail.install_runtime(work, stage, legacy=True, peer_type=ChangePeers)
    activation = runtime.installed(stage, "enable-multi-mailbox")
    require(activation.get("status") == "multi-mailbox-enabled", "could not activate the fictional second mailbox")
    for directory in calendar.STORAGE_DIRECTORIES:
        (runtime.install.data / directory).mkdir(mode=0o700)
    storage = runtime.installed(stage, calendar.INITIALIZE)
    calendar.configure(runtime, {**calendar.PROFILE, "write": True, "allowCreation": True, "taskRead": True,
                                 "taskWrite": True, "taskDelete": True, "storeId": storage["storeId"]})
    peers = reader.peers
    directory = work / "notify"
    with peers.serve(runtime.relay), live.notify_peer(directory) as listener, ThreadPoolExecutor(1) as worker:
        listener.settimeout(POLL_DEADLINE)
        with patch.dict(os.environ, {trial.TRIAL_ENV: str(directory)}):
            with runtime.listening(stage):
                with patch.object(mail, "SCOPE", INTERACTIVE), patch.object(protocol, "SCOPE", INTERACTIVE):
                    client, alice, bob = approve_connections(reader, listener)
                list_ref = calendar.native_task_list_ref(reader, bob)
                paths = calendar_paths(peers)
                baseline_task = save_task(reader, bob, list_ref, "Fictional task baseline",
                                          "73744926-674b-4d2e-8552-49d2718cff01")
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
                    "Fictional hidden annex", "fixture-appt-first", "hidden-change", "etag-only-change",
                )
                task = receive_change(listener, task_request, task_receipt, "added", private)
                open_change(reader, bob, task, task_title, list_ref=list_ref)

                peers.members[paths["bob-added"]] = bob_event
                mixed = receive_change(listener, bob_request, bob_receipt, "added", private)
                open_change(reader, bob, mixed, bob_title)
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
                fresh_title = "Fictional revised appointment title"
                stale = revise(event, "stale-revision", before=event_title, after=stale_title)
                peers.members[paths["alice-added"]] = stale
                with next_change(listener, alice_request, alice_receipt, "revised",
                                 (*private, stale_title)) as (connection, _):
                    peers.members[paths["alice-added"]] = revise(
                        stale, "current-revision", before=stale_title, after=fresh_title,
                    )
                    require(request_release(connection) in {b"", b"-"},
                            "reader released a stale appointment revision after verified replacement")
                fresh = receive_change(listener, alice_request, alice_receipt, "revised", (*private, fresh_title))
                require(fresh["event_id"] != added["event_id"], "appointment revision reused the addition's event ID")
                open_change(reader, alice, fresh, fresh_title)
                print("PASS visible revisions on both feeds and stale appointment withholding before release",
                      flush=True)

            since = len(peers.events)
            with runtime.listening(stage):
                wait_for_reads(peers, listener, since, inventories, "restart after acknowledged changes")
                observe_incomplete_then_disappearance(
                    peers, listener, alice_request, alice_receipt, paths["alice-added"], fresh, private,
                    account=ALICE, component="VEVENT",
                )
                observe_incomplete_then_disappearance(
                    peers, listener, task_request, task_receipt, task_path, revised_task, private,
                    account=BOB, component="VTODO",
                )
                print("PASS restart, incomplete report refusal and both disappearance references", flush=True)

                peers.members[baseline_task] = revise(peers.members[baseline_task], "cancel-task",
                                                      before="Fictional task baseline", after="Fictional canceled task")
                with next_change(listener, task_request, task_receipt, "revised",
                                 (*private, "Fictional canceled task")) as (connection, _):
                    live.unsubscribe(client, bob, task_request)
                    require(request_release(connection) in {b"", b"-"},
                            "reader released a task change after subscription cancellation")

                still_allowed = "Fictional mixed appointment after task cancellation"
                peers.members[paths["bob-added"]] = revise(bob_event, "mixed-appt-current",
                                                           before=bob_title, after=still_allowed)
                notice = receive_change(listener, bob_request, bob_receipt, "revised", (*private, still_allowed))
                open_change(reader, bob, notice, still_allowed)
                withdrawn_title = "Fictional appointment after withdrawal"
                peers.members[paths["alice-withdrawn"]] = appointment(
                    "fixture-withdrawn@example.invalid", "withdrawn-appt", withdrawn_title,
                )
                with next_change(listener, alice_request, alice_receipt, "added",
                                 (*private, withdrawn_title, "fixture-withdrawn@example.invalid")) as (connection, _):
                    live.revoke_while_waiting(client, alice, connection)
                live.expect_no_delivery(listener, live.POLL_WINDOW, "withdrawn appointment and canceled task change")
                peers.checked_events(0)
                print("PASS pending cancellation, OAuth withdrawal and independent surviving appointment feed", flush=True)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--scratch-root", default=Path("/tmp").resolve(), type=Path)
    options = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Run the installed change test as an unprivileged account")
    scratch = options.scratch_root
    if not scratch.is_absolute() or scratch.resolve() != scratch or not scratch.is_dir():
        parser.error("--scratch-root must be an existing canonical absolute directory")
    os.umask(0o077)
    try:
        with TemporaryDirectory(prefix="pnchg-", dir=scratch) as work:
            exercise(mail.binary_path(options.candidate), Path(work))
    except RehearsalError as failure:
        print(f"Installed calendar changes failed: {failure}", file=sys.stderr)
        return 1
    except Exception as failure:
        print(f"Installed calendar change fixture failed ({type(failure).__name__})", file=sys.stderr)
        return 1
    print("PASS installed calendar change feeds")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
