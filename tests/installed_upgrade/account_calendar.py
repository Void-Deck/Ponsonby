#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise independent calendar grants through a native installed stage and fictional peers."""

from argparse import ArgumentParser
from dataclasses import replace
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from urllib.parse import parse_qs, urlsplit

SOURCE = Path(__file__).resolve().parent
sys.path.insert(0, str(SOURCE))

from account_calendar_peers import (
    AppointmentsAndTasksPeers, CalendarPeers, CalendarWriterPeers, FOREIGN_TITLE, OWN_CALENDAR, TaskCalendarPeers,
)
from mailbox_consent import LIST, LISTING, MailConsent, binary_path, install_runtime
from mailbox_peers import ALICE, BOB
from protocol import RehearsalError, cookie, require


PROFILE = {
    "version": 1,
    "zone": "UTC",
    "availability": True,
    "details": True,
    "location": False,
    "write": False,
    "allowCreation": False,
    "taskRead": False,
    "taskWrite": False,
    "taskDelete": False,
    "davHistoryDays": 0,
}
AVAILABILITY = "check_calendar_availability"
LIST_EVENTS = "list_calendar_events"
DETAILS = {"list_calendar_events", "search_calendar_events", "get_calendar_event", "search"}
APPOINTMENT_WINDOW = {"start": "2026-01-10T09:00:00Z", "end": "2026-01-10T10:00:00Z"}
TASKS = {"list_task_lists", "list_tasks", "search_tasks", "get_task"}
CALENDAR_FLAGS = ("calendarAvailability", "calendarDetails", "calendarLocation", "calendarWrite",
                  "calendarDelete", "calendarTaskRead", "calendarTaskWrite", "calendarTaskDelete")
STORAGE_DIRECTORIES = ("task-state", "task-anchor")
INITIALIZE = "initialize-account-calendar-storage"


class CalendarConsent(MailConsent):
    def __init__(self, page):
        self.labels = []
        self.label = None
        super().__init__(page)

    def handle_starttag(self, tag, attributes):
        super().handle_starttag(tag, attributes)
        if tag == "option" and self.select is not None and self.select.get("name") == "calendarChoice":
            self.label = []

    def handle_data(self, text):
        if self.label is not None:
            self.label.append(text)

    def handle_endtag(self, tag):
        if tag == "option" and self.label is not None:
            self.labels.append(("".join(self.label).strip(), self.options[-1].get("value")))
            self.label = None
        super().handle_endtag(tag)

    def choice_for(self, name):
        active = selectable(self)
        choices = [value for label, value in self.labels if label == name and value in active]
        require(len(choices) == 1, f"prepared review did not offer a unique choice for {name}")
        return choices[0]


def configure(runtime, profile):
    path = runtime.install.data / "config" / "account-calendars.json"
    path.write_text(json.dumps(profile) + "\n", encoding="ascii")
    path.chmod(0o400)


def selectable(controls):
    return {control.get("value") for control in controls.options + controls.fields
            if control.get("name") == "calendarChoice" and "disabled" not in control
            and control.get("type") != "hidden" and control.get("value") not in {None, "", "off"}}


def checkbox_offered(controls, name):
    return any(field.get("name") == name and field.get("type") == "checkbox" and
               field.get("value", "on") == "on" and "disabled" not in field for field in controls.fields)


def prepare(reader, account, *, first=False, password=None):
    review = reader.review(account, first=first)
    require(not selectable(review.controls), "initial review offered an unverified collection")
    credentials = {} if password is None else {"password": password}
    prepared, page = check_access(reader, account, review, credentials)
    return review, prepared, page


def check_access(reader, account, review, fields):
    start = len(reader.peers.events)
    status, headers, page = reader.submit(review, fields, decision="checkAccess")
    require(status == 200 and account.address.encode("ascii") in page,
            "Check access did not redisplay the signed-in mailbox review")
    controls = CalendarConsent(page)
    prepared = replace(review, cookie=cookie(headers), state=controls.hidden("state"),
                       csrf=controls.hidden("csrf"), controls=controls)
    require(prepared.state == review.state and prepared.cookie != review.cookie and prepared.csrf != review.csrf,
            "Check access did not rotate both browser proofs for the same transaction")
    require(not any(person.password.encode("ascii") in page for person in reader.peers.accounts.values()),
            "prepared calendar review disclosed a saved app password")
    events = reader.peers.checked_events(start)
    require(all(address == account.address for _, address in events),
            "Check access used a different mailbox's provider credentials")
    require(("dav-home", account.address) in events, "Check access did not discover the signed-in calendar home")
    return prepared, page


def prepare_read_only(reader, account, *, remembered_permissions=(), **credentials):
    review, prepared, page = prepare(reader, account, **credentials)
    controls = prepared.controls
    choices = selectable(controls)
    require(len(choices) == 1 and OWN_CALENDAR[account.address][1].encode("ascii") in page and
            FOREIGN_TITLE.encode("ascii") not in page,
            "Check access did not offer exactly the verified account's eligible calendar")
    require(checkbox_offered(controls, "calendarAvailability") and checkbox_offered(controls, "calendarDetails"),
            "eligible controls did not offer the operator's read permissions")
    require(not any(checkbox_offered(controls, flag) for flag in CALENDAR_FLAGS[2:]),
            "prepared review offered a permission above the operator's ceiling")
    choice = next(iter(choices))
    selected = [option.get("value") for option in controls.options
                if option.get("name") == "calendarChoice" and "selected" in option]
    checked = {field.get("name") for field in controls.fields
               if field.get("name") in CALENDAR_FLAGS and "checked" in field}
    if remembered_permissions:
        require(selected == [choice], "prepared review did not select the previously approved calendar")
    else:
        require(selected in ([], ["off"]), "calendar consent was selected by default")
    require(checked == set(remembered_permissions), "prepared review did not match the approved calendar permissions")
    return review, prepared, choice


def refuse(reader, review, choices, rule):
    start = len(reader.peers.events)
    status, headers, _ = reader.submit(review, choices)
    location = headers.get("Location")
    require(400 <= status < 500 and (not location or "code" not in parse_qs(urlsplit(location).query)),
            f"{rule} returned a registration code or accepted invalid consent")
    require(not any(verb == "dav-choice" for verb, _ in reader.peers.checked_events(start)),
            f"{rule} caused a collection access check")


def require_fresh_password(reader, account):
    review = reader.review(account, first=True)
    start = len(reader.peers.events)
    status, headers, page = reader.submit(review, {}, decision="checkAccess")
    require((400 <= status < 500 or (status == 200 and not selectable(MailConsent(page)))) and
            headers.get("Location") is None and reader.peers.checked_events(start) == [],
            "a rejected Allow saved an app password that a later review could use")


def grant(reader, account, review, choice, selected):
    start = len(reader.peers.events)
    session = reader.finish(review, {**LISTING, "calendarChoice": choice, **selected})
    events = reader.peers.checked_events(start)
    require(("dav-choice", account.address) in events and all(address == account.address for _, address in events),
            "Allow did not reverify the exact approved collection for the signed-in account")
    return session


def read_empty_calendar(reader, session, account, tool, expected):
    start = len(reader.peers.events)
    with reader.peers.event_read(account):
        result = reader.call_json(session, tool, APPOINTMENT_WINDOW)
    require(result == expected, f"authorized {tool} did not report the known empty appointment window")
    events = reader.peers.checked_events(start)
    require(("dav-appointments", account.address) in events and
            ("dav-appointment-inventory", account.address) in events and
            all(verb.startswith("dav-") and address == account.address for verb, address in events),
            f"authorized {tool} did not verify the same account's empty DAV collection")


def exercise_consent(stage, work):
    runtime, reader = install_runtime(work, stage, peer_type=CalendarPeers)
    configure(runtime, PROFILE)
    with reader.peers.serve(runtime.relay):
        with runtime.listening(stage):
            original, review, alice_choice = prepare_read_only(reader, ALICE, first=True, password=ALICE.password)
            alice_permissions = {"calendarAvailability": "on"}
            alice_form = {"calendarChoice": alice_choice, **alice_permissions}
            refuse(reader, original, alice_form, "unrotated browser proof")
            alice = grant(reader, ALICE, review, alice_choice, alice_permissions)
            start = len(reader.peers.events)
            reader.check_tools(alice.access, LIST | {AVAILABILITY})
            reader.denied_call(alice, LIST_EVENTS, APPOINTMENT_WINDOW, unavailable_status=True)
            require(reader.peers.checked_events(start) == [], "tool discovery or a denied call contacted DAV")
            read_empty_calendar(reader, alice, ALICE, AVAILABILITY, {"status": "known", "busy": []})

            _, review, _ = prepare_read_only(reader, BOB, first=True, password=BOB.password)
            refuse(reader, review, alice_form, "different mailbox's calendar choice")
            require_fresh_password(reader, BOB)
            _, review, bob_choice = prepare_read_only(reader, BOB, first=True, password=BOB.password)
            require(bob_choice != alice_choice, "two independently owned calendars shared a review choice")
            refuse(reader, review, {"calendarChoice": bob_choice, "calendarDetails": "on", "calendarLocation": "on"},
                   "location above the operator ceiling")
            _, review, bob_choice = prepare_read_only(reader, BOB, first=True, password=BOB.password)
            refuse(reader, review, {"calendarChoice": bob_choice, "calendarTaskWrite": "on"},
                   "task write without a task grant")
            _, review, bob_choice = prepare_read_only(reader, BOB, first=True, password=BOB.password)
            bob_permissions = {"calendarAvailability": "on", "calendarDetails": "on"}
            bob = grant(reader, BOB, review, bob_choice, bob_permissions)
            reader.check_tools(bob.access, LIST | DETAILS | {AVAILABILITY})
            read_empty_calendar(reader, bob, BOB, LIST_EVENTS, {"status": "listed", "events": []})

            _, review, _ = prepare_read_only(reader, ALICE, remembered_permissions=alice_permissions)
            start = len(reader.peers.events)
            alice_off = reader.finish(review, {**LISTING, "calendarChoice": "off"})
            require(not any(verb == "dav-choice" for verb, _ in reader.peers.checked_events(start)),
                    "choosing calendar off checked a collection")
            reader.check_tools(alice_off.access, LIST)
            reader.check_tools(alice.access, LIST | {AVAILABILITY})
            reader.check_tools(bob.access, LIST | DETAILS | {AVAILABILITY})

        with runtime.listening(stage):
            reader.check_tools(reader.refresh(alice).access, LIST | {AVAILABILITY})
            reader.check_tools(reader.refresh(alice_off).access, LIST)
            reader.check_tools(reader.refresh(bob).access, LIST | DETAILS | {AVAILABILITY})
            prepare_read_only(reader, ALICE)
            prepare_read_only(reader, BOB, remembered_permissions=bob_permissions)
    print("PASS installed calendar consent isolates discovery, operator caps and each OAuth grant", flush=True)


def exercise_disabled(stage, work):
    runtime, reader = install_runtime(work, stage, peer_type=CalendarPeers)
    configure(runtime, {**PROFILE, "availability": False, "details": False})
    with reader.peers.serve(runtime.relay), runtime.listening(stage):
        review = reader.review(ALICE, first=True)
        require(not selectable(review.controls) and
                not any(checkbox_offered(review.controls, flag) for flag in CALENDAR_FLAGS),
                "disabled operator profile displayed calendar controls")
        session = reader.connect_mailbox(ALICE, LISTING, review=review, password=ALICE.password)
        reader.check_tools(session.access, LIST)
        start = len(reader.peers.events)
        imap_connections = reader.peers.imap_connections
        availability = reader.call_json(session, AVAILABILITY, APPOINTMENT_WINDOW)
        require(availability == {"status": "unknown"},
                "a disabled calendar disclosed intervals or asserted that the window was free")
        require(reader.peers.checked_events(start) == [] and reader.peers.imap_connections == imap_connections,
                "a denied availability query contacted a provider")
        require(not any(verb.startswith("dav-") for verb, _ in reader.peers.checked_events(0)),
                "disabled operator profile contacted CalDAV")
    print("PASS disabled operator calendar profile preserves separately approved inbox access", flush=True)


def install_tasks(stage, work, peer_type, *, task_writes=False):
    runtime, reader = install_runtime(work, stage, peer_type=peer_type)
    for name in STORAGE_DIRECTORIES:
        (runtime.install.data / name).mkdir(mode=0o700)
    receipt = runtime.installed(stage, INITIALIZE)
    configure(runtime, {**PROFILE, "write": True, "allowCreation": True, "taskRead": True,
                        "taskWrite": task_writes, "taskDelete": task_writes,
                        "storeId": receipt["storeId"]})
    return runtime, reader


def create_task_calendar(reader, review, *, account=ALICE, task_writes=False):
    creation = review.controls.hidden("calendarCreation")
    start = len(reader.peers.events)
    status, headers, page = reader.submit(review, {"calendarCreation": creation}, decision="createCalendar")
    require(status == 200 and account.address.encode("ascii") in page,
            "explicit creation did not return to the signed-in calendar review")
    verbs = {verb for verb, address in reader.peers.checked_events(start) if address == account.address}
    require({"dav-fresh-child", "dav-create", "dav-acl", "dav-settings"} <= verbs and reader.peers.private,
            "explicit creation did not establish private settings on a new exact collection")
    controls = CalendarConsent(page)
    require(checkbox_offered(controls, "calendarTaskRead") and
            checkbox_offered(controls, "calendarTaskWrite") == task_writes and
            checkbox_offered(controls, "calendarTaskDelete") == task_writes,
            "provisioned task list did not offer exactly the applicable task ceiling")
    return replace(review, cookie=cookie(headers), state=controls.hidden("state"), csrf=controls.hidden("csrf"),
                   controls=controls)


def read_native_task_list(reader, session):
    reader.check_tools(session.access, LIST | TASKS)
    list_ref = native_task_list_ref(reader, session)
    require(reader.call_json(session, "list_tasks", {"listRef": list_ref}) == {"status": "listed", "tasks": []},
            "authorized task bearer did not read the known empty native task list")
    return list_ref


def native_task_list_ref(reader, session):
    result = reader.call_json(session, "list_task_lists", {})
    rows = result.get("lists")
    require(result.get("status") == "listed" and isinstance(rows, list) and len(rows) == 1 and
            rows[0].get("displayName") == "Ponsonby", "task consent did not expose the newly created native list")
    list_ref = rows[0].get("listRef")
    require(isinstance(list_ref, str) and list_ref and list_ref != reader.peers.created,
            "task list did not use an opaque session reference")
    return list_ref


def exercise_tasks(stage, work):
    runtime, reader = install_tasks(stage, work, TaskCalendarPeers)
    with reader.peers.serve(runtime.relay), runtime.listening(stage):
        _, review, _ = prepare(reader, ALICE, first=True, password=ALICE.password)
        require(not selectable(review.controls) and not checkbox_offered(review.controls, "calendarTaskRead") and
                reader.peers.created is None, "checking access activated or created an unapproved mixed calendar")
        earlier = reader.finish(review, LISTING)
        reader.check_tools(earlier.access, LIST)

        _, review, _ = prepare(reader, ALICE)
        renewed = create_task_calendar(reader, review)
        managed = renewed.controls.choice_for("Ponsonby")
        require(selectable(renewed.controls) == {managed}, "created task list was not the sole eligible calendar")
        reader.check_tools(earlier.access, LIST)

        alice = grant(reader, ALICE, renewed, managed, {"calendarTaskRead": "on"})
        list_ref = read_native_task_list(reader, alice)
        reader.denied_call(earlier, "list_tasks", {"listRef": list_ref}, unavailable_status=True)
        bob = reader.connect_mailbox(BOB, LISTING, password=BOB.password)
        reader.check_tools(bob.access, LIST)
        reader.denied_call(bob, "list_tasks", {"listRef": list_ref}, unavailable_status=True)
        reader.denied_call(alice, "create_task", {"listRef": list_ref,
                                               "requestId": "9d5916f0-d1e6-49eb-9d06-bd4f5c1479b0",
                                               "title": "Fictional unapproved task"}, unavailable_status=True)
    print("PASS a mailbox may grant read-only access to its explicitly provisioned task list", flush=True)


def exercise_tasks_with_appointments(stage, work):
    runtime, reader = install_tasks(stage, work, AppointmentsAndTasksPeers)
    _, ordinary_title = OWN_CALENDAR[ALICE.address]
    with reader.peers.serve(runtime.relay), runtime.listening(stage):
        _, review, _ = prepare(reader, ALICE, first=True, password=ALICE.password)
        ordinary = review.controls.choice_for(ordinary_title)
        require(selectable(review.controls) == {ordinary} and reader.peers.created is None,
                "initial discovery did not preserve the pre-existing ordinary appointments option")
        renewed = create_task_calendar(reader, review)
        ordinary = renewed.controls.choice_for(ordinary_title)
        managed = renewed.controls.choice_for("Ponsonby")
        require(ordinary != managed and selectable(renewed.controls) == {ordinary, managed},
                "new task calendar did not coexist with the independently selectable appointments calendar")
        alice = grant(reader, ALICE, renewed, managed, {"calendarTaskRead": "on"})
        list_ref = read_native_task_list(reader, alice)

        _, review, _ = prepare(reader, ALICE)
        ordinary = review.controls.choice_for(ordinary_title)
        appointments = grant(reader, ALICE, review, ordinary, {"calendarDetails": "on"})
        reader.check_tools(appointments.access, LIST | DETAILS)
        read_empty_calendar(reader, appointments, ALICE, LIST_EVENTS, {"status": "listed", "events": []})
        reader.denied_call(appointments, "list_tasks", {"listRef": list_ref}, unavailable_status=True)
        reader.check_tools(alice.access, LIST | TASKS)
    print("PASS an existing ordinary calendar does not block creating and independently granting a managed task list",
          flush=True)


def exercise_partial_task_choice(stage, work):
    runtime, reader = install_tasks(stage, work, TaskCalendarPeers)
    with reader.peers.serve(runtime.relay), runtime.listening(stage):
        _, review, _ = prepare(reader, ALICE, first=True, password=ALICE.password)
        managed_review = create_task_calendar(reader, review)
        managed_review.controls.choice_for("Ponsonby")
        start = len(reader.peers.events)
        refreshed, _ = check_access(reader, ALICE, managed_review, {"calendarTaskRead": "on"})
        refreshed.controls.choice_for("Ponsonby")
        require(refreshed.controls.defaults_off("calendarChoice"),
                "rechecking with only a task flag selected a calendar without consent")
        require(not any(verb in {"dav-fresh-child", "dav-create", "dav-acl", "dav-settings", "dav-task-membership"}
                        for verb, _ in reader.peers.checked_events(start)),
                "rechecking with a partial choice attempted provisioning or read task members")
        reader.check_tools(reader.finish(refreshed, LISTING).access, LIST)
    print("PASS rechecking incomplete task choices refreshes the review without granting calendar access", flush=True)


def exercise_replaced_task_storage(stage, work):
    runtime, reader = install_tasks(stage, work, TaskCalendarPeers)
    saved = work / "stopped-recovery"
    saved.mkdir(mode=0o700)
    with reader.peers.serve(runtime.relay):
        with runtime.listening(stage):
            _, review, _ = prepare(reader, ALICE, first=True, password=ALICE.password)
            review = create_task_calendar(reader, review)
            alice = grant(reader, ALICE, review, review.controls.choice_for("Ponsonby"), {"calendarTaskRead": "on"})
            list_ref = read_native_task_list(reader, alice)
            for name in STORAGE_DIRECTORIES:
                live = runtime.install.data / name
                original = live.rename(saved / name)
                shutil.copytree(original, live)
                before = {path.relative_to(original): entry for path, entry in storage_snapshot((original,)).items()}
                copied = {path.relative_to(live): entry for path, entry in storage_snapshot((live,)).items()}
                require(before == copied and not os.path.samestat(original.stat(), live.stat()),
                        "fixture did not substitute a distinct byte-identical storage directory")
            start = len(reader.peers.events)
            connections = reader.peers.imap_connections
            for tool, arguments in (("list_task_lists", {}), ("list_tasks", {"listRef": list_ref})):
                reply = reader.call_envelope(alice, tool, arguments)
                result = reply.get("result", {})
                require(result.get("isError") is True and reader.tool_json(result) == {"status": "unavailable"},
                        f"{tool} did not fail closed after live task storage replacement")
            require(reader.peers.checked_events(start) == [] and reader.peers.imap_connections == connections,
                    "a live task grant used a provider after its storage was replaced")
        for name in STORAGE_DIRECTORIES:
            live = runtime.install.data / name
            live.rename(saved / (name + "-copy"))
            (saved / name).rename(live)
        with runtime.listening(stage):
            require(read_native_task_list(reader, alice) == list_ref,
                    "stopped recovery did not preserve the original task list reference")
    print("PASS replacing live task stores fails closed until stopped recovery restores the original pair", flush=True)


def item_revision(item, title):
    require(isinstance(item, dict) and item.get("title") == title and
            all(isinstance(item.get(key), str) and item[key] for key in ("reference", "revision")),
            "calendar operation did not return the projected saved member and its opaque revision")
    return {key: item[key] for key in ("reference", "revision")}


def exercise_calendar_writes(stage, work):
    runtime, reader = install_tasks(stage, work, CalendarWriterPeers, task_writes=True)
    writer_tools = LIST | DETAILS | TASKS | {"create_task", "update_task", "save_calendar_event"}
    delete_tools = {"delete_task", "delete_calendar_event"}
    write_flags = {name: "on" for name in ("calendarDetails", "calendarWrite", "calendarTaskRead", "calendarTaskWrite")}
    times = {"start": "2030-07-02T14:00:00Z", "end": "2030-07-02T15:00:00Z"}
    task_title = "Fictional telescope battery check"
    event_title = "Fictional observatory appointment"
    with reader.peers.serve(runtime.relay), runtime.listening(stage):
        _, review, _ = prepare(reader, ALICE, first=True, password=ALICE.password)
        choice = review.controls.choice_for(OWN_CALENDAR[ALICE.address][1])
        alice = grant(reader, ALICE, review, choice, {"calendarAvailability": "on"})

        _, review, _ = prepare(reader, BOB, first=True, password=BOB.password)
        review = create_task_calendar(reader, review, account=BOB, task_writes=True)
        require(checkbox_offered(review.controls, "calendarWrite") and checkbox_offered(review.controls, "calendarDelete"),
                "managed calendar did not offer appointment writing and its separate deletion choice")
        bob = grant(reader, BOB, review, review.controls.choice_for("Ponsonby"), write_flags)
        reader.check_tools(bob.access, writer_tools)

        list_ref = native_task_list_ref(reader, bob)
        task = reader.call_json(bob, "create_task", {"listRef": list_ref, "title": task_title, "due": "2030-07-02",
                                                     "requestId": "ecf2f20b-aebc-45c5-9c69-d6bab4da0ec0"})
        appointment = reader.call_json(bob, "save_calendar_event", {**times, "title": event_title,
                                                                    "requestId": "8065c29a-33b5-485a-be01-02add6505f00"})
        require(task.get("status") == appointment.get("status") == "saved", "authorized DAV saves did not complete")
        task_args = {"listRef": list_ref, **item_revision(task.get("task"), task_title)}
        event_args = item_revision(appointment.get("event"), event_title)
        reader.denied_call(bob, "delete_task", task_args, unavailable_status=True)
        reader.denied_call(bob, "delete_calendar_event", event_args, unavailable_status=True)
        reader.denied_call(alice, "delete_task", task_args, unavailable_status=True)
        reader.denied_call(alice, "delete_calendar_event", event_args, unavailable_status=True)

        _, review, _ = prepare(reader, BOB)
        deleter = grant(reader, BOB, review, review.controls.choice_for("Ponsonby"),
                        {**write_flags, "calendarDelete": "on", "calendarTaskDelete": "on"})
        deleter = reader.refresh(deleter)
        reader.check_tools(deleter.access, writer_tools | delete_tools)
        reader.check_tools(bob.access, writer_tools)
        list_ref = native_task_list_ref(reader, deleter)
        tasks = reader.call_json(deleter, "list_tasks", {"listRef": list_ref})
        events = reader.call_json(deleter, LIST_EVENTS, times)
        require(tasks.get("status") == events.get("status") == "listed" and
                len(tasks.get("tasks", [])) == len(events.get("events", [])) == 1,
                "the refreshed mailbox did not read both of its saved native members")
        task_args = {"listRef": list_ref, **item_revision(tasks["tasks"][0], task_title)}
        event_args = item_revision(events["events"][0], event_title)
        require(reader.call_json(deleter, "delete_task", task_args) == {"status": "deleted"} and
                reader.call_json(deleter, "delete_calendar_event", event_args) == {"status": "deleted"},
                "the explicitly granted conditional deletions did not complete")
        mutations = [(verb, address) for verb, address in reader.peers.checked_events(0)
                     if verb.startswith(("dav-save-", "dav-delete-"))]
        require(mutations == [(verb, BOB.address) for verb in ("dav-save-VTODO", "dav-save-VEVENT",
                                                              "dav-delete-VTODO", "dav-delete-VEVENT")] and
                not reader.peers.members, "DAV mutations did not exclusively use Bob's credential and native collection")
        reader.revoke(deleter)
        reader.expect_revoked(deleter)
        reader.check_tools(alice.access, LIST | {AVAILABILITY})
        read_empty_calendar(reader, alice, ALICE, AVAILABILITY, {"status": "known", "busy": []})
    print("PASS the second mailbox can save and separately authorize task and appointment deletion", flush=True)


def storage_snapshot(directories):
    return {path: (stat.S_IMODE(path.stat().st_mode), path.read_bytes() if path.is_file() else None)
            for directory in directories for path in (directory, *directory.rglob("*"))}


def refuse_storage(runtime, stage, case):
    reply = runtime.command(stage, "owner-installed", runtime.install.stage_root, INITIALIZE)
    require(reply.returncode != 0, f"{case} initialized account calendar storage")


def exercise_storage(stage, work):
    runtime, _ = install_runtime(work, stage)
    state, anchor = (runtime.install.data / name for name in STORAGE_DIRECTORIES)
    require(not state.exists() and not anchor.exists(), "fixture task storage already existed")
    refuse_storage(runtime, stage, "missing private directories")
    require(not state.exists() and not anchor.exists(), "initialization created missing directories")

    state.mkdir(mode=0o700)
    anchor.symlink_to(state, target_is_directory=True)
    refuse_storage(runtime, stage, "aliased private directories")
    require(anchor.is_symlink() and not any(state.iterdir()), "alias rejection changed the target")
    anchor.unlink()
    anchor.mkdir(mode=0o700)

    for used in (state, anchor):
        sentinel = used / "existing-data"
        sentinel.write_bytes(b"Fictional pre-existing task data\n")
        before = storage_snapshot((state, anchor))
        refuse_storage(runtime, stage, f"used {used.name} directory")
        require(before == storage_snapshot((state, anchor)), "failed initialization changed used task storage")
        sentinel.unlink()

    anchor.chmod(0o750)
    refuse_storage(runtime, stage, "storage with group access")
    require(stat.S_IMODE(anchor.stat().st_mode) == 0o750 and not any(state.iterdir()) and not any(anchor.iterdir()),
            "failed initialization changed nonprivate task storage")
    anchor.chmod(0o700)

    receipt = runtime.installed(stage, INITIALIZE)
    store_id = receipt.get("storeId")
    require(receipt.get("status") == "account-calendar-storage-initialized" and
            isinstance(store_id, str) and re.fullmatch(r"[A-Za-z0-9_-]{43}", store_id) is not None,
            "calendar storage initializer omitted its opaque identification receipt")
    for directory in (state, anchor):
        metadata = directory.stat()
        require(stat.S_IMODE(metadata.st_mode) == 0o700 and metadata.st_uid == os.getuid() and
                any(directory.iterdir()), "calendar storage did not initialize each private directory")
    before = storage_snapshot((state, anchor))
    refuse_storage(runtime, stage, "repeated initialization")
    require(before == storage_snapshot((state, anchor)), "reinitialization changed existing task storage")
    print("PASS explicit calendar storage initialization requires fresh private distinct directories", flush=True)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True, help="absolute candidate native ponsonby-stage")
    cases = {"consent": exercise_consent, "disabled": exercise_disabled, "storage": exercise_storage,
             "tasks": exercise_tasks, "tasks-with-appointments": exercise_tasks_with_appointments,
             "partial-task-choice": exercise_partial_task_choice, "replaced-task-storage": exercise_replaced_task_storage,
             "calendar-writes": exercise_calendar_writes}
    parser.add_argument("--case", action="append", choices=tuple(cases))
    parser.add_argument("--scratch-root", type=Path, default=Path("/tmp"), help="short private Unix socket root")
    options = parser.parse_args()
    os.umask(0o077)
    require(os.getuid() != 0, "run as a non-root user")
    stage = binary_path(options.candidate)
    sys.path.insert(0, str(SOURCE.parent))
    with TemporaryDirectory(prefix="pon-calendar-", dir=options.scratch_root) as temporary:
        root = Path(temporary)
        for name in options.case or cases:
            work = root / name
            require(len(os.fsencode(work / "relay" / "https.sock")) < 104,
                    "socket path too long; use a short scratch root")
            work.mkdir(mode=0o700)
            cases[name](stage, work)


if __name__ == "__main__":
    try:
        main()
    except (RehearsalError, OSError, HTTPException, ValueError, AttributeError, TypeError, KeyError, ImportError,
            subprocess.SubprocessError) as error:
        reason = str(error) if isinstance(error, RehearsalError) else type(error).__name__
        raise SystemExit(f"FAIL: {reason}") from None
