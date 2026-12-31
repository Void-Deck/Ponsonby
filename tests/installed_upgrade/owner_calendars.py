# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise calendar continuity when an installed service activates mailbox owners."""

from contextlib import contextmanager
from unittest.mock import patch

from account_calendar import (
    APPOINTMENT_WINDOW, CALENDAR_FLAGS, DETAILS, INITIALIZE, LIST_EVENTS, PROFILE, STORAGE_DIRECTORIES, TASKS,
    checkbox_offered, configure, create_task_calendar, grant, item_revision, native_task_list_ref, prepare,
    read_empty_calendar, refuse, selectable,
)
from account_calendar_peers import FOREIGN_TITLE, OWN_CALENDAR, READ
from mailbox_owners import activate
from mailbox_peers import BOB
from protocol import HOLDER, require
from unavailable_records import TaskAccessPeers, expect_unavailable

LISTING = {"listing": "on"}
LIST = {"list_messages"}
TASK_READ = {"calendarTaskRead": "on"}
TASK_WRITE = {**TASK_READ, "calendarTaskWrite": "on"}
HOLDER_CALENDAR = ("holder-read-only", "Fictional holder's read-only calendar")
TASK_TITLE = "Fictional observatory inventory"
PROGRESS = "The compass has been catalogued."
CREATE_TASK_ID = "6ff48a47-eb80-4b20-8701-2fba04eade87"
SAVE_EVENT_ID = "0a52e9c9-b790-4470-9076-e4e99977ca14"


class OwnerCalendarPeers(TaskAccessPeers):
    capabilities = "IMAP4rev1 NAMESPACE SPECIAL-USE LIST-EXTENDED"
    appointment_privileges = READ

    def __init__(self, context):
        super().__init__(context)
        self.https_connections = 0

    def https(self, tls):
        self.https_connections += 1
        super().https(tls)

    def mailbox_command(self, tls, stream, account, selection, tag, verb, argument):
        if verb == "NAMESPACE":
            require(not argument, "NAMESPACE unexpectedly supplied parameters")
            return f'* NAMESPACE (("" "/")) NIL NIL\r\n{tag} OK NAMESPACE\r\n'
        if verb in {"LIST", "XLIST"}:
            require(argument.startswith('"" '), "folder discovery did not start at the personal namespace")
            return f"{tag} OK {verb}\r\n"
        return super().mailbox_command(tls, stream, account, selection, tag, verb, argument)

    def respond_member(self, tls, method, path, headers, body, address):
        if method in {"GET", "HEAD"} and path in self.members:
            self.events.append(("dav-task-member-read", address))
        super().respond_member(tls, method, path, headers, body, address)


def seed_task(reader):
    _, review, _ = prepare(reader, BOB, first=True, password=BOB.password)
    review = create_task_calendar(reader, review, account=BOB, task_writes=True)
    session = grant(reader, BOB, review, review.controls.choice_for("Ponsonby"), TASK_WRITE)
    list_ref = native_task_list_ref(reader, session)
    saved = reader.call_json(session, "create_task", {
        "listRef": list_ref, "title": TASK_TITLE, "requestId": CREATE_TASK_ID,
    })
    require(saved.get("status") == "saved", "predecessor could not save its managed task")
    original = item_revision(saved.get("task"), TASK_TITLE)
    edited = reader.call_json(session, "update_task", {
        "listRef": list_ref, **original, "change": {"progress": PROGRESS},
    })
    require(edited.get("status") == "saved", "predecessor could not save task progress")
    current = item_revision(edited.get("task"), TASK_TITLE)
    require(current["reference"] == original["reference"] and current["revision"] != original["revision"],
            "predecessor did not revise the managed task in place")
    reopen_task(reader, session, list_ref, current)
    return session, list_ref, current


def reopen_task(reader, session, list_ref, task):
    start = len(reader.peers.events)
    reopened = reader.call_json(session, "get_task", {"listRef": list_ref, "reference": task["reference"]})
    require(reopened.get("status") == "found" and item_revision(reopened.get("task"), TASK_TITLE) == task
            and reopened["task"].get("progress") == PROGRESS,
            "the approved owner could not reopen the existing task and saved progress")
    events = reader.peers.checked_events(start)
    require(events and all(verb.startswith("dav-") and address == BOB.address for verb, address in events),
            "opening the saved task did not stay within the owning calendar provider")


@contextmanager
def without_provider_contact(reader, tool):
    peers = reader.peers
    start = len(peers.events)
    connections = (peers.https_connections, peers.imap_connections)
    yield
    require(peers.checked_events(start) == [] and (peers.https_connections, peers.imap_connections) == connections,
            f"denied {tool} contacted the provider")


def deny_task_read(reader, session, arguments):
    private = (TASK_TITLE, PROGRESS, BOB.address, BOB.password, arguments["listRef"], arguments["reference"])
    with without_provider_contact(reader, "get_task"):
        expect_unavailable(reader, session, "get_task", arguments, "Task unavailable.", private_text=private)


def deny_calendar_write(reader, session, tool, arguments):
    with without_provider_contact(reader, tool):
        reader.denied_call(session, tool, arguments, unavailable_status=True)


def prepare_holder_read_only(reader):
    _, review, page = prepare(reader, HOLDER, first=True, password=HOLDER.password)
    controls = review.controls
    own_choice = controls.choice_for(HOLDER_CALENDAR[1])
    require(selectable(controls) == {own_choice} and FOREIGN_TITLE.encode("ascii") not in page,
            "calendar discovery exposed a calendar outside the verified owner's account")

    read_permissions = {"calendarAvailability", "calendarDetails", "calendarLocation"}
    offered = {flag for flag in CALENDAR_FLAGS if checkbox_offered(controls, flag)}
    require(read_permissions <= offered, "read-only calendar omitted a separate availability, details, or location choice")
    require(offered <= read_permissions, "read-only appointment calendar offered an edit or task permission")
    require(controls.defaults_off("calendarChoice") and all(controls.defaults_off(flag) for flag in read_permissions),
            "the former holder's calendar or a read permission was already selected")
    return review, own_choice


def approve_holder_read_only(reader, foreign_choice, task_list, task):
    review, _ = prepare_holder_read_only(reader)
    refuse(reader, review, {"calendarChoice": foreign_choice, "calendarDetails": "on"},
           "another owner's managed calendar on the former holder's approval")

    review, own_choice = prepare_holder_read_only(reader)
    holder = grant(reader, HOLDER, review, own_choice, {"calendarDetails": "on"})
    reader.check_tools(holder.access, LIST | DETAILS, client_card=False)
    read_empty_calendar(reader, holder, HOLDER, LIST_EVENTS, {"status": "listed", "events": []})
    deny_calendar_write(reader, holder, "save_calendar_event", {
        **APPOINTMENT_WINDOW, "title": "Fictional unauthorized appointment", "requestId": SAVE_EVENT_ID,
    })
    deny_task_read(reader, holder, {
        "listRef": task_list, "reference": task["reference"],
    })
    deny_calendar_write(reader, holder, "update_task", {
        "listRef": task_list, **task, "change": {"progress": "Fictional cross-mailbox change."},
    })


def exercise_owner_calendar_upgrade(previous, candidate, work, *, install_runtime):
    runtime, reader = install_runtime(work, previous, legacy=True, peer_type=OwnerCalendarPeers)
    peers = reader.peers
    with patch.dict(OWN_CALENDAR, {HOLDER.address: HOLDER_CALENDAR}), peers.serve(runtime.relay):
        with runtime.listening(previous):
            old_holder = reader.connect(HOLDER)
            holder_reference = reader.list_message(old_holder.access, HOLDER)

        require(runtime.installed(previous, "enable-multi-mailbox") == {"status": "multi-mailbox-enabled"},
                "predecessor could not accept an additional calendar owner")
        for name in STORAGE_DIRECTORIES:
            (runtime.install.data / name).mkdir(mode=0o700)
        storage = runtime.installed(previous, INITIALIZE)
        configure(runtime, {**PROFILE, "write": True, "allowCreation": True, "taskRead": True,
                            "taskWrite": True, "taskDelete": True, "storeId": storage["storeId"]})

        with runtime.listening(previous):
            reader.message_body(old_holder.access, holder_reference, HOLDER)
            old_owner, list_ref, task = seed_task(reader)

        originals = peers.members.copy()
        require(len(originals) == 1, "predecessor did not leave exactly one saved calendar member")
        task_args = {"listRef": list_ref, "reference": task["reference"]}
        before_activation = len(peers.events)
        activate(runtime, candidate, peers)

        with runtime.listening(candidate):
            reader.expect_revoked(old_holder)
            reader.expect_revoked(old_owner)
            _, review, _ = prepare(reader, BOB)
            no_calendar = reader.finish_prepared(BOB, review, {**LISTING, "calendarChoice": "off"})
            reader.check_tools(no_calendar.access, LIST, client_card=False)
            deny_task_read(reader, no_calendar, task_args)

            _, review, _ = prepare(reader, BOB)
            managed_choice = review.controls.choice_for("Ponsonby")
            approve_holder_read_only(reader, managed_choice, list_ref, task)
            owner = grant(reader, BOB, review, managed_choice, TASK_READ)
            reader.check_tools(owner.access, LIST | TASKS, client_card=False)
            require(native_task_list_ref(reader, owner) == list_ref,
                    "reapproval returned a different identity for the managed task list")
            reopen_task(reader, owner, list_ref, task)
            deny_calendar_write(reader, owner, "update_task", {
                "listRef": list_ref, **task, "change": {"progress": "Fictional unauthorized change."},
            })
            deny_task_read(reader, no_calendar, task_args)

        with runtime.listening(candidate):
            reopen_task(reader, reader.refresh(owner), list_ref, task)

        mutations = [(verb, address) for verb, address in peers.checked_events(before_activation)
                     if verb in {"dav-create", "dav-acl", "dav-settings"} or verb.startswith(("dav-save-", "dav-delete-"))]
        require(not mutations and peers.members == originals,
                "activation, rediscovery, or read-only consent changed the original calendar or task")
    print("PASS mailbox owner activation preserved the managed task and required fresh, isolated calendar consent",
          flush=True)
