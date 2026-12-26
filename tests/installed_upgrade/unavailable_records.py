#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Check unavailable task and draft results through the installed MCP endpoint."""

from argparse import ArgumentParser
from http.client import HTTPException
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Event
from uuid import uuid4
from xml.sax.saxutils import escape

SOURCE = Path(__file__).resolve().parent
sys.path.insert(0, str(SOURCE))
sys.path.insert(0, str(SOURCE.parent))

from account_calendar import (
    create_task_calendar, grant, install_tasks, item_revision, native_task_list_ref, prepare,
)
from account_calendar_peers import CalendarWriterPeers, row
from mailbox_consent import LISTING, binary_path, install_runtime
from mailbox_folders import DRAFT, FolderPeers
from mailbox_peers import ALICE, BOB
from protocol import RehearsalError, require


class TaskAccessPeers(CalendarWriterPeers):
    def __init__(self, context):
        super().__init__(context)
        self.read_access_withdrawn = Event()

    def deny_read(self, tls, address):
        require(address == BOB.address, "withdrawn read reached a different account")
        self.events.append(("dav-task-read-withdrawn", address))
        self.empty(tls, "403 Forbidden")

    def respond(self, tls, method, path, headers, query, address):
        if method == "REPORT" and path == self.created and self.read_access_withdrawn.is_set():
            self.deny_read(tls, address)
            return
        if method == "PROPFIND" and headers.get("depth") == "0" and path in self.members:
            require(address == BOB.address, "task member probe reached a different account")
            self.require_metadata(query)
            if self.read_access_withdrawn.is_set():
                self.deny_read(tls, address)
            else:
                etag = escape(self.members[path].etag)
                properties = (f"<d:getetag>{etag}</d:getetag>"
                              f"<d:current-user-privilege-set>{self.managed_privileges}</d:current-user-privilege-set>")
                self.multistatus(tls, (row(path, properties),))
            return
        super().respond(tls, method, path, headers, query, address)

    def respond_member(self, tls, method, path, headers, body, address):
        if method in {"GET", "HEAD"} and path in self.members and self.read_access_withdrawn.is_set():
            self.deny_read(tls, address)
            return
        super().respond_member(tls, method, path, headers, body, address)


def expect_unavailable(reader, session, tool, arguments, message, *, private_text):
    reply = reader.call_envelope(session, tool, arguments)
    result = reply.get("result")
    require("error" not in reply and isinstance(result, dict) and result.get("isError") is not True,
            f"{tool} returned an error envelope for an unavailable record")
    require(reader.tool_json(result) == {"status": "unavailable", "message": message},
            f"{tool} did not return the safe unavailable record projection")
    wire = json.dumps(reply)
    require(all(value not in wire for value in private_text),
            f"{tool} exposed private information for an unavailable record")


def expect_invalid_arguments(reader, session, tool, arguments):
    start = len(reader.peers.events)
    reply = reader.call_envelope(session, tool, arguments)
    error = reply.get("error")
    require("result" not in reply and isinstance(error, dict) and error.get("code") == -32602,
            f"{tool} did not reject malformed arguments as invalid input")
    require(reader.peers.checked_events(start) == [], f"malformed {tool} contacted the provider")


def task_session(reader):
    _, prepared, _ = prepare(reader, BOB, first=True, password=BOB.password)
    review = create_task_calendar(reader, prepared, account=BOB, task_writes=True)
    return grant(reader, BOB, review, review.controls.choice_for("Ponsonby"), {
        "calendarTaskRead": "on", "calendarTaskWrite": "on", "calendarTaskDelete": "on",
    })


def exercise_task(stage, work):
    runtime, reader = install_tasks(stage, work, TaskAccessPeers, task_writes=True)
    title = "Fictional archive restoration"
    progress = "The index is ready. The last folder needs a new label."
    stale_progress = "Fictional stale update must remain unsaved."
    with reader.peers.serve(runtime.relay), runtime.listening(stage):
        session = task_session(reader)
        list_arguments = {"listRef": native_task_list_ref(reader, session)}
        saved = reader.call_json(session, "create_task", {**list_arguments, "requestId": str(uuid4()), "title": title})
        require(saved.get("status") == "saved", "fictional task could not be created")
        initial = item_revision(saved.get("task"), title)
        task_arguments = {**list_arguments, "reference": initial["reference"]}

        edited = reader.call_json(session, "update_task", {
            **list_arguments, **initial, "change": {"progress": progress},
        })
        require(edited.get("status") == "saved", "valid progress could not be saved")
        latest = item_revision(edited.get("task"), title)
        require(latest["reference"] == initial["reference"] and latest["revision"] != initial["revision"],
                "successful task update did not advance the revision of the original task")

        start = len(reader.peers.events)
        stale_reply = reader.call_envelope(session, "update_task", {
            **list_arguments, **initial, "change": {"progress": stale_progress},
        })
        stale_result = stale_reply.get("result")
        require("error" not in stale_reply and isinstance(stale_result, dict) and stale_result.get("isError") is True,
                "stale update did not return an MCP tool error")
        stale = reader.tool_json(stale_result)
        message = stale.get("message")
        require(stale.get("status") == "conflict" and isinstance(message, str) and "reopen" in message.lower(),
                "stale update did not report conflict and tell the caller to reopen the task")
        require(("dav-save-VTODO", BOB.address) not in reader.peers.checked_events(start),
                "stale update reached a task write at the provider")
        opened = reader.call_json(session, "get_task", task_arguments)
        require(opened.get("status") == "found" and item_revision(opened.get("task"), title) == latest
                and opened["task"].get("progress") == progress,
                "reopening after stale update did not return the saved progress and revision")

        expect_invalid_arguments(reader, session, "get_task", {**list_arguments, "reference": 42})
        expect_invalid_arguments(reader, session, "get_task", {**list_arguments, "reference": "short"})
        expect_invalid_arguments(reader, session, "update_task", {
            **list_arguments, **latest, "change": {"progress": False},
        })

        private_text = (title, progress, stale_progress, BOB.address, BOB.password, *latest.values())
        start = len(reader.peers.events)
        reader.peers.read_access_withdrawn.set()
        try:
            expect_unavailable(reader, session, "get_task", task_arguments, "Task unavailable.",
                               private_text=private_text)
            require(("dav-task-read-withdrawn", BOB.address) in reader.peers.checked_events(start),
                    "the inaccessible task case never reached the provider denial")
        finally:
            reader.peers.read_access_withdrawn.clear()

        reopened = reader.call_json(session, "get_task", task_arguments)
        require(reopened.get("status") == "found" and item_revision(reopened.get("task"), title) == latest,
                "restored provider access did not reveal the same task and revision")
        deleted = reader.call_json(session, "delete_task", {**list_arguments, **latest})
        require(deleted.get("status") == "deleted", "fictional task was not deleted")
        expect_unavailable(reader, session, "get_task", task_arguments, "Task unavailable.",
                           private_text=private_text)

        reader.revoke(session)
        start = len(reader.peers.events)
        reader.rpc(session.access, "tools/call", {"name": "get_task", "arguments": task_arguments}, status=401)
        require(reader.peers.checked_events(start) == [], "revoked bearer reached the task provider")


def expect_draft_conflict(reader, session, arguments, message):
    start = len(reader.peers.events)
    reply = reader.call_envelope(session, "save_draft", arguments)
    result = reply.get("result")
    require("error" not in reply and isinstance(result, dict) and result.get("isError") is True,
            "draft conflict did not return an MCP tool error")
    require(reader.tool_json(result) == {"status": "conflict", "message": message},
            "draft conflict did not give the guidance for the requested operation")
    require(all(verb != "imap-append-draft" for verb, _ in reader.peers.checked_events(start)),
            "a conflicting request appended a draft")


def create_fixture_draft(reader, session, account, request_id):
    start = len(reader.peers.events)
    saved = reader.call_json(session, "save_draft", {"requestId": request_id, "draft": DRAFT})
    reference, revision = saved.get("reference"), saved.get("revision")
    require(saved.get("status") == "saved" and isinstance(reference, str) and reference
            and isinstance(revision, str) and revision, "fictional draft did not return a save receipt")
    appends = [(verb, address) for verb, address in reader.peers.checked_events(start) if verb == "imap-append-draft"]
    require(appends == [("imap-append-draft", account.address)],
            "initial draft creation did not append exactly once in the approved mailbox")
    return reference, revision


def stale_draft_edit(reference, revision):
    # Alter one hex digit to present a well-formed revision that cannot match the saved draft.
    stale_revision = ("1" if revision[0] == "0" else "0") + revision[1:]
    return {
        "requestId": str(uuid4()), "reference": reference,
        "expectedRevision": stale_revision, "draft": {**DRAFT, "subject": "Fictional updated timetable"},
    }


def exercise_draft_conflicts(reader, session):
    request_id = "fictional-draft-original"
    reference, revision = create_fixture_draft(reader, session, ALICE, request_id)
    edit = stale_draft_edit(reference, revision)
    expect_draft_conflict(reader, session, {"requestId": request_id, "draft": edit["draft"]},
                          "Check the original request before creating another draft.")
    expect_draft_conflict(reader, session, edit, "Reopen the draft and check its revision before editing.")

    reopened = reader.call_json(session, "get_draft", {"reference": reference})
    require(reopened.get("status") == "found" and reopened.get("draft") == DRAFT
            and reopened.get("revision") == revision, "a draft conflict changed the original draft or revision")


def exercise_write_only_draft_conflict(reader):
    _, prepared = reader.prepare(BOB, password=BOB.password)
    require(prepared.controls.offers("account-drafts", "0-write"),
            "draft consent did not offer a write-only choice")
    session = reader.finish_prepared(BOB, prepared, {**LISTING, "account-drafts": "0-write"})
    tools = {tool.get("name") for tool in reader.rpc(session.access, "tools/list").get("tools", [])}
    require("save_draft" in tools and "get_draft" not in tools,
            "write-only approval did not expose saving without opening drafts")

    reference, revision = create_fixture_draft(reader, session, BOB, "fictional-write-only-draft")
    original = reader.peers.drafts[BOB.address]
    expect_unavailable(reader, session, "get_draft", {"reference": reference}, "Draft unavailable.",
                       private_text=(reference, revision, BOB.address, BOB.password, DRAFT["subject"], DRAFT["body"]))
    expect_draft_conflict(reader, session, stale_draft_edit(reference, revision),
                          "Ask the mailbox holder to check the draft before editing again.")
    require(reader.peers.drafts[BOB.address] == original, "write-only conflict changed the original draft bytes")


def exercise_draft(stage, work):
    runtime, reader = install_runtime(work, stage, private_mail=True, peer_type=FolderPeers)
    with reader.peers.serve(runtime.relay), runtime.listening(stage):
        _, prepared = reader.prepare(ALICE, password=ALICE.password)
        session = reader.finish_prepared(ALICE, prepared, {**LISTING, "account-drafts": "0-both"})
        tools = reader.rpc(session.access, "tools/list")
        require(any(tool.get("name") == "get_draft" for tool in tools.get("tools", [])),
                "draft read was not granted in the installed consent flow")
        reference = "Missing_Fictional_42"
        expect_unavailable(reader, session, "get_draft", {"reference": reference}, "Draft unavailable.",
                           private_text=(reference, ALICE.address, ALICE.password, DRAFT["subject"], DRAFT["body"]))
        expect_invalid_arguments(reader, session, "get_draft", {"reference": "not a valid reference"})
        exercise_draft_conflicts(reader, session)
        exercise_write_only_draft_conflict(reader)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True, help="absolute candidate native ponsonby-stage")
    parser.add_argument("--scratch-root", type=Path, default=Path("/tmp"), help="short private Unix socket root")
    options = parser.parse_args()
    os.umask(0o077)
    require(os.getuid() != 0, "run as a non-root user")
    stage = binary_path(options.candidate)
    with TemporaryDirectory(prefix="pon-refs-", dir=options.scratch_root) as temporary:
        root = Path(temporary)
        require(len(os.fsencode(root / "draft" / "relay" / "https.sock")) < 104,
                "socket path too long; use a short scratch root")
        for exercise, name in ((exercise_task, "task"), (exercise_draft, "draft")):
            work = root / name
            work.mkdir(mode=0o700)
            exercise(stage, work)
    print("Installed MCP returned safe, distinct outcomes for unavailable and invalid record requests.")


if __name__ == "__main__":
    try:
        main()
    except (HTTPException, OSError, RehearsalError, ValueError) as error:
        sys.exit(f"Unavailable record check failed: {error}")
