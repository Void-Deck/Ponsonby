#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Check fail-closed recovery after an interrupted installed combined-calendar observation."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
import json
import os
from pathlib import Path
from signal import SIGKILL
from subprocess import DEVNULL, Popen, TimeoutExpired
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

import account_calendar as calendar
import event_trial as trial
import live_changes as changes
from live_change_peers import CALDAV, DAV, ChangePeers, OWN_CALENDAR, appointment
import live_events as live
import mailbox_consent as mail
from mailbox_peers import ALICE, BOB
import protocol
from protocol import RehearsalError, require
from renewable_access import INTERACTIVE

TASK_TITLE = "Fictional task to realign the telescope"


class InterruptedCalendarPeers(ChangePeers):
    def __init__(self, context):
        super().__init__(context)
        self.held_report = None

    @contextmanager
    def hold_task_partition(self):
        reached, release = Event(), Event()
        self.held_report = reached, release
        try:
            yield reached
        finally:
            self.held_report = None
            release.set()

    def respond(self, tls, method, path, headers, query, address):
        hold = self.held_report
        if hold is not None and address == BOB.address and path == self.created and method == "REPORT":
            component = query.find(f"{CALDAV}filter/{CALDAV}comp-filter/{CALDAV}comp-filter")
            metadata_only = query.find(f"{DAV}prop/{CALDAV}calendar-data") is None
            if component is not None and component.get("name") == "VTODO" and metadata_only:
                require(headers.get("depth") == "1", "held task partition did not target its collection")
                self.require_calendar_query(query, "VTODO", {DAV + "getetag"})
                reached, release = hold
                reached.set()
                require(release.wait(10), "the test did not release the interrupted DAV peer")
                return
        super().respond(tls, method, path, headers, query, address)


@contextmanager
def reader_process(runtime, stage):
    command = (stage, "serve-installed", runtime.install.stage_root, str(runtime.ca), str(runtime.mcp_socket),
               str(runtime.oauth_socket), str(runtime.relay))
    with Popen(command, stdin=DEVNULL, stdout=DEVNULL, stderr=DEVNULL) as process:
        try:
            runtime.wait_ready(lambda: process.poll() is None)
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


def approve(reader):
    with patch.object(mail, "SCOPE", INTERACTIVE), patch.object(protocol, "SCOPE", INTERACTIVE):
        review = changes.prepare(reader, ALICE, first=True)
        alice_choice = review.controls.choice_for(OWN_CALENDAR[ALICE.address][1])
        alice = calendar.grant(reader, ALICE, review, alice_choice, {**changes.DETAILS, **changes.RENEW})
        review = changes.prepare(reader, BOB, first=True)
        review = calendar.create_task_calendar(reader, review, account=BOB, task_writes=True)
        changes.require_unchecked(review, changes.TASK_OPT_IN)
        bob = calendar.grant(reader, BOB, review, review.controls.choice_for("Ponsonby"),
                             {**changes.TASK_WRITE, **changes.RENEW, changes.TASK_OPT_IN: "on"})
    return alice, bob


def stored_task_reference(reader, bob, list_ref):
    listed = reader.call_json(bob, "list_tasks", {"listRef": list_ref})
    rows = listed.get("tasks")
    require(listed.get("status") == "listed" and isinstance(rows, list) and len(rows) == 1,
            "the combined calendar did not return exactly the saved fixture task")
    task = calendar.item_revision(rows[0], TASK_TITLE)
    return {"listRef": list_ref, "reference": task["reference"]}


def check_independent_calendar(reader, alice):
    observed = reader.call_json(alice, calendar.LIST_EVENTS, calendar.APPOINTMENT_WINDOW)
    require(observed == {"status": "listed", "events": []},
            "the separate appointment calendar was unavailable")


def wait_for_held_report(reached, listener):
    deadline = monotonic() + changes.POLL_DEADLINE
    while not reached.is_set() and monotonic() < deadline:
        live.expect_no_delivery(listener, 0.1, "unresolved combined observation")
    require(reached.is_set(), "the active combined change feed did not request its held VTODO partition")


def check_task_refused(reader, bob, arguments):
    request = {"jsonrpc": "2.0", "id": 86, "method": "tools/call",
               "params": {"name": "get_task", "arguments": arguments}}
    status, _, body = protocol.request(reader.mcp, "POST", "/mcp", headers={
        "Authorization": "Bearer " + bob.access,
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-11-25",
    }, body=json.dumps(request))
    if status == 401:
        return
    require(status == 200, f"interrupted account returned unexpected HTTP {status}")
    envelope = json.loads(body)
    require(isinstance(envelope, dict) and envelope.get("id") == 86,
            "interrupted account returned an unexpected MCP envelope")
    tool = envelope.get("result")
    require("error" not in envelope and isinstance(tool, dict) and tool.get("isError") is not True,
            "the interrupted combined calendar did not return a task result")
    require(reader.tool_json(tool) == {"status": "unavailable", "message": "Task unavailable."},
            "the interrupted combined calendar did not report that the old task reference was unavailable")


def exercise(stage, work):
    runtime, reader = calendar.install_tasks(stage, work, InterruptedCalendarPeers, task_writes=True)
    peers = reader.peers
    directory = work / "notify"
    with peers.serve(runtime.relay), live.notify_peer(directory) as listener, ThreadPoolExecutor(1) as worker:
        listener.settimeout(changes.POLL_DEADLINE)
        with patch.dict(os.environ, {trial.TRIAL_ENV: str(directory)}):
            with reader_process(runtime, stage) as process:
                alice, bob = approve(reader)
                list_ref = calendar.native_task_list_ref(reader, bob)
                path = changes.save_task(reader, bob, list_ref, TASK_TITLE, "c53b71d5-177e-4817-b27d-818806e7db67")
                arguments = stored_task_reference(reader, bob, list_ref)
                before = reader.call_json(bob, "get_task", arguments)
                require(before.get("status") == "found" and before.get("task", {}).get("title") == TASK_TITLE,
                        "the task reference was already inaccessible before the interrupted check")
                check_independent_calendar(reader, alice)

                client = trial.TrialClient(reader, alice, bob)
                request = changes.parameters(changes.TASK, "interrupted-combined")
                since = len(peers.events)
                live.subscribe(client, worker, listener, bob, request)
                changes.wait_for_reads(peers, listener, since, {
                    ("changes-inventory", BOB.address), ("changes-report-VEVENT", BOB.address),
                    ("changes-report-VTODO", BOB.address),
                }, "combined calendar quiet baseline")
                bob = live.rotate(reader, bob)
                changes.require_discovery(client, bob, {changes.TASK})
                original = peers.members[path]
                with peers.hold_task_partition() as reached:
                    replacement = appointment("fictional-replacement@example.invalid", "crash-replacement",
                                              "Fictional replacement in the combined calendar")
                    peers.members[path] = replace(replacement, etag=original.etag)
                    wait_for_held_report(reached, listener)
                    process.kill()
                    require(process.wait(timeout=5) == -SIGKILL, "reader did not exit from the deliberate process kill")
                    # The old task is once again authentic. Refusal after restart must come from the
                    # interrupted observation, not an ongoing provider conflict or missing object.
                    peers.members[path] = original

            with runtime.listening(stage):
                check_independent_calendar(reader, alice)
                check_task_refused(reader, bob, arguments)
                live.expect_no_delivery(listener, live.POLL_WINDOW, "combined calendar after interrupted observation")
                check_task_refused(reader, bob, arguments)
                peers.checked_events(0)
    print("PASS interrupted combined calendar withheld delivery and old task access across reader restart", flush=True)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--scratch-root", default=Path("/tmp").resolve(), type=Path)
    options = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Run the interrupted calendar journey as an unprivileged account")
    scratch = options.scratch_root
    if not scratch.is_absolute() or scratch.resolve() != scratch or not scratch.is_dir():
        parser.error("--scratch-root must be an existing canonical absolute directory")
    os.umask(0o077)
    try:
        with TemporaryDirectory(prefix="pncrash-", dir=scratch) as work:
            exercise(mail.binary_path(options.candidate), Path(work))
    except RehearsalError as failure:
        print(f"Installed interrupted calendar changes failed: {failure}", file=sys.stderr)
        return 1
    except Exception as failure:
        print(f"Installed interrupted calendar fixture failed ({type(failure).__name__})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
