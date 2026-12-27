#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Check combined-calendar recovery after a crash, idle shutdown, and in-flight shutdown."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from dataclasses import replace
import json
import os
from pathlib import Path
from select import select
from signal import SIGKILL
import socket
import stat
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
from live_change_peers import HeldAppointmentReport as HeldCalendarReport
import live_events as live
import mailbox_consent as mail
from mailbox_peers import ALICE, BOB
import notification_status as status
import protocol
from protocol import PeerRehearsalError, ReaderLifetime, RehearsalError, require
from renewable_access import INTERACTIVE

TASK_TITLE = "Fictional task to realign the telescope"
COMBINED_POLL = frozenset({("changes-inventory", BOB.address), ("changes-report-VEVENT", BOB.address),
                           ("changes-report-VTODO", BOB.address)})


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


class OrderlyCalendarPeers(ChangePeers):
    def __init__(self, context):
        super().__init__(context)
        self.held_task_report = None

    def respond(self, tls, method, path, headers, query, address):
        report = self.held_task_report
        if (report is not None and address == report.address and self.private
                and path == self.created and method == "REPORT"):
            component = query.find(f"{CALDAV}filter/{CALDAV}comp-filter/{CALDAV}comp-filter")
            metadata_only = query.find(f"{DAV}prop/{CALDAV}calendar-data") is None
            if (component is not None and component.get("name") == "VTODO" and metadata_only
                    and component.find(CALDAV + "prop-filter") is None):
                require(headers.get("depth") == "1", "held REPORT did not target its collection")
                self.require_calendar_query(query, "VTODO", {DAV + "getetag"})
                self.held_task_report = None
                self.exchange_phase("dav-task-held-response")
                report.hold(self, tls)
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


def task_revision(reader, session, arguments, stage):
    result = reader.call_json(session, "get_task", arguments)
    require(result.get("status") == "found", f"approved task was unavailable {stage}")
    return calendar.item_revision(result.get("task"), TASK_TITLE)


def exercise_idle_shutdown(stage, work):
    runtime, reader = calendar.install_tasks(stage, work, ChangePeers, task_writes=True)
    directory = work / "notify"
    with (live.notify_peer(directory) as listener, patch.dict(os.environ, {trial.TRIAL_ENV: str(directory)})):
        with changes.calendar_reader(runtime, stage, reader.peers):
            alice, bob = approve(reader)
            check_independent_calendar(reader, alice)
            list_ref = calendar.native_task_list_ref(reader, bob)
            changes.save_task(reader, bob, list_ref, TASK_TITLE, "29db5d9f-6fa0-4439-ae1b-e270bf72fa3a")
            bob = live.rotate(reader, bob)
            arguments = stored_task_reference(reader, bob, list_ref)
            before = task_revision(reader, bob, arguments, "before idle shutdown")
            require(before["reference"] == arguments["reference"], "task open changed the saved reference")
        with changes.calendar_reader(runtime, stage, reader.peers):
            check_independent_calendar(reader, alice)
            require(task_revision(reader, bob, arguments, "after idle restart") == before,
                    "idle restart did not preserve the saved task and revision")
            live.expect_no_delivery(listener, 0, "idle restart without a subscription")
    print("PASS idle shutdown preserved the independent calendar and the same task revision", flush=True)


@contextmanager
def unwritable_anchor(anchor):
    original_mode = stat.S_IMODE(anchor.stat().st_mode)
    try:
        anchor.chmod(original_mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
        require(not os.access(anchor, os.W_OK), "disposable calendar anchor is still writable")
        yield
    finally:
        anchor.chmod(original_mode)


def start_shutdown(process):
    require(process.poll() is None, "reader exited before SIGTERM")
    deadline = monotonic() + 10
    process.terminate()
    return deadline


def wait_for_shutdown(process, deadline):
    try:
        return process.wait(timeout=max(0, deadline - monotonic()))
    except TimeoutExpired:
        process.kill()
        process.wait(timeout=5)
        raise RehearsalError("reader shutdown exceeded 10 seconds") from None


def stop_with_held_report(process, peers, report, stop, listener, *, anchor=None):
    wait_for_held_report(report.reached, listener)
    report.require_open(0)
    with nullcontext() if anchor is None else unwritable_anchor(anchor):
        stop.set()
        peers.reader_lifetime = ReaderLifetime(1, "stopping")
        exit_code = wait_for_shutdown(process, start_shutdown(process))
    if anchor is not None:
        require(exit_code > 0, "blocked calendar anchor did not cause a normal nonzero shutdown")
        peers.reader_lifetime = ReaderLifetime(1, "unverified-stop")
        report.abandon()
        return
    require(exit_code == 0, "orderly reader shutdown did not exit zero")
    peers.reader_lifetime = ReaderLifetime(1, "stopped")
    report.shutdown_finished.set()
    closed = report.cancelled.wait(6)
    peers.require_healthy()
    require(closed, "held REPORT closure was not observed after orderly shutdown")


def retire_relay_sockets(runtime):
    # The new reader must have fresh listeners, without any connections queued by its predecessor.
    for name in ("https.sock", "imaps.sock"):
        path = runtime.relay / name
        require(stat.S_ISSOCK(path.lstat().st_mode), "prior relay listener path was replaced")
        path.unlink()


def exercise_orderly_shutdown(stage, work, *, deny_anchor=False):
    runtime, reader = calendar.install_tasks(stage, work, OrderlyCalendarPeers, task_writes=True)
    peers = reader.peers
    directory = work / "notify"
    report = HeldCalendarReport(BOB.address)
    stop = Event()
    anchor = runtime.install.data / "task-anchor" if deny_anchor else None
    with (live.notify_peer(directory) as listener, ThreadPoolExecutor(1) as worker,
          patch.dict(os.environ, {trial.TRIAL_ENV: str(directory)})):
        listener.settimeout(changes.POLL_DEADLINE)
        peers.reader_lifetime = ReaderLifetime(1, "starting")
        with peers.serve(runtime.relay, stop=stop), reader_process(runtime, stage) as process:
            peers.reader_lifetime = ReaderLifetime(1, "running")
            alice, bob = approve(reader)
            check_independent_calendar(reader, alice)
            list_ref = calendar.native_task_list_ref(reader, bob)
            client = trial.TrialClient(reader, alice, bob)
            request = changes.parameters(changes.TASK, "orderly-combined")
            since = len(peers.events)
            receipt = live.subscribe(client, worker, listener, bob, request)
            changes.wait_for_reads(peers, listener, since, COMBINED_POLL, "quiet baseline before task addition")

            path = changes.save_task(reader, bob, list_ref, TASK_TITLE, "a85bd79c-5640-4605-a739-219507f7bf70")
            private = (BOB.address, BOB.password, bob.access, bob.refresh, trial.SECRET,
                       path, peers.members[path].uid, TASK_TITLE)
            changes.receive_change(listener, request, receipt, "added", private)
            bob = live.rotate(reader, bob)
            arguments = stored_task_reference(reader, bob, list_ref)
            before = task_revision(reader, bob, arguments, "before orderly shutdown")
            require(before["reference"] == arguments["reference"], "task open changed the saved reference")
            changes.require_discovery(client, bob, {changes.TASK})

            peers.held_task_report = report
            try:
                stop_with_held_report(process, peers, report, stop, listener, anchor=anchor)
            finally:
                peers.held_task_report = None
                if not report.shutdown_finished.is_set():
                    report.abandon()

        retire_relay_sockets(runtime)
        with changes.calendar_reader(runtime, stage, peers):
            check_independent_calendar(reader, alice)
            if deny_anchor:
                check_task_refused(reader, bob, arguments)
                live.expect_no_delivery(listener, 0, "restart after failed calendar shutdown")
            else:
                require(task_revision(reader, bob, arguments, "immediately after orderly restart") == before,
                        "orderly restart did not preserve the saved task and revision")
                # With no foreground reads, only the resumed subscription can supply this sequence.
                changes.wait_for_fresh_reads(peers, listener, COMBINED_POLL, "quiet change-feed recovery")
                require(task_revision(reader, bob, arguments, "after change-feed recovery") == before,
                        "resumed polling did not preserve the saved task and revision")
    if deny_anchor:
        print("PASS unwritable calendar anchor caused shutdown failure and preserved fail-closed task refusal",
              flush=True)
        return
    print("PASS orderly shutdown cancelled the held read and preserved the task and its acknowledged feed", flush=True)


def exercise_unwritable_anchor(stage, work):
    exercise_orderly_shutdown(stage, work, deny_anchor=True)


def wait_for_listener_retirement(path, process, callback, deadline):
    while monotonic() < deadline:
        require(process.poll() is None, "reader exited before retiring the listener")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            probe.setblocking(False)
            try:
                probe.connect(str(path))
            except (FileNotFoundError, ConnectionRefusedError):
                require(process.poll() is None, "reader exited before the acknowledgment")
                require(not select([callback], [], [], 0)[0], "notification callback closed before acknowledgment")
                return
            except BlockingIOError:
                # A full listener backlog does not establish stopped admission.
                pass
        wait = min(0.02, max(0, deadline - monotonic()))
        require(not select([callback], [], [], wait)[0], "notification callback closed before listener retirement")
    raise RehearsalError("reader listener did not retire while the notification awaited acknowledgment")


def task_delivery(client, bob, conversation, receipt, private):
    reply = status.call(client, bob, conversation, private=private)
    result = trial.result(reply, "task notification status")
    require(result.get("isError") is not True, "task notification status returned a tool error")
    value = client.reader.tool_json(result)
    require(value.get("status") == "available" and isinstance(value.get("events"), list),
            "task notification status was unavailable")
    rows = [row for row in value["events"] if isinstance(row, dict) and row.get("name") == changes.TASK]
    require(len(rows) == 1 and rows[0].get("registration") == "registered"
            and isinstance(rows[0].get("subscriptions"), list),
            "task notification status did not identify its registration")
    return status.single_subscription(rows[0]["subscriptions"], receipt).get("delivery")


def exercise_shutdown_acknowledgment(stage, work):
    runtime, reader = calendar.install_tasks(stage, work, ChangePeers, task_writes=True)
    peers = reader.peers
    directory = work / "notify"
    conversation = "fictional-shutdown-acknowledgment"
    with (live.notify_peer(directory) as listener, ThreadPoolExecutor(1) as worker,
          patch.dict(os.environ, {trial.TRIAL_ENV: str(directory)})):
        listener.settimeout(changes.POLL_DEADLINE)
        with peers.serve(runtime.relay), reader_process(runtime, stage) as process:
            alice, bob = approve(reader)
            list_ref = calendar.native_task_list_ref(reader, bob)
            client = trial.TrialClient(reader, alice, bob)
            request = changes.parameters(changes.TASK, "shutdown-acknowledgment")
            origin = status.pairing(client, bob, conversation)
            request["arguments"]["origin"] = origin
            since = len(peers.events)
            receipt = live.subscribe(client, worker, listener, bob, request)
            changes.wait_for_reads(peers, listener, since, COMBINED_POLL, "quiet baseline before task addition")

            path = changes.save_task(reader, bob, list_ref, TASK_TITLE, "9d38caba-c428-486f-99f6-2a90a49b7091")
            private = (BOB.address, BOB.password, bob.access, bob.refresh, trial.SECRET,
                       path, peers.members[path].uid, TASK_TITLE, conversation, origin)
            with changes.next_change(listener, request, receipt, "added", private) as (callback, notice):
                require(changes.request_release(callback) == b"+", "current change was not released for delivery")
                status_private = (*private, receipt["id"], notice["event_id"], notice["reference"])
                require(task_delivery(client, bob, conversation, receipt, status_private) == "unverified",
                        "delivery was marked acknowledged before the sender responded")
                deadline = start_shutdown(process)
                wait_for_listener_retirement(runtime.mcp_socket, process, callback, deadline)
                remaining = deadline - monotonic()
                require(remaining > 0, "shutdown deadline expired before acknowledgment")
                callback.settimeout(remaining)
                changes.acknowledge_release(callback)
                require(wait_for_shutdown(process, deadline) == 0, "shutdown with an acknowledged delivery did not exit zero")

        retire_relay_sockets(runtime)
        with changes.calendar_reader(runtime, stage, peers):
            changes.wait_for_fresh_reads(peers, listener, COMBINED_POLL, "restart after shutdown acknowledgment")
            require(task_delivery(client, bob, conversation, receipt, status_private) == "acknowledged",
                    "the reader did not retain the acknowledgment received during shutdown")
    print("PASS shutdown settled the authorized delivery after listener retirement and did not replay it", flush=True)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--case", choices=("crash", "idle", "orderly", "anchor", "acknowledgment"))
    parser.add_argument("--scratch-root", default=Path("/tmp").resolve(), type=Path)
    options = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Run the interrupted calendar journey as an unprivileged account")
    scratch = options.scratch_root
    if not scratch.is_absolute() or scratch.resolve() != scratch or not scratch.is_dir():
        parser.error("--scratch-root must be an existing canonical absolute directory")
    os.umask(0o077)
    if options.case in (None, "crash"):
        try:
            with TemporaryDirectory(prefix="pncrash-", dir=scratch) as work:
                exercise(mail.binary_path(options.candidate), Path(work))
        except RehearsalError as failure:
            print(f"Installed interrupted calendar changes failed: {failure}", file=sys.stderr)
            return 1
        except Exception as failure:
            print(f"Installed interrupted calendar fixture failed ({type(failure).__name__})", file=sys.stderr)
            return 1
    shutdown_cases = {
        "idle": exercise_idle_shutdown,
        "orderly": exercise_orderly_shutdown,
        "anchor": exercise_unwritable_anchor,
        "acknowledgment": exercise_shutdown_acknowledgment,
    }
    for case, run in shutdown_cases.items():
        if options.case not in (None, case):
            continue
        try:
            with TemporaryDirectory(prefix="pnstop-", dir=scratch) as work:
                run(mail.binary_path(options.candidate), Path(work))
        except PeerRehearsalError as failure:
            print(f"Installed {case} calendar shutdown failed: {failure.peer_failure.safe_diagnostic()}",
                  file=sys.stderr)
            return 1
        except RehearsalError as failure:
            print(f"Installed {case} calendar shutdown failed: {failure}", file=sys.stderr)
            return 1
        except Exception as failure:
            print(f"Installed {case} calendar fixture failed ({type(failure).__name__})", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
