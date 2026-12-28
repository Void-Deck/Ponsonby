#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise progress writes on the installed MCP tool with a change-feed peer."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
from select import select
import sys
from tempfile import TemporaryDirectory
from threading import Event, Lock
from unittest.mock import patch
from xml.sax.saxutils import escape

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

import account_calendar as calendar
from account_calendar_peers import CALDAV, DAV, row
import event_trial as trial
from live_change_peers import ChangePeers
import live_events as live
from local_privacy import LocalPrivacy
import mailbox_consent as mail
from mailbox_peers import BOB
import protocol
from protocol import RehearsalError, require
from renewable_access import INTERACTIVE

UPDATE = "update_task"
MULTI_SENTENCE = "Checked the fixture. Packed the samples."
SHORT_NOTE = "Packed the indigo compass."
READ_GATE_SECONDS = 5


class DiscardedSaveResponse:
    def sendall(self, _data):
        # The provider commits the write but the client sees a closed connection.
        pass


class ProgressPeers(ChangePeers):
    def __init__(self, context):
        super().__init__(context)
        self.report_lock = Lock()
        self.held_report = None
        self.put_requests = []
        self.drop_save_response = False

    def accept(self, listener, name, protocol, stop):
        if name != "https":
            super().accept(listener, name, protocol, stop)
            return
        accept = super().accept
        with ThreadPoolExecutor(max_workers=3) as workers:
            futures = [workers.submit(accept, listener, name, protocol, stop) for _ in range(3)]
            for future in futures:
                future.result()

    @contextmanager
    def hold_next_task_report(self):
        entered, resume, resumed = Event(), Event(), Event()
        gate = entered, resume, resumed
        with self.report_lock:
            require(self.held_report is None, "a task report was already held")
            self.held_report = gate
        try:
            yield gate
        finally:
            resume.set()
            with self.report_lock:
                if self.held_report is gate:
                    self.held_report = None

    def respond(self, tls, method, path, headers, query, address):
        if method == "PROPFIND" and address == self.managed_address and headers.get("depth") == "0":
            member = self.members.get(path)
            if member is not None and member.kind == "VTODO" and self.private and path.startswith(self.created):
                self.require_metadata(query)
                properties = [property.tag for property in query.find(DAV + "prop")]
                require(sorted(properties) == [DAV + "current-user-privilege-set", DAV + "getetag"],
                        "task write preflight requested unexpected member data")
                metadata = (f"<d:getetag>{escape(member.etag)}</d:getetag>"
                            f"<d:current-user-privilege-set>{self.managed_privileges}</d:current-user-privilege-set>")
                self.multistatus(tls, (row(path, metadata),))
                return
        if method == "REPORT" and address == self.managed_address and path == self.created:
            component = query.find(f"{CALDAV}filter/{CALDAV}comp-filter/{CALDAV}comp-filter")
            if component is not None and component.get("name") == "VTODO":
                with self.report_lock:
                    gate, self.held_report = self.held_report, None
                if gate is not None:
                    entered, resume, resumed = gate
                    entered.set()
                    require(resume.wait(READ_GATE_SECONDS), "fixture did not resume the held task report")
                    resumed.set()
        super().respond(tls, method, path, headers, query, address)

    def respond_member(self, tls, method, path, headers, body, address):
        if method == "PUT":
            match = headers.get("if-match")
            self.put_requests.append((path, match))
            member = self.members.get(path)
            if member is not None and match != member.etag:
                require(match is not None, "task update omitted its provider revision")
                self.empty(tls, "412 Precondition Failed")
                return
            if self.drop_save_response:
                require(member is not None, "the lost-response control did not update an existing member")
                self.drop_save_response = False
                tls = DiscardedSaveResponse()
        super().respond_member(tls, method, path, headers, body, address)


def require_progress_schema(reader, session):
    tools = reader.rpc(session.access, "tools/list").get("tools")
    require(isinstance(tools, list), "the approved session did not receive a tool list")
    matching = [tool for tool in tools if tool.get("name") == UPDATE]
    require(len(matching) == 1, "the approved session was not offered one task update tool")
    change = matching[0].get("inputSchema", {}).get("properties", {}).get("change", {})
    alternatives = change.get("anyOf", [change])
    progress = [branch.get("properties", {}).get("progress", {}) for branch in alternatives]
    require(any(field.get("type") == "string" for field in progress),
            "the advertised task update did not accept text progress")


def update(reader, session, list_ref, task, progress, *, on_sent=None):
    return reader.call_envelope(session, UPDATE, {"listRef": list_ref, **task, "change": {"progress": progress}},
                                on_sent=on_sent)


def read_progress(reader, session, list_ref, reference, title, expected):
    opened = reader.call_json(session, "get_task", {"listRef": list_ref, "reference": reference})
    require(opened.get("status") == "found", "updated task could not be reopened")
    return require_open_task(opened.get("task"), title, expected)


def require_open_task(task, title, progress):
    identity = calendar.item_revision(task, title)
    require(task.get("status") == "open" and task.get("progress") == progress,
            "the open task did not have the exact progress requested")
    return identity


def require_outcome(reader, envelope, status, *, failed):
    result = envelope.get("result")
    require(isinstance(result, dict) and (result.get("isError") is True) == failed,
            f"task update did not return the expected {status} result envelope")
    outcome = reader.tool_json(result)
    require(isinstance(outcome, dict) and outcome.get("status") == status,
            f"task update did not report {status}")
    return outcome


def describe_outcome(envelope):
    error = envelope.get("error")
    if isinstance(error, dict):
        code = error.get("code")
        return f"JSON-RPC error ({code})" if type(code) is int else "JSON-RPC error without numeric code"
    result = envelope.get("result")
    if not isinstance(result, dict):
        return "missing tool result"
    items = result.get("content")
    if not isinstance(items, list) or len(items) != 1 or not isinstance(items[0], dict):
        return "unexpected tool content shape"
    try:
        payload = json.loads(items[0].get("text", ""))
    except (ValueError, TypeError):
        return "non-JSON tool result"
    status = payload.get("status") if isinstance(payload, dict) else None
    if status not in ("saved", "unavailable", "conflict", "unknown"):
        status = "unrecognized status"
    result_class = "tool error" if result.get("isError") is True else "tool success"
    return f"{result_class} ({status})"


def require_invalid_input(reader, session, list_ref, identity):
    rejected = update(reader, session, list_ref, identity, "   ")
    error = rejected.get("error")
    require(isinstance(error, dict) and error.get("code") == -32602,
            "the installed MCP server did not reject blank progress as invalid arguments")


def exercise(reader, session, list_ref, path, title, opened, previous_notice, receive_revision, privacy):
    peers = reader.peers
    require_progress_schema(reader, session)
    original = calendar.item_revision(opened.get("task"), title)
    require(opened["task"].get("status") == "open", "the approved task was not open before updates")

    for progress in (MULTI_SENTENCE, SHORT_NOTE):
        before = len(peers.put_requests)
        original_etag = peers.members[path].etag
        if progress == MULTI_SENTENCE:
            response_while_held = False
            puts_while_held = 0
            with peers.hold_next_task_report() as (entered, resume, resumed):
                require(entered.wait(live.WAIT), "no managed-calendar VTODO report reached the peer before submission")

                def release_report(connection):
                    nonlocal response_while_held, puts_while_held
                    require(not resumed.is_set(), "the task report resumed before the update request was sent")
                    ready, _, _ = select([connection], [], [], 0.5)
                    response_while_held = bool(ready)
                    puts_while_held = len(peers.put_requests) - before
                    resume.set()

                envelope = update(reader, session, list_ref, original, progress, on_sent=release_report)
                require(resumed.is_set(), "the held task report did not resume")
            require(not response_while_held and puts_while_held == 0,
                    f"progress during held task report observed early response={response_while_held}, "
                    f"early PUTs={puts_while_held}, outcome={describe_outcome(envelope)}")
        else:
            envelope = update(reader, session, list_ref, original, progress)

        saved = require_outcome(reader, envelope, "saved", failed=False)
        confirmed = require_open_task(saved.get("task"), title, progress)
        require(confirmed["revision"] != original["revision"], "the progress save did not advance the revision")
        require(peers.put_requests[before:] == [(path, original_etag)],
                "progress did not produce exactly one conditional provider write")

        notice = receive_revision(progress)
        require(notice["reference"] == previous_notice["reference"]
                and notice["event_id"] != previous_notice["event_id"],
                "the progress notification did not identify a new revision of the same task")
        require(read_progress(reader, session, list_ref, notice["reference"], title, progress) == confirmed,
                "the notification did not reopen the confirmed progress revision")
        privacy.require_absent((title, progress), "a confirmed task progress revision", running=True)
        stale, original = original, confirmed
        previous_notice = notice

    before = len(peers.put_requests)
    current_member = peers.members[path]
    require_invalid_input(reader, session, list_ref, original)
    require(len(peers.put_requests) == before, "blank progress reached the task write boundary")
    require_outcome(reader, update(reader, session, list_ref, stale, "Another note."), "conflict", failed=True)
    require(peers.members[path] == current_member and len(peers.put_requests) <= before + 1,
            "a stale progress request changed the provider task or was replayed")
    require(read_progress(reader, session, list_ref, original["reference"], title, SHORT_NOTE) == original,
            "refused progress changed the confirmed revision")
    print("PASS advertised progress, an overlapping task check, two confirmed saves and notifications, "
          "invalid input and revision conflict", flush=True)


def exercise_withdrawn_update(reader, observer, observer_list_ref, observer_reference, path, title, writer):
    peers = reader.peers
    writer_list_ref = calendar.native_task_list_ref(reader, writer)
    listed = reader.call_json(writer, "list_tasks", {"listRef": writer_list_ref})
    require(listed.get("status") == "listed" and isinstance(listed.get("tasks"), list),
            "the independent writer could not read its approved task list")
    matches = [task for task in listed["tasks"] if task.get("title") == title]
    require(len(matches) == 1, "the independent writer did not find the established task")
    writer_identity = read_progress(reader, writer, writer_list_ref, matches[0]["reference"], title, SHORT_NOTE)
    before = len(peers.put_requests)
    member = peers.members[path]
    with peers.hold_next_task_report() as (entered, resume, resumed):
        require(entered.wait(live.WAIT), "the active monitor did not reach its task report before withdrawal")

        def withdraw_before_release(connection):
            ready, _, _ = select([connection], [], [], 0.5)
            require(not ready and not resumed.is_set() and len(peers.put_requests) == before,
                    "the queued update returned or reached the provider before withdrawal")
            reader.revoke(writer)
            require(not resumed.is_set(), "the provider report resumed before the independent writer was revoked")
            resume.set()

        progress = "This update should be withheld."
        payload = {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {
            "name": UPDATE,
            "arguments": {"listRef": writer_list_ref, **writer_identity, "change": {"progress": progress}},
        }}
        status, _, body = protocol.request(reader.mcp, "POST", "/mcp", headers={
            "Authorization": f"Bearer {writer.access}",
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "MCP-Protocol-Version": "2025-11-25",
        }, body=json.dumps(payload), on_sent=withdraw_before_release)
        require(resumed.is_set(), "the overlapping provider report did not resume after withdrawal")

    require(status == 200, f"the queued update did not reach tool dispatch (HTTP {status})")
    private = (title, progress, SHORT_NOTE, writer_identity["reference"], writer_identity["revision"])
    require(all(value.encode("ascii") not in body for value in private),
            "the withdrawn request returned private task data")
    envelope = json.loads(body)
    require(envelope.get("id") == 10 and envelope.get("jsonrpc") == "2.0",
            "the withdrawn update did not return its requested JSON-RPC envelope")
    require_outcome(reader, envelope, "unavailable", failed=True)
    read_progress(reader, observer, observer_list_ref, observer_reference, title, SHORT_NOTE)
    require(len(peers.put_requests) == before and peers.members[path] == member,
            "the withdrawn request reached the provider write boundary or changed the task")
    print("PASS a queued update lost its independent authorization before the active task report resumed", flush=True)


def exercise_lost_save(reader, session, list_ref):
    peers = reader.peers
    title = "Fictional task for a lost save response"
    created = reader.call_json(session, "create_task", {
        "listRef": list_ref, "title": title, "requestId": "32151438-00d6-4e4f-93e2-7baa17b3a165",
    })
    require(created.get("status") == "saved", "the lost-response control task was not created")
    identity = calendar.item_revision(created.get("task"), title)
    path, etag = peers.put_requests[-1]
    require(etag is None, "the lost-response control did not create a fresh member")
    original = peers.members[path]
    before = len(peers.put_requests)
    peers.drop_save_response = True
    outcome = update(reader, session, list_ref, identity, SHORT_NOTE)
    require_outcome(reader, outcome, "unknown", failed=True)
    require(not peers.drop_save_response and peers.members[path] != original,
            "the lost-response fixture did not commit and lose the provider response")
    require(peers.put_requests[before:] == [(path, original.etag)],
            "the ambiguous progress update issued more than one provider write")
    print("PASS a committed progress update with a lost response reported unknown without replay", flush=True)


def run_progress_check(stage, work):
    import live_changes as changes

    runtime, reader = calendar.install_tasks(stage, work, ProgressPeers, task_writes=True)
    peers = reader.peers
    directory = work / "notify"
    privacy = LocalPrivacy(runtime)
    request = changes.parameters(changes.TASK, "managed-task-progress")
    with (peers.serve(runtime.relay), live.notify_peer(directory) as listener, ThreadPoolExecutor(1) as worker,
          patch.dict(os.environ, {trial.TRIAL_ENV: str(directory)}), privacy.listening(stage)):
        listener.settimeout(changes.POLL_DEADLINE)
        with patch.object(mail, "SCOPE", INTERACTIVE), patch.object(protocol, "SCOPE", INTERACTIVE):
            review = changes.prepare(reader, BOB, first=True)
            review = calendar.create_task_calendar(reader, review, account=BOB, task_writes=True)
            changes.require_unchecked(review, changes.TASK_OPT_IN)
            choice = review.controls.choice_for("Ponsonby")
            session = calendar.grant(reader, BOB, review, choice,
                                     {**changes.TASK_WRITE, **changes.RENEW, changes.TASK_OPT_IN: "on"})

        list_ref = calendar.native_task_list_ref(reader, session)
        client = trial.TrialClient(reader, session, session)
        changes.require_discovery(client, session, {changes.TASK})
        since = len(peers.events)
        receipt = live.subscribe(client, worker, listener, session, request)
        changes.wait_for_reads(peers, listener, since, {
            ("changes-inventory", BOB.address), ("changes-report-VEVENT", BOB.address),
            ("changes-report-VTODO", BOB.address),
        }, "active task monitor baseline")

        title = "Fictional task to inventory telescope cases"
        path = changes.save_task(reader, session, list_ref, title, "f908a34e-905c-430d-b793-1deb2d49002d")
        private = (BOB.address, BOB.password, trial.SECRET, path, peers.members[path].uid, title)
        added = changes.receive_change(listener, request, receipt, "added", private)
        opened = changes.open_change(reader, session, added, title, list_ref=list_ref)

        def receive_revision(progress):
            return changes.receive_change(listener, request, receipt, "revised", (*private, progress))

        exercise(reader, session, list_ref, path, title, opened, added, receive_revision, privacy)
        with patch.object(mail, "SCOPE", INTERACTIVE), patch.object(protocol, "SCOPE", INTERACTIVE):
            review = changes.prepare(reader, BOB)
            choice = review.controls.choice_for("Ponsonby")
            writer = calendar.grant(reader, BOB, review, choice, {**changes.TASK_WRITE, **changes.RENEW})
        require(isinstance(writer.refresh, str) and writer.refresh and writer.refresh != session.refresh,
                "the withdrawal control did not obtain an independent renewable connection")
        exercise_withdrawn_update(reader, session, list_ref, added["reference"], path, title, writer)
        markers = (title, MULTI_SENTENCE, SHORT_NOTE, BOB.password, trial.SECRET, *session, *writer)
        privacy.require_absent(markers, "active task progress delivery", running=True)
        live.unsubscribe(client, session, request)
        exercise_lost_save(reader, session, list_ref)
        peers.checked_events(0)
    privacy.require_absent(markers, "task progress reader shutdown")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--scratch-root", default=Path("/tmp").resolve(), type=Path)
    options = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Run the installed task progress test as an unprivileged account")
    scratch = options.scratch_root
    if not scratch.is_absolute() or scratch.resolve() != scratch or not scratch.is_dir():
        parser.error("--scratch-root must be an existing canonical absolute directory")
    os.umask(0o077)
    try:
        with TemporaryDirectory(prefix="pnprogress-", dir=scratch) as work:
            run_progress_check(mail.binary_path(options.candidate), Path(work))
    except RehearsalError as failure:
        print(f"Installed task progress check failed: {failure}", file=sys.stderr)
        return 1
    except Exception as failure:
        print(f"Installed task progress fixture failed ({type(failure).__name__})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
