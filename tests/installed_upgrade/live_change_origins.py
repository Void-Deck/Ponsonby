#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Check change-notification origin isolation on one installed OAuth connection."""

from argparse import ArgumentParser
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import re
from select import select
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from unittest.mock import patch
from uuid import uuid4
from xml.sax.saxutils import escape

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

import account_calendar as calendar
from account_calendar_peers import DAV, row
import event_trial as trial
from live_change_peers import ChangePeers, revise
import live_changes as changes
import live_events as events
from live_reminders import acknowledge_release, request_release
import mailbox_consent as mail
from mailbox_peers import BOB
import protocol
from protocol import RehearsalError, require
from renewable_access import INTERACTIVE

ORIGIN = "fictional-observatory-conversation"
PEER = "fictional-sundial-conversation"
ROLES = ("metadata", "paired", "other", "conflicting", "legacy")
ORIGIN_RECIPIENTS = ("other", "conflicting", "legacy")
PEER_RECIPIENTS = ("metadata", "paired", "conflicting", "legacy")
FEEDS = {"task": changes.TASK, "event": changes.APPOINTMENT}
COMPONENTS = {"task": "VTODO", "event": "VEVENT"}
TIMES = {"start": "2030-07-02T14:00:00Z", "end": "2030-07-02T15:00:00Z"}
TARGET = {"task": "Fictional inventory of compasses", "event": "Fictional compass workshop"}
EXTERNAL = {"task": "Fictional inventory of sextants", "event": "Fictional sextant workshop"}
CONTROL = {"task": "Fictional telescope checklist", "event": "Fictional telescope workshop"}


class OriginPeers(ChangePeers):
    def __init__(self, context):
        super().__init__(context)
        self.lose_delete_reply = None
        self.delete_attempts = []

    def is_managed_member(self, path, address):
        if address != self.managed_address or not self.private or self.created is None:
            return False
        return path.startswith(self.created) and re.fullmatch(r"[a-zA-Z0-9_-]+\.ics",
                                                              path.removeprefix(self.created)) is not None

    def respond(self, tls, method, path, headers, query, address):
        if method != "PROPFIND" or headers.get("depth") != "0" or path not in self.members:
            super().respond(tls, method, path, headers, query, address)
            return

        require(self.is_managed_member(path, address), "member metadata escaped the approved calendar")
        self.require_metadata(query)
        member = self.members[path]
        metadata = {
            DAV + "getetag": f"<d:getetag>{escape(member.etag)}</d:getetag>",
            DAV + "current-user-privilege-set": (
                f"<d:current-user-privilege-set>{self.managed_privileges}</d:current-user-privilege-set>"
            ),
        }
        properties = [field.tag for field in query.find(DAV + "prop")]
        require(properties and len(properties) == len(set(properties)) and set(properties) <= metadata.keys(),
                "member metadata requested unexpected or duplicate properties")
        self.multistatus(tls, (row(path, "".join(metadata[field] for field in properties)),))

    def respond_member(self, tls, method, path, headers, body, address):
        if method == "DELETE":
            self.delete_attempts.append(path)
            if path == self.lose_delete_reply:
                require(self.is_managed_member(path, address) and not body,
                        "lost-reply deletion targeted a different account or collection")
                member = self.members.get(path)
                require(member is not None and headers.get("if-match") == member.etag,
                        "lost-reply deletion omitted the current resource precondition")
                del self.members[path]
                self.deleted[path] = member.kind
                self.lose_delete_reply = None
                return  # The provider saved the deletion but closed without an HTTP response.
        super().respond_member(tls, method, path, headers, body, address)

    def path_for_title(self, title):
        summary = f"SUMMARY:{title}".encode("ascii")
        paths = [path for path, member in self.members.copy().items() if summary in member.body.splitlines()]
        require(len(paths) == 1, "provider did not hold exactly one member for the fixture title")
        return paths[0]

    def revise_title(self, before, after):
        path = self.path_for_title(before)
        self.members[path] = revise(self.members[path], uuid4().hex, before=f"SUMMARY:{before}",
                                    after=f"SUMMARY:{after}")


@dataclass(frozen=True)
class Subscription:
    item: str
    role: str
    request: dict
    receipt: dict


def tool(client, session, name, arguments, *, hint=None):
    parameters = {"name": name, "arguments": arguments}
    if hint is not None:
        parameters["_meta"] = {"openai/session": hint}
    result = trial.result(client.rpc(session, "tools/call", parameters), name)
    require(result.get("isError") is not True, f"{name} returned a tool error")
    return client.reader.tool_json(result)


def open_connection(reader, *, first=False, notify=False):
    with patch.object(mail, "SCOPE", INTERACTIVE), patch.object(protocol, "SCOPE", INTERACTIVE):
        review = changes.prepare(reader, BOB, first=first)
        if first:
            review = calendar.create_task_calendar(reader, review, account=BOB, task_writes=True)
        flags = ("calendarDetails", "calendarWrite", "calendarDelete", "calendarTaskRead", "calendarTaskWrite",
                 "calendarTaskDelete", "renew")
        choices = dict.fromkeys(flags, "on")
        if notify:
            choices.update({changes.TASK_OPT_IN: "on", changes.APPOINTMENT_OPT_IN: "on"})
        return calendar.grant(reader, BOB, review, review.controls.choice_for("Ponsonby"), choices)


def require_origin_tool(client, session, *, offered):
    tools = trial.result(client.rpc(session, "tools/list"), "tool discovery").get("tools")
    require(isinstance(tools, list), "tool discovery omitted the tool list")
    matches = [entry for entry in tools if entry.get("name") == "get_notification_origin"]
    require(len(matches) == int(offered), "origin tool discovery ignored change-notification consent")


def reject_pairing(client, session, listener, origin, label, *, hint=None):
    request = changes.parameters(changes.TASK, "unavailable-origin")
    request["arguments"]["origin"] = origin
    if hint is not None:
        request["_meta"] = {"openai/session": hint}
    trial.require_error(client.rpc(session, "events/subscribe", request), label)
    require(not select([listener], [], [], 0)[0], f"{label} began a webhook challenge")


def renew(client, session, listener, request, receipt, label):
    renewed = trial.result(client.rpc(session, "events/subscribe", request), label)
    require(renewed.get("id") == receipt["id"], f"{label} changed the subscription ID")
    require(not select([listener], [], [], 0)[0], f"{label} began another webhook challenge")


def subscribe(client, worker, listener, session, tag):
    subscriptions = {}
    for item, feed in FEEDS.items():
        for role in ROLES:
            callback = "shared" if role in {"paired", "other"} else role
            request = changes.parameters(feed, f"{item}-{callback}")
            if role in {"metadata", "conflicting"}:
                request["_meta"] = {"openai/session": ORIGIN}
            elif role == "paired":
                request["arguments"]["origin"] = tag
            elif role == "other":
                request["_meta"] = {"openai/session": PEER}
            receipt = events.subscribe(client, worker, listener, session, request)
            require(receipt["id"] not in subscriptions, "distinct webhook registrations shared one receipt")
            if role == "paired":
                renew(client, session, listener, request, receipt, "repeated explicit origin")
            elif role == "metadata":
                unhinted = {key: value for key, value in request.items() if key != "_meta"}
                renew(client, session, listener, unhinted, receipt, "metadata-free renewal")
            elif role == "conflicting":
                conflicting = {**request, "_meta": {"openai/session": PEER}}
                renew(client, session, listener, conflicting, receipt, "conflicting metadata renewal")
                renew(client, session, listener, request, receipt, "repeated original metadata")
            subscriptions[receipt["id"]] = Subscription(item, role, request, receipt)
    return subscriptions


def await_baselines(peers, listener, since):
    deadline = monotonic() + changes.POLL_DEADLINE
    while monotonic() < deadline:
        reports = Counter(verb for verb, account in peers.checked_events(since) if account == BOB.address)
        if all(reports[f"changes-report-{kind}"] >= len(ROLES) for kind in COMPONENTS.values()):
            return
        require(not select([listener], [], [], 0.1)[0], "quiet provider baseline produced a callback")
    raise RehearsalError("the two change feeds did not establish their provider baselines")


def create(client, session, list_ref, titles, *, hint=None):
    task = tool(client, session, "create_task", {"listRef": list_ref, "title": titles["task"],
                                                 "requestId": str(uuid4())}, hint=hint)
    event = tool(client, session, "save_calendar_event", {**TIMES, "title": titles["event"],
                                                           "requestId": str(uuid4())}, hint=hint)
    require(task.get("status") == event.get("status") == "saved", "fixture creation was not confirmed")
    return {"task": calendar.item_revision(task.get("task"), titles["task"]),
            "event": calendar.item_revision(event.get("event"), titles["event"])}


def edit(client, session, list_ref, current, titles, *, subject, progress, hint=None):
    task = tool(client, session, "update_task", {"listRef": list_ref, **current["task"],
                                                 "change": {"progress": progress}}, hint=hint)
    event = tool(client, session, "save_calendar_event", {**TIMES, **current["event"], "title": subject,
                                                           "requestId": str(uuid4())}, hint=hint)
    require(task.get("status") == event.get("status") == "saved", "fixture edit was not confirmed")
    revisions = {"task": calendar.item_revision(task.get("task"), titles["task"]),
                 "event": calendar.item_revision(event.get("event"), subject)}
    require(all(revisions[item]["revision"] != current[item]["revision"] for item in FEEDS),
            "confirmed edit failed to advance a fixture revision")
    return revisions


def open_notice(client, session, list_ref, item, notice, title, progress):
    arguments = {"reference": notice["reference"]}
    name = "get_calendar_event"
    if item == "task":
        name = "get_task"
        arguments["listRef"] = list_ref
    reply = tool(client, session, name, arguments)
    require(reply.get("status") == "found", "change notice did not open on the same OAuth connection")
    opened = reply.get(item)
    revision = calendar.item_revision(opened, title)
    if item == "task" and progress is not None:
        require(opened.get("progress") == progress, "task notification did not resolve the expected visible edit")
    return revision


def receive(listener, subscriptions, client, session, list_ref, private, *, label, kind, roles=ROLES,
            titles=None, progress=None, previous=None, appointment_fields=None):
    items = titles if previous is None else {key[0] for key in previous}
    expected = {identifier for identifier, subscriber in subscriptions.items()
                if subscriber.role in roles and subscriber.item in items}
    notices = {}
    revisions = {}
    deadline = monotonic() + changes.POLL_DEADLINE
    while expected:
        remaining = deadline - monotonic()
        require(remaining > 0 and select([listener], [], [], remaining)[0],
                f"{label} did not reach all expected conversations")
        with events.notification_frame(listener) as (connection, frame):
            identifier = frame["subscription"]
            subscriber = subscriptions.get(identifier)
            require(subscriber is not None, f"{label} reached an unknown subscription")
            item, role = subscriber.item, subscriber.role
            require(identifier in expected, f"{label} produced an unexpected {item} notification for {role}")
            events.require_notify_target(frame, subscriber.request)
            fields = appointment_fields if item == "event" else None
            notice = changes.change_notice(frame, subscriber.request, subscriber.receipt, kind, private, fields=fields)
            if previous is not None:
                changes.mark_disappearance(notice, previous[item, role])
            require(request_release(connection) == b"+", f"{label} was withheld before delivery")
            acknowledge_release(connection)
        if titles is not None:
            revisions[item] = open_notice(client, session, list_ref, item, notice, titles[item], progress)
        notices[item, role] = notice
        expected.remove(identifier)
    return notices, revisions


def exercise_feeds(reader, listener, client, session, subscriptions, list_ref, tag, control):
    peers = reader.peers
    private = (ORIGIN, PEER, tag, BOB.address, BOB.password, trial.SECRET, peers.created,
               *TARGET.values(), *EXTERNAL.values(), *CONTROL.values())

    def observe(label, kind, **expectations):
        return receive(listener, subscriptions, client, session, list_ref, private,
                       label=label, kind=kind, **expectations)

    def advance_controls(number):
        titles = {item: f"{title} check {number}" for item, title in CONTROL.items()}
        for item in FEEDS:
            peers.revise_title(control[item], titles[item])
        control.update(titles)
        return observe(f"independent provider check {number}", "revised", titles=control,
                       appointment_fields=["title"])

    advance_controls(1)
    created = create(client, session, list_ref, TARGET, hint=ORIGIN)
    observe("same-conversation creation", "added", roles=ORIGIN_RECIPIENTS, titles=TARGET)
    # The next provider revision must reach the originating webhooks too.
    advance_controls(2)

    first_edit = {**TARGET, "event": "Fictional revised compass workshop"}
    edit(client, session, list_ref, created, TARGET, subject=first_edit["event"],
         progress="Fictional compasses checked", hint=ORIGIN)
    observe("same-conversation edit", "revised", roles=ORIGIN_RECIPIENTS, titles=first_edit,
            progress="Fictional compasses checked", appointment_fields=["title"])
    advance_controls(3)

    for item in FEEDS:
        peers.revise_title(first_edit[item], EXTERNAL[item])
    _, external = observe("later SOGo edit of the same items", "revised", titles=EXTERNAL,
                          appointment_fields=["title"])

    unsigned_edit = {**EXTERNAL, "event": "Fictional rescheduled sextant workshop"}
    current = edit(client, session, list_ref, external, EXTERNAL, subject=unsigned_edit["event"],
                   progress="Fictional sextants checked")
    last_notices, _ = observe("write without conversation metadata", "revised", titles=unsigned_edit,
                              progress="Fictional sextants checked", appointment_fields=["title"])

    peer_edit = {**EXTERNAL, "event": "Fictional evening sextant workshop"}
    current = edit(client, session, list_ref, current, EXTERNAL, subject=peer_edit["event"],
                   progress="Fictional sextants packed", hint=PEER)
    peer_notices, _ = observe("the other conversation's edit on the shared callback", "revised",
                              roles=PEER_RECIPIENTS, titles=peer_edit, progress="Fictional sextants packed",
                              appointment_fields=["title"])
    last_notices.update(peer_notices)
    advance_controls(4)

    task = tool(client, session, "delete_task", {"listRef": list_ref, **current["task"]}, hint=ORIGIN)
    event = tool(client, session, "delete_calendar_event", current["event"], hint=ORIGIN)
    require(task == event == {"status": "deleted"}, "fixture deletion was not confirmed")
    observe("same-conversation deletion", "noLongerListed", roles=ORIGIN_RECIPIENTS, previous=last_notices)
    control_notices, control_items = advance_controls(5)
    print("PASS matching metadata and paired webhooks stay quiet for confirmed creates, edits and deletes", flush=True)
    print("PASS different and legacy conversations receive changes, and SOGo and unidentified writes reach all",
          flush=True)
    print("PASS distinct origins share a callback and conflicting metadata stays unsuppressed after renewal",
          flush=True)

    path = peers.path_for_title(control["event"])
    since = len(peers.delete_attempts)
    peers.lose_delete_reply = path
    unclear = tool(client, session, "delete_calendar_event", control_items["event"], hint=ORIGIN)
    require(unclear.get("status") == "unknown" and path not in peers.members,
            "lost provider reply did not report an unknown committed deletion")
    event_notices = {key: notice for key, notice in control_notices.items() if key[0] == "event"}
    observe("provider deletion with unknown outcome", "noLongerListed", previous=event_notices)
    require(peers.delete_attempts[since:] == [path], "unknown provider outcome retried the deletion")
    require(not select([listener], [], [], 0)[0], "a completed observation left an unexpected callback queued")
    print("PASS unknown appointment deletion stays visible to every subscriber without an automatic retry", flush=True)


@contextmanager
def preserve_failure(*resources):
    """Keep the operation failure if a resource also fails while unwinding it."""
    primary = None
    try:
        with ExitStack() as stack:
            try:
                yield tuple(stack.enter_context(resource) for resource in resources)
            except BaseException as failure:
                primary = failure
                raise
    except BaseException as failure:
        if primary is not None and failure is not primary:
            raise primary from None
        raise


def exercise(stage, work):
    runtime, reader = calendar.install_tasks(stage, work, OriginPeers, task_writes=True)
    directory = work / "notify"
    with preserve_failure(reader.peers.serve(runtime.relay), events.notify_peer(directory),
                          ThreadPoolExecutor(1), patch.dict(os.environ, {trial.TRIAL_ENV: str(directory)}),
                          runtime.listening(stage)) as (_, listener, worker, _, _):
        unapproved = open_connection(reader, first=True)
        session = open_connection(reader, notify=True)
        client = trial.TrialClient(reader, unapproved, session)
        require_origin_tool(client, unapproved, offered=False)
        require_origin_tool(client, session, offered=True)
        require(tool(client, session, "get_notification_origin", {}) == {"status": "unavailable"},
                "an unhinted call issued an origin tag")
        require(tool(client, session, "get_notification_origin", {}, hint=1) == {"status": "unavailable"},
                "a nonstring hint issued an origin tag")
        pairing = tool(client, session, "get_notification_origin", {}, hint=ORIGIN)
        tag = pairing.get("origin")
        require(pairing.get("status") == "available" and isinstance(tag, str) and tag and ORIGIN not in tag,
                "a hinted call did not issue an opaque origin tag")
        reject_pairing(client, session, listener, "fictional-unissued-origin", "unknown pairing")
        reject_pairing(client, session, listener, tag, "conflicting pairing and conversation metadata", hint=PEER)
        foreign = open_connection(reader, notify=True)
        reject_pairing(client, foreign, listener, tag, "foreign pairing")
        changes.require_discovery(client, session, set(FEEDS.values()))
        print("PASS origin discovery and refusal of missing, malformed, conflicting, unknown and foreign origins",
              flush=True)

        list_ref = calendar.native_task_list_ref(reader, session)
        create(client, session, list_ref, CONTROL)
        since = len(reader.peers.events)
        subscriptions = subscribe(client, worker, listener, session, tag)
        await_baselines(reader.peers, listener, since)
        exercise_feeds(reader, listener, client, session, subscriptions, list_ref, tag, dict(CONTROL))


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--scratch-root", default=Path("/tmp").resolve(), type=Path)
    options = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Run the installed change origin test as an unprivileged account")
    scratch = options.scratch_root
    if not scratch.is_absolute() or scratch.resolve() != scratch or not scratch.is_dir():
        parser.error("--scratch-root must be an existing canonical absolute directory")
    os.umask(0o077)
    try:
        with preserve_failure(TemporaryDirectory(prefix="pnorigin-", dir=scratch)) as (work,):
            exercise(mail.binary_path(options.candidate), Path(work))
    except RehearsalError as failure:
        parser.exit(1, f"Installed change origins failed: {failure}\n")
    except Exception as failure:
        parser.exit(1, f"Installed change origin fixture failed ({type(failure).__name__})\n")
    print("PASS installed task and appointment change origins")


if __name__ == "__main__":
    main()
