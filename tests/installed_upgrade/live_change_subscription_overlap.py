#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Verify sequential change subscriptions during a normal private calendar refresh."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.client import HTTPException
import os
from pathlib import Path
from select import select
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

import account_calendar as calendar
import event_trial as trial
from live_change_crash import reader_process
from live_change_origins import (
    CONTROL, OriginPeers, Subscription, create, open_connection, preserve_failure, receive,
)
from live_change_peers import CALDAV, DAV
import live_changes as changes
import live_events as live
import mailbox_consent as mail
from mailbox_peers import BOB
from protocol import RehearsalError, require

OVERLAP_SECONDS = 0.4
CHALLENGE_DEADLINE = 3
RECEIPT_DEADLINE = 6
POLL_SECONDS = 0.05
FEEDS = {"task": (changes.TASK, "VTODO"), "event": (changes.APPOINTMENT, "VEVENT")}


class OverlappingCalendarPeers(OriginPeers):
    def __init__(self, context):
        super().__init__(context)
        self.refresh_gate = None

    @contextmanager
    def hold_next_refresh(self, kind):
        reached, release, replied = Event(), Event(), Event()
        self.refresh_gate = kind, reached, release, replied
        try:
            yield reached, release
        finally:
            self.refresh_gate = None
            release.set()
            if reached.is_set():
                require(replied.wait(2), "held refresh did not complete with its ordinary DAV reply")

    def respond(self, tls, method, path, headers, query, address):
        gate = self.refresh_gate
        is_managed_report = address == BOB.address and self.private and path == self.created and method == "REPORT"
        if gate is not None and is_managed_report:
            kind, reached, release, replied = gate
            component = query.find(f"{CALDAV}filter/{CALDAV}comp-filter/{CALDAV}comp-filter")
            if component is not None and component.get("name") == kind:
                require(headers.get("depth") == "1", "held refresh did not target the private collection")
                properties = {DAV + "getetag"}
                if query.find(f"{DAV}prop/{CALDAV}calendar-data") is not None:
                    properties.add(CALDAV + "calendar-data")
                self.require_calendar_query(query, kind, properties)
                self.refresh_gate = None
                reached.set()
                if not release.wait(6):
                    release.set()
                    raise RehearsalError("fixture did not release the held refresh within its bound")
                super().respond(tls, method, path, headers, query, address)
                replied.set()
                return
        super().respond(tls, method, path, headers, query, address)


def require_running(process):
    require(process.poll() is None, "installed reader exited during the subscription overlap")


def subscription_result(pending, process, label, *, challenge_answered):
    require_running(process)
    try:
        response = pending.result()
    except (OSError, HTTPException):
        require_running(process)
        raise RehearsalError(f"{label} transport ended without a reply") from None
    if "error" in response:
        trial.require_error(response, label)
        stage = "after the callback challenge" if challenge_answered else "before the callback challenge"
        raise RehearsalError(f"{label} was refused {stage}")
    require(challenge_answered, f"{label} returned success before the callback challenge")
    return trial.result(response, label)


def subscribe_during_refresh(client, worker, listener, session, request, release, process, label):
    sent = Event()
    fixture_request = trial.request

    def observe_request(*args, **kwargs):
        return fixture_request(*args, **kwargs, on_sent=lambda _: sent.set())

    with patch.object(trial, "request", observe_request):
        pending = worker.submit(client.rpc, session, "events/subscribe", request)
        try:
            if not sent.wait(1):
                require_running(process)
                if pending.done():
                    subscription_result(pending, process, label, challenge_answered=False)
                raise RehearsalError(f"{label} was not sent during the held refresh")
            require(not release.is_set(), f"{label} was sent after the held refresh ended")
            challenge_id = None
            deadline = monotonic() + CHALLENGE_DEADLINE
            while monotonic() < deadline:
                require_running(process)
                if pending.done():
                    response = subscription_result(pending, process, label, challenge_answered=challenge_id is not None)
                    require(response.get("id") == challenge_id and "cursor" in response
                            and response["cursor"] is None and response.get("truncated") is False,
                            f"{label} changed its challenge identity or baseline cursor")
                    return response
                if select([listener], [], [], max(0, min(POLL_SECONDS, deadline - monotonic())))[0]:
                    require(challenge_id is None, f"{label} started a duplicate callback exchange")
                    with live.next_notify(listener, request) as (connection, frame):
                        require(frame["notice"] is None, f"{label} callback challenge carried notification data")
                        if pending.done():
                            subscription_result(pending, process, label, challenge_answered=False)
                        require(not release.is_set(), f"{label} challenge reached an already released DAV read")
                        challenge_id = frame["subscription"]
                        connection.sendall(b"+")
                    # Give the reader time to act on the confirmation while the first read is still pending.
                    require(not release.wait(OVERLAP_SECONDS), f"{label} lost the held DAV read after confirmation")
                    release.set()
                    deadline = monotonic() + RECEIPT_DEADLINE
            if challenge_id is None:
                raise RehearsalError(f"{label} was sent but reached neither a challenge nor a reply")
            raise RehearsalError(f"{label} callback challenge was answered but subscribe never replied")
        finally:
            release.set()


def check_overlap(client, worker, listener, session, peers, process, list_ref, titles, first, second):
    first_feed, first_component = FEEDS[first]
    second_feed, _ = FEEDS[second]
    first_request = changes.parameters(first_feed, f"{first}-before-{second}")
    second_request = changes.parameters(second_feed, f"{second}-during-{first}")
    first_receipt = live.subscribe(client, worker, listener, session, first_request)
    # The first receipt follows its initial baseline. Hold the next read without a settling delay.
    with preserve_failure(peers.hold_next_refresh(first_component)) as ((reached, release),):
        deadline = monotonic() + changes.POLL_DEADLINE
        while not reached.is_set() and monotonic() < deadline:
            require_running(process)
            peers.checked_events(0)
            live.expect_no_delivery(listener, POLL_SECONDS, f"unchanged {first} baseline")
        require(reached.is_set(), f"{first} subscription did not begin a background refresh")
        second_receipt = subscribe_during_refresh(client, worker, listener, session, second_request, release,
                                                  process, f"{second} subscribe during {first} refresh")
        require(second_receipt["id"] != first_receipt["id"], "the two callbacks shared a subscription identity")
    baseline = f"quiet baselines for {first} then {second}"
    live.expect_no_delivery(listener, changes.QUIET_GRACE, baseline)
    updated = {item: f"{title} revised" for item, title in titles.items()}
    for item, title in titles.items():
        peers.revise_title(title, updated[item])
    subscriptions = {
        first_receipt["id"]: Subscription(first, "overlap", first_request, first_receipt),
        second_receipt["id"]: Subscription(second, "overlap", second_request, second_receipt),
    }
    private = (BOB.address, BOB.password, trial.SECRET, peers.created, *titles.values(), *updated.values())
    revisions = f"control revisions for {first} then {second}"
    receive(listener, subscriptions, client, session, list_ref, private, label=revisions, kind="revised",
            roles=("overlap",), titles=updated, appointment_fields=["title"])
    live.expect_no_delivery(listener, changes.QUIET_GRACE, revisions)
    titles.update(updated)
    live.unsubscribe(client, session, second_request)
    live.unsubscribe(client, session, first_request)
    require_running(process)
    peers.checked_events(0)


def exercise(stage, work):
    runtime, reader = calendar.install_tasks(stage, work, OverlappingCalendarPeers, task_writes=True)
    peers = reader.peers
    directory = work / "notify"
    resources = (peers.serve(runtime.relay), live.notify_peer(directory), ThreadPoolExecutor(1),
                 patch.dict(os.environ, {trial.TRIAL_ENV: str(directory)}), reader_process(runtime, stage))
    with preserve_failure(*resources) as (_, listener, worker, _, process):
        unapproved = open_connection(reader, first=True)
        session = open_connection(reader, notify=True)
        client = trial.TrialClient(reader, unapproved, session)
        changes.require_discovery(client, session, {changes.TASK, changes.APPOINTMENT})
        list_ref = calendar.native_task_list_ref(reader, session)
        titles = dict(CONTROL)
        create(client, session, list_ref, titles)
        check_overlap(client, worker, listener, session, peers, process, list_ref, titles, "task", "event")
        check_overlap(client, worker, listener, session, peers, process, list_ref, titles, "event", "task")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--scratch-root", default=Path("/tmp").resolve(), type=Path)
    options = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Run the installed subscription overlap test as an unprivileged account")
    scratch = options.scratch_root
    if not scratch.is_absolute() or scratch.resolve() != scratch or not scratch.is_dir():
        parser.error("--scratch-root must be an existing canonical absolute directory")
    os.umask(0o077)
    try:
        with preserve_failure(TemporaryDirectory(prefix="pn-overlap-", dir=scratch)) as (work,):
            exercise(mail.binary_path(options.candidate), Path(work))
    except RehearsalError as failure:
        parser.exit(1, f"Installed subscription overlap failed: {failure}\n")
    except Exception as failure:
        parser.exit(1, f"Installed subscription overlap fixture failed ({type(failure).__name__})\n")
    print("PASS both subscription orders have distinct callbacks and quiet baselines during a normal refresh")


if __name__ == "__main__":
    main()
