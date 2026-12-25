#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Verify that an operator inbox revision releases obsolete notification capacity."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import json
import os
from pathlib import Path
from select import select
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

import event_trial as trial
import live_events as live
import mailbox_consent as mail
import reconnect_forms as forms
from protocol import RehearsalError, require
from renewable_access import CheckFailed

CAPACITY = 32
RECONCILIATION_SECONDS = 35


class ApprovalPeers(live.ArrivalPeers):
    def checked_events(self, start):
        # An OAuth review can share the provider with background IMAP observations.
        return [event for event in super().checked_events(start) if event[0].startswith("upstream-")]


def narrow_body_ceiling(runtime, stage):
    before = runtime.installed(stage, "inbox-access", "--status")
    require(before.get("listEnabled") is True and before.get("plainTextBody") is True,
            "initial operator ceiling did not offer listing and plain-text bodies")
    revision = before.get("revision")
    fields = before.get("listFields")
    require(isinstance(revision, str) and revision and isinstance(fields, list) and fields,
            "initial inbox ceiling omitted its current revision or list fields")
    update = {"expectedRevision": revision, "listEnabled": True, "listFields": fields,
              "plainTextBody": False}
    mail.owner(runtime, stage, "inbox-access", "--stdin-json",
               stdin=json.dumps(update).encode("ascii"))
    after = runtime.installed(stage, "inbox-access", "--status")
    next_revision = after.get("revision")
    require(isinstance(next_revision, str) and next_revision and next_revision != revision
            and after.get("listEnabled") is True and after.get("listFields") == fields
            and after.get("plainTextBody") is False,
            "operator readback did not confirm a new revision with listing retained")


def probe_slot(client, worker, listener, session, parameters):
    pending = worker.submit(client.rpc, session, "events/subscribe", parameters)
    challenged = None
    deadline = monotonic() + live.WAIT
    while True:
        ready, _, _ = select([listener], [], [], 0.025)
        if ready:
            require(challenged is None, "one subscription request opened multiple challenge exchanges")
            with live.next_notify(listener, parameters) as (connection, frame):
                require(frame["notice"] is None, "quiet inbox sent an unsolicited notice")
                challenged = frame["subscription"]
                connection.sendall(b"+")
        if pending.done():
            envelope = pending.result()
            break
        require(monotonic() < deadline, "subscription probe did not finish")

    if "error" in envelope:
        trial.require_error(envelope, "subscription capacity probe")
        return None
    receipt = trial.result(envelope, "subscription capacity probe")
    require(challenged is not None and receipt.get("id") == challenged,
            "the new subscription did not match its verified challenge")
    return receipt


def expiry_seconds(receipt):
    refresh_before = receipt.get("refreshBefore")
    require(isinstance(refresh_before, str), "subscription omitted its renewal deadline")
    try:
        deadline = datetime.fromisoformat(refresh_before)
    except ValueError:
        raise RehearsalError("subscription supplied an invalid renewal deadline") from None
    require(deadline.tzinfo is not None, "subscription deadline did not identify its time zone")
    return deadline.timestamp()


def exercise(stage, work):
    runtime, reader = mail.install_runtime(work, stage, legacy=True, peer_type=ApprovalPeers)
    status = runtime.installed(stage, "enable-multi-mailbox")
    require(status.get("status") == "multi-mailbox-enabled", "could not activate the additional mailbox path")
    directory = work / "notify"
    with (
        reader.peers.serve(runtime.relay),
        live.notify_peer(directory) as listener,
        ThreadPoolExecutor(1) as worker,
        patch.dict(os.environ, {trial.TRIAL_ENV: str(directory)}),
        runtime.listening(stage),
    ):
        old = live.approve_monitoring(reader, mail.BOB, first=True)
        client = trial.TrialClient(reader, old, old)
        live.discover(client, old, expected=True)

        subscriptions = [
            live.subscribe(client, worker, listener, old, live.subscription(f"capacity-{index}"))
            for index in range(CAPACITY)
        ]
        identifiers = {receipt["id"] for receipt in subscriptions}
        require(len(identifiers) == CAPACITY, "distinct callback URLs did not fill distinct slots")
        earliest_expiry = min(expiry_seconds(receipt) for receipt in subscriptions)
        extra = live.subscription("capacity-overflow")
        require(probe_slot(client, worker, listener, old, extra) is None,
                "the installation accepted a 33rd concurrent inbox subscription")

        narrow_body_ceiling(runtime, stage)
        fresh = live.approve_monitoring(reader, mail.BOB, first=False)
        require(fresh.access != old.access and fresh.refresh != old.refresh,
                "fresh approval did not issue an independent session")
        client = trial.TrialClient(reader, old, fresh)
        client.rpc(old, "initialize", trial.INITIALIZE, authenticated=False)
        live.discover(client, fresh, expected=True)

        deadline = monotonic() + RECONCILIATION_SECONDS
        while True:
            receipt = probe_slot(client, worker, listener, fresh, extra)
            require(monotonic() < deadline,
                    "stale bindings retained all 32 slots after the operator revision")
            if receipt is not None:
                require(receipt["id"] not in identifiers,
                        "fresh approval reused a retired subscription identity")
                require(time() < earliest_expiry,
                        "a slot became available only after an original subscription could expire")
                break
            sleep(0.25)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True, type=Path, help="Absolute installed stage executable path")
    parser.add_argument("--scratch-root", required=True, type=Path, help="Canonical temporary parent directory")
    options = parser.parse_args()
    scratch = options.scratch_root
    if os.geteuid() == 0:
        parser.error("Run the installed event test as an unprivileged account")
    if not options.candidate.is_absolute() or not options.candidate.is_file():
        parser.error("--candidate must name an existing binary by absolute path")
    if not scratch.is_absolute() or scratch.resolve() != scratch or not scratch.is_dir():
        parser.error("--scratch-root must be an existing canonical absolute directory")
    os.umask(0o077)
    try:
        with TemporaryDirectory(prefix="pnrc-", dir=scratch) as work:
            exercise(options.candidate, Path(work))
    except (RehearsalError, forms.JourneyFailure, CheckFailed) as failure:
        print(f"Installed notification capacity check failed: {failure}", file=sys.stderr)
        return 1
    except Exception as failure:
        print(f"Installed notification capacity fixture failed ({type(failure).__name__})", file=sys.stderr)
        return 1
    print("Installed notification capacity was released after the verified operator revision")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
