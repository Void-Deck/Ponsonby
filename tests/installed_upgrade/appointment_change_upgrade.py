#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Reopen a real pre-comparison appointment subscription on the candidate reader."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

import account_calendar as calendar
from account_calendar_peers import OWN_CALENDAR
import event_trial as trial
from live_change_peers import ChangePeers, PRIVATE_LOCATION, PRIVATE_NOTE, appointment, collection_for, revise
import live_changes as changes
import live_events as live
from live_reminders import request_release
import mailbox_consent as mail
from mailbox_peers import ALICE
import protocol
from protocol import RehearsalError, require
from renewable_access import INTERACTIVE


def require_legacy_discovery(client, session):
    catalog = trial.result(client.rpc(session, "events/list"), "prior appointment discovery")
    descriptors = [event for event in catalog.get("events", []) if event.get("name") == changes.APPOINTMENT]
    require(len(descriptors) == 1, "the previous binary did not offer appointment subscriptions")
    require(set(descriptors[0].get("payloadSchema", {}).get("properties", {})) == {"reference", "change"},
            "the previous binary did not advertise the legacy appointment payload")


def exercise(previous, candidate, work, *, leave_pending):
    runtime, reader = mail.install_runtime(work, previous, legacy=True, peer_type=ChangePeers)
    activation = runtime.installed(previous, "enable-multi-mailbox")
    require(activation.get("status") == "multi-mailbox-enabled", "could not activate the fictional mailbox")
    for directory in calendar.STORAGE_DIRECTORIES:
        (runtime.install.data / directory).mkdir(mode=0o700)
    storage = runtime.installed(previous, calendar.INITIALIZE)
    calendar.configure(runtime, {**calendar.PROFILE, "storeId": storage["storeId"]})

    peers = reader.peers
    directory = work / "notify"
    path = collection_for(ALICE.address) + "fixture-legacy-appointment.ics"
    original_title = "Fictional legacy appointment"
    initial = appointment("fixture-legacy-change@example.invalid", "legacy-baseline", original_title)
    peers.members[path] = initial
    first_title = "Fictional appointment revised across upgrade"
    first = revise(initial, "first-upgrade-revision", before=original_title, after=first_title)
    private = (ALICE.address, ALICE.password, trial.SECRET, initial.uid, path,
               PRIVATE_LOCATION, PRIVATE_NOTE, original_title, first_title)
    pending = None
    parameters = changes.parameters(changes.APPOINTMENT, "legacy-upgrade")
    with (peers.serve(runtime.relay), live.notify_peer(directory) as listener, ThreadPoolExecutor(1) as worker,
          patch.dict(os.environ, {trial.TRIAL_ENV: str(directory)})):
        listener.settimeout(changes.POLL_DEADLINE)
        with runtime.listening(previous):
            with patch.object(mail, "SCOPE", INTERACTIVE), patch.object(protocol, "SCOPE", INTERACTIVE):
                review = changes.prepare(reader, ALICE, first=True)
                choice = review.controls.choice_for(OWN_CALENDAR[ALICE.address][1])
                session = calendar.grant(reader, ALICE, review, choice,
                                         {**changes.DETAILS, **changes.RENEW, changes.APPOINTMENT_OPT_IN: "on"})
            client = trial.TrialClient(reader, session, session)
            require_legacy_discovery(client, session)
            since = len(peers.events)
            receipt = live.subscribe(client, worker, listener, session, parameters)
            changes.wait_for_reads(peers, listener, since, {
                ("changes-inventory", ALICE.address), ("changes-report-VEVENT", ALICE.address),
            }, "quiet legacy appointment baseline")
            if leave_pending:
                peers.members[path] = first
                with changes.next_change(listener, parameters, receipt, "revised", private,
                                         fields=changes.OMIT_LEGACY_FIELDS) as (connection, pending):
                    require(request_release(connection) == b"+", "the previous reader withheld a live revision")
                    # Close after release so the previous reader never receives the acknowledgment.

        if not leave_pending:
            peers.members[path] = first
        with runtime.listening(candidate):
            changes.require_discovery(client, session, {changes.APPOINTMENT})
            legacy = changes.receive_change(listener, parameters, receipt, "revised", private,
                                            fields=changes.OMIT_LEGACY_FIELDS)
            if leave_pending:
                require(legacy == pending, "the upgrade changed an unacknowledged legacy revision")
            else:
                changes.open_change(reader, session, legacy, first_title)
            next_title = "Fictional appointment revised after upgrade"
            peers.members[path] = revise(first, "next-candidate-revision", before=first_title, after=next_title)
            compared = changes.receive_change(listener, parameters, receipt, "revised", (*private, next_title),
                                              fields=["title"])
            require(compared["reference"] == legacy["reference"] and compared["event_id"] != legacy["event_id"],
                    "the restored subscription lost the original reference or reused a revision event ID")
            changes.open_change(reader, session, compared, next_title)
            peers.checked_events(0)
    if leave_pending:
        print("PASS the upgrade retried the pending legacy revision unchanged and compared the next edit", flush=True)
    else:
        print("PASS legacy appointment baseline omitted unknown fields, then supplied an acknowledged comparison",
              flush=True)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--previous", required=True)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--scratch-root", default=Path("/tmp").resolve(), type=Path)
    options = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Run the installed change upgrade test as an unprivileged account")
    scratch = options.scratch_root
    if not scratch.is_absolute() or scratch.resolve() != scratch or not scratch.is_dir():
        parser.error("--scratch-root must be an existing canonical absolute directory")
    os.umask(0o077)
    try:
        previous = mail.binary_path(options.previous)
        candidate = mail.binary_path(options.candidate)
        for leave_pending in (False, True):
            with TemporaryDirectory(prefix="pnchgu-", dir=scratch) as work:
                exercise(previous, candidate, Path(work), leave_pending=leave_pending)
    except RehearsalError as failure:
        print(f"Installed appointment change upgrade failed: {failure}", file=sys.stderr)
        return 1
    except Exception as failure:
        print(f"Installed appointment change upgrade fixture failed ({type(failure).__name__})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
