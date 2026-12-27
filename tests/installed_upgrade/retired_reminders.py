#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise release of reminder subscription capacity after an offline calendar-zone change."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
from select import select
import stat
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

import account_calendar as calendar
from account_calendar_peers import OWN_CALENDAR
import event_trial as trial
from live_changes import wait_for_reads
import live_events as live
import live_reminders as reminders
import mailbox_consent as mail
from mailbox_peers import ALICE
import protocol
from protocol import ReaderLifetime, RehearsalError, require
from renewable_access import INTERACTIVE

SUBSCRIPTION_LIMIT = 32
RECLAIM_WAIT = 40
EXCHANGE_WAIT = 5
UNCHANGED_PERMISSIONS = {"calendarAvailability": "on", "calendarDetails": "on"}


def subscription(index):
    parameters = reminders.subscription()
    parameters["delivery"]["url"] = f"https://chatgpt.com/fictional-ponsonby-reminders/slot-{index}"
    return parameters


def explicit_approval(reader, *, first=False):
    with patch.object(mail, "SCOPE", INTERACTIVE):
        _, review, _ = calendar.prepare(reader, ALICE, first=first, password=ALICE.password if first else None)
    choice = review.controls.choice_for(OWN_CALENDAR[ALICE.address][1])
    require(calendar.selectable(review.controls) == {choice}, "prepared review offered additional calendars")
    require(calendar.checkbox_offered(review.controls, reminders.ACTION), "reminders were not a separate choice")
    if first:
        require(review.controls.defaults_off(reminders.ACTION), "first approval preselected appointment reminders")
    require(all(calendar.checkbox_offered(review.controls, name) for name in UNCHANGED_PERMISSIONS),
            "prepared review omitted a required calendar permission")
    choices = {**UNCHANGED_PERMISSIONS, reminders.ACTION: "on", "renew": "on"}
    with patch.object(protocol, "SCOPE", INTERACTIVE):
        session = calendar.grant(reader, ALICE, review, choice, choices)
    require(isinstance(session.refresh, str) and session.refresh, "appointment approval did not grant renewal")
    client = trial.TrialClient(reader, session, session)
    reminders.require_discovery(client, session, offered=True)
    return client, session


def subscribe_or_reject(client, worker, listener, session, parameters):
    # A capacity check may run before or after webhook ownership verification.
    pending = worker.submit(client.rpc, session, "events/subscribe", parameters)
    deadline = monotonic() + EXCHANGE_WAIT
    challenge = None
    while not pending.done() and monotonic() < deadline:
        ready, _, _ = select([listener], [], [], 0.05)
        if ready:
            with live.next_notify(listener, parameters) as (connection, frame):
                require(challenge is None and frame["notice"] is None,
                        "capacity probe received an extra challenge or a reminder from the empty calendar")
                challenge = frame["subscription"]
                connection.sendall(b"+")
    require(pending.done(), "reminder capacity probe did not complete within its bound")
    envelope = pending.result()
    if "error" in envelope:
        trial.require_error(envelope, "reminder subscription capacity")
        return None
    result = trial.result(envelope, "verified reminder subscription")
    require(challenge is not None and result.get("id") == challenge and "cursor" in result
            and result["cursor"] is None and result.get("truncated") is False,
            "new reminder subscription did not complete its ownership challenge")
    return challenge


def wait_for_slot(client, worker, listener, session, parameters):
    deadline = monotonic() + RECLAIM_WAIT
    while monotonic() < deadline:
        identifier = subscribe_or_reject(client, worker, listener, session, parameters)
        if identifier is not None:
            require(monotonic() <= deadline, "the new reminder subscription exceeded the recovery interval")
            return identifier
        live.expect_no_delivery(listener, min(1, max(0, deadline - monotonic())), "waiting for subscription capacity")
    raise RehearsalError("reminder subscriptions pinned capacity after the approved calendar time zone changed")


@contextmanager
def listening(runtime, stage, peers):
    number = peers.reader_lifetime.number + 1
    peers.reader_lifetime = ReaderLifetime(number, "starting")
    stopped_cleanly = False
    with ExitStack() as relay:
        relay.enter_context(peers.serve(runtime.relay))
        try:
            with runtime.listening(stage):
                peers.reader_lifetime = ReaderLifetime(number, "running")
                try:
                    yield
                finally:
                    # Drain requests already accepted while the reader can still
                    # finish them. Its shutdown must not race another accept.
                    peers.reader_lifetime = ReaderLifetime(number, "draining")
                    relay.close()
                    peers.reader_lifetime = ReaderLifetime(number, "stopping")
            stopped_cleanly = True
        finally:
            peers.reader_lifetime = ReaderLifetime(number, "stopped" if stopped_cleanly else "unverified-stop")

    for name in ("https.sock", "imaps.sock"):
        path = runtime.relay / name
        require(stat.S_ISSOCK(path.lstat().st_mode), "retired reminder relay listener path was replaced")
        path.unlink()


def exercise(stage, work):
    runtime, reader = mail.install_runtime(work, stage, legacy=True, peer_type=reminders.ReminderPeers)
    activation = runtime.installed(stage, "enable-multi-mailbox")
    require(activation.get("status") == "multi-mailbox-enabled", "could not activate the synthetic calendar account")
    calendar.configure(runtime, calendar.PROFILE)
    peers = reader.peers
    directory = work / "notify"
    overflow = subscription(SUBSCRIPTION_LIMIT)
    with live.notify_peer(directory) as listener, ThreadPoolExecutor(1) as worker:
        listener.settimeout(EXCHANGE_WAIT)
        with patch.dict(os.environ, {trial.TRIAL_ENV: str(directory)}):
            with listening(runtime, stage, peers):
                client, session = explicit_approval(reader, first=True)
                identities = set()
                for index in range(SUBSCRIPTION_LIMIT):
                    parameters = subscription(index)
                    receipt = live.subscribe(client, worker, listener, session, parameters)
                    require(receipt["id"] not in identities,
                            "distinct reminder callback reused a subscription identity")
                    identities.add(receipt["id"])
                require(subscribe_or_reject(client, worker, listener, session, overflow) is None,
                        "installed reader accepted more than 32 reminder subscriptions")
                since = len(peers.events)
                reads = {("dav-reminder-inventory", ALICE.address)}
                wait_for_reads(peers, listener, since, reads, "quiet approved calendar poll at full reminder capacity")
                print("PASS approved calendar polling stayed quiet at full reminder capacity", flush=True)

            with listening(runtime, stage, peers):
                require(subscribe_or_reject(client, worker, listener, session, overflow) is None,
                        "an ordinary restart unexpectedly cleared reminder capacity under the same grant")

            profile_path = runtime.install.data / "config" / "account-calendars.json"
            profile_path.chmod(0o600)
            calendar.configure(runtime, {**calendar.PROFILE, "zone": "America/New_York"})

            with listening(runtime, stage, peers):
                current_client, current_session = explicit_approval(reader)
                identity = wait_for_slot(current_client, worker, listener, current_session, overflow)
                require(identity not in identities, "fresh approval reused a retired reminder subscription identity")
                trial.no_callback(listener, "quiet calendar after retiring subscriptions")
                peers.checked_events(0)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--scratch-root", default=Path("/tmp").resolve(), type=Path)
    options = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Run the installed reminder capacity test as an unprivileged account")
    scratch = options.scratch_root
    if not scratch.is_absolute() or scratch.resolve() != scratch or not scratch.is_dir():
        parser.error("--scratch-root must be an existing canonical absolute directory")
    os.umask(0o077)
    try:
        with TemporaryDirectory(prefix="pncap-", dir=scratch) as work:
            exercise(mail.binary_path(options.candidate), Path(work))
    except RehearsalError as failure:
        print(f"Installed reminder subscription capacity failed: {failure}", file=sys.stderr)
        return 1
    except Exception as failure:
        print(f"Installed reminder capacity fixture failed ({type(failure).__name__})", file=sys.stderr)
        return 1
    print("PASS changed calendar time zone frees reminder subscription capacity for a fresh approval")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
