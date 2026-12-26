#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Check a saved appointment subscription or appointment consent across a reader upgrade."""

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
import live_reminders as reminders
from live_reminders import request_release
import mailbox_consent as mail
from mailbox_peers import ALICE
from oauth_diagnostics import exchange_rendered_approval
import protocol
from protocol import RehearsalError, require
import reconnect_forms as forms
from renewable_access import INTERACTIVE, require_renewable


def require_legacy_discovery(client, session):
    catalog = trial.result(client.rpc(session, "events/list"), "prior appointment discovery")
    descriptors = [event for event in catalog.get("events", []) if event.get("name") == changes.APPOINTMENT]
    require(len(descriptors) == 1, "the previous binary did not offer appointment subscriptions")
    require(set(descriptors[0].get("payloadSchema", {}).get("properties", {})) == {"reference", "change"},
            "the previous binary did not advertise the legacy appointment payload")


def install_calendar(previous, work):
    runtime, reader = mail.install_runtime(work, previous, legacy=True, peer_type=ChangePeers)
    activation = runtime.installed(previous, "enable-multi-mailbox")
    require(activation.get("status") == "multi-mailbox-enabled", "could not activate the fictional mailbox")
    for directory in calendar.STORAGE_DIRECTORIES:
        (runtime.install.data / directory).mkdir(mode=0o700)
    storage = runtime.installed(previous, calendar.INITIALIZE)
    calendar.configure(runtime, {**calendar.PROFILE, "storeId": storage["storeId"]})
    return runtime, reader


def exercise_consent_upgrade(previous, candidate, work):
    runtime, reader = install_calendar(previous, work)
    directory = work / "notify"
    with (reader.peers.serve(runtime.relay), live.notify_peer(directory) as listener,
          patch.dict(os.environ, {trial.TRIAL_ENV: str(directory)}),
          patch.object(mail, "SCOPE", INTERACTIVE), patch.object(protocol, "SCOPE", INTERACTIVE)):
        with runtime.listening(previous):
            holder_approval = live.approve_monitoring(reader, mail.HOLDER, first=False)
            holder_client = trial.TrialClient(reader, holder_approval, holder_approval)
            live.discover(holder_client, holder_approval, expected=True)
            changes.require_discovery(holder_client, holder_approval, set())

            selections = {**changes.DETAILS, **changes.RENEW, live.ACTION: "on",
                          changes.APPOINTMENT_OPT_IN: "on"}
            title = OWN_CALENDAR[ALICE.address][1]
            first = changes.prepare(reader, ALICE, first=True)
            earlier = calendar.grant(reader, ALICE, first, first.controls.choice_for(title),
                                     {**selections, reminders.ACTION: "on"})

            last = changes.prepare(reader, ALICE)
            previous_approval = calendar.grant(reader, ALICE, last, last.controls.choice_for(title), selections)
            require(previous_approval.refresh, "previous interactive approval did not issue renewal")
            client = trial.TrialClient(reader, earlier, previous_approval)
            reminders.require_discovery(client, earlier, offered=True)
            live.discover(client, previous_approval, expected=True)
            changes.require_discovery(client, previous_approval, {changes.APPOINTMENT})
            reminders.require_discovery(client, previous_approval, offered=False)

        with runtime.listening(candidate):
            holder_review = forms.open_review(reader, mail.HOLDER)
            live.require_checkbox(holder_review, "renew", checked=True)
            live.require_checkbox(holder_review, live.ACTION, checked=True)
            require(not calendar.selectable(holder_review.controls), "original mailbox offered a different calendar")
            for name in (changes.TASK_OPT_IN, changes.APPOINTMENT_OPT_IN, reminders.ACTION):
                require(holder_review.controls.defaults_off(name), "another mailbox's calendar alert was preselected")

            holder = require_renewable(exchange_rendered_approval(reader, holder_review, {}),
                                       "approval of the original mailbox's remembered choices")
            live.discover(holder_client, holder, expected=True)
            changes.require_discovery(holder_client, holder, set())
            reminders.require_discovery(holder_client, holder, offered=False)

            initial = forms.open_review(reader, ALICE)
            live.require_checkbox(initial, "renew", checked=True)
            live.require_checkbox(initial, live.ACTION, checked=True)
            require(not calendar.selectable(initial.controls), "reconnect offered an unverified calendar")

            prepared = forms.discover(reader, initial)
            for name in ("renew", live.ACTION, "calendarDetails", changes.APPOINTMENT_OPT_IN):
                live.require_checkbox(prepared, name, checked=True)
            live.require_checkbox(prepared, reminders.ACTION, checked=False)
            changes.remembered_calendar_choice(prepared, OWN_CALENDAR[ALICE.address][1])

            approved = require_renewable(exchange_rendered_approval(reader, prepared, {}),
                                         "approval of the remembered choices on the upgraded reader")
            live.discover(client, approved, expected=True)
            changes.require_discovery(client, approved, {changes.APPOINTMENT})
            reminders.require_discovery(client, approved, offered=False)
            trial.no_callback(listener, "approving remembered alerts without requesting a subscription")

            second_review = forms.open_review(reader, ALICE)
            changed = forms.discover(reader, second_review, {"renew": False})
            live.require_checkbox(changed, "renew", checked=False)
            for name in (live.ACTION, changes.APPOINTMENT_OPT_IN, reminders.ACTION):
                checked = [control for control in changed.controls.form.controls
                           if control.name == name and control.kind == "checkbox" and control.default() is not None]
                require(not checked and changed.controls.defaults_off(name),
                        f"clearing renewal during Check folders and calendars preselected {name}")
    print("PASS both first reconnects recalled interactive renewal and each mailbox's approved alerts",
          flush=True)


def exercise(previous, candidate, work, *, leave_pending):
    runtime, reader = install_calendar(previous, work)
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
    parser.add_argument("--consent-only", action="store_true",
                        help="Test reconnect choices with the immediate previous reader")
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
        if options.consent_only:
            with TemporaryDirectory(prefix="pnchgu-", dir=scratch) as work:
                exercise_consent_upgrade(previous, candidate, Path(work))
        else:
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
