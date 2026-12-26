#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise change delivery on a disposable migrated original calendar connection."""

from argparse import ArgumentParser
from base64 import urlsafe_b64encode
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from hmac import digest
import json
import os
from pathlib import Path
from secrets import token_urlsafe
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

import account_calendar as calendar
import event_trial as trial
from live_change_peers import ChangePeers, OWN_CALENDAR, PRIVATE_LOCATION, PRIVATE_NOTE, appointment, collection_for
import live_changes as changes
import live_events as live
import mailbox_consent as mail
from mailbox_peers import HOLDER
from oauth_diagnostics import exchange_rendered_approval
from protocol import RehearsalError, require
import reconnect_forms as forms
from renewable_access import INTERACTIVE, require_renewable

HOLDER_CALENDAR = ("migrated-fixture-calendar", "Fictional migrated holder calendar")


def compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def legacy_calendar_binding(enrollment, grant_key):
    mailbox = enrollment["mailbox"]
    require(mailbox == HOLDER.address and len(grant_key) == 32, "legacy calendar setup was not the synthetic holder")
    scope = {field: enrollment[field] for field in ("ownerId", "connectionId", "mailboxId")}
    grant = [
        "ponsonby/inbox-grant/v1", *scope.values(), "INBOX", enrollment["issuer"], enrollment["resource"],
        enrollment["subject"], enrollment["clientId"], enrollment["imapHost"], enrollment["imapPort"],
        enrollment["imapServerName"], mailbox, "mailcow", enrollment["mailcowOrigin"], enrollment["mailcowOwner"],
        enrollment["mailcowClientId"], enrollment["redirectUri"],
    ]
    salt = sha256(compact(grant)).hexdigest().encode("ascii")
    extracted_key = digest(salt, grant_key, "sha256")
    reference_key = digest(extracted_key, b"ponsonby/mailbox-holder/inbox-reference/v1\x01", "sha256")
    picker = ["ponsonby/calendar-picker/v1", scope, enrollment["mailcowOrigin"], mailbox]
    return urlsafe_b64encode(digest(reference_key, compact(picker), "sha256")).rstrip(b"=").decode("ascii")


def write_policy(directory, filename, document):
    with (directory / filename).open("xb") as stream:
        stream.write(compact(document) + b"\n")
        os.fchmod(stream.fileno(), 0o400)


def configure_original_calendar(runtime, stage):
    data = runtime.install.data
    state, anchor = (data / name for name in calendar.STORAGE_DIRECTORIES)
    for directory in (state, anchor):
        directory.mkdir(mode=0o700)
    storage = runtime.installed(stage, calendar.INITIALIZE)
    enrollment = json.loads(runtime.install.owner_file.read_bytes())["enrollment"]
    binding = legacy_calendar_binding(enrollment, (data / "key" / "grant.key").read_bytes())
    write_policy(data / "config", "stock-tasks.json", {
        "version": 1,
        "mailbox": HOLDER.address,
        "claimStorage": {"stateDir": str(state), "anchorDir": str(anchor), "storeId": storage["storeId"]},
    })
    write_policy(data / "config", "calendar.json", {
        "version": 2,
        "generation": token_urlsafe(32),
        "mailbox": HOLDER.address,
        "binding": binding,
        "policy": {
            "zone": "UTC", "availability": True, "details": True, "location": False, "write": False,
            "davHistoryDays": 0,
        },
    })


def open_original_review(reader, *, remembered=False):
    peers = reader.peers
    start = len(peers.events)
    checked_events = peers.checked_events
    metadata = {"dav-home", "dav-choice"}

    def oauth_events(since):
        # The shared review helper verifies OAuth. Check this route's extra DAV metadata separately.
        return [entry for entry in checked_events(since) if entry[0] not in metadata]

    with patch.object(mail, "SCOPE", INTERACTIVE), patch.object(peers, "checked_events", oauth_events):
        review = forms.open_review(reader, HOLDER)
    events = checked_events(start)
    require(any(verb in metadata for verb, _ in events) and all(address == HOLDER.address for _, address in events),
            "original calendar review did not verify its enrolled holder's own DAV metadata")
    choices = calendar.selectable(review.controls)
    require(len(choices) == 1, "original holder did not receive its one verified calendar choice directly")
    control = review.controls.form.control("calendarChoice", "select")
    choice, = choices
    require(any(not option.disabled and option.value == choice and option.text.strip() == HOLDER_CALENDAR[1]
                for option in control.options), "original holder's choice named a different calendar")
    live.require_checkbox(review, changes.APPOINTMENT_OPT_IN, checked=remembered)
    if remembered:
        require(control.default() == choice, "remembered alert did not select the verified original calendar")
        live.require_checkbox(review, "renew", checked=True)
        live.require_checkbox(review, "calendarDetails", checked=True)
    require(not calendar.checkbox_offered(review.controls, changes.TASK_OPT_IN),
            "original appointment-only calendar offered task changes")
    return review, choice


def grant_original(reader, *, notify):
    review, choice = open_original_review(reader)
    edits = {"listing": True, "renew": True, "calendarChoice": choice, "calendarDetails": True,
             changes.APPOINTMENT_OPT_IN: notify}
    tokens = exchange_rendered_approval(reader, review, edits)
    require(tokens.get("scope") == INTERACTIVE, "original calendar approval changed the interactive scope")
    return require_renewable(tokens, "original calendar approval")


def exercise(stage, work):
    runtime, reader = mail.install_runtime(work, stage, legacy=True, peer_type=ChangePeers)
    activation = runtime.installed(stage, "enable-multi-mailbox")
    require(activation.get("status") == "multi-mailbox-enabled", "could not activate the migrated fixture")
    configure_original_calendar(runtime, stage)
    peers = reader.peers
    directory = work / "notify"
    provider_path = collection_for(HOLDER.address)
    baseline = appointment("fixture-migrated-baseline@example.invalid", "migrated-baseline",
                           "Fictional migrated appointment baseline")
    peers.members[provider_path + "fixture-migrated-baseline.ics"] = baseline
    with peers.serve(runtime.relay), live.notify_peer(directory) as listener, ThreadPoolExecutor(1) as worker:
        listener.settimeout(changes.POLL_DEADLINE)
        with patch.dict(os.environ, {trial.TRIAL_ENV: str(directory)}), runtime.listening(stage):
            previous = grant_original(reader, notify=False)
            session = grant_original(reader, notify=True)
            client = trial.TrialClient(reader, previous, session)
            parameters = changes.parameters(changes.APPOINTMENT, "migrated-holder")
            changes.require_discovery(client, previous, set())
            changes.require_ineligible(client, listener, previous, parameters, "earlier original holder approval")
            changes.require_discovery(client, session, {changes.APPOINTMENT})
            open_original_review(reader, remembered=True)
            trial.no_callback(listener, "remembered original mailbox choices before subscription")

            since = len(peers.events)
            receipt = live.subscribe(client, worker, listener, session, parameters)
            changes.wait_for_reads(peers, listener, since, {
                ("changes-inventory", HOLDER.address), ("changes-report-VEVENT", HOLDER.address),
            }, "original holder baseline")
            successor = live.rotate(reader, session)
            changes.require_discovery(client, successor, {changes.APPOINTMENT})
            title = "Fictional new appointment on the migrated calendar"
            added = appointment("fixture-migrated-addition@example.invalid", "migrated-addition", title)
            path = provider_path + "fixture-migrated-addition.ics"
            peers.members[path] = added
            private = (HOLDER.address, HOLDER.password, trial.SECRET, title, added.uid, path,
                       PRIVATE_LOCATION, PRIVATE_NOTE, baseline.uid)
            notice = changes.receive_change(listener, parameters, receipt, "added", private)
            changes.open_change(reader, successor, notice, title)
            live.unsubscribe(client, successor, parameters)
    print("PASS directly approved migrated-holder calendar, quiet baseline, renewal and positive delivery", flush=True)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--scratch-root", default=Path("/tmp").resolve(), type=Path)
    options = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Run the migrated holder journey as an unprivileged account")
    scratch = options.scratch_root
    if not scratch.is_absolute() or scratch.resolve() != scratch or not scratch.is_dir():
        parser.error("--scratch-root must be an existing canonical absolute directory")
    os.umask(0o077)
    try:
        with patch.dict(OWN_CALENDAR, {HOLDER.address: HOLDER_CALENDAR}), \
                TemporaryDirectory(prefix="pnholder-", dir=scratch) as work:
            exercise(mail.binary_path(options.candidate), Path(work))
    except RehearsalError as failure:
        print(f"Installed migrated calendar changes failed: {failure}", file=sys.stderr)
        return 1
    except Exception as failure:
        print(f"Installed migrated calendar fixture failed ({type(failure).__name__})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
