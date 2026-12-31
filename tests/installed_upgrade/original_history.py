#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Rehearse original-holder task history across v0.3.1 mailbox owner activation."""

from argparse import ArgumentParser
from contextlib import contextmanager
from dataclasses import replace
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
from xml.sax.saxutils import escape

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

import account_calendar as calendar
from account_calendar_peers import OWN_CALENDAR, row
from holder_appointment_replay import configure_original_writes, open_appointment_review
from live_holder_changes import HOLDER_CALENDAR, write_policy
import mailbox_consent as mail
from mailbox_owners import activate
from mailbox_peers import BOB, HOLDER
from owner_calendars import OwnerCalendarPeers, without_provider_contact
from protocol import RehearsalError, cookie, require
import reconnect_forms as forms
from renewable_access import INTERACTIVE, request_refresh, require_renewable
from unavailable_records import expect_unavailable

MANAGED_CALENDAR = "Ponsonby"
TITLE = "Fictional archive inventory"
PROGRESS = "The compass has been catalogued."
CREATE_TASK = {"title": TITLE, "requestId": "b49f5059-eb18-45d9-a1ec-63774217b922"}
TASK_READ = "calendarTaskRead"
TASK_WRITE = "calendarTaskWrite"
DETAILS = "calendarDetails"


class OriginalHistoryPeers(OwnerCalendarPeers):
    managed_address = HOLDER.address
    existing_appointments = True

    def respond(self, tls, method, path, headers, query, address):
        if method == "PROPFIND" and headers.get("depth") == "0" and path in self.members:
            require(address == HOLDER.address, "task metadata read crossed mailbox scope")
            self.require_metadata(query)
            etag = escape(self.members[path].etag)
            properties = (f"<d:getetag>{etag}</d:getetag>"
                          f"<d:current-user-privilege-set>{self.managed_privileges}</d:current-user-privilege-set>")
            self.multistatus(tls, (row(path, properties),))
            return
        super().respond(tls, method, path, headers, query, address)


@contextmanager
def phase(description):
    try:
        yield
    except (RehearsalError, forms.JourneyFailure) as failure:
        raise RehearsalError(f"{description}: {failure}") from None
    except Exception as failure:
        raise RehearsalError(f"{description} ({type(failure).__name__})") from None


def configure_original_task_ceiling(runtime, previous):
    configure_original_writes(runtime, previous)
    config = runtime.install.data / "config"
    holder_policy_file = config / "calendar.json"
    holder_policy = json.loads(holder_policy_file.read_bytes())
    claim_storage = json.loads((config / "stock-tasks.json").read_bytes())["claimStorage"]
    holder_policy["creationStoreId"] = claim_storage["storeId"]
    holder_policy["policy"]["allowCreation"] = True
    holder_policy_file.unlink()
    write_policy(config, holder_policy_file.name, holder_policy)

    account_policy_file = config / "account-calendars.json"
    account_policy = json.loads(account_policy_file.read_bytes())
    account_policy_file.unlink()
    calendar.configure(runtime, {**account_policy, "allowCreation": True, "taskRead": True,
                                 "taskWrite": True, "taskDelete": True})


def create_original_calendar(reader):
    review = open_appointment_review(reader)
    peers = reader.peers
    start = len(peers.events)
    status, headers, page = forms.post_review(reader, review, "createCalendar")
    require(status == 200 and HOLDER.address.encode("ascii") in page,
            "the predecessor did not return to the original holder after explicit calendar creation")
    events = peers.checked_events(start)
    require({"dav-create", "dav-acl", "dav-settings"} <= {verb for verb, _ in events}
            and all(address == HOLDER.address for _, address in events) and peers.private,
            "the predecessor did not provision a private combined calendar for the original holder")
    controls = forms.RenderedConsent(page)
    require(controls.hidden("state") == review.state, "calendar creation lost the original OAuth review")
    return replace(review, cookie=cookie(headers), csrf=controls.hidden("csrf"), controls=controls)


def managed_choice(review):
    picker = review.controls.form.control("calendarChoice", "select")
    choices = [option.value for option in picker.options
               if not option.disabled and " ".join(option.text.split()) == MANAGED_CALENDAR]
    require(len(choices) == 1 and choices[0], "consent did not offer the one verified managed calendar")
    return choices[0]


def seed_original_task(reader):
    review = create_original_calendar(reader)
    session = forms.approve_interactive_renewal(reader, review, {
        "listing": True, "renew": True, "calendarChoice": managed_choice(review),
        DETAILS: True, TASK_READ: True, TASK_WRITE: True,
    })
    tools = {tool["name"] for tool in reader.rpc(session.access, "tools/list")["tools"]}
    require({"list_calendar_events", "create_task", "update_task", "get_task"} <= tools,
            "the predecessor did not grant both appointment and managed task access")
    list_ref = calendar.native_task_list_ref(reader, session)
    saved = reader.call_json(session, "create_task", {"listRef": list_ref, **CREATE_TASK})
    require(saved.get("status") == "saved", "the predecessor did not save the original holder's managed task")
    initial = calendar.item_revision(saved.get("task"), TITLE)
    changed = reader.call_json(session, "update_task", {
        "listRef": list_ref, **initial, "change": {"progress": PROGRESS},
    })
    require(changed.get("status") == "saved", "the predecessor did not save the original holder's task progress")
    task = calendar.item_revision(changed.get("task"), TITLE)
    require(task["reference"] == initial["reference"] and task["revision"] != initial["revision"],
            "the predecessor did not revise the task in place")
    reopen_original_task(reader, session, list_ref, task)
    return session, list_ref, task


def reopen_original_task(reader, session, list_ref, task):
    start = len(reader.peers.events)
    opened = reader.call_json(session, "get_task", {"listRef": list_ref, "reference": task["reference"]})
    require(opened.get("status") == "found" and calendar.item_revision(opened.get("task"), TITLE) == task
            and opened["task"].get("progress") == PROGRESS,
            "the original holder could not reopen the same task reference, revision and saved progress")
    events = reader.peers.checked_events(start)
    task_reads = {"dav-task-member-read", "dav-report-VTODO"}
    require(any(verb in task_reads for verb, _ in events) and
            all(verb.startswith("dav-") and address == HOLDER.address for verb, address in events),
            "opening the original task did not read only from the verified holder's calendar provider")


def deny_original_task(reader, session, list_ref, task):
    arguments = {"listRef": list_ref, "reference": task["reference"]}
    with without_provider_contact(reader, "get_task"):
        expect_unavailable(reader, session, "get_task", arguments, "Task unavailable.",
                           private_text=(TITLE, PROGRESS, HOLDER.address, list_ref, *task.values()))


def reopen_owner_review(reader, account, *, first=False):
    review = forms.open_interactive_review(reader, account, first=first)
    password = {"password": account.password} if first else {}
    return forms.discover(reader, review, password)


def verify_fresh_owner_consent(previous_session, reader, list_ref, task):
    with phase("Revoke the predecessor's original-holder access and refresh grants"):
        reader.expect_revoked(previous_session)
    with phase("Require new consent on the exact existing original calendar"):
        holder_review = reopen_owner_review(reader, HOLDER, first=True)
        require(holder_review.controls.defaults_off("calendarChoice") and
                all(holder_review.controls.defaults_off(flag) for flag in (DETAILS, TASK_READ, TASK_WRITE)),
                "the predecessor's original-holder calendar grant carried over without consent")
        choice = managed_choice(holder_review)
        appointments_only = forms.approve_interactive_renewal(reader, holder_review, {
            "listing": True, "renew": True, "calendarChoice": choice, DETAILS: True, TASK_READ: False,
        })
        reader.check_tools(appointments_only.access, mail.LIST | calendar.DETAILS, client_card=False)
        deny_original_task(reader, appointments_only, list_ref, task)

        holder_review = reopen_owner_review(reader, HOLDER)
        approved = forms.approve_interactive_renewal(reader, holder_review, {
            "listing": True, "renew": True, "calendarChoice": managed_choice(holder_review),
            DETAILS: True, TASK_READ: True, TASK_WRITE: False,
        })
        reader.check_tools(approved.access, mail.LIST | calendar.DETAILS | calendar.TASKS, client_card=False)
        require(calendar.native_task_list_ref(reader, approved) == list_ref,
                "reapproval changed the existing original holder's opaque list reference")
        reopen_original_task(reader, approved, list_ref, task)
        deny_original_task(reader, appointments_only, list_ref, task)
        with without_provider_contact(reader, "update_task"):
            reader.denied_call(approved, "update_task", {
                "listRef": list_ref, **task, "change": {"progress": "Fictional unauthorized edit."},
            }, unavailable_status=True)

    with phase("Isolate the original holder's task from another verified mailbox"):
        bob_review = reopen_owner_review(reader, BOB, first=True)
        picker = bob_review.controls.form.control("calendarChoice", "select")
        labels = {" ".join(option.text.split()): option.value for option in picker.options if not option.disabled}
        require(MANAGED_CALENDAR not in labels and OWN_CALENDAR[BOB.address][1] in labels,
                "another mailbox saw the original holder's managed calendar")
        bob = forms.approve_interactive_renewal(reader, bob_review, {
            "listing": True, "renew": True,
            "calendarChoice": labels[OWN_CALENDAR[BOB.address][1]], DETAILS: True,
        })
        reader.list_message(bob.access, BOB)
        deny_original_task(reader, bob, list_ref, task)
    return approved


def exercise(previous, candidate, work):
    runtime, reader = mail.install_runtime(work, previous, legacy=True, peer_type=OriginalHistoryPeers)
    peers = reader.peers
    with phase("Prepare the v0.3.0 migrated original calendar fixture"):
        require(runtime.installed(previous, "enable-multi-mailbox") == {"status": "multi-mailbox-enabled"},
                "the predecessor did not activate the historical multi-mailbox profile")
        configure_original_task_ceiling(runtime, previous)
    with patch.dict(OWN_CALENDAR, {HOLDER.address: HOLDER_CALENDAR}), peers.serve(runtime.relay):
        with runtime.listening(previous), phase("Create and update the v0.3.0 original holder's managed task"):
            old, list_ref, task = seed_original_task(reader)
        saved_members = peers.members.copy()
        saved_collection = peers.created
        require(len(saved_members) == 1, "the predecessor did not leave exactly one provider task")
        before_activation = len(peers.events)
        with phase("Activate mailbox owners offline"):
            activate(runtime, candidate, peers)
        with runtime.listening(candidate):
            approved = verify_fresh_owner_consent(old, reader, list_ref, task)
        with runtime.listening(candidate), phase("Reopen the original task after candidate restart and renewal"):
            status, tokens = request_refresh(reader, approved.refresh)
            require(status == 200 and tokens.get("scope") == INTERACTIVE,
                    "the renewed original-holder approval changed scope or was refused")
            renewed = require_renewable(tokens, "renew original-holder approval")
            reopen_original_task(reader, renewed, list_ref, task)
        mutations = [event for event in peers.checked_events(before_activation)
                     if event[0] in {"dav-create", "dav-acl", "dav-settings"}
                     or event[0].startswith(("dav-save-", "dav-delete-"))]
        require(not mutations and peers.created == saved_collection and peers.members == saved_members,
                "activation or read-only reapproval changed or duplicated the provider calendar or task")
    print("PASS original-holder task reference, revision and progress survived offline owner activation",
          flush=True)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--previous", type=mail.binary_path, required=True, help="absolute v0.3.0 stage executable")
    parser.add_argument("--candidate", type=mail.binary_path, required=True, help="absolute v0.3.1 stage executable")
    parser.add_argument("--scratch-root", type=Path, default=Path("/tmp").resolve())
    options = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Run the installed calendar journey as an unprivileged account")
    scratch = options.scratch_root
    if not scratch.is_absolute() or scratch.resolve() != scratch or not scratch.is_dir():
        parser.error("--scratch-root must be an existing canonical absolute directory")
    os.umask(0o077)
    try:
        with TemporaryDirectory(prefix="pnhistory-", dir=scratch) as work:
            exercise(options.previous, options.candidate, Path(work))
    except (RehearsalError, forms.JourneyFailure) as failure:
        parser.exit(1, f"Installed original-holder history failed: {failure}\n")
    except Exception as failure:
        parser.exit(1, f"Installed original-holder history fixture failed ({type(failure).__name__})\n")


if __name__ == "__main__":
    main()
