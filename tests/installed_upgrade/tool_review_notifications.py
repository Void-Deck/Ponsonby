#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Rehearse the task notification and pairing boundary across tool review."""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import sys
from unittest.mock import patch
from uuid import uuid4

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

import account_calendar as calendar
import event_trial as trial
import live_change_origins as origins
import live_changes as changes
import live_events as events
import mailbox_consent as mail
import notification_status as status
import reconnect_forms as forms
from protocol import require
from renewable_access import request_refresh
from renewal_upgrade import require_invalid_grant
from tool_review_upgrade import approve_code, exchange_approval, open_review, run_upgrade


CONVERSATION = "fictional-upgrade-conversation"
TASK_TITLE = "Fictional archive inventory"
RECEIVER = "tool-review"
TASK_REPORT = ("changes-report-VTODO", mail.BOB.address)


def get_pairing(client, session):
    origins.require_origin_tool(client, session, offered=True)
    reply = origins.tool(client, session, "get_notification_origin", {}, hint=CONVERSATION)
    code = reply.get("origin")
    require(reply.get("status") == "available" and isinstance(code, str) and code
            and CONVERSATION not in code, "Authorized tool did not issue an opaque pairing")
    return code


def pair_receiver(client, worker, listener, session, pairing):
    parameters = changes.parameters(changes.TASK, RECEIVER)
    parameters["arguments"]["origin"] = pairing
    since = len(client.reader.peers.events)
    receipt = events.subscribe(client, worker, listener, session, parameters)
    changes.wait_for_reads(client.reader.peers, listener, since, {TASK_REPORT}, "new task subscription baseline")
    return parameters, receipt


def change_and_confirm(client, session, listener, request, receipt, list_ref, before, after):
    peers = client.reader.peers
    peers.revise_title(before, after)
    private = (CONVERSATION, request["arguments"]["origin"], trial.SECRET, peers.created,
               mail.BOB.address, mail.BOB.password, before, after)
    notice = changes.receive_change(listener, request, receipt, "revised", private)
    origins.open_notice(client, session, list_ref, "task", notice, after, None)
    return notice["event_id"]


def require_old_authority_denied(client, session, request):
    client.rpc(session, "events/list", authenticated=False)
    client.rpc(session, "events/subscribe", request, authenticated=False)
    client.rpc(session, "events/unsubscribe", trial.cancellation(request), authenticated=False)
    client.rpc(session, "tools/call", {
        "name": "get_notification_origin", "arguments": {}, "_meta": {"openai/session": CONVERSATION},
    }, authenticated=False)
    client.rpc(session, "tools/call", status.tool_request(CONVERSATION), authenticated=False)
    http_code, reply = request_refresh(client.reader, session.refresh)
    require_invalid_grant(http_code, reply, "Previous notification connection refresh")


def change_status(client, session, task, *, private=()):
    return status.expect(client, session, CONVERSATION, {changes.TASK: task, changes.APPOINTMENT: "missing"},
                         stage="task notification catalog upgrade",
                         private=(CONVERSATION, TASK_TITLE, mail.BOB.address, *private))[changes.TASK]


def exercise(previous, candidate, work):
    runtime, reader = calendar.install_tasks(previous, work, origins.OriginPeers, task_writes=True)
    peers = reader.peers
    directory = work / "notify"
    with origins.preserve_failure(
        peers.serve(runtime.relay), events.notify_peer(directory),
        ThreadPoolExecutor(1), patch.dict(os.environ, {trial.TRIAL_ENV: str(directory)}),
    ) as (_, listener, worker, _):
        listener.settimeout(changes.POLL_DEADLINE)
        with runtime.listening(previous):
            previous_session = origins.open_connection(reader, first=True, notify=True)
            client = trial.TrialClient(reader, previous_session, previous_session)
            changes.require_discovery(client, previous_session, {changes.TASK, changes.APPOINTMENT})
            tools = trial.result(client.rpc(previous_session, "tools/list"), "previous tool catalog")["tools"]
            previous_had_status = any(tool.get("name") == status.TOOL for tool in tools)
            if previous_had_status:
                change_status(client, previous_session, "missing")
            else:
                status.require_refused(client, previous_session, CONVERSATION, private=(CONVERSATION,),
                                       previous_catalog=True)
                print("PASS previous notification tool catalog did not include status", flush=True)
            list_ref = calendar.native_task_list_ref(reader, previous_session)
            changes.save_task(reader, previous_session, list_ref, TASK_TITLE, str(uuid4()))
            old_pairing = get_pairing(client, previous_session)
            old_request, old_receipt = pair_receiver(client, worker, listener, previous_session, old_pairing)
            delivered_title = TASK_TITLE + " before upgrade"
            old_notice = change_and_confirm(
                client, previous_session, listener, old_request, old_receipt, list_ref, TASK_TITLE, delivered_title,
            )
        print("PASS previous reader delivered a task change through its paired subscription", flush=True)

        gap_title = TASK_TITLE + " during reconnect gap"
        peers.revise_title(delivered_title, gap_title)
        with runtime.listening(candidate):
            require_old_authority_denied(client, previous_session, old_request)
            events.expect_no_delivery(listener, events.POLL_WINDOW, "task change with only the previous subscription")
            review, text = open_review(reader, mail.BOB)
            if not previous_had_status:
                words = " ".join(" ".join(text.parts).split()).casefold()
                require("allow access" in words and status.TOOL in words,
                        "Allow access did not describe the new tool after the catalog change")
            review = forms.discover(reader, review)
            events.require_checkbox(review, changes.TASK_OPT_IN, checked=True)
            events.require_checkbox(review, "renew", checked=True)
            changes.remembered_calendar_choice(review, "Ponsonby")
            reviewed_title = TASK_TITLE + " while reviewing"
            peers.revise_title(gap_title, reviewed_title)
            events.expect_no_delivery(listener, events.POLL_WINDOW, "task change with the consent review open")

            session = exchange_approval(reader, approve_code(reader, review))
            client = trial.TrialClient(reader, previous_session, session)
            changes.require_discovery(client, session, {changes.TASK, changes.APPOINTMENT})
            status.require_tool(client, session, offered=True)
            change_status(client, session, "missing", private=(old_pairing, old_receipt["id"], old_notice))
            require_old_authority_denied(client, previous_session, old_request)
            approved_title = TASK_TITLE + " after approval"
            peers.revise_title(reviewed_title, approved_title)
            events.expect_no_delivery(listener, events.POLL_WINDOW, "task change after approval without resubscription")
            print("PASS old authority stayed withdrawn through review and approval without automatic resubscription",
                  flush=True)

            origins.reject_pairing(client, session, listener, old_pairing, "previous pairing under the new connection")
            new_pairing = get_pairing(client, session)
            require(new_pairing != old_pairing, "The reviewed connection reused the previous pairing")
            request, receipt = pair_receiver(client, worker, listener, session, new_pairing)
            require(receipt["id"] != old_receipt["id"], "Resubscription reused the previous connection's receipt")
            private = (old_pairing, new_pairing, old_receipt["id"], receipt["id"], old_notice,
                       request["delivery"]["url"])

            def task_status():
                entries = change_status(client, session, "registered", private=private)
                return status.single_subscription(entries, receipt)

            require(task_status()["delivery"] == "unverified", "new subscription inherited a withdrawn delivery")
            renewed = trial.result(client.rpc(session, "events/subscribe", request), "task subscription renewal")
            require(renewed.get("id") == receipt["id"], "task subscription renewal changed the subscription ID")
            events.expect_no_delivery(listener, 0, "task renewal challenge")
            receipt = renewed
            require(task_status()["delivery"] == "unverified", "renewal without delivery changed acknowledgment")

            list_ref = calendar.native_task_list_ref(reader, session)
            first_title = TASK_TITLE + " first fresh change"
            first_notice = change_and_confirm(
                client, session, listener, request, receipt, list_ref, approved_title, first_title,
            )
            next_title = TASK_TITLE + " second fresh change"
            next_notice = change_and_confirm(
                client, session, listener, request, receipt, list_ref, first_title, next_title,
            )
            require(len({old_notice, first_notice, next_notice}) == 3,
                    "Fresh task changes reused an acknowledged event identity")

            private = (*private, first_notice, next_notice)
            status.await_observation(task_status, monitoring="ready", delivery="acknowledged")
            paired_title = TASK_TITLE + " from the paired conversation"
            saved = origins.tool(client, session, "create_task", {
                "listRef": list_ref, "title": paired_title,
                "requestId": str(uuid4()),
            }, hint=CONVERSATION)
            require(saved.get("status") == "saved", "Paired conversation write did not save a task")
            calendar.item_revision(saved.get("task"), paired_title)
            since = len(peers.events)
            changes.wait_for_reads(peers, listener, since, {TASK_REPORT}, "paired conversation write and replay")
        print("PASS new pairing delivered two fresh changes once and suppressed its own conversation's write",
              flush=True)


def main():
    return run_upgrade(
        exercise, description=__doc__, label="Tool review notification upgrade", scratch_prefix="ptn-",
    )


if __name__ == "__main__":
    sys.exit(main())
