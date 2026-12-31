#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Rehearse required tool review across an installed reader upgrade."""

import argparse
from contextlib import ExitStack
from dataclasses import dataclass
from functools import partial
from http.client import HTTPException
import os
from pathlib import Path
import re
from subprocess import TimeoutExpired
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

import event_trial as trial
import live_events as live
import mailbox_consent as mail
import notification_status as notification
import reconnect_forms as forms
from protocol import RehearsalError, Session
from renewable_access import CheckFailed, ConsentText, INTERACTIVE, request_refresh, require, require_renewable
from renewal_upgrade import ApprovedCode, exchange_code, receive_code_grant, require_invalid_grant


SEARCH_TOOL = "search_messages"
SEARCH_ARGUMENTS = {"field": "subject", "query": "Fictional", "limit": 1}
CONVERSATION = "fictional-two-mailbox-tool-review"


@dataclass(frozen=True)
class PreviousConnection:
    session: Session
    cached_tool: str
    pending_code: ApprovedCode
    pending_review: mail.Review


def open_review(reader, account, *, first=False):
    callback_page = None
    request = mail.request

    def capture_callback(address, method, path, **parameters):
        nonlocal callback_page
        response = request(address, method, path, **parameters)
        if response[0] == 200 and urlsplit(path).path == "/callback":
            callback_page = response[2]
        return response

    with patch.object(mail, "request", capture_callback):
        review = forms.open_interactive_review(reader, account, first=first)
    require(callback_page is not None, "Browser consent page was not observed")
    return review, ConsentText(callback_page)


def approve_code(reader, review, edits=()):
    approval_started = monotonic()
    query = forms.review_result(reader, review, "allow", edits)
    return ApprovedCode(mail.form_query(query, "code"), review.verifier, approval_started)


def exchange_approval(reader, code):
    tokens = receive_code_grant(reader, code, INTERACTIVE, "Reviewed authorization")
    return require_renewable(tokens, "Reviewed authorization")


def check_status_review_text(words):
    require(re.search(rf"\b{notification.TOOL}\b", words), "Allow access did not name notification status")
    tool = rf"\b(?:tools?|{notification.TOOL})\b"
    change = r"\b(?:new|changed|change|added|updated|now available)\b"
    require(re.search(rf"{tool}[^.!?]*{change}|{change}[^.!?]*{tool}", words) and
            re.search(r"\b(?:review|reconnect|sign in again)\b", words),
            "Allow access did not explain the new tool and ask for review")

    approved = r"\b(?:approv\w*|allow\w*|permi\w*|grant\w*)\b"
    alerts = r"\b(?:alerts?|notifications?)\b"
    meaning = (
        r"\b(?:register\w*|registrations?|subscri\w*)\b",
        r"\b(?:monitor\w*|baseline|readiness|ready)\b",
        r"\b(?:callbacks?|deliver\w*)\b",
        r"\b(?:acknowledg\w*|confirm\w*|receipts?)\b",
        rf"{approved}[^.!?]*{alerts}|{alerts}[^.!?]*{approved}",
    )
    require(all(re.search(part, words) for part in meaning),
            "Allow access did not explain registration, monitoring and acknowledgment for approved alerts")

    read_only = re.search(r"\bread[- ]only\b|\bonly (?:checks?|reports?|displays?|shows?)\b", words)
    denial = r"\b(?:cannot|can not|does not|doesn['’]t|never)\b"
    start = r"\b(?:start\w*|subscrib\w*|creat\w*|enab\w*)\b"
    renew = r"\b(?:renew\w*|extend\w*)\b"
    no_start = re.search(rf"{denial}[^.!?]*{start}", words)
    no_renew = re.search(rf"{denial}[^.!?]*{renew}", words)
    require(read_only or (no_start and no_renew), "Allow access did not describe status as a read-only capability")


def check_review(controls, text, *, body, status_catalog_upgrade=False, inbox_alert=False):
    words = " ".join(" ".join(text.parts).split()).casefold()
    require("allow access" in words, "The changed tool set was not explained on Allow access")
    if status_catalog_upgrade:
        check_status_review_text(words)
        alert = controls.form.control(live.ACTION, "checkbox")
        require((alert.default() == "on") == inbox_alert,
                "Allow access did not restore this mailbox's inbox notification choice")
    else:
        require(re.search(r"\bsearch_messages\b", words), "Review did not name search_messages in page text")
        tool_name = r"\b(?:tools?|search_messages)\b"
        change = r"\b(?:new|changed|change|added|updated|now available)\b"
        has_change = re.search(rf"{tool_name}[^.!?]*{change}|{change}[^.!?]*{tool_name}", words)
        requests_review = re.search(r"\b(?:review|reconnect|sign in again)\b", words)
        require(has_change and requests_review, "Allow access did not explain the new tool and ask for review")
        search_descriptions = re.findall(r"\bsearch(?:es|ing)? (?:for )?messages\b[^.!?]*", words)
        folder_limit = r"\b(?:(?:approved|allowed|chosen|selected) folders?|folders? you (?:approve|allow|choose|select))\b"
        field_limit = r"\b(?:(?:approved|allowed|chosen|selected) fields?|fields? you (?:approve|allow|choose|select))\b"
        require(any(re.search(folder_limit, text) and re.search(field_limit, text) for text in search_descriptions),
                "Allow access did not explain that search uses the mailbox holder's approved folders and fields")
    form = controls.form
    listing = form.control("listing", "checkbox")
    body_access = form.control("body", "checkbox")
    renewal = form.control("renew", "checkbox")
    require(listing.default() == "on" and renewal.default() == "on",
            "Allow access did not restore listing and optional renewal")
    require((body_access.default() == "on") == body,
            "Allow access did not restore this mailbox's message text choice")
    search = form.control(forms.INBOX_SEARCH, "select")
    require(any(option.value == "search" and not option.disabled for option in search.options),
            "Allow access did not offer subject search")
    require(search.default() == "off", "Allow access preselected the new search permission")
    deletion_selected = any(
        control.kind == "checkbox" and "delete" in control.name.casefold()
        and not control.disabled and control.default() is not None for control in form.controls
    )
    require(not deletion_selected,
            "Allow access preselected an irreversible deletion permission")


def previous_session(reader, account, *, body=False, first=False, inbox_alert=False):
    review = forms.open_interactive_review(reader, account, first=first)
    edits = {"listing": True, "body": body, "renew": True}
    if inbox_alert:
        edits[live.ACTION] = True
    if first:
        edits["password"] = account.password
    return exchange_approval(reader, approve_code(reader, review, edits))


def pending_previous_connection(reader, account, session):
    tools = reader.rpc(session.access, "tools/list")["tools"]
    cached_tool = next((tool["name"] for tool in tools if tool.get("name") == "list_messages"), None)
    require(cached_tool is not None, "Predecessor discovery did not advertise a cacheable listing tool")
    review = forms.open_interactive_review(reader, account)
    pending_code = approve_code(reader, review)
    pending_review = forms.open_interactive_review(reader, account)
    return PreviousConnection(session, cached_tool, pending_code, pending_review)


def require_stale_approval(reader, previous, role):
    start = len(reader.peers.events)
    connections = reader.peers.imap_connections
    status, tokens = exchange_code(reader, previous.pending_code, previous.pending_code.verifier)
    require_invalid_grant(status, tokens, f"{role} previous unused code")
    status, headers, _ = forms.post_review(reader, previous.pending_review, "allow")
    location = headers.get("Location", "")
    require(400 <= status < 500 and "code" not in parse_qs(urlsplit(location).query),
            f"{role} previous consent form was not rejected")
    require(reader.peers.checked_events(start) == [] and reader.peers.imap_connections == connections,
            f"{role} stale approval reached the provider")


def require_stale_access(reader, previous):
    start = len(reader.peers.events)
    connections = reader.peers.imap_connections
    reader.rpc(previous.session.access, "tools/list", status=401)
    reader.rpc(previous.session.access, "tools/call", {
        "name": previous.cached_tool, "arguments": {"limit": 1},
    }, status=401)
    require(reader.peers.checked_events(start) == [] and reader.peers.imap_connections == connections,
            "Stale bearer reached the mailbox")


def require_reconnection_overview(reader, account, *, private):
    overview = live.ConnectionOverviewDetails(live.open_connection_overview(reader, account, private=private))
    require(len(overview.articles) == 1 and overview.counters.get("Unexpired sessions") == "1",
            "one previously issued connection should still be visible")
    require(overview.counters.get("With renewal") == "1",
            "the tally lost the unused refresh credential before its first attempted use")
    details, rows = overview.articles[0]
    renewal = details.get("Renewal", "").casefold()
    permissions = details.get("Saved permissions", "").casefold()
    require(re.search(r"\breconnect\w*\b", renewal) and re.search(r"\brenew\w*\b", renewal) and
            not re.match(r"^(?:on|active|enabled|available)\b", renewal),
            "the outdated connection did not say that renewal requires reconnection")
    require(re.search(r"\b(?:previous|outdated|superseded|stale)\b", permissions) and
            re.search(r"\breconnect\w*\b", permissions) and re.search(r"\bpermissions?\b", permissions),
            "the outdated connection did not distinguish its earlier approval from current permissions")
    active_choices = {"list inbox messages", "open messages", "allowed"}
    rendered_statuses = [part.strip().casefold() for text in (permissions, *rows) for part in text.split("·")]
    require(active_choices.isdisjoint(rendered_statuses),
            "a previously granted permission was projected as active before reconnection")


def require_stale_session(reader, previous, role):
    require_stale_access(reader, previous)
    start = len(reader.peers.events)
    connections = reader.peers.imap_connections
    status, reply = request_refresh(reader, previous.session.refresh)
    require_invalid_grant(status, reply, f"{role} previous refresh")
    require(reader.peers.checked_events(start) == [] and reader.peers.imap_connections == connections,
            f"{role} stale renewal reached the mailbox")


def renew(reader, session):
    start = len(reader.peers.events)
    status, tokens = request_refresh(reader, session.refresh)
    require(status == 200, "Reviewed connection could not renew access")
    require(tokens.get("scope") == INTERACTIVE, "Renewal changed the approved scope")
    successor = require_renewable(tokens, "Reviewed connection refresh")
    require(successor.access != session.access and successor.refresh != session.refresh,
            "Renewal did not issue two successor credentials")
    require(reader.peers.checked_events(start) == [], "Renewal contacted the provider")
    return successor


def check_mailbox(reader, account, session, *, body, search, client_card, notification_tools=False):
    expected = mail.LIST_AND_BODY if body else mail.LIST
    if search:
        expected |= mail.FIELDS
    if notification_tools:
        expected |= {notification.TOOL, notification.PAIRING_TOOL}
    reader.check_tools(session.access, expected, client_card=client_card)
    reference = reader.list_message(session.access, account)
    if body:
        reader.message_body(session.access, reference, account)
    else:
        reader.denied_body(session.access, reference)
    if search:
        reader.search(session, account, SEARCH_ARGUMENTS["field"], SEARCH_ARGUMENTS["query"])
    else:
        reader.denied_call(session, SEARCH_TOOL, SEARCH_ARGUMENTS)
    return reference


def check_status_scope(reader, original, additional):
    client = trial.TrialClient(reader, original, additional)
    notification.require_tool(client, original, offered=True)
    notification.expect(client, original, CONVERSATION, {live.EVENT: "missing"},
                        stage="reconnected holder inbox scope", private=(CONVERSATION, mail.HOLDER.address))
    notification.require_tool(client, additional, offered=False)
    notification.require_refused(client, additional, CONVERSATION, private=(CONVERSATION, mail.BOB.address))


def exercise(previous, candidate, work, *, status_catalog_upgrade=False):
    runtime, reader = mail.install_runtime(
        work, previous, legacy=True, search=True, peer_type=forms.ReconnectSearchPeers,
    )
    activation = runtime.installed(previous, "enable-multi-mailbox")
    require(activation == {"status": "multi-mailbox-enabled"}, "Fixture could not activate mailbox migration")
    additional_search = not status_catalog_upgrade
    client_card = not status_catalog_upgrade
    with reader.peers.serve(runtime.relay), ExitStack() as receiver:
        if status_catalog_upgrade:
            directory = work / "notify"
            listener = receiver.enter_context(live.notify_peer(directory))
            receiver.enter_context(patch.dict(os.environ, {trial.TRIAL_ENV: str(directory)}))
        with runtime.listening(previous):
            original = previous_session(reader, mail.HOLDER, body=True, inbox_alert=status_catalog_upgrade)
            additional = previous_session(reader, mail.BOB, first=True)
            require(original.access != additional.access and original.refresh != additional.refresh,
                    "Predecessor did not issue distinct mailbox credentials")
            if status_catalog_upgrade:
                client = trial.TrialClient(reader, original, additional)
                live.discover(client, original, expected=True)
                live.discover(client, additional, expected=False)
                for session in (original, additional):
                    tools = trial.result(client.rpc(session, "tools/list"), "pre-upgrade inbox tool discovery")["tools"]
                    names = {tool.get("name") for tool in tools}
                    require(notification.TOOL not in names, "pre-upgrade catalog already offered notification status")
                    require(notification.PAIRING_TOOL not in names, "pre-upgrade inbox access offered conversation pairing")
                    notification.require_refused(client, session, CONVERSATION, private=(CONVERSATION,),
                                                 previous_catalog=True)
            check_mailbox(reader, mail.HOLDER, original, body=True, search=False, client_card=client_card)
            check_mailbox(reader, mail.BOB, additional, body=False, search=False, client_card=client_card)
            original_before = pending_previous_connection(reader, mail.HOLDER, original)
            additional_before = pending_previous_connection(reader, mail.BOB, additional)
        print("PASS previous reader issued two distinct mailbox approvals", flush=True)

        with runtime.listening(candidate):
            require_stale_access(reader, original_before)
            require_stale_access(reader, additional_before)
            # Probe codes before later browser journeys can consume their original lifetime.
            require_stale_approval(reader, original_before, "Original mailbox")
            require_stale_approval(reader, additional_before, "Additional mailbox")
            private = (original.access, original.refresh, additional.access, additional.refresh,
                       mail.HOLDER.address, mail.BOB.address, mail.HOLDER.subject, mail.BOB.subject,
                       mail.HOLDER.body, mail.BOB.body)
            require_reconnection_overview(reader, mail.HOLDER, private=private)
            require_reconnection_overview(reader, mail.BOB, private=private)
            require_stale_session(reader, original_before, "Original mailbox")
            require_stale_session(reader, additional_before, "Additional mailbox")
            if status_catalog_upgrade:
                for previous in (original_before.session, additional_before.session):
                    reader.rpc(previous.access, "tools/call", notification.tool_request(CONVERSATION), status=401)
            print("PASS upgrade refused cached calls, discovery, renewal, stale forms and unused codes", flush=True)

            original_review, text = open_review(reader, mail.HOLDER)
            check_review(original_review.controls, text, body=True, status_catalog_upgrade=status_catalog_upgrade,
                         inbox_alert=status_catalog_upgrade)
            require_stale_session(reader, original_before, "Original mailbox")
            require_stale_session(reader, additional_before, "Additional mailbox")
            original = exchange_approval(reader, approve_code(reader, original_review))
            original_reference = check_mailbox(reader, mail.HOLDER, original, body=True, search=False,
                                               notification_tools=status_catalog_upgrade, client_card=client_card)
            require_stale_session(reader, original_before, "Original mailbox after its review")
            require_stale_session(reader, additional_before, "Other mailbox after original review")
            print("PASS original mailbox kept its prior choices and left search off", flush=True)

            additional_review, text = open_review(reader, mail.BOB)
            check_review(additional_review.controls, text, body=False, status_catalog_upgrade=status_catalog_upgrade)
            before_denial = len(reader.peers.events)
            connections = reader.peers.imap_connections
            denial = forms.review_result(reader, additional_review, "deny")
            require(mail.form_query(denial, "error") == "access_denied" and "code" not in parse_qs(denial),
                    "Deny did not refuse the additional mailbox approval")
            require(reader.peers.checked_events(before_denial) == [] and reader.peers.imap_connections == connections,
                    "Deny reached the mailbox")
            require_stale_session(reader, additional_before, "Additional mailbox after denial")
            additional_review, text = open_review(reader, mail.BOB)
            check_review(additional_review.controls, text, body=False, status_catalog_upgrade=status_catalog_upgrade)
            edits = {forms.INBOX_SEARCH: "search"} if additional_search else {}
            additional = exchange_approval(reader, approve_code(reader, additional_review, edits))
            check_mailbox(reader, mail.BOB, additional, body=False, search=additional_search, client_card=client_card)
            if additional_search:
                private = (*private, original.access, original.refresh, additional.access, additional.refresh)
                html = live.open_connection_overview(reader, mail.BOB, private=private)
                overview = live.ConnectionOverviewDetails(html)
                require(any({"List inbox messages", "Open messages off", "Search inbox fields"} <= saved
                            for saved in overview.saved_permission_choices()),
                        "fresh approval did not show granted field search and explicitly declined message opening")
            reader.denied_body(additional.access, original_reference)
            check_mailbox(reader, mail.HOLDER, original, body=True, search=False,
                          notification_tools=status_catalog_upgrade, client_card=client_card)
            if status_catalog_upgrade:
                check_status_scope(reader, original, additional)
                trial.no_callback(listener, "status check after two separate reconnects")
            require_stale_session(reader, additional_before, "Additional mailbox after its review")
            original = renew(reader, original)
            additional = renew(reader, additional)
            if status_catalog_upgrade:
                print("PASS both mailbox reviews explained status and preserved their distinct alert scope", flush=True)
            else:
                print("PASS separate additional mailbox review opted in to subject search", flush=True)

        with runtime.listening(candidate):
            check_mailbox(reader, mail.HOLDER, original, body=True, search=False,
                          notification_tools=status_catalog_upgrade, client_card=client_card)
            check_mailbox(reader, mail.BOB, additional, body=False, search=additional_search, client_card=client_card)
            original = renew(reader, original)
            check_mailbox(reader, mail.HOLDER, original, body=True, search=False,
                          notification_tools=status_catalog_upgrade, client_card=client_card)
            additional = renew(reader, additional)
            check_mailbox(reader, mail.BOB, additional, body=False, search=additional_search, client_card=client_card)
            if status_catalog_upgrade:
                check_status_scope(reader, original, additional)
                trial.no_callback(listener, "status check after restart and renewal")
            require_stale_session(reader, original_before, "Original mailbox after restart")
            require_stale_session(reader, additional_before, "Additional mailbox after restart")
        print("PASS same-build restart and renewal preserved each reviewed tool set", flush=True)


def run_upgrade(exercise, *, description, label, scratch_prefix, offer_status_mode=False):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--previous", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    default_scratch = Path("/private/tmp" if sys.platform == "darwin" else "/tmp")
    parser.add_argument("--scratch-root", type=Path, default=default_scratch)
    if offer_status_mode:
        parser.add_argument("--status-catalog-upgrade", action="store_true",
                            help="verify the historical addition of notification status before the capabilities card")
    options = parser.parse_args()
    if offer_status_mode and options.status_catalog_upgrade:
        exercise = partial(exercise, status_catalog_upgrade=True)
    for executable in (options.previous, options.candidate):
        if not (executable.is_absolute() and executable.is_file() and os.access(executable, os.X_OK)):
            parser.error("pass absolute paths to the two executable stages")
    if options.previous.samefile(options.candidate):
        parser.error("pass distinct previous and candidate stages")
    if not (options.scratch_root.is_absolute() and options.scratch_root.is_dir()):
        parser.error("pass an absolute, existing scratch root")
    try:
        with TemporaryDirectory(prefix=scratch_prefix, dir=options.scratch_root) as directory:
            exercise(options.previous, options.candidate, Path(directory))
    except (CheckFailed, forms.JourneyFailure, RehearsalError) as failure:
        print(f"{label} failed: {failure}", file=sys.stderr)
        return 1
    except (HTTPException, OSError, TimeoutExpired, ValueError) as failure:
        print(f"{label} could not complete ({type(failure).__name__})", file=sys.stderr)
        return 1
    return 0


def main():
    return run_upgrade(exercise, description=__doc__, label="Tool review upgrade", scratch_prefix="ptr-",
                       offer_status_mode=True)


if __name__ == "__main__":
    sys.exit(main())
