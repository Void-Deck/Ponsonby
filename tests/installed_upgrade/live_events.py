#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise live INBOX events across two installed mailbox grants with private local peers."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime
import errno
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
from select import select
import socket
from struct import unpack
import sys
from tempfile import TemporaryDirectory
from threading import Condition
from time import monotonic, sleep, time_ns
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

import event_trial as trial
import mailbox_consent as mail
import notification_status as status
import reconnect_forms as forms
from mailbox_peers import MailboxPeers
from oauth_diagnostics import exchange_rendered_approval
from protocol import (
    Account, HOLDER, ISSUER, MAILCOW, REDIRECT, RehearsalError, RehearsalTimeout, Session, basic, cookie, form_query,
    redirect, request, require,
)
from rehearsal_diagnostics import Operation, Rehearsal, rehearsal_case, rehearsal_operation, report_failure
from renewable_access import INTERACTIVE, request_refresh, require_renewable, token_request
from renewal_upgrade import require_invalid_grant

EVENT = "ponsonby.inbox.arrived"
ACTION = "notifyInbox"
WAIT = 30
POLL_WINDOW = 17
MAX_FRAME = 64 * 1024
UID_EPOCH = 5_318_641
BASELINE_UID = 8_831_023
UPGRADED_BASELINE_UID = BASELINE_UID + 3
CHAT = "fictional-inbox-conversation"
OTHER_CHAT = "fictional-other-inbox-conversation"
EXPIRY_CHAT = "fictional-expiring-inbox-conversation"
SQLITE_HEADER = b"SQLite format 3\0"
LEGACY_MINIMUM_SIZE = 12 + 16 + 1


@dataclass(frozen=True)
class Inbox:
    epoch: int
    uids: tuple[int, ...]
    offline: bool = False

    @property
    def next_uid(self):
        return self.uids[-1] + 1


class ArrivalPeers(MailboxPeers):
    """An IMAP4rev1 provider with changing UID state and a read-only command surface."""

    def __init__(self, context):
        super().__init__(context)
        self.inboxes = {
            account.address: Inbox(UID_EPOCH, (BASELINE_UID,))
            for account in (HOLDER, mail.BOB)
        }
        self.observations = []
        self.searches = []
        self.changed = Condition()

    def add(self, account, *uids):
        with self.changed:
            previous = self.inboxes[account.address]
            require(uids and uids[0] >= previous.next_uid and tuple(sorted(set(uids))) == uids,
                    "fixture arrival must advance the mailbox UID sequence")
            self.inboxes[account.address] = replace(previous, uids=previous.uids + uids)

    def set_offline(self, account, offline):
        with self.changed:
            previous = self.inboxes[account.address]
            self.inboxes[account.address] = replace(previous, offline=offline)

    def selection_checkpoint(self):
        with self.changed:
            return len(self.observations)

    def wait_for_selection(self, account, *, offline, after=0):
        with self.changed:
            def visited():
                return (account.address, offline) in self.observations[after:]

            require(self.changed.wait_for(visited, timeout=WAIT),
                    "reader did not examine the expected synthetic inbox state")

    def require_arrival_search(self, account, uid):
        with self.changed:
            require((account.address, uid, uid) in self.searches,
                    "reader did not search forward from the mailbox's own cursor")

    def select_folder(self, account, verb, mailbox, tag, previous):
        require(verb == "EXAMINE" and mailbox.upper() == "INBOX",
                "arrival monitoring attempted to open a writable or foreign folder")
        with self.changed:
            inbox = self.inboxes[account.address]
            self.observations.append((account.address, inbox.offline))
            self.changed.notify_all()
        if inbox.offline:
            return f"{tag} NO [UNAVAILABLE] synthetic mailbox unavailable\r\n"
        return (f"* FLAGS (\\Seen)\r\n* {len(inbox.uids)} EXISTS\r\n* 0 RECENT\r\n"
                f"* OK [UIDVALIDITY {inbox.epoch}] Synthetic identity\r\n"
                f"* OK [UIDNEXT {inbox.next_uid}] Next synthetic UID\r\n"
                f"{tag} OK [READ-ONLY] EXAMINE\r\n")

    def selected_command(self, account, selection, tag, verb, argument):
        require(verb == "UID", "monitoring requested more than read-only UID metadata")
        prefix = r"SEARCH\s+(?:CHARSET\s+US-ASCII\s+)?(?:ALL\s+)?UID\s+"
        match = re.fullmatch(prefix + r"(\d+)(?::(\d+))?(?:\s+ALL)?", argument)
        require(match is not None, "monitoring did not search an explicit UID interval")
        first = int(match[1])
        last = int(match[2] or match[1])
        with self.changed:
            inbox = self.inboxes[account.address]
            require(BASELINE_UID < first <= last < inbox.next_uid,
                    "arrival discovery searched old mail or unsafely searched future UIDs")
            self.searches.append((account.address, first, last))
            hits = " ".join(str(uid) for uid in inbox.uids if first <= uid <= last)
        values = " " + hits if hits else ""
        return f"* SEARCH{values}\r\n{tag} OK SEARCH\r\n"


def subscription(role):
    return {"name": EVENT, "arguments": {}, "cursor": None, "delivery": {
        "mode": "webhook",
        "url": f"https://chatgpt.com/fictional-ponsonby-arrivals/{role}",
        "secret": trial.SECRET,
    }}


@contextmanager
def notify_peer(directory):
    directory.mkdir(mode=0o700)
    endpoint = directory / "notify.sock"
    with trial.trial_lock(directory), socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(endpoint))
        endpoint.chmod(0o600)
        listener.listen(16)
        listener.settimeout(WAIT)
        yield listener


def read_exact(connection, length):
    data = bytearray()
    while len(data) < length:
        chunk = connection.recv(length - len(data))
        require(chunk, "notify peer got a partial frame")
        data.extend(chunk)
    return data


@contextmanager
def notification_frame(listener):
    with rehearsal_operation(Operation.NOTIFICATION_ACCEPT):
        try:
            connection, _ = listener.accept()
        except TimeoutError:
            raise RehearsalTimeout("no notification exchange reached the local peer") from None
    with connection:
        with rehearsal_operation(Operation.NOTIFICATION_FRAME):
            connection.settimeout(WAIT)
            length, = unpack(">I", read_exact(connection, 4))
            require(0 < length <= MAX_FRAME, "invalid notification frame length")
            try:
                message = json.loads(read_exact(connection, length))
            except (ValueError, UnicodeError):
                raise RehearsalError("notify peer did not receive JSON") from None
            require(isinstance(message, dict) and set(message) == {"subscription", "url", "secret", "notice"},
                    "notification exchange omitted or disclosed extra fields")
            require(isinstance(message["subscription"], str) and message["subscription"],
                    "notification exchange omitted its subscription identity")
        yield connection, message


def require_notify_target(frame, parameters):
    require(frame["url"] == parameters["delivery"]["url"],
            "notification went to the wrong webhook")
    require(frame["secret"] == parameters["delivery"]["secret"],
            "notification used the wrong webhook verifier")


@contextmanager
def next_notify(listener, parameters):
    with notification_frame(listener) as (connection, frame):
        require_notify_target(frame, parameters)
        yield connection, frame


def subscribe(client, worker, listener, session, parameters, *, challenge=True):
    pending = worker.submit(client.rpc, session, "events/subscribe", parameters)
    with next_notify(listener, parameters) as (connection, frame):
        require(frame["notice"] is None, "verification included arrival data")
        require(not pending.done(), "subscribe completed before the challenge outcome")
        with rehearsal_operation(Operation.NOTIFICATION_CHALLENGE):
            connection.sendall(b"+" if challenge else b"-")
    envelope = pending.result(timeout=WAIT)
    if not challenge:
        trial.require_error(envelope, "failed live challenge")
        return None
    response = trial.result(envelope, "verified live subscription")
    require(response.get("id") == frame["subscription"] and "cursor" in response
            and response["cursor"] is None and response.get("truncated") is False,
            "verified live subscription changed its identity or baseline cursor")
    return response


def discover(client, session, *, expected):
    envelope = client.rpc(session, "events/list")
    names = set()
    if "error" in envelope:
        trial.require_error(envelope, "live event discovery")
    else:
        events = trial.result(envelope, "live event discovery").get("events")
        require(isinstance(events, list) and all(isinstance(item, dict) for item in events),
                "live discovery did not return an event list")
        names = {item.get("name") for item in events}
        for item in events:
            if item.get("name") == EVENT:
                require(item.get("delivery") == ["webhook"], "arrival event lacked webhook delivery")
    require((EVENT in names) == expected, "live event discovery did not follow mailbox consent")


def require_ineligible(client, listener, session, operation):
    discover(client, session, expected=False)
    trial.require_error(client.rpc(session, "events/subscribe", subscription("ineligible")), operation)
    trial.no_callback(listener, operation)


def check_incompatible(reader, client, listener, *, scope, listing):
    with patch.object(mail, "SCOPE", scope):
        review = reader.review(HOLDER, first=False)
    choices = {ACTION: "on"}
    if listing:
        choices.update(mail.LISTING)
    status, headers, _ = reader.submit(review, choices)
    if 400 <= status < 500:
        require(headers.get("Location") is None, "invalid monitoring consent redirected")
        return
    query = redirect(status, headers, REDIRECT)
    status, tokens = token_request(reader, {
        "grant_type": "authorization_code",
        "code": form_query(query, "code"),
        "code_verifier": review.verifier,
        "redirect_uri": REDIRECT,
    })
    require(status == 200 and isinstance(tokens.get("access_token"), str),
            "declining a monitoring prerequisite returned no usable OAuth outcome")
    session = Session(tokens["access_token"], tokens.get("refresh_token"))
    require_ineligible(client, listener, session, "missing monitoring prerequisite")


def require_checkbox(review, name, *, checked):
    fields = [field for field in review.controls.fields if field.get("name") == name
              and field.get("type") == "checkbox" and "disabled" not in field]
    require(len(fields) == 1 and fields[0].get("value", "on") == "on",
            f"{name} was not offered as a separate consent checkbox")
    require(("checked" in fields[0]) == checked, f"{name} showed the wrong consent default")


def inbox_review(reader, account, *, first=False, scope=INTERACTIVE):
    with patch.object(mail, "SCOPE", scope):
        return forms.open_review(reader, account, first=first)


def approve_monitoring(reader, account, *, first):
    review = inbox_review(reader, account, first=first)
    require_checkbox(review, ACTION, checked=False)
    renew = review.controls.form.control("renew", "checkbox")
    require(renew.edited(True) == "on", "renewable authorization was not available")
    choices = {"listing": True, "renew": True, ACTION: True}
    if first:
        choices["password"] = account.password
    tokens = exchange_rendered_approval(reader, review, choices)
    require(tokens.get("scope") == INTERACTIVE, "renewing consent changed the requested scope")
    return require_renewable(tokens, "rendered monitoring approval")


def check_remembered_inbox(reader, client, listener, other):
    review = inbox_review(reader, HOLDER)
    require_checkbox(review, ACTION, checked=True)
    require_checkbox(review, "renew", checked=True)
    required_renewal = inbox_review(reader, HOLDER, scope=mail.SCOPE)
    require_checkbox(required_renewal, ACTION, checked=True)
    require(not any(item.kind == "checkbox" and item.name == "renew"
                    for item in required_renewal.controls.form.controls),
            "mandatory offline access displayed the optional renewal checkbox")

    review = inbox_review(reader, mail.BOB)
    require_checkbox(review, ACTION, checked=True)
    denied = forms.review_result(reader, review, "deny", {ACTION: False})
    require(form_query(denied, "error") == "access_denied" and "code" not in parse_qs(denied),
            "Deny authorized a connection")

    review = inbox_review(reader, mail.BOB)
    require_checkbox(review, ACTION, checked=True)
    approved = forms.review_result(reader, review, "allow", {ACTION: False})
    require(form_query(approved, "code"), "Allow did not issue an exchangeable code")

    review = inbox_review(reader, mail.BOB)
    require_checkbox(review, ACTION, checked=True)
    reader.refuse(review, {**mail.LISTING, "mail-INBOX": "fictional"}, "invalid search choice")

    review = inbox_review(reader, mail.BOB)
    require_checkbox(review, ACTION, checked=True)
    cleared = require_renewable(exchange_rendered_approval(reader, review, {ACTION: False}),
                                "approval with the inbox alert cleared")
    discover(client, cleared, expected=False)
    status.require_tool(client, cleared, offered=False)
    status.require_refused(client, cleared, CHAT, private=(CHAT,))
    discover(client, other, expected=True)
    require_checkbox(inbox_review(reader, mail.BOB), ACTION, checked=False)
    require_checkbox(inbox_review(reader, HOLDER), ACTION, checked=True)

    other = rotate(reader, other)
    discover(client, other, expected=True)
    require_checkbox(inbox_review(reader, mail.BOB), ACTION, checked=False)
    reader.revoke(cleared)
    require_checkbox(inbox_review(reader, mail.BOB), ACTION, checked=False)
    require_checkbox(inbox_review(reader, HOLDER), ACTION, checked=True)
    trial.no_callback(listener, "inbox approval without a subscription")
    require(not reader.peers.observations, "inbox approval started monitoring before subscription")
    return other


def rotate(reader, session):
    status, tokens = request_refresh(reader, session.refresh)
    require(status == 200, "monitoring session rotation failed")
    successor = require_renewable(tokens, "monitoring session rotation")
    require(successor.access != session.access and successor.refresh != session.refresh,
            "monitoring session did not rotate both credentials")
    return successor


def validate_notice(frame, response, began):
    require(frame["subscription"] == response["id"], "arrival changed subscription identity")
    notice = frame["notice"]
    require(isinstance(notice, dict) and set(notice) == {"kind", "event_id", "occurred_ms", "reference"},
            "arrival included information outside the minimal notice")
    require(notice["kind"] == EVENT, "arrival used the wrong change kind")
    require(type(notice["occurred_ms"]) is int and began <= notice["occurred_ms"] <= unix_ms(),
            "arrival timestamp was not current when the fixture observed it")
    for field in ("event_id", "reference"):
        value = notice[field]
        require(isinstance(value, str) and value, "arrival lacked an opaque identity or reference")
        private = (HOLDER.address, mail.BOB.address, HOLDER.subject, mail.BOB.subject,
                   HOLDER.body, mail.BOB.body, HOLDER.password, mail.BOB.password, trial.SECRET,
                   str(UID_EPOCH), *(str(uid) for uid in range(BASELINE_UID, UPGRADED_BASELINE_UID + 8)))
        require(not any(marker in value for marker in private),
                "arrival disclosed a fictional provider coordinate, credential or message")
    return notice


def unix_ms():
    return time_ns() // 1_000_000


@rehearsal_operation(Operation.NOTIFICATION_AUTHORIZE)
def authorize_delivery(connection):
    connection.sendall(b"?")
    require(connection.recv(1) == b"+", "reader withheld a currently authorized arrival")


@rehearsal_operation(Operation.NOTIFICATION_ACKNOWLEDGMENT)
def acknowledge_delivery(connection):
    connection.sendall(b"+")


def expect_no_delivery(listener, wait, operation):
    ready, _, _ = select([listener], [], [], wait)
    require(not ready, f"{operation} started an unexpected notification exchange")


def unsubscribe(client, session, parameters):
    cancel = trial.cancellation(parameters)
    for _ in range(2):
        response = client.rpc(session, "events/unsubscribe", cancel)
        require(trial.result(response, "unsubscribe") == {}, "unsubscribe was not idempotent")


def revoke_while_waiting(client, session, connection):
    reader = client.reader
    status, _, _ = request(reader.issuer, "POST", "/revoke",
                           headers={"Authorization": basic(reader.client_id, reader.client_secret)},
                           form={"token": session.refresh, "token_type_hint": "refresh_token"})
    require(status == 200, "session withdrawal did not succeed")
    client.rpc(session, "events/list", authenticated=False)
    with rehearsal_operation(Operation.NOTIFICATION_WITHDRAWAL):
        try:
            connection.sendall(b"?")
            answer = connection.recv(1)
        except OSError as error:
            if error.errno not in {errno.EPIPE, errno.ECONNRESET}:
                raise
            return
        require(answer in {b"", b"-"}, "reader authorized a delivery after its OAuth grant was revoked")


def inbox_status(client, session, hint, registration, *, stage, private=(), arguments=status.OMITTED):
    return status.expect(client, session, hint, {EVENT: registration}, stage=stage, arguments=arguments,
                         private=(CHAT, OTHER_CHAT, EXPIRY_CHAT, *private))[EVENT]


def live_status(client, session, hint, receipt, *, stage, private=()):
    entries = inbox_status(client, session, hint, "registered", stage=stage, private=(*private, receipt["id"]))
    return status.single_subscription(entries, receipt)


@dataclass(frozen=True)
class InboxConnection:
    account: Account
    session: Session
    parameters: dict


def register_pair(client, worker, listener, first, second, *, order, private):
    peers = client.reader.peers
    for connection in (first, second):
        inbox_status(client, connection.session, CHAT, "missing",
                     stage=f"{order}: before the subscribe request", private=private)
    expect_no_delivery(listener, 0, f"{order}: status before registration")

    first_receipt = subscribe(client, worker, listener, first.session, first.parameters)
    before = live_status(client, first.session, CHAT, first_receipt,
                         stage=f"{order}: first subscribe reply", private=private)
    require(before["monitoring"] == "ready" and before["delivery"] == "unverified",
            f"{order}: first registration lacked a quiet baseline")

    # Until the client sends the second request, its local belief cannot establish a registration.
    checkpoint = peers.selection_checkpoint()
    inbox_status(client, second.session, CHAT, "missing",
                 stage=f"{order}: second mailbox without a subscribe request", private=private)
    with peers.changed:
        require(not any(address == second.account.address for address, _ in peers.observations[checkpoint:]),
                f"{order}: status started monitoring the unregistered mailbox")
    expect_no_delivery(listener, 0, f"{order}: missing registration status")

    second_receipt = subscribe(client, worker, listener, second.session, second.parameters)
    require(first_receipt["id"] != second_receipt["id"], f"{order}: mailboxes shared a subscription ID")
    require(status.utc_deadline(first_receipt.get("refreshBefore")) !=
            status.utc_deadline(second_receipt.get("refreshBefore")),
            f"{order}: distinct registration durations yielded the same deadline")
    private = (*private, first_receipt["id"], second_receipt["id"])

    def check_both():
        retained = live_status(client, first.session, CHAT, first_receipt,
                               stage=f"{order}: retained first registration", private=private)
        added = live_status(client, second.session, CHAT, second_receipt,
                            stage=f"{order}: second subscribe reply", private=private)
        require(retained == before, f"{order}: second registration changed the first")
        require(added["monitoring"] == "ready" and added["delivery"] == "unverified",
                f"{order}: second registration lacked a quiet baseline")

    check_both()
    checkpoint = peers.selection_checkpoint()
    for connection in (first, second):
        peers.wait_for_selection(connection.account, offline=False, after=checkpoint)
    check_both()
    expect_no_delivery(listener, POLL_WINDOW, f"{order}: quiet poll with both registrations")
    return first_receipt, second_receipt


def check_pair_arrivals(client, listener, first, second, *, order, private, first_delivery="unverified"):
    peers = client.reader.peers
    notices = []
    for (connection, receipt, uid), previous_delivery in ((first, first_delivery), (second, "unverified")):
        began = unix_ms()
        peers.add(connection.account, uid)
        with next_notify(listener, connection.parameters) as (channel, frame):
            notice = validate_notice(frame, receipt, began)
            entry = live_status(client, connection.session, CHAT, receipt,
                                stage=f"{order}: awaiting the arrival acknowledgment", private=private)
            require(entry["delivery"] == previous_delivery, f"{order}: pending arrival changed delivery status")
            authorize_delivery(channel)
            acknowledge_delivery(channel)
        peers.require_arrival_search(connection.account, uid)
        notices.append(notice)

        def read_entry():
            return live_status(client, connection.session, CHAT, receipt, stage=f"{order}: arrival status",
                               private=(*private, notice["event_id"], notice["reference"]))

        status.await_observation(read_entry, monitoring="ready", delivery="acknowledged")
        if len(notices) == 1:
            waiting, waiting_receipt, _ = second
            untouched = live_status(client, waiting.session, CHAT, waiting_receipt,
                                    stage=f"{order}: mailbox without an arrival", private=private)
            require(untouched["delivery"] == "unverified",
                    f"{order}: one mailbox's arrival changed the other mailbox's status")

    for field in ("event_id", "reference"):
        require(notices[0][field] != notices[1][field],
                f"{order}: the two mailboxes shared an arrival identity or reference")
    checkpoint = peers.selection_checkpoint()
    for connection, _, _ in (first, second):
        peers.wait_for_selection(connection.account, offline=False, after=checkpoint)
    expect_no_delivery(listener, POLL_WINDOW, f"{order}: one acknowledged arrival per mailbox")
    require(not any(peers.seen.values()), f"{order}: monitoring changed a mailbox read flag")
    return notices



class ConnectionOverviewDetails(HTMLParser):
    """Read visible counters and connection descriptions from the browser overview."""

    def __init__(self, html):
        super().__init__()
        self.counters = {}
        self.articles = []
        self.article = None
        self.pending_term = None
        self.entries = []
        self.feed(html)

    def saved_permission_choices(self):
        return [
            {permission.strip() for permission in details.get("Saved permissions", "").split("·")}
            for details, _ in self.articles
        ]

    def handle_starttag(self, tag, attributes):
        if tag == "article":
            self.article = ({}, [])
            self.articles.append(self.article)
        elif tag in {"dt", "dd", "li"}:
            self.entries.append((tag, []))

    def handle_data(self, data):
        for _, pieces in self.entries:
            pieces.append(data)

    def handle_endtag(self, tag):
        if tag == "article":
            self.article = None
            return
        if not self.entries or self.entries[-1][0] != tag:
            return
        _, pieces = self.entries.pop()
        text = " ".join(" ".join(pieces).split())
        if tag == "dt":
            self.pending_term = text
        elif tag == "dd" and self.pending_term is not None:
            terms = self.counters if self.article is None else self.article[0]
            if self.pending_term in {"Unexpired sessions", "With renewal", "Renewal", "Saved permissions"}:
                require(self.pending_term not in terms, "connection overview duplicated a description term")
                terms[self.pending_term] = text
            self.pending_term = None
        elif tag == "li" and self.article is not None:
            self.article[1].append(text)


class ConnectionFeedRows(HTMLParser):
    """Read the public status rows for one feed."""

    def __init__(self, html, feed="New mail", *, article_only=True):
        super().__init__()
        self.prefix = feed + " "
        self.article_only = article_only
        self.in_article = False
        self.row = None
        self.states = []
        self.feed(html)

    def handle_starttag(self, tag, attributes):
        if tag == "article":
            self.in_article = True
        elif tag == "li" and (self.in_article or not self.article_only):
            self.row = []

    def handle_data(self, data):
        if self.row is not None:
            self.row.append(data)

    def handle_endtag(self, tag):
        if tag == "li" and self.row is not None:
            rendered = " ".join(" ".join(self.row).split())
            if rendered.startswith(self.prefix):
                statuses = rendered.removeprefix(self.prefix)
                self.states.append(tuple(part.strip() for part in statuses.split("·")))
            self.row = None
        elif tag == "article":
            self.in_article = False


def request_connection_overview(reader, account, *, private):
    start = len(reader.peers.events)
    status_code, headers, _ = request(reader.issuer, "GET", "/authorize?view=connections")
    upstream = redirect(status_code, headers, MAILCOW + "/oauth/authorize")
    require(form_query(upstream, "scope") == "profile" and
            form_query(upstream, "redirect_uri") == ISSUER + "/callback",
            "connection review did not request the synthetic mailbox profile")
    code = reader.peers.approve(account, form_query(upstream, "code_challenge"))
    query = urlencode({"state": form_query(upstream, "state"), "code": code})
    status_code, headers, page = request(reader.issuer, "GET", "/callback?" + query,
                                         headers={"Cookie": cookie(headers)})
    require(status_code == 200 and headers.get("Location") is None and
            headers.get("Cache-Control") == "no-store",
            "connection overview was unavailable or could be cached")
    verified = [event for event in reader.peers.checked_events(start)
                if event[0] in {"upstream-token", "upstream-profile"}]
    require(verified == [("upstream-token", account.address), ("upstream-profile", account.address)],
            "connection overview did not freshly verify the expected mailbox")
    html = page.decode("utf-8")
    require(account.address in html, "connection overview omitted the verified mailbox")
    require(not any(marker and marker != account.address and marker in html
                    for marker in (*private, trial.SECRET, code, CHAT, OTHER_CHAT, EXPIRY_CHAT,
                                   HOLDER.password, mail.BOB.password)),
            "connection overview exposed private mailbox or notification data")
    return html, headers


def open_connection_overview(reader, account, *, private):
    html, _ = request_connection_overview(reader, account, private=private)
    return html


def connection_feed_states(reader, account, *, private):
    html = open_connection_overview(reader, account, private=private)
    states = ConnectionFeedRows(html).states
    require(states, "connection overview did not show New mail status")
    return states


def require_connection_registration(states, *, acknowledged):
    registered = [row for row in states if "1 registered" in row]
    require(len(registered) == 1 and {"Allowed", "1 ready"} <= set(registered[0]),
            "connection overview did not distinguish the one ready registration from permission")
    has_acknowledgment = any(re.fullmatch(r"[1-9][0-9]* acknowledged", item)
                             for row in states for item in row)
    require(has_acknowledgment == acknowledged and
            (not acknowledged or "1 acknowledged" in registered[0]),
            "connection overview did not follow the peer callback acknowledgment")



def check_holder_listing_withdrawal(reader, worker, listener, baseline_uid):
    initial_review = inbox_review(reader, HOLDER)
    before = require_renewable(
        exchange_rendered_approval(reader, initial_review, {"listing": True, "renew": True, ACTION: True}),
        "original holder approved listing and new mail",
    )
    client = trial.TrialClient(reader, before, before)
    parameters = {**subscription("holder-listing-withdrawal"), "ttlMs": 1_200_000,
                  "_meta": {"openai/session": CHAT}}
    receipt = subscribe(client, worker, listener, before, parameters)
    began = unix_ms()
    reader.peers.add(HOLDER, baseline_uid + 6)
    with next_notify(listener, parameters) as (channel, frame):
        notice = validate_notice(frame, receipt, began)
        authorize_delivery(channel)
        acknowledge_delivery(channel)
    private = (before.access, before.refresh, parameters["delivery"]["url"], receipt["id"],
               notice["event_id"], notice["reference"], mail.BOB.address,
               HOLDER.body, HOLDER.subject, mail.BOB.body, mail.BOB.subject)

    def prior_status():
        return live_status(client, before, CHAT, receipt, stage="before the holder withdrew listing",
                           private=private)

    status.await_observation(prior_status, monitoring="ready", delivery="acknowledged")
    require_connection_registration(connection_feed_states(reader, HOLDER, private=private),
                                    acknowledged=True)

    # A background inbox poll is independent of the renewed browser profile proof.
    checked_events = reader.peers.checked_events

    def browser_events(start):
        return [event for event in checked_events(start) if event[0].startswith("upstream-")]

    with patch.object(reader.peers, "checked_events", browser_events):
        narrower_review = inbox_review(reader, HOLDER)
    require_checkbox(narrower_review, "listing", checked=True)
    require_checkbox(narrower_review, ACTION, checked=True)
    after = require_renewable(
        exchange_rendered_approval(reader, narrower_review,
                                   {"listing": False, "body": True, "renew": True, ACTION: False}),
        "original holder retained body access and withdrew listing",
    )
    require(after.access != before.access and after.refresh != before.refresh,
            "holder did not finish the narrowed reconnect")
    reader.check_tools(after.access, mail.OPEN)
    discover(client, after, expected=False)

    denied_rows = connection_feed_states(reader, HOLDER, private=(*private, after.access, after.refresh))
    require(any("Permission off" in row for row in denied_rows) and
            not any(item == "Allowed" or re.fullmatch(r"[1-9][0-9]* (?:ready|acknowledged)", item)
                    for row in denied_rows for item in row),
            "the withdrawn listing grant still presented an enabled or ready New mail feed")

    next_uid = baseline_uid + 7
    reader.peers.add(HOLDER, next_uid)
    expect_no_delivery(listener, POLL_WINDOW, "arrival after the original holder withdrew listing")
    with reader.peers.changed:
        require(not any(address == HOLDER.address and first <= next_uid <= last
                        for address, first, last in reader.peers.searches),
                "the earlier registration continued to scan after listing was withdrawn")


def check_status_before_subscription(client, listener, holder, other, old, holder_parameters, other_parameters):
    status.require_tool(client, holder, offered=True)
    status.require_tool(client, other, offered=True)
    status.require_tool(client, old, offered=False)
    status.require_refused(client, old, CHAT, private=(CHAT,))
    status.require_refused(client, holder, CHAT, arguments={"connection": trial.SECRET},
                           private=(CHAT,), unavailable=False)
    client.rpc(None, "tools/call", status.tool_request(CHAT), authenticated=False)
    holder_origin = status.pairing(client, holder, CHAT)
    other_origin = status.pairing(client, other, CHAT)
    require(holder_origin != other_origin, "one conversation received a shared cross-account pairing")
    private = (holder_origin, other_origin, holder_parameters["delivery"]["url"],
               other_parameters["delivery"]["url"], HOLDER.address, mail.BOB.address,
               HOLDER.subject, mail.BOB.subject, HOLDER.body, mail.BOB.body)
    inbox_status(client, holder, CHAT, "missing", stage="holder before subscribing", private=private, arguments={})
    inbox_status(client, other, CHAT, "missing", stage="other mailbox before subscribing", private=private)
    inbox_status(client, holder, status.OMITTED, "unknown", stage="absent conversation hint", private=private)
    inbox_status(client, holder, 17, "unknown", stage="invalid conversation hint", private=private)
    forged = {**subscription("foreign-pairing"), "arguments": {"origin": holder_origin}}
    trial.require_error(client.rpc(other, "events/subscribe", forged), "inbox foreign pairing")
    trial.no_callback(listener, "status with no registration or rejected foreign pairing")
    require(not client.reader.peers.observations, "status or a refused pairing started mailbox monitoring")
    return holder_origin, other_origin, private


def check_mixed_registrations(client, worker, listener, session, paired, *, private):
    before = live_status(client, session, CHAT, paired, stage="before adding an unpaired registration", private=private)
    unpaired = {**subscription("unpaired-control"), "ttlMs": 15_000}
    receipt = subscribe(client, worker, listener, session, unpaired)
    require(receipt["id"] != paired["id"], "mixed-status fixture did not create two distinct registrations")
    private = (*private, receipt["id"], unpaired["delivery"]["url"])
    inbox_status(client, session, CHAT, "unknown", stage="paired and unpaired registrations", private=private)
    require(status.utc_deadline(receipt["refreshBefore"]) > datetime.now(UTC),
            "unpaired control expired before the mixed registration check")
    unsubscribe(client, session, unpaired)
    after = live_status(client, session, CHAT, paired, stage="after canceling only the unpaired registration",
                        private=private)
    require(after == before, "removing an unpaired registration changed the retained paired status")
    expect_no_delivery(listener, 0, "mixed-status check and unpaired cancellation")


def expiry_subscription(client, worker, listener, session):
    parameters = {**subscription("short-lived"), "ttlMs": 5_000}
    receipt = subscribe(client, worker, listener, session, parameters)
    private = (receipt["id"], parameters["delivery"]["url"])
    inbox_status(client, session, EXPIRY_CHAT, "unknown", stage="active unpaired registration", private=private)
    deadline = status.utc_deadline(receipt["refreshBefore"])
    require(0 < (deadline - datetime.now(UTC)).total_seconds() <= 6,
            "short-lived subscription did not receive a bounded deadline")
    return deadline, private


def observe_expiry(client, session, deadline, private):
    # Wait against the granted deadline, not against a fixed provider poll interval.
    until = monotonic() + 6
    while datetime.now(UTC) <= deadline:
        require(monotonic() < until, "fixture clock never crossed the subscription deadline")
        sleep(0.1)
    inbox_status(client, session, EXPIRY_CHAT, "missing", stage="expired unpaired registration", private=private)


def hold_arrival(peers, listener, holder, receipt, uid):
    began = unix_ms()
    peers.add(holder.account, uid)
    with next_notify(listener, holder.parameters) as (connection, frame):
        notice = validate_notice(frame, receipt, began)
        authorize_delivery(connection)
        # Drop the channel after authorization without acknowledging delivery.
        with rehearsal_operation(Operation.NOTIFICATION_DROP):
            connection.sendall(b"?")
    peers.require_arrival_search(holder.account, uid)
    return began, notice


def require_outdated_inbox_authority(client, connection):
    session, parameters = connection.session, connection.parameters
    client.rpc(session, "tools/list", authenticated=False)
    client.rpc(session, "events/list", authenticated=False)
    client.rpc(session, "events/subscribe", parameters, authenticated=False)
    client.rpc(session, "events/unsubscribe", trial.cancellation(parameters), authenticated=False)
    client.rpc(session, "tools/call", status.tool_request(CHAT), authenticated=False)
    client.rpc(session, "tools/call", {
        "name": status.PAIRING_TOOL, "arguments": {}, "_meta": {"openai/session": CHAT},
    }, authenticated=False)
    http_code, response = request_refresh(client.reader, session.refresh)
    require_invalid_grant(http_code, response, "Previous inbox notification renewal")


def review_inbox(reader, connection, *, notification_selected):
    is_holder = connection.account == HOLDER
    role = "holder" if is_holder else "additional mailbox"
    review = inbox_review(reader, connection.account)
    form = review.controls.form
    listing, renewal, alerts = (form.control(field, "checkbox") for field in ("listing", "renew", ACTION))
    listing_is_selected = listing.default() is not None
    renewal_is_selected = renewal.default() is not None
    alerts_are_selected = alerts.default() is not None
    print(f"CHECK {role} catalog review listing={listing_is_selected} renew={renewal_is_selected} "
          f"notifyInbox={alerts_are_selected}", flush=True)
    require(all(control.edited(True) == "on" for control in (listing, renewal, alerts)),
            f"{role} catalog review could not explicitly grant listing, renewal and alerts")
    if is_holder:
        require(renewal_is_selected, f"{role} catalog review did not remember approved renewal")
    require(alerts_are_selected == notification_selected,
            f"{role} catalog review did not remember the inbox alert choice")

    session = forms.approve_interactive_renewal(reader, review, {"listing": True, "renew": True, ACTION: True})
    require(session.access != connection.session.access and session.refresh != connection.session.refresh,
            f"{role} catalog review reused previous inbox credentials")
    refreshed = rotate(reader, session)
    require(refreshed.access != connection.session.access and refreshed.refresh != connection.session.refresh,
            f"{role} catalog review renewal restored previous inbox credentials")
    return replace(connection, session=refreshed)


def reconnect_inbox_after_catalog_review(client, listener, holder, other, private):
    previous = (holder, other)
    reader = client.reader
    for connection in previous:
        require_outdated_inbox_authority(client, connection)
        reader.peers.add(connection.account, UPGRADED_BASELINE_UID - 1)
    expect_no_delivery(listener, POLL_WINDOW, "pending and fresh arrivals before catalog review")
    reader.peers.require_healthy()

    # Bob cleared the saved inbox choice on a separate grant before the upgrade.
    reviewed = (review_inbox(reader, holder, notification_selected=True),
                review_inbox(reader, other, notification_selected=False))
    first, second = (connection.session for connection in reviewed)
    require(first.access != second.access and first.refresh != second.refresh,
            "mailbox catalog reviews shared credentials")
    new_client = trial.TrialClient(reader, first, second)
    for outdated, current in zip(previous, reviewed, strict=True):
        require_outdated_inbox_authority(client, outdated)
        discover(new_client, current.session, expected=True)
        inbox_status(new_client, current.session, CHAT, "missing", stage="reviewed inbox before registering",
                     private=private)
        trial.require_error(new_client.rpc(current.session, "events/subscribe", outdated.parameters),
                            "previous inbox pairing under reviewed authority")
        reader.peers.add(current.account, UPGRADED_BASELINE_UID)
    expect_no_delivery(listener, POLL_WINDOW, "pending and fresh arrivals after review without new registrations")
    reader.peers.require_healthy()

    old_origins = {connection.parameters["arguments"]["origin"] for connection in previous}
    new_origins = tuple(status.pairing(new_client, connection.session, CHAT) for connection in reviewed)
    require(new_origins[0] != new_origins[1] and old_origins.isdisjoint(new_origins),
            "catalog review inherited or shared an inbox pairing")
    paired = tuple(replace(connection, parameters={**connection.parameters, "arguments": {"origin": origin}})
                   for connection, origin in zip(reviewed, new_origins, strict=True))
    return new_client, paired, (*private, *new_origins)


def require_notification_store(path, *, pre_sqlite):
    require(path.is_file(), "installed reader did not leave the notification store at its original path")
    with path.open("rb") as state:
        prefix = state.read(LEGACY_MINIMUM_SIZE if pre_sqlite else len(SQLITE_HEADER))
    if pre_sqlite:
        require(len(prefix) == LEGACY_MINIMUM_SIZE and not prefix.startswith(SQLITE_HEADER),
                "previous reader did not leave a complete pre-SQLite notification store")
    else:
        require(prefix == SQLITE_HEADER, "candidate did not convert the notification store in place")


def exercise(candidate, work, *, previous=None, same_catalog=False):
    initial = previous or candidate
    requires_catalog_review = previous is not None and not same_catalog
    baseline_uid = BASELINE_UID
    runtime, reader = mail.install_runtime(work, initial, legacy=True, peer_type=ArrivalPeers)
    activation = runtime.installed(initial, "enable-multi-mailbox")
    require(activation.get("status") == "multi-mailbox-enabled", "could not activate synthetic second mailbox")
    peers = reader.peers
    holder_parameters = {**subscription("holder"), "ttlMs": 1_200_000}
    other_parameters = {**subscription("additional"), "ttlMs": 1_800_000}
    directory = work / "notify"

    with peers.serve(runtime.relay), notify_peer(directory) as listener, ThreadPoolExecutor(1) as worker:
        with patch.dict(os.environ):
            os.environ.pop(trial.TRIAL_ENV, None)
            with runtime.listening(initial):
                review = forms.open_review(reader, HOLDER)
                old = forms.approve(reader, review, {"listing": True})
                client = trial.TrialClient(reader, old, old)
                require_ineligible(client, listener, old, "disabled installation")
                status.require_tool(client, old, offered=False)
                status.require_refused(client, old, CHAT, private=(CHAT,))

        with patch.dict(os.environ, {trial.TRIAL_ENV: str(directory)}):
            with runtime.listening(initial):
                old = reader.refresh(old)
                require_ineligible(client, listener, old, "refresh of a pre-feature grant")
                check_incompatible(reader, client, listener, scope=mail.SCOPE, listing=False)
                check_incompatible(reader, client, listener, scope=INTERACTIVE, listing=True)
                holder = approve_monitoring(reader, HOLDER, first=False)
                other = approve_monitoring(reader, mail.BOB, first=True)
                client = trial.TrialClient(reader, holder, other)
                other = check_remembered_inbox(reader, client, listener, other)
                discover(client, holder, expected=True)
                discover(client, other, expected=True)
                require_ineligible(client, listener, old, "portion of a new grant added to an old session")
                holder_origin, other_origin, private = check_status_before_subscription(
                    client, listener, holder, other, old, holder_parameters, other_parameters,
                )
                require(subscribe(client, worker, listener, holder, holder_parameters, challenge=False) is None,
                        "challenge rejection armed a subscription")
                trial.no_callback(listener, "failed live challenge")
                inbox_status(client, holder, CHAT, "missing", stage="after a rejected webhook challenge",
                             private=private)
                holder_parameters["arguments"]["origin"] = holder_origin
                if requires_catalog_review:
                    other_parameters["arguments"]["origin"] = other_origin
                else:
                    other_parameters["_meta"] = {"openai/session": CHAT}
                holder_connection = InboxConnection(HOLDER, holder, holder_parameters)
                other_connection = InboxConnection(mail.BOB, other, other_parameters)
                holder_receipt, other_receipt = register_pair(
                    client, worker, listener, holder_connection, other_connection,
                    order="holder first", private=private,
                )
                private = (*private, holder_receipt["id"], other_receipt["id"])
                inbox_status(client, holder, OTHER_CHAT, "missing", stage="different chat with a paired registration",
                             private=private)
                inbox_status(client, holder, status.OMITTED, "unknown", stage="paired registration without chat hint",
                             private=private)
                renewed = trial.result(client.rpc(holder, "events/subscribe", holder_parameters), "inbox renewal")
                require(renewed.get("id") == holder_receipt["id"] and
                        status.utc_deadline(renewed.get("refreshBefore")) >
                        status.utc_deadline(holder_receipt.get("refreshBefore")),
                        "explicit renewal changed the subscription identity or failed to extend its deadline")
                holder_receipt = renewed
                expect_no_delivery(listener, 0, "explicit renewal")

                def holder_status():
                    return live_status(client, holder, CHAT, holder_receipt, stage="holder paired registration",
                                       private=private)

                def other_status():
                    return live_status(client, other, CHAT, other_receipt, stage="other mailbox registration",
                                       private=private)

                status.await_observation(holder_status, monitoring="ready", delivery="unverified")
                status.await_observation(other_status, monitoring="ready", delivery="unverified")
                check_mixed_registrations(client, worker, listener, holder, holder_receipt, private=private)
                deadlines = trial.inactivity_deadlines(runtime)
                sleep(1.1)  # Make a same-second deadline write observable.

                first_arrival, pending_notice = hold_arrival(
                    peers, listener, holder_connection, holder_receipt, baseline_uid + 1,
                )

            notification_store = runtime.install.data / "sessions" / "notifications.v1"
            if previous is not None:
                require_notification_store(notification_store, pre_sqlite=True)

            if requires_catalog_review:
                # Prove the old reader could still retry the undelivered event from disk.
                with runtime.listening(previous):
                    with next_notify(listener, holder_parameters) as (connection, frame):
                        retry = validate_notice(frame, holder_receipt, first_arrival)
                        require(retry == pending_notice, "previous reader did not persist the pending inbox delivery")
                        authorize_delivery(connection)
                require_notification_store(notification_store, pre_sqlite=True)
                print("PASS previous reader retried a real pending delivery from its pre-SQLite store", flush=True)

                outdated_receipts = {holder_receipt["id"], other_receipt["id"]}
                private = (*private, pending_notice["event_id"], pending_notice["reference"],
                           holder.access, holder.refresh, other.access, other.refresh)
                with runtime.listening(candidate):
                    client, (holder_connection, other_connection), private = reconnect_inbox_after_catalog_review(
                        client, listener, holder_connection, other_connection, private,
                    )
                    holder, other = holder_connection.session, other_connection.session
                    holder_parameters, other_parameters = holder_connection.parameters, other_connection.parameters
                    holder_receipt, other_receipt = register_pair(
                        client, worker, listener, holder_connection, other_connection,
                        order="reviewed catalog, holder first", private=private,
                    )
                    require(outdated_receipts.isdisjoint((holder_receipt["id"], other_receipt["id"])),
                            "reviewed registrations reused a previous receipt")
                    private = (*private, holder_receipt["id"], other_receipt["id"])
                    baseline_uid = UPGRADED_BASELINE_UID
                    deadlines = trial.inactivity_deadlines(runtime)
                    sleep(1.1)  # Make a same-second deadline write observable.
                    obsolete_notice = pending_notice
                    first_arrival, pending_notice = hold_arrival(
                        peers, listener, holder_connection, holder_receipt, baseline_uid + 1,
                    )
                    require(all(pending_notice[field] != obsolete_notice[field] for field in ("event_id", "reference")),
                            "a reviewed registration received the previous pending delivery")
                print("PASS old inbox authority stayed withdrawn and two reviewed registrations started fresh",
                      flush=True)

            with runtime.listening(candidate):
                with next_notify(listener, holder_parameters) as (connection, frame):
                    retry = validate_notice(frame, holder_receipt, first_arrival)
                    require(retry == pending_notice, "reader assigned a new event identity after restart")
                    # The following foreground status tool can extend inactivity.
                    require(trial.inactivity_deadlines(runtime) == deadlines,
                            "arrival observation and retry renewed a session's inactivity deadline")
                    entry = holder_status()
                    require(entry["delivery"] == "unverified",
                            "a pending or retried notification was reported as acknowledged")
                    authorize_delivery(connection)
                    acknowledge_delivery(connection)
                private = (*private, pending_notice["event_id"], pending_notice["reference"])
                status.await_observation(holder_status, monitoring="ready", delivery="acknowledged")
                require(other_status()["delivery"] == "unverified",
                        "acknowledging one mailbox changed another mailbox's delivery status")
                browser_private = (*private, holder.access, holder.refresh, other.access, other.refresh,
                                   old.access, old.refresh)
                holder_states = connection_feed_states(reader, HOLDER, private=browser_private)
                require_connection_registration(holder_states, acknowledged=True)
                if not requires_catalog_review:
                    require(any("Permission off" in row for row in holder_states),
                            "connection overview showed notification permission on an older unapproved connection")
                require_connection_registration(
                    connection_feed_states(reader, mail.BOB, private=browser_private),
                    acknowledged=False,
                )

                holder = rotate(reader, holder)
                discover(client, holder, expected=True)
                require(holder_status()["delivery"] == "acknowledged",
                        "OAuth rotation lost the original conversation's acknowledged registration")
                holder_connection = InboxConnection(HOLDER, holder, holder_parameters)
                holder_notice, other_notice = check_pair_arrivals(
                    client, listener,
                    (holder_connection, holder_receipt, baseline_uid + 2),
                    (other_connection, other_receipt, baseline_uid + 1),
                    order="holder first", private=private, first_delivery="acknowledged",
                )
                require(other_notice["event_id"] != pending_notice["event_id"]
                        and other_notice["reference"] != pending_notice["reference"],
                        "identical provider coordinates crossed the mailbox boundary")
                independent_arrival = unix_ms()
                peers.add(mail.BOB, baseline_uid + 2, baseline_uid + 3)
                distinct = set()
                for _ in range(2):
                    with next_notify(listener, other_parameters) as (connection, frame):
                        notice = validate_notice(frame, other_receipt, independent_arrival)
                        require(notice["event_id"] != holder_notice["event_id"]
                                and notice["reference"] != holder_notice["reference"],
                                "identical provider coordinates crossed the mailbox boundary")
                        distinct.add((notice["event_id"], notice["reference"]))
                        authorize_delivery(connection)
                        acknowledge_delivery(connection)
                require(len({event for event, _ in distinct}) == 2
                        and len({reference for _, reference in distinct}) == 2,
                        "a burst lost a distinct arrival or repeated an existing notice")

                status.await_observation(other_status, monitoring="ready", delivery="acknowledged")
                peers.set_offline(mail.BOB, True)
                peers.wait_for_selection(mail.BOB, offline=True)
                unsubscribe(client, other, other_parameters)
                inbox_status(client, other, CHAT, "missing", stage="offline unsubscribe", private=private)
                other_states = connection_feed_states(reader, mail.BOB, private=browser_private)
                require(("Allowed", "No subscription") in other_states and
                        not any("registered" in item for row in other_states for item in row),
                        "connection overview conflated unsubscribing with withdrawing permission")
                peers.set_offline(mail.BOB, False)
                expires, expiry_private = expiry_subscription(client, worker, listener, other)

            if previous is not None:
                require_notification_store(notification_store, pre_sqlite=False)

            with runtime.listening(candidate):
                require(holder_status()["delivery"] == "acknowledged",
                        "clean restart lost the original registration's persisted acknowledgment")
                live_arrival = unix_ms()
                peers.add(HOLDER, baseline_uid + 3)
                with next_notify(listener, holder_parameters) as (connection, frame):
                    notice = validate_notice(frame, holder_receipt, live_arrival)
                    require(notice["event_id"] != pending_notice["event_id"],
                            "acknowledged arrival survived restart as pending work")
                    authorize_delivery(connection)
                    acknowledge_delivery(connection)
                observe_expiry(client, other, expires, (*private, *expiry_private))
                inbox_status(client, other, CHAT, "missing", stage="withdrawn chat after restart", private=private)
                peers.add(mail.BOB, baseline_uid + 4)
                expect_no_delivery(listener, POLL_WINDOW, "status after unsubscribe and expiration")

                unsubscribe(client, holder, holder_parameters)
                reverse_origin = status.pairing(client, holder, CHAT)
                holder_parameters = {**holder_parameters, "arguments": {"origin": reverse_origin}}
                private = (*private, reverse_origin)
                holder_connection = InboxConnection(HOLDER, holder, holder_parameters)
                other_receipt, holder_receipt = register_pair(
                    client, worker, listener, other_connection, holder_connection,
                    order="additional mailbox first", private=private,
                )
                private = (*private, other_receipt["id"], holder_receipt["id"])
                check_pair_arrivals(
                    client, listener,
                    (other_connection, other_receipt, baseline_uid + 5),
                    (holder_connection, holder_receipt, baseline_uid + 4),
                    order="additional mailbox first", private=private,
                )

                final_arrival = unix_ms()
                peers.add(HOLDER, baseline_uid + 5)
                with next_notify(listener, holder_parameters) as (connection, frame):
                    validate_notice(frame, holder_receipt, final_arrival)
                    revoke_while_waiting(client, holder, connection)
                    client.rpc(holder, "tools/call", status.tool_request(CHAT), authenticated=False)
                require(other_status()["delivery"] == "acknowledged",
                        "withdrawing one mailbox lost the other mailbox's acknowledged registration")
                unsubscribe(client, other, other_parameters)
                check_holder_listing_withdrawal(reader, worker, listener, baseline_uid)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True, type=Path, help="Absolute installed stage executable path")
    parser.add_argument("--previous", type=Path, help="Absolute installed v0.2.1 executable for catalog review")
    parser.add_argument("--same-catalog", action="store_true",
                        help="Use --previous for a pre-SQLite upgrade with an unchanged tool catalog")
    parser.add_argument("--scratch-root", required=True, type=Path, help="Canonical temporary parent directory")
    options = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Run the installed event test as an unprivileged account")
    if not options.candidate.is_absolute() or not options.candidate.is_file():
        parser.error("--candidate must name an existing binary by absolute path")
    if options.previous is not None and (not options.previous.is_absolute() or not options.previous.is_file()):
        parser.error("--previous must name an existing binary by absolute path")
    if options.same_catalog and options.previous is None:
        parser.error("--same-catalog requires --previous")
    scratch = options.scratch_root
    if not scratch.is_absolute() or scratch.resolve() != scratch or not scratch.is_dir():
        parser.error("--scratch-root must be an existing canonical absolute directory")
    os.umask(0o077)
    scenario = "fresh"
    if options.previous is not None:
        scenario = "same-catalog-upgrade" if options.same_catalog else "upgrade"
    try:
        with TemporaryDirectory(prefix="pnav-", dir=scratch) as work:
            with rehearsal_case(scenario):
                exercise(options.candidate, Path(work), previous=options.previous, same_catalog=options.same_catalog)
    except Exception as failure:
        report_failure(Rehearsal.LIVE_EVENTS, failure)
        return 1
    print("Installed INBOX event consent, two-mailbox delivery, retry, restart and withdrawal passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
