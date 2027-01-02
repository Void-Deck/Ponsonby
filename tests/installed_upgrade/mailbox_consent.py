#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise mailbox-specific consent through a native installed stage and fictional peers."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import dataclass
from functools import partial
import importlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import stat
import sys
from tempfile import TemporaryDirectory
from urllib.parse import parse_qs, urlencode, urlsplit

SOURCE = Path(__file__).resolve().parent
sys.path.insert(0, str(SOURCE))

from client_capabilities import check_card
from draft_creation import exercise_draft_creation
from local_privacy import marker_bytes, scan_tree
from mailbox_owners import exercise_mailbox_owners
from mailbox_folders import (
    ALICE_PROJECT, BOB_PROJECT, DRAFT, DRAFT_PATH, DRAFTS_EPOCH, FOLDER_KEY, MAIL_POLICY,
    DraftDenialPeers, DraftHistoryUpgradePeers, FolderPeers,
)
from mailbox_peers import ALICE, BOB, HOLDER_REPLACEMENT, REPLACEMENT, MailboxPeers
from protocol import (
    Consent, HOLDER, ISSUER, MAILCOW, REDIRECT, RESOURCE, SCOPE, UPSTREAM_ID, Reader,
    basic, cookie, form_query, pkce, redirect, request, require,
)
from rehearse import Execution, result_stdout
from rehearsal_diagnostics import (
    Operation, Rehearsal, has_rehearsal_case, rehearsal_case, rehearsal_operation, report_failure,
)

LIST = frozenset({"list_messages"})
OPEN = frozenset({"get_message"})
MARK = LIST | {"set_read_state"}
LIST_AND_BODY = LIST | OPEN
FIELDS = LIST | {"search_messages", "search"}
FULL = LIST_AND_BODY | {"search_messages", "search"}
LISTING = {"listing": "on"}
BODY = {"body": "on"}
FIELD_SEARCH = {"mail-INBOX": "search"}
FULL_SEARCH = {"mail-INBOX": "full"}
READ_STATE = {"inboxReadState": "on"}
CURRENT_VERSION = "0.3.2"
PREVIOUS_DRAFT_HISTORY_VERSION = "0.2.0"
MIGRATED_DRAFT_HISTORY_VERSION = "0.2.1"


class MailConsent(Consent):
    def __init__(self, response):
        self.select = None
        self.options = []
        self.text = []
        super().__init__(response)

    def handle_starttag(self, tag, attributes):
        super().handle_starttag(tag, attributes)
        field = dict(attributes)
        if tag == "select":
            self.select = field
        elif tag == "option" and self.select is not None:
            self.options.append({
                **field,
                "name": self.select.get("name"),
                **({"disabled": None} if "disabled" in self.select else {}),
            })

    def handle_data(self, data):
        self.text.append(data)

    def handle_endtag(self, tag):
        if tag == "select":
            self.select = None

    def offers(self, name, value):
        return any(field.get("name") == name and field.get("value") == value and
                   field.get("type") != "hidden" and "disabled" not in field
                   for field in self.fields + self.options)


    def defaults_off(self, name):
        options = [field for field in self.options if field.get("name") == name and "disabled" not in field]
        if options:
            marked = [field for field in options if "selected" in field]
            return len(marked) <= 1 and (marked or options)[0].get("value") == "off"
        inputs = [field for field in self.fields if field.get("name") == name and "disabled" not in field]
        active = [field for field in inputs if "checked" in field or field.get("type") == "hidden"]
        return all(field.get("value") == "off" for field in active)

@dataclass(frozen=True)
class Review:
    client_state: str
    verifier: str
    cookie: str
    state: str
    csrf: str
    controls: MailConsent

    def form(self, choices, decision):
        return {"decision": decision, "state": self.state, "csrf": self.csrf, **choices}


class ConsentReader(Reader):
    def review(self, account, *, first):
        start = len(self.peers.events)
        verifier = secrets.token_urlsafe(48)
        client_state = secrets.token_urlsafe(24)
        query = urlencode({
            "response_type": "code", "client_id": self.client_id, "redirect_uri": REDIRECT,
            "resource": RESOURCE, "scope": SCOPE, "code_challenge": pkce(verifier),
            "code_challenge_method": "S256", "state": client_state,
        })
        status, headers, _ = request(self.issuer, "GET", "/authorize?" + query)
        upstream = redirect(status, headers, MAILCOW + "/oauth/authorize")
        require(form_query(upstream, "client_id") == UPSTREAM_ID and
                form_query(upstream, "redirect_uri") == ISSUER + "/callback" and
                form_query(upstream, "code_challenge_method") == "S256",
                "wrong OAuth registration in fixture review")
        proof = form_query(upstream, "code_challenge")
        require(proof != pkce(verifier), "Mailcow challenge reused the client PKCE challenge")
        query = urlencode({"state": form_query(upstream, "state"), "code": self.peers.approve(account, proof)})
        status, headers, page = request(self.issuer, "GET", "/callback?" + query,
                                        headers={"Host": urlsplit(ISSUER).netloc, "Cookie": cookie(headers)})
        require(self.peers.checked_events(start) ==
                [("upstream-token", account.address), ("upstream-profile", account.address)],
                "review failed to verify the signed-in fixture identity")
        require(status == 200 and account.address.encode("ascii") in page, "signed-in mailbox review unavailable")
        require(not any(person.password.encode("ascii") in page for person in self.peers.accounts.values()),
                "browser review disclosed a saved app credential")
        controls = MailConsent(page)
        password_fields = controls.password_fields()
        if first:
            require(len(password_fields) == 1, "first connection needs an app password field")
        else:
            require(all("required" not in field for field in password_fields),
                    "saved credential could not be reused")
        return Review(client_state, verifier, cookie(headers), controls.hidden("state"),
                      controls.hidden("csrf"), controls)

    def submit(self, review, choices, *, decision="allow"):
        return request(self.issuer, "POST", "/authorize",
                       headers={"Origin": ISSUER, "Cookie": review.cookie},
                       form=review.form(choices, decision))

    def connect_mailbox(self, account, choices, *, review=None, password=None):
        if review is None:
            review = self.review(account, first=password is not None)
        if password is not None:
            choices = {**choices, "password": password}
        start = len(self.peers.events)
        session = self.finish(review, choices)
        require(self.peers.checked_events(start) == [("imap-login", account.address)],
                "consent authenticated an unexpected mailbox or browsed provider content")
        return session

    def finish(self, review, choices):
        status, headers, _ = self.submit(review, choices)
        query = redirect(status, headers, REDIRECT)
        require(form_query(query, "state") == review.client_state, "consent did not return the client state")
        return self.request_tokens({
            "grant_type": "authorization_code", "code": form_query(query, "code"),
            "code_verifier": review.verifier, "redirect_uri": REDIRECT,
        }, "per-mailbox authorization-code exchange")

    def prepare(self, account, *, password=None, replace_password=False, metadata="imap-owned-folder"):
        review = self.review(account, first=password is not None and not replace_password)
        start = len(self.peers.events)
        choices = {} if password is None else {"password": password}
        if replace_password:
            choices["replacePassword"] = "on"
        status, headers, page = self.submit(review, choices, decision="checkAccess")
        require(status == 200 and account.address.encode("ascii") in page,
                "checking access did not return the verified mailbox review")
        controls = MailConsent(page)
        updated = Review(review.client_state, review.verifier, cookie(headers),
                         controls.hidden("state"), controls.hidden("csrf"), controls)
        require(updated.state == review.state and updated.csrf != review.csrf,
                "prepared access review did not retain its transaction and rotate CSRF")
        require(updated.cookie != review.cookie, "prepared access review reused the prior browser binding")
        require(not any(person.password.encode("ascii") in page for person in self.peers.accounts.values()),
                "prepared review disclosed a saved app credential")
        events = self.peers.checked_events(start)
        require(any(verb == metadata for verb, _ in events) and
                all(address == account.address for _, address in events) and
                all(verb not in {"imap-body", "imap-subject", "imap-draft-text", "imap-append-draft",
                                 "imap-create", "imap-mark-read"}
                    for verb, _ in events),
                "preparing access crossed mailbox scope or did more than discover metadata")
        return review, updated

    def finish_prepared(self, account, review, choices):
        start = len(self.peers.events)
        session = self.finish(review, choices)
        events = self.peers.checked_events(start)
        require(all(address == account.address and
                    verb not in {"imap-body", "imap-subject", "imap-append-draft", "imap-mark-read"}
                    for verb, address in events),
                "Allow contacted the wrong mailbox, read data or wrote on the provider")
        return session

    def refuse(self, review, choices, case, *, stale=False):
        start = len(self.peers.events)
        connections = self.peers.imap_connections
        status, headers, _ = self.submit(review, choices)
        location = headers.get("Location")
        rejected = status == 400 or (stale and 400 <= status < 500)
        require(rejected and (not location or "code" not in parse_qs(urlsplit(location).query)),
                f"{case} was not rejected as invalid consent")
        require(self.peers.checked_events(start) == [] and self.peers.imap_connections == connections,
                f"{case} contacted IMAP before rejecting consent")

    def decline(self, review):
        start = len(self.peers.events)
        connections = self.peers.imap_connections
        status, headers, _ = self.submit(review, {}, decision="deny")
        query = redirect(status, headers, REDIRECT)
        require(form_query(query, "state") == review.client_state and
                form_query(query, "error") == "access_denied" and "code" not in parse_qs(query),
                "Deny did not return an OAuth denial")
        require(self.peers.checked_events(start) == [] and self.peers.imap_connections == connections,
                "Deny contacted IMAP")

    def call_envelope(self, session, tool, arguments, *, on_sent=None):
        headers = {"Content-Type": "application/json", "Authorization": "Bearer " + session.access,
                   "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"}
        payload = {"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                   "params": {"name": tool, "arguments": arguments}}
        status, _, data = request(self.mcp, "POST", "/mcp", headers=headers, body=json.dumps(payload),
                                  on_sent=on_sent)
        require(status == 200, f"{tool} returned HTTP {status}")
        reply = json.loads(data)
        require(reply.get("jsonrpc") == "2.0" and reply.get("id") == 9,
                f"{tool} did not return the requested JSON-RPC envelope")
        return reply

    def denied_call(self, session, tool, arguments, *, unavailable_status=False):
        start = len(self.peers.events)
        connections = self.peers.imap_connections
        reply = self.call_envelope(session, tool, arguments)
        result = reply.get("result", {})
        denied = result.get("isError") is True or isinstance(reply.get("error"), dict)
        if unavailable_status and not denied:
            denied = self.tool_json(result) == {"status": "unavailable"}
        require(denied, f"direct {tool} was not denied")
        require(self.peers.checked_events(start) == [] and self.peers.imap_connections == connections,
                f"denied {tool} contacted IMAP")

    def unavailable_draft(self, session, reference):
        start = len(self.peers.events)
        connections = self.peers.imap_connections
        reply = self.call_envelope(session, "get_draft", {"reference": reference})
        result = reply.get("result")
        require("error" not in reply and isinstance(result, dict) and result.get("isError") is not True,
                "an inaccessible draft returned an MCP error instead of a readable result")
        require(self.tool_json(result) == {"status": "unavailable", "message": "Draft unavailable."},
                "an inaccessible draft did not match a missing draft's public response")
        require(self.peers.checked_events(start) == [] and self.peers.imap_connections == connections,
                "an inaccessible draft reached the provider")

    def private_history_unavailable(self, session, reference):
        listing = self.call_envelope(session, "list_messages", {"folder": FOLDER_KEY, "limit": 1})
        result = listing.get("result", {})
        if not isinstance(listing.get("error"), dict) and result.get("isError") is not True:
            require(self.tool_json(result).get("messages") == [], "unverifiable draft history released private rows")

        opening = self.call_envelope(session, "get_message", {"reference": reference})
        require(isinstance(opening.get("error"), dict) or opening.get("result") ==
                {"isError": True, "content": [{"type": "text", "text": "Message unavailable."}]},
                "unverifiable draft history allowed an existing private message reference")
        for reply in (listing, opening):
            wire = json.dumps(reply)
            require(ALICE_PROJECT.subject not in wire and ALICE_PROJECT.body not in wire,
                    "unverifiable draft history exposed private folder content")

    @staticmethod
    def tool_json(result):
        items = result.get("content")
        require(isinstance(items, list) and len(items) == 1 and items[0].get("type") == "text",
                "tool omitted its JSON content")
        return json.loads(items[0]["text"])

    def call_json(self, session, tool, arguments):
        result = self.rpc(session.access, "tools/call", {"name": tool, "arguments": arguments})
        require(not result.get("isError"), f"allowed {tool} returned an error")
        return self.tool_json(result)

    def private_reference(self, session, project):
        start = len(self.peers.events)
        page = self.call_json(session, "list_messages", {"folder": FOLDER_KEY, "limit": 1})
        rows = page.get("messages")
        require(isinstance(rows, list) and len(rows) == 1 and rows[0].get("subject") == project.subject and
                isinstance(rows[0].get("reference"), str) and rows[0]["reference"],
                "private list selected the wrong account or folder")
        events = self.peers.checked_events(start)
        require(("imap-projects-examine", project.address) in events and
                ("imap-owned-folder", project.address) in events and
                all(address == project.address for _, address in events),
                "private list was not bound to the approved account and current folder ownership")
        return rows[0]["reference"]

    def private_body(self, session, project, reference):
        start = len(self.peers.events)
        result = self.rpc(session.access, "tools/call", {"name": "get_message", "arguments": {"reference": reference}})
        require(result == {"content": [{"type": "text", "text": project.body}]},
                "private folder body did not match the approved account")
        events = self.peers.checked_events(start)
        require(("imap-projects-examine", project.address) in events and
                ("imap-owned-folder", project.address) in events and
                all(address == project.address for _, address in events),
                "private message did not use the approved account and current folder ownership")

    def search(self, session, account, field, query):
        start = len(self.peers.events)
        result = self.rpc(session.access, "tools/call", {
            "name": "search_messages", "arguments": {"field": field, "query": query, "limit": 1},
        })
        events = self.peers.checked_events(start)
        require(not result.get("isError") and isinstance(result.get("content"), list) and
                len(result["content"]) == 1 and result["content"][0].get("type") == "text",
                "allowed search did not return its projected page")
        page = json.loads(result["content"][0]["text"])
        rows = page.get("messages")
        require(isinstance(rows, list) and len(rows) == 1 and rows[0].get("subject") == account.subject and
                isinstance(rows[0].get("reference"), str) and rows[0]["reference"] and
                set(rows[0]) == {"subject", "reference"},
                "search did not identify the selected mailbox's message through its list projection")
        verbs = [verb for verb, _ in events]
        payload = "imap-body" if field == "body" else "imap-subject"
        require(all(address == account.address for _, address in events) and
                verbs[:2] == ["imap-login", "imap-examine"] and payload in verbs and
                "imap-select" not in verbs and "imap-mark-read" not in verbs and
                (field == "body" or "imap-body" not in verbs),
                "search crossed the approved mailbox, fields, or read-only policy")
        return rows[0]["reference"]

    def mark_read(self, session, account, reference):
        start = len(self.peers.events)
        result = self.rpc(session.access, "tools/call",
                          {"name": "set_read_state", "arguments": {"reference": reference, "read": True}})
        events = self.peers.checked_events(start)
        require(result.get("content") and not result.get("isError") and
                json.loads(result["content"][0]["text"]) == {"read": True}, "mark-read did not confirm the mutation")
        require(events == [("imap-login", account.address), ("imap-select", account.address),
                           ("imap-mark-read", account.address)] and self.peers.seen[account.address],
                "mark-read did not mutate only the authorized mailbox's message")

    def revoke(self, session):
        status, _, _ = request(self.issuer, "POST", "/revoke",
                               headers={"Authorization": basic(self.client_id, self.client_secret)},
                               form={"token": session.refresh, "token_type_hint": "refresh_token"})
        require(status == 200, f"session revocation returned HTTP {status}")
        self.expect_revoked(session)

    def expect_revoked(self, session):
        start = len(self.peers.events)
        connections = self.peers.imap_connections
        self.rpc(session.access, "tools/list", status=401)
        status, _, data = request(self.issuer, "POST", "/token",
                                  headers={"Authorization": basic(self.client_id, self.client_secret)},
                                  form={"grant_type": "refresh_token", "refresh_token": session.refresh})
        response = json.loads(data)
        require(status == 400 and response.get("error") == "invalid_grant" and
                "access_token" not in response and "refresh_token" not in response,
                "withdrawn session could still refresh")
        require(self.peers.checked_events(start) == [] and self.peers.imap_connections == connections,
                "withdrawn session contacted IMAP")


def owner(runtime, stage, *arguments, stdin=None):
    with rehearsal_operation(Operation.OWNER_COMMAND):
        result = runtime.command(stage, "owner", runtime.install.stage_owner_file, *arguments, stdin=stdin)
        return result_stdout(result, "owner " + arguments[0])


def install_runtime(work, stage, *, legacy=False, search=False, read_state=False,
                    private_mail=False, peer_type=MailboxPeers, configure_inbox=True):
    fixture = importlib.import_module("check_migration")
    tls = importlib.import_module("check_enrollment")
    runtime = Execution(fixture.Installation(work, False), True)
    install = runtime.install
    context = tls.tls_context(work / "tls", runtime.ca, "mailcow.example.test", create_authority=True)
    runtime.ca.chmod(0o400)
    runtime.ca.with_suffix(".key").unlink()
    access = install.prepare_enrollment(legacy=legacy)
    owner(runtime, stage, "initialize")
    if private_mail:
        fixture.write_settings(install.data / "config" / "account-mail-policy.json", MAIL_POLICY, mode=0o400)
    if configure_inbox:
        configure_ceiling(runtime, stage, access, search=search, read_state=read_state)
    enrollment = json.loads(install.config_file.read_bytes())["oauth"]
    require(enrollment["mailcowOrigin"] == MAILCOW, "fixture Mailcow origin differs")
    client_secret = (install.data / "reader" / "client-secret").read_text(encoding="ascii").strip()
    peers = peer_type(context)
    if has_rehearsal_case():
        runtime.diagnostic_peers = peers
    reader = ConsentReader(runtime.mcp_socket, runtime.oauth_socket, enrollment["clientId"], client_secret, peers)
    return runtime, reader


def configure_ceiling(runtime, stage, access, *, search, read_state):
    before = runtime.installed(stage, "inbox-access", "--status")
    choices = {**access, "expectedRevision": before["revision"], "listEnabled": True,
               "listFields": ["subject"], "plainTextBody": True}
    if search:
        choices.update(searchFields=["subject"], fullTextSearch=True)
    owner(runtime, stage, "inbox-access", "--stdin-json", stdin=json.dumps(choices).encode("ascii"))
    if read_state:
        preview = json.loads(owner(runtime, stage, "inbox-read-state", "preview", "enable"))
        token = preview.get("token")
        require(isinstance(token, str) and token, "operator read-state preview omitted its confirmation")
        owner(runtime, stage, "apply", stdin=token.encode("ascii"))


def verify_form(review, *, search, read_state):
    controls = review.controls
    require(controls.offers("listing", "on") and controls.offers("body", "on"),
            "review omitted independently available listing and body controls")
    for value in ("search", "full"):
        require(controls.offers("mail-INBOX", value) == search, "search choices differ from the operator ceiling")
    require(controls.offers("inboxReadState", "on") == read_state,
            "read-state choice differs from the operator ceiling")
    require(controls.defaults_off("mail-INBOX") and controls.defaults_off("inboxReadState"),
            "advanced mail controls are enabled before explicit consent")


def assert_search_denied(reader, session, *, field):
    reader.denied_call(session, "search_messages", {"field": field, "query": "copper lighthouse", "limit": 1})


def exercise_fresh(stage, work):
    runtime, reader = install_runtime(work, stage, search=True, read_state=True)
    peers = reader.peers
    with peers.serve(runtime.relay):
        with runtime.listening(stage):
            declined = reader.review(ALICE, first=True)
            verify_form(declined, search=True, read_state=True)
            reader.decline(declined)
            reader.refuse(declined, {**LISTING, **FULL_SEARCH, **BODY, "password": ALICE.password},
                          "reused denied review", stale=True)
            for choices, case in (
                ({**LISTING, **FULL_SEARCH}, "body search without body consent"),
                ({**BODY, **FIELD_SEARCH}, "field search without listing consent"),
                ({**BODY, **READ_STATE}, "read-state mutation without listing consent"),
                ({**LISTING, "mail-INBOX": "fictional"}, "unknown search choice"),
                ({**LISTING, "mailbox": BOB.address}, "forged mailbox"),
            ):
                reader.refuse(reader.review(ALICE, first=True), {**choices, "password": ALICE.password}, case)

            alice_fields = reader.connect_mailbox(ALICE, {**LISTING, **FIELD_SEARCH}, password=ALICE.password)
            bob_list = reader.connect_mailbox(BOB, LISTING, password=BOB.password)
            reader.check_tools(alice_fields.access, FIELDS)
            reader.check_tools(bob_list.access, LIST)
            check_card(reader, bob_list, private=(BOB.address, BOB.password, BOB.subject, BOB.body))
            alice_reference = reader.search(alice_fields, ALICE, "subject", "copper lighthouse")
            start = len(peers.events)
            unified = reader.call_json(alice_fields, "search", {"source": "mail", "query": "copper lighthouse"})
            rows = unified.get("mail", {}).get("messages")
            require(isinstance(rows, list) and len(rows) == 1 and rows[0].get("subject") == ALICE.subject,
                    "universal search did not project the verified mailbox's subject")
            events = peers.checked_events(start)
            require(events and all(address == ALICE.address and verb != "imap-body" for verb, address in events),
                    "universal field search crossed the account or body permission")
            reader.denied_call(bob_list, "search", {"source": "mail", "query": "paper telescope"})
            bob_reference = reader.list_message(bob_list.access, BOB)
            require(alice_reference != bob_reference, "distinct mailbox identities shared an opaque reference")
            reader.denied_body(alice_fields.access, alice_reference)
            reader.denied_body(bob_list.access, bob_reference)
            assert_search_denied(reader, alice_fields, field="body")
            assert_search_denied(reader, bob_list, field="subject")

            bob_body = reader.connect_mailbox(BOB, BODY)
            alice_full = reader.connect_mailbox(ALICE, {**LISTING, **BODY, **FULL_SEARCH})
            alice_mark = reader.connect_mailbox(ALICE, {**LISTING, **READ_STATE})
            reader.check_tools(bob_body.access, OPEN)
            reader.denied_call(bob_body, "list_messages", {"limit": 1})
            reader.check_tools(alice_full.access, FULL)
            reader.check_tools(alice_mark.access, MARK)
            assert_search_denied(reader, alice_mark, field="subject")
            reader.denied_body(alice_mark.access, alice_reference)
            alice_match = reader.search(alice_full, ALICE, "body", "sapphire beacon")
            reader.message_body(alice_full.access, alice_match, ALICE)
            reader.message_body(bob_body.access, bob_reference, BOB)
            reader.denied_body(alice_full.access, bob_reference)
            reader.denied_body(bob_body.access, alice_reference)
            for session, reference in ((bob_body, bob_reference), (alice_fields, alice_reference),
                                       (alice_full, alice_match), (alice_mark, bob_reference)):
                reader.denied_call(session, "set_read_state", {"reference": reference, "read": True})
            reader.mark_read(alice_mark, ALICE, alice_match)
            require(peers.seen == {HOLDER.address: False, ALICE.address: True, BOB.address: False},
                    "read-state opt-in mutated another account")

        with runtime.listening(stage):
            reader.check_tools(alice_fields.access, FIELDS)
            reader.check_tools(bob_list.access, LIST)
            alice_refresh = reader.refresh(alice_fields)
            reader.check_tools(alice_refresh.access, FIELDS)
            reader.denied_body(alice_refresh.access, alice_reference)
            assert_search_denied(reader, alice_refresh, field="body")
            alice_full_refresh = reader.refresh(alice_full)
            reader.check_tools(alice_full_refresh.access, FULL)
            reader.message_body(alice_full_refresh.access, alice_match, ALICE)
            reader.denied_body(alice_full_refresh.access, bob_reference)
            reader.revoke(alice_full_refresh)
            reader.check_tools(alice_refresh.access, FIELDS)
            reader.message_body(bob_body.access, bob_reference, BOB)
            reconnected = reader.connect_mailbox(ALICE, {**LISTING, **BODY})
            reader.check_tools(reconnected.access, LIST_AND_BODY)
            reader.message_body(reconnected.access, alice_reference, ALICE)
            assert_search_denied(reader, reconnected, field="subject")
            reader.denied_call(reconnected, "set_read_state", {"reference": alice_reference, "read": True})
            replacement_review = reader.review(ALICE, first=False)
            peers.use_alice_replacement()
            replacement = reader.connect_mailbox(ALICE, {**LISTING, **BODY, "replacePassword": "on"},
                                                 review=replacement_review, password=REPLACEMENT)
            reader.expect_revoked(alice_refresh)
            reader.expect_revoked(reconnected)
            reader.expect_revoked(alice_mark)
            reader.denied_body(replacement.access, alice_reference)
            current = reader.list_message(replacement.access, ALICE)
            reader.message_body(replacement.access, current, ALICE)
            reader.message_body(bob_body.access, bob_reference, BOB)
            reader.check_tools(reader.refresh(bob_list).access, LIST)
    print("PASS fresh installed mailbox search, read-state, session isolation and consent lifecycle", flush=True)


def exercise_ceiling(stage, work):
    runtime, reader = install_runtime(work, stage)
    with reader.peers.serve(runtime.relay), runtime.listening(stage):
        review = reader.review(BOB, first=True)
        verify_form(review, search=False, read_state=False)
        for choices, case in (
            ({**LISTING, **FIELD_SEARCH}, "field search above ceiling"),
            ({**LISTING, **BODY, **FULL_SEARCH}, "body search above ceiling"),
            ({**LISTING, **READ_STATE}, "read-state mutation above ceiling"),
        ):
            reader.refuse(reader.review(BOB, first=True), {**choices, "password": BOB.password}, case)
        bob = reader.connect_mailbox(BOB, {**LISTING, **BODY}, password=BOB.password)
        reader.check_tools(bob.access, LIST_AND_BODY)
        reference = reader.list_message(bob.access, BOB)
        reader.message_body(bob.access, reference, BOB)
        assert_search_denied(reader, bob, field="subject")
        reader.denied_call(bob, "set_read_state", {"reference": reference, "read": True})
    print("PASS unsupported permission choices fail before provider access", flush=True)


def require_server_version(reader, session, version):
    result = reader.rpc(session.access, "initialize", {
        "protocolVersion": "2025-11-25", "capabilities": {},
        "clientInfo": {"name": "fictional-mailbox-consent", "version": "1"},
    })
    server = result.get("serverInfo")
    require(isinstance(server, dict) and server.get("version") == version,
            f"MCP initialize did not report server version {version}")


def draft_history(runtime):
    return runtime.install.data / "sessions" / "account-outboxes"


def draft_destinations(runtime):
    return set(draft_history(runtime).glob("*/*/folder.json"))


def draft_destination_bytes(path):
    mode = path.lstat().st_mode
    require(stat.S_ISREG(mode) and stat.S_IMODE(mode) == 0o600, "draft destination is not a private regular file")
    stored = path.read_bytes()
    require(stored, "draft destination is empty")
    return stored


def require_private_draft_destinations(runtime, peers, accounts):
    # Operator configuration outside this tree intentionally contains the allowed folder path.
    markers = marker_bytes([DRAFT_PATH, *(peers.folder_identity(account, DRAFT_PATH)[1] for account in accounts)])
    require(scan_tree(draft_history(runtime), markers, "draft history", "stored destination inspection",
                      running=False) >= len(accounts), "draft history lacked the approved destinations")
    readable_epoch = rb'"uid_validity"\s*:\s*"?' + str(DRAFTS_EPOCH).encode("ascii") + rb'"?\s*[,}]'
    require(all(not re.search(readable_epoch, draft_destination_bytes(path)) for path in draft_destinations(runtime)),
            "draft destination stored its provider UID validity in plaintext")


def file_identity(path):
    metadata = path.lstat()
    require(stat.S_ISREG(metadata.st_mode), "draft history or session file is not a regular file")
    return metadata.st_dev, metadata.st_ino


def require_draft_history_refusal(runtime, stage, reader, session, draft_reference, private_reference, path, changed):
    original = draft_destination_bytes(path)
    require(changed != original, "draft history refusal case did not change the fixture record")
    identity = file_identity(path)
    path.write_bytes(changed)
    with runtime.listening(stage):
        reader.list_message(session.access, ALICE)
        reader.unavailable_draft(session, draft_reference)
        reader.private_history_unavailable(session, private_reference)
    require(draft_destination_bytes(path) == changed and file_identity(path) == identity,
            "refusing an invalid destination replaced its evidence")
    path.write_bytes(original)


@contextmanager
def missing_draft_history(runtime):
    history = draft_history(runtime)
    require(stat.S_ISDIR(history.lstat().st_mode) and any(history.iterdir()),
            "approved draft did not create an authenticated draft-history tree")
    saved = runtime.work / "saved-account-outboxes"
    recreated = runtime.work / "recreated-account-outboxes"
    history.rename(saved)
    try:
        yield
    finally:
        if os.path.lexists(history):
            history.rename(recreated)
        saved.rename(history)


def exercise_folders(stage, work):
    runtime, reader = install_runtime(work, stage, private_mail=True, peer_type=FolderPeers)
    peers = reader.peers
    project_list = {"folder": FOLDER_KEY, "limit": 1}
    draft_save = {"requestId": "fictional-allow-access-draft", "draft": DRAFT}
    extras = {"account-folder-0": "read", "account-drafts": "0-both"}
    with peers.serve(runtime.relay):
        with runtime.listening(stage):
            without_review = reader.review(ALICE, first=True)
            reader.refuse(without_review, {**LISTING, **extras, "password": ALICE.password},
                          "unprepared private-folder and draft consent")
            peers.alias_projects_to_drafts = True
            alias_start = len(peers.events)
            _, aliased_review = reader.prepare(ALICE, password=ALICE.password)
            alias_events = peers.checked_events(alias_start)
            require(("imap-projects-examine", ALICE.address) in alias_events and
                    ("imap-drafts-select", ALICE.address) in alias_events,
                    "provider did not supply both sides of the alias check")
            require(not aliased_review.controls.offers("account-folder-0", "read"),
                    "a private folder aliased to the drafts mailbox was offered for reading")
            reader.decline(aliased_review)
            peers.alias_projects_to_drafts = False
            _, alice_over = reader.prepare(ALICE, password=ALICE.password)
            require(alice_over.controls.offers("account-folder-0", "read") and
                    not alice_over.controls.offers("account-folder-0", "full") and
                    alice_over.controls.offers("account-drafts", "0-both"),
                    "prepared review did not reflect the eligible private-folder and draft ceiling")
            require(alice_over.controls.defaults_off("account-folder-0") and
                    alice_over.controls.defaults_off("account-drafts"),
                    "prepared review enabled private folders or drafts before explicit consent")
            reader.refuse(alice_over, {**LISTING, "account-folder-0": "full"},
                          "private body search above the operator ceiling")
            stale_alice, prepared_alice = reader.prepare(ALICE, password=ALICE.password)
            reader.refuse(stale_alice, {**LISTING, **extras}, "pre-discovery review replay", stale=True)
            alice = reader.finish_prepared(ALICE, prepared_alice, {**LISTING, **extras})
            reader.check_tools(alice.access, LIST_AND_BODY | {"get_draft", "save_draft"})
            require_server_version(reader, alice, CURRENT_VERSION)

            _, prepared_bob = reader.prepare(BOB, password=BOB.password)
            require(prepared_bob.controls.offers("account-folder-0", "read") and
                    prepared_bob.controls.offers("account-drafts", "0-both"),
                    "second mailbox was not offered its independently eligible choices")
            bob_list = reader.finish_prepared(BOB, prepared_bob, LISTING)
            reader.check_tools(bob_list.access, LIST)
            reader.denied_call(bob_list, "list_messages", project_list)
            reader.denied_call(bob_list, "save_draft", draft_save, unavailable_status=True)

            alice_reference = reader.private_reference(alice, ALICE_PROJECT)
            reader.private_body(alice, ALICE_PROJECT, alice_reference)
            start = len(peers.events)
            saved = reader.call_json(alice, "save_draft", draft_save)
            draft_reference, revision = saved.get("reference"), saved.get("revision")
            require(saved.get("status") == "saved" and isinstance(draft_reference, str) and draft_reference and
                    isinstance(revision, str) and revision, "draft save omitted the native write receipt")
            events = peers.checked_events(start)
            require(events.count(("imap-append-draft", ALICE.address)) == 1 and
                    all(address == ALICE.address for _, address in events) and set(peers.drafts) == {ALICE.address},
                    "draft save did not append exactly one message in the intended mailbox")
            reader.unavailable_draft(bob_list, draft_reference)
            alice_destinations = draft_destinations(runtime)
            require(len(alice_destinations) == 1, "first approval did not create one draft destination")
            alice_destination, = alice_destinations

            _, bob_folder_review = reader.prepare(BOB)
            bob = reader.finish_prepared(BOB, bob_folder_review,
                                         {**LISTING, "account-folder-0": "read", "account-drafts": "0-read"})
            reader.check_tools(bob.access, LIST_AND_BODY | {"get_draft"})
            bob_reference = reader.private_reference(bob, BOB_PROJECT)
            require(bob_reference != alice_reference, "personal folders shared one opaque reference")
            reader.private_body(bob, BOB_PROJECT, bob_reference)
            reader.denied_body(bob.access, alice_reference)
            reader.denied_body(alice.access, bob_reference)
            reader.denied_call(bob, "save_draft", draft_save, unavailable_status=True)
            reader.unavailable_draft(bob, draft_reference)

        destinations = draft_destinations(runtime)
        require(len(destinations) == 2 and alice_destination in destinations,
                "two approved mailboxes did not retain distinct draft destinations")
        bob_destination, = destinations - alice_destinations
        require(alice_destination.parent.parent != bob_destination.parent.parent,
                "two approved mailboxes shared an account history directory")
        alice_record = draft_destination_bytes(alice_destination)
        bob_record = draft_destination_bytes(bob_destination)
        require_private_draft_destinations(runtime, peers, (ALICE, BOB))

        with runtime.listening(stage):
            alice_again = reader.refresh(alice)
            reader.check_tools(alice_again.access, LIST_AND_BODY | {"get_draft", "save_draft"})
            reader.private_body(alice_again, ALICE_PROJECT, alice_reference)
            start = len(peers.events)
            reopened = reader.call_json(alice_again, "get_draft", {"reference": draft_reference})
            require(reopened.get("status") == "found" and reopened.get("draft") == DRAFT and
                    reopened.get("revision") == revision, "draft did not reopen with its original receipt and data")
            events = peers.checked_events(start)
            require(("imap-draft-text", ALICE.address) in events and
                    all(address == ALICE.address and verb != "imap-append-draft" for verb, address in events),
                    "draft reopening touched another mailbox or performed another write")
            reader.check_tools(reader.refresh(bob_list).access, LIST)

        midpoint = len(alice_record) // 2
        altered = alice_record[:midpoint] + bytes([alice_record[midpoint] ^ 1]) + alice_record[midpoint + 1:]
        for changed in (altered, bob_record):
            require_draft_history_refusal(runtime, stage, reader, alice_again, draft_reference, alice_reference,
                                          alice_destination, changed)

        # Only the authenticated local draft history is absent. The saved session, provider and
        # operator policy remain available and the same bearer must still list Alice's INBOX.
        with missing_draft_history(runtime), runtime.listening(stage):
            reader.list_message(alice_again.access, ALICE)
            reader.private_history_unavailable(alice_again, alice_reference)

        with runtime.listening(stage):
            reader.private_reference(alice_again, ALICE_PROJECT)
            reader.private_body(alice_again, ALICE_PROJECT, alice_reference)
            restored = reader.call_json(alice_again, "get_draft", {"reference": draft_reference})
            require(restored == reopened, "restored draft history did not recover the original draft receipt")
    print("PASS private draft destinations survive restart and refuse altered, foreign, and missing history", flush=True)


def exercise_draft_denial(stage, work):
    runtime, reader = install_runtime(work, stage, private_mail=True, peer_type=DraftDenialPeers)
    snapshot = importlib.import_module("check_migration").snapshot
    history = runtime.install.data / "sessions" / "account-outboxes"
    retained_choices = {**LISTING, "account-folder-0": "read"}
    attempt_choices = {**retained_choices, "account-drafts": "0-both"}
    replacement = BOB._replace(password="fictional-unapproved-bob-app-password")
    peers = reader.peers
    with peers.serve(runtime.relay):
        with runtime.listening(stage):
            _, prepared_bob = reader.prepare(BOB, password=BOB.password)
            retained_bob = reader.finish_prepared(BOB, prepared_bob, retained_choices)
            reader.check_tools(retained_bob.access, LIST_AND_BODY)
            reference = reader.private_reference(retained_bob, BOB_PROJECT)
            reader.private_body(retained_bob, BOB_PROJECT, reference)
        before = snapshot(history) if history.exists() else None

        with runtime.listening(stage):
            peers.accounts[BOB.address] = replacement
            _, pending_review = reader.prepare(BOB, password=replacement.password, replace_password=True)
            reader.refuse(pending_review, {
                **attempt_choices, "password": replacement.password, "replacePassword": "on",
            }, "second password replacement on a prepared review")
            _, pending_review = reader.prepare(BOB, password=replacement.password, replace_password=True)
            require(pending_review.controls.offers("account-drafts", "0-both"),
                    "prepared replacement review did not offer the eligible draft approval")
            peers.pause_confirmation = True
            with ThreadPoolExecutor(max_workers=1) as worker:
                pending = worker.submit(reader.submit, pending_review, attempt_choices)
                try:
                    require(peers.confirmation_pending.wait(4),
                            "draft Allow did not reach the final read-only provider check")
                    reader.decline(pending_review)
                    require(not pending.done(), "Allow finished before Deny consumed the review")
                finally:
                    peers.resume_confirmation.set()
                status, headers, _ = pending.result(timeout=8)

            if status == 302:
                query = redirect(status, headers, REDIRECT)
                require("code" not in parse_qs(query) and form_query(query, "state") == pending_review.client_state and
                        form_query(query, "error") == "access_denied",
                        "withdrawn draft approval redirected with something other than an OAuth denial")
            else:
                require(400 <= status < 500 and headers.get("Location") is None,
                        "withdrawn draft approval was not refused")
            reader.refuse(pending_review, attempt_choices, "reused withdrawn draft review", stale=True)
            require(peers.drafts == {}, "a refused draft approval wrote a provider draft")

        after = snapshot(history) if history.exists() else None
        require(after == before, "a refused draft approval initialized or changed live draft history")
        peers.accounts[BOB.address] = BOB
        with runtime.listening(stage):
            reader.check_tools(retained_bob.access, LIST_AND_BODY)
            reader.private_body(retained_bob, BOB_PROJECT, reference)
            refreshed = reader.refresh(retained_bob)
            reader.check_tools(refreshed.access, LIST_AND_BODY)
            reader.private_reference(refreshed, BOB_PROJECT)
            reader.private_body(refreshed, BOB_PROJECT, reference)
            reader.denied_call(refreshed, "save_draft",
                               {"requestId": "fictional-withdrawn-draft", "draft": DRAFT}, unavailable_status=True)
    print("PASS Deny during draft consent preserved the old credential and private-folder rights", flush=True)


def require_overlapping_draft_reads(reader, session, lookup, expected):
    peers = reader.peers
    start = len(peers.events)
    peers.hold_next_draft_read = True
    with ThreadPoolExecutor(max_workers=1) as worker:
        first = worker.submit(reader.call_envelope, session, "get_draft", lookup)

        def release_first_after_send(_socket):
            require(not first.done() and not peers.resume_draft_read.is_set(),
                    "first draft read ended before the second request was sent")
            peers.resume_draft_read.set()

        try:
            require(peers.draft_read_pending.wait(4), "first authorized draft lookup did not reach its mailbox")
            second = reader.call_envelope(session, "get_draft", lookup, on_sent=release_first_after_send)
        finally:
            peers.resume_draft_read.set()
        replies = (first.result(timeout=9), second)

    for reply in replies:
        result = reply.get("result")
        require("error" not in reply and isinstance(result, dict) and result.get("isError") is not True and
                reader.tool_json(result) == expected,
                "overlapping draft read did not preserve the previous draft and revision")
    events = peers.checked_events(start)
    require(all(address == ALICE.address and verb != "imap-append-draft" for verb, address in events),
            "overlapping draft reads appended a draft or used a different mailbox")


def exercise_draft_history_upgrade(previous, candidate, work):
    runtime, reader = install_runtime(work, previous, private_mail=True, peer_type=DraftHistoryUpgradePeers)
    peers = reader.peers
    save = {"requestId": "fictional-retained-upgrade-draft", "draft": DRAFT}
    with peers.serve(runtime.relay):
        with runtime.listening(previous):
            _, prepared = reader.prepare(ALICE, password=ALICE.password)
            alice = reader.finish_prepared(ALICE, prepared, {
                **LISTING, "account-folder-0": "read", "account-drafts": "0-both",
            })
            require_server_version(reader, alice, PREVIOUS_DRAFT_HISTORY_VERSION)
            bob = reader.connect_mailbox(BOB, LISTING, password=BOB.password)
            private_reference = reader.private_reference(alice, ALICE_PROJECT)
            saved = reader.call_json(alice, "save_draft", save)
            draft_reference, revision = saved.get("reference"), saved.get("revision")
            require(saved.get("status") == "saved" and isinstance(draft_reference, str) and draft_reference and
                    isinstance(revision, str) and revision, "previous reader omitted the draft write receipt")
            lookup = {"reference": draft_reference}
            expected = reader.call_json(alice, "get_draft", lookup)
            require(expected.get("status") == "found" and expected.get("draft") == DRAFT and
                    expected.get("revision") == revision,
                    "previous reader could not reopen its saved draft")

        destinations = draft_destinations(runtime)
        require(len(destinations) == 1, "v0.2.0 did not create one destination for the approved mailbox")
        destination, = destinations
        legacy = draft_destination_bytes(destination)
        epoch, provider_id = peers.folder_identity(ALICE, DRAFT_PATH)
        require(json.loads(legacy) == {"path": DRAFT_PATH, "uid_validity": epoch, "provider_id": provider_id},
                "v0.2.0 destination did not carry the expected legacy metadata")
        ledgers = (destination.with_name("outbox-ledger.sqlite"), runtime.install.data / "sessions" / "sign-in.sqlite")
        ledger_identities = tuple(file_identity(ledger) for ledger in ledgers)

        with runtime.listening(candidate):
            reader.list_message(bob.access, BOB)
            reader.unavailable_draft(bob, draft_reference)
            require(draft_destination_bytes(destination) == legacy,
                    "v0.2.0 destination changed before its authorized use")
            require_overlapping_draft_reads(reader, alice, lookup, expected)
            require_server_version(reader, alice, MIGRATED_DRAFT_HISTORY_VERSION)
            reader.private_body(alice, ALICE_PROJECT, private_reference)

        require(draft_destinations(runtime) == destinations and draft_destination_bytes(destination) != legacy,
                "authorized use did not replace the legacy destination at its existing path")
        require_private_draft_destinations(runtime, peers, (ALICE,))
        require(tuple(file_identity(ledger) for ledger in ledgers) == ledger_identities,
                "migration replaced an existing ledger")

        with runtime.listening(candidate):
            renewed = reader.refresh(alice)
            reader.list_message(bob.access, BOB)
            reader.unavailable_draft(bob, draft_reference)
            require(reader.call_json(renewed, "get_draft", lookup) == expected,
                    "restarted v0.2.1 did not retain the migrated draft")
            peers.alias_projects_to_drafts = True
            reader.private_history_unavailable(renewed, private_reference)
            peers.alias_projects_to_drafts = False
            reader.private_body(renewed, ALICE_PROJECT, private_reference)

        require(tuple(file_identity(ledger) for ledger in ledgers) == ledger_identities,
                "restart replaced an existing ledger")
        require(draft_destinations(runtime) == destinations, "restart changed the migrated destination path")
        require_private_draft_destinations(runtime, peers, (ALICE,))
        require(peers.checked_events(0).count(("imap-append-draft", ALICE.address)) == 1,
                "migration or restart appended another draft")
    print("PASS v0.2.0 draft migration preserved the original draft through overlapping reads and restart", flush=True)


def installed_approval_sizes(runtime):
    ledger = runtime.install.data / "sessions" / "sign-in.sqlite"
    require(ledger.is_file(), "stopped installation does not have its sign-in ledger")
    with closing(sqlite3.connect(ledger.as_uri() + "?mode=ro", uri=True, timeout=2)) as database:
        version, = database.execute("PRAGMA user_version").fetchone()
        count, largest = database.execute(
            "SELECT count(*), coalesce(max(length(approval)), 0) FROM account_session"
        ).fetchone()
    return version, count, largest


def retained_upgrade_access(reader, holder, holder_reference, bob, bob_reference, *, client_card=True):
    reader.check_tools(holder.access, LIST_AND_BODY, client_card=client_card)
    reader.message_body(holder.access, holder_reference, HOLDER)
    reader.check_tools(bob.access, LIST, client_card=client_card)
    reader.list_message(bob.access, BOB)
    reader.denied_body(bob.access, bob_reference)
    reader.denied_body(holder.access, bob_reference)


def fixture_directory_identities(data, entries):
    identities = {}
    for relative, (_, _, _, contents) in entries.items():
        if contents is None:
            metadata = (data / relative).lstat()
            identities[relative] = (metadata.st_dev, metadata.st_ino)
    return identities


def restore_stopped_fixture(data, backup, snapshot, original):
    require(snapshot(backup) == original, "stopped predecessor backup changed before restore")
    current = snapshot(data)
    # Drop candidate-only state from leaves first while keeping the original directories in place.
    additions = sorted(current.keys() - original.keys(), key=lambda path: len(path.parts), reverse=True)
    for relative in additions:
        path = data / relative
        if current[relative][3] is None:
            path.rmdir()
        else:
            path.unlink()
    for relative, entry in original.items():
        if current.get(relative) == entry:
            continue
        path = data / relative
        mode, _, _, contents = entry
        if contents is not None:
            if path.exists():
                path.chmod(0o600)
            shutil.copyfile(backup / relative, path)
        path.chmod(mode)
    require(snapshot(data) == original, "restored fixture differs from the stopped predecessor backup")


def rc3_requires_tool_review():
    # The pinned rc.3 release predates the append-only tool additions catalog.
    catalog = SOURCE.parent.parent / "rust" / "mcp" / "src" / "session_ledger" / "tool_additions.txt"
    lines = (line.strip() for line in catalog.read_text(encoding="utf-8").splitlines())
    return any(line and not line.startswith("#") for line in lines)


def require_old_catalog_refusal(reader, session):
    start = len(reader.peers.events)
    connections = reader.peers.imap_connections
    reader.rpc(session.access, "tools/call", {"name": "list_messages", "arguments": {"limit": 1}}, status=401)
    reader.expect_revoked(session)
    require(reader.peers.checked_events(start) == [] and reader.peers.imap_connections == connections,
            "predecessor tool approval reached the mailbox before review")


def review_existing_inbox(reader, account, previous, *, body):
    review = reader.review(account, first=False)
    choices = {**LISTING, **(BODY if body else {})}
    if account == HOLDER:
        choices["inboxChoices"] = review.controls.hidden("inboxChoices")
        require(choices["inboxChoices"] == "explicit", "original mailbox could not review its inbox choices")
    renewed = reader.finish(review, choices)
    require(renewed.access != previous.access and renewed.refresh != previous.refresh,
            "catalog review did not issue an independent approval")
    return renewed


def review_rc3_inboxes(reader, holder, holder_reference, bob, bob_reference):
    reviewed_holder = review_existing_inbox(reader, HOLDER, holder, body=True)
    reader.check_tools(reviewed_holder.access, LIST_AND_BODY)
    reader.message_body(reviewed_holder.access, holder_reference, HOLDER)
    require_old_catalog_refusal(reader, bob)
    reviewed_bob = review_existing_inbox(reader, BOB, bob, body=False)
    retained_upgrade_access(reader, reviewed_holder, holder_reference, reviewed_bob, bob_reference)
    reader.denied_body(reviewed_bob.access, holder_reference)
    require_old_catalog_refusal(reader, holder)
    require_old_catalog_refusal(reader, bob)
    return reviewed_holder, reviewed_bob


def exercise_upgrade(previous, candidate, work):
    runtime, reader = install_runtime(work, previous, legacy=True, peer_type=FolderPeers)
    fixture = importlib.import_module("check_migration")
    data = runtime.install.data
    enabled = {"status": "multi-mailbox-enabled"}
    requires_review = rc3_requires_tool_review()
    with reader.peers.serve(runtime.relay):
        with runtime.listening(previous):
            holder = reader.connect(HOLDER)
            holder_reference = reader.list_message(holder.access, HOLDER)
        require(runtime.installed(previous, "enable-multi-mailbox") == enabled,
                "predecessor did not activate the existing installation")
        with runtime.listening(previous):
            old_bob = reader.connect_mailbox(BOB, LISTING, password=BOB.password)
            reader.check_tools(old_bob.access, LIST, client_card=False)
            bob_reference = reader.list_message(old_bob.access, BOB)
            reader.denied_body(old_bob.access, bob_reference)
            retained_upgrade_access(reader, holder, holder_reference, old_bob, bob_reference, client_card=False)
            reader.denied_body(old_bob.access, holder_reference)
        version, count, largest = installed_approval_sizes(runtime)
        require(version == 5 and count > 0 and 0 < largest <= 128,
                "predecessor did not store a schema 5 account approval within the historical limit")

        inbox_before = runtime.installed(previous, "inbox-access", "--status")
        original = fixture.snapshot(data)
        original_directories = fixture_directory_identities(data, original)
        backup = work / "offline-rc3-data"
        shutil.copytree(data, backup)
        require(fixture.snapshot(backup) == original, "stopped predecessor backup differs from installed data")

        with runtime.listening(candidate):
            if requires_review:
                require_old_catalog_refusal(reader, holder)
                require_old_catalog_refusal(reader, old_bob)
            else:
                retained_upgrade_access(reader, holder, holder_reference, old_bob, bob_reference, client_card=False)
                reader.denied_body(old_bob.access, holder_reference)
        print("PASS candidate opened the activated rc.3 fixture and enforced its tool catalog", flush=True)

        require(runtime.installed(candidate, "enable-multi-mailbox") == enabled,
                "candidate could not reopen the already-activated installation")
        reactivated = fixture.snapshot(data / "sessions")
        require(runtime.installed(candidate, "enable-multi-mailbox") == enabled and
                fixture.snapshot(data / "sessions") == reactivated,
                "repeated activation changed the already-activated installation")
        with runtime.listening(candidate):
            active_holder, active_bob = holder, old_bob
            if requires_review:
                active_holder, active_bob = review_rc3_inboxes(reader, holder, holder_reference, old_bob, bob_reference)
            retained_upgrade_access(reader, active_holder, holder_reference, active_bob, bob_reference)
            reconnected = reader.connect_mailbox(BOB, {**LISTING, **BODY})
            reader.check_tools(reconnected.access, LIST_AND_BODY)
            reader.message_body(reconnected.access, bob_reference, BOB)
            reader.denied_body(reconnected.access, holder_reference)
            reader.check_tools(active_bob.access, LIST)
            reader.denied_body(active_bob.access, bob_reference)

        # Widen the available folder and draft choices without changing the INBOX ceiling.
        policy = {**MAIL_POLICY, "folders": [{**MAIL_POLICY["folders"][0], "fullTextSearch": True}]}
        fixture.write_settings(runtime.install.data / "config" / "account-mail-policy.json", policy, mode=0o400)
        with runtime.listening(candidate):
            _, prepared_bob = reader.prepare(BOB)
            require(prepared_bob.controls.offers("account-folder-0", "full") and
                    prepared_bob.controls.offers("account-drafts", "0-both"),
                    "upgraded mailbox was not offered the approved folder and draft choices")
            expanded_bob = reader.finish_prepared(
                BOB, prepared_bob, {**LISTING, "account-folder-0": "full", "account-drafts": "0-both"},
            )
            reader.check_tools(expanded_bob.access, FULL | {"get_draft", "save_draft"})
            project_reference = reader.private_reference(expanded_bob, BOB_PROJECT)
            reader.private_body(expanded_bob, BOB_PROJECT, project_reference)
            saved = reader.call_json(expanded_bob, "save_draft",
                                     {"requestId": "fictional-upgrade-draft", "draft": DRAFT})
            require(saved.get("status") == "saved" and isinstance(saved.get("reference"), str) and
                    saved["reference"] and isinstance(saved.get("revision"), str) and saved["revision"],
                    "upgraded mailbox did not get a usable draft receipt")
            retained_upgrade_access(reader, active_holder, holder_reference, active_bob, bob_reference)
            reader.denied_call(active_bob, "list_messages", {"folder": FOLDER_KEY, "limit": 1})
            reader.denied_body(active_holder.access, project_reference)

        version, count, largest = installed_approval_sizes(runtime)
        require(version == 7 and count > 0 and largest > 128,
                "expanded account approval did not cross the historical limit on schema 7")
        with runtime.listening(candidate):
            retained_upgrade_access(reader, active_holder, holder_reference, active_bob, bob_reference)
            holder_successor = reader.refresh(active_holder)
            bob_successor = reader.refresh(active_bob)
            retained_upgrade_access(reader, holder_successor, holder_reference, bob_successor, bob_reference)
            reader.denied_call(bob_successor, "list_messages", {"folder": FOLDER_KEY, "limit": 1})
            expanded_successor = reader.refresh(expanded_bob)
            reader.check_tools(expanded_successor.access, FULL | {"get_draft", "save_draft"})
            reader.private_body(expanded_successor, BOB_PROJECT, project_reference)
            reader.denied_body(expanded_successor.access, holder_reference)
            reopened = reader.call_json(expanded_successor, "get_draft", {"reference": saved["reference"]})
            require(reopened.get("status") == "found" and reopened.get("draft") == DRAFT and
                    reopened.get("revision") == saved["revision"],
                    "refreshed expanded session did not reopen its isolated draft")
        print("PASS current holder and account approvals stayed separate through schema 7 expansion and renewal", flush=True)

        configure_ceiling(runtime, candidate, {}, search=True, read_state=True)
        with runtime.listening(candidate):
            alice_review = reader.review(ALICE, first=True)
            verify_form(alice_review, search=True, read_state=True)
            alice = reader.connect_mailbox(ALICE, {**LISTING, **FIELD_SEARCH},
                                           review=alice_review, password=ALICE.password)
            reader.check_tools(alice.access, FIELDS)
            reader.search(alice, ALICE, "subject", "copper lighthouse")
            upgraded_bob = reader.connect_mailbox(BOB, {**LISTING, **BODY, **FULL_SEARCH})
            reader.check_tools(upgraded_bob.access, FULL)
            bob_match = reader.search(upgraded_bob, BOB, "body", "paper telescope")
            reader.message_body(upgraded_bob.access, bob_match, BOB)
            reader.denied_body(upgraded_bob.access, holder_reference)
            assert_search_denied(reader, alice, field="body")

            replacement_review = reader.review(HOLDER, first=False)
            inbox_choices = replacement_review.controls.hidden("inboxChoices")
            require(inbox_choices == "explicit", "original mailbox did not offer explicit inbox choices")
            reader.peers.accounts[HOLDER.address] = HOLDER._replace(password=HOLDER_REPLACEMENT)
            changed_holder = reader.finish(replacement_review, {
                **LISTING, **BODY, "inboxChoices": inbox_choices,
                "password": HOLDER_REPLACEMENT, "replacePassword": "on",
            })
            reader.check_tools(changed_holder.access, LIST_AND_BODY)
            changed_reference = reader.list_message(changed_holder.access, HOLDER)
            reader.message_body(changed_holder.access, changed_reference, HOLDER)
            reader.expect_revoked(holder_successor)
            reader.denied_body(changed_holder.access, holder_reference)
            reader.message_body(upgraded_bob.access, bob_match, BOB)

        installed = fixture.snapshot(data)
        require(all(contents is None or HOLDER_REPLACEMENT.encode("ascii") not in contents
                    for _, _, _, contents in installed.values()),
                "stopped installation stored the replacement app password in plaintext")
        require(fixture_directory_identities(data, original) == original_directories,
                "candidate replaced an original fixture directory")
        restore_stopped_fixture(data, backup, fixture.snapshot, original)
        require(fixture_directory_identities(data, original) == original_directories,
                "offline rollback replaced an original fixture directory")
        require(runtime.installed(previous, "inbox-access", "--status") == inbox_before,
                "rollback did not restore the predecessor inbox grant and revision")
        # The stopped local backup does not reverse a password change at Mailcow.
        reader.peers.accounts[HOLDER.address] = HOLDER
        with runtime.listening(previous):
            retained_upgrade_access(reader, holder, holder_reference, old_bob, bob_reference, client_card=False)
            reader.denied_body(old_bob.access, holder_reference)
            candidate_only = (reconnected, holder_successor, bob_successor, expanded_bob, expanded_successor,
                              alice, upgraded_bob, changed_holder)
            if requires_review:
                candidate_only += (active_holder, active_bob)
            for session in candidate_only:
                reader.expect_revoked(session)
            restored_holder = reader.refresh(holder)
            restored_bob = reader.refresh(old_bob)
            retained_upgrade_access(reader, restored_holder, holder_reference, restored_bob, bob_reference, client_card=False)
            reader.denied_body(restored_bob.access, holder_reference)
            reader.denied_body(restored_holder.access, changed_reference)
    print("PASS offline native rc.3 fixture rollback restored both original sessions and denied candidate credentials",
          flush=True)
    print("PASS upgraded installed mailbox supports independent review and isolated choices", flush=True)


def exercise_calendar_upgrade(previous, candidate, work):
    from account_calendar import AVAILABILITY, PROFILE, configure, grant, prepare_read_only, read_empty_calendar
    from account_calendar_peers import CalendarPeers

    runtime, reader = install_runtime(work, previous, legacy=True, peer_type=CalendarPeers)
    enabled = {"status": "multi-mailbox-enabled"}
    requires_review = rc3_requires_tool_review()
    with reader.peers.serve(runtime.relay):
        with runtime.listening(previous):
            holder = reader.connect(HOLDER)
            holder_reference = reader.list_message(holder.access, HOLDER)
        require(runtime.installed(previous, "enable-multi-mailbox") == enabled,
                "predecessor refused account activation for the calendar upgrade")
        with runtime.listening(previous):
            old_bob = reader.connect_mailbox(BOB, LISTING, password=BOB.password)
            bob_reference = reader.list_message(old_bob.access, BOB)
        version, _, _ = installed_approval_sizes(runtime)
        require(version == 5, "calendar upgrade did not start with the released schema")

        require(runtime.installed(candidate, "enable-multi-mailbox") == enabled,
                "candidate could not reopen the already-activated calendar upgrade installation")
        configure(runtime, PROFILE)
        available = {"status": "known", "busy": []}
        with runtime.listening(candidate):
            active_holder, active_bob = holder, old_bob
            if requires_review:
                require_old_catalog_refusal(reader, holder)
                require_old_catalog_refusal(reader, old_bob)
                active_holder, active_bob = review_rc3_inboxes(reader, holder, holder_reference, old_bob, bob_reference)
            _, prepared_bob, calendar_choice = prepare_read_only(reader, BOB)
            bob_calendar = grant(reader, BOB, prepared_bob, calendar_choice, {"calendarAvailability": "on"})
            read_empty_calendar(reader, bob_calendar, BOB, AVAILABILITY, available)
            retained_upgrade_access(reader, active_holder, holder_reference, active_bob, bob_reference)
        version, _, _ = installed_approval_sizes(runtime)
        require(version == 7, "upgraded calendar consent did not retain the current schema")

        with runtime.listening(candidate):
            retained_upgrade_access(reader, active_holder, holder_reference, active_bob, bob_reference)
            retained_upgrade_access(reader, reader.refresh(active_holder), holder_reference,
                                    reader.refresh(active_bob), bob_reference)
            read_empty_calendar(reader, reader.refresh(bob_calendar), BOB, AVAILABILITY, available)
    print("PASS migrated calendar consent preserved the separate inbox and calendar permissions", flush=True)


def binary_path(value):
    path = Path(value)
    require(path.is_absolute() and path.is_file() and os.access(path, os.X_OK),
            "pass an absolute executable native stage path")
    return str(path.resolve(strict=True))


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True, help="absolute candidate native ponsonby-stage")
    parser.add_argument("--previous", help="absolute previous native ponsonby-stage for the chosen upgrade case")
    parser.add_argument("--case", action="append",
                        choices=("fresh", "limits", "folders", "draft-denial", "upgrade", "upgrade-calendar",
                                 "draft-create", "draft-history-upgrade", "mailbox-owners", "owner-inbox-recovery",
                                 "owner-calendars-upgrade"),
                        help="run only the named case; repeat to select several")
    parser.add_argument("--scratch-root", type=Path, default=Path("/tmp"), help="short path for private Unix sockets")
    options = parser.parse_args()
    os.umask(0o077)
    require(os.getuid() != 0, "run as a non-root user")
    stage = binary_path(options.candidate)
    previous = binary_path(options.previous) if options.previous else None
    require(stage != previous, "upgrade requires two distinct executable files")
    upgrade_cases = {"upgrade", "upgrade-calendar", "draft-history-upgrade", "owner-calendars-upgrade"}
    require(previous is not None or not upgrade_cases.intersection(options.case or ()),
            "upgrade cases require --previous")
    sys.path.insert(0, str(SOURCE.parent))
    with TemporaryDirectory(prefix="pon-consent-", dir=options.scratch_root) as temporary:
        root = Path(temporary)
        cases = (("fresh", exercise_fresh, (stage,)), ("limits", exercise_ceiling, (stage,)),
                 ("folders", exercise_folders, (stage,)), ("draft-denial", exercise_draft_denial, (stage,)),
                 ("draft-create", partial(exercise_draft_creation, install_runtime=install_runtime), (stage,)),
                 ("mailbox-owners", partial(exercise_mailbox_owners, install_runtime=install_runtime), (stage,)))
        if not options.case or "owner-inbox-recovery" in options.case:
            from owner_inbox_recovery import exercise_owner_inbox_recovery

            scenario = partial(exercise_owner_inbox_recovery, install_runtime=install_runtime)
            cases += (("owner-inbox-recovery", scenario, (stage,)),)
        if previous is not None:
            cases += (("upgrade", exercise_upgrade, (previous, stage)),
                      ("upgrade-calendar", exercise_calendar_upgrade, (previous, stage)))
            if "draft-history-upgrade" in (options.case or ()):
                cases += (("draft-history-upgrade", exercise_draft_history_upgrade, (previous, stage)),)
            if "owner-calendars-upgrade" in (options.case or ()):
                from owner_calendars import exercise_owner_calendar_upgrade

                scenario = partial(exercise_owner_calendar_upgrade, install_runtime=install_runtime)
                cases += (("owner-calendars-upgrade", scenario, (previous, stage)),)
        for name, scenario, stages in cases:
            if options.case and name not in options.case:
                continue
            with rehearsal_case(name):
                work = root / name
                require(len(os.fsencode(work / "relay" / "https.sock")) < 104,
                        "socket path too long; use a short scratch root")
                work.mkdir(mode=0o700)
                scenario(*stages, work)
    if previous is None and not options.case:
        print("SKIP upgrade coverage without --previous", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as failure:
        report_failure(Rehearsal.MAILBOX_CONSENT, failure)
        raise SystemExit(1) from None
