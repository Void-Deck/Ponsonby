#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Rehearse one installed browser-approved send to a fictional loopback SMTP sink."""

from argparse import ArgumentParser
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Barrier, Event, Thread
from time import monotonic, sleep
from urllib.parse import urlencode, urlsplit

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

from approval_passkey import ApprovalPasskey, b64, json_bytes
from approval_sent_peers import ApprovalSentPeers, SENT, SentReply
from approval_smtp_sink import (
    ApprovalSmtpSink, MALFORMED_FINAL_REPLY, MESSAGE_ACCEPTED, PASSWORD, REFUSAL_DETAILS, ReplyGate,
    credentials, require_message,
)
from client_capabilities import MIME, SEND_TOOLS, raw_call, rpc_response
from mailbox_consent import binary_path, install_runtime
from mailbox_owner_peers import ExistingOwnerDraftPeers
from mailbox_owners import (
    DRAFT_REQUEST_SEND, activate, checkbox_selected, draft_choices, draft_grant, existing_draft_choice, prepare_owner,
)
from mailbox_peers import ALICE, BOB
from protocol import (
    ISSUER, MAILCOW, UPSTREAM_SECRET, PeerRehearsalError, ReaderLifecycleError, ReaderOutcome, RehearsalError,
    cookie, form_query, redirect, request, require,
)
from rehearse import result_stdout
from rehearsal_diagnostics import operation_diagnostic

PASSKEYS = "/passkeys"
PASSKEY_COOKIE = "__Host-ponsonby-passkeys"
REVIEW_COOKIE = "__Host-ponsonby-review"
REVIEW = "/send-review"
CONNECTIONS = "/authorize?view=connections"
CARD_URI = "ui://ponsonby/send-review-v2.html"
REQUEST, DECIDE = SEND_TOOLS
HOST = urlsplit(ISSUER).hostname
DRAFT = {
    "subject": "Fictional approval for the river survey",
    "body": "Fictional samples were collected near the old footbridge.\n.The final test line begins with a dot.",
    "to": ["river-reviewer@example.test"],
    "cc": ["river-observer@example.test"],
    "bcc": ["river-recorder@example.test"],
}
PRIVATE_MESSAGE = (DRAFT["subject"], *DRAFT["body"].splitlines(), *DRAFT["to"], *DRAFT["cc"], *DRAFT["bcc"])
ACCEPTED = b"Test message accepted by the local mail server."
PACKAGED_ACCEPTED = b"Mailcow accepted the message."
DECLINED = b"Declined. The draft remains in the Outbox."
UNCERTAIN = b"Delivery could not be confirmed. Do not send again."
SEND_SUBMIT = "send-submit"
SEND_FILE_SENT = "send-file-sent"
SENT_RECEIPTS = {
    SentReply.CONFIRM: b"A private copy was saved in Sent.",
    SentReply.REFUSE_LITERAL: b"The Sent copy was not saved. Do not send again.",
    SentReply.DROP_AFTER_LITERAL: b"The Sent copy could not be confirmed. Do not send again.",
}
MAX_LOG = 1024 * 1024


class BrowserPage(HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.tags = []
        self.text = []
        self.hidden_text = False
        self.feed(page.decode("utf-8"))
        self.close()

    def handle_starttag(self, tag, attributes):
        self.tags.append((tag, dict(attributes)))
        if tag in {"script", "style"}:
            self.hidden_text = True

    def handle_endtag(self, tag):
        if tag in {"script", "style"}:
            self.hidden_text = False

    def handle_data(self, data):
        if not self.hidden_text:
            self.text.append(data)

    def only(self, tag, **attributes):
        matched = [fields for name, fields in self.tags
                   if name == tag and all(fields.get(key) == value for key, value in attributes.items())]
        require(len(matched) == 1, f"browser page did not expose one expected {tag} control")
        return matched[0]


def require_private(raw, markers, boundary):
    require(all(marker.encode("utf-8") not in raw for marker in markers if marker),
            f"{boundary} disclosed private rehearsal material")


def connections_from_root(reader):
    status, headers, _ = request(reader.issuer, "GET", "/", headers={"Host": HOST})
    require(status == 302 and headers.get_all("Location") == [CONNECTIONS],
            "issuer root did not redirect to the exact relative connections URL")
    query = urlencode({"view": "fixture-other-view", "redirect_uri": "https://foreign.example.test/callback",
                       "state": "fictional-untrusted-query"})
    status, headers, body = request(reader.issuer, "GET", "/?" + query, headers={"Host": HOST})
    require(status == 302 and headers.get_all("Location") == [CONNECTIONS]
            and b"fictional-untrusted-query" not in body,
            "issuer root used request-supplied redirect or state values")
    location = headers["Location"]
    status, headers, _ = request(reader.issuer, "GET", "/?" + query, headers={"Host": "foreign.example.test"})
    require(not 300 <= status < 400 and headers.get_all("Location") is None,
            "issuer root redirected a request for a foreign host")
    return location


def sign_in(reader, mailbox, private, *, from_issuer_root=False):
    start = len(reader.peers.events)
    path = connections_from_root(reader) if from_issuer_root else CONNECTIONS
    status, headers, _ = request(reader.issuer, "GET", path, headers={"Host": HOST})
    upstream = redirect(status, headers, MAILCOW + "/oauth/authorize")
    require(form_query(upstream, "scope") == "profile" and
            form_query(upstream, "redirect_uri") == ISSUER + "/callback" and
            form_query(upstream, "code_challenge_method") == "S256",
            "connections sign-in did not use the fictional Mailcow profile flow")
    code = reader.peers.approve(mailbox, form_query(upstream, "code_challenge"))
    query = urlencode({"state": form_query(upstream, "state"), "code": code})
    status, headers, page = request(reader.issuer, "GET", "/callback?" + query,
                                    headers={"Host": HOST, "Cookie": cookie(headers)})
    expected = [("upstream-token", mailbox.address), ("upstream-profile", mailbox.address)]
    require(status == 200 and headers.get("Cache-Control") == "no-store" and
            reader.peers.checked_events(start) == expected and mailbox.address.encode("ascii") in page,
            "connections sign-in did not verify the requested mailbox")
    private.append(code)
    require_private(page, private, "verified connections page")
    BrowserPage(page).only("a", href=PASSKEYS)
    return protected_cookie(headers, PASSKEY_COOKIE, private)


def protected_cookie(headers, cookie_name, private):
    active = []
    for header in headers.get_all("Set-Cookie", []):
        pair, *attributes = header.split(";")
        flags = {value.strip().lower() for value in attributes}
        name, _, value = pair.partition("=")
        if name == cookie_name and value and "max-age=0" not in flags:
            require({"secure", "httponly", "samesite=strict", "path=/"} <= flags and
                    not any(flag.startswith("domain=") for flag in flags),
                    f"{cookie_name} did not use host-only browser protection")
            private.append(value)
            active.append(pair)
    require(len(active) == 1, f"browser response did not issue one active {cookie_name} cookie")
    return active[0]


def browser_headers(cookie):
    headers = {"Host": HOST, "Origin": ISSUER, "Sec-Fetch-Site": "same-origin"}
    if cookie is not None:
        headers["Cookie"] = cookie
    return headers


def passkey_post(reader, cookie, view, payload):
    headers = {
        **browser_headers(cookie),
        "Content-Type": "application/json",
        "x-ponsonby-passkey-view": view,
    }
    status, _, body = request(reader.issuer, "POST", PASSKEYS, headers=headers, body=json_bytes(payload))
    require(status == 200, f"passkey ceremony returned HTTP {status}")
    return json.loads(body)


def next_view(response, previous):
    current = response.get("view")
    require(isinstance(current, str) and current and current != previous,
            "passkey ceremony did not issue a new view proof")
    return current


def enroll(reader, cookie, key, private):
    headers = {"Cookie": cookie, "Host": HOST}
    status, _, page = request(reader.issuer, "GET", PASSKEYS, headers=headers)
    require(status == 200, f"signed-in passkey page returned HTTP {status}")
    view = BrowserPage(page).only("main", **{"data-path": PASSKEYS}).get("data-view")
    require(isinstance(view, str) and view, "passkey page did not issue a view proof")
    registration = passkey_post(reader, cookie, view, {"action": "enroll"})
    create_view = next_view(registration, view)
    creation = registration["options"]["create"]
    require(creation["rp"]["id"] == HOST, "passkey registration used the wrong issuer domain")
    user_handle = creation["user"]["id"]
    require(isinstance(user_handle, str) and user_handle, "passkey registration omitted the holder handle")
    attestation = key.registration(HOST, creation["challenge"], ISSUER)
    verification = passkey_post(reader, cookie, create_view, attestation)
    proving_view = next_view(verification, create_view)
    proof = verification["options"]["prove"]
    require("currentCredential" not in proof, "initial passkey enrollment requested a replacement proof")
    assertion = proof["newCredential"]
    allowed = assertion.get("allowCredentials", [])
    require(assertion.get("rpId") == HOST and len(allowed) == 1 and
            allowed[0]["type"] == "public-key" and allowed[0]["id"] == key.encoded_id,
            "enrollment verification did not select the newly created credential")
    signed = key.assertion(HOST, assertion["challenge"], ISSUER)
    require(passkey_post(reader, cookie, proving_view, {"newCredential": signed}) == {"done": True},
            "passkey registration was not completed by verification")
    private.extend((view, create_view, proving_view, key.encoded_id, user_handle, signed["signature"]))
    return user_handle


def connect(reader, account, private, *, first=False, allow_requests=False, allow_submission=None, file_sent=False,
            sending_enabled=True):
    review = prepare_owner(reader, account, password=account.password if first else None)
    offers_creation = "create" in draft_choices(review)
    destination = existing_draft_choice(review, reader.peers.draft_path, offers_creation=offers_creation)
    require(not checkbox_selected(review, DRAFT_REQUEST_SEND), "send requests were selected before explicit consent")
    choices = draft_grant(destination)
    if allow_requests:
        choices[DRAFT_REQUEST_SEND] = "on"
    if reader.approval_packaged and sending_enabled:
        require(not checkbox_selected(review, SEND_SUBMIT), "SMTP submission was selected before explicit consent")
        submission_granted = allow_requests if allow_submission is None else allow_submission
        if submission_granted:
            choices[SEND_SUBMIT] = "on"
        if reader.provider_does_not_file_sent:
            require(not checkbox_selected(review, SEND_FILE_SENT), "Sent filing was selected before explicit consent")
        else:
            require(not review.controls.offers(SEND_FILE_SENT, "on"),
                    "Sent filing was offered without the operator confirming that Mailcow does not file")
        if file_sent:
            choices[SEND_FILE_SENT] = "on"
    elif reader.approval_packaged:
        require(not review.controls.offers(SEND_SUBMIT, "on") and not review.controls.offers(SEND_FILE_SENT, "on"),
                "packaged consent offered submission or filing without the startup opt-in")
    session = reader.finish_prepared(account, review, choices)
    private.extend((session.access, session.refresh, review.csrf))
    return session


def require_mcp_refusal(reader, session, tool, arguments, stage, private):
    status, _, body = rpc_response(reader, session.access, raw_call(
        "tools/call", {"name": tool, "arguments": arguments},
    ))
    require_private(body, (*private, ALICE.address, BOB.address), stage)
    if 400 <= status < 500:
        return
    require(status == 200, f"{stage} returned HTTP {status}")
    response = json.loads(body)
    result = response.get("result", {})
    require(isinstance(response.get("error"), dict) or result.get("isError") is True,
            f"{stage} did not refuse the MCP call")


def require_hidden_tools(reader, session, saved, private):
    tools = reader.rpc(session.access, "tools/list")["tools"]
    require(set(SEND_TOOLS).isdisjoint(tool["name"] for tool in tools),
            "MCP exposed a send tool without both pairing and request consent")
    require_mcp_refusal(reader, session, REQUEST, saved, "ineligible send request for a managed draft", private)


def save(reader, session, sender, private):
    start = len(reader.peers.events)
    request_id = "fixture-approved-send-" + sender.address.split("@")[0]
    saved = reader.call_json(session, "save_draft", {"requestId": request_id, "draft": DRAFT})
    reference, revision = saved.get("reference"), saved.get("revision")
    require(saved.get("status") == "saved" and isinstance(reference, str) and reference and
            isinstance(revision, str) and revision, "managed draft was not saved with a reference and revision")
    events = reader.peers.checked_events(start)
    require(events.count(("imap-append-draft", sender.address)) == 1 and
            all(mailbox == sender.address for _, mailbox in events),
            "saving the draft did not append exactly once to the approved mailbox")
    private.extend((reference, revision))
    return {"reference": reference, "expectedRevision": revision}


def require_draft_intact(reader, session, saved):
    reopened = reader.call_json(session, "get_draft", {"reference": saved["reference"]})
    require(reopened.get("status") == "found" and reopened.get("revision") == saved["expectedRevision"] and
            reopened.get("draft") == DRAFT, "the reviewed draft did not remain intact")


def request_review(reader, session, sender, saved, private, *, sent_folder=None):
    reply = reader.rpc(session.access, "tools/call", {"name": REQUEST, "arguments": saved})
    require(reply.get("isError") is not True, "granted holder could not request a review")
    review = json.loads(reply["_meta"]["ponsonby/review"])
    locator = review.get("nonce")
    require(isinstance(locator, str) and re.fullmatch("[0-9a-f]{64}", locator),
            "request did not produce a private review locator")
    private.append(locator)
    require(review.get("from") == sender.address, "private card showed the wrong sender")
    require(("sentFolder" not in review if sent_folder is None else review.get("sentFolder") == sent_folder),
            "private card did not show the approved Sent effect")
    for field in ("to", "cc", "bcc", "subject"):
        require(review.get(field) == DRAFT[field], f"private card showed the wrong {field}")
    require(review["body"].replace("\r\n", "\n").removesuffix("\n") == DRAFT["body"],
            "private card showed the wrong draft body")
    public = {field: value for field, value in reply.items() if field != "_meta"}
    require_private(json_bytes(public), (*private, sender.address, sent_folder), "MCP model-visible review result")
    visible = " ".join(entry.get("text", "") for entry in public.get("content", []))
    require(re.search(r"\bpending\b", visible, re.IGNORECASE), "MCP did not report the pending review")
    return locator


def post_review(reader, cookie, fields, *, origin=ISSUER, on_sent=None):
    return request(reader.issuer, "POST", REVIEW,
                   headers={**browser_headers(cookie), "Origin": origin}, form=fields, on_sent=on_sent)


def rendered_review(reader, sender, locator, private, *, sent_folder=None):
    return parse_review(post_review(reader, None, {"locator": locator}), sender, locator, private,
                        sent_folder=sent_folder)


def parse_review(reply, sender, locator, private, *, sent_folder=None):
    status, headers, raw = reply
    require(status == 200 and headers.get_content_type() == "text/html" and
            "no-store" in headers.get("Cache-Control", ""), "anonymous locator did not open a private HTML review")
    review_cookie = protected_cookie(headers, REVIEW_COOKIE, private)
    require(all(not header.startswith(PASSKEY_COOKIE + "=") for header in headers.get_all("Set-Cookie", [])),
            "preview unexpectedly issued a Mailcow sign-in cookie")
    page = BrowserPage(raw)
    page.only("form", method="post", action=REVIEW)
    require(all("data-credential-id" not in attributes and "data-user-handle" not in attributes
                for _, attributes in page.tags), "discoverable review included stable credential attributes")
    proof = page.only("input", name="proof", type="hidden").get("value")
    cookie_value = review_cookie.partition("=")[2]
    require(isinstance(proof, str) and proof and proof not in {locator, cookie_value},
            "review did not issue a distinct browser proof")
    confirm = page.only("input", name="confirm", type="checkbox")
    require(confirm.get("value") == "yes" and "checked" not in confirm,
            "review did not require explicit confirmation")
    challenge = {decision: page.only("button", name="decision", value=decision).get("data-challenge")
                 for decision in ("send", "decline")}
    require(all(challenge.values()) and challenge["send"] != challenge["decline"] and
            {proof, locator, cookie_value}.isdisjoint(challenge.values()),
            "review did not supply separate decision challenges")
    other_mailboxes = [mailbox.address for mailbox in (ALICE, BOB) if mailbox != sender]
    preview_secrets = [marker for marker in private if marker not in PRIVATE_MESSAGE]
    require_private(raw, (*preview_secrets, *other_mailboxes), "private preview")
    text = "".join(page.text)
    require(all(marker in text for marker in (*PRIVATE_MESSAGE, sender.address)),
            "browser preview did not show the entire saved message and all recipients")
    if sent_folder is not None:
        require(sent_folder in text and re.search(r"\b(?:Bcc|blind (?:copy|recipients?))\b", text, re.IGNORECASE),
                "browser preview omitted the private Sent destination or the blind-recipient disclosure")
    private.extend((proof, *challenge.values()))
    return review_cookie, proof, challenge


def decision_fields(proof, challenge, credential, handle, decision, private, *, claimed_credential=None):
    signed = credential.assertion(HOST, challenge, ISSUER)
    if claimed_credential is not None:
        signed["credentialId"] = claimed_credential
    assertion = b64(json_bytes({**signed, "nonce": proof, "decision": decision, "userHandle": handle}))
    private.extend((signed["signature"], assertion))
    fields = {"proof": proof, "decision": decision, "assertion": assertion}
    if decision == "send":
        fields["confirm"] = "yes"
    return fields


def require_http_refusal(reply, private, stage, *, allow_busy=False):
    status, headers, body = reply
    refused = 400 <= status < 500 or (allow_busy and status == 503)
    require(refused and headers.get("Location") is None, f"{stage} was not refused (HTTP {status})")
    require_private(body, (*private, ALICE.address, BOB.address), stage)


def require_receipt(reply, expected):
    status, headers, body = reply
    require(status == 200 and headers.get_content_type() == "text/plain" and
            "no-store" in headers.get("Cache-Control", "") and body.strip() == expected,
            f"browser did not report the expected private decision receipt (HTTP {status})")


def require_send_refusal(reply, private, stage, *guidance):
    require_http_refusal(reply, private, stage)
    status, headers, body = reply
    require(status == 403 and headers.get_content_type() == "text/plain" and
            "no-store" in headers.get("Cache-Control", "") and body.startswith(b"No message was delivered."),
            f"{stage} did not return a private, definite non-delivery receipt")
    require(not re.search(rb"https?://|/send-review", body, re.IGNORECASE),
            f"{stage} receipt disclosed a link")
    require(re.search(rb"\b(?:new|fresh)\b[^.!?]*\breview\b|\breview\b[^.!?]*\bagain\b",
                      body, re.IGNORECASE),
            f"{stage} receipt omitted the need for fresh review")
    for explanation in guidance:
        require(re.search(explanation, body, re.IGNORECASE),
                f"{stage} receipt omitted the reason or recovery guidance")


def require_inert_landing(reader, locator, private):
    status, headers, raw = request(reader.issuer, "GET", REVIEW, headers={"Host": HOST})
    require(status == 200 and headers.get_content_type() == "text/html" and headers.get("Location") is None,
            "inert review GET did not return a passive HTML page")
    require(not any(header.startswith((REVIEW_COOKIE + "=", PASSKEY_COOKIE + "="))
                    for header in headers.get_all("Set-Cookie", [])), "inert review GET set a review or sign-in cookie")
    page = BrowserPage(raw)
    for tag, attributes in page.tags:
        if tag in {"a", "form"}:
            target = urlsplit(attributes.get("href" if tag == "a" else "action", ""))
            require(target.path != "/authorize" and target.netloc != urlsplit(MAILCOW).netloc,
                    "review GET linked to Mailcow sign-in")
    public_markers = (*private, ALICE.address, BOB.address)
    require_private(raw, public_markers, "inert review GET")
    query = urlencode({"locator": locator})
    linked = request(reader.issuer, "GET", REVIEW + "?" + query, headers={"Host": HOST})
    require_http_refusal(linked, public_markers, "review GET with a private locator query")


def compete_for_locator(reader, sender, locator, sink, private):
    ready = Barrier(3)

    def redeem():
        ready.wait(timeout=5)
        return post_review(reader, None, {"locator": locator})

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(redeem)
        second = executor.submit(redeem)
        ready.wait(timeout=5)
        replies = (first.result(), second.result())
    successful = [reply for reply in replies if reply[0] == 200]
    require(len(successful) == 1, "two competing locator redemptions did not yield exactly one preview")
    rejected, = [reply for reply in replies if reply[0] != 200]
    require_http_refusal(rejected, private, "competing locator redemption", allow_busy=True)
    require(not any(header.startswith(REVIEW_COOKIE + "=") for header in rejected[1].get_all("Set-Cookie", [])),
            "the losing locator redemption received a review cookie")
    sink.require_idle("after competing cookie-free locator redemptions")
    return parse_review(successful[0], sender, locator, private)


def decline_and_submit(reader, session, saved, alice_key, alice_handle, bob_key, bob_handle, bob_cookie, sink, private):
    locator = request_review(reader, session, ALICE, saved, private)
    require_inert_landing(reader, locator, private)
    require_http_refusal(post_review(reader, None, {"locator": locator}, origin="https://foreign.example.test"),
                         private, "locator presented across origins")
    require_mcp_refusal(reader, session, DECIDE, {"nonce": locator, "decision": "send"},
                        "unsigned MCP decision", private)
    review_cookie, proof, challenge = compete_for_locator(reader, ALICE, locator, sink, private)
    require_http_refusal(post_review(reader, review_cookie, {"locator": locator}),
                         private, "locator reuse by the original browser")
    require_http_refusal(post_review(reader, None, {"locator": locator}),
                         private, "locator reuse without a cookie")
    require_http_refusal(post_review(reader, review_cookie, {"proof": proof, "decision": "send", "confirm": "yes"}),
                         private, "unsigned browser decision")
    forged_send = decision_fields(proof, challenge["decline"], alice_key, alice_handle, "send", private)
    require_http_refusal(post_review(reader, review_cookie, forged_send), private, "signed decline used as a send")
    forged_decline = decision_fields(proof, challenge["send"], alice_key, alice_handle, "decline", private)
    require_http_refusal(post_review(reader, review_cookie, forged_decline), private, "signed send used as a decline")
    sink.require_idle("before the signed decline")

    declined = decision_fields(proof, challenge["decline"], alice_key, alice_handle, "decline", private)
    require_receipt(post_review(reader, review_cookie, declined), DECLINED)
    require_http_refusal(post_review(reader, review_cookie, declined), private, "replayed decline")
    require_draft_intact(reader, session, saved)
    sink.require_idle("while declining the draft")

    accepted_locator = request_review(reader, session, ALICE, saved, private)
    require(accepted_locator != locator, "a new review reused the declined locator")
    approval_cookie, proof, challenge = rendered_review(reader, ALICE, accepted_locator, private)
    require(approval_cookie not in {bob_cookie, review_cookie}, "separate reviews shared a browser cookie")
    approved = decision_fields(proof, challenge["send"], alice_key, alice_handle, "send", private)
    require_http_refusal(post_review(reader, None, approved), private, "signed form without the browser cookie")
    require_http_refusal(post_review(reader, bob_cookie, approved), private, "signed form with another live review cookie")
    require_http_refusal(post_review(reader, approval_cookie, approved, origin="https://foreign.example.test"),
                         private, "signed form presented across origins")
    wrong_passkey = decision_fields(proof, challenge["send"], bob_key, bob_handle, "send", private)
    require_http_refusal(post_review(reader, approval_cookie, wrong_passkey), private, "another paired mailbox's passkey")
    wrong_signature = decision_fields(proof, challenge["send"], bob_key, alice_handle, "send", private,
                                      claimed_credential=alice_key.encoded_id)
    require_http_refusal(post_review(reader, approval_cookie, wrong_signature), private,
                         "another paired mailbox signing as the holder")
    sink.require_idle("before the signed send")

    competing = decision_fields(proof, challenge["send"], alice_key, alice_handle, "send", private)
    submit_competing_decisions(reader, approval_cookie, approved, competing, sink, private)
    require_http_refusal(post_review(reader, approval_cookie, approved), private, "replayed accepted send")
    require_http_refusal(post_review(reader, None, {"locator": accepted_locator}),
                         private, "reopened accepted review")
    require_draft_intact(reader, session, saved)
    sink.require_idle("after accepting the one signed send")
    return accepted_locator, approval_cookie, approved


def submit_competing_decisions(reader, cookie, approved, competing, sink, private):
    gate = ReplyGate("DATA")
    competing_sent = Event()
    with ThreadPoolExecutor(max_workers=3) as executor:
        smtp = executor.submit(sink.receive_message, ALICE.address, DRAFT, gate=gate)
        first = executor.submit(post_review, reader, cookie, approved)
        try:
            gate.wait_until_pending()
            second = executor.submit(post_review, reader, cookie, competing,
                                     on_sent=lambda _: competing_sent.set())
            require(competing_sent.wait(gate.remaining()), "the competing signed decision was not sent before 354")
        finally:
            gate.release_reply.set()
        smtp.result()
        gate.require_timely_reply()
        require_receipt(first.result(), PACKAGED_ACCEPTED if reader.approval_packaged else ACCEPTED)
        require_http_refusal(second.result(), private, "overlapping signed decision", allow_busy=True)
    sink.require_idle("after overlapping signed decisions")


def submit_to_sink(reader, cookie, sender, approved, sink, expected, *,
                   final_reply=MESSAGE_ACCEPTED, before_acceptance=None):
    with ThreadPoolExecutor(max_workers=1) as executor:
        smtp = executor.submit(sink.receive_message, sender.address, DRAFT, final_reply=final_reply,
                               before_acceptance=before_acceptance)
        receipt = post_review(reader, cookie, approved)
        smtp.result()
    require_receipt(receipt, expected)


def require_card(reader, session, private):
    tools = reader.rpc(session.access, "tools/list")["tools"]
    descriptors = [entry for entry in tools if entry["name"] == REQUEST]
    require(len(descriptors) == 1, "granted holder did not receive exactly one send-request tool")
    uri = descriptors[0].get("_meta", {}).get("ui", {}).get("resourceUri")
    require(uri == CARD_URI, "the send-request tool did not identify the review card")
    listing = reader.rpc(session.access, "resources/list")["resources"]
    advertised = [resource for resource in listing if resource.get("uri") == uri]
    require(len(advertised) == 1 and advertised[0].get("mimeType") == MIME,
            "the send-review card was not advertised as an MCP App resource")
    contents = reader.rpc(session.access, "resources/read", {"uri": uri})["contents"]
    require(len(contents) == 1 and contents[0].get("uri") == uri and contents[0].get("mimeType") == MIME,
            "the advertised review card did not resolve to one MCP App resource")
    markup = contents[0].get("text")
    require(isinstance(markup, str) and "Approve in browser" in markup,
            "the advertised review card omitted its browser fallback")
    require_private(markup.encode("utf-8"), private, "static send-review card")


@contextmanager
def packaged_relay(stage, runtime, peers, sink, environment, log):
    stop = Event()
    workers = []
    process = None
    with ExitStack() as listeners:
        arguments = environment.copy()
        for name, service in (("IMAPS", peers.imaps), ("HTTPS", peers.https)):
            upstream = listeners.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            upstream.bind(("127.0.0.1", 0))
            upstream.listen(4)
            upstream.settimeout(0.2)
            arguments[f"PONSONBY_MAILCOW_{name}_HOST"] = "127.0.0.1"
            arguments[f"PONSONBY_MAILCOW_{name}_PORT"] = str(upstream.getsockname()[1])
            workers.append(Thread(target=peers.accept, args=(upstream, name.lower(), service, stop), daemon=True))
        try:
            for worker in workers:
                worker.start()
            process = subprocess.Popen(
                (stage, "mail-link", str(runtime.relay), "--submission", "127.0.0.1", str(sink.port)),
                env=arguments, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
            )
            deadline = monotonic() + 12
            paths = [runtime.relay / (name + ".sock") for name in ("imaps", "https", "submission")]
            while monotonic() < deadline:
                require(process.poll() is None, f"packaged mail-link stopped before binding (exit {process.returncode})")
                if all(path.exists() and stat.S_ISSOCK(path.lstat().st_mode) for path in paths):
                    break
                sleep(0.05)
            else:
                require(False, "packaged mail-link did not bind all private sockets")
            yield
            require(process.poll() is None, "packaged mail-link stopped during the rehearsal")
            peers.require_healthy()
        finally:
            try:
                if process is not None and process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
            finally:
                stop.set()
                for worker in workers:
                    worker.join(timeout=7)
        require(all(not worker.is_alive() for worker in workers), "packaged upstream peers did not stop")
        peers.require_healthy()


@contextmanager
def installation(stage, work, *, packaged=False, provider_does_not_file_sent=False):
    work.mkdir(mode=0o700)
    state, anchor = work / "approval", work / "anchor"
    state.mkdir(mode=0o700)
    anchor.mkdir(mode=0o700)
    peer_type = ApprovalSentPeers if packaged else ExistingOwnerDraftPeers
    runtime, reader = install_runtime(work, stage, configure_inbox=False, peer_type=peer_type)
    reader.peers.created.update((ALICE.address, BOB.address))
    reader.approval_packaged = packaged
    reader.provider_does_not_file_sent = provider_does_not_file_sent
    initialize = "initialize-approved-sending" if packaged else "initialize-approval-rehearsal"
    result_stdout(runtime.command(stage, initialize, str(state), str(anchor)), "initialize private approval state")
    if packaged:
        require(runtime.command(stage, initialize, str(state), str(anchor)).returncode != 0,
                "packaged command reinitialized private approval state")
    passwords = {account.address: account.password if packaged else PASSWORD for account in (ALICE, BOB)}
    private = [*PRIVATE_MESSAGE, ALICE.password, BOB.password, PASSWORD, reader.client_secret, UPSTREAM_SECRET]
    private.extend(b64encode(credentials(address, password)).decode("ascii") for address, password in passwords.items())
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener, (work / "reader.log").open("w+b") as log:
        sink = ApprovalSmtpSink(listener, reader.peers.context, passwords=passwords)
        environment = {name: value for name, value in os.environ.items() if not name.startswith("PONSONBY_")}
        arguments = ()
        if packaged:
            arguments = ("--approved-sending", str(state), str(anchor))
            if provider_does_not_file_sent:
                arguments += ("--provider-does-not-file-sent",)
            link = packaged_relay(stage, runtime, reader.peers, sink, environment, log)
        else:
            environment.update(PONSONBY_REHEARSE_APPROVAL_STATE=str(state),
                               PONSONBY_REHEARSE_APPROVAL_ANCHOR=str(anchor), PONSONBY_REHEARSE_SMTP_PORT=str(sink.port))
            link = reader.peers.serve(runtime.relay)

        def listening(*, enabled=True):
            return runtime.listening(stage, environment=environment, stdout=log, stderr=log,
                                     native_arguments=arguments if enabled else ())

        with link:
            activate(runtime, stage, reader.peers)
            yield reader, sink, private, listening
        sink.require_idle("after restart and shutdown")
        log.seek(0)
        output = log.read(MAX_LOG + 1)
        require(len(output) <= MAX_LOG, "reader log exceeded the diagnostic limit")
        require_private(output, (*private, ALICE.address, BOB.address), "reader log")


def remove_passkey(reader, cookie, key, private):
    status, _, page = request(reader.issuer, "GET", PASSKEYS, headers={"Host": HOST, "Cookie": cookie})
    require(status == 200, "signed-in holder could not reach passkey controls for removal")
    view = BrowserPage(page).only("main", **{"data-path": PASSKEYS}).get("data-view")
    require(isinstance(view, str) and view, "passkey controls omitted the removal view proof")
    response = passkey_post(reader, cookie, view, {"action": "remove"})
    removal_view = next_view(response, view)
    options = response["options"]["prove"]["currentCredential"]
    allowed = options.get("allowCredentials", [])
    require(options.get("rpId") == HOST and len(allowed) == 1 and
            allowed[0]["type"] == "public-key" and allowed[0]["id"] == key.encoded_id,
            "passkey removal did not require proof from the enrolled credential")
    signature = key.assertion(HOST, options["challenge"], ISSUER)
    finished = passkey_post(reader, cookie, removal_view, {"currentCredential": signature})
    require(finished == {"done": True}, "the verified holder could not remove the paired credential")
    private.extend((view, removal_view, signature["signature"]))


def exercise_removed_pairing(reader, session, saved, sender, key, handle, replacement, sink, private):
    locator = request_review(reader, session, sender, saved, private)
    review_cookie, proof, challenge = rendered_review(reader, sender, locator, private)
    remove_passkey(reader, sign_in(reader, sender, private), key, private)
    approved = decision_fields(proof, challenge["send"], key, handle, "send", private)
    require_http_refusal(post_review(reader, review_cookie, approved), private,
                         "signed decision after passkey removal", allow_busy=True)
    sink.require_idle("after the paired passkey was removed")

    replacement_handle = enroll(reader, sign_in(reader, sender, private), replacement, private)
    newly_granted = connect(reader, sender, private, allow_requests=True)
    require_draft_intact(reader, newly_granted, saved)
    fresh_locator = request_review(reader, newly_granted, sender, saved, private)
    require(fresh_locator != locator, "new pairing received the retired locator")
    fresh_cookie, fresh_proof, fresh_challenge = rendered_review(reader, sender, fresh_locator, private)
    require(fresh_cookie != review_cookie and fresh_proof != proof,
            "new pairing reused the retired browser review")
    require_http_refusal(post_review(reader, None, {"locator": locator}), private,
                         "retired locator after pairing a new passkey")
    require_http_refusal(post_review(reader, review_cookie, approved), private,
                         "retired signed approval after pairing a new passkey")
    require_http_refusal(post_review(reader, fresh_cookie, approved), private,
                         "retired signed approval presented with the fresh review cookie")
    declined = decision_fields(fresh_proof, fresh_challenge["decline"], replacement, replacement_handle,
                               "decline", private)
    require_receipt(post_review(reader, fresh_cookie, declined), DECLINED)
    require_draft_intact(reader, newly_granted, saved)
    sink.require_idle("while re-pairing and reviewing the same unchanged draft")


def exercise_accepted(stage, work, *, packaged):
    with installation(stage, work, packaged=packaged) as (reader, sink, private, listening):
        alice_key = ApprovalPasskey(work / "alice-passkey.pem")
        bob_key = ApprovalPasskey(work / "bob-passkey.pem")
        if packaged:
            with listening(enabled=False):
                connections_from_root(reader)
                old = connect(reader, ALICE, private, first=True, allow_requests=True, sending_enabled=False)
                saved = save(reader, old, ALICE, private)
                require_hidden_tools(reader, old, saved, private)
                sink.require_idle("without the packaged approval opt-in")
        with listening():
            unpaired = connect(reader, ALICE, private, first=not packaged, allow_requests=True)
            if not packaged:
                saved = save(reader, unpaired, ALICE, private)
            require_hidden_tools(reader, unpaired, saved, private)
            alice_handle = enroll(reader, sign_in(reader, ALICE, private, from_issuer_root=packaged), alice_key, private)
            if packaged:
                require_hidden_tools(reader, old, saved, private)
                request_only = connect(reader, ALICE, private, allow_requests=True, allow_submission=False)
                require_hidden_tools(reader, request_only, saved, private)
                sink.require_idle("after enrolling with old or request-only consent")
            bob_handle = enroll(reader, sign_in(reader, BOB, private), bob_key, private)
            ungranted = connect(reader, BOB, private, first=True, allow_requests=False)
            bob_saved = save(reader, ungranted, BOB, private)
            require_hidden_tools(reader, ungranted, bob_saved, private)

            bob_session = connect(reader, BOB, private, allow_requests=True)
            bob_locator = request_review(reader, bob_session, BOB, bob_saved, private)
            bob_cookie, bob_proof, bob_challenge = rendered_review(reader, BOB, bob_locator, private)

            session = connect(reader, ALICE, private, allow_requests=True)
            require_card(reader, session, private)
            accepted_locator, review_cookie, approved = decline_and_submit(
                reader, session, saved, alice_key, alice_handle, bob_key, bob_handle, bob_cookie, sink, private,
            )
            bob_declined = decision_fields(bob_proof, bob_challenge["decline"], bob_key, bob_handle, "decline", private)
            require_receipt(post_review(reader, bob_cookie, bob_declined), DECLINED)
            require_draft_intact(reader, bob_session, bob_saved)
            sink.require_idle("after declining the other active review")
            bob_replacement = ApprovalPasskey(work / "bob-reenrolled-passkey.pem")
            exercise_removed_pairing(reader, bob_session, bob_saved, BOB, bob_key, bob_handle,
                                     bob_replacement, sink, private)

        with listening():
            require_http_refusal(post_review(reader, None, {"locator": accepted_locator}),
                                 private, "accepted review after restart")
            require_http_refusal(post_review(reader, review_cookie, approved), private,
                                 "old signed approval after restart")
            require_mcp_refusal(reader, session, REQUEST, saved, "request for an accepted draft after restart", private)
            require_draft_intact(reader, session, saved)
    print("PASS installed paired-holder approval accepted exactly one fictional SMTP transaction", flush=True)


def exercise_withdrawal(reader, sink, private, key):
    handle = enroll(reader, sign_in(reader, ALICE, private), key, private)
    session = connect(reader, ALICE, private, first=True, allow_requests=True)
    saved = save(reader, session, ALICE, private)
    wrong_revision = "a" * 64 if saved["expectedRevision"] != "a" * 64 else "b" * 64
    require_mcp_refusal(reader, session, REQUEST, {**saved, "expectedRevision": wrong_revision},
                        "request for a mismatched draft revision", private)
    require_draft_intact(reader, session, saved)
    sink.require_idle("after refusing the mismatched revision")
    locator = request_review(reader, session, ALICE, saved, private)
    review_cookie, proof, challenge = rendered_review(reader, ALICE, locator, private)

    reader.revoke(session)
    approved = decision_fields(proof, challenge["send"], key, handle, "send", private)
    require_http_refusal(post_review(reader, review_cookie, approved), private,
                         "decision after request-session revocation")
    require_http_refusal(post_review(reader, review_cookie, {"locator": locator}), private,
                         "locator reuse after request-session revocation")
    remaining = connect(reader, ALICE, private)
    require_draft_intact(reader, remaining, saved)
    sink.require_idle("after withdrawing the requesting session")


def exercise_smtp_refusals(stage, work, *, packaged):
    with installation(stage, work, packaged=packaged) as (reader, sink, private, listening), listening():
        private.extend(REFUSAL_DETAILS)
        key = ApprovalPasskey(work / "refused-passkey.pem")
        handle = enroll(reader, sign_in(reader, ALICE, private), key, private)
        session = connect(reader, ALICE, private, first=True, allow_requests=True)
        saved = save(reader, session, ALICE, private)
        service_guidance = rb"\b(?:server|service|Mailcow|administrator|operator|support)\b"
        temporary_guidance = rb"\b(?:temporary|temporarily|administrator|operator|support)\b"
        smtp_deadline = 15 if packaged else 5
        smtp_observation_timeout = smtp_deadline + 2
        http_observation_timeout = smtp_observation_timeout + 2

        def allow_deadline_receipt(connection):
            connection.settimeout(http_observation_timeout)

        cases = (
            ("connection closed before TLS", (sink.close_before_tls,),
             (rb"\b(?:connect\w*|TLS|secure channel)\b", rb"\b(?:administrator|operator|support)\b",
              rb"\b(?:check|verify|confirm|investigate)\b")),
            ("SMTP authentication not advertised", (sink.omit_authentication,),
             (rb"\bauthenticat\w*\b[^.!?]*\b(?:not|unsupported|unavailable|missing)\b"
              rb"|\b(?:not|without|missing|no)\b[^.!?]*\bauthenticat\w*\b",
              rb"\b(?:administrator|operator|support)\b")),
            ("authentication refusal", (sink.refuse_authentication, ALICE.address),
             (rb"\b(?:authenticat\w*|sign[ -]in|log[ -]in|app password)\b",
              rb"\b(?:refused|rejected|denied|failed|did not accept)\b",
              rb"\bapp password\b", rb"\bSMTP\b",
              rb"\b(?:check|allow\w*|enable\w*|access|permit\w*)\b")),
            ("sender refusal", (sink.refuse_sender, ALICE.address),
             (rb"\bsender\b", rb"\b(?:refused|rejected|denied)\b")),
            ("recipient refusal", (sink.refuse_recipient, ALICE.address, DRAFT),
             (rb"\brecipients?\b", rb"\b(?:refused|rejected|denied)\b")),
            ("temporary service failure at MAIL", (sink.refuse_sender, ALICE.address, b"451 4.3.0"),
             (service_guidance, temporary_guidance)),
            ("service unavailable at RCPT", (sink.refuse_recipient, ALICE.address, DRAFT, b"421 4.3.2"),
             (service_guidance, rb"\b(?:unavailable|closed|temporar\w*|administrator|operator|support)\b")),
            ("temporary service failure at DATA", (sink.refuse_data_command, ALICE.address, DRAFT, b"452 4.3.1"),
             (service_guidance, temporary_guidance)),
            ("DATA command refusal", (sink.refuse_data_command, ALICE.address, DRAFT),
             (rb"\b(?:refused|rejected|declined|denied)\b",
              rb"\bDATA command\b|\b(?:before|start|begin)\b[^.!?]*\b(?:body|message)\b")),
            ("final rejection", (sink.refuse_message, ALICE.address, DRAFT),
             (rb"\b(?:refused|rejected|declined)\b", rb"\b(?:server|Mailcow|SMTP)\b")),
            ("temporary final rejection", (sink.refuse_message, ALICE.address, DRAFT, b"451 4.3.0"),
             (rb"\b(?:refused|rejected|declined)\b", service_guidance, temporary_guidance)),
            ("connection lost before DATA", (sink.disconnect_before_data, ALICE.address, DRAFT),
             (rb"\b(?:reason|cause)\b[^.!?]*\b(?:unknown|not known|not provided|not clear)\b"
              rb"|\b(?:no|without a|did not|didn.t)\b[^.!?]*\b(?:reason|explanation)\b"
              rb"|\b(?:could not|unable to|couldn.t)\b[^.!?]*\b(?:why|reason|cause)\b",
              rb"\b(?:administrator|operator|support)\b")),
            ("timeout before DATA reply",
             (sink.withhold_data_reply, ALICE.address, DRAFT, smtp_observation_timeout),
             (rb"\b(?:timed out|time[ -]?out|deadline|interrupted|stopped responding|ran out of time)\b",
              rb"\b(?:administrator|operator|support)\b")),
        )
        used_locators = set()
        for case, peer, guidance in cases:
            locator = request_review(reader, session, ALICE, saved, private)
            require(locator not in used_locators, "a new review reused a refused locator")
            used_locators.add(locator)
            review_cookie, proof, challenge = rendered_review(reader, ALICE, locator, private)
            approved = decision_fields(proof, challenge["send"], key, handle, "send", private)
            sink.require_idle(f"before the signed {case} decision")
            observes_deadline = peer[0] == sink.withhold_data_reply
            on_sent = allow_deadline_receipt if observes_deadline else None
            with ThreadPoolExecutor(max_workers=1) as executor:
                smtp = executor.submit(*peer)
                started = monotonic()
                reply = post_review(reader, review_cookie, approved, on_sent=on_sent)
                elapsed = monotonic() - started
                smtp.result()
            if observes_deadline:
                require(elapsed >= smtp_deadline, "the receipt arrived before the SMTP deadline")
            require_send_refusal(reply, private, case, *guidance)
            if peer[0] in (sink.close_before_tls, sink.omit_authentication):
                body = reply[2]
                password_blame = (
                    rb"\b(?:check|verify|replace|change|update)\b[^.!?]*\b(?:password|credentials)\b"
                    rb"|\b(?:password|credentials)\b[^.!?]*\b(?:refused|rejected|invalid|incorrect|wrong)\b"
                )
                require(not re.search(password_blame, body, re.IGNORECASE),
                        f"{case} receipt blamed the saved credentials before SMTP authentication")
            if case in ("service unavailable at RCPT", "connection lost before DATA", "timeout before DATA reply"):
                body = reply[2]
                unsupported_cause = rb"\b(?:sender|recipients?|addresses|password|credentials|permissions?|grant)\b"
                wrong_cause = (
                    unsupported_cause + rb"[^.!?]*\b(?:refused|rejected|invalid|incorrect|wrong|withdrawn)\b"
                    rb"|\b(?:check|verify|correct|replace|change|update|rejected|refused|invalid)\b[^.!?]*"
                    + unsupported_cause
                )
                require(not re.search(wrong_cause, body, re.IGNORECASE),
                        f"{case} receipt blamed addresses, saved credentials or permissions without evidence")
            sink.require_idle(f"after the signed {case} decision")
            require_http_refusal(post_review(reader, review_cookie, approved), private, f"replayed {case} decision")
            require_draft_intact(reader, session, saved)
            sink.require_idle(f"after replaying the {case} decision")

        locator = request_review(reader, session, ALICE, saved, private)
        require(locator not in used_locators, "the fresh review reused a refused locator")
        review_cookie, proof, challenge = rendered_review(reader, ALICE, locator, private)
        declined = decision_fields(proof, challenge["decline"], key, handle, "decline", private)
        require_receipt(post_review(reader, review_cookie, declined), DECLINED)
        sink.require_idle("after declining the fresh review")
    print("PASS installed signed SMTP refusals explained safe recovery and required fresh review", flush=True)


def exercise_uncertain(stage, work, *, packaged):
    with installation(stage, work, packaged=packaged) as (reader, sink, private, listening):
        alice_key = ApprovalPasskey(work / "alice-passkey.pem")
        bob_key = ApprovalPasskey(work / "bob-passkey.pem")
        with listening():
            exercise_withdrawal(reader, sink, private, alice_key)
            handle = enroll(reader, sign_in(reader, BOB, private), bob_key, private)
            session = connect(reader, BOB, private, first=True, allow_requests=True)
            saved = save(reader, session, BOB, private)
            locator = request_review(reader, session, BOB, saved, private)
            review_cookie, proof, challenge = rendered_review(reader, BOB, locator, private)
            approved = decision_fields(proof, challenge["send"], bob_key, handle, "send", private)
            sink.require_idle("before submitting the signed uncertain case")
            submit_to_sink(reader, review_cookie, BOB, approved, sink, UNCERTAIN, final_reply=None)

            require_http_refusal(post_review(reader, review_cookie, approved), private, "replayed uncertain send")
            require_mcp_refusal(reader, session, REQUEST, saved, "request after losing the final SMTP receipt", private)
            require_draft_intact(reader, session, saved)
            sink.require_idle("after losing the final SMTP receipt")

        with listening():
            require_http_refusal(post_review(reader, None, {"locator": locator}), private, "uncertain review after restart")
            require_http_refusal(post_review(reader, review_cookie, approved), private, "old uncertain approval after restart")
            renewed = connect(reader, BOB, private, allow_requests=True)
            require_mcp_refusal(reader, renewed, REQUEST, saved, "request for uncertain draft after restart", private)
            require_draft_intact(reader, renewed, saved)
    print("PASS installed revocation and a lost SMTP receipt blocked delivery or repeat submission", flush=True)


def amend_draft_subject(original, changed):
    parser = BytesParser(policy=policy.SMTP.clone(refold_source="none"))
    message = parser.parsebytes(original)
    subjects = message.get_all("Subject", [])
    message_id = message.get("Message-ID")
    _, separator, original_body = original.partition(b"\r\n\r\n")
    require(not message.defects and subjects == [DRAFT["subject"]] and message_id and separator,
            "IMAP fixture did not contain the expected saved MIME message")
    message.replace_header("Subject", changed)
    changed_headers, serialized_separator, _ = message.as_bytes().partition(separator)
    require(serialized_separator, "edited IMAP fixture did not serialize complete message headers")
    amended = changed_headers + separator + original_body
    readback = parser.parsebytes(amended)
    require(not readback.defects and readback.get("Subject") == changed and readback.get("Message-ID") == message_id,
            "IMAP fixture did not retain a valid message with the amended subject")
    return amended


def exercise_changed_draft(reader, sink, work, private):
    key = ApprovalPasskey(work / "changed-draft-passkey.pem")
    handle = enroll(reader, sign_in(reader, ALICE, private), key, private)
    session = connect(reader, ALICE, private, first=True, allow_requests=True)
    saved = save(reader, session, ALICE, private)
    locator = request_review(reader, session, ALICE, saved, private)
    review_cookie, proof, challenge = rendered_review(reader, ALICE, locator, private)

    original = reader.peers.drafts[ALICE.address]
    changed = "Fictional survey subject changed in the selected draft folder."
    # The external mailbox change retains the same folder, UID and message identifier.
    reader.peers.drafts[ALICE.address] = amend_draft_subject(original, changed)
    private.append(changed)
    approved = decision_fields(proof, challenge["send"], key, handle, "send", private)
    require_http_refusal(post_review(reader, review_cookie, approved), private,
                         "signed decision after the managed draft changed", allow_busy=True)
    sink.require_idle("after the reviewed draft was changed in IMAP")


def exercise_smtp_withdrawal(reader, sink, work, private, account, phase):
    key = ApprovalPasskey(work / (account.address.split("@")[0] + "-withdraw-passkey.pem"))
    handle = enroll(reader, sign_in(reader, account, private), key, private)
    session = connect(reader, account, private, first=True, allow_requests=True)
    saved = save(reader, session, account, private)
    locator = request_review(reader, session, account, saved, private)
    review_cookie, proof, challenge = rendered_review(reader, account, locator, private)
    approved = decision_fields(proof, challenge["send"], key, handle, "send", private)
    gate = ReplyGate(phase)
    address = account.address
    receive = {
        "EHLO": (sink.receive_no_auth, gate),
        "AUTH PLAIN": (sink.receive_no_challenge_response, gate),
        "MAIL FROM": (sink.receive_no_recipients, address, gate),
        "DATA": (sink.receive_no_data, address, DRAFT, gate),
    }[phase]
    sink.require_idle("before the signed SMTP withdrawal case")
    with ThreadPoolExecutor(max_workers=2) as executor:
        smtp = executor.submit(*receive)
        decision = executor.submit(post_review, reader, review_cookie, approved)
        try:
            gate.wait_until_pending()
            reader.revoke(session)
        finally:
            gate.release_reply.set()
        smtp.result()
        gate.require_timely_reply()
        reply = decision.result()
        require_send_refusal(reply, private, f"SMTP submission with a grant withdrawn during {phase}",
                             rb"\b(?:permission|access|grant|approval)\b",
                             rb"\b(?:withdrawn|revoked|removed|ended|changed|no longer)\b")
    sink.require_idle("after the in-flight withdrawal")
    require_http_refusal(post_review(reader, review_cookie, approved), private,
                         "replayed decision after in-flight withdrawal", allow_busy=True)
    remaining = connect(reader, account, private)
    require_draft_intact(reader, remaining, saved)
    sink.require_idle("after attempting to replay the withdrawn submission")


def exercise_unredeemed_withdrawal(stage, work, *, packaged):
    with installation(stage, work, packaged=packaged) as (reader, sink, private, listening), listening():
        key = ApprovalPasskey(work / "unredeemed-passkey.pem")
        enroll(reader, sign_in(reader, ALICE, private), key, private)
        session = connect(reader, ALICE, private, first=True, allow_requests=True)
        saved = save(reader, session, ALICE, private)
        locator = request_review(reader, session, ALICE, saved, private)

        reader.revoke(session)
        refused = post_review(reader, None, {"locator": locator})
        require_http_refusal(refused, private, "first redemption after request-session revocation", allow_busy=True)
        require(not any(header.startswith(REVIEW_COOKIE + "=") for header in refused[1].get_all("Set-Cookie", [])),
                "revoked locator issued a review cookie")
        sink.require_idle("after revoking an unredeemed locator")
    print("PASS installed revocation prevented first use of an unredeemed locator", flush=True)


def exercise_in_flight(stage, work, *, packaged):
    with installation(stage, work, packaged=packaged) as (reader, sink, private, listening), listening():
        exercise_changed_draft(reader, sink, work, private)
        exercise_smtp_withdrawal(reader, sink, work, private, BOB, "DATA")
    print("PASS installed stale draft and held SMTP grant withdrawal suppressed submission", flush=True)


def exercise_early_smtp_withdrawal(stage, work):
    with installation(stage, work, packaged=True) as (reader, sink, private, listening), listening():
        exercise_smtp_withdrawal(reader, sink, work, private, ALICE, "EHLO")
        exercise_smtp_withdrawal(reader, sink, work, private, BOB, "MAIL FROM")
    print("PASS packaged withdrawal before AUTH or RCPT withheld mailbox credentials and recipients", flush=True)


def exercise_smtp_challenge_withdrawal(stage, work):
    with installation(stage, work, packaged=True) as (reader, sink, private, listening), listening():
        exercise_smtp_withdrawal(reader, sink, work, private, ALICE, "AUTH PLAIN")
    print("PASS packaged withdrawal before the SMTP challenge withheld its credential response", flush=True)


def require_startup_refusal(listening, cause):
    try:
        with listening():
            require(False, f"the opted-in reader started with {cause}")
    except ReaderLifecycleError as failure:
        require(failure.outcome == ReaderOutcome.EXITED and failure.exit_status is not None and failure.exit_status > 0,
                f"the opted-in reader did not explicitly refuse startup with {cause}")


def exercise_approval_storage(stage, work):
    with installation(stage, work, packaged=True) as (reader, sink, private, listening):
        state, anchor = work / "approval", work / "anchor"
        key = ApprovalPasskey(work / "checkpoint-passkey.pem")
        with listening():
            sink.require_idle("during initial approval startup")
        previous = shutil.copytree(state, work / "older-approval")
        with listening():
            enroll(reader, sign_in(reader, ALICE, private), key, private)

        for directory in (state, anchor):
            parked = directory.rename(work / ("current-" + directory.name))
            try:
                require_startup_refusal(listening, f"the missing {directory.name} directory")
                require(not directory.exists(), "the reader created an approval directory during startup")
            finally:
                if directory.exists():
                    directory.rename(work / ("unexpected-" + directory.name))
                parked.rename(directory)

        latest = state.rename(work / "current-approval")
        try:
            previous.rename(state)
            require_startup_refusal(listening, "an older approval state and the current anchor")
        finally:
            if state.exists():
                state.rename(previous)
            latest.rename(state)

        with listening():
            remove_passkey(reader, sign_in(reader, ALICE, private), key, private)
            sink.require_idle("after reopening the original current approval state and anchor")
    print("PASS packaged startup refused missing approval directories and an older approval snapshot", flush=True)


def exercise_sent_copy(stage, work, *, reply=None, smtp_reply=MESSAGE_ACCEPTED, share_after_data=False):
    with installation(stage, work, packaged=True, provider_does_not_file_sent=True) as fixture:
        reader, sink, private, listening = fixture
        peers = reader.peers
        key = ApprovalPasskey(work / "sent-passkey.pem")
        smtp_uncertain = smtp_reply != MESSAGE_ACCEPTED
        if smtp_reply == MALFORMED_FINAL_REPLY:
            private.extend(REFUSAL_DETAILS)
        with listening():
            if reply == SentReply.CONFIRM:
                peers.shared_sent.add(BOB.address)
                review = prepare_owner(reader, BOB, password=BOB.password)
                require(not review.controls.offers(SEND_FILE_SENT, "on"),
                        "the operator opt-in offered filing into a shared Sent folder")
                peers.shared_sent.remove(BOB.address)
            handle = enroll(reader, sign_in(reader, ALICE, private), key, private)
            file_sent = reply is not None or smtp_uncertain or share_after_data
            session = connect(reader, ALICE, private, first=True, allow_requests=True, file_sent=file_sent)
            saved = save(reader, session, ALICE, private)
            folder = SENT if file_sent else None
            if reply is not None:
                peers.sent_replies[ALICE.address] = reply
            locator = request_review(reader, session, ALICE, saved, private, sent_folder=folder)
            review_cookie, proof, challenge = rendered_review(reader, ALICE, locator, private, sent_folder=folder)
            approved = decision_fields(proof, challenge["send"], key, handle, "send", private)
            sink.require_idle("before the signed decision for the optional Sent copy")
            require(not peers.sent_attempts, "IMAP attempted to file the message before the signed decision")
            expected = UNCERTAIN if smtp_uncertain else PACKAGED_ACCEPTED
            if reply is not None:
                expected += b" " + SENT_RECEIPTS[reply]
            elif share_after_data:
                expected += b" " + SENT_RECEIPTS[SentReply.REFUSE_LITERAL]

            def accept_message():
                if share_after_data:
                    peers.shared_sent.add(ALICE.address)
                peers.smtp_final_reply.set()

            submit_to_sink(reader, review_cookie, ALICE, approved, sink, expected,
                           final_reply=smtp_reply, before_acceptance=accept_message)
            peers.require_healthy()
            require(peers.sent_attempts == ([ALICE.address] if reply is not None else []),
                    "the reader did not make the one authorized Sent filing attempt")
            if reply in {SentReply.CONFIRM, SentReply.DROP_AFTER_LITERAL}:
                require(len(peers.sent_messages) == 1 and peers.sent_messages[0][0] == ALICE.address,
                        "the approved private message was not handed to its owner's Sent account")
                require_message(peers.sent_messages[0][1], ALICE.address, DRAFT, sent_copy=True)
            else:
                require(not peers.sent_messages, "the reader submitted an unapproved or refused Sent literal")
            require_http_refusal(post_review(reader, review_cookie, approved), private, "replayed Sent decision")
            require_mcp_refusal(reader, session, REQUEST, saved, "repeat send after the Sent decision", private)
            require_draft_intact(reader, session, saved)
            sink.require_idle("after an attempted repeat of the Sent decision")
        with listening():
            if share_after_data:
                peers.shared_sent.remove(ALICE.address)
            renewed = connect(reader, ALICE, private, allow_requests=True, file_sent=file_sent)
            require_mcp_refusal(reader, renewed, REQUEST, saved, "repeat Sent-case send after restart", private)
            require_draft_intact(reader, renewed, saved)
            require(peers.sent_attempts == ([ALICE.address] if reply is not None else []),
                    "restart or replay caused another Sent filing attempt")
        private.append(SENT)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True, help="absolute native stage executable")
    parser.add_argument("--packaged", action="store_true", help="use the production opt-in and private mail link")
    parser.add_argument("--scratch-root", type=Path, default=Path("/tmp"), help="short private Unix socket workspace")
    options = parser.parse_args()
    os.umask(0o077)
    try:
        require(os.getuid() != 0, "run as an unprivileged user")
        stage = binary_path(options.candidate)
        require(options.scratch_root.is_absolute() and options.scratch_root.is_dir(),
                "--scratch-root must be an existing absolute directory")
        with TemporaryDirectory(prefix="pn-send-", dir=options.scratch_root.resolve()) as temporary:
            work = Path(temporary)
            exercise_accepted(stage, work / "accepted", packaged=options.packaged)
            exercise_smtp_refusals(stage, work / "refused", packaged=options.packaged)
            exercise_uncertain(stage, work / "uncertain", packaged=options.packaged)
            exercise_in_flight(stage, work / "in-flight", packaged=options.packaged)
            exercise_unredeemed_withdrawal(stage, work / "unredeemed", packaged=options.packaged)
            if options.packaged:
                exercise_early_smtp_withdrawal(stage, work / "early-smtp")
                exercise_smtp_challenge_withdrawal(stage, work / "smtp-challenge")
                exercise_approval_storage(stage, work / "approval-storage")
                for reply in SentReply:
                    exercise_sent_copy(stage, work / ("sent-" + reply.value), reply=reply)
                exercise_sent_copy(stage, work / "sent-ungranted")
                exercise_sent_copy(stage, work / "smtp-uncertain-with-sent-grant", smtp_reply=None)
                exercise_sent_copy(stage, work / "smtp-malformed-final", smtp_reply=MALFORMED_FINAL_REPLY)
                exercise_sent_copy(stage, work / "sent-newly-shared", share_after_data=True)
                print("PASS packaged Sent copy kept Bcc private and never repeated SMTP or filing", flush=True)
    except PeerRehearsalError as failure:
        print(f"FAIL installed approval rehearsal: {failure.peer_failure.safe_diagnostic()}", file=sys.stderr)
        return 1
    except RehearsalError as failure:
        print(f"FAIL installed approval rehearsal: {failure}", file=sys.stderr)
        return 1
    except Exception as failure:
        print(f"FAIL installed approval rehearsal: {operation_diagnostic(failure)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
