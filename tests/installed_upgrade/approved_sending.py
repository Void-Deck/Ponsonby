#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Rehearse one installed browser-approved send to a fictional loopback SMTP sink."""

from argparse import ArgumentParser
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import socket
import sys
from tempfile import TemporaryDirectory
from threading import Barrier, Event
from urllib.parse import urlencode, urlsplit

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

from approval_passkey import ApprovalPasskey, b64, json_bytes
from approval_smtp_sink import ApprovalSmtpSink, DataReplyGate, PASSWORD, credentials
from client_capabilities import MIME, SEND_TOOLS, raw_call, rpc_response
from mailbox_consent import binary_path, install_runtime
from mailbox_owner_peers import ExistingOwnerDraftPeers
from mailbox_owners import (
    DRAFT_REQUEST_SEND, activate, checkbox_selected, draft_choices, draft_grant, existing_draft_choice, prepare_owner,
)
from mailbox_peers import ALICE, BOB
from protocol import (
    ISSUER, MAILCOW, UPSTREAM_SECRET, PeerRehearsalError, RehearsalError, cookie, form_query, redirect, request, require,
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
DECLINED = b"Declined. The draft remains in the Outbox."
UNCERTAIN = b"Delivery could not be confirmed. Do not send again."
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


def sign_in(reader, mailbox, private):
    start = len(reader.peers.events)
    status, headers, _ = request(reader.issuer, "GET", CONNECTIONS, headers={"Host": HOST})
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


def connect(reader, account, private, *, first=False, allow_requests=False):
    review = prepare_owner(reader, account, password=account.password if first else None)
    offers_creation = "create" in draft_choices(review)
    destination = existing_draft_choice(review, reader.peers.draft_path, offers_creation=offers_creation)
    require(not checkbox_selected(review, DRAFT_REQUEST_SEND), "send requests were selected before explicit consent")
    choices = draft_grant(destination)
    if allow_requests:
        choices[DRAFT_REQUEST_SEND] = "on"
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


def request_review(reader, session, sender, saved, private):
    reply = reader.rpc(session.access, "tools/call", {"name": REQUEST, "arguments": saved})
    require(reply.get("isError") is not True, "granted holder could not request a review")
    review = json.loads(reply["_meta"]["ponsonby/review"])
    locator = review.get("nonce")
    require(isinstance(locator, str) and re.fullmatch("[0-9a-f]{64}", locator),
            "request did not produce a private review locator")
    private.append(locator)
    require(review.get("from") == sender.address, "private card showed the wrong sender")
    for field in ("to", "cc", "bcc", "subject"):
        require(review.get(field) == DRAFT[field], f"private card showed the wrong {field}")
    require(review["body"].replace("\r\n", "\n").removesuffix("\n") == DRAFT["body"],
            "private card showed the wrong draft body")
    public = {field: value for field, value in reply.items() if field != "_meta"}
    require_private(json_bytes(public), (*private, sender.address), "MCP model-visible review result")
    visible = " ".join(entry.get("text", "") for entry in public.get("content", []))
    require(re.search(r"\bpending\b", visible, re.IGNORECASE), "MCP did not report the pending review")
    return locator


def post_review(reader, cookie, fields, *, origin=ISSUER, on_sent=None):
    return request(reader.issuer, "POST", REVIEW,
                   headers={**browser_headers(cookie), "Origin": origin}, form=fields, on_sent=on_sent)


def rendered_review(reader, sender, locator, private):
    return parse_review(post_review(reader, None, {"locator": locator}), sender, locator, private)


def parse_review(reply, sender, locator, private):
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
    gate = DataReplyGate()
    competing_sent = Event()
    with ThreadPoolExecutor(max_workers=3) as executor:
        smtp = executor.submit(sink.receive_message, ALICE.address, DRAFT, gate=gate)
        first = executor.submit(post_review, reader, cookie, approved)
        try:
            gate.wait_for_data()
            second = executor.submit(post_review, reader, cookie, competing,
                                     on_sent=lambda _: competing_sent.set())
            require(competing_sent.wait(gate.remaining()), "the competing signed decision was not sent before 354")
        finally:
            gate.release_reply.set()
        smtp.result()
        gate.require_timely_reply()
        require_receipt(first.result(), ACCEPTED)
        require_http_refusal(second.result(), private, "overlapping signed decision", allow_busy=True)
    sink.require_idle("after overlapping signed decisions")


def submit_to_sink(reader, cookie, sender, approved, sink, expected, *, final_reply=True):
    with ThreadPoolExecutor(max_workers=1) as executor:
        smtp = executor.submit(sink.receive_message, sender.address, DRAFT, final_reply=final_reply)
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
def installation(stage, work):
    work.mkdir(mode=0o700)
    state, anchor = work / "approval", work / "anchor"
    state.mkdir(mode=0o700)
    anchor.mkdir(mode=0o700)
    runtime, reader = install_runtime(work, stage, configure_inbox=False, peer_type=ExistingOwnerDraftPeers)
    reader.peers.created.update((ALICE.address, BOB.address))
    result_stdout(runtime.command(stage, "initialize-approval-rehearsal", str(state), str(anchor)),
                  "initialize private approval rehearsal state")
    private = [*PRIVATE_MESSAGE, ALICE.password, BOB.password, PASSWORD, reader.client_secret, UPSTREAM_SECRET,
               b64encode(credentials(ALICE.address)).decode("ascii"),
               b64encode(credentials(BOB.address)).decode("ascii")]
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener, (work / "reader.log").open("w+b") as log:
        sink = ApprovalSmtpSink(listener, reader.peers.context)
        environment = {name: value for name, value in os.environ.items() if not name.startswith("PONSONBY_")}
        environment.update(PONSONBY_REHEARSE_APPROVAL_STATE=str(state), PONSONBY_REHEARSE_APPROVAL_ANCHOR=str(anchor),
                           PONSONBY_REHEARSE_SMTP_PORT=str(sink.port))

        def listening():
            return runtime.listening(stage, environment=environment, stdout=log, stderr=log)

        with reader.peers.serve(runtime.relay):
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


def exercise_accepted(stage, work):
    with installation(stage, work) as (reader, sink, private, listening):
        alice_key = ApprovalPasskey(work / "alice-passkey.pem")
        bob_key = ApprovalPasskey(work / "bob-passkey.pem")
        with listening():
            unpaired = connect(reader, ALICE, private, first=True, allow_requests=True)
            saved = save(reader, unpaired, ALICE, private)
            require_hidden_tools(reader, unpaired, saved, private)
            alice_handle = enroll(reader, sign_in(reader, ALICE, private), alice_key, private)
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


def exercise_uncertain(stage, work):
    with installation(stage, work) as (reader, sink, private, listening):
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
            submit_to_sink(reader, review_cookie, BOB, approved, sink, UNCERTAIN, final_reply=False)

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


def exercise_withdrawal_before_data(reader, sink, work, private):
    key = ApprovalPasskey(work / "withdraw-during-smtp-passkey.pem")
    handle = enroll(reader, sign_in(reader, BOB, private), key, private)
    session = connect(reader, BOB, private, first=True, allow_requests=True)
    saved = save(reader, session, BOB, private)
    locator = request_review(reader, session, BOB, saved, private)
    review_cookie, proof, challenge = rendered_review(reader, BOB, locator, private)
    approved = decision_fields(proof, challenge["send"], key, handle, "send", private)
    gate = DataReplyGate()
    with ThreadPoolExecutor(max_workers=2) as executor:
        smtp = executor.submit(sink.receive_no_data, BOB.address, DRAFT, gate)
        decision = executor.submit(post_review, reader, review_cookie, approved)
        try:
            gate.wait_for_data()
            reader.revoke(session)
        finally:
            gate.release_reply.set()
        smtp.result()
        gate.require_timely_reply()
        reply = decision.result()
        require_http_refusal(reply, private, "SMTP submission with a withdrawn grant")
        status, headers, body = reply
        require(status == 403 and headers.get_content_type() == "text/plain" and
                body.startswith(b"No message was delivered."),
                "withdrawal during SMTP did not return definitive non-submission")
    sink.require_idle("after the in-flight withdrawal")
    require_http_refusal(post_review(reader, review_cookie, approved), private,
                         "replayed decision after in-flight withdrawal", allow_busy=True)
    remaining = connect(reader, BOB, private)
    require_draft_intact(reader, remaining, saved)
    sink.require_idle("after attempting to replay the withdrawn submission")


def exercise_unredeemed_withdrawal(stage, work):
    with installation(stage, work) as (reader, sink, private, listening), listening():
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


def exercise_in_flight(stage, work):
    with installation(stage, work) as (reader, sink, private, listening), listening():
        exercise_changed_draft(reader, sink, work, private)
        exercise_withdrawal_before_data(reader, sink, work, private)
    print("PASS installed stale draft and held SMTP grant withdrawal suppressed submission", flush=True)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True, help="absolute native stage built with approval-rehearsal")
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
            exercise_accepted(stage, work / "accepted")
            exercise_uncertain(stage, work / "uncertain")
            exercise_in_flight(stage, work / "in-flight")
            exercise_unredeemed_withdrawal(stage, work / "unredeemed")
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
