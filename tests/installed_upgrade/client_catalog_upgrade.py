#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Check one installed catalog review per mailbox for client and send-request tools."""

from dataclasses import dataclass, replace
from pathlib import Path
import sys
from time import monotonic
from urllib.parse import parse_qs, urlsplit

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

import mailbox_consent as mail
import reconnect_forms as forms
from client_capabilities import SEND_TOOLS, TOOL, check_card, require_approved_session, require_hidden_send_tools
from draft_creation import CREATE_PATH, DRAFT_TOOLS
from live_events import ConnectionOverviewDetails, open_connection_overview
from mailbox_owners import (
    DRAFT_REQUEST_SEND, DRAFT_SAVE, MailboxOwnerPeers, activate, checkbox_selected, draft_grant, draft_radios,
    existing_draft_choice,
    prepare_owner, reopen_draft, save_draft,
)
from protocol import REDIRECT, Session, cookie, form_query, redirect, require
from renewal_upgrade import ApprovedCode, exchange_code, require_invalid_grant
from tool_review_upgrade import run_upgrade

SEND_PERMISSION = "Allow send requests (sending unavailable)"
BODY_DRAFT_TOOLS = mail.LIST_AND_BODY | DRAFT_TOOLS


@dataclass(frozen=True)
class PreviousApproval:
    session: Session
    unused_code: ApprovedCode
    open_form: mail.Review


def unapproved_before_upgrade(reader, account, session, *, drafts=False):
    review = prepare_owner(reader, account)
    choices = mail.LISTING
    if drafts:
        destination = existing_draft_choice(review, CREATE_PATH)
        choices = {**draft_grant(destination), **mail.BODY}
    approved_at = monotonic()
    status, headers, _ = reader.submit(review, choices)
    query = redirect(status, headers, REDIRECT)
    require(form_query(query, "state") == review.client_state, "pre-upgrade code lost its OAuth state")
    pending = ApprovedCode(form_query(query, "code"), review.verifier, approved_at)
    return PreviousApproval(session, pending, reader.review(account, first=False))


def require_review_before_use(reader, old, *, check_oauth=False):
    mail.require_old_catalog_refusal(reader, old.session)
    require_approved_session(reader, old.session.access, status=401)
    if not check_oauth:
        return
    start = len(reader.peers.events)
    connections = reader.peers.imap_connections
    status, reply = exchange_code(reader, old.unused_code, old.unused_code.verifier)
    require_invalid_grant(status, reply, "pre-upgrade unused authorization code")
    reader.refuse(old.open_form, mail.LISTING, "pre-upgrade consent form", stale=True)
    require(reader.peers.checked_events(start) == [] and reader.peers.imap_connections == connections,
            "old authorization code or form contacted a provider")


def require_catalog_review(review):
    words = " ".join(" ".join(review.controls.text).split()).casefold()
    require("allow access" in words, "new tool catalog did not appear on Allow access")
    require(all(name in words for name in (TOOL, *SEND_TOOLS)),
            "Allow access did not identify all three additions in the same review")


def require_unchecked_send_choice(review):
    require(not checkbox_selected(review, DRAFT_REQUEST_SEND), "send requests were selected without explicit consent")
    words = " ".join(" ".join(review.controls.text).split()).casefold()
    require(all(fragment in words for fragment in ("allow send requests", "passkey", "approv", "exact")),
            "send-request consent did not describe the exact-message and passkey approval boundary")


def require_saved_inbox_choices(review, *, role, body):
    require(checkbox_selected(review, "listing"), f"{role} did not retain inbox listing")
    require(checkbox_selected(review, "body") == body, f"{role} did not retain the message text choice")


def require_saved_draft_choices(review, *, role, destination):
    granted = destination is not None
    require(checkbox_selected(review, "draft-open") == granted, f"{role} did not retain the draft-open choice")
    require(checkbox_selected(review, "draft-save") == granted, f"{role} did not retain the draft-save choice")
    selected = [field["value"] for field in draft_radios(review) if "checked" in field]
    expected = [destination] if granted else []
    require(selected == expected, f"{role} did not retain the exact draft destination choice")


def discover_without_grant(reader, account, review, edits=()):
    start = len(reader.peers.events)
    status, headers, page = forms.post_review(reader, review, "checkAccess", edits)
    require(status == 200 and headers.get("Location") is None,
            "Check folders did not redisplay consent or issued an approval")
    events = reader.peers.checked_events(start)
    require(("imap-personal-list", account.address) in events and
            all(address == account.address for _, address in events) and
            not any(verb in {"imap-create", "imap-append-draft"} for verb, _ in events),
            "Check folders did not stay within the signed-in owner's metadata")
    controls = forms.RenderedConsent(page)
    state = controls.hidden("state")
    csrf = controls.hidden("csrf")
    binding = cookie(headers)
    require(state == review.state and csrf != review.csrf and binding != review.cookie,
            "Check folders did not rotate the proof for the same review")
    return replace(review, controls=controls, state=state, csrf=csrf, cookie=binding)


def open_catalog_review(reader, account, *, role, body):
    review = forms.open_review(reader, account)
    require_saved_inbox_choices(review, role=f"{role} before checking folders", body=body)
    choices = [field for field in review.controls.fields if field.get("name") == DRAFT_REQUEST_SEND]
    require(not any(field.get("type") == "checkbox" and "disabled" not in field for field in choices),
            f"{role} was offered send requests before checking draft destinations")
    prepared = discover_without_grant(reader, account, review)
    require_catalog_review(prepared)
    require_unchecked_send_choice(prepared)
    require_saved_inbox_choices(prepared, role=f"{role} after checking folders", body=body)
    return prepared


def refuse_forged_draft_choice(reader, account):
    review = prepare_owner(reader, account)
    choices = {**draft_grant("create", DRAFT_SAVE), DRAFT_REQUEST_SEND: "on"}
    start = len(reader.peers.events)
    status, headers, _ = reader.submit(review, choices)
    require(400 <= status < 500 and "code" not in parse_qs(urlsplit(headers.get("Location", "")).query),
            "send-request consent without draft read access issued an approval")
    require(not any(verb == "imap-create" for verb, _ in reader.peers.checked_events(start)),
            "forged send-request consent created a draft destination")


def require_connection_send_permission(reader, account, private, *, approved):
    html = open_connection_overview(reader, account, private=private)
    details = ConnectionOverviewDetails(html)
    require(bool(details.articles), "the Connections page did not describe the approved mailbox")
    count = sum(SEND_PERMISSION in permissions or any(SEND_PERMISSION in row for row in rows)
                for permissions, (_, rows) in zip(details.saved_permission_choices(), details.articles, strict=True))
    require(count == int(approved), "Connections did not keep send-request approval on its own mailbox and session")


def exercise(previous, candidate, work):
    runtime, reader = mail.install_runtime(work, previous, peer_type=MailboxOwnerPeers, configure_inbox=False)
    peers = reader.peers
    alice, bob = mail.ALICE, mail.BOB
    private = tuple(value for account in (alice, bob) for value in (
        account.address, account.password, account.subject, account.body,
    ))
    with peers.serve(runtime.relay):
        activate(runtime, previous, peers)
        with runtime.listening(previous):
            review = prepare_owner(reader, alice, password=alice.password)
            alice_session = reader.finish_prepared(alice, review, {**draft_grant("create"), **mail.BODY})
            reader.check_tools(alice_session.access, BODY_DRAFT_TOOLS, client_card=False)
            saved = save_draft(reader, alice_session, alice)
            review = prepare_owner(reader, bob, password=bob.password)
            bob_session = reader.finish_prepared(bob, review, mail.LISTING)
            reader.check_tools(bob_session.access, mail.LIST, client_card=False)
            require(alice_session.access != bob_session.access and alice_session.refresh != bob_session.refresh,
                    "pre-upgrade mailboxes shared credentials")
            old_alice = unapproved_before_upgrade(reader, alice, alice_session, drafts=True)
            old_bob = unapproved_before_upgrade(reader, bob, bob_session)

        with runtime.listening(candidate):
            require_review_before_use(reader, old_alice, check_oauth=True)
            require_review_before_use(reader, old_bob, check_oauth=True)

            review = open_catalog_review(reader, alice, role="First mailbox", body=True)
            destination = existing_draft_choice(review, CREATE_PATH)
            require_saved_draft_choices(review, role="First mailbox after checking folders", destination=destination)
            opt_in = {DRAFT_REQUEST_SEND: True}
            review = discover_without_grant(reader, alice, review, opt_in)
            require_unchecked_send_choice(review)
            require_saved_inbox_choices(review, role="First mailbox after rechecking folders", body=True)
            destination = existing_draft_choice(review, CREATE_PATH)
            require_saved_draft_choices(review, role="First mailbox after rechecking folders", destination=destination)
            alice_session = forms.approve(reader, review, opt_in)
            reader.check_tools(alice_session.access, BODY_DRAFT_TOOLS)
            require_hidden_send_tools(reader, alice_session)
            reopen_draft(reader, alice_session, alice, saved)
            require_review_before_use(reader, old_bob)

            refuse_forged_draft_choice(reader, bob)
            review = open_catalog_review(reader, bob, role="Second mailbox", body=False)
            require_saved_draft_choices(review, role="Second mailbox after checking folders", destination=None)
            bob_session = forms.approve(reader, review)
            reader.check_tools(bob_session.access, mail.LIST)
            alice_inbox = reader.list_message(alice_session.access, alice)
            reader.denied_body(bob_session.access, alice_inbox)
            reader.unavailable_draft(bob_session, saved["reference"])
            check_card(reader, bob_session, private=private, malformed=True)
            require_hidden_send_tools(reader, bob_session)
            require_connection_send_permission(reader, alice, private, approved=True)
            require_connection_send_permission(reader, bob, private, approved=False)
            alice_session = reader.refresh(alice_session)
            bob_session = reader.refresh(bob_session)

        with runtime.listening(candidate):
            alice_session = reader.refresh(alice_session)
            bob_session = reader.refresh(bob_session)
            reader.check_tools(alice_session.access, BODY_DRAFT_TOOLS)
            reader.check_tools(bob_session.access, mail.LIST)
            reopen_draft(reader, alice_session, alice, saved)
            for session in (alice_session, bob_session):
                check_card(reader, session, private=private)
                require_hidden_send_tools(reader, session)
            require_connection_send_permission(reader, alice, private, approved=True)
            require_connection_send_permission(reader, bob, private, approved=False)
            review = prepare_owner(reader, alice)
            require_unchecked_send_choice(review)
            reader.decline(review)
            require_review_before_use(reader, old_alice)
            require_review_before_use(reader, old_bob)
    print("PASS two previous mailboxes reviewed the complete catalog once and retained their scopes", flush=True)
    print("PASS installed card, forged consent and disabled sending across renewal and restart", flush=True)


if __name__ == "__main__":
    sys.exit(run_upgrade(exercise, description=__doc__, label="Client capabilities catalog upgrade", scratch_prefix="pct-"))
