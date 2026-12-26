#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise consent and renewal after real 600-second access expiry."""

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from time import sleep, time
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

import mailbox_consent as mail
import oauth_diagnostics as diagnostics
from protocol import Session, form_query
import reconnect_forms as forms
from remember_choices import (
    BROAD_INBOX,
    BROAD_TOOLS,
    INBOX_REVIEW_BOXES,
    INBOX_SELECT,
    SEARCH_CALL,
    check_password_blank,
    checked,
    selected,
)
from renewable_access import (
    ACCESS_SECONDS,
    INTERACTIVE,
    CheckFailed,
    mcp_challenge,
    require,
    require_access,
    token_request,
)


def authorize_interactive(reader, account, choices, *, first):
    with patch.object(mail, "SCOPE", INTERACTIVE):
        review = reader.review(account, first=first)
    status, headers, _ = reader.submit(review, choices)
    query = mail.redirect(status, headers, mail.REDIRECT)
    status, tokens = token_request(reader, {
        "grant_type": "authorization_code",
        "code": mail.form_query(query, "code"),
        "redirect_uri": mail.REDIRECT,
        "code_verifier": review.verifier,
    })
    require(status == 200, "Interactive authorization code exchange failed")
    require("refresh_token" not in tokens, "Interactive authorization issued a refresh token")
    require(
        tokens.get("scope", INTERACTIVE) == INTERACTIVE,
        "Interactive authorization returned a different scope",
    )
    return require_access(tokens, "Interactive authorization")


def expect_expired_bearer(stage, work, root, reader, access):
    output = work / "watch-expired-bearer.jsonl"
    began_at = int(time())
    request_headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                       "MCP-Protocol-Version": "2025-11-25"}
    body = b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
    with forms.phase('Close the private expiry watch'), ExitStack() as watch:
        with forms.phase('Start the private expiry watch'):
            process = watch.enter_context(diagnostics.watch(stage, root, output, "4"))
        with forms.phase('Check the anonymous MCP challenge'):
            status, headers, _ = mail.request(reader.mcp, "POST", "/mcp", headers=request_headers, body=body)
            require(status == 401, "anonymous MCP request did not return 401")
            anonymous = mcp_challenge(headers)
        with forms.phase('Check the expired bearer MCP challenge'):
            status, headers, _ = mail.request(
                reader.mcp, "POST", "/mcp", headers={**request_headers, "Authorization": "Bearer " + access},
                body=body,
            )
            require(status == 401, "expired bearer did not return 401")
            expired = mcp_challenge(headers)
            require(expired.get("error") == "invalid_token", "expired bearer challenge omitted invalid_token")
            require(expired.get("resource_metadata") == anonymous.get("resource_metadata"),
                    "expired bearer challenge changed the protected-resource metadata URL")
        with forms.phase('Read the timed-out OAuth watch'):
            records = diagnostics.finish_watch(process, output, "timeout")
        with forms.phase('Verify the single expired-bearer watch event'):
            diagnostics.assert_events(records, [diagnostics.outcome("mcp", 401, "expired")], began_at)


def restored_holder_review(reader):
    review = forms.open_interactive_review(reader, mail.HOLDER)
    forms.expect_renewal_choice(review, selected=False)
    require(selected(review, INBOX_SELECT) == mail.FIELD_SEARCH[INBOX_SELECT],
            "The last exchanged holder approval did not restore INBOX subject search")
    check_password_blank(review)
    return review


def exercise(stage, previous, work):
    with forms.phase('Prepare the disposable installed fixture'):
        runtime, reader = mail.install_runtime(
            work, stage, legacy=True, search=True, read_state=True, peer_type=forms.ReconnectSearchPeers,
        )
    holder = mail.HOLDER
    additional = mail.ALICE
    other = mail.BOB
    prior_stage = previous if previous is not None else stage

    with forms.phase('Run the disposable mail peers'), reader.peers.serve(runtime.relay):
        with forms.phase('Verify original holder subject search before activation'), runtime.listening(prior_stage):
            holder_access = authorize_interactive(reader, holder, mail.FIELD_SEARCH, first=False)
            reader.list_message(holder_access, holder)
            reader.search(Session(holder_access, None), holder, "subject", holder.subject)

        with forms.phase('Enable additional mailboxes on the stopped installation'):
            require(
                runtime.installed(stage, "enable-multi-mailbox") == {"status": "multi-mailbox-enabled"},
                "The stopped legacy fixture did not enable additional mailboxes",
            )

        with forms.phase('Issue and verify both additional mailbox sessions'), runtime.listening(stage):
            additional_access = authorize_interactive(
                reader, additional, {**BROAD_INBOX, "password": additional.password}, first=True
            )
            reader.check_tools(additional_access, BROAD_TOOLS)
            review = forms.open_interactive_review(reader, other, first=True)
            forms.expect_renewal_choice(review, selected=False)
            renewable = forms.approve_interactive_renewal(reader, review, {
                "password": other.password, "listing": True, "renew": True,
            })
            reader.check_tools(renewable.access, mail.LIST)

        delay = ACCESS_SECONDS + 2
        print(f"Two interactive sessions and one renewable session verified. Waiting {delay} seconds.", flush=True)
        sleep(delay)

        with forms.phase('Run the reader after token expiry'), runtime.listening(stage):
            expect_expired_bearer(stage, work, runtime.install.data, reader, renewable.access)
            with forms.phase('Check the rendered renewal choice after expiry'):
                forms.expect_renewal_choice(forms.open_interactive_review(reader, other), selected=True)
            with forms.phase('Rotate the renewable credential after access expiry'):
                renewed = forms.refresh_interactive(reader, renewable)
            with forms.phase('Verify listing and search refusal on the renewed session'):
                reader.check_tools(renewed.access, mail.LIST)
                reader.list_message(renewed.access, other)
                reader.denied_call(renewed, "search_messages", SEARCH_CALL)

            # A separate sign-in and exchange let the normal session lifecycle retire expired grants.
            with forms.phase('Retire expired grants through a separate sign-in and exchange'):
                latest = reader.connect_mailbox(other, mail.LISTING)
                reader.check_tools(latest.access, mail.LIST)
            with forms.phase('Reject the two expired nonrenewable bearers'):
                reader.rpc(holder_access, "tools/list", status=401)
                reader.rpc(additional_access, "tools/list", status=401)

            with forms.phase('Verify the additional mailbox choices after expiry'):
                additional_review = forms.open_interactive_review(reader, additional)
                forms.expect_renewal_choice(additional_review, selected=False)
                require(
                    selected(additional_review, INBOX_SELECT) == mail.FULL_SEARCH[INBOX_SELECT],
                    "The expired additional mailbox grant did not restore INBOX full search",
                )
                for name in INBOX_REVIEW_BOXES:
                    require(checked(additional_review, name), f"The expired grant did not restore {name}")
                check_password_blank(additional_review)
                reader.rpc(additional_access, "tools/list", status=401)

            with forms.phase('Restore holder search choices after expiry'):
                review = restored_holder_review(reader)
            with forms.phase('Approve expired holder choices without exchanging the code'):
                code_redirect = forms.review_result(reader, review, 'allow')
                form_query(code_redirect, 'code')
                reader.rpc(holder_access, 'tools/list', status=401)

        with forms.phase('Run the reader after an unexchanged approval'), runtime.listening(stage):
            with forms.phase('Restore holder search choices after restart'):
                review = restored_holder_review(reader)
            with forms.phase('Exchange a new nonrenewable approval after restart'):
                tokens = forms.exchange_interactive(reader, review)
                require('refresh_token' not in tokens, 'Reapproval changed the connection to renewable')
                access = require_access(tokens, 'Approval after the reader restarted')
            with forms.phase('Verify restored search and reject the old bearer'):
                forms.expect_subject_search(reader, Session(access, None), holder, allowed=True)
                reader.rpc(holder_access, 'tools/list', status=401)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True, type=mail.binary_path)
    parser.add_argument(
        "--previous",
        type=mail.binary_path,
        help="Fixture-compatible prior stage with INBOX field search and interactive-only consent",
    )
    parser.add_argument("--scratch-root", required=True, type=Path)
    options = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Run the installed consent test as a non-root user")
    os.umask(0o077)

    try:
        with TemporaryDirectory(prefix="pce-", dir=options.scratch_root) as temporary:
            exercise(options.candidate, options.previous, Path(temporary))
    except (CheckFailed, forms.JourneyFailure) as failure:
        print(f"Consent expiry rehearsal failed: {failure}", file=sys.stderr)
        return 1
    except Exception as failure:
        print(f"Consent expiry fixture failed ({type(failure).__name__})", file=sys.stderr)
        return 1
    print("Expired interactive choices were restored without access. Renewable access rotated with listing only.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
