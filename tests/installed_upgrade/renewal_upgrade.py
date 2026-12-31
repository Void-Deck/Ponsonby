#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise pre-upgrade OAuth codes and grants across an installed reader replacement."""

import argparse
from dataclasses import dataclass
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

import mailbox_consent as mail
import reconnect_forms as forms
from protocol import RehearsalError, Session
from renewable_access import (
    INTERACTIVE,
    OFFLINE,
    CheckFailed,
    request_refresh,
    require,
    require_access,
    require_renewable,
    rotate,
    token_request,
)


OFFLINE_SCOPE = f"{INTERACTIVE} {OFFLINE}"
CODE_SECONDS = 60


@dataclass(frozen=True)
class ApprovedCode:
    value: str
    verifier: str
    approval_started: float


@dataclass(frozen=True)
class PredecessorGrants:
    interactive_access: str
    spent_code: ApprovedCode
    renewable: Session
    unspent_code: ApprovedCode


def approve_code(reader, account, scope, *, first=False):
    with patch.object(mail, "SCOPE", scope):
        review = forms.open_review(reader, account, first=first)
    choices = {"listing": True}
    if first:
        choices["password"] = account.password
    approval_started = monotonic()
    try:
        query = forms.review_result(reader, review, "allow", choices)
    except (forms.JourneyFailure, RehearsalError) as failure:
        role = "original" if account == mail.HOLDER else "additional"
        grant = "interactive" if scope == INTERACTIVE else "offline"
        raise CheckFailed(f"Predecessor {role} mailbox {grant} approval: {failure}") from None
    return ApprovedCode(mail.form_query(query, "code"), review.verifier, approval_started)


def exchange_code(reader, code, verifier):
    status, tokens = token_request(reader, {
        "grant_type": "authorization_code",
        "code": code.value,
        "code_verifier": verifier,
        "redirect_uri": mail.REDIRECT,
    })
    # Stop if wall-time test evidence could overlap expiry at whole-second precision.
    require(monotonic() - code.approval_started < CODE_SECONDS - 1,
            "The fixture missed the predecessor's authorization code window")
    return status, tokens


def receive_code_grant(reader, code, scope, operation):
    status, tokens = exchange_code(reader, code, code.verifier)
    require(status == 200, f"{operation} could not exchange its authorization code")
    returned_scope = tokens.get("scope", scope)
    require(isinstance(returned_scope, str) and set(returned_scope.split()) == set(scope.split()),
            f"{operation} returned different permissions")
    return tokens


def require_invalid_grant(status, tokens, operation):
    require(status == 400 and tokens.get("error") == "invalid_grant" and
            "access_token" not in tokens and "refresh_token" not in tokens,
            f"{operation} did not refuse the grant")


def issue_before_upgrade(reader, account):
    interactive = approve_code(reader, account, INTERACTIVE, first=account != mail.HOLDER)
    tokens = receive_code_grant(reader, interactive, INTERACTIVE, "Predecessor interactive grant")
    require("refresh_token" not in tokens, "Predecessor interactive grant issued a refresh credential")
    access = require_access(tokens, "Predecessor interactive grant")
    reader.list_message(access, account)

    spent = approve_code(reader, account, OFFLINE_SCOPE)
    tokens = receive_code_grant(reader, spent, OFFLINE_SCOPE, "Predecessor offline grant")
    session = require_renewable(tokens, "Predecessor offline grant")
    reader.list_message(session.access, account)
    return PredecessorGrants(access, spent, session, approve_code(reader, account, OFFLINE_SCOPE))


def check_after_upgrade(reader, account, grants):
    status, tokens = request_refresh(reader, grants.interactive_access)
    require_invalid_grant(status, tokens, "Refreshing the predecessor interactive bearer")
    reader.list_message(grants.interactive_access, account)

    code = grants.spent_code
    first = "B" if code.verifier.startswith("A") else "A"
    status, tokens = exchange_code(reader, code, first + code.verifier[1:])
    require_invalid_grant(status, tokens, "Replaying the predecessor code with the wrong verifier")

    reader.list_message(grants.renewable.access, account)
    renewed = rotate(reader, grants.renewable, client_card=False)
    reader.list_message(renewed.access, account)

    tokens = receive_code_grant(reader, grants.unspent_code, OFFLINE_SCOPE, "Predecessor unspent offline grant")
    unspent_family = require_renewable(tokens, "Predecessor unspent offline grant")
    reader.list_message(unspent_family.access, account)

    status, tokens = exchange_code(reader, code, code.verifier)
    require_invalid_grant(status, tokens, "Replaying the predecessor code with its correct verifier")
    reader.expect_revoked(renewed)

    # The replay must not revoke a different family from the same mailbox.
    survivor = rotate(reader, unspent_family, client_card=False)
    reader.list_message(survivor.access, account)


def exercise(candidate, previous, work):
    runtime, reader = mail.install_runtime(work, previous, legacy=True)
    require(runtime.installed(previous, "enable-multi-mailbox") == {"status": "multi-mailbox-enabled"},
            "Predecessor could not enable additional mailboxes")
    accounts = (("original", mail.HOLDER), ("additional", mail.BOB))

    with reader.peers.serve(runtime.relay):
        with runtime.listening(previous):
            grants = [issue_before_upgrade(reader, account) for _, account in accounts]

        with runtime.listening(candidate):
            for (role, account), issued in zip(accounts, grants, strict=True):
                try:
                    check_after_upgrade(reader, account, issued)
                except (CheckFailed, RehearsalError) as failure:
                    raise CheckFailed(f"{role} mailbox: {failure}") from None

            for role, account in accounts:
                try:
                    review = forms.open_interactive_review(reader, account)
                    forms.expect_renewal_choice(review, selected=False)
                except (RehearsalError, forms.JourneyFailure) as failure:
                    raise CheckFailed(f"{role} mailbox after required-only renewal: {failure}") from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True, help="Absolute native target with the same historical catalog, before the capabilities card")
    parser.add_argument("--previous", required=True, help="Absolute prior native stage with fixed offline renewal")
    parser.add_argument("--scratch-root", required=True, type=Path)
    options = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Run the installed renewal upgrade rehearsal as a non-root user")
    os.umask(0o077)
    try:
        candidate = mail.binary_path(options.candidate)
        previous = mail.binary_path(options.previous)
        require(not os.path.samefile(candidate, previous), "Pass two distinct native stage files")
        with TemporaryDirectory(prefix="pru-", dir=options.scratch_root) as temporary:
            exercise(candidate, previous, Path(temporary))
    except (CheckFailed, RehearsalError) as failure:
        print(f"Renewal upgrade rehearsal failed: {failure}", file=sys.stderr)
        return 1
    except Exception as failure:
        print(f"Renewal upgrade fixture failed ({type(failure).__name__})", file=sys.stderr)
        return 1
    print("Predecessor grants, unspent code exchange and authenticated replay passed for both mailboxes.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
