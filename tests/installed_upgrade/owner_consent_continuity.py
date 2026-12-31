#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Open an activated 0.3.1 mailbox grant using the candidate stage."""

from argparse import ArgumentParser
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

from client_capabilities import require_approved_session
from draft_creation import DRAFT_CHOICE, DRAFT_TOOLS, picked, require_create_attempts
from mailbox_consent import binary_path, install_runtime, require_old_catalog_refusal
from mailbox_folders import DRAFT_PATH
from mailbox_owner_peers import ExistingOwnerDraftPeers
from mailbox_owners import (
    BODY, LEGACY_DRAFT_BOTH, activate, checkbox_selected, draft_grant, draft_radios,
    existing_draft_choice, prepare_owner, reopen_draft, save_draft,
)
from mailbox_peers import BOB
from protocol import RehearsalError, TOOLS, require


def check_retained_approval(reader, session, reference, saved, *, client_card):
    reader.check_tools(session.access, TOOLS | DRAFT_TOOLS, client_card=client_card)
    reader.message_body(session.access, reference, BOB)
    reopen_draft(reader, session, BOB, saved)


def exercise_continuity(previous, candidate, work, *, historical_catalog):
    runtime, reader = install_runtime(work, previous, peer_type=ExistingOwnerDraftPeers, configure_inbox=False)
    peers = reader.peers
    with peers.serve(runtime.relay):
        activate(runtime, previous, peers)
        with runtime.listening(previous):
            _, review = reader.prepare(BOB, password=BOB.password, metadata="imap-personal-list")
            require(review.controls.offers(DRAFT_CHOICE, LEGACY_DRAFT_BOTH),
                    "the 0.3.1 stage did not offer its combined private draft choice")
            session = reader.finish_prepared(BOB, review, {**picked(LEGACY_DRAFT_BOTH), **BODY})
            reader.check_tools(session.access, TOOLS | DRAFT_TOOLS, client_card=False)
            reference = reader.list_message(session.access, BOB)
            reader.message_body(session.access, reference, BOB)
            saved = save_draft(reader, session, BOB)

        activate(runtime, candidate, peers)
        with runtime.listening(candidate):
            if not historical_catalog:
                require_old_catalog_refusal(reader, session)
                require_approved_session(reader, session.access, status=401)
            review = prepare_owner(reader, BOB)
            destination = existing_draft_choice(review, DRAFT_PATH, offers_creation=True)
            require(checkbox_selected(review, "draft-save") and checkbox_selected(review, "draft-open") and
                    [field["value"] for field in draft_radios(review) if "checked" in field] == [destination],
                    "the candidate did not restore the draft choices approved on 0.3.1")
            if historical_catalog:
                reader.decline(review)
            else:
                session = reader.finish_prepared(BOB, review, {**draft_grant(destination), **BODY})
            check_retained_approval(reader, session, reference, saved, client_card=not historical_catalog)
            successor = reader.refresh(session)
            check_retained_approval(reader, successor, reference, saved, client_card=not historical_catalog)
        require_create_attempts(peers)
    print("PASS activated 0.3.1 installation retained its draft, message and consent choices", flush=True)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--previous", required=True, help="absolute native 0.3.1 ponsonby-stage")
    parser.add_argument("--candidate", required=True, help="absolute candidate native ponsonby-stage")
    parser.add_argument("--historical-catalog", action="store_true",
                        help="require same-catalog token continuity with a prior candidate without the card")
    parser.add_argument("--scratch-root", type=Path, default=Path("/tmp"))
    args = parser.parse_args()
    os.umask(0o077)
    require(os.getuid() != 0, "run as a non-root user")
    previous, candidate = binary_path(args.previous), binary_path(args.candidate)
    require(previous != candidate, "continuity requires two distinct stages")
    with TemporaryDirectory(prefix="pon-owner-", dir=args.scratch_root.resolve(strict=True)) as work:
        exercise_continuity(previous, candidate, Path(work), historical_catalog=args.historical_catalog)


if __name__ == "__main__":
    try:
        main()
    except RehearsalError as error:
        raise SystemExit(f"FAIL: {error}") from None
