# SPDX-License-Identifier: AGPL-3.0-only
"""Rehearse upgrade and stopped rollback of a fresh, server-wide rc.3 installation."""

from argparse import ArgumentParser
from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import re
import shutil
import stat
from subprocess import TimeoutExpired
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

from check_migration import DIRECTORIES, snapshot
import mailbox_consent as consent
from mailbox_peers import ALICE, BOB
from protocol import REDIRECT, Account, RehearsalError, Session, TOOLS, form_query, redirect, require
from renewable_access import (
    CheckFailed, INTERACTIVE, discover_scope, refuse_refresh, require_access, token_request,
)


LIST_ONLY = frozenset({"list_messages"})
EXPECTED_LIST_FIELDS = ["subject"]


@dataclass(frozen=True)
class InboxApproval:
    account: Account
    session: Session
    reference: str


def verify_owner(runtime, stage, phase):
    verified = runtime.installed(stage, "verify-upgrade")
    require(verified.get("status") == "verified" and verified.get("consent") == "unchanged",
            f"{phase}: offline upgrade check did not confirm unchanged consent")
    doctor = runtime.installed(stage, "doctor-local")
    require(doctor.get("listEnabled") is True and doctor.get("plainTextBody") is True,
            f"{phase}: local doctor did not confirm both installed inbox grants")
    grant = runtime.installed(stage, "inbox-access", "--status")
    revision = grant.get("revision")
    require(isinstance(revision, str) and re.fullmatch(r"[0-9a-f]{32}", revision),
            f"{phase}: operator grant revision is missing")
    require(grant.get("listEnabled") is True and grant.get("plainTextBody") is True and
            grant.get("listFields") == EXPECTED_LIST_FIELDS,
            f"{phase}: installed inbox grants differ from the configured ceiling")
    require(not grant.get("searchFields") and grant.get("fullTextSearch", False) is False,
            f"{phase}: upgrade enabled an unconfigured search grant")
    return revision


@contextmanager
def listening(runtime, stage, reader):
    with reader.peers.serve(runtime.relay):
        with runtime.listening(stage):
            yield
    for socket_name in ("https.sock", "imaps.sock"):
        path = runtime.relay / socket_name
        require(stat.S_ISSOCK(path.lstat().st_mode), "synthetic relay listener was replaced")
        path.unlink()


def establish_inbox(reader, account, *, body):
    review = reader.review(account, first=True)
    require(review.controls.offers("listing", "on") and review.controls.offers("body", "on"),
            "fresh rc.3 consent did not offer the installed inbox choices")
    choices = {**consent.LISTING, **(consent.BODY if body else {})}
    session = reader.connect_mailbox(account, choices, review=review, password=account.password)
    return InboxApproval(account, session, reader.list_message(session.access, account))


def check_inboxes(reader, full, limited, *, full_session, limited_session, client_card=True):
    start = len(reader.peers.events)
    reader.check_tools(full_session.access, TOOLS, client_card=client_card)
    reader.check_tools(limited_session.access, LIST_ONLY, client_card=client_card)
    require(reader.peers.checked_events(start) == [], "tool discovery contacted a synthetic provider")

    reader.message_body(full_session.access, full.reference, full.account)
    reader.list_message(limited_session.access, limited.account)
    reader.denied_body(full_session.access, limited.reference)
    reader.denied_body(limited_session.access, limited.reference)
    reader.denied_body(limited_session.access, full.reference)


def approve_without_renewal(reader, account):
    with patch.object(consent, "SCOPE", INTERACTIVE):
        review = reader.review(account, first=False)
    renewal = [field for field in review.controls.fields
               if field.get("name") == "renew" and field.get("type") == "checkbox"]
    require(len(renewal) == 1 and "checked" not in renewal[0] and "disabled" not in renewal[0],
            "a prior required offline grant changed the optional renewal default")

    status, headers, _ = reader.submit(review, consent.LISTING)
    callback = redirect(status, headers, REDIRECT)
    require(form_query(callback, "state") == review.client_state,
            "interactive consent did not return the original OAuth state")
    status, tokens = token_request(reader, {
        "grant_type": "authorization_code",
        "code": form_query(callback, "code"),
        "code_verifier": review.verifier,
        "redirect_uri": REDIRECT,
    })
    require(status == 200, "interactive-only upgrade approval could not exchange its code")
    require("refresh_token" not in tokens, "interactive-only approval silently enabled renewal")
    require(tokens.get("scope", INTERACTIVE) == INTERACTIVE, "interactive-only grant changed scope")
    return require_access(tokens, "Interactive-only post-upgrade grant")


def check_expanded_approval(reader, full, limited, full_session):
    session = reader.connect_mailbox(limited.account, {**consent.LISTING, **consent.BODY})
    reader.check_tools(session.access, TOOLS)
    reader.message_body(session.access, limited.reference, limited.account)
    # Both callers have body access for their own inbox and the fixture uses the same UID.
    reader.denied_body(session.access, full.reference)
    reader.denied_body(full_session.access, limited.reference)
    return session


def directory_identity(path):
    metadata = path.stat()
    return metadata.st_dev, metadata.st_ino


def backup_tree(source, backup, mount_names=()):
    baseline = snapshot(source)
    mount_paths = (Path("."), *(Path(name) for name in mount_names))
    directories = {entry: directory_identity(source / entry) for entry in mount_paths}
    shutil.copytree(source, backup)
    require(snapshot(backup) == baseline, "stopped backup differs in file names, contents or permissions")
    return baseline, directories


def verify_directories(root, directories):
    for entry, expected in directories.items():
        path = root / entry
        require(stat.S_ISDIR(path.lstat().st_mode) and directory_identity(path) == expected,
                "the original installed directories did not stay in place")


def restore_tree(destination, backup, baseline, directories):
    require(snapshot(backup) == baseline, "stopped backup changed before restoration")
    current = snapshot(destination)
    verify_directories(destination, directories)

    removed = current.keys() - baseline.keys()
    removed.update(
        entry for entry in current.keys() & baseline.keys()
        if (current[entry][3] is None) != (baseline[entry][3] is None)
    )
    for entry in sorted(removed, key=lambda path: len(path.parts), reverse=True):
        target = destination / entry
        if current[entry][3] is None:
            target.rmdir()
        else:
            target.unlink()

    for entry in sorted(baseline, key=lambda path: len(path.parts)):
        record = baseline[entry]
        if current.get(entry) == record:
            continue
        mode, _uid, _gid, contents = record
        target = destination / entry
        if contents is None:
            target.mkdir(exist_ok=True)
            target.chmod(mode)
        else:
            if entry in current and entry not in removed:
                target.unlink()
            shutil.copy2(backup / entry, target)

    require(snapshot(destination) == baseline, "restored file names, contents or permissions differ")
    verify_directories(destination, directories)


def exercise(previous, candidate, work):
    runtime, reader = consent.install_runtime(work, previous, legacy=False)
    installed = runtime.install
    require(not (installed.data / "reader" / "imap-password").exists(),
            "fresh enrollment must not have an original mailbox credential mount")
    grant_revision = verify_owner(runtime, previous, "rc.3 baseline")

    with listening(runtime, previous, reader):
        full = establish_inbox(reader, ALICE, body=True)
        limited = establish_inbox(reader, BOB, body=False)
        require(full.reference != limited.reference, "fresh accounts shared a message reference")
        check_inboxes(reader, full, limited, full_session=full.session, limited_session=limited.session, client_card=False)
    print("PASS fresh rc.3 enrollment and distinct mailbox approvals", flush=True)

    state_backup = work / "stopped-data"
    state, state_directories = backup_tree(installed.data, state_backup, DIRECTORIES)
    input_backup = work / "stopped-input"
    inputs, input_directories = backup_tree(installed.inputs, input_backup)

    require(verify_owner(runtime, candidate, "candidate") == grant_revision,
            "candidate changed the operator's recorded grant revision")
    verify_directories(installed.data, state_directories)
    requires_review = consent.rc3_requires_tool_review()
    active_full, active_limited = full.session, limited.session
    with listening(runtime, candidate, reader):
        discover_scope(reader)
        if requires_review:
            consent.require_old_catalog_refusal(reader, full.session)
            consent.require_old_catalog_refusal(reader, limited.session)
            active_full = consent.review_existing_inbox(reader, full.account, full.session, body=True)
            reader.check_tools(active_full.access, TOOLS)
            reader.message_body(active_full.access, full.reference, full.account)
            consent.require_old_catalog_refusal(reader, limited.session)
            active_limited = consent.review_existing_inbox(reader, limited.account, limited.session, body=False)
            consent.require_old_catalog_refusal(reader, full.session)
            consent.require_old_catalog_refusal(reader, limited.session)
        check_inboxes(reader, full, limited, full_session=active_full, limited_session=active_limited)
        renewed_full = reader.refresh(active_full)
        renewed_limited = reader.refresh(active_limited)
        check_inboxes(reader, full, limited, full_session=renewed_full, limited_session=renewed_limited)

        short_access = approve_without_renewal(reader, BOB)
        reader.check_tools(short_access, LIST_ONLY)
        reader.list_message(short_access, BOB)
        expanded = check_expanded_approval(reader, full, limited, renewed_full)
        reader.check_tools(renewed_limited.access, LIST_ONLY)
        reader.denied_body(renewed_limited.access, limited.reference)
    require(verify_owner(runtime, candidate, "candidate after approvals") == grant_revision,
            "mailbox approvals changed the operator's recorded grant revision")
    print("PASS candidate enforced tool review and preserved grants, references and independent renewal", flush=True)

    require(snapshot(installed.data) != state, "candidate did not change persisted installation state")
    restore_tree(installed.data, state_backup, state, state_directories)
    restore_tree(installed.inputs, input_backup, inputs, input_directories)
    require(verify_owner(runtime, previous, "restored rc.3") == grant_revision,
            "rollback did not restore the operator's recorded grant revision")

    with listening(runtime, previous, reader):
        reader.rpc(short_access, "tools/list", status=401)
        reader.rpc(expanded.access, "tools/list", status=401)
        refuse_refresh(reader, expanded.refresh, "Candidate-only wider approval after rollback")
        candidate_only = (renewed_full, renewed_limited)
        if requires_review:
            candidate_only += (active_full, active_limited)
        for session in candidate_only:
            reader.expect_revoked(session)
        check_inboxes(reader, full, limited, full_session=full.session, limited_session=limited.session, client_card=False)
        check_inboxes(reader, full, limited, full_session=reader.refresh(full.session),
                      limited_session=reader.refresh(limited.session), client_card=False)
    print("PASS complete stopped backup restored rc.3 approvals and renewal", flush=True)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--previous", required=True, help="absolute path to the released rc.3 stage executable")
    parser.add_argument("--candidate", required=True, help="absolute path to the candidate stage executable")
    parser.add_argument("--scratch-root", type=Path, default=Path("/tmp"), help="short absolute scratch directory")
    options = parser.parse_args()
    try:
        require(os.getuid() != 0, "run the native rehearsal as a non-root user")
        require(options.scratch_root.is_absolute(), "use an absolute scratch directory")
        previous = consent.binary_path(options.previous)
        candidate = consent.binary_path(options.candidate)
        require(previous != candidate, "supply distinct rc.3 and candidate executables")
        os.umask(0o077)
        with TemporaryDirectory(prefix="p3-", dir=options.scratch_root.resolve(strict=True)) as scratch:
            exercise(previous, candidate, Path(scratch))
    except (CheckFailed, RehearsalError) as error:
        print(f"FAIL fresh rc.3 upgrade: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, TimeoutExpired) as error:
        print(f"FAIL fresh rc.3 upgrade: {type(error).__name__}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
