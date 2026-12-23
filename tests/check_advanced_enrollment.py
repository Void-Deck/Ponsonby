# SPDX-License-Identifier: AGPL-3.0-only
"""Native first-install rehearsal for separately configured operator permissions."""

from argparse import ArgumentParser
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_enrollment import LOCAL_IMAGE, NativeStack
from first_install.enrollment import MailcowRegistration, Registration
from first_install.limits import Limits
from first_install.stack import Host


class EnrollmentError(Exception):
    """A bounded, operator-safe test failure."""


def require(condition, reason):
    if not condition:
        raise EnrollmentError(reason)


def owner_status(stack, *operation):
    result = stack.command("owner-installed", stack.data, *operation)
    require(result.returncode == 0, f"installed owner {operation[0]} failed (exit {result.returncode})")
    return json.loads(result.stdout)


def read_policy(stack, name):
    path = stack.data / "config" / name
    metadata = path.lstat()
    require(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == os.getuid() and
            stat.S_IMODE(metadata.st_mode) in {0o400, 0o600}, f"{name} is not an owner-only regular file")
    return json.loads(path.read_bytes())


def install_stack(root, stage, limits, *, body, task_storage=False):
    stack = NativeStack(root, stage)
    if task_storage:
        for name in ("task-state", "task-anchor"):
            (stack.data / name).mkdir(mode=0o700)
    host = Host(
        directory=root / "install", project="advanced-enrollment-test", mcp="mcp.example.test",
        issuer="sign-in.example.test", mailcow="mailcow.example.test", proxy_network="fictional-proxy",
        mail_network="fictional-mail", imaps="fictional-imaps", https="fictional-https", resolver="",
        entrypoint="websecure", image=LOCAL_IMAGE,
    )
    registration = MailcowRegistration(
        client_id="fictional-mailcow-client", client_secret="fictional-secret", listing=True, body=body,
        limits=limits,
    )
    Registration.generate(host, registration).install(stack)
    return stack


def rehearse(root, stage):
    stack = install_stack(root, stage, Limits(
        search=True, full_text=True, read_state=True, archive=True, draft_read=True,
        draft_write=True, availability=True, details=True, calendar_write=True,
        task_read=True, history_unlimited=True,
    ), body=True, task_storage=True)

    inbox = owner_status(stack, "inbox-access", "--status")
    require(inbox.get("listEnabled") is True and inbox.get("plainTextBody") is True and
            set(inbox.get("listFields", [])) == {"from", "subject", "receivedAt", "read"} and
            set(inbox.get("searchFields", [])) == {"from", "subject", "receivedAt"} and
            inbox.get("fullTextSearch") is True,
            "installed inbox ceiling did not retain its independent mail permissions")
    read_state = owner_status(stack, "inbox-read-state", "status")
    require(read_state.get("readState") is True, "installed inbox ceiling did not enable read-state opt-in")

    mail = read_policy(stack, "account-mail-policy.json")
    folders = mail.get("folders")
    require(mail.get("version") == 1 and isinstance(folders, list) and len(folders) == 1 and
            folders[0].get("key") == "archive" and folders[0].get("path") == "Archive" and
            "subject" in folders[0].get("listFields", []) and folders[0].get("plainTextBody") is True and
            "subject" in folders[0].get("searchFields", []) and folders[0].get("fullTextSearch") is True and
            mail.get("drafts") == {"folders": ["Drafts"], "read": True, "write": True},
            "private mail ceiling differs from the operator's folder and draft choices")

    calendar = read_policy(stack, "account-calendars.json")
    enabled = ("availability", "details", "write", "taskRead")
    disabled = ("location", "allowCreation", "taskWrite", "taskDelete")
    require(calendar.get("version") == 1 and calendar.get("zone") == "UTC" and
            calendar.get("davHistoryDays") == 0 and
            isinstance(calendar.get("storeId"), str) and calendar["storeId"] and
            all(calendar.get(name) is True for name in enabled) and
            all(calendar.get(name) is False for name in disabled),
            "private calendar ceiling differs from the operator's appointment and task choices")
    require(stack.doctor_local() == {"listEnabled": True, "plainTextBody": True},
            "doctor-local did not verify installed baseline permissions")
    print("PASS native setup stored the reviewed mail, draft, calendar and task ceilings")


def rehearse_preview(root, stage):
    root.mkdir(mode=0o700)
    stack = install_stack(root, stage, Limits(search=True, preview=True), body=False)
    inbox = owner_status(stack, "inbox-access", "--status")
    require(inbox.get("listEnabled") is True and inbox.get("plainTextBody") is False and
            set(inbox.get("listFields", [])) == {"from", "subject", "receivedAt", "read", "preview"} and
            set(inbox.get("searchFields", [])) == {"from", "subject", "receivedAt", "preview"} and
            "fullTextSearch" not in inbox,
            "installed preview ceiling did not enable preview listing and matching preview search")
    print("PASS advanced enrollment explicitly enabled previews and preview search")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path, help="absolute native ponsonby-stage executable path")
    parser.add_argument("--scratch-root", type=Path, default=Path("/tmp"), help="private temporary directory parent")
    options = parser.parse_args()
    os.umask(0o077)
    require(os.getuid() != 0, "run as a non-root user")
    require(options.stage.is_absolute() and options.stage.is_file() and os.access(options.stage, os.X_OK),
            "pass an absolute executable native stage path")
    with TemporaryDirectory(prefix="pon-enrollment-", dir=options.scratch_root) as temporary:
        root = Path(temporary).resolve()
        stage = options.stage.resolve(strict=True)
        rehearse(root, stage)
        rehearse_preview(root / "preview", stage)


if __name__ == "__main__":
    try:
        main()
    except (EnrollmentError, OSError, ValueError, subprocess.SubprocessError) as error:
        reason = str(error) if isinstance(error, EnrollmentError) else type(error).__name__
        sys.exit(f"FAIL: {reason}")
