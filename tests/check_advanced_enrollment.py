# SPDX-License-Identifier: AGPL-3.0-only
"""Native first-install rehearsal for server-wide DAV qualification."""

from argparse import ArgumentParser
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_enrollment import LOCAL_IMAGE, NO_INSTALLED_GRANTS, NativeStack
from first_install.enrollment import MailcowRegistration, Registration
from first_install.limits import DavSettings
from first_install.stack import Host


class EnrollmentError(Exception):
    """A bounded, operator-safe test failure."""


def require(condition, reason):
    if not condition:
        raise EnrollmentError(reason)


def read_policy(stack, name):
    path = stack.data / "config" / name
    metadata = path.lstat()
    require(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == os.getuid() and
            stat.S_IMODE(metadata.st_mode) in {0o400, 0o600}, f"{name} is not an owner-only regular file")
    return json.loads(path.read_bytes())


def install_stack(root, stage, dav, *, task_storage=False):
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
        client_id="fictional-mailcow-client", client_secret="fictional-secret", dav=dav,
    )
    Registration.generate(host, registration).install(stack)
    return stack


def rehearse_qualified_dav(root, stage):
    dav = DavSettings(history_unlimited=True, zone="America/Los_Angeles")
    stack = install_stack(root, stage, dav, task_storage=True)

    calendar = read_policy(stack, "account-calendars.json")
    abilities = (
        "availability", "details", "location", "write", "allowCreation",
        "taskRead", "taskWrite", "taskDelete",
    )
    require(calendar.get("version") == 1 and calendar.get("zone") == dav.zone and
            calendar.get("davHistoryDays") == 0,
            "qualified DAV did not retain the server history and time zone settings")
    require(isinstance(calendar.get("storeId"), str) and calendar["storeId"],
            "qualified DAV did not initialize calendar and task storage")
    require(all(calendar.get(name) is True for name in abilities),
            "qualified DAV did not make every supported ability available for mailbox-owner consent")
    require(all(any((stack.data / name).iterdir()) for name in ("task-state", "task-anchor")),
            "qualified DAV did not persist both task storage components")
    require(not (stack.data / "config" / "account-mail-policy.json").exists(),
            "enrollment installed an operator mailbox policy")
    require(stack.doctor_local() == NO_INSTALLED_GRANTS,
            "qualifying DAV changed installation-level inbox grants")
    print("PASS native setup qualified DAV and initialized both task storage components")


def rehearse_unconfirmed_dav(root, stage):
    root.mkdir(mode=0o700)
    stack = install_stack(root, stage, DavSettings(zone="America/Los_Angeles"), task_storage=True)
    for filename in ("account-calendars.json", "account-mail-policy.json"):
        require(not (stack.data / "config" / filename).exists(),
                f"unqualified setup installed {filename}")
    require(all(not any((stack.data / name).iterdir()) for name in ("task-state", "task-anchor")),
            "unconfirmed DAV history initialized task storage")
    require(stack.doctor_local() == NO_INSTALLED_GRANTS,
            "setup granted inbox permissions without mailbox-owner consent")
    print("PASS native setup kept DAV unavailable without explicit history confirmation")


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
        rehearse_qualified_dav(root, stage)
        rehearse_unconfirmed_dav(root / "unconfirmed-dav", stage)


if __name__ == "__main__":
    try:
        main()
    except (EnrollmentError, OSError, ValueError, subprocess.SubprocessError) as error:
        reason = str(error) if isinstance(error, EnrollmentError) else type(error).__name__
        sys.exit(f"FAIL: {reason}")
