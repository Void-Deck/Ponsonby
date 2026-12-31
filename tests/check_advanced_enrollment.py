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
from first_install.stack import Host, SetupError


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


def write_calendar_receipt_stage(
    fixture: Path, stage: Path, receipt: bytes, *, case: str,
) -> Path:
    wrapper = fixture / "stage-with-calendar-receipt"
    wrapper.write_text(
        f"""#!/usr/bin/env python3
import json
import os
from pathlib import Path
import subprocess
import sys

arguments = sys.argv[1:]
stage = {str(stage)!r}
fixture = Path({str(fixture)!r})
case = {case!r}
if len(arguments) == 3 and arguments[0] == "owner-installed":
    if arguments[2] == "activate-mailbox-owners":
        (fixture / "activation-attempted").touch(mode=0o600)
    if arguments[2] == "initialize-account-calendar-storage":
        completed = subprocess.run([stage, *arguments], stdout=subprocess.PIPE, text=True)
        if completed.returncode:
            sys.stdout.write(completed.stdout)
            raise SystemExit(completed.returncode)
        store_id = json.loads(completed.stdout)["storeId"]
        observed = fixture / "initialized-store-id"
        observed.touch(mode=0o600)
        observed.write_text(store_id, encoding="utf-8")
        receipt = {receipt!r}
        encoded_store_id = json.dumps(store_id).encode("utf-8")
        sys.stdout.buffer.write(receipt.replace(b'"ACTUAL_STORE_ID"', encoded_store_id))
        raise SystemExit(7 if case == "command-failure" else 0)
if len(arguments) == 4 and arguments[0] == "owner-installed":
    if arguments[2] == "prepare-account-calendar-policy":
        if case == "formatted":
            template = Path(arguments[3]) / "account-calendars.json"
            fields = json.loads(template.read_text(encoding="utf-8"))
            reordered = dict(reversed(list(fields.items())))
            reformatted = template.with_name("account-calendars-reformatted.json")
            reformatted.touch(mode=0o600, exist_ok=False)
            reformatted.write_text(
                json.dumps(reordered, separators=(",", ":")), encoding="utf-8",
            )
            reformatted.chmod(0o400)
            reformatted.replace(template)
            fields["storeId"] = (fixture / "initialized-store-id").read_text(encoding="utf-8")
            expected = fixture / "expected-calendar-policy"
            expected.touch(mode=0o600)
            expected.write_text(json.dumps(fields), encoding="utf-8")
        if case == "unrelated":
            completed = subprocess.run([stage, *arguments], capture_output=True)
            if (
                completed.returncode != 0
                and completed.stdout == b""
                and completed.stderr == b"Installed owner command refused.\\n"
            ):
                (fixture / "calendar-policy-refusal-observed").touch(mode=0o600)
            sys.stdout.buffer.write(completed.stdout)
            sys.stderr.buffer.write(completed.stderr)
            raise SystemExit(completed.returncode)
os.execv(stage, [stage, *arguments])
""",
        encoding="utf-8",
    )
    wrapper.chmod(0o700)
    return wrapper


def rehearse_calendar_receipts(root: Path, stage: Path) -> None:
    private_marker = "private-calendar-receipt-marker"
    decoy = "A" * 42 + "E"
    noncanonical = "A" * 42 + "B"
    short_id = "A" * 42
    receipt_fields = {
        "status": "account-calendar-storage-initialized",
        "note": private_marker,
    }
    decoy_field = {"nested": {"storeId": decoy}}
    actual_id_placeholder = "ACTUAL_STORE_ID"
    valid_receipt = json.dumps(
        {**decoy_field, "storeId": actual_id_placeholder, **receipt_fields},
        indent=2,
    )
    duplicate_receipt = f'{{"storeId": {json.dumps(decoy)},' + valid_receipt[1:]
    cases = (
        ("formatted", valid_receipt),
        ("missing", json.dumps({**decoy_field, **receipt_fields})),
        ("malformed", valid_receipt + private_marker),
        ("invalid-utf8", valid_receipt),
        ("wrong-type", json.dumps({**receipt_fields, "storeId": 7})),
        ("wrong-length", json.dumps({**receipt_fields, "storeId": short_id})),
        ("noncanonical", json.dumps({**receipt_fields, "storeId": noncanonical})),
        ("unrelated", json.dumps({**receipt_fields, "storeId": decoy})),
        ("duplicate", duplicate_receipt),
        ("unsuccessful", json.dumps({"storeId": actual_id_placeholder, "status": private_marker})),
        ("command-failure", valid_receipt),
    )
    dav = DavSettings(history_unlimited=True, zone="America/Los_Angeles")
    for case, receipt in cases:
        fixture = root / f"calendar-receipt-{case}"
        fixture.mkdir(mode=0o700)
        install = fixture / "install"
        install.mkdir(mode=0o700)
        receipt_bytes = receipt.encode("utf-8")
        if case == "invalid-utf8":
            note = private_marker.encode("utf-8")
            receipt_bytes = receipt_bytes.replace(note, note + b"\xff", 1)
        wrapper = write_calendar_receipt_stage(fixture, stage, receipt_bytes, case=case)

        observed = fixture / "initialized-store-id"
        if case == "formatted":
            stack = install_stack(install, wrapper, dav, task_storage=True)
            policy = read_policy(stack, "account-calendars.json")
            require(observed.is_file(), "calendar initialization did not run")
            expected = fixture / "expected-calendar-policy"
            require(expected.is_file(), "calendar setup did not prepare the reordered policy")
            require(
                policy == json.loads(expected.read_text(encoding="utf-8")),
                "prepared calendar policy did not preserve the template fields and receipt ID",
            )
            require(stack.doctor_local() == NO_INSTALLED_GRANTS, "calendar policy did not load")
            continue

        try:
            install_stack(install, wrapper, dav, task_storage=True)
        except SetupError as error:
            diagnostic = str(error)
        else:
            require(False, f"calendar setup accepted the {case} receipt")
            continue

        require(observed.is_file(), f"calendar initialization did not reach the {case} receipt")
        if case == "unrelated":
            require(
                (fixture / "calendar-policy-refusal-observed").is_file(),
                "calendar policy command did not refuse the unrelated ID with fixed diagnostics",
            )
        policy = install / "data" / "config" / "account-calendars.json"
        require(not os.path.lexists(policy), f"calendar setup published a policy for {case}")
        require(
            not (fixture / "activation-attempted").exists(),
            f"calendar setup attempted owner activation for {case}",
        )
        private_values = (
            private_marker, decoy, short_id, noncanonical, observed.read_text(encoding="utf-8"),
        )
        require(
            all(value not in diagnostic for value in private_values),
            f"calendar setup disclosed receipt data for {case}",
        )
    print("PASS calendar initialization receipts")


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
        rehearse_calendar_receipts(root, stage)


if __name__ == "__main__":
    try:
        main()
    except (EnrollmentError, OSError, ValueError, subprocess.SubprocessError) as error:
        reason = str(error) if isinstance(error, EnrollmentError) else type(error).__name__
        sys.exit(f"FAIL: {reason}")
