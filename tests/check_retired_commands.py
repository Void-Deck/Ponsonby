#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise retired ponsonby-stage commands through the private CLI."""

import argparse
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
import uuid


INVALID_ARGUMENTS = b"Invalid private service arguments.\n"
COMMAND_TIMEOUT = 30
CLEANUP_TIMEOUT = 10
CONTAINER_FIXTURE = Path("/private-state")
FIXTURE_FILES = {
    "settings.json": b"{}\n",
    "mail/sentinel": b"synthetic mail state\n",
    "installed/sentinel": b"synthetic installed state\n",
}


# The remote engine owns the temporary filesystem, so no host files are mounted.
CONTAINER_CHECK = r"""
set -eu
cd /private-state
mkdir home tmp mail installed
printf '{}\n' >settings.json
printf 'synthetic mail state\n' >mail/sentinel
printf 'synthetic installed state\n' >installed/sentinel

snapshot_metadata() {
    entries=$(find . -exec stat -c '%N %f %u %g %i %s %y %z' -- {} +) || return 1
    printf '%s\n' "$entries" | sort
}

before_metadata=$(snapshot_metadata)
before_contents=$(sha256sum settings.json mail/sentinel installed/sentinel)
status=0
/opt/ponsonby/ponsonby-stage "$@" || status=$?
after_metadata=$(snapshot_metadata) || exit 90
[ "$before_metadata" = "$after_metadata" ] || exit 90
after_contents=$(sha256sum settings.json mail/sentinel installed/sentinel) || exit 90
[ "$before_contents" = "$after_contents" ] || exit 90
exit "$status"
"""


_interrupted_by: signal.Signals | None = None


def record_interruption(signum: int, _frame: object) -> None:
    global _interrupted_by
    if _interrupted_by is None:
        _interrupted_by = signal.Signals(signum)


def wait_for_invocation(invocation: subprocess.Popen) -> int:
    deadline = time.monotonic() + COMMAND_TIMEOUT
    # Recording signals keeps process startup and cleanup from being interrupted.
    while _interrupted_by is None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(invocation.args, COMMAND_TIMEOUT)
        try:
            status = invocation.wait(timeout=min(remaining, 0.1))
        except subprocess.TimeoutExpired:
            continue
        if _interrupted_by is None:
            return status
    raise RuntimeError(f"Interrupted by {_interrupted_by.name}.")


def write_fixture(fixture: Path) -> None:
    for name in ("home", "tmp", "mail", "installed"):
        (fixture / name).mkdir()
    for name, content in FIXTURE_FILES.items():
        (fixture / name).write_bytes(content)


def fixture_snapshot(fixture: Path) -> dict:
    snapshot = {}
    for path in (fixture, *sorted(fixture.rglob("*"))):
        metadata = path.lstat()
        snapshot[path.relative_to(fixture)] = (
            metadata.st_mode,
            metadata.st_uid,
            metadata.st_gid,
            metadata.st_ino,
            metadata.st_size,
            metadata.st_mtime_ns,
            metadata.st_ctime_ns,
        )
    return snapshot


def assert_fixture_unchanged(fixture: Path, before: dict) -> None:
    if fixture_snapshot(fixture) != before:
        raise RuntimeError("Private fixture state changed.")
    for name, content in FIXTURE_FILES.items():
        if (fixture / name).read_bytes() != content:
            raise RuntimeError("Private fixture contents changed.")


def remove_container(name: str) -> None:
    try:
        removal = subprocess.run(
            ["docker", "rm", "--force", name],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=CLEANUP_TIMEOUT,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise RuntimeError("Container cleanup could not be confirmed.") from None
    already_removed = removal.stderr.strip() == (
        f"Error response from daemon: No such container: {name}".encode()
    )
    if removal.returncode != 0 and not already_removed:
        raise RuntimeError("Container cleanup could not be confirmed.")


def run_invocation(
    selection: argparse.Namespace, fixture: Path | None, arguments: list[str],
) -> tuple[int, bytes, bytes]:
    container_name = None
    environment = None
    if fixture is not None:
        command = [str(selection.binary), *arguments]
        environment = {
            "HOME": str(fixture / "home"),
            "TMPDIR": str(fixture / "tmp"),
            "PATH": os.defpath,
            "LANG": "C",
        }
    else:
        container_name = f"ponsonby-retired-{uuid.uuid4().hex}"
        command = [
            "docker", "run", "--rm", "--name", container_name,
            "--pull", "never", "--platform", "linux/amd64", "--network", "none",
            "--read-only", "--security-opt=no-new-privileges", "--cap-drop=ALL",
            "--env", f"HOME={CONTAINER_FIXTURE / 'home'}",
            "--env", f"TMPDIR={CONTAINER_FIXTURE / 'tmp'}",
            "--env", "LC_ALL=C",
            "--user", "62070:62070",
            "--tmpfs", f"{CONTAINER_FIXTURE}:rw,noexec,nosuid,nodev,size=2m,uid=62070,gid=62070,mode=0700",
            "--entrypoint", "/bin/sh",
            "--", selection.image, "-c", CONTAINER_CHECK, "check-retired-commands", *arguments,
        ]

    # Files avoid pipe waits if a regressed command leaves descendants behind.
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        with subprocess.Popen(
            command, cwd=fixture, env=environment, start_new_session=True,
            stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
        ) as invocation:
            try:
                status = wait_for_invocation(invocation)
            except BaseException:
                try:
                    os.killpg(invocation.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                if container_name is not None:
                    remove_container(container_name)
                raise
        stdout.seek(0)
        stderr.seek(0)
        return status, stdout.read(1), stderr.read(len(INVALID_ARGUMENTS) + 1)


def check_invocation(
    selection: argparse.Namespace, arguments: list[str], fixture: Path | None,
) -> None:
    if fixture is not None:
        before = fixture_snapshot(fixture)
    status, stdout, stderr = run_invocation(selection, fixture, arguments)
    if fixture is not None:
        assert_fixture_unchanged(fixture, before)
    elif status == 90:
        raise RuntimeError("Container fixture state changed or could not be checked.")
    if status != 1:
        raise RuntimeError(f"Expected exit status 1, observed {status}.")
    if stdout:
        raise RuntimeError("Expected empty standard output.")
    if stderr != INVALID_ARGUMENTS:
        raise RuntimeError("Standard error did not match the unknown-command diagnostic.")


def check_commands(selection: argparse.Namespace, fixture: Path | None) -> int:
    private = fixture if fixture is not None else CONTAINER_FIXTURE
    serve = [
        "serve", str(private / "settings.json"), str(private / "mcp.sock"),
        str(private / "sign-in.sock"),
    ]
    cases = (
        ("serve", serve),
        ("serve with mail link", [*serve, "--mail-link", str(private / "mail")]),
        ("verify-installed", ["verify-installed", str(private / "installed")]),
    )
    for label, arguments in cases:
        try:
            check_invocation(selection, arguments, fixture)
        except subprocess.TimeoutExpired:
            print(f"{label} exceeded the command timeout.", file=sys.stderr)
            return 1
        except RuntimeError as error:
            print(f"{label} failed. {error}", file=sys.stderr)
            return 1
        except OSError:
            print(f"{label} could not run or inspect its fixture.", file=sys.stderr)
            return 1
    print("Retired ponsonby-stage commands return the unknown-command diagnostic.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--binary", type=Path, help="Native ponsonby-stage executable")
    mode.add_argument("--image", help="Local Linux AMD64 image ID")
    selection = parser.parse_args()
    if selection.binary is not None:
        selection.binary = selection.binary.absolute()
    elif re.fullmatch(r"sha256:[0-9a-f]{64}", selection.image) is None:
        parser.error("--image requires a full lowercase sha256 image ID")

    for interrupt_signal in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(interrupt_signal, record_interruption)


    if selection.image is not None:
        return check_commands(selection, None)
    with tempfile.TemporaryDirectory(prefix="stage-retired-") as scratch:
        fixture = Path(scratch).resolve() / "state"
        fixture.mkdir()
        write_fixture(fixture)
        return check_commands(selection, fixture)


if __name__ == "__main__":
    sys.exit(main())
