#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise retired ponsonby-stage commands through the private CLI."""

import argparse
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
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


def write_fixture(fixture: Path) -> None:
    # The image's UID can write here, so permission failures cannot hide mutations.
    fixture.chmod(0o777)
    for name in ("home", "tmp", "mail", "installed"):
        directory = fixture / name
        directory.mkdir()
        directory.chmod(0o777)
    for name, content in FIXTURE_FILES.items():
        path = fixture / name
        path.write_bytes(content)
        path.chmod(0o666)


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
    selection: argparse.Namespace, fixture: Path, arguments: list[str],
) -> tuple[int, bytes, bytes]:
    container_name = None
    environment = None
    if selection.binary is not None:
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
            "--mount", f"type=bind,source={fixture},target={CONTAINER_FIXTURE}",
            "--workdir", str(CONTAINER_FIXTURE),
            "--", selection.image, *arguments,
        ]

    # Files avoid pipe waits if a regressed command leaves descendants behind.
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        with subprocess.Popen(
            command, cwd=fixture, env=environment, start_new_session=True,
            stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
        ) as invocation:
            try:
                status = invocation.wait(timeout=COMMAND_TIMEOUT)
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
    selection: argparse.Namespace, arguments: list[str], fixture: Path,
) -> None:
    before = fixture_snapshot(fixture)
    status, stdout, stderr = run_invocation(selection, fixture, arguments)
    assert_fixture_unchanged(fixture, before)
    if status != 1:
        raise RuntimeError(f"Expected exit status 1, observed {status}.")
    if stdout:
        raise RuntimeError("Expected empty standard output.")
    if stderr != INVALID_ARGUMENTS:
        raise RuntimeError("Standard error did not match the unknown-command diagnostic.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--binary", type=Path, help="Native ponsonby-stage executable")
    mode.add_argument("--image", help="Local Linux AMD64 image ID")
    selection = parser.parse_args()
    if selection.binary is not None:
        selection.binary = selection.binary.absolute()

    with tempfile.TemporaryDirectory(prefix="stage-retired-") as scratch:
        fixture = Path(scratch).resolve() / "state"
        fixture.mkdir()
        write_fixture(fixture)
        private = CONTAINER_FIXTURE if selection.image is not None else fixture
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


if __name__ == "__main__":
    sys.exit(main())
