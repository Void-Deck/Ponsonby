# SPDX-License-Identifier: AGPL-3.0-only

"""Verify the modern setup and standalone direct installer payload contracts."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


IMAGE_DIGEST = "sha256:" + "a" * 64
IMAGE = f"ghcr.io/void-deck/ponsonby-server@{IMAGE_DIGEST}"
SHARED_FUNCTIONS = {"doctor_check_route", "parse_mcp_address_override"}
LEGACY_FUNCTIONS = {
    "installed_project_containers",
    "check_mcp_frontend",
    "project_docker_output",
    "mark_release",
    "read_mcp_address_override",
}
LEGACY_SCRIPTS = {
    "doctor-install.py",
    "doctor-route.py",
    "install-project.py",
    "upgrade-install.py",
}
LEGACY_OPTIONS = {"--check-route", "--doctor", "--revoke-sessions", "--rollback", "--upgrade"}
COMMAND_TIMEOUT_SECONDS = 180
PYTHON_DEFINITION = re.compile(
    rb"(?m)^[ \t]*(?:async[ \t]+)?def[ \t]+([A-Za-z_]\w*)[ \t]*[(\[]"
)


def run(command, *, operation, env=None):
    try:
        result = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=env,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise SystemExit(f"{operation} timed out after {COMMAND_TIMEOUT_SECONDS} seconds") from None
    except OSError as error:
        raise SystemExit(f"{operation} could not start (errno {error.errno})") from None
    if result.returncode != 0:
        raise SystemExit(f"{operation} exited with status {result.returncode}")
    return result.stdout


def require_contents(package, item, present, *, required, forbidden=()):
    missing = required.difference(present)
    unexpected = present.intersection(forbidden)
    if missing or unexpected:
        raise SystemExit(
            f"{package} {item} differ from the package contract\n"
            f"  Missing: {', '.join(sorted(missing)) or 'none'}\n"
            f"  Unexpected: {', '.join(sorted(unexpected)) or 'none'}"
        )


def python_functions(artifact):
    # A Python declaration distinguishes payload code from Go symbols and references.
    return {name.decode("ascii") for name in PYTHON_DEFINITION.findall(artifact)}


def check_modern_bundle(installer):
    artifact = installer.read_bytes()
    modern_entry_point = "bundle/host.py"
    entry_points = {modern_entry_point} if modern_entry_point.encode() in artifact else set()
    for name in LEGACY_SCRIPTS:
        # Go embeds literal resource paths. A legacy script may be nested under bundle/.
        resource_path = rb"bundle/(?:[\w.-]+/)*" + re.escape(name.encode())
        if re.search(resource_path, artifact):
            entry_points.add(name)

    require_contents(
        "Modern setup",
        "embedded entry points",
        entry_points,
        required={modern_entry_point},
        forbidden=LEGACY_SCRIPTS,
    )
    require_contents(
        "Modern setup",
        "Python functions",
        python_functions(artifact),
        required=SHARED_FUNCTIONS,
        forbidden=LEGACY_FUNCTIONS,
    )


def check_legacy_bundle(launcher):
    require_contents(
        "Standalone direct installer",
        "Python functions",
        python_functions(launcher.read_bytes()),
        required=SHARED_FUNCTIONS | LEGACY_FUNCTIONS,
    )


def check_legacy_help(launcher, directory):
    # The shim emulates an unavailable Docker command and records attempted calls.
    docker = directory / "docker"
    docker.write_text('#!/bin/sh\n: > "$PONSONBY_TEST_DOCKER_CALL"\nexit 127\n')
    docker.chmod(0o700)
    docker_called = directory / "docker-called"
    env = os.environ.copy()
    env["PATH"] = os.pathsep.join((str(directory), os.environ.get("PATH", os.defpath)))
    env["PONSONBY_TEST_DOCKER_CALL"] = str(docker_called)
    env.pop("DOCKER_CONTEXT", None)
    env["DOCKER_HOST"] = f"unix://{directory / 'unavailable.sock'}"

    output = run([launcher, "--help"], operation="Standalone direct installer --help", env=env)
    if docker_called.exists():
        raise SystemExit("Standalone direct installer --help invoked Docker")
    options = {
        option.decode("ascii") for option in re.findall(rb"(?<![\w-])--[a-z][a-z0-9-]*", output)
    }
    require_contents("Standalone direct installer", "help options", options, required=LEGACY_OPTIONS)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installer", nargs="?", type=Path, help="a prebuilt modern setup binary")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="ponsonby-setup-bundle-") as temporary:
        directory = Path(temporary)
        installer = args.installer
        if installer is None:
            installer = directory / "setup"
            run(
                [
                    sys.executable, "-I", "-B", "Scripts/build-setup",
                    "--image", IMAGE, "--output", installer,
                ],
                operation="Modern setup build",
            )
        check_modern_bundle(installer)

        launcher = directory / "direct-installer"
        run(
            [
                sys.executable, "-I", "-B", "Scripts/package-direct-installer",
                "--image-digest", IMAGE_DIGEST, launcher,
            ],
            operation="Standalone direct installer build",
        )
        check_legacy_bundle(launcher)
        check_legacy_help(launcher, directory)

    print("Modern setup and standalone direct installer package contents passed")


if __name__ == "__main__":
    try:
        main()
    except OSError as error:
        raise SystemExit(f"Setup bundle check could not access its files (errno {error.errno})") from None
