# SPDX-License-Identifier: AGPL-3.0-only

"""Check the rendered direct Compose roles against a built Docker image."""

import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
from uuid import uuid4


STAGE = "/opt/ponsonby/ponsonby-stage"
PROXY = "/opt/ponsonby/socket-proxy"
PROBE = "/opt/ponsonby/probe-http"
STATE = "/var/lib/ponsonby"
CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
MCP_SOCKET = "/run/ponsonby-ingress/mcp.sock"
SIGN_IN_SOCKET = "/run/ponsonby-sign-in/oauth.sock"
MAIL_LINK = "/run/ponsonby-mail-link"

# Compose gets a fictional registry digest. Docker gets only the supplied image ID.
FIXTURE_DIGEST = "sha256:" + "0123456789abcdef" * 4
FIXTURE_IMAGE = "ghcr.io/void-deck/ponsonby@" + FIXTURE_DIGEST
FIXTURE_SETTINGS = {
    "PONSONBY_IMAGE_DIGEST": FIXTURE_DIGEST,
    "PONSONBY_SIGN_IN_HOST": "sign-in.example.invalid",
    "PONSONBY_TRAEFIK_NETWORK": "fixture-edge",
    "PONSONBY_MCP_NETWORK": "fixture-clients",
    "PONSONBY_MAILCOW_NETWORK": "fixture-provider",
    "PONSONBY_MAILCOW_IMAPS_HOST": "fixture-imap.example.invalid",
    "PONSONBY_MAILCOW_HTTPS_HOST": "fixture-https.example.invalid",
}

# Expected numeric user, effective process arguments, and additional executable.
ROLES = {
    "ponsonby": (
        "62070:62070",
        [STAGE, "serve-installed", STATE, CA_BUNDLE, MCP_SOCKET, SIGN_IN_SOCKET, MAIL_LINK],
        PROBE,
    ),
    "owner": ("62070:62070", [STAGE, "owner-installed", STATE, "doctor-local"], None),
    "mcp": ("62074:62071", [PROXY, MCP_SOCKET], PROBE),
    "sign-in": ("62072:62072", [PROXY, SIGN_IN_SOCKET], PROBE),
    "mail-link": ("62073:62073", [STAGE, "mail-link", MAIL_LINK], None),
}


class CheckFailed(Exception):
    """The test could not establish the installed image contract."""


def require(condition, message):
    if not condition:
        raise CheckFailed(message)


def run(operation, args, *, timeout=10, **options):
    try:
        return subprocess.run(
            args, check=True, capture_output=True, stdin=subprocess.DEVNULL,
            timeout=timeout, **options,
        ).stdout
    except subprocess.TimeoutExpired:
        raise CheckFailed(f"{operation} timed out after {timeout} seconds.") from None
    except subprocess.CalledProcessError as error:
        raise CheckFailed(f"{operation} failed (exit {error.returncode}).") from None
    except OSError as error:
        raise CheckFailed(f"{operation} could not start ({error.strerror}).") from None


def compose_services(compose, recipe):
    with tempfile.TemporaryDirectory(prefix="ponsonby-direct-config-") as scratch:
        env = {
            **FIXTURE_SETTINGS,
            "HOME": scratch,
            "DOCKER_HOST": f"unix://{scratch}/unused-docker.sock",
        }
        version = run("Compose version check", [compose, "version", "--short"],
                      env=env, cwd=scratch)
        require(version.strip() in (b"5.8.1", b"v5.8.1"),
                "PONSONBY_COMPOSE must be standalone Compose 5.8.1.")
        rendered = run(
            "Rendering direct Compose with the owner profile",
            [compose, "--env-file", "/dev/null", "--project-name", "fixture-direct",
             "--profile", "owner", "-f", recipe, "config", "--format", "json"],
            env=env, cwd=scratch,
        )
    services = json.loads(rendered)["services"]
    require(services.keys() == ROLES.keys(), "Unexpected direct Compose service roles.")
    return services


def inspect_image(docker, image_id):
    images = json.loads(run("Inspecting the local image", [docker, "image", "inspect", image_id]))
    require(len(images) == 1 and images[0]["Id"] == image_id,
            "Docker did not return the exact local image ID.")
    image = images[0]
    require(image["Os"] == "linux" and image["Architecture"] == "amd64",
            "The local image must support linux/amd64.")
    return image["Config"]


def check_role(name, service, image_config):
    require(service.get("image") == FIXTURE_IMAGE,
            f"{name} does not select the direct package image.")
    require(service.get("platform") == "linux/amd64", f"{name} must use linux/amd64.")
    entrypoint = service.get("entrypoint")
    command = service.get("command")
    if command is None and entrypoint is None:
        command = image_config.get("Cmd")
    if entrypoint is None:
        entrypoint = image_config.get("Entrypoint")
    argv = (entrypoint or []) + (command or [])
    user = service.get("user") or image_config.get("User")
    expected_user, expected_argv, probe = ROLES[name]
    require(user == expected_user, f"{name} has an unexpected effective UID or GID.")
    require(argv == expected_argv, f"{name} has unexpected effective process arguments.")
    return user, [argv[0], probe] if probe else [argv[0]]


def check_executable_access(docker, image_id, name, user, paths):
    container = f"ponsonby-direct-{name}-{uuid4().hex}"
    try:
        run(
            f"Checking installed executables as the {name} role",
            [docker, "run", "--rm", "--name", container, "--pull=never",
             "--platform=linux/amd64", "--network=none", "--read-only",
             "--security-opt=no-new-privileges", "--cap-drop=ALL", "--user", user,
             "--entrypoint", "/bin/sh", image_id,
             "-eu", "-c", 'for file do test -f "$file" && test -x "$file" || exit 1; done',
             "check-executables", *paths],
            timeout=25,
        )
    except (CheckFailed, KeyboardInterrupt):
        # On a timeout or interruption the daemon can still own this container.
        try:
            subprocess.run(
                [docker, "rm", "--force", "--volumes", container],
                check=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=5,
            )
        except (OSError, subprocess.SubprocessError, KeyboardInterrupt):
            print(f"Docker cleanup could not confirm removal of {container}.", file=sys.stderr)
        raise


def main():
    require(len(sys.argv) == 2, "Usage: python3 -I -B tests/check_direct_image.py IMAGE_ID")
    image_id = sys.argv[1]
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", image_id),
            "Expected the full immutable local Docker image ID.")
    compose = Path(os.environ.get("PONSONBY_COMPOSE", ""))
    require(compose.is_absolute() and compose.is_file() and os.access(compose, os.X_OK),
            "Set PONSONBY_COMPOSE to the absolute path of trusted standalone Compose 5.8.1.")
    docker = shutil.which("docker")
    require(docker, "Docker CLI is required on PATH.")
    recipe = (Path.cwd() / "rust/packaging/compose.direct.yaml").resolve()
    require(recipe.is_file(), "Run from the repository root with the direct Compose recipe.")
    image_config = inspect_image(docker, image_id)
    services = compose_services(compose, recipe)
    for name, service in services.items():
        user, paths = check_role(name, service, image_config)
        check_executable_access(docker, image_id, name, user, paths)
    print("Installed executable access matches all five direct Compose roles.")


def interrupt(_signal_number, _frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGHUP, interrupt)
    try:
        main()
    except CheckFailed as error:
        sys.exit(str(error))
    except (KeyError, TypeError, AttributeError, ValueError):
        sys.exit("Docker inspect or rendered Compose returned unexpected metadata.")
    except KeyboardInterrupt:
        sys.exit("Direct image check interrupted.")
