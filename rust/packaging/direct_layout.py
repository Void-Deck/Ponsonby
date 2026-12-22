# SPDX-License-Identifier: AGPL-3.0-only
"""Admit generated direct layouts and render a digest-bound Rust replacement."""

import copy
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


BASE_IMAGE = "ghcr.io/void-deck/ponsonby@"
UNSUPPORTED_DIGEST = "sha256:1a2a05dcc41d14a9eadd808111f22fe1b5c88b50882ef61c9addc3671f3a2725"
BRIDGES = {"mailcow": "MAILCOW", "traefik": "TRAEFIK", "mcp-clients": "MCP"}
PRIVATE = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def check_pin(digest):
    if digest == UNSUPPORTED_DIGEST or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError("Supply the verified Rust reader manifest digest.")


def _config(compose, directory, project, files, settings, overlay):
    # Compose renders offline, with no inherited project, interpolation or daemon settings.
    env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(directory),
           "DOCKER_HOST": "unix:///dev/null/ponsonby.sock", **settings}
    command = [*compose, "--env-file", "/dev/null", "--project-directory", str(directory),
               "--project-name", project, "--profile", "owner"]
    for filename in files:
        command.extend(("-f", str(directory / filename)))
    if overlay:
        command.extend(("-f", "-"))
    result = subprocess.run(
        [*command, "config", "--format", "json"], env=env, cwd=directory,
        input=json.dumps(overlay).encode() if overlay else b"",
        capture_output=True, check=True, timeout=20,
    )
    if len(result.stdout) > 1024 * 1024:
        raise ValueError
    return json.loads(result.stdout)


def _settings(installed):
    services = installed["services"]
    labels = services["sign-in"]["labels"]
    router = "traefik.http.routers." + installed["name"] + "-sign-in."
    values = {
        "TRAEFIK_ENTRYPOINT": labels[router + "entrypoints"],
        "TRAEFIK_CERT_RESOLVER": labels[router + "tls.certresolver"],
    }
    host = re.match(r"Host\(`([A-Za-z0-9.-]+)`\) && ", labels[router + "rule"])
    if not host:
        raise ValueError
    values["SIGN_IN_HOST"] = host[1]
    for key, prefix in BRIDGES.items():
        values[prefix + "_NETWORK"] = installed["networks"][key]["name"]
    for protocol in ("IMAPS", "HTTPS"):
        for field in ("HOST", "PORT"):
            name = f"MAILCOW_{protocol}_{field}"
            values[name] = services["mail-link"]["environment"]["PONSONBY_" + name]
    settings = {}
    for key, value in values.items():
        if key.endswith("_PORT"):
            if not re.fullmatch(r"[1-9][0-9]{0,4}", value) or int(value) > 65535:
                raise ValueError
        elif key.endswith("_HOST"):
            if ":" in value:
                if "%" in value or key == "SIGN_IN_HOST":
                    raise ValueError
                ipaddress.IPv6Address(value)
            elif not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", value):
                raise ValueError
        elif not (key == "TRAEFIK_CERT_RESOLVER" and value == ""):
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", value):
                raise ValueError
        settings["PONSONBY_" + key] = value
    return settings


def _rust_config(compose, directory, project, values, address, tasks, digest):
    files = ["compose.direct.yaml"]
    if tasks:
        files.append("compose.direct-calendar.yaml")
    return _config(compose, directory, project, files,
                   dict(values, PONSONBY_IMAGE_DIGEST=digest), {"services": {"mcp": {"networks": {"mcp-clients": {"ipv4_address": address}}}}})


def render_rust_upgrade(installed, override, digest, compose, templates):
    """Allow only an image change to an already generated Rust definition."""
    check_pin(digest)
    project = installed["name"]
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", project):
        raise ValueError
    reference = installed["services"]["owner"]["image"]
    if not reference.startswith(BASE_IMAGE):
        raise ValueError
    installed_digest = reference.removeprefix(BASE_IMAGE)
    check_pin(installed_digest)
    connection = installed["services"]["mcp"]["networks"]["mcp-clients"]
    address = connection.get("ipv4_address", override)
    if not isinstance(address, str) or not any(ipaddress.IPv4Address(address) in pool for pool in PRIVATE):
        raise ValueError
    if override is not None and address != override:
        raise ValueError
    if "ipv4_address" not in connection:
        # The protected address-only override is part of the effective model.
        installed = copy.deepcopy(installed)
        installed["services"]["mcp"]["networks"]["mcp-clients"]["ipv4_address"] = address
    settings = _settings(installed)
    tasks = "task-state" in installed["volumes"]
    with tempfile.TemporaryDirectory(prefix="ponsonby-render-") as temp:
        directory = Path(temp)
        for filename in ("compose.direct.yaml", "compose.direct-calendar.yaml"):
            (directory / filename).write_bytes(templates[filename])
        previous = _rust_config(compose, directory, project, settings, address, tasks, installed_digest)
        if previous != installed:
            raise ValueError
        if digest == installed_digest:
            return previous
        return _rust_config(compose, directory, project, settings, address, tasks, digest)
