# SPDX-License-Identifier: AGPL-3.0-only
"""Read the local Docker inventory without forwarding ambient client credentials."""

import json
from pathlib import Path
import re
import shutil

from first_install.stack import _docker, _DOCKER_NAME, _json_object, SetupError
from ingress import inspect_ingress


def prerequisites():
    if not shutil.which("docker") or not shutil.which("openssl"):
        raise SetupError("Install Docker, the Docker Compose plugin and OpenSSL on this server.")
    error = "Check access to Docker on this server. Ponsonby needs Linux on an AMD64 processor."
    if _docker("version", "--format", "{{.Server.Os}}/{{.Server.Arch}}", error=error).strip() != b"linux/amd64":
        raise SetupError(error)
    _docker("compose", "version", error="Install the system-wide Docker Compose plugin.")


def docker_engine_id():
    error = "Could not identify this Docker server."
    identity = _docker("info", "--format", "{{.ID}}", error=error).strip()
    if not re.fullmatch(rb"[A-Za-z0-9:-]{8,128}", identity):
        raise SetupError(error)
    return identity.decode("ascii")


def defaults():
    return dict(directory=str(Path.home() / "ponsonby"), project="ponsonby",
                mcp="", issuer="", proxyNetwork="", mailNetwork="", eventNetwork="",
                entrypoint="websecure", resolver="", imaps="", https="", location="",
                ssh="", relayChecked=False, eventsChecked=False, chatPasskeys=False)


def bridges():
    error = "Could not identify local Docker networks. Check Docker access and retry."
    names = _docker("network", "ls", "--format", "{{.Name}}", error=error).decode().splitlines()
    if len(names) > 256:
        raise SetupError("Too many networks to scan. Use plan with explicit network names.")
    for name in names:
        if not _DOCKER_NAME.fullmatch(name) or name in {"bridge", "none", "host"}:
            continue
        info = _json_object(_docker("network", "inspect", "--format", "{{json .}}", name,
                                    error=error), error)
        if (info.get("Name") == name and info.get("Driver") == "bridge"
                and info.get("Scope") == "local" and not info.get("ConfigOnly")):
            yield name


def inspect_host():
    prerequisites()
    config = defaults()
    networks = sorted(bridges())
    proxy, imap, web = [], [], []
    # Treat the names as hints only. Never forward the raw listings (which
    # can include arbitrary labels and command lines) to a terminal or agent.
    rows = _docker("ps", "--format", "{{json .}}", error="Could not list running Docker services.")
    containers = [json.loads(row) for row in rows.splitlines()]
    for container in containers:
        image = container["Image"].split("@")[0].split("/")[-1].split(":")[0]
        name = container["Names"]
        attached = set(container["Networks"].split(",")).intersection(networks)
        if image == "traefik":
            proxy.append(attached)
        for service, matches in (("dovecot", imap), ("nginx", web)):
            if re.search(rf"(?:^|[_-]){service}-mailcow(?:[-_]\d+)?$", name):
                matches.append(attached)

    warnings = []
    if len(proxy) == 1 and len(proxy[0]) == 1:
        config["proxyNetwork"] = next(iter(proxy[0]))
    else:
        warnings.append("Choose the network your Traefik server uses to reach applications.")
    if len(imap) == len(web) == 1:
        config.update(location="local", imaps="dovecot-mailcow", https="nginx-mailcow")
        candidates = [n for n in imap[0] & web[0] if n != config["proxyNetwork"]
                      and "mailcow-network" not in n.lower()]
        if len(candidates) == 1:
            config["mailNetwork"] = candidates[0]
    if not config["mailNetwork"]:
        warnings.append("Choose a separate network with access to Mailcow. Check it cannot send mail without signing in.")
    if Path(config["directory"]).exists():
        warnings.append("The suggested folder already exists. Keep it for upgrades or choose a new empty location.")
    required = ["location", "mcp", "issuer", "mailNetwork", "proxyNetwork", "imaps", "https", "relayChecked"]
    return dict(status="detected", config=config, networks=networks, warnings=warnings,
                missing=[field for field in required if not config[field]],
                ingress=inspect_ingress(containers))
