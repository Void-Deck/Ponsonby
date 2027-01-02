"""Exercise ponsonby-setup with disposable Docker and local filesystem fixtures."""

import argparse
from contextlib import contextmanager, nullcontext
from copy import deepcopy
from dataclasses import replace
import errno
import fcntl
from html.parser import HTMLParser
import http.client
from http.cookies import SimpleCookie
from importlib import import_module
import json
import os
from pathlib import Path
import platform
import re
import selectors
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import time
from types import MethodType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.parse import urlencode


DOCKER_FIXTURE = r'''
import json
from pathlib import Path
import sys

root = Path(__file__).resolve().parent.parent
state = json.loads((root / "docker.json").read_text())
args = sys.argv[1:]
with (root / "docker.calls").open("a") as log:
    print(json.dumps(args), file=log)

if args == ["version", "--format", "{{.Server.Os}}/{{.Server.Arch}}"]:
    print(state["platform"])
elif args == ["info", "--format", "{{.ID}}"]:
    print(state["machine"])
elif args[:2] == ["compose", "version"]:
    print("Docker Compose version v2.32.4")
elif args == ["network", "ls", "--format", "{{.Name}}"]:
    print(*state["networks"], sep="\n")
elif args[:4] == ["network", "inspect", "--format", "{{json .}}"] and len(args) == 5:
    name = args[4]
    if name not in state["networks"]:
        sys.exit("Fixture network does not exist")
    network = state["networks"][name]
    replacement = root / f"replace-network-{name}"
    if replacement.exists():
        network["Id"] = replacement.read_text()
        (root / "docker.json").write_text(json.dumps(state))
        replacement.unlink()
    print(json.dumps(network))
elif args[:2] == ["container", "inspect"] or args[:1] == ["inspect"]:
    options = args[2:] if args[0] == "container" else args[1:]
    format_value = None
    if options[:1] == ["--type"]:
        if options[1] != "container":
            sys.exit("Fixture only inspects containers")
        options = options[2:]
    elif options[:1] == ["--type=container"]:
        options = options[1:]
    if options[:1] in (["--format"], ["-f"]):
        format_value, *options = options[1:]
    elif options and options[0].startswith("--format="):
        format_value, *options = [options[0].split("=", 1)[1], *options[1:]]
    if options[:1] == ["--"]:
        options = options[1:]
    if len(options) != 1 or options[0].startswith("-"):
        (root / "unsupported.docker").write_text(json.dumps(args))
        sys.exit("Docker container inspect outside fixture contract")
    name = options[0]
    container = state.get("containerInspect", {}).get(name)
    if container is None:
        sys.exit("PRIVATE-FIXTURE-DOCKER-STDERR")
    if container == "malformed":
        print("PRIVATE-FIXTURE-DOCKER-STDOUT")
    elif format_value == "{{json .}}":
        print(json.dumps(container))
    elif format_value is None:
        print(json.dumps([container]))
    else:
        fields = {
            "id": container["Id"], "name": container["Name"], "running": container["State"]["Running"],
            "image": container["Config"]["Image"], "networks": container["NetworkSettings"]["Networks"],
            "https": container["NetworkSettings"]["Ports"].get("443/tcp"),
        }
        if ".State.Status" in format_value:
            fields["status"] = container["State"].get("Status")
        print(json.dumps(fields))
elif args[:2] in (["container", "ls"], ["volume", "ls"]) or args[:1] == ["ps"]:
    filters = []
    for index, option in enumerate(args[:-1]):
        if option in ("--filter", "-f"):
            filters.append(args[index + 1])
    filters.extend(option.split("=", 1)[1] for option in args if option.startswith(("--filter=", "-f=")))
    project_prefix = "label=com.docker.compose.project="
    project = next((value.removeprefix(project_prefix) for value in filters if value.startswith(project_prefix)), None)
    networks = [value.removeprefix("network=") for value in filters if value.startswith("network=")]
    if project is not None:
        kind = "volume" if args[0] == "volume" else "container"
        for owned in state["projects"].get(project, {}).get(kind, []):
            print(owned)
    elif networks:
        include_created = any(flag in args for flag in ("--all", "-a"))
        for selector in networks:
            for name, network in state["networks"].items():
                if selector in {name, network["Id"]}:
                    members = state.get("networkContainerIDs", {}).get(selector, network["Containers"])
                    if members is None:
                        sys.exit("PRIVATE-FIXTURE-DOCKER-INVENTORY-STDERR")
                    for identifier in members:
                        print(identifier)
            if include_created:
                for identifier, attachments in state.get("createdContainerNetworks", {}).items():
                    if any(selector in {attached_name, endpoint["NetworkID"]}
                           for attached_name, endpoint in attachments.items()):
                        print(identifier)
    elif args[0] != "volume":
        for container in state["containers"]:
            print(json.dumps(container))
else:
    (root / "unsupported.docker").write_text(json.dumps(args))
    sys.exit("Docker call outside fixture contract")
'''


PYTHON_DNS_FIXTURE = r'''
import json
import os
from pathlib import Path
import runpy
import socket
import sys
import time

arguments = sys.argv[1:]
entry_index = next((index for index, value in enumerate(arguments) if value not in ("-I", "-B")), len(arguments))
entry = arguments[entry_index:]
if "-I" not in arguments[:entry_index] or not entry or (entry[0].startswith("-") and entry[0] != "-c"):
    os.execv(sys.executable, [sys.executable, *arguments])

root = Path(__file__).resolve().parent.parent
sys.executable = str(root / "bin/python3")
numeric_lookup = socket.getaddrinfo


def fixture_lookup(host, port, family=0, type=0, proto=0, flags=0):
    with socket.socket() as connection:
        connection.settimeout(1)
        listening = connection.connect_ex(("127.0.0.1", 8766)) == 0
    observation = {
        "host": host,
        "port": port,
        "listening": listening,
        "directory": any((root / path).exists() for path in ("install", "home/ponsonby")),
        "codeFile": (root / "private/setup-code").exists(),
    }
    with (root / "dns.calls").open("a", encoding="utf-8") as log:
        print(json.dumps(observation), file=log)
    stall = root / "stall-dns"
    if stall.exists() and stall.read_text(encoding="utf-8") == host:
        pid = root / "stalled-dns.pid"
        pending = pid.with_suffix(".pending")
        pending.write_text(str(os.getpid()), encoding="ascii")
        pending.replace(pid)
        time.sleep(20)
    answers = json.loads((root / "dns.json").read_text(encoding="utf-8")).get(host)
    if answers is None:
        raise socket.gaierror(socket.EAI_NONAME, "PRIVATE-FIXTURE-RESOLVER-DIAGNOSTIC")
    return [
        entry for address in answers
        for entry in numeric_lookup(address, port, family, type, proto, flags | socket.AI_NUMERICHOST)
    ]


if entry[0] == "-c":
    if len(entry) == 4 and (entry[-1].isdecimal() or entry[-1] == "https"):
        socket.getaddrinfo = fixture_lookup
    sys.argv = ["-c", *entry[2:]]
    exec(compile(entry[1], "<string>", "exec"), {"__name__": "__main__"})
else:
    # Keep child invocations through sys.executable on the same fixture.
    sys.argv = entry
    runpy.run_path(entry[0], run_name="__main__")
'''


UPGRADE_PLAN_FIXTURE = r'''
import json
import os
from pathlib import Path
import sys

root = Path(__file__).resolve().parent.parent
arguments = sys.argv[1:]
if arguments[:2] == ["-I", "-B"] and len(arguments) >= 4 and arguments[3].startswith("upgrade-"):
    command = arguments[3:]
    with (root / "upgrade.calls").open("a", encoding="utf-8") as log:
        print(json.dumps(command), file=log)
    if "--chat-passkeys" in command:
        index = command.index("--chat-passkeys")
        choice = command[index:index + 2]
        if choice not in (["--chat-passkeys", "on"], ["--chat-passkeys", "off"]):
            sys.exit("Upgrade passkey choice outside the fixture contract")
        del command[index:index + 2]
    submission = None
    if "--submission-host" in command:
        index = command.index("--submission-host")
        if command[index + 1:index + 2] not in (
            ["postfix-mailcow"], ["smtp.fixture.invalid"], ["172.21.94.1"], ["off"],
        ):
            sys.exit("Submission host outside the fixture contract")
        submission = command[index + 1]
        del command[index:index + 2]
    separate_sent = "--provider-does-not-file-sent" in command
    if separate_sent:
        index = command.index("--provider-does-not-file-sent")
        if command[index:index + 2] != ["--provider-does-not-file-sent", "yes"]:
            sys.exit("Sent filing choice outside the fixture contract")
        del command[index:index + 2]
    expected = ["upgrade-plan", "--directory", str(root / "backups" / "fixture")]
    plan = json.loads((root / "upgrade.json").read_text(encoding="utf-8"))
    if command == expected:
        refusal_file = root / "upgrade-refusal.json"
        baseline_refusal = json.loads(refusal_file.read_text(encoding="utf-8")) if refusal_file.exists() else None
        if baseline_refusal is not None and submission is None:
            print(json.dumps(baseline_refusal))
            sys.exit(1)
        discovery = plan.get("submissionDiscovery", {})
        if submission is not None and (discovery.get("choiceRequired") is True
                                       or submission == discovery.get("suggestedHost")
                                       or baseline_refusal is not None):
            enabled = submission != "off"
            plan["connectionsUrl"] = "https://login.example.invalid/authorize?view=connections"
            plan["approvedSending"] = {
                "enabled": enabled, "host": submission if enabled else "", "providerDoesNotFileSent": separate_sent,
            }
            plan["requiresEncryptedBackup"] = enabled
        print(json.dumps(plan))
    elif command[0] in ("upgrade-apply", "upgrade-interactive") and command[1:5] == [
        *expected[1:], "--approve", "c" * 64,
    ]:
        confirmation = command[5:]
        if confirmation not in ([], ["--confirm-server-wide-sign-in", "yes"]):
            sys.exit("Upgrade confirmation argument outside the fixture contract")
        # Simulate the host's refusal only to check the CLI forwarding and exit.
        if plan.get("requiresServerWideSignInConfirmation") is True and not confirmation:
            print(json.dumps({"status": "error", "error": "Host requires --confirm-server-wide-sign-in"}))
            sys.exit(1)
        print(json.dumps({"status": "verified"}))
    else:
        sys.exit("Upgrade call outside the fixture contract")
else:
    dns_fixture = Path(__file__).with_name("fixture_dns.py")
    os.execv(sys.executable, [sys.executable, "-I", "-B", str(dns_fixture), *arguments])
'''


def docker_observations():
    networks = {}
    for index, name in enumerate((
        "bridge", "ingress-client", "mailcow-network", "mail-client",
        "mail-spare", "events-client", "overlay-test",
    ), start=1):
        networks[name] = {
            "Name": name,
            "Id": f"{index:064x}",
            "Driver": "overlay" if name == "overlay-test" else "bridge",
            "Scope": "swarm" if name == "overlay-test" else "local",
            "Internal": False,
            "Ingress": False,
            "Options": {},
            "Containers": {},
            "Labels": {"fixture-private": "PRIVATE-DOCKER-METADATA"},
        }

    edge = {"Names": "fixture-edge", "Image": "traefik:v3.3", "Networks": "bridge,ingress-client"}
    mailcow = [
        {
            "Names": f"mailcowdockerized-{service}-mailcow-1",
            "Image": f"mailcow/{service}:fixture",
            "Networks": "bridge,mailcow-network,mail-client",
        }
        for service in ("dovecot", "nginx")
    ]
    containers = [edge, *mailcow]
    for index, container in enumerate(containers, start=1):
        for name in container["Networks"].split(","):
            networks[name]["Containers"][f"{index:064x}"] = {"Name": container["Names"]}

    return {
        "platform": "linux/amd64",
        "machine": "48900699-6a1b-4abc-8f91-4341cd10ec56",
        "projects": {},
        "networks": networks,
        "containers": containers,
    }


CHAT_PASSKEY_ORIGIN = (
    "https://mcp-endpoint-4e606abf1d478108321552be57c4c8e5.web-sandbox.oaiusercontent.com"
)
CHANGED_CHAT_PASSKEY_ORIGIN = (
    "https://mcp-endpoint-cc05ad4075a52cc6434d967e9ea2f97a.web-sandbox.oaiusercontent.com"
)


DIRECT_PROJECT = "direct-fixture"
DIRECT_ADDRESS = "10.77.0.40"
DIRECT_IMAGE = "ghcr.io/void-deck/ponsonby-server@sha256:" + "a" * 64


def direct_compose_fixture():
    """Resolved values for the public compose.direct.yaml recipe."""
    application = {
        "platform": "linux/amd64", "image": DIRECT_IMAGE, "pull_policy": "never",
        "init": True, "read_only": True, "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        "labels": {"traefik.enable": "false"},
    }
    durable_roles = ("config", "key", "reader", "grants", "anchor", "sessions")
    socket_paths = {
        "mcp-socket": "/run/ponsonby-ingress",
        "sign-in-socket": "/run/ponsonby-sign-in",
        "mail-link-sockets": "/run/ponsonby-mail-link",
    }

    def mount(role, *, read_only=None, path=None):
        volume = {
            "type": "volume", "source": role, "target": path or f"/var/lib/ponsonby/{role}",
            "volume": {"nocopy": True},
        }
        if read_only is not None:
            volume["read_only"] = read_only
        return volume

    def healthcheck(test, timeout="3s"):
        return {"test": test, "interval": "5s", "timeout": timeout, "retries": 5}

    sign_in_router = f"traefik.http.routers.{DIRECT_PROJECT}-sign-in"
    services = {
        "owner": application | {
            "profiles": ["owner"], "user": "62070:62070", "network_mode": "none",
            "logging": {"driver": "none"}, "command": ["doctor-local"],
            "entrypoint": ["/opt/ponsonby/ponsonby-stage", "owner-installed", "/var/lib/ponsonby"],
            "volumes": [mount(role, read_only=True) for role in durable_roles],
        },
        "ponsonby": application | {
            "restart": "unless-stopped", "user": "62070:62070", "network_mode": "none",
            "stop_grace_period": "35s",
            "command": [
                "serve-installed", "/var/lib/ponsonby", "/etc/ssl/certs/ca-certificates.crt",
                "/run/ponsonby-ingress/mcp.sock", "/run/ponsonby-sign-in/oauth.sock", "/run/ponsonby-mail-link",
            ],
            "volumes": [mount(role, read_only=role != "sessions") for role in durable_roles] + [
                mount(role, read_only=True if role == "mail-link-sockets" else None, path=path)
                for role, path in socket_paths.items()
            ],
            "depends_on": {"mail-link": {"condition": "service_healthy"}},
            "healthcheck": healthcheck([
                "CMD-SHELL", "/opt/ponsonby/probe-http mcp --socket /run/ponsonby-ingress/mcp.sock && "
                "/opt/ponsonby/probe-http sign-in --socket /run/ponsonby-sign-in/oauth.sock",
            ], "5s"),
        },
        "mail-link": application | {
            "restart": "unless-stopped", "user": "62073:62073",
            "command": ["mail-link", "/run/ponsonby-mail-link"],
            "environment": {
                "PONSONBY_MAILCOW_IMAPS_HOST": "dovecot-mailcow",
                "PONSONBY_MAILCOW_IMAPS_PORT": "993",
                "PONSONBY_MAILCOW_HTTPS_HOST": "nginx-mailcow",
                "PONSONBY_MAILCOW_HTTPS_PORT": "443",
            },
            "volumes": [mount("mail-link-sockets", read_only=False, path="/run/ponsonby-mail-link")],
            "networks": ["mailcow"],
            "healthcheck": healthcheck([
                "CMD-SHELL", "test -S /run/ponsonby-mail-link/imaps.sock && "
                "test -S /run/ponsonby-mail-link/https.sock",
            ]),
        },
        "mcp": application | {
            "restart": "unless-stopped", "user": "62074:62071", "entrypoint": ["/opt/ponsonby/socket-proxy"],
            "command": ["/run/ponsonby-ingress/mcp.sock"],
            "volumes": [mount("mcp-socket", read_only=True, path="/run/ponsonby-ingress")],
            "networks": {"mcp-clients": {"aliases": [f"{DIRECT_PROJECT}-mcp"]}},
            "depends_on": {"ponsonby": {"condition": "service_healthy"}},
            "healthcheck": healthcheck(["CMD", "/opt/ponsonby/probe-http", "mcp", "--proxy"]),
        },
        "sign-in": application | {
            "restart": "unless-stopped", "user": "62072:62072", "entrypoint": ["/opt/ponsonby/socket-proxy"],
            "command": ["/run/ponsonby-sign-in/oauth.sock"],
            "volumes": [mount("sign-in-socket", read_only=True, path="/run/ponsonby-sign-in")],
            "networks": ["traefik"],
            "labels": {
                "traefik.enable": "true", "traefik.docker.network": "ingress-client",
                f"{sign_in_router}.rule": (
                    "Host(`login.example.invalid`) && (Path(`/.well-known/oauth-authorization-server`) || "
                    "(Method(`GET`) && Path(`/.well-known/oauth-protected-resource`)) || Path(`/authorize`) || "
                    "Path(`/callback`) || Path(`/token`) || Path(`/revoke`))"
                ),
                f"{sign_in_router}.entrypoints": "websecure", f"{sign_in_router}.tls": "true",
                f"{sign_in_router}.tls.certresolver": "", f"{sign_in_router}.observability.accesslogs": "false",
                f"{sign_in_router}.observability.tracing": "false", f"{sign_in_router}.service": f"{DIRECT_PROJECT}-sign-in",
                f"traefik.http.services.{DIRECT_PROJECT}-sign-in.loadbalancer.server.port": "8080",
            },
            "depends_on": {"ponsonby": {"condition": "service_healthy"}},
            "healthcheck": healthcheck(["CMD", "/opt/ponsonby/probe-http", "sign-in", "--proxy"]),
        },
    }
    return {
        "name": DIRECT_PROJECT,
        "services": services,
        "volumes": {
            role: {"external": True, "name": f"{DIRECT_PROJECT}_{role}"} for role in (*durable_roles, *socket_paths)
        },
        "networks": {
            role: {"external": True, "name": name}
            for role, name in {"traefik": "ingress-client", "mailcow": "mail-client", "mcp-clients": "direct-clients"}.items()
        },
    }


def direct_address_override(address=DIRECT_ADDRESS):
    return {"services": {"mcp": {"networks": {"mcp-clients": {"ipv4_address": address}}}}}


def first_line(pipe, timeout):
    deadline = time.monotonic() + timeout
    content = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(pipe, selectors.EVENT_READ)
        while len(content) < 65536:
            remaining = max(0, deadline - time.monotonic())
            if not selector.select(remaining):
                raise AssertionError("No waiting line before deadline")
            fragment = os.read(pipe.fileno(), 4096)
            if not fragment:
                raise AssertionError("The installer exited before reporting waiting")
            content.extend(fragment)
            if b"\n" in content:
                return bytes(content).split(b"\n", maxsplit=1)
    raise AssertionError("Waiting line exceeds fixture capture limit")


def setup_page():
    connection = http.client.HTTPConnection("127.0.0.1", 8766, timeout=3)
    try:
        connection.request("GET", "/")
        response = connection.getresponse()
        return response.status, response.read(65536)
    finally:
        connection.close()


class WizardInstallForm(HTMLParser):
    def __init__(self):
        super().__init__()
        self.inside_install = False
        self.token = None

    def handle_starttag(self, tag, attributes):
        attributes = dict(attributes)
        if tag == "form":
            self.inside_install = attributes.get("action") == "/install"
        if self.inside_install and tag == "input" and attributes.get("name") == "token":
            self.token = attributes.get("value")

    def handle_endtag(self, tag):
        if tag == "form":
            self.inside_install = False


def wizard_request(path, cookies, fields=None):
    connection = http.client.HTTPConnection("127.0.0.1", 8766, timeout=5)
    headers = {}
    if cookies:
        headers["Cookie"] = "; ".join(f"{name}={cookie.coded_value}" for name, cookie in cookies.items())
    try:
        if fields is None:
            connection.request("GET", path, headers=headers)
        else:
            headers.update({
                "Origin": "http://127.0.0.1:8766",
                "Referer": "http://127.0.0.1:8766/",
                "Content-Type": "application/x-www-form-urlencoded",
            })
            connection.request("POST", path, urlencode(fields), headers)
        response = connection.getresponse()
        for name, value in response.getheaders():
            if name.lower() == "set-cookie":
                cookies.load(value)
        return response.status, response.getheader("Location"), response.read(65536)
    finally:
        connection.close()


def claim_controlling_terminal():
    fcntl.ioctl(0, termios.TIOCSCTTY)


TERMINAL_CSI = re.compile(rb"\x1b\[[0-?]*[ -/]*[@-~]")
TERMINAL_SGR = re.compile(rb"\x1b\[([\d;:]*)m")
SAFE_MAIL_CHOICE = "I still need to check"
SETUP_CODE = re.compile(r"(?m)^[ \t]*([A-Za-z0-9_-]{32})[ \t]*\r?$")
CHATGPT_CALLBACK = "https://chatgpt.com/connector_platform_oauth_redirect"
MAILCOW_NAME = "mailcow.example.invalid"
MAILCOW_CLIENT_ID = "fictional-terminal-mailcow-client"
MAILCOW_CLIENT_SECRET = "fictional-terminal-mailcow-secret-with-@-and-!"
TERMINAL_PLAN_APPROVAL = "Approve and install"
CALENDAR_HISTORY_OFF = "Leave tasks and appointments off"
CALENDAR_HISTORY_VERIFIED = "I verified that CalDAV history has no cutoff"
CALENDAR_ZONE = "Pacific/Auckland"
MAILBOX_SIGN_IN = re.compile(
    r"(?i)\b(?:mailbox(?:es)?|users?|owners?)\b.{0,160}\b(?:sign.in|signing in)\b"
    r"|\b(?:sign.in|signing in)\b.{0,160}\b(?:mailbox(?:es)?|users?|owners?)\b",
)
MAILBOX_APPROVAL = re.compile(
    r"(?i)\b(?:approve|approval|consent)\b.{0,80}\b(?:own|individually|themselves)\b"
    r"|\b(?:own|individually|themselves)\b.{0,80}\b(?:approve|approval|consent)\b",
)
BROWSER_SETUP_DETAILS = ("127.0.0.1:8766", "ssh -N", "SSH destination")


def terminal_text(content):
    return TERMINAL_CSI.sub(b"", content).decode("utf-8", errors="replace")


def has_setup_question(content):
    recent_lines = terminal_text(content).split("\n")[-6:]
    prompt = recent_lines[-1].strip()
    if not re.search(r"(?:[?:>]|\[[^\[\]]+\])$", prompt):
        return False

    # Plain prompts may put the field label and example above the input marker.
    label = " ".join(recent_lines)
    return re.search(
        r"\b(?:hostname|host name|domain|dns|mcp|issuer|mailcow|docker host|"
        r"installation|directory|project|network|local|remote)\b"
        r"|\b(?:[a-z0-9][a-z0-9-]*\.)+[a-z][a-z0-9-]*\b",
        label,
        flags=re.IGNORECASE,
    ) is not None


def read_terminal(terminal, *, ready=None, expected=None, timeout=10):
    deadline = time.monotonic() + timeout
    content = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(terminal, selectors.EVENT_READ)
        while time.monotonic() < deadline and len(content) < 131072:
            remaining = deadline - time.monotonic()
            # Finish reading the redraw before sending the next key.
            frame_ready = ready is not None and ready(bytes(content))
            if not selector.select(min(remaining, 0.08) if frame_ready else remaining):
                if frame_ready:
                    return bytes(content)
                break
            try:
                fragment = os.read(terminal, 4096)
            except OSError as error:
                if error.errno != errno.EIO:  # Linux signals a closed PTY this way.
                    raise
                fragment = b""
            if not fragment:
                if ready is None:
                    return bytes(content)
                break
            content.extend(fragment)
    if expected is None:
        return bytes(content)
    raise AssertionError(f"Terminal did not show {expected}")


def plain_setup_prompt(terminal, title, *, option=None):
    def prompt_shown(content):
        screen = terminal_text(content).rstrip()
        return title in screen and (option is None or option in screen) and screen.endswith((":", ">"))

    return terminal_text(read_terminal(terminal, ready=prompt_shown, expected=title))


def choose_setup_option(terminal, screen, option):
    row = re.search(rf"(?m)^[ \t]*(\d+)[.)]\s+{re.escape(option)}(?=\s|$)", screen)
    if row is None:
        raise AssertionError(f"Terminal did not offer {option}")
    os.write(terminal, row[1].encode() + b"\r")


def has_terminal_color(content):
    foreground_or_background = set(range(30, 39)) | set(range(40, 49))
    foreground_or_background |= set(range(90, 98)) | set(range(100, 108))
    for match in TERMINAL_SGR.finditer(content):
        for parameter in match[1].split(b";"):
            code = parameter.split(b":", maxsplit=1)[0]
            if code and int(code) in foreground_or_background:
                return True
    return False


def rendered_menu_choice(content, choice):
    # Preserve text markers and non-color styling for the choice, independent of cursor moves.
    without_cursor_controls = TERMINAL_CSI.sub(
        lambda match: match[0] if match[0].endswith(b"m") else b"", content,
    )
    for line in reversed(without_cursor_controls.splitlines()):
        if choice in terminal_text(line):
            return line.strip()
    return None


class SetupCLI(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory(prefix="ponsonby-setup-")
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name).resolve()
        tools = self.root / "bin"
        tools.mkdir()
        openssl = shutil.which("openssl")
        if openssl is None:
            self.fail("Install the CLI prerequisite openssl before running this suite")
        (tools / "openssl").symlink_to(openssl)
        dns_fixture = tools / "fixture_dns.py"
        dns_fixture.write_text(PYTHON_DNS_FIXTURE, encoding="utf-8")
        python = tools / "python3"
        python.write_text(
            f'#!/bin/sh\nexec {shlex.quote(sys.executable)} -I -B {shlex.quote(str(dns_fixture))} "$@"\n',
            encoding="utf-8",
        )
        python.chmod(0o755)
        docker = tools / "docker"
        docker.write_text("#!/usr/bin/env python3\n" + DOCKER_FIXTURE, encoding="utf-8")
        docker.chmod(0o755)
        home = self.root / "home"
        home.mkdir(mode=0o700)
        self.env = {
            "HOME": str(home),
            "PATH": str(tools),
            "LANG": "C",
            "TERM": "dumb",
        }
        self.observations = docker_observations()
        self.save_docker_observations()
        self.installation = self.root / "install"
        self.private = self.root / "private"
        self.private.mkdir(mode=0o700)
        self.code = self.private / "setup-code"
        self.limits_file = self.private / "limits.json"
        self.registration_file = self.private / "registration.json"
        self.credentials_file = self.private / "assistant.json"
        self.config = {
            "location": "local",
            "directory": str(self.installation),
            "project": "setup-fixture",
            "mcp": "mcp.example.invalid",
            "issuer": "login.example.invalid",
            "proxyNetwork": "ingress-client",
            "mailNetwork": "mail-client",
            "relayChecked": True,
        }
        self.public_dns = {
            self.config["mcp"]: ["93.184.215.14"],
            self.config["issuer"]: ["2606:4700:4700::1111"],
            "changed.example.invalid": ["93.184.215.14"],
        }
        self.set_dns_answers()

    def set_dns_answers(self, **overrides):
        answers = self.public_dns | overrides
        (self.root / "dns.json").write_text(json.dumps(answers), encoding="utf-8")

    def dns_lookups(self):
        log = self.root / "dns.calls"
        if not log.exists():
            return []
        return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]

    def assert_public_dns_checks(self, observations, *, hosts):
        self.assertEqual({observation["host"] for observation in observations}, set(hosts))
        self.assert_dns_checked_before_setup(observations)

    def assert_dns_checked_before_setup(self, observations):
        for observation in observations:
            self.assertIn(str(observation["port"]), ("443", "https"))
            self.assertFalse(observation["listening"], "Setup listened before the public DNS checks")
            self.assertFalse(observation["directory"], "Setup created an installation before the DNS checks")
            self.assertFalse(observation["codeFile"], "Setup created a code before the public DNS checks")

    def assert_safe_dns_error(self, output, field, *addresses):
        role = r"\b(?:assistant|MCP|Ponsonby name)\b" if field == "mcp" else r"\b(?:issuer|sign[ -]in)\b"
        self.assertRegex(output, re.compile(role, re.I))
        for secret in ("PRIVATE-FIXTURE-RESOLVER-DIAGNOSTIC", *addresses):
            self.assertNotIn(secret, output)

    def save_docker_observations(self):
        (self.root / "docker.json").write_text(json.dumps(self.observations), encoding="utf-8")

    def set_ingress_probe(self, tool, arguments, output, *, exit_status=0, stderr=""):
        executable = self.root / "bin" / tool
        if output is None:
            executable.unlink(missing_ok=True)
            return
        executable.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            f"if sys.argv[1:] != {arguments!r}:\n"
            "    sys.exit('Host probe call outside fixture contract')\n"
            f"sys.stdout.write({output!r})\n"
            f"sys.stderr.write({stderr!r})\n"
            f"sys.exit({exit_status!r})\n",
            encoding="utf-8",
        )
        executable.chmod(0o755)

    def assert_docker_calls_read_only(self):
        unsupported = self.root / "unsupported.docker"
        self.assertFalse(unsupported.exists(), "The CLI made an undocumented Docker call")
        log = self.root / "docker.calls"
        for line in log.read_text(encoding="utf-8").splitlines() if log.exists() else []:
            args = json.loads(line)
            self.assertTrue(
                args[:1] in (["version"], ["info"], ["ps"])
                or args[:2] in (
                    ["compose", "version"], ["network", "ls"], ["network", "inspect"],
                    ["container", "ls"], ["container", "inspect"], ["volume", "ls"],
                ) or args[:1] == ["inspect"],
                "The CLI attempted a Docker mutation",
            )

    def command(self, *args, input=None):
        result = subprocess.run(
            [BINARY, *args], input=b"" if input is None else input.encode(),
            capture_output=True, env=self.env, cwd=self.root, timeout=15,
        )
        self.assert_docker_calls_read_only()
        return result

    def machine_response(self, result, *, error=False):
        if error:
            self.assertNotEqual(result.returncode, 0, "Expected a structured refusal")
        else:
            self.assertEqual(result.returncode, 0, "Expected the CLI command to succeed")
        response = json.loads(result.stdout)
        self.assertIsInstance(response, dict)
        if error:
            self.assertEqual(response.get("status"), "error")
        return response

    def plan(self, config=None):
        result = self.command("plan", "--config", "-", input=json.dumps(config or self.config))
        response = self.machine_response(result)
        self.assertEqual(response.get("status"), "ready")
        self.assertRegex(response["approval"], r"^[a-f0-9]{64}$")
        self.assertFalse(self.installation.exists(), "Planning created the installation")
        self.assertFalse(self.code.exists(), "Planning wrote a one-time code")
        return response

    def apply_args(self, approval, code=None):
        config_file = self.root / "setup.json"
        config_file.write_text(json.dumps(self.config), encoding="utf-8")
        return [
            "apply", "--config", str(config_file), "--approve", approval,
            "--code-file", str(self.code if code is None else code),
        ]

    @contextmanager
    def start_apply(self, approval, code=None):
        with subprocess.Popen(
            [BINARY, *self.apply_args(approval, code)], env=self.env, cwd=self.root,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True,
        ) as process:
            try:
                yield process
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=5)

    def existing_proxy_observation(self, proxy="caddy", *, name="fixture-existing-edge", image=None):
        identifier = "a" * 64
        network = self.observations["networks"]["ingress-client"]
        frontend = self.observations["networks"]["bridge"]
        network["Internal"] = True
        network["Containers"] = {}
        frontend["Containers"] = {
            member_id: member for member_id, member in frontend["Containers"].items()
            if member["Name"] != "fixture-edge"
        }
        attachments = {}
        for bridge, endpoint in ((network, "8" * 64), (frontend, "9" * 64)):
            bridge["Containers"][identifier] = {"Name": name, "EndpointID": endpoint}
            attachments[bridge["Name"]] = {
                "NetworkID": bridge["Id"], "EndpointID": endpoint, "Aliases": [name], "DNSNames": [name],
            }
        self.observations["containers"] = [
            container for container in self.observations["containers"] if container["Names"] not in {
                "fixture-edge", "fixture-existing-edge", name,
            }
        ]
        binding = [
            {"HostIp": "::", "HostPort": "443"},
            {"HostIp": "0.0.0.0", "HostPort": "443"},
        ]
        image = image or f"{proxy}:fixture"
        self.observations["containers"].append({
            "Names": name, "Image": image, "Networks": "ingress-client,bridge", "ID": identifier,
        })
        inspection = {
            "Id": identifier,
            "Name": f"/{name}",
            "State": {"Status": "running", "Running": True},
            "Config": {"Image": image, "Labels": {"fixture-private": "PRIVATE-DOCKER-METADATA"}},
            "HostConfig": {"PortBindings": {"443/tcp": binding}},
            "NetworkSettings": {
                "Ports": {"443/tcp": binding},
                "Networks": attachments,
            },
        }
        self.observations["containerInspect"] = {name: inspection}
        return name, network, inspection

    def proxy_plan(self, name, *, proxy="caddy", config=None, from_file=False):
        self.save_docker_observations()
        config_text = json.dumps(self.config if config is None else config)
        source = "-"
        if from_file:
            config_file = self.root / "proxy-plan.json"
            config_file.write_text(config_text, encoding="utf-8")
            source = str(config_file)
        result = self.command("proxy", "plan", "--config", source, "--proxy", proxy, "--proxy-container", name,
                              input=None if from_file else config_text)
        self.assertFalse(self.installation.exists(), "Proxy planning wrote an installation")
        self.assertFalse((self.root / "home" / "ponsonby").exists())
        self.assertEqual(list(self.private.iterdir()), [], "Proxy planning produced private material")
        return result

    def assert_proxy_plan_refused(self, result, *private_values):
        response = self.machine_response(result, error=True)
        self.assertNotIn("proxyConfig", response)
        self.assertNotIn("compose", response)
        self.assertNotIn("approval", response)
        output = (result.stdout + result.stderr).decode()
        for private in ("PRIVATE-FIXTURE-DOCKER", "PRIVATE-DOCKER-METADATA", *private_values):
            self.assertNotIn(private, output)

    def test_proxy_plan_isolates_frontends_with_explicit_tls_routes(self):
        routes = (
            "/mcp", "/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp",
            "/.well-known/oauth-authorization-server", "/callback", "/authorize", "/token", "/revoke",
        )
        for proxy in ("caddy", "nginx"):
            with self.subTest(proxy=proxy):
                name, network, _ = self.existing_proxy_observation(proxy)
                if proxy == "nginx":
                    network["Options"]["com.docker.network.bridge.enable_icc"] = "true"
                earlier_lookups = len(self.dns_lookups())
                result = self.proxy_plan(name, proxy=proxy, from_file=proxy == "nginx")
                plan = self.machine_response(result)
                self.assertEqual(plan["status"], "planned")
                self.assertEqual(plan["proxy"], proxy)
                self.assertEqual(plan["proxyContainer"], name)
                self.assertEqual(plan["proxyNetwork"], self.config["proxyNetwork"])
                self.assertEqual(plan["httpsBindings"], ["0.0.0.0", "::"])
                self.assertNotIn("approval", plan)
                self.assert_public_dns_checks(self.dns_lookups()[earlier_lookups:],
                                              hosts=(self.config["mcp"], self.config["issuer"]))

                compose = plan["compose"]
                self.assertEqual(compose["networks"]["edge"],
                                 {"external": True, "name": self.config["proxyNetwork"]})
                attached = {name: service for name, service in compose["services"].items()
                            if "edge" in service.get("networks", {})}
                self.assertEqual(set(attached), {"mcp", "sign-in"})
                for role, service in attached.items():
                    self.assertEqual(set(service["networks"]), {"edge"})
                    self.assertEqual(service["networks"]["edge"]["aliases"], [f"ponsonby-private-{role}"])
                    self.assertEqual(service["labels"]["traefik.enable"], "false")
                    self.assertFalse(service.get("ports"), f"{role} published an ingress port")
                    self.assertNotRegex(json.dumps(service), r"(?i)enrollment|setup[-_]code|client[-_]secret")

                rendered = plan["proxyConfig"]
                for field in ("mcp", "issuer"):
                    self.assertIn(self.config[field], rendered)
                for route in routes:
                    path_pattern = re.escape(route).replace(r"\.", r"(?:\\?\.|\[\.\])")
                    self.assertRegex(rendered, path_pattern + r'(?=[\s"\x27;{}|$)])')
                for role in ("mcp", "sign-in"):
                    self.assertIn(f"ponsonby-private-{role}:8080", rendered)
                self.assertRegex(rendered, r"\b404\b")
                self.assertRegex(rendered, r"\bGET\b")
                self.assertRegex(rendered, r"\bPOST\b")
                self.assertNotRegex(rendered, r"(?i)enroll|request_body|\$request_(?:body|headers?)")
                if proxy == "nginx":
                    self.assertRegex(rendered, r"(?m)^\s*listen\s+[^;]*\b443\b[^;]*\bssl\b")
                    self.assertNotRegex(rendered, r"(?m)^\s*listen\s+[^;]*\b80\b")
                    self.assertRegex(rendered, r"\baccess_log\s+off\s*;")
                    self.assertRegex(rendered, r"\berror_log\s+/dev/null\b")
                requirements = json.dumps(plan["requirements"]).lower()
                self.assertRegex(requirements, r"\b(?:tls|certificat\w*)\b")
                self.assertRegex(requirements, r"\b(?:logs?|logging)\b")
                self.assertRegex(requirements, r"\b(?:live|reach(?:es|able|ability)?|routing|routes?|discovery)\b")
                self.assertNotIn("PRIVATE-DOCKER-METADATA", result.stdout.decode())

    def test_proxy_plan_refuses_wrong_publish_port_and_network_topology(self):
        self.existing_proxy_observation()
        original = deepcopy(self.observations)
        container_name = "fixture-existing-edge"
        for problem in (
            "stopped", "loopback only", "IPv6 loopback only", "wrong host port", "wrong container port",
            "incorrect network id", "missing attachment", "non-internal bridge", "Swarm bridge", "Docker ingress",
            "another connected member", "another stopped member", "mail attachment", "event attachment",
            "reserved alias", "Mailcow nginx", "disagreeing identity", "malformed inspect", "missing inspect",
        ):
            with self.subTest(problem=problem):
                self.observations = deepcopy(original)
                network = self.observations["networks"]["ingress-client"]
                observations = self.observations["containerInspect"]
                inspected = observations[container_name]
                networks = inspected["NetworkSettings"]["Networks"]
                ports = inspected["NetworkSettings"]["Ports"]
                config = self.config
                if problem == "stopped":
                    inspected["State"].update(Running=False, Status="exited")
                elif problem == "loopback only":
                    ports["443/tcp"] = [{"HostIp": "127.0.0.2", "HostPort": "443"}]
                elif problem == "IPv6 loopback only":
                    ports["443/tcp"] = [{"HostIp": "::1", "HostPort": "443"}]
                elif problem == "wrong host port":
                    ports["443/tcp"] = [{"HostIp": "0.0.0.0", "HostPort": "8443"}]
                elif problem == "wrong container port":
                    ports["8443/tcp"] = ports.pop("443/tcp")
                elif problem == "incorrect network id":
                    networks["ingress-client"]["NetworkID"] = "f" * 64
                elif problem == "missing attachment":
                    del networks["ingress-client"]
                elif problem == "non-internal bridge":
                    network["Internal"] = False
                elif problem == "Swarm bridge":
                    network["Scope"] = "swarm"
                elif problem == "Docker ingress":
                    network["Ingress"] = True
                elif problem == "another connected member":
                    network["Containers"]["c" * 64] = {"Name": "fixture-other"}
                elif problem == "another stopped member":
                    listed = [inspected["Id"], "b" * 64]
                    self.observations["networkContainerIDs"] = {network["Name"]: listed, network["Id"]: listed}
                elif problem == "mail attachment":
                    networks["mail-client"] = {"NetworkID": self.observations["networks"]["mail-client"]["Id"]}
                elif problem == "event attachment":
                    config = dict(self.config, eventNetwork="events-client", eventsChecked=True)
                    networks["events-client"] = {"NetworkID": self.observations["networks"]["events-client"]["Id"]}
                elif problem == "reserved alias":
                    networks["ingress-client"]["Aliases"].append("ponsonby-private-sign-in")
                elif problem == "Mailcow nginx":
                    name, _, _ = self.existing_proxy_observation(
                        "nginx", name="mailcowdockerized-nginx-mailcow-1", image="mailcow/nginx:fixture",
                    )
                    self.assert_proxy_plan_refused(self.proxy_plan(name, proxy="nginx"))
                    continue
                elif problem == "disagreeing identity":
                    inspected["Id"] = "d" * 64
                elif problem == "malformed inspect":
                    observations[container_name] = "malformed"
                elif problem == "missing inspect":
                    del observations[container_name]
                self.assert_proxy_plan_refused(self.proxy_plan(container_name, config=config))

    def test_proxy_plan_requires_complete_name_and_id_membership_inventories(self):
        name, network, inspection = self.existing_proxy_observation()
        bridge_name, bridge_id = network["Name"], network["Id"]
        baseline = deepcopy(self.observations)

        planned = self.machine_response(self.proxy_plan(name))
        self.assertEqual(planned["status"], "planned")

        for membership, attachments in (
            ("name only", {bridge_name: {"NetworkID": ""}}),
            ("ID only", {"fixture-former-bridge-name": {"NetworkID": bridge_id}}),
        ):
            with self.subTest(extra_created_member=membership):
                self.observations = deepcopy(baseline)
                # A created container can have network configuration without a live endpoint.
                self.observations["createdContainerNetworks"] = {"b" * 64: attachments}
                self.assert_proxy_plan_refused(self.proxy_plan(name), "b" * 64)

        for selector_type, selector in (("name", bridge_name), ("ID", bridge_id)):
            for evidence, members in (
                ("missing proxy", []),
                ("failed command", None),
                ("invalid identifier", [inspection["Id"], "PRIVATE-FIXTURE-BAD-MEMBER-ID"]),
            ):
                with self.subTest(selector=selector_type, evidence=evidence):
                    self.observations = deepcopy(baseline)
                    self.observations["networkContainerIDs"] = {selector: members}
                    self.assert_proxy_plan_refused(self.proxy_plan(name), "PRIVATE-FIXTURE-BAD-MEMBER-ID")

    def test_proxy_plan_requires_live_proxy_matching_endpoint_and_peer_traffic(self):
        name, _, _ = self.existing_proxy_observation()
        baseline = deepcopy(self.observations)
        option = "com.docker.network.bridge.enable_icc"
        for problem in (
            "paused while running", "restarting while running", "missing lifecycle status",
            "member name mismatch", "member endpoint mismatch", "both endpoints truncated",
            "member is not an object", "missing member endpoint", "options are not an object",
            "missing options", "peer traffic disabled", "peer traffic setting is not a string",
            "no frontend attached", "only an internal frontend attached",
        ):
            with self.subTest(problem=problem):
                self.observations = deepcopy(baseline)
                networks = self.observations["networks"]
                edge = networks["ingress-client"]
                proxy = self.observations["containerInspect"][name]
                identifier = proxy["Id"]
                edge_member = edge["Containers"][identifier]
                attachments = proxy["NetworkSettings"]["Networks"]
                edge_endpoint = attachments["ingress-client"]
                if problem == "paused while running":
                    proxy["State"]["Status"] = "paused"
                elif problem == "restarting while running":
                    proxy["State"]["Status"] = "restarting"
                elif problem == "missing lifecycle status":
                    del proxy["State"]["Status"]
                elif problem == "member name mismatch":
                    edge_member["Name"] = "PRIVATE-FIXTURE-MEMBER-NAME"
                elif problem == "member endpoint mismatch":
                    edge_member["EndpointID"] = "7" * 64
                elif problem == "both endpoints truncated":
                    edge_member["EndpointID"] = edge_endpoint["EndpointID"] = "8" * 12
                elif problem == "member is not an object":
                    edge["Containers"][identifier] = ["PRIVATE-FIXTURE-MALFORMED-MEMBER"]
                elif problem == "missing member endpoint":
                    del edge_member["EndpointID"]
                elif problem == "options are not an object":
                    edge["Options"] = ["PRIVATE-FIXTURE-MALFORMED-OPTIONS"]
                elif problem == "missing options":
                    del edge["Options"]
                elif problem == "peer traffic disabled":
                    edge["Options"][option] = "false"
                elif problem == "peer traffic setting is not a string":
                    edge["Options"][option] = True
                elif problem == "no frontend attached":
                    del attachments["bridge"]
                    del networks["bridge"]["Containers"][identifier]
                    next(row for row in self.observations["containers"] if row.get("ID") == identifier)["Networks"] = (
                        "ingress-client"
                    )
                elif problem == "only an internal frontend attached":
                    networks["bridge"]["Internal"] = True
                self.assert_proxy_plan_refused(
                    self.proxy_plan(name), "PRIVATE-FIXTURE-MEMBER-NAME", "PRIVATE-FIXTURE-MALFORMED-MEMBER",
                    "PRIVATE-FIXTURE-MALFORMED-OPTIONS",
                )

    def test_proxy_plan_rechecks_setup_preconditions_and_rejects_unsafe_names(self):
        name, _, _ = self.existing_proxy_observation()
        self.set_dns_answers(**{self.config["issuer"]: ["93.184.215.14", "127.0.0.8"]})
        self.assert_proxy_plan_refused(self.proxy_plan(name), "127.0.0.8")
        self.set_dns_answers()
        for changes in (
            {"issuer": self.config["mcp"]},
            {"mailNetwork": self.config["proxyNetwork"]},
            {"directory": str(self.root / "absent-parent" / "install")},
            {"relayChecked": False},
        ):
            with self.subTest(config=next(iter(changes))):
                self.assert_proxy_plan_refused(self.proxy_plan(name, config=dict(self.config, **changes)))

        sentinel = self.root / "unexpected-shell-command"
        for unsafe in ("--PRIVATE-FIXTURE-OPTION", f"edge;touch ${{PWD}}/{sentinel.name}"):
            with self.subTest(name=unsafe):
                self.assert_proxy_plan_refused(self.proxy_plan(unsafe), unsafe)
                self.assertFalse(sentinel.exists())

    def test_help_and_noninteractive_default(self):
        help_result = self.command("--help")
        self.assertEqual(help_result.returncode, 0)
        for command in (b"inspect", b"plan", b"apply", b"upgrade", b"check-updates"):
            self.assertIn(command, help_result.stdout + help_result.stderr)
        default_result = self.command()
        self.assertNotEqual(default_result.returncode, 0)
        self.assertTrue((default_result.stdout + default_result.stderr).strip())

    def simulated_upgrade(self, *, status="ready", sign_in_required=True, submission_discovery=None, **plan_fields):
        tools = self.root / "bin"
        fixture = tools / "upgrade_plan.py"
        fixture.write_text(UPGRADE_PLAN_FIXTURE, encoding="utf-8")
        (tools / "python3").write_text(
            f'#!/bin/sh\nexec {shlex.quote(sys.executable)} -I -B {shlex.quote(str(fixture))} "$@"\n',
            encoding="utf-8",
        )
        self.installation = self.root / "backups" / "fixture"
        self.installation.mkdir(mode=0o700, parents=True, exist_ok=True)
        original_compose = self.installation / "compose.yaml"
        original_compose.write_text("name: fixture\n", encoding="utf-8")
        original_compose.chmod(0o600)
        plan = {"status": status}
        if status == "ready":
            plan |= {
                "project": "fixture", "directory": str(self.installation),
                "currentImage": DIRECT_IMAGE, "image": DIRECT_IMAGE[:-64] + "b" * 64,
                "services": ["reader"], "backupParent": str(self.installation.parent),
                "downtime": True, "approval": "c" * 64,
            }
            if sign_in_required is not ...:
                plan["requiresServerWideSignInConfirmation"] = sign_in_required
            if sign_in_required is True:
                plan["warnings"] = ["Mailcow sign-in will be available server-wide. All mailboxes must reconnect."]
            else:
                plan["warnings"] = ["Server-wide sign-in stays active."]
        if submission_discovery is not None:
            plan["submissionDiscovery"] = submission_discovery
        plan.update(plan_fields)
        (self.root / "upgrade.json").write_text(json.dumps(plan), encoding="utf-8")
        (self.root / "upgrade.calls").write_text("", encoding="utf-8")

    def upgrade_host_calls(self):
        calls = (self.root / "upgrade.calls").read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in calls]

    def assert_upgrade_has_only_planned(self):
        self.assertEqual(self.upgrade_host_calls(), [
            ["upgrade-plan", "--directory", str(self.installation)],
        ])
        self.assertEqual(list(self.installation.parent.iterdir()), [self.installation])
        compose = self.installation / "compose.yaml"
        self.assertEqual(list(self.installation.iterdir()), [compose])
        self.assertEqual(compose.read_text(encoding="utf-8"), "name: fixture\n")
        self.assertEqual(list((self.root / "home").iterdir()), [])
        self.assert_docker_calls_read_only()

    def upgrade_backup_prompt(self, terminal):
        screen = plain_setup_prompt(terminal, "Encrypted backup (recommended)", option="Unencrypted backup folder")
        notice = "\n".join(line for line in screen.splitlines() if not re.match(r"\s*\d+[.)]", line))
        self.assertRegex(notice, r"\bage\b(?!-keygen)")
        self.assertRegex(notice, r"\bage-keygen\b")
        return screen

    def test_guided_encryption_stops_before_paths_or_keys_when_packages_are_unavailable_or_declined(self):
        try:
            distro = platform.freedesktop_os_release().get("ID") if sys.platform.startswith("linux") else None
        except OSError:
            distro = None
        can_offer_apt = (
            distro in {"debian", "ubuntu"} and os.access("/usr/bin/apt-get", os.X_OK)
            and (os.geteuid() == 0 or os.access("/usr/bin/sudo", os.X_OK))
        )
        for choice in ("Encrypted backup (recommended)", "Encrypted age archive (use my key)"):
            with self.subTest(choice=choice):
                self.simulated_upgrade()
                with self.start_interactive("upgrade", "--directory", str(self.installation), "--plain") as (
                    terminal, process,
                ):
                    screen = self.upgrade_backup_prompt(terminal)
                    self.assertNotIn("Install packages", screen)
                    choose_setup_option(terminal, screen, choice)
                    if can_offer_apt:
                        offer = plain_setup_prompt(terminal, "Install packages", option="No")
                        self.assertRegex(offer, r"(?i)\bapt(?:-get)?\b")
                        self.assertRegex(offer, r"(?i)\b(?:refresh|update)\b")
                        self.assert_upgrade_has_only_planned()
                        # Select the named refusal even if a regression changes the default.
                        choose_setup_option(terminal, offer, "No")
                    outcome = terminal_text(read_terminal(terminal))
                    self.assertNotEqual(process.wait(timeout=5), 0)
                if not can_offer_apt:
                    self.assertRegex(outcome, r"(?i)\binstall\b")
                    self.assertIn("age-keygen", outcome)
                self.assertNotRegex(outcome, r"(?im)^.*(?:identity|archive|backup).*path[^\r\n]*:\s*$")
                self.assert_upgrade_has_only_planned()

    def test_guided_upgrade_cancel_does_not_offer_packages(self):
        self.simulated_upgrade()
        with self.start_interactive("upgrade", "--directory", str(self.installation), "--plain") as (terminal, process):
            screen = self.upgrade_backup_prompt(terminal)
            choose_setup_option(terminal, screen, "Cancel")
            outcome = terminal_text(read_terminal(terminal))
            self.assertNotEqual(process.wait(timeout=5), 0)
        self.assertNotIn("Install packages", screen + outcome)
        self.assert_upgrade_has_only_planned()

    def test_current_and_agent_upgrade_leave_package_installation_out_of_the_flow(self):
        self.simulated_upgrade(status="current")
        with self.start_interactive("upgrade", "--directory", str(self.installation), "--plain") as (terminal, process):
            outcome = terminal_text(read_terminal(terminal))
            self.assertEqual(process.wait(timeout=5), 0)
        self.assertRegex(outcome, r"(?i)\b(?:current|up.to.date|already)\b")
        self.assertNotIn("age-keygen", outcome)
        self.assertNotIn("Install packages", outcome)
        self.assert_upgrade_has_only_planned()

        self.simulated_upgrade()
        result = self.command("upgrade", "plan", "--directory", str(self.installation))
        self.assertIs(self.machine_response(result)["requiresServerWideSignInConfirmation"], True)
        self.assertNotIn(b"Install packages", result.stderr)
        self.assert_upgrade_has_only_planned()

    def test_agent_upgrade_forwards_explicit_sign_in_and_propagates_host_refusal(self):
        self.simulated_upgrade()
        directory = ("--directory", str(self.installation))
        plan = self.machine_response(self.command("upgrade", "plan", *directory))
        self.assertIs(plan["requiresServerWideSignInConfirmation"], True)
        self.assertRegex(" ".join(plan["warnings"]), r"(?i)server.wide.*reconnect")

        approval = ("--approve", plan["approval"])
        arguments = ("upgrade", "apply", *directory, *approval)
        refused = self.command(*arguments)
        self.machine_response(refused, error=True)
        self.assertIn(b"Host requires --confirm-server-wide-sign-in", refused.stdout + refused.stderr)
        approved = self.command(*arguments, "--confirm-server-wide-sign-in")
        self.assertEqual(self.machine_response(approved)["status"], "verified")
        self.assertEqual(self.upgrade_host_calls(), [
            ["upgrade-plan", *directory],
            ["upgrade-apply", *directory, *approval],
            ["upgrade-apply", *directory, *approval, "--confirm-server-wide-sign-in", "yes"],
        ])

    def test_agent_upgrade_with_active_sign_in_accepts_omission_and_existing_explicit_flag(self):
        self.simulated_upgrade(sign_in_required=False)
        directory = ("--directory", str(self.installation))
        plan = self.machine_response(self.command("upgrade", "plan", *directory))
        self.assertIs(plan["requiresServerWideSignInConfirmation"], False)
        self.assertIn("Server-wide sign-in stays active.", plan["warnings"])
        approval = ("--approve", plan["approval"])
        for confirmation in ((), ("--confirm-server-wide-sign-in",)):
            with self.subTest(confirmation=confirmation):
                applied = self.command("upgrade", "apply", *directory, *approval, *confirmation)
                self.assertEqual(self.machine_response(applied)["status"], "verified")
        self.assertEqual(self.upgrade_host_calls(), [
            ["upgrade-plan", *directory],
            ["upgrade-apply", *directory, *approval],
            ["upgrade-apply", *directory, *approval, "--confirm-server-wide-sign-in", "yes"],
        ])

    def test_agent_upgrade_rejects_duplicate_or_misplaced_sign_in_confirmation(self):
        self.simulated_upgrade(sign_in_required=False)
        directory = ("--directory", str(self.installation))
        flag = "--confirm-server-wide-sign-in"
        for arguments in (
            ("plan", *directory, flag),
            ("apply", *directory, "--approve", "c" * 64, flag, flag),
        ):
            with self.subTest(arguments=arguments):
                self.machine_response(self.command("upgrade", *arguments), error=True)
                self.assertEqual(self.upgrade_host_calls(), [])

    def test_upgrade_cli_forwards_the_optional_chat_passkey_choice_to_plan_and_apply(self):
        for choice in (None, "on", "off"):
            with self.subTest(choice=choice):
                self.simulated_upgrade()
                option = () if choice is None else ("--chat-passkeys", choice)
                directory = ("--directory", str(self.installation))
                reviewed = self.machine_response(self.command("upgrade", "plan", *directory, *option))
                applied = self.machine_response(self.command(
                    "upgrade", "apply", *directory, "--approve", reviewed["approval"],
                    "--confirm-server-wide-sign-in", *option,
                ))
                self.assertEqual(applied["status"], "verified")
                plan_call, apply_call = self.upgrade_host_calls()
                for call in (plan_call, apply_call):
                    if choice is None:
                        self.assertNotIn("--chat-passkeys", call)
                    else:
                        self.assertEqual(call.count("--chat-passkeys"), 1)
                        self.assertEqual(call[call.index("--chat-passkeys") + 1], choice)

    def test_upgrade_cli_forwards_approved_sending_choices_to_plan_and_apply(self):
        for choice, separate_sent in ((None, False), ("off", False), ("postfix-mailcow", False),
                                      ("postfix-mailcow", True), ("172.21.94.1", True)):
            with self.subTest(host=choice, separate_sent=separate_sent):
                suggestion = "172.21.94.1" if choice == "172.21.94.1" else "postfix-mailcow"
                discovery = {"choiceRequired": True, "suggestedHost": suggestion}
                self.simulated_upgrade(sign_in_required=False, submission_discovery=discovery, approvedSending={
                    "enabled": False, "host": "", "providerDoesNotFileSent": False,
                })
                directory = ("--directory", str(self.installation))
                host = () if choice is None else ("--submission-host", choice)
                filing = ("--provider-does-not-file-sent",) if separate_sent else ()
                reviewed = self.machine_response(self.command("upgrade", "plan", *directory, *host, *filing))
                self.assertEqual(reviewed["submissionDiscovery"], discovery)
                expected_host = choice if choice not in (None, "off") else ""
                self.assertEqual(reviewed["approvedSending"], {
                    "enabled": bool(expected_host), "host": expected_host,
                    "providerDoesNotFileSent": separate_sent,
                })
                applied = self.machine_response(self.command(
                    "upgrade", "apply", *directory, "--approve", reviewed["approval"], *host, *filing,
                ))
                self.assertEqual(applied["status"], "verified")
                plan_call, apply_call = self.upgrade_host_calls()
                for call in (plan_call, apply_call):
                    if choice is None:
                        self.assertNotIn("--submission-host", call)
                    else:
                        self.assertEqual(call.count("--submission-host"), 1)
                        self.assertEqual(call[call.index("--submission-host") + 1], choice)
                    if separate_sent:
                        self.assertEqual(call.count("--provider-does-not-file-sent"), 1)
                        self.assertEqual(call[call.index("--provider-does-not-file-sent") + 1], "yes")
                    else:
                        self.assertNotIn("--provider-does-not-file-sent", call)

    def test_upgrade_cli_can_explicitly_repair_a_saved_submission_host(self):
        gateway = "172.21.94.1"
        discovery = {"choiceRequired": False, "suggestedHost": gateway}
        saved = {"enabled": True, "host": "postfix-mailcow", "providerDoesNotFileSent": True}
        self.simulated_upgrade(sign_in_required=False, submission_discovery=discovery, approvedSending=saved)
        directory = ("--directory", str(self.installation))
        saved_plan = self.machine_response(self.command("upgrade", "plan", *directory))
        self.assertEqual(saved_plan["approvedSending"], saved)
        self.assertEqual(saved_plan["submissionDiscovery"], discovery)

        repair = ("--submission-host", gateway, "--provider-does-not-file-sent")
        repaired = self.machine_response(self.command("upgrade", "plan", *directory, *repair))
        self.assertEqual(repaired["approvedSending"], saved | {"host": gateway})
        applied = self.machine_response(self.command(
            "upgrade", "apply", *directory, "--approve", repaired["approval"], *repair,
        ))
        self.assertEqual(applied["status"], "verified")
        untouched, plan_call, apply_call = self.upgrade_host_calls()
        self.assertNotIn("--submission-host", untouched)
        for call in (plan_call, apply_call):
            index = call.index("--submission-host")
            self.assertEqual(call[index:index + 2], ["--submission-host", gateway])
            filing = call.index("--provider-does-not-file-sent")
            self.assertEqual(call[filing:filing + 2], ["--provider-does-not-file-sent", "yes"])

    def test_guided_upgrade_plans_explicit_sending_choice_and_can_cancel_before_backup(self):
        self.simulated_upgrade(sign_in_required=False)
        plan_file = self.root / "upgrade.json"
        plan = json.loads(plan_file.read_text(encoding="utf-8"))
        plan |= {
            "connectionsUrl": "https://login.example.invalid/authorize?view=connections",
            "approvedSending": {
                "enabled": True, "host": "postfix-mailcow", "providerDoesNotFileSent": True,
            },
            "requiresEncryptedBackup": True,
            "submissionDiscovery": {"choiceRequired": True, "suggestedHost": "postfix-mailcow"},
        }
        plan_file.write_text(json.dumps(plan), encoding="utf-8")
        with self.start_interactive(
            "upgrade", "--directory", str(self.installation), "--plain",
            "--submission-host", "postfix-mailcow", "--provider-does-not-file-sent",
        ) as (terminal, process):
            screen = plain_setup_prompt(terminal, "Choose a backup", option="Cancel")
            self.assertNotIn("Enable sending emails with passkey approval?", screen)
            self.assertNotIn("Unencrypted backup folder", screen)
            choose_setup_option(terminal, screen, "Cancel")
            read_terminal(terminal)
            self.assertNotEqual(process.wait(timeout=5), 0)
        call, = self.upgrade_host_calls()
        self.assertEqual(call[0], "upgrade-plan")
        self.assertEqual(call[call.index("--submission-host") + 1], "postfix-mailcow")
        self.assertEqual(call[call.index("--provider-does-not-file-sent") + 1], "yes")
        self.assertEqual((self.installation / "compose.yaml").read_text(encoding="utf-8"), "name: fixture\n")

    def test_guided_upgrade_remembers_default_off_without_requiring_encryption(self):
        self.simulated_upgrade(sign_in_required=False, submission_discovery={
            "choiceRequired": True, "suggestedHost": "postfix-mailcow",
        })
        with self.start_interactive("upgrade", "--directory", str(self.installation), "--plain") as (terminal, process):
            sending = plain_setup_prompt(terminal, "Enable sending emails with passkey approval?",
                                         option="Enable approved sending")
            self.assertRegex(sending, r"(?m)^\s*1[.)]\s+Keep sending off\s*$")
            self.assertRegex(sending, r"(?m)^\s*2[.)]\s+Enable approved sending\b")
            self.assertNotIn("Choose a backup", sending)
            self.assert_upgrade_has_only_planned()
            os.write(terminal, b"\r")
            backup = self.upgrade_backup_prompt(terminal)
            choose_setup_option(terminal, backup, "Unencrypted backup folder")
            review = plain_setup_prompt(terminal, "Apply this upgrade?", option="Upgrade now")
            self.assertNotIn("Confirm Mailcow submission safety?", backup + review)
            self.assertTrue(all(call[0] == "upgrade-plan" for call in self.upgrade_host_calls()))
            choose_setup_option(terminal, review, "Upgrade now")
            read_terminal(terminal)
            self.assertEqual(process.wait(timeout=5), 0)
        initial, *reviewed, applied = self.upgrade_host_calls()
        self.assertEqual(initial, ["upgrade-plan", "--directory", str(self.installation)])
        self.assertTrue(reviewed)
        self.assertEqual(applied[0], "upgrade-interactive")
        for call in [*reviewed, applied]:
            self.assertEqual(call.count("--submission-host"), 1)
            self.assertEqual(call[call.index("--submission-host") + 1], "off")
            self.assertNotIn("--provider-does-not-file-sent", call)

    def test_guided_upgrade_enables_only_an_explicit_selection_and_keeps_sent_separate(self):
        for suggestion, option, entered_host, separate_sent in (
            ("postfix-mailcow", 2, "", True),
            ("", 2, "smtp.fixture.invalid", False),
            ("postfix-mailcow", 3, "smtp.fixture.invalid", False),
            ("172.21.94.1", 2, "", True),
            ("172.21.94.1", 3, "172.21.94.1", False),
        ):
            with self.subTest(suggestion=suggestion, option=option):
                self.simulated_upgrade(sign_in_required=False, submission_discovery={
                    "choiceRequired": True, "suggestedHost": suggestion,
                })
                with self.start_interactive("upgrade", "--directory", str(self.installation), "--plain") as (
                    terminal, process,
                ):
                    sending = plain_setup_prompt(terminal, "Enable sending emails with passkey approval?",
                                                 option="Enable approved sending")
                    if suggestion:
                        self.assertIn(suggestion, sending)
                    else:
                        self.assertNotIn("postfix-mailcow", sending)
                    self.assertEqual(bool(re.search(r"(?m)^\s*3[.)]", sending)), bool(suggestion))
                    self.assert_upgrade_has_only_planned()
                    os.write(terminal, f"{option}\r".encode())
                    if entered_host:
                        plain_setup_prompt(terminal, "Private Mailcow submission host")
                        os.write(terminal, (entered_host + "\r").encode("ascii"))
                    sent = plain_setup_prompt(terminal, "Allow optional private Sent filing?",
                                              option="Leave private Sent filing off")
                    self.assertNotIn("Private Mailcow submission host", sent)
                    if separate_sent:
                        choose_setup_option(terminal, sent, "Mailcow never files a Sent copy. Allow optional filing")
                    else:
                        os.write(terminal, b"\r")
                    backup = plain_setup_prompt(terminal, "Choose a backup", option="Cancel")
                    self.assertIn("Encrypted backup (recommended)", backup)
                    self.assertNotIn("Unencrypted backup folder", backup)
                    choose_setup_option(terminal, backup, "Cancel")
                    read_terminal(terminal)
                    self.assertNotEqual(process.wait(timeout=5), 0)
                initial, *reviewed = self.upgrade_host_calls()
                self.assertEqual(initial, ["upgrade-plan", "--directory", str(self.installation)])
                self.assertTrue(reviewed)
                expected_host = entered_host or suggestion
                for call in reviewed:
                    self.assertEqual(call[0], "upgrade-plan")
                    self.assertEqual(call.count("--submission-host"), 1)
                    self.assertEqual(call[call.index("--submission-host") + 1], expected_host)
                    if separate_sent:
                        self.assertEqual(call[call.index("--provider-does-not-file-sent") + 1], "yes")
                    else:
                        self.assertNotIn("--provider-does-not-file-sent", call)
                self.assertEqual(list(self.installation.parent.iterdir()), [self.installation])
                self.assertEqual(list((self.root / "home").iterdir()), [])

    def test_manage_offers_an_explicit_dns_repair_only_for_a_stale_saved_gateway(self):
        for reason in ("submissionGateway", "installationChanged"):
            with self.subTest(reason=reason):
                self.simulated_upgrade(
                    sign_in_required=False, submission_discovery={"choiceRequired": False, "suggestedHost": ""},
                    approvedSending={"enabled": True, "host": "172.21.94.1", "providerDoesNotFileSent": True},
                )
                refusal = {"status": "error", "reason": reason, "message": "Could not review the existing installation."}
                (self.root / "upgrade-refusal.json").write_text(json.dumps(refusal), encoding="utf-8")
                compose = self.installation / "compose.yaml"
                original = compose.read_bytes()
                with self.start_interactive("manage", "--directory", str(self.installation), "--plain") as (
                    terminal, process,
                ):
                    menu = plain_setup_prompt(terminal, "Approved sending", option="Cancel")
                    choose_setup_option(terminal, menu, "Approved sending")
                    action = "Review enabling or changing approved sending"
                    settings = plain_setup_prompt(terminal, "Choose a setting to review", option=action)
                    choose_setup_option(terminal, settings, action)
                    if reason == "submissionGateway":
                        retry = plain_setup_prompt(terminal, "Private Mailcow submission host")
                        self.assertIn("The saved gateway could not be verified.", retry)
                        self.assert_upgrade_has_only_planned()
                        os.write(terminal, b"smtp.fixture.invalid\r")
                        sent = plain_setup_prompt(terminal, "Allow optional private Sent filing?",
                                                  option="Leave private Sent filing off")
                        choose_setup_option(terminal, sent, "Mailcow never files a Sent copy. Allow optional filing")
                        backup = plain_setup_prompt(terminal, "Choose a backup", option="Cancel")
                        self.assertIn("Encrypted backup", backup)
                        self.assertNotIn("Unencrypted backup folder", backup)
                        os.write(terminal, b"\x03")
                    remaining = terminal_text(read_terminal(terminal))
                    self.assertNotEqual(process.wait(timeout=5), 0)
                    if reason != "submissionGateway":
                        self.assertRegex(remaining, r"(?i)refus|unable|could not|cannot|failed|changed")
                        self.assertNotIn("Private Mailcow submission host", remaining)
                        self.assertNotIn("The saved gateway could not be verified.", remaining)
                calls = self.upgrade_host_calls()
                initial = ["upgrade-plan", "--directory", str(self.installation)]
                if reason == "submissionGateway":
                    expected_repair = [*initial, "--submission-host", "smtp.fixture.invalid",
                                       "--provider-does-not-file-sent", "yes"]
                    self.assertEqual(calls, [initial, expected_repair])
                else:
                    self.assertEqual(calls, [initial])
                self.assertEqual(compose.read_bytes(), original)
                self.assertEqual(list((self.root / "home").iterdir()), [])
                self.assert_docker_calls_read_only()

    def test_interrupting_the_guided_sending_question_does_not_record_a_choice(self):
        self.simulated_upgrade(sign_in_required=False, submission_discovery={
            "choiceRequired": True, "suggestedHost": "postfix-mailcow",
        })
        with self.start_interactive("upgrade", "--directory", str(self.installation), "--plain") as (terminal, process):
            plain_setup_prompt(terminal, "Enable sending emails with passkey approval?", option="Keep sending off")
            os.write(terminal, b"\x03")
            outcome = terminal_text(read_terminal(terminal))
            self.assertNotEqual(process.wait(timeout=5), 0)
        self.assertNotIn("Choose a backup", outcome)
        self.assert_upgrade_has_only_planned()

    def test_guided_upgrade_skips_sending_question_for_saved_choices_and_current_image(self):
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                self.simulated_upgrade(sign_in_required=False, submission_discovery={
                    "choiceRequired": False, "suggestedHost": "172.21.94.1" if enabled else "",
                }, approvedSending={
                    "enabled": enabled, "host": "postfix-mailcow" if enabled else "",
                    "providerDoesNotFileSent": False,
                })
                with self.start_interactive("upgrade", "--directory", str(self.installation), "--plain") as (
                    terminal, process,
                ):
                    backup = self.upgrade_backup_prompt(terminal)
                    self.assertNotIn("Enable sending emails with passkey approval?", backup)
                    choose_setup_option(terminal, backup, "Cancel")
                    read_terminal(terminal)
                    self.assertNotEqual(process.wait(timeout=5), 0)
                self.assert_upgrade_has_only_planned()

        self.simulated_upgrade(status="current", submission_discovery={
            "choiceRequired": False, "suggestedHost": "postfix-mailcow",
        })
        with self.start_interactive("upgrade", "--directory", str(self.installation), "--plain") as (terminal, process):
            outcome = terminal_text(read_terminal(terminal))
            self.assertEqual(process.wait(timeout=5), 0)
        self.assertNotIn("Enable sending emails with passkey approval?", outcome)
        self.assertNotIn("Choose a backup", outcome)
        self.assert_upgrade_has_only_planned()

    def test_guided_first_activation_requires_sign_in_and_separate_upgrade_confirmation(self):
        for confirm_sign_in in (False, True):
            with self.subTest(confirm_sign_in=confirm_sign_in):
                self.simulated_upgrade()
                with self.start_interactive("upgrade", "--directory", str(self.installation), "--plain") as (
                    terminal, process,
                ):
                    backup = self.upgrade_backup_prompt(terminal)
                    choose_setup_option(terminal, backup, "Unencrypted backup folder")
                    confirmation = plain_setup_prompt(terminal, "Confirm server-wide sign-in?", option="No")
                    warning = " ".join((backup + confirmation).split())
                    self.assertRegex(warning, r"(?i)server.wide")
                    self.assertRegex(warning, r"(?i)(?:all|every)(?:\s+existing)?\s+mailbox(?:es)?\b.{0,80}\breconnect\b")
                    if confirm_sign_in:
                        choose_setup_option(terminal, confirmation, "Confirm server-wide sign-in")
                        plain_setup_prompt(terminal, "Apply this upgrade?", option="Upgrade now")
                    os.write(terminal, b"\r")
                    outcome = terminal_text(read_terminal(terminal))
                    self.assertNotEqual(process.wait(timeout=5), 0)
                if not confirm_sign_in:
                    self.assertNotIn("Apply this upgrade?", outcome)
                self.assert_upgrade_has_only_planned()

    def test_guided_upgrade_skips_sign_in_question_when_already_active(self):
        self.simulated_upgrade(sign_in_required=False)
        with self.start_interactive("upgrade", "--directory", str(self.installation), "--plain") as (terminal, process):
            backup = self.upgrade_backup_prompt(terminal)
            choose_setup_option(terminal, backup, "Unencrypted backup folder")
            review = plain_setup_prompt(terminal, "Apply this upgrade?", option="Upgrade now")
            os.write(terminal, b"\r")
            outcome = terminal_text(read_terminal(terminal))
            self.assertNotEqual(process.wait(timeout=5), 0)
        transcript = " ".join((backup + review + outcome).split())
        self.assertIn("Server-wide sign-in stays active.", transcript)
        self.assertNotIn("Confirm server-wide sign-in?", transcript)
        self.assert_upgrade_has_only_planned()

    def test_guided_upgrade_refuses_missing_or_malformed_sign_in_decision(self):
        for decision in (..., None, "false", 0):
            with self.subTest(decision=decision):
                self.simulated_upgrade(sign_in_required=decision)
                with self.start_interactive("upgrade", "--directory", str(self.installation), "--plain") as (
                    terminal, process,
                ):
                    outcome = terminal_text(read_terminal(terminal))
                    self.assertNotEqual(process.wait(timeout=5), 0)
                self.assertNotIn("Apply this upgrade?", outcome)
                self.assert_upgrade_has_only_planned()

    def test_upgrade_refuses_invalid_requests_without_creating_an_installation(self):
        for arguments in (
            ("plan", "--directory", "relative-installation"),
            ("plan", "--directory", str(self.installation)),
            ("apply", "--directory", str(self.installation), "--approve", "invalid-approval"),
            ("plan", "--directory", str(self.installation), "--chat-passkeys"),
            ("plan", "--directory", str(self.installation), "--chat-passkeys", "true"),
            ("apply", "--directory", str(self.installation), "--chat-passkeys", "https://other.example.invalid"),
        ):
            with self.subTest(arguments=arguments):
                result = self.command("upgrade", *arguments)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(json.loads(result.stdout.splitlines()[-1]).get("status"), "error")
                self.assertFalse(self.installation.exists())
                self.assertFalse((self.root / "relative-installation").exists())

    def direct_files(self, base, override, *, override_name="compose.override.yaml"):
        self.installation.mkdir(mode=0o700, exist_ok=True)
        for name, definition in (("compose.yaml", base), (override_name, override)):
            path = self.installation / name
            content = definition if isinstance(definition, bytes) else (json.dumps(definition) + "\n").encode()
            path.write_bytes(content)
            path.chmod(0o600)

    def direct_files_snapshot(self):
        return {
            path.name: (path.read_bytes(), path.stat().st_ino, path.stat().st_mtime_ns)
            for path in self.installation.iterdir()
        }

    def assert_direct_plan_refused(self, *, private_value=None):
        before = self.direct_files_snapshot()
        result = self.command("upgrade", "plan", "--directory", str(self.installation))
        response = self.machine_response(result, error=True)
        self.assertNotIn("approval", response, "A refused plan offered an approval hash")
        self.assertEqual(self.direct_files_snapshot(), before)
        if private_value is not None:
            self.assertFalse(private_value.encode() in result.stdout + result.stderr, "A value from Compose was exposed")

    def test_direct_plan_refuses_untrusted_base_before_compose_reads_it(self):
        unknown_value = "PRIVATE-DIRECT-FIXTURE-VALUE"
        base = direct_compose_fixture()
        incomplete_json = (json.dumps(base)[:-1] + f', "{unknown_value}":').encode()
        base_with_include = base | {"include": [f"{unknown_value}.yaml"]}
        mixed_images = direct_compose_fixture()
        mixed_images["services"]["owner"]["image"] = "sha256:" + "b" * 64
        mutable_images = direct_compose_fixture()
        for service in mutable_images["services"].values():
            service["image"] = f"ghcr.io/void-deck/ponsonby-server:{unknown_value}"
        unexpected_mount = direct_compose_fixture()
        unexpected_mount["services"]["mail-link"]["volumes"].append({
            "type": "bind", "source": f"/{unknown_value}", "target": "/fixture", "read_only": True,
        })
        for case, definition in (
            ("truncated JSON", incomplete_json), ("include", base_with_include),
            ("mixed immutable images", mixed_images), ("mutable images", mutable_images),
            ("unexpected mount", unexpected_mount),
        ):
            with self.subTest(case=case):
                self.direct_files(definition, direct_address_override())
                self.assert_direct_plan_refused(private_value=unknown_value)

    def test_direct_plan_refuses_unsupported_overrides_before_compose_reads_them(self):
        base = direct_compose_fixture()
        base_with_address = direct_compose_fixture()
        base_with_address["services"]["mcp"]["networks"]["mcp-clients"]["ipv4_address"] = DIRECT_ADDRESS
        extra_settings = direct_address_override()
        extra_settings["services"]["mcp"]["user"] = "62075:62075"
        wrong_network = {"services": {"mcp": {"networks": {"traefik": {"ipv4_address": DIRECT_ADDRESS}}}}}
        for case, definition, override in (
            ("different addresses", base_with_address, direct_address_override("10.77.0.41")),
            ("settings besides the address", base, extra_settings),
            ("address on a different network", base, wrong_network),
            ("nonprivate address", base, direct_address_override("192.0.2.10")),
        ):
            with self.subTest(case=case):
                self.direct_files(definition, override)
                self.assert_direct_plan_refused()

    def test_direct_plan_refuses_an_alternate_override_filename(self):
        base = direct_compose_fixture()
        base["services"]["mcp"]["networks"]["mcp-clients"]["ipv4_address"] = DIRECT_ADDRESS
        self.direct_files(base, direct_address_override(), override_name="compose.override.yml")
        self.assert_direct_plan_refused()

    def test_upgrade_adopt_option_cannot_authorize_plan_or_replace_apply_approval(self):
        self.direct_files(direct_compose_fixture(), direct_address_override())
        before = self.direct_files_snapshot()
        for arguments in (("plan", "--adopt"), ("apply", "--adopt")):
            with self.subTest(arguments=arguments):
                result = self.command("upgrade", *arguments, "--directory", str(self.installation))
                self.machine_response(result, error=True)
                self.assertEqual(self.direct_files_snapshot(), before)

    def assert_operator_error(self, result, *private_values):
        self.assertEqual(result.stderr, b"", "Agent commands must keep stderr quiet")
        response = self.machine_response(result, error=True)
        self.assertLessEqual(set(response), {"status", "message", "check", "role"})
        self.assertIsInstance(response.get("message"), str)
        self.assertTrue(response["message"].strip(), "A refusal must explain how to proceed")
        roles = {"event-delivery", "mail-link", "mcp", "ponsonby", "sign-in"}
        if "check" in response:
            self.assertIn(response["check"], roles | {"installation", "docker", "services", "route"})
        if "role" in response:
            self.assertIn(response["role"], roles)
        for value in private_values:
            self.assertFalse(value.encode() in result.stdout, "The error exposed a private value")

    def test_operator_agent_commands_refuse_missing_and_invalid_directories(self):
        default = self.root / "home" / "ponsonby"
        private = str(self.root / "PRIVATE-OPERATOR-DIRECTORY")
        invalid = (
            (), ("--directory", private), ("--directory",), ("--directory", ""),
            ("--directory", "relative"), ("--directory", private + "/../ponsonby"),
            ("--directory", private, "--directory", private),
            ("--directory", private, "--url", "https://private-option.example.invalid"),
            ("--plain",),
        )
        for operation in ("status", "doctor", "check-updates"):
            for arguments in invalid:
                with self.subTest(operation=operation, arguments=arguments):
                    result = self.command(operation, *arguments)
                    self.assert_operator_error(result, private, str(default), "private-option.example.invalid")
                    self.assertFalse(default.exists())
                    self.assertFalse(Path(private).exists())
        self.assertEqual(list(self.private.iterdir()), [])
        self.assertEqual(self.dns_lookups(), [])

    def test_operator_agent_commands_do_not_wait_for_stdin(self):
        for operation in ("status", "doctor", "check-updates"):
            with self.subTest(operation=operation), subprocess.Popen(
                [BINARY, operation], env=self.env, cwd=self.root, start_new_session=True,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            ) as process:
                try:
                    status = process.wait(timeout=5)
                    stdout, stderr = process.communicate(timeout=5)
                    self.assert_operator_error(
                        subprocess.CompletedProcess(process.args, status, stdout, stderr), str(self.root),
                    )
                finally:
                    if process.poll() is None:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait(timeout=5)
        self.assert_docker_calls_read_only()
        self.assertEqual(self.dns_lookups(), [])

    def test_operator_agent_reports_reject_and_redact_changed_compose(self):
        private_value = "PRIVATE-UNSUPPORTED-COMPOSE-LABEL"
        self.installation = self.root / "PRIVATE-OPERATOR-PATH"
        changed = direct_compose_fixture()
        changed["services"]["mail-link"]["image"] = "sha256:" + "b" * 64
        changed["services"]["mail-link"]["labels"]["fixture-private"] = private_value
        self.direct_files(changed, direct_address_override())
        before = self.direct_files_snapshot()
        for operation in ("status", "doctor", "check-updates"):
            with self.subTest(operation=operation):
                result = self.command(operation, "--directory", str(self.installation))
                self.assert_operator_error(result, str(self.installation), private_value, DIRECT_PROJECT)
                self.assertEqual(self.direct_files_snapshot(), before)
                self.assertEqual(self.dns_lookups(), [])

    def assert_settings_error(self, result, *private_values):
        self.assertEqual(result.stderr, b"", "Settings must return one machine response")
        report = self.machine_response(result, error=True)
        self.assertTrue({"layout", "eventDelivery", "calendarStorage"}.isdisjoint(report),
                        "A refused settings request exposed partial installation facts")
        for value in private_values:
            self.assertFalse(value.encode() in result.stdout, "Settings exposed private fixture data")

    def test_settings_cli_requires_show_and_accepts_closed_stdin(self):
        private = "PRIVATE-SETTINGS-ARGUMENT"
        for arguments in (
            (), ("update",), ("show", private), ("show", "--directory"), ("show", "--directory", private),
            ("show", "--url", private), ("show",),
        ):
            with self.subTest(arguments=arguments):
                result = subprocess.run(
                    [BINARY, "settings", *arguments], stdin=subprocess.DEVNULL,
                    capture_output=True, env=self.env, cwd=self.root, timeout=5,
                )
                self.assert_settings_error(result, private, str(self.root))
        self.assertFalse((self.root / "home" / "ponsonby").exists())
        self.assertEqual(list(self.private.iterdir()), [])
        self.assertEqual(self.dns_lookups(), [])
        self.assert_docker_calls_read_only()

    def test_settings_cli_refuses_untrusted_recipe_and_redacts_private_fields(self):
        private_value = "PRIVATE-SETTINGS-COMPOSE-INCLUDE"
        self.installation = self.root / "PRIVATE-SETTINGS-DIRECTORY"
        changed = direct_compose_fixture() | {"include": [f"{private_value}.yaml"]}
        self.direct_files(changed, direct_address_override())
        before = self.direct_files_snapshot()

        result = self.command("settings", "show", "--directory", str(self.installation))

        self.assert_settings_error(result, str(self.installation), private_value, DIRECT_PROJECT, DIRECT_IMAGE)
        self.assertEqual(self.direct_files_snapshot(), before)
        self.assertEqual(self.dns_lookups(), [])

    def assert_restart_error(self, result, *private_values):
        self.assertEqual(result.stderr, b"", "The restart CLI must return one machine response")
        response = self.machine_response(result, error=True)
        self.assertLessEqual(set(response), {"status", "message", "check"})
        self.assertIsInstance(response.get("message"), str)
        self.assertTrue(response["message"].strip())
        for value in private_values:
            self.assertFalse(value.encode() in result.stdout, "Restart output exposed a private value")
        return response

    def test_restart_cli_rejects_invalid_options_without_inspecting_or_writing(self):
        self.installation = self.root / "PRIVATE-RESTART-DIRECTORY"
        self.direct_files(direct_compose_fixture(), direct_address_override())
        before = set(self.root.rglob("*")), self.direct_files_snapshot()
        directory = ("--directory", str(self.installation))
        approval = ("--approve", "ab" * 32)
        unexpected = "PRIVATE-RESTART-EXTRA"
        for label, arguments in (
            ("operation missing", ()),
            ("directory missing", ("plan",)),
            ("directory value missing", ("plan", "--directory")),
            ("directory empty", ("plan", "--directory", "")),
            ("directory relative", ("plan", "--directory", self.installation.name)),
            ("directory noncanonical", ("plan", "--directory", f"{self.installation}/../{self.installation.name}")),
            ("directory duplicated", ("plan", *directory, *directory)),
            ("extra option", ("plan", *directory, "--surprise", unexpected)),
            ("approval on a plan", ("plan", *directory, *approval)),
            ("approval missing", ("apply", *directory)),
            ("approval value missing", ("apply", *directory, "--approve")),
            ("approval empty", ("apply", *directory, "--approve", "")),
            ("approval too short", ("apply", *directory, "--approve", approval[1][:-1])),
            ("approval too long", ("apply", *directory, "--approve", approval[1] + "a")),
            ("approval uppercase", ("apply", *directory, "--approve", approval[1].upper())),
            ("approval nonhex", ("apply", *directory, "--approve", "z" + approval[1][1:])),
            ("approval duplicated", ("apply", *directory, *approval, *approval)),
            ("apply directory missing", ("apply", *approval)),
        ):
            with self.subTest(label=label):
                result = self.command("restart", *arguments)
                self.assert_restart_error(result, self.installation.name, unexpected, approval[1])
                self.assertEqual((set(self.root.rglob("*")), self.direct_files_snapshot()), before)
        self.assertEqual(self.dns_lookups(), [])

    def test_restart_cli_refuses_a_missing_installation_without_reading_stdin(self):
        missing = self.root / "PRIVATE-RESTART-MISSING"
        before = set(self.root.rglob("*"))
        directory = ("--directory", str(missing))
        for arguments in (("plan", *directory), ("apply", *directory, "--approve", "a" * 64)):
            with self.subTest(operation=arguments[0]):
                closed_input = self.assert_restart_error(self.command("restart", *arguments), missing.name)
                with self.start_interactive("restart", *arguments) as (terminal, process):
                    output = read_terminal(terminal, timeout=5)
                    status = process.wait(timeout=5)
                    open_input = self.assert_restart_error(
                        subprocess.CompletedProcess(process.args, status, output, b""), missing.name,
                    )
                self.assertEqual(open_input, closed_input, "An idle terminal must not alter the machine response")
        self.assertEqual(set(self.root.rglob("*")), before)
        self.assertEqual(self.dns_lookups(), [])

    def test_restart_cli_and_menu_refuse_a_changed_installation_without_disclosing_it(self):
        private_source = self.private / "PRIVATE-RESTART-BIND-SOURCE"
        private_contents = b"synthetic host data outside the installation\n"
        private_source.write_bytes(private_contents)
        private_source.chmod(0o600)
        self.installation = self.root / "PRIVATE-RESTART-DIRECTORY"
        changed = direct_compose_fixture()
        changed["services"]["mail-link"]["volumes"].append({
            "type": "bind", "source": str(private_source), "target": "/fixture", "read_only": True,
        })
        self.direct_files(changed, direct_address_override())
        before = self.direct_files_snapshot()
        directory = ("--directory", str(self.installation))
        private_values = (str(self.installation), private_source.name, private_contents.decode().strip(), DIRECT_PROJECT)
        for operation in (("plan",), ("apply", "--approve", "a" * 64)):
            response = self.command("restart", *operation, *directory)
            self.assert_restart_error(response, *private_values)
        with self.start_interactive("manage", *directory, "--plain") as (terminal, process):
            action = "Restart services"
            screen = plain_setup_prompt(terminal, action, option="Cancel")
            self.assertRegex(screen, r"(?m)^\s*2[.)]\s+Run diagnostics\s*$")
            self.assertRegex(screen, r"(?m)^\s*5[.)]\s+Restart services\s*$")
            choose_setup_option(terminal, screen, action)
            returned = plain_setup_prompt(terminal, action, option="Cancel")
            self.assertRegex(returned, r"(?i)refus|unable|could not|cannot|failed|support|changed|invalid|attention")
            for value in (*private_values, "Restart these services"):
                self.assertFalse(value in returned, "Unverified restart showed a private value or requested approval")
            os.write(terminal, b"\r")
            read_terminal(terminal)
            self.assertNotEqual(process.wait(timeout=5), 0)
        self.assertEqual(self.direct_files_snapshot(), before)
        self.assertEqual(private_source.read_bytes(), private_contents)
        self.assertEqual(self.dns_lookups(), [])
        self.assert_docker_calls_read_only()

    def test_manage_requires_a_terminal_and_does_not_offer_new_setup_for_a_missing_folder(self):
        default = self.root / "home" / "ponsonby"
        self.direct_files(direct_compose_fixture(), direct_address_override())
        self.assertNotEqual(self.command("manage", "--directory", str(self.installation)).returncode, 0)
        for arguments in (
            ("--directory", str(default)), ("--directory",),
            ("--directory", ""), ("--directory", "relative"),
            ("--directory", str(self.installation), "--directory", str(default)),
            ("--plain",), ("--surprise",),
        ):
            with self.subTest(arguments=arguments), self.start_interactive(
                "manage", "--plain", *arguments,
            ) as (terminal, process):
                outcome = terminal_text(read_terminal(terminal))
                self.assertNotEqual(process.wait(timeout=5), 0)
                self.assertNotIn("Ponsonby name", outcome)
                self.assertNotIn("Start a new installation", outcome)
        self.assertFalse(default.exists())
        self.assertEqual(list(self.private.iterdir()), [])
        self.assert_docker_calls_read_only()

    def test_existing_default_menu_returns_after_failed_read_only_checks(self):
        private_value = "PRIVATE-MENU-COMPOSE-LABEL"
        self.installation = self.root / "home" / "ponsonby"
        changed = direct_compose_fixture()
        changed["services"]["mail-link"]["image"] = "sha256:" + "b" * 64
        changed["services"]["mail-link"]["labels"]["fixture-private"] = private_value
        self.direct_files(changed, direct_address_override())
        before = self.direct_files_snapshot()
        with self.start_interactive("--plain") as (terminal, process):
            screen = plain_setup_prompt(terminal, "System status", option="Cancel")
            options = (
                "System status", "Run diagnostics", "Check for updates", "Backup verification and recovery",
                "Restart services", "Upgrade existing installation", "Start a new installation",
                "Create an encrypted backup", "Server settings", "Done", "Cancel",
            )
            for action in (*options[:3], "Server settings"):
                for number, option in enumerate(options, start=1):
                    row = rf"(?m)^[ \t]*{number}[.)]\s+{re.escape(option)}(?=\s|$)"
                    self.assertRegex(screen, row)
                self.assertRegex(screen, r"(?m)^\s*\d+[.)]\s+ChatGPT passkey tests\s*$")
                choose_setup_option(terminal, screen, action)
                screen = plain_setup_prompt(terminal, "System status", option="Cancel")
                self.assertRegex(screen, r"(?i)refus|unable|could not|cannot|failed|support|changed|invalid|attention")
                self.assertNotIn(private_value, screen)
                self.assertNotIn(str(self.installation), screen)
                self.assertNotIn(DIRECT_PROJECT, screen)
            os.write(terminal, b"\r")
            outcome = terminal_text(read_terminal(terminal))
            self.assertNotEqual(process.wait(timeout=5), 0, "Cancel is the default choice")
            self.assertNotIn("Ponsonby name", outcome)
        self.assertEqual(self.direct_files_snapshot(), before)
        self.assertEqual(list(self.private.iterdir()), [])
        self.assertEqual(self.dns_lookups(), [])
        self.assert_docker_calls_read_only()

    def test_inspect_suggests_only_unambiguous_local_settings(self):
        result = self.command("inspect")
        response = self.machine_response(result)
        config = response["config"]
        self.assertEqual(config["project"], "ponsonby")
        self.assertEqual(config["entrypoint"], "websecure")
        directory = Path(config["directory"])
        self.assertTrue(directory.is_relative_to(self.root / "home") or directory == Path("/opt/ponsonby"))
        self.assertEqual(config["location"], "local")
        self.assertEqual(config["imaps"], "dovecot-mailcow")
        self.assertEqual(config["https"], "nginx-mailcow")
        self.assertEqual(config["proxyNetwork"], "ingress-client")
        self.assertEqual(config["mailNetwork"], "mail-client")
        self.assertIsNot(config.get("relayChecked"), True)
        self.assertIsNot(config.get("eventsChecked"), True)
        for field in ("mcp", "issuer"):
            self.assertFalse(config.get(field))
            self.assertIn(field, response["missing"])
        self.assertFalse(config.get("ssh"))
        self.assertIn("mail-client", response["networks"])
        self.assertNotIn("overlay-test", response["networks"])
        self.assertNotIn(b"PRIVATE-DOCKER-METADATA", result.stdout + result.stderr)

        for container in self.observations["containers"][1:]:
            container["Networks"] += ",mail-spare"
        self.observations["networks"]["mail-spare"]["Containers"] = (
            self.observations["networks"]["mail-client"]["Containers"].copy()
        )
        self.save_docker_observations()
        ambiguous = self.machine_response(self.command("inspect"))
        self.assertFalse(ambiguous["config"].get("mailNetwork"))
        self.assertIn("mailNetwork", ambiguous["missing"])

        for container in self.observations["containers"][1:]:
            container["Networks"] = "bridge,mailcow-network"
        for name in ("mail-client", "mail-spare"):
            self.observations["networks"][name]["Containers"] = {}
        self.save_docker_observations()
        unsafe = self.machine_response(self.command("inspect"))
        self.assertFalse(unsafe["config"].get("mailNetwork"))

    def test_inspect_reports_normalized_ingress_without_changing_plan(self):
        initial_plan = self.plan()
        containers = self.observations["containers"]
        self.observations["containers"] = [containers[0]]
        self.save_docker_observations()
        addresses = [
            {"family": "inet6", "local": "2001:0DB8:0:0::B", "prefixlen": 64, "scope": "global"},
            {"family": "inet", "local": "192.0.2.8", "prefixlen": 24, "scope": "global"},
            {"family": "inet6", "local": "2001:db8::b", "prefixlen": 64, "scope": "global"},
            {"family": "inet6", "local": "::1", "prefixlen": 128, "scope": "host"},
            {"family": "inet", "local": "127.9.0.2", "prefixlen": 8, "scope": "host"},
        ]
        self.set_ingress_probe("ip", ["-j", "address", "show", "up"], json.dumps([
            {"ifindex": 2, "ifname": "PRIVATE-INTERFACE", "flags": ["UP"], "addr_info": addresses},
        ]))
        self.set_ingress_probe(
            "ss", ["-H", "-ltnp"],
            'LISTEN 0 512 [2001:0DB8:0:0::B]:443 [::]:* users:(("caddy",pid=31231,fd=7))\n'
            'LISTEN 0 512 [2001:db8::b]:443 [::]:* users:(("caddy",pid=31231,fd=8))\n'
            'LISTEN 0 512 *:80 *:* users:(("nginx",pid=31232,fd=7))\n'
            'LISTEN 0 512 192.0.2.8:8080 0.0.0.0:* users:(("PRIVATE-PROCESS",pid=31233,fd=7))\n',
        )
        result = self.command("inspect")
        ingress = self.machine_response(result)["ingress"]
        self.assertEqual(ingress["addresses"], ["192.0.2.8", "2001:db8::b"])
        self.assertEqual(ingress["addressStatus"], "observed")
        self.assertEqual(ingress["listenerStatus"], "observed")
        self.assertCountEqual(ingress["listeners"], [
            {"address": "2001:db8::b", "port": 443, "owner": "caddy"},
            {"address": "*", "port": 80, "owner": "nginx"},
        ])
        proxies = ingress["proxies"]
        self.assertEqual(proxies, sorted(set(proxies)))
        self.assertTrue({"caddy", "nginx", "traefik"} <= set(proxies))
        self.assertEqual(ingress["recommendation"], "traefik")
        self.assertEqual(ingress["supportedModes"], ["traefik"])
        self.assertIsInstance(ingress["guidance"], str)
        self.assertTrue(ingress["guidance"].strip())
        for private_value in ("PRIVATE-INTERFACE", "PRIVATE-PROCESS", "fixture-edge", "31231", "31232"):
            self.assertFalse(private_value.encode() in result.stdout + result.stderr, private_value)
        self.observations["containers"] = containers
        self.save_docker_observations()
        observed_plan = self.plan()
        self.assertEqual(observed_plan["config"], initial_plan["config"])
        self.assertEqual(observed_plan["approval"], initial_plan["approval"])

    def test_inspect_distinguishes_existing_proxy_from_an_occupied_port(self):
        self.set_ingress_probe("ip", ["-j", "address", "show", "up"], json.dumps([{
            "ifindex": 2, "ifname": "fixture", "flags": ["UP"],
            "addr_info": [{"family": "inet", "local": "192.0.2.8", "prefixlen": 24, "scope": "global"}],
        }]))
        mailcow = self.observations["containers"][-1]
        published_mailcow = mailcow | {"Ports": "192.0.2.8:443->443/tcp, :::443->443/tcp"}
        caddy = {"Names": "caddy-fixture", "Image": "caddy:2", "Networks": "bridge"}
        private_process = "fixture-unknown-worker"
        for case, containers, processes, recommendation, owner in (
            ("Docker Caddy", [caddy], (), "existing-proxy", None),
            ("Host nginx", [], ("nginx",), "existing-proxy", "nginx"),
            ("Ambiguous nginx", [mailcow], ("nginx",), "investigate", "unknown"),
            ("Shared nginx socket", [], ("nginx", private_process), "investigate", "unknown"),
            ("Mailcow published port", [published_mailcow], ("docker-proxy",), "investigate", None),
            ("Unknown listener", [], ("docker-proxy",), "investigate", "unknown"),
        ):
            with self.subTest(case=case):
                self.observations["containers"] = containers
                self.save_docker_observations()
                sockets = ""
                if processes:
                    users = ",".join(
                        f'("{process}",pid={pid},fd=7)' for pid, process in enumerate(processes, start=7341)
                    )
                    sockets = f"LISTEN 0 4096 192.0.2.8:443 0.0.0.0:* users:({users})\n"
                self.set_ingress_probe("ss", ["-H", "-ltnp"], sockets)
                result = self.command("inspect")
                ingress = self.machine_response(result)["ingress"]
                self.assertEqual(ingress["recommendation"], recommendation)
                self.assertEqual(ingress["listenerStatus"], "observed")
                self.assertEqual(ingress["supportedModes"], ["traefik"])
                if owner is not None:
                    self.assertEqual(ingress["listeners"], [
                        {"address": "192.0.2.8", "port": 443, "owner": owner},
                    ])
                if case in ("Ambiguous nginx", "Shared nginx socket"):
                    self.assertNotIn("nginx", ingress["proxies"])
                self.assertFalse(private_process.encode() in result.stdout + result.stderr)
                self.assertFalse(b"7342" in result.stdout + result.stderr, "A listener PID leaked")

    def test_inspect_needs_a_usable_address_to_recommend_standalone_https(self):
        self.observations["containers"] = []
        self.save_docker_observations()
        self.set_ingress_probe("ss", ["-H", "-ltnp"], "")
        unusable = [
            {"family": "inet", "local": "127.0.0.1", "prefixlen": 8, "scope": "host"},
            {"family": "inet", "local": "169.254.1.2", "prefixlen": 16, "scope": "link"},
            {"family": "inet6", "local": "fe80::1", "prefixlen": 64, "scope": "link"},
        ]
        usable = {"family": "inet", "local": "192.0.2.8", "prefixlen": 24, "scope": "global"}
        ipv6 = {"family": "inet6", "local": "2001:db8::8", "prefixlen": 64, "scope": "global"}
        tentative = ipv6 | {"tentative": True}
        duplicate = ipv6 | {"dadfailed": True}
        for addresses, recommendation in (
            ([], "investigate"),
            (unusable, "investigate"),
            ([tentative], "investigate"),
            ([duplicate], "investigate"),
            ([*unusable, usable], "standalone-https"),
            ([ipv6], "standalone-https"),
        ):
            with self.subTest(addresses=addresses):
                self.set_ingress_probe("ip", ["-j", "address", "show", "up"], json.dumps([
                    {"ifindex": 2, "ifname": "fixture", "flags": ["UP"], "addr_info": addresses},
                ]))
                ingress = self.machine_response(self.command("inspect"))["ingress"]
                self.assertEqual(ingress["addressStatus"], "observed")
                self.assertEqual(ingress["listenerStatus"], "observed")
                self.assertEqual(ingress["listeners"], [])
                self.assertEqual(ingress["recommendation"], recommendation)
                self.assertEqual(ingress["supportedModes"], ["traefik"])

    def test_inspect_treats_missing_failed_and_malformed_probes_as_unavailable(self):
        self.observations["containers"] = []
        self.save_docker_observations()
        marker = "::error::PRIVATE-INGRESS-PROBE"
        malformed_addresses = json.dumps([{
            "ifindex": 2, "ifname": "fixture", "flags": ["UP"],
            "addr_info": [{"family": "inet", "local": marker, "prefixlen": 24, "scope": "global"}],
        }])
        for tool, output, exit_status in (
            ("ip", None, 0),
            ("ss", None, 0),
            ("ss", "", 7),
            ("ip", malformed_addresses, 0),
            ("ss", marker + "x" * 131072, 0),
        ):
            with self.subTest(tool=tool, exit_status=exit_status, missing=output is None):
                self.set_ingress_probe("ip", ["-j", "address", "show", "up"], "[]")
                self.set_ingress_probe("ss", ["-H", "-ltnp"], "")
                arguments = ["-j", "address", "show", "up"] if tool == "ip" else ["-H", "-ltnp"]
                self.set_ingress_probe(tool, arguments, output, exit_status=exit_status, stderr=marker)
                result = self.command("inspect")
                ingress = self.machine_response(result)["ingress"]
                expected_statuses = (
                    ("unavailable", "observed") if tool == "ip" else ("observed", "unavailable")
                )
                self.assertEqual((ingress["addressStatus"], ingress["listenerStatus"]), expected_statuses)
                self.assertEqual(ingress["recommendation"], "investigate")
                self.assertFalse(marker.encode() in result.stdout + result.stderr, "A probe diagnostic leaked")
                self.assertLess(len(result.stdout + result.stderr), 32768)

    def test_inspect_marks_malformed_listener_rows_unavailable_before_port_filtering(self):
        self.observations["containers"] = []
        self.save_docker_observations()
        self.set_ingress_probe("ip", ["-j", "address", "show", "up"], json.dumps([{
            "ifindex": 2, "ifname": "fixture", "flags": ["UP"],
            "addr_info": [{"family": "inet", "local": "192.0.2.8", "prefixlen": 24, "scope": "global"}],
        }]))
        local = "[2001:db8::8]:8080"
        peer = "[::]:*"
        valid_row = f"LISTEN 7 4096 {local} {peer}\n"
        self.set_ingress_probe("ss", ["-H", "-ltnp"], valid_row)
        ingress = self.machine_response(self.command("inspect"))["ingress"]
        self.assertEqual(ingress["listenerStatus"], "observed")
        self.assertEqual(ingress["listeners"], [])
        self.assertEqual(ingress["recommendation"], "standalone-https")

        private_value = "PRIVATE-BROKEN-LISTENER"
        for case, fields in (
            ("bad local address", f"7 4096 {private_value}:8080 {peer}"),
            ("local port above TCP range", f"7 4096 [2001:db8::8]:65536 {peer}"),
            ("negative local port", f"7 4096 [2001:db8::8]:-1 {peer}"),
            ("nonnumeric receive queue", f"{private_value} 4096 {local} {peer}"),
            ("negative send queue", f"7 -4096 {local} {peer}"),
            ("malformed peer address", f"7 4096 {local} {private_value}:*"),
            ("peer port above TCP range", f"7 4096 {local} [::]:65536"),
        ):
            with self.subTest(case=case):
                self.set_ingress_probe(
                    "ss", ["-H", "-ltnp"], valid_row + f"LISTEN {fields}\n",
                    stderr=private_value,
                )
                result = self.command("inspect")
                ingress = self.machine_response(result)["ingress"]
                self.assertEqual(ingress["addressStatus"], "observed")
                self.assertEqual(ingress["listenerStatus"], "unavailable")
                self.assertEqual(ingress["recommendation"], "investigate")
                self.assertFalse(private_value.encode() in result.stdout + result.stderr)

    def test_inspect_bounds_valid_output_and_stalled_listener_probe_cleanup(self):
        self.observations["containers"] = []
        self.save_docker_observations()
        self.set_ingress_probe("ip", ["-j", "address", "show", "up"], json.dumps([{
            "ifindex": 2, "ifname": "fixture", "flags": ["UP"],
            "addr_info": [{"family": "inet", "local": "192.0.2.8", "prefixlen": 24, "scope": "global"}],
        }]))
        private_process = "fixture-private-probe-process"
        row = f'LISTEN 0 4096 192.0.2.8:8080 0.0.0.0:* users:(("{private_process}",pid=5934,fd=7))\n'
        self.set_ingress_probe("ss", ["-H", "-ltnp"], row)
        ingress = self.machine_response(self.command("inspect"))["ingress"]
        self.assertEqual(ingress["listenerStatus"], "observed")
        self.assertEqual(ingress["recommendation"], "standalone-https")

        one_mebibyte = 1024 * 1024
        oversized = row * (one_mebibyte // len(row) + 1)
        self.set_ingress_probe("ss", ["-H", "-ltnp"], oversized)
        result = self.command("inspect")
        ingress = self.machine_response(result)["ingress"]
        self.assertEqual(ingress["listenerStatus"], "unavailable")
        self.assertEqual(ingress["recommendation"], "investigate")
        self.assertFalse(private_process.encode() in result.stdout + result.stderr)
        self.assertLess(len(result.stdout + result.stderr), 32768)

        pid_path = self.root / "stalled-ss.pid"
        executable = self.root / "bin" / "ss"
        executable.write_text(
            "#!/usr/bin/env python3\n"
            "import os\n"
            "from pathlib import Path\n"
            "import sys\n"
            "import time\n"
            "if sys.argv[1:] != ['-H', '-ltnp']:\n"
            "    sys.exit('Host probe call outside fixture contract')\n"
            f"Path({str(pid_path)!r}).write_text(str(os.getpid()), encoding='ascii')\n"
            f"sys.stderr.write({private_process!r})\n"
            "sys.stderr.flush()\n"
            "time.sleep(12)\n"
            f"sys.stdout.write({row!r})\n",
            encoding="utf-8",
        )
        executable.chmod(0o755)
        started = time.monotonic()
        result = self.command("inspect")
        self.assertLess(time.monotonic() - started, 8, "Discovery waited too long for the stalled probe")
        self.assertTrue(pid_path.exists(), "The stalled ss fixture never ran")
        with self.assertRaises(ProcessLookupError, msg="Discovery returned with its probe still running"):
            os.kill(int(pid_path.read_text(encoding="ascii")), 0)
        ingress = self.machine_response(result)["ingress"]
        self.assertEqual(ingress["listenerStatus"], "unavailable")
        self.assertEqual(ingress["recommendation"], "investigate")
        self.assertFalse(private_process.encode() in result.stdout + result.stderr)

    def test_inspect_refuses_unsupported_host(self):
        self.observations["platform"] = "linux/arm64"
        self.save_docker_observations()
        self.machine_response(self.command("inspect"), error=True)

    def test_plan_resolves_defaults_and_preserves_operator_choices(self):
        config = dict(self.config, mailNetwork="mail-spare")
        response = self.plan(config)
        resolved = response["config"]
        self.assertEqual(resolved["imaps"], "dovecot-mailcow")
        self.assertEqual(resolved["https"], "nginx-mailcow")
        self.assertEqual(resolved["entrypoint"], "websecure")
        self.assertEqual(resolved["mailNetwork"], "mail-spare")
        from_file = self.root / "ordered.json"
        from_file.write_text(json.dumps(dict(reversed(list(config.items())))), encoding="utf-8")
        reordered = self.machine_response(self.command("plan", "--config", str(from_file)))
        self.assertEqual(reordered["approval"], response["approval"])

        remote = dict(
            config, location="remote", imaps="imap.example.invalid", https="webmail.example.invalid",
            eventNetwork="events-client", eventsChecked=True,
        )
        self.assertEqual(self.plan(remote)["config"]["eventNetwork"], "events-client")
        self.assert_public_dns_checks(self.dns_lookups(), hosts=(config["mcp"], config["issuer"]))

    def test_chat_passkey_plan_defaults_off_and_binds_opt_in_to_the_exact_mcp_resource(self):
        default = self.plan()
        off = self.plan(dict(self.config, chatPasskeys=False))
        on = self.plan(dict(self.config, chatPasskeys=True))
        moved = self.plan(dict(self.config, mcp="changed.example.invalid", chatPasskeys=True))
        disabled = {
            "origin": CHAT_PASSKEY_ORIGIN, "issuer": "https://login.example.invalid", "enabled": False,
        }
        self.assertEqual(default["chatPasskeys"], disabled)
        self.assertEqual(off["chatPasskeys"], disabled)
        self.assertEqual(on["chatPasskeys"], dict(disabled, enabled=True))
        self.assertEqual(moved["chatPasskeys"], dict(disabled, enabled=True, origin=CHANGED_CHAT_PASSKEY_ORIGIN))
        for plan, enabled in ((default, False), (off, False), (on, True), (moved, True)):
            self.assertIs(plan["chatPasskeys"]["enabled"], enabled)
        changed_fields = {"approval", "chatPasskeys", "config"}
        self.assertEqual(
            {key: value for key, value in on.items() if key not in changed_fields},
            {key: value for key, value in off.items() if key not in changed_fields},
        )
        self.assertEqual(
            {key: value for key, value in on["config"].items() if key != "chatPasskeys"},
            {key: value for key, value in off["config"].items() if key != "chatPasskeys"},
        )
        self.assertNotEqual(on["approval"], off["approval"])
        self.assertNotEqual(on["approval"], moved["approval"])

    def test_chat_passkey_approval_cannot_be_reused_for_a_different_choice_or_origin(self):
        original = self.config
        disabled = self.plan()["approval"]
        enabled = self.plan(dict(original, chatPasskeys=True))["approval"]
        for approval, changes in (
            (disabled, {"chatPasskeys": True}),
            (enabled, {"chatPasskeys": False}),
            (enabled, {"chatPasskeys": True, "mcp": "changed.example.invalid"}),
        ):
            with self.subTest(changes=changes):
                self.config = dict(original, **changes)
                result = self.command(*self.apply_args(approval))
                self.machine_response(result, error=True)
                self.assertFalse(self.installation.exists())
                self.assertFalse(self.code.exists())

    def write_private_json(self, path, payload, *, mode=0o600):
        path.write_text(json.dumps(payload), encoding="utf-8")
        path.chmod(mode)

    def prepare_terminal_enrollment(self):
        self.write_private_json(self.limits_file, {"mailcow": MAILCOW_NAME, "history_unlimited": True})
        self.write_private_json(self.registration_file, {
            "client_id": MAILCOW_CLIENT_ID,
            "client_secret": MAILCOW_CLIENT_SECRET,
        })

    def enrollment_plan(self, limits_file=None, *, error=False):
        if limits_file is None:
            limits_file = self.limits_file
        result = self.command(
            "plan", "--config", "-", "--limits-file", str(limits_file), input=json.dumps(self.config),
        )
        self.assert_no_terminal_credentials(result.stdout + result.stderr)
        self.assertNotIn(b"PRIVATE-FIXTURE-LIMIT", result.stdout + result.stderr)
        self.assertFalse(self.installation.exists())
        self.assertFalse(self.credentials_file.exists())
        return self.machine_response(result, error=error)

    def terminal_apply_args(self, approval):
        settings_file = self.root / "setup.json"
        settings_file.write_text(json.dumps(self.config), encoding="utf-8")
        return [
            "apply", "--config", str(settings_file), "--limits-file", str(self.limits_file),
            "--registration-file", str(self.registration_file), "--approve", approval,
            "--credentials-file", str(self.credentials_file),
        ]

    def assert_no_terminal_credentials(self, output):
        for value in (MAILCOW_CLIENT_ID, MAILCOW_CLIENT_SECRET):
            self.assertFalse(value.encode() in output, "A Mailcow credential escaped into CLI output")

    def assert_no_browser_setup(self, transcript):
        for text in BROWSER_SETUP_DETAILS:
            self.assertNotIn(text, transcript)
        self.assertIsNone(SETUP_CODE.search(transcript), "The terminal displayed a setup code")

    def assert_terminal_apply_refused(self, *arguments, existing=None):
        result = self.command(*arguments)
        self.assert_no_terminal_credentials(result.stdout + result.stderr + self.docker_log())
        self.assertNotIn(b"PRIVATE-FIXTURE-LIMIT", result.stdout + result.stderr)
        self.machine_response(result, error=True)
        self.assertFalse(self.installation.exists())
        self.assertFalse(self.code.exists())
        if existing is None:
            self.assertFalse(self.credentials_file.exists())
        else:
            self.assertEqual(self.credentials_file.read_bytes(), existing)

    def test_terminal_plan_reports_exact_callbacks_and_effective_limits(self):
        self.write_private_json(self.limits_file, {"mailcow": MAILCOW_NAME}, mode=0o400)
        defaults = self.enrollment_plan()
        self.assertEqual(defaults["status"], "ready")
        self.assertRegex(defaults["approval"], r"^[a-f0-9]{64}$")
        for field in ("config", "image", "services", "storage", "warnings"):
            self.assertIn(field, defaults, "Terminal plan lost an existing review field")
        self.assertEqual(defaults["chatPasskeys"], {
            "origin": CHAT_PASSKEY_ORIGIN, "issuer": "https://login.example.invalid", "enabled": False,
        })
        enrollment = defaults["enrollment"]
        self.assertEqual(enrollment["mailcow"], MAILCOW_NAME)
        self.assertEqual(enrollment["mailcowCallback"], f"https://{self.config['issuer']}/callback")
        self.assertEqual(enrollment["assistantCallback"], CHATGPT_CALLBACK)
        self.assertEqual(set(enrollment["limits"]), {"history_unlimited", "zone"})
        self.assertIs(enrollment["limits"]["history_unlimited"], False)
        self.assertEqual(enrollment["limits"]["zone"], "UTC")
        warnings = " ".join(" ".join(defaults["warnings"]).split())
        self.assertRegex(warnings, MAILBOX_SIGN_IN)
        self.assertRegex(warnings, MAILBOX_APPROVAL)

        callback = "https://assistant.example.invalid:8443/Accounts/MailCallback"
        chosen = {"mailcow": MAILCOW_NAME, "redirect": callback, "history_unlimited": True, "zone": CALENDAR_ZONE}
        self.limits_file.chmod(0o600)
        self.write_private_json(self.limits_file, chosen)
        explicit = self.enrollment_plan()
        enrollment = explicit["enrollment"]
        self.assertEqual(enrollment["assistantCallback"], callback)
        self.assertEqual(set(enrollment["limits"]), {"history_unlimited", "zone"})
        self.assertIs(enrollment["limits"]["history_unlimited"], True)
        self.assertEqual(enrollment["limits"]["zone"], CALENDAR_ZONE)
        self.write_private_json(self.limits_file, dict(reversed(list(chosen.items()))))
        self.assertEqual(self.enrollment_plan()["approval"], explicit["approval"])

    def test_terminal_plan_rejects_untrusted_limits_files(self):
        self.enrollment_plan(error=True)
        cases = {
            "missing mailcow": {"history_unlimited": False},
            "string flag": {"mailcow": MAILCOW_NAME, "history_unlimited": "PRIVATE-FIXTURE-LIMIT"},
            "numeric flag": {"mailcow": MAILCOW_NAME, "history_unlimited": 1},
            "invalid zone": {"mailcow": MAILCOW_NAME, "zone": "PRIVATE-FIXTURE-LIMIT"},
            "unknown field": {"mailcow": MAILCOW_NAME, "extra": "PRIVATE-FIXTURE-LIMIT"},
            "private field": {"mailcow": MAILCOW_NAME, "client_secret": MAILCOW_CLIENT_SECRET},
            "non-HTTPS callback": {"mailcow": MAILCOW_NAME, "redirect": "http://assistant.example.invalid/cb"},
        }
        for label, payload in cases.items():
            with self.subTest(case=label):
                self.write_private_json(self.limits_file, payload)
                self.enrollment_plan(error=True)

        self.limits_file.write_text('{"mailcow":', encoding="utf-8")
        self.enrollment_plan(error=True)
        self.write_private_json(self.limits_file, {"mailcow": MAILCOW_NAME}, mode=0o644)
        self.enrollment_plan(error=True)
        self.limits_file.chmod(0o600)
        self.enrollment_plan(self.limits_file.relative_to(self.root), error=True)
        shared = self.root / "shared"
        shared.mkdir()
        shared.chmod(0o755)
        outside = shared / "limits.json"
        self.write_private_json(outside, {"mailcow": MAILCOW_NAME})
        self.enrollment_plan(outside, error=True)

    def test_terminal_plan_and_apply_refuse_per_mailbox_settings(self):
        self.prepare_terminal_enrollment()
        approved = self.enrollment_plan()["approval"]
        arguments = self.terminal_apply_args(approved)
        for field, value in (
            ("listing", True),
            ("body", False),
            ("search", True),
            ("archive_path", "PRIVATE-FIXTURE-LIMIT"),
            ("draft_path", "PRIVATE-FIXTURE-LIMIT"),
            ("tasks", True),
            ("drafts", True),
        ):
            with self.subTest(field=field):
                self.write_private_json(self.limits_file, {
                    "mailcow": MAILCOW_NAME, "history_unlimited": True, field: value,
                })
                self.assertNotIn("approval", self.enrollment_plan(error=True))
                self.assert_terminal_apply_refused(*arguments)

    def test_terminal_apply_requires_approval_for_exact_enrollment_and_host(self):
        self.prepare_terminal_enrollment()
        approved = self.enrollment_plan()["approval"]
        baseline = {"mailcow": MAILCOW_NAME, "history_unlimited": True}
        for changed in (
            {"mailcow": "replacement.example.invalid"},
            {"redirect": "https://another-assistant.example.invalid/callback"},
            {"history_unlimited": False},
            {"zone": CALENDAR_ZONE},
        ):
            with self.subTest(changed_field=next(iter(changed))):
                self.write_private_json(self.limits_file, baseline | changed)
                self.assertNotEqual(self.enrollment_plan()["approval"], approved)
                self.assert_terminal_apply_refused(*self.terminal_apply_args(approved))

        self.write_private_json(self.limits_file, baseline)
        self.assert_terminal_apply_refused(*self.terminal_apply_args(self.plan()["approval"]))
        former_daemon = self.observations["machine"]
        self.observations["machine"] = "3da7e8de-6c67-445f-81b9-a58ed5590287"
        self.save_docker_observations()
        self.assertNotEqual(self.enrollment_plan()["approval"], approved)
        self.assert_terminal_apply_refused(*self.terminal_apply_args(approved))
        self.observations["machine"] = former_daemon
        self.observations["networks"]["mail-client"]["Id"] = "f" * 64
        self.save_docker_observations()
        self.assertNotEqual(self.enrollment_plan()["approval"], approved)
        self.assert_terminal_apply_refused(*self.terminal_apply_args(approved))

    def test_terminal_apply_rejects_missing_or_malformed_credentials_before_creation(self):
        self.prepare_terminal_enrollment()
        arguments = self.terminal_apply_args(self.enrollment_plan()["approval"])
        for flag in ("--limits-file", "--registration-file", "--credentials-file", "--approve"):
            index = arguments.index(flag)
            with self.subTest(missing=flag):
                self.assert_terminal_apply_refused(*(arguments[:index] + arguments[index + 2:]))

        self.registration_file.unlink()
        self.assert_terminal_apply_refused(*arguments)
        for label, payload in (
            ("missing secret", {"client_id": MAILCOW_CLIENT_ID}),
            ("non-string secret", {"client_id": MAILCOW_CLIENT_ID, "client_secret": False}),
            ("unknown field", {"client_id": MAILCOW_CLIENT_ID, "client_secret": MAILCOW_CLIENT_SECRET, "saved": True}),
        ):
            with self.subTest(case=label):
                self.write_private_json(self.registration_file, payload)
                self.assert_terminal_apply_refused(*arguments)
        self.registration_file.write_text('{"client_id":', encoding="utf-8")
        self.assert_terminal_apply_refused(*arguments)
        duplicate = '{"client_id": "fictional", "client_id": "duplicate", "client_secret": "fake-secret"}'
        self.registration_file.write_text(duplicate, encoding="utf-8")
        self.assert_terminal_apply_refused(*arguments)

        payload = {"client_id": MAILCOW_CLIENT_ID, "client_secret": MAILCOW_CLIENT_SECRET}
        self.write_private_json(self.registration_file, payload, mode=0o644)
        self.assert_terminal_apply_refused(*arguments)
        self.registration_file.chmod(0o600)
        relative = str(self.registration_file.relative_to(self.root))
        altered = [relative if arg == str(self.registration_file) else arg for arg in arguments]
        self.assert_terminal_apply_refused(*altered)

    def test_terminal_apply_never_replaces_an_existing_credentials_path(self):
        self.prepare_terminal_enrollment()
        arguments = self.terminal_apply_args(self.enrollment_plan()["approval"])
        original = b"independent existing credential file"
        self.credentials_file.write_bytes(original)
        self.credentials_file.chmod(0o600)
        original_inode = self.credentials_file.stat().st_ino
        self.assert_terminal_apply_refused(*arguments, existing=original)
        self.assertEqual(self.credentials_file.stat().st_ino, original_inode)
        self.credentials_file.unlink()

        missing_target = self.private / "no-such-file"
        self.credentials_file.symlink_to(missing_target)
        self.assert_terminal_apply_refused(*arguments)
        self.assertTrue(self.credentials_file.is_symlink())
        self.assertFalse(missing_target.exists())
        self.credentials_file.unlink()

        shared = self.root / "shared"
        shared.mkdir()
        shared.chmod(0o755)
        for path in (shared / "assistant.json", self.credentials_file.relative_to(self.root)):
            with self.subTest(destination=path):
                self.assert_terminal_apply_refused(*arguments[:-1], str(path))
                self.assertFalse((self.root / path).exists())

    def test_plan_rejects_invalid_config_without_echoing_it(self):
        cases = {
            "unknown field": {"unknown": "PRIVATE-FIXTURE-VALUE"},
            "wrong type": {"relayChecked": "PRIVATE-FIXTURE-VALUE"},
            "string passkey switch": {"chatPasskeys": "PRIVATE-FIXTURE-VALUE"},
            "numeric passkey switch": {"chatPasskeys": 1},
            "null passkey switch": {"chatPasskeys": None},
            "forged passkey origin": {
                "chatPasskeys": True, "chatPasskeyOrigin": "https://PRIVATE-FIXTURE-VALUE.example.invalid",
            },
            "relay not confirmed": {"relayChecked": False},
            "untrusted SSH destination": {"ssh": "-oProxyCommand=PRIVATE-FIXTURE-VALUE"},
            "same public names": {"mcp": self.config["issuer"]},
            "remote aliases": {"location": "remote", "imaps": "alias", "https": "alias"},
            "remote hosts omitted": {"location": "remote"},
            "overlapping networks": {"mailNetwork": self.config["proxyNetwork"]},
            "nonbridge network": {"mailNetwork": "overlay-test"},
            "notification isolation not confirmed": {"eventNetwork": "events-client"},
            "notification bridge overlaps": {"eventNetwork": "mail-client", "eventsChecked": True},
        }
        for label, changes in cases.items():
            with self.subTest(case=label):
                given = json.dumps(dict(self.config, **changes))
                rejected = self.command("plan", "--config", "-", input=given)
                self.machine_response(rejected, error=True)
                self.assertNotIn(b"PRIVATE-FIXTURE-VALUE", rejected.stdout + rejected.stderr)
        duplicate = json.dumps(self.config)[:-1] + ', "relayChecked": true}'
        self.machine_response(self.command("plan", "--config", "-", input=duplicate), error=True)

        self.observations["networks"]["events-client"]["Containers"] = {
            "f" * 64: {"Name": "foreign-container"}
        }
        self.save_docker_observations()
        occupied_event = dict(self.config, eventNetwork="events-client", eventsChecked=True)
        self.machine_response(
            self.command("plan", "--config", "-", input=json.dumps(occupied_event)), error=True,
        )
        self.assertFalse(self.installation.exists())

    def test_plan_rejects_public_dns_names_with_no_letter_in_the_last_label(self):
        for field in ("mcp", "issuer"):
            for final_label in ("123456", "123-456"):
                with self.subTest(field=field, final_label=final_label):
                    hostname = f"service.example.{final_label}"
                    self.set_dns_answers(**{hostname: ["93.184.215.14"]})
                    config = dict(self.config, **{field: hostname})
                    refused = self.command("plan", "--config", "-", input=json.dumps(config))
                    self.machine_response(refused, error=True)
                    self.assertNotIn(hostname.encode(), refused.stdout + refused.stderr)
        self.assertFalse(self.installation.exists())

    def test_plan_refuses_unresolved_or_nonpublic_host_answers(self):
        for field, answers in (
            ("mcp", None),
            ("issuer", None),
            ("mcp", ["10.7.1.8"]),
            ("issuer", ["fd12::8"]),
            ("mcp", ["2606:4700:4700::1111", "100.64.1.8"]),
            ("issuer", ["93.184.215.14", "fd12::8"]),
        ):
            with self.subTest(field=field, answers=answers):
                hostname = self.config[field]
                earlier_lookups = len(self.dns_lookups())
                self.set_dns_answers(**{hostname: answers})
                refused = self.command("plan", "--config", "-", input=json.dumps(self.config))
                self.machine_response(refused, error=True)
                self.assert_safe_dns_error(
                    (refused.stdout + refused.stderr).decode(), field, *(answers or []),
                )
                observations = self.dns_lookups()[earlier_lookups:]
                self.assertIn(hostname, {item["host"] for item in observations})
                self.assert_dns_checked_before_setup(observations)
                self.assert_setup_not_started()

    def test_apply_refuses_dns_drift_before_waiting(self):
        approval = self.plan()["approval"]
        earlier_lookups = len(self.dns_lookups())
        blocked = ["93.184.215.14", "fd12::8"]
        self.set_dns_answers(**{self.config["issuer"]: blocked})

        refused = self.command(*self.apply_args(approval))

        self.machine_response(refused, error=True)
        self.assert_safe_dns_error((refused.stdout + refused.stderr).decode(), "issuer", *blocked)
        observations = self.dns_lookups()[earlier_lookups:]
        self.assertIn(
            self.config["issuer"], {item["host"] for item in observations},
            "Apply did not recheck the approved sign-in name",
        )
        self.assert_dns_checked_before_setup(observations)
        self.assert_setup_not_started()

    def test_plan_rejects_existing_installation_or_compose_project(self):
        for kind in ("container", "volume"):
            with self.subTest(kind=kind):
                self.observations["projects"] = {self.config["project"]: {kind: ["setup-fixture-old"]}}
                self.save_docker_observations()
                self.machine_response(
                    self.command("plan", "--config", "-", input=json.dumps(self.config)), error=True,
                )
        self.observations["projects"] = {}
        self.save_docker_observations()
        self.installation.mkdir()
        marker = self.installation / "keep"
        marker.write_text("existing state", encoding="utf-8")
        self.machine_response(
            self.command("plan", "--config", "-", input=json.dumps(self.config)), error=True,
        )
        self.assertEqual(marker.read_text(encoding="utf-8"), "existing state")

    def test_apply_refuses_plan_after_settings_network_or_machine_change(self):
        approval = self.plan()["approval"]
        original_network = self.observations["networks"]["mail-client"]["Id"]
        original_machine = self.observations["machine"]
        original_mcp = self.config["mcp"]
        for changed in ("settings", "network", "machine"):
            with self.subTest(changed=changed):
                self.config["mcp"] = "changed.example.invalid" if changed == "settings" else original_mcp
                self.observations["networks"]["mail-client"]["Id"] = (
                    "f" * 64 if changed == "network" else original_network
                )
                self.observations["machine"] = (
                    "3da7e8de-6c67-445f-81b9-a58ed5590287" if changed == "machine" else original_machine
                )
                self.save_docker_observations()
                self.assertNotEqual(self.plan()["approval"], approval)
                refused = self.command(*self.apply_args(approval))
                self.machine_response(refused, error=True)
                self.assertFalse(self.code.exists())
                self.assertFalse(self.installation.exists())

    def test_apply_refuses_a_network_id_changed_on_preflight_inspection(self):
        approval = self.plan()["approval"]
        # The fake daemon replaces the bridge at the next inspect, inside apply.
        replacement = self.root / "replace-network-mail-client"
        replacement.write_text("f" * 64, encoding="utf-8")

        refused = self.command(*self.apply_args(approval))

        self.assertFalse(replacement.exists(), "Apply did not inspect the selected bridge")
        self.machine_response(refused, error=True)
        self.assertFalse(self.code.exists())
        self.assertFalse(self.installation.exists())

    def test_apply_refuses_unsafe_code_paths_without_overwriting(self):
        approval = self.plan()["approval"]
        existing = self.private / "existing"
        existing.write_text("keep", encoding="utf-8")
        link = self.private / "link"
        link.symlink_to(self.code)
        open_directory = self.root / "shared"
        open_directory.mkdir()
        open_directory.chmod(0o755)
        for unsafe_path in (existing, link, open_directory / "code", Path("relative")):
            with self.subTest(path=unsafe_path.name):
                self.machine_response(self.command(*self.apply_args(approval, unsafe_path)), error=True)
                self.assertFalse(self.code.exists())
        self.assertEqual(existing.read_text(encoding="utf-8"), "keep")
        self.assertTrue(link.is_symlink())
        self.assertFalse((open_directory / "code").exists())
        self.assertFalse((self.root / "relative").exists())
        self.assertFalse(self.installation.exists())

    def test_apply_opens_loopback_with_private_code_and_cancels(self):
        self.config["ssh"] = "operator@relay.example.invalid"
        for signum in (signal.SIGINT, signal.SIGTERM):
            approval = self.plan()["approval"]
            planned_lookups = len(self.dns_lookups())
            with self.subTest(signum=signum), self.start_apply(approval) as process:
                waiting_line, buffered = first_line(process.stdout, 15)
                self.assert_public_dns_checks(
                    self.dns_lookups()[planned_lookups:], hosts=(self.config["mcp"], self.config["issuer"]),
                )
                waiting = json.loads(waiting_line)
                self.assertEqual(waiting["status"], "waiting")
                self.assertEqual(waiting["url"], "http://127.0.0.1:8766/")
                command = shlex.split(waiting["forward"])
                self.assertEqual(command[0], "ssh")
                self.assertIn("-N", command)
                self.assertIn("operator@relay.example.invalid", command)
                self.assertIn("127.0.0.1:8766:127.0.0.1:8766", command)
                self.assertTrue(stat.S_ISREG(self.code.lstat().st_mode))
                self.assertEqual(stat.S_IMODE(self.code.stat().st_mode), 0o600)
                self.assertEqual(self.code.stat().st_uid, os.geteuid())
                one_time_code = self.code.read_bytes().strip()
                self.assertTrue(one_time_code, "Waiting requires a one-time code")
                status, page = setup_page()
                self.assertEqual(status, 200)
                self.assertTrue(page, "The setup page returned an empty response")
                self.assertIsNone(process.poll(), "The installer stopped while awaiting the operator")
                self.assertFalse(self.installation.exists())
                process.send_signal(signum)
                stdout, stderr = process.communicate(timeout=8)
                self.assertNotEqual(process.returncode, 0)
                self.assertFalse(self.code.exists())
                for line in (buffered + stdout).splitlines():
                    self.assertIsInstance(json.loads(line), dict)
                for observed in (waiting_line, buffered + stdout, stderr, page, self.docker_log()):
                    self.assertFalse(one_time_code in observed, "The one-time code escaped its private file")
                self.assert_docker_calls_read_only()
                self.assertFalse(self.installation.exists())
                with self.assertRaises(ConnectionRefusedError):
                    socket.create_connection(("127.0.0.1", 8766), timeout=2)

    def test_wizard_refuses_a_selected_bridge_replaced_after_waiting(self):
        approval = self.plan()["approval"]
        cookies = SimpleCookie()
        with self.start_apply(approval) as process:
            waiting_line, buffered = first_line(process.stdout, 15)
            self.assertEqual(json.loads(waiting_line)["status"], "waiting")

            status, _, _ = wizard_request("/", cookies)
            self.assertEqual(status, 200)
            status, location, unlocked = wizard_request(
                "/unlock", cookies, {"code": self.code.read_text(encoding="utf-8").strip()},
            )
            if status == 303 and location == "/":
                status, _, unlocked = wizard_request("/", cookies)
            self.assertEqual(status, 200)
            form = WizardInstallForm()
            form.feed(unlocked.decode("utf-8"))
            self.assertTrue(form.token, "Unlock did not expose an install form token")

            self.observations["networks"]["mail-client"]["Id"] = "f" * 64
            self.save_docker_observations()
            log_before_submit = self.docker_log()
            try:
                wizard_request("/install", cookies, {
                    "token": form.token,
                    "mailcow": "mailcow.localhost",
                    "client_id": "fixtureclient1234",
                    "client_secret": "fictional-local-fixture-secret",
                    "redirect": f"https://{self.config['issuer']}/callback",
                    "saved": "on",
                })
            except http.client.RemoteDisconnected:
                pass  # The launcher can close the browser socket while reporting its error.

            stdout, _ = process.communicate(timeout=8)
            self.assertNotEqual(process.returncode, 0)
            messages = [json.loads(line) for line in (buffered + stdout).splitlines()]
            self.assertTrue(messages, "Install did not report a terminal outcome")
            self.assertEqual(messages[-1]["status"], "error")
            inspected = [
                json.loads(line) for line in self.docker_log()[len(log_before_submit):].splitlines()
            ]
            self.assertIn(["network", "inspect", "--format", "{{json .}}", "mail-client"], inspected)
            self.assert_docker_calls_read_only()
            self.assertFalse(self.installation.exists())
            self.assertFalse(self.code.exists())

    def test_apply_refuses_a_second_session_on_the_active_setup_port(self):
        approval = self.plan()["approval"]
        contender_code = self.private / "contender-code"
        with self.start_apply(approval) as first:
            waiting_line, _ = first_line(first.stdout, 15)
            self.assertEqual(json.loads(waiting_line)["status"], "waiting")
            self.assertEqual(setup_page()[0], 200)
            live_file = self.code.stat()
            live_code = self.code.read_bytes()
            self.assertTrue(live_code.strip(), "The active session did not write a code")

            # A different valid code path ensures the refusal is about the listener.
            with self.start_apply(approval, contender_code) as second:
                stdout, stderr = second.communicate(timeout=8)
                self.assertNotEqual(second.returncode, 0)
                self.assertEqual(json.loads(stdout)["status"], "error")
                self.assertFalse(live_code.strip() in stdout + stderr, "The active code was exposed")
            self.assertFalse(contender_code.exists())
            self.assertEqual(self.code.stat().st_ino, live_file.st_ino)
            self.assertTrue(self.code.read_bytes() == live_code, "The active code was replaced")
            self.assertIsNone(first.poll(), "The second apply interrupted the active session")
            self.assertEqual(setup_page()[0], 200)
            self.assertFalse(self.installation.exists())
            self.assert_docker_calls_read_only()

            first.send_signal(signal.SIGINT)
            self.assertNotEqual(first.wait(timeout=8), 0)
            self.assertFalse(self.code.exists())

    @contextmanager
    def start_interactive(self, *args, columns=80, rows=24, no_color=False):
        terminal, child_terminal = os.openpty()
        try:
            size = struct.pack("HHHH", rows, columns, 0, 0)
            fcntl.ioctl(child_terminal, termios.TIOCSWINSZ, size)
            env = self.env | {"LANG": "en_US.UTF-8", "TERM": "xterm-256color"}
            if no_color:
                env["NO_COLOR"] = "1"
            with subprocess.Popen(
                [BINARY, *args], env=env, cwd=self.root,
                stdin=child_terminal, stdout=child_terminal, stderr=child_terminal,
                start_new_session=True, preexec_fn=claim_controlling_terminal,
            ) as process:
                os.close(child_terminal)
                child_terminal = None
                try:
                    yield terminal, process
                finally:
                    if process.poll() is None:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait(timeout=5)
        finally:
            if child_terminal is not None:
                os.close(child_terminal)
            os.close(terminal)

    def assert_setup_not_started(self):
        self.assertFalse(self.installation.exists())
        self.assertFalse((self.root / "home" / "ponsonby").exists())
        self.assertEqual(list(self.private.iterdir()), [])
        self.assert_docker_calls_read_only()
        with self.assertRaises(ConnectionRefusedError):
            socket.create_connection(("127.0.0.1", 8766), timeout=2)

    def enter_plain_setup_settings(self, terminal):
        plain_setup_prompt(terminal, "Ponsonby name")
        os.write(terminal, self.config["mcp"].encode() + b"\r")
        plain_setup_prompt(terminal, "Sign-in name")
        os.write(terminal, self.config["issuer"].encode() + b"\r")
        confirm = "I verified that sending mail requires sign-in"
        safety = plain_setup_prompt(terminal, "Mail safety", option=confirm)
        choose_setup_option(terminal, safety, confirm)
        skip = "Leave notifications off"
        notifications = plain_setup_prompt(terminal, "Notification network", option=skip)
        choose_setup_option(terminal, notifications, skip)

    def enter_plain_enrollment_choices(self, terminal, *, zone=None):
        certificate = plain_setup_prompt(terminal, "Mailcow certificate name")
        os.write(terminal, MAILCOW_NAME.encode() + b"\r")
        callback = plain_setup_prompt(terminal, "Assistant callback")
        self.assertIn(CHATGPT_CALLBACK, callback)
        os.write(terminal, b"\r")
        calendar = plain_setup_prompt(terminal, "Calendar history", option=CALENDAR_HISTORY_VERIFIED)
        self.assertRegex(calendar, rf"(?m)^\s*1[.)]\s+{re.escape(CALENDAR_HISTORY_OFF)}(?:\s|$)")
        self.assertRegex(calendar, rf"(?m)^\s*2[.)]\s+{re.escape(CALENDAR_HISTORY_VERIFIED)}(?:\s|$)")
        if zone is None:
            os.write(terminal, b"\r")
            zone_prompt = ""
        else:
            choose_setup_option(terminal, calendar, CALENDAR_HISTORY_VERIFIED)
            zone_prompt = plain_setup_prompt(terminal, "Calendar and task time zone")
            self.assertIn("UTC", zone_prompt)
            os.write(terminal, zone.encode() + b"\r")
        credentials = plain_setup_prompt(terminal, "Private assistant credentials file")
        os.write(terminal, os.fsencode(self.credentials_file) + b"\r")
        prompts = certificate + callback + calendar + zone_prompt + credentials
        self.assert_no_browser_setup(prompts)
        self.assertNotIn("Allowed permissions", prompts)

    def assert_chat_passkey_origin_visible(self, screen):
        # A narrow review may wrap inside an HTTPS address.
        wrapped_origin = r"(?:[ \t]*\r?\n[ \t]*)?".join(re.escape(character) for character in CHAT_PASSKEY_ORIGIN)
        url_character = r"[\w./:@+-]"
        self.assertRegex(screen, rf"(?<!{url_character}){wrapped_origin}(?!{url_character})")

    def read_terminal_enrollment_review(self, terminal, *, zone="UTC"):
        review = plain_setup_prompt(terminal, "Review setup", option=TERMINAL_PLAN_APPROVAL)
        for value in (
            MAILCOW_NAME, f"https://{self.config['issuer']}/callback", CHATGPT_CALLBACK,
            f"https://{self.config['mcp']}/mcp", f"https://{self.config['issuer']}",
            self.config["proxyNetwork"], self.config["mailNetwork"], zone,
        ):
            self.assertIn(value, review)
        self.assert_chat_passkey_origin_visible(review)
        self.assertRegex(review, r"(?m)^\s*\d+[.)]\s+Edit ChatGPT passkey tests\s*$")
        for label in ("services", "storage", "calendar"):
            self.assertRegex(review, re.compile(rf"\b{label}\b", re.I))
        if zone == "UTC":
            self.assertRegex(review, r"(?i)\b(?:off|disabled|unavailable)\b")
        else:
            self.assertRegex(review, r"(?i)\b(?:verified|unlimited|no cutoff)\b")
        normalized = " ".join(review.split())
        self.assertRegex(normalized, MAILBOX_SIGN_IN)
        self.assertRegex(normalized, MAILBOX_APPROVAL)
        self.assertNotIn("Allowed permissions", review)
        self.assertNotIn("Mailcow OAuth client secret", review)
        self.assert_no_browser_setup(review)
        return review

    def test_guided_setup_reviews_the_exact_optional_chat_passkey_origin_before_apply(self):
        with self.start_interactive("--plain") as (terminal, process):
            self.enter_plain_setup_settings(terminal)
            self.enter_plain_enrollment_choices(terminal)
            review = self.read_terminal_enrollment_review(terminal)
            choose_setup_option(terminal, review, "Edit ChatGPT passkey tests")
            choice = plain_setup_prompt(
                terminal, "ChatGPT passkey tests", option="Allow passkey tests from this address",
            )
            self.assert_chat_passkey_origin_visible(choice)
            self.assertRegex(choice, r"(?m)^\s*1[.)]\s+Leave passkey tests off\s*$")
            choose_setup_option(terminal, choice, "Allow passkey tests from this address")
            enabled_review = self.read_terminal_enrollment_review(terminal)
            self.assertNotEqual(review, enabled_review, "Opt-in did not change the approval preview")
            self.assert_setup_not_started()
            os.write(terminal, b"\x03")
            process.wait(timeout=5)
            self.assert_setup_not_started()

    def test_guided_dns_retry_retains_settings(self):
        blocked = ["93.184.215.14", "fd12::8"]
        self.set_dns_answers(**{self.config["issuer"]: blocked})
        with self.start_interactive("--plain") as (terminal, process):
            self.enter_plain_setup_settings(terminal)
            self.enter_plain_enrollment_choices(terminal)
            attention = plain_setup_prompt(terminal, "Settings need attention", option="Check again")
            self.assert_safe_dns_error(attention, "issuer", *blocked)
            failed_lookups = self.dns_lookups()
            self.assertIn(self.config["issuer"], {item["host"] for item in failed_lookups})
            self.assert_dns_checked_before_setup(failed_lookups)
            self.assert_no_browser_setup(attention)
            self.assert_setup_not_started()

            self.set_dns_answers()
            choose_setup_option(terminal, attention, "Check again")
            self.read_terminal_enrollment_review(terminal)
            self.assert_public_dns_checks(
                self.dns_lookups()[len(failed_lookups):], hosts=(self.config["mcp"], self.config["issuer"]),
            )
            self.assert_setup_not_started()
            os.write(terminal, b"\x03")
            process.wait(timeout=5)
            self.assert_setup_not_started()

    def test_guided_dns_drift_requires_fresh_review_before_installing(self):
        with self.start_interactive("--plain") as (terminal, process):
            self.enter_plain_setup_settings(terminal)
            self.enter_plain_enrollment_choices(terminal, zone=CALENDAR_ZONE)
            review = self.read_terminal_enrollment_review(terminal, zone=CALENDAR_ZONE)
            planned_lookups = len(self.dns_lookups())

            self.set_dns_answers(**{self.config["mcp"]: ["10.7.1.8"]})
            choose_setup_option(terminal, review, TERMINAL_PLAN_APPROVAL)
            attention = plain_setup_prompt(terminal, "Settings need attention", option="Check again")
            self.assert_safe_dns_error(attention, "mcp", "10.7.1.8")
            self.assertRegex(attention, r"(?im)^[ \t]*\d+[.)]\s+Edit\b")
            self.assert_no_browser_setup(attention)
            observed = self.dns_lookups()[planned_lookups:]
            self.assertIn(self.config["mcp"], {item["host"] for item in observed})
            self.assert_dns_checked_before_setup(observed)
            self.assert_setup_not_started()

            self.set_dns_answers()
            choose_setup_option(terminal, attention, "Check again")
            self.read_terminal_enrollment_review(terminal, zone=CALENDAR_ZONE)
            self.assert_setup_not_started()
            os.write(terminal, b"\x03")
            process.wait(timeout=5)
            self.assert_setup_not_started()

    @contextmanager
    def stalled_public_resolution(self):
        stall = self.root / "stall-dns"
        pid_file = self.root / "stalled-dns.pid"
        stall.write_text(self.config["mcp"], encoding="utf-8")
        try:
            yield pid_file
        finally:
            stall.unlink(missing_ok=True)
            pid_file.unlink(missing_ok=True)

    def wait_for_stalled_resolver(self, pid_file, process):
        deadline = time.monotonic() + 5
        while not pid_file.exists() and process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(pid_file.exists(), "Setup did not reach the stalled DNS check")
        return int(pid_file.read_text(encoding="ascii"))

    def assert_stalled_guided_plan_cancels(self, signum, stage):
        with self.start_interactive("--plain") as (terminal, process):
            self.enter_plain_setup_settings(terminal)
            if stage == "approval recheck":
                self.enter_plain_enrollment_choices(terminal)
                review = self.read_terminal_enrollment_review(terminal)
            with self.stalled_public_resolution() as pid_file:
                if stage == "approval recheck":
                    choose_setup_option(terminal, review, TERMINAL_PLAN_APPROVAL)
                else:
                    self.enter_plain_enrollment_choices(terminal)
                resolver = self.wait_for_stalled_resolver(pid_file, process)
                if signum == signal.SIGINT:
                    os.write(terminal, b"\x03")
                else:
                    process.send_signal(signum)
                self.assertNotEqual(process.wait(timeout=4), 0, "Interrupted setup reported success")
                output = read_terminal(terminal, timeout=2)
                screen = terminal_text(output)
                for prompt in ("Review setup", "Settings need attention", TERMINAL_PLAN_APPROVAL,
                               "Mailcow OAuth client ID", "Mailcow OAuth client secret"):
                    self.assertNotIn(prompt, screen, "Cancelled setup opened a new prompt")
                self.assert_no_browser_setup(screen)
                # The fixture has its own deadline if a regression leaves it running.
                with self.assertRaises(ProcessLookupError, msg="Setup left the DNS check running"):
                    os.kill(resolver, 0)
            self.assert_setup_not_started()

    def test_guided_stalled_planning_cancels_without_prompts_or_changes(self):
        for stage in ("initial plan", "approval recheck"):
            for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                with self.subTest(stage=stage, signum=signum):
                    self.assert_stalled_guided_plan_cancels(signum, stage)

    def test_guided_hides_registration_input_and_cancels_at_the_secret_prompt(self):
        with self.start_interactive("--plain") as (terminal, process):
            self.enter_plain_setup_settings(terminal)
            self.enter_plain_enrollment_choices(terminal)
            review = self.read_terminal_enrollment_review(terminal)
            self.assert_setup_not_started()

            choose_setup_option(terminal, review, TERMINAL_PLAN_APPROVAL)
            client_id = plain_setup_prompt(terminal, "Mailcow OAuth client ID")
            self.assertFalse(termios.tcgetattr(terminal)[3] & termios.ECHO, "The client ID prompt echoes")
            os.write(terminal, MAILCOW_CLIENT_ID.encode() + b"\r")
            secret = plain_setup_prompt(terminal, "Mailcow OAuth client secret")
            self.assertFalse(termios.tcgetattr(terminal)[3] & termios.ECHO, "The secret prompt echoes")
            self.assert_setup_not_started()

            # Enter text without submitting it, then cancel via the terminal's interrupt key.
            os.write(terminal, MAILCOW_CLIENT_SECRET.encode() + b"\x03")
            cancelled = read_terminal(terminal, expected="the secret prompt to close after Ctrl+C")
            self.assertNotEqual(process.wait(timeout=5), 0)
            transcript = (client_id + secret).encode() + cancelled
            self.assert_no_terminal_credentials(transcript)
            self.assert_no_browser_setup(terminal_text(transcript))
            self.assertTrue(termios.tcgetattr(terminal)[3] & termios.ECHO, "Cancellation left terminal echo disabled")
            self.assert_setup_not_started()

    def test_plain_setup_displays_ingress_guidance_and_accepts_the_first_answer(self):
        ingress = self.machine_response(self.command("inspect"))["ingress"]
        guidance = " ".join(ingress["guidance"].split())
        self.assertTrue(guidance)
        with self.start_interactive("--plain") as (terminal, process):
            first = plain_setup_prompt(terminal, "Ponsonby name")
            os.write(terminal, self.config["mcp"].encode() + b"\r")
            second = plain_setup_prompt(terminal, "Sign-in name")
            self.assertIn(guidance, " ".join((first + second).split()))
            os.write(terminal, b"\x03")
            process.wait(timeout=5)
            self.assert_setup_not_started()

    def test_guided_setup_at_ssh_terminal_size(self):
        for no_color in (False, True):
            with (
                self.subTest(no_color=no_color),
                self.start_interactive(no_color=no_color) as (terminal, process),
            ):
                first = read_terminal(
                    terminal, ready=lambda content: "Ponsonby name" in terminal_text(content),
                    expected="the Ponsonby name field",
                )
                screen = " ".join(terminal_text(first).split())
                self.assertRegex(screen, r"(?i)\bPonsonby\s+setup\b")
                self.assertRegex(screen, r"(?i)\b(?:(?:step|stage)\s+\d+|\d+\s*(?:of|/)\s*\d+)\b")
                self.assertRegex(screen, r"(?i)\b(?:dns|host ?name|domain)\b")
                self.assertRegex(screen, r"(?i)\b(?:assistant|mcp)\b")
                self.assertRegex(
                    screen, r"(?i)\b(?:press\s+enter|enter\b.{0,20}\b(?:continue|next|submit))\b",
                )

                os.write(terminal, self.config["mcp"].encode() + b"\r")
                sign_in = read_terminal(
                    terminal, ready=lambda content: "Sign-in name" in terminal_text(content),
                    expected="the Sign-in name field after Enter",
                )
                os.write(terminal, self.config["issuer"].encode() + b"\r")
                safety = read_terminal(
                    terminal, ready=lambda content: all(
                        label in terminal_text(content) for label in (
                            SAFE_MAIL_CHOICE, self.config["proxyNetwork"], self.config["mailNetwork"],
                        )
                    ),
                    expected="the mail safety choice and detected networks after Enter",
                )
                self.assertRegex(terminal_text(safety), r"(?i)\bmail\s+safety\b")
                selection = b""
                if no_color:
                    initial_choice = rendered_menu_choice(safety, SAFE_MAIL_CHOICE)

                    def choice_appearance_changed(content):
                        current_choice = rendered_menu_choice(content, SAFE_MAIL_CHOICE)
                        return current_choice is not None and current_choice != initial_choice

                    # Either arrow can be blocked when the initial choice is at a list boundary.
                    os.write(terminal, b"\x1b[B")
                    selection = read_terminal(terminal, ready=choice_appearance_changed, timeout=1)
                    if not choice_appearance_changed(selection):
                        os.write(terminal, b"\x1b[A")
                        selection += read_terminal(
                            terminal, ready=choice_appearance_changed,
                            expected="a visible change in the mail safety choice after an arrow key",
                        )

                self.assertIsNone(process.poll(), "The wizard exited before cancellation")
                self.assert_setup_not_started()
                os.write(terminal, b"\x03")
                cancelled = read_terminal(terminal, expected="the terminal to close after Ctrl+C")
                process.wait(timeout=5)
                if no_color:
                    self.assertFalse(
                        has_terminal_color(first + sign_in + safety + selection + cancelled),
                        "NO_COLOR allowed ANSI foreground or background color",
                    )
                self.assert_setup_not_started()

    def test_styled_setup_offers_calendar_history_and_zone(self):
        with self.start_interactive() as (terminal, process):
            def prompt(*labels):
                return terminal_text(read_terminal(
                    terminal, ready=lambda content: all(label in terminal_text(content) for label in labels),
                    expected=" and ".join(labels),
                ))

            prompt("Ponsonby name")
            os.write(terminal, self.config["mcp"].encode() + b"\r")
            prompt("Sign-in name")
            os.write(terminal, self.config["issuer"].encode() + b"\r")
            prompt("Mail safety", "I verified that sending mail requires sign-in")
            os.write(terminal, b"\x1b[B")
            prompt("I verified that sending mail requires sign-in")
            os.write(terminal, b"\r")
            prompt("Notification network", "Leave notifications off")
            os.write(terminal, b"\r")
            prompt("Mailcow certificate name")
            os.write(terminal, MAILCOW_NAME.encode() + b"\r")
            prompt("Assistant callback", CHATGPT_CALLBACK)
            os.write(terminal, b"\r")
            calendar = prompt("Calendar history", CALENDAR_HISTORY_OFF, CALENDAR_HISTORY_VERIFIED)
            self.assertNotIn("Allowed permissions", calendar)
            os.write(terminal, b"\x1b[B")
            prompt(CALENDAR_HISTORY_VERIFIED)
            os.write(terminal, b"\r")
            prompt("Calendar and task time zone", "UTC")
            os.write(terminal, b"\x03")
            self.assertNotEqual(process.wait(timeout=5), 0)
            self.assert_setup_not_started()

    def assert_plain_prompt_and_cancellation(self, *args, columns, rows=24):
        with self.start_interactive(*args, columns=columns, rows=rows) as (terminal, process):
            prompt = read_terminal(
                terminal, ready=has_setup_question, expected="a setup field and plain input prompt",
            )
            self.assertEqual(TERMINAL_CSI.sub(b"", prompt), TERMINAL_SGR.sub(b"", prompt))
            self.assertIsNone(process.poll(), "The wizard exited before taking an answer")
            self.assert_setup_not_started()
            os.write(terminal, b"\x03")
            process.wait(timeout=5)
            self.assert_setup_not_started()

    def test_plain_prompts_with_flag_or_narrow_terminal(self):
        for args, columns in ((["--plain"], 80), ([], 32)):
            with self.subTest(args=args, columns=columns):
                self.assert_plain_prompt_and_cancellation(*args, columns=columns)

    def test_long_offered_network_uses_plain_prompts_in_compact_terminal(self):
        old_name = self.config["mailNetwork"]
        long_name = "mail-client-".ljust(128, "a")
        networks = self.observations["networks"]
        networks[long_name] = networks.pop(old_name)
        networks[long_name]["Name"] = long_name
        for container in self.observations["containers"]:
            container["Networks"] = ",".join(
                long_name if name == old_name else name for name in container["Networks"].split(",")
            )
        self.save_docker_observations()

        detected = self.machine_response(self.command("inspect"))
        self.assertEqual(detected["config"]["mailNetwork"], long_name)
        self.assertGreaterEqual(len(detected["networks"]), 3)
        self.assert_plain_prompt_and_cancellation(columns=36, rows=14)

    def docker_log(self):
        return (self.root / "docker.calls").read_bytes()


class OperatorReportTests(unittest.TestCase):
    def setUp(self):
        checkout = Path(__file__).resolve().parents[1]
        module_paths = [str(checkout / "setup" / "bundle"), str(checkout / "deploy")]
        with patch.object(sys, "path", module_paths + sys.path):
            self.status = import_module("status")
            stack = import_module("first_install.stack")

        workspace = tempfile.TemporaryDirectory(prefix="ponsonby-operator-report-")
        self.addCleanup(workspace.cleanup)
        self.directory = Path(workspace.name).resolve()
        compose = self.directory / "compose.yaml"
        compose.write_bytes(b"name: operator-fixture\n")
        compose.chmod(0o600)

        self.containers = {
            "mcp": "1" * 64, "sign-in": "2" * 64,
            "mail-link": "3" * 64, "ponsonby": "4" * 64,
        }
        self.rows = {
            container: {
                "status": "running", "health": "healthy",
                "startedAt": "2026-06-02T03:04:05.123456789Z", "restartCount": 0,
            }
            for container in self.containers.values()
        }
        host = SimpleNamespace(
            image=DIRECT_IMAGE, mcp="mcp.example.invalid", issuer="login.example.invalid", sending=stack.Sending(),
        )
        self.project = SimpleNamespace(host=host, observe=lambda: {
            "engine": "fixture-engine", "containers": self.containers.copy(), "networks": {}, "volumes": {},
            "imageId": "sha256:" + "e" * 64, "compose": "f" * 64,
        })

    def docker(self, *arguments, error, **options):
        if arguments[:2] == ("compose", "version"):
            return b"Docker Compose version v2.32.4\n"
        if arguments[:3] == ("container", "inspect", "--format"):
            containers = arguments[4:]
            if containers[:1] == ("--",):
                containers = containers[1:]
            self.assertTrue(containers)
            return b"".join(json.dumps(self.rows[container]).encode() + b"\n" for container in containers)
        self.fail(f"Unexpected Docker operation in the operator fixture: {arguments[:2]!r}")

    def report(self, *args):
        with (
            patch.object(self.status, "installed_project", return_value=self.project),
            patch.object(self.status, "docker_engine_id", return_value="fixture-engine"),
            patch.object(self.status, "_docker", side_effect=self.docker),
        ):
            return self.status.inspect_installation(str(self.directory), DIRECT_IMAGE, *args)

    def assert_healthy(self, report, *, route):
        self.assertEqual(report, {
            "status": "healthy", "services": ["mail-link", "mcp", "ponsonby", "sign-in"],
            "currentImage": DIRECT_IMAGE, "installerImage": DIRECT_IMAGE,
            "matchesInstaller": True, "route": route,
        })

    def assert_failed_check(self, report, check):
        self.assertEqual(report.get("status"), "error")
        self.assertEqual(report.get("check"), check)
        self.assertLessEqual(set(report), {"status", "check", "service"})
        if "service" in report:
            self.assertIn(report["service"], self.containers)

    def test_doctor_verifies_the_route_when_the_services_stay_healthy(self):
        probe = Mock(return_value=True)
        self.assert_healthy(self.report(probe), route="verified")
        probe.assert_called_once_with(self.project.host)

    def test_doctor_route_failure_does_not_change_healthy_local_status(self):
        probe = Mock(return_value=False)
        self.assert_failed_check(self.report(probe), "route")
        probe.assert_called_once_with(self.project.host)
        self.assert_healthy(self.report(), route="unchecked")

    def test_doctor_refuses_a_service_that_becomes_unhealthy_during_the_probe(self):
        container = self.containers["mcp"]
        initial = self.rows[container].copy()
        for field, observed in (("status", "paused"), ("health", "starting")):
            with self.subTest(state=observed):
                self.rows[container] = initial.copy()
                self.assert_healthy(self.report(), route="unchecked")

                def probe(host):
                    self.assertEqual(host, self.project.host)
                    self.rows[container][field] = observed
                    return True

                supplied_probe = Mock(side_effect=probe)
                self.assert_failed_check(self.report(supplied_probe), "services")
                supplied_probe.assert_called_once_with(self.project.host)
                self.assert_failed_check(self.report(), "services")

                blocked_probe = Mock(return_value=True)
                self.assert_failed_check(self.report(blocked_probe), "services")
                blocked_probe.assert_not_called()

    def test_doctor_refuses_a_restart_during_the_anonymous_probe(self):
        container = self.containers["mcp"]
        initial = self.rows[container].copy()
        for field, observed in (
            ("startedAt", "2026-06-02T03:04:06.987654321Z"), ("restartCount", 67903),
        ):
            with self.subTest(changed=field):
                self.rows[container] = initial.copy()

                def probe(host):
                    self.assertEqual(host, self.project.host)
                    self.rows[container][field] = observed
                    return True

                supplied_probe = Mock(side_effect=probe)
                failure = self.report(supplied_probe)
                supplied_probe.assert_called_once_with(self.project.host)
                self.assert_failed_check(failure, "services")
                rendered = json.dumps(failure)
                for private in (container, initial["startedAt"], str(observed)):
                    self.assertNotIn(private, rendered)
                self.assert_healthy(self.report(), route="unchecked")


class RestartSimulation:
    START_GROUPS = [{"mail-link"}, {"ponsonby"}, {"mcp", "sign-in"}]
    ENGINE = "restart-fixture-engine"

    def setUp(self):
        checkout = Path(__file__).resolve().parents[1]
        module_paths = [str(checkout / "setup" / "bundle"), str(checkout / "deploy")]
        with patch.object(sys, "path", module_paths + sys.path):
            self.restart = import_module("restart")
            self.installed = import_module("installed")
            self.status = import_module("status")
            self.stack = import_module("first_install.stack")
        workspace = tempfile.TemporaryDirectory(prefix="ponsonby-restart-safety-")
        self.addCleanup(workspace.cleanup)
        self.directory = Path(workspace.name).resolve()
        self.compose = self.directory / "compose.yaml"
        self.compose_bytes = b"name: restart-fixture\n"
        self.compose.write_bytes(self.compose_bytes)
        self.compose.chmod(0o600)

    def reset_deployment(self):
        self.containers = {"mail-link": "1" * 64, "ponsonby": "2" * 64, "mcp": "3" * 64, "sign-in": "4" * 64}
        self.roles = {container: role for role, container in self.containers.items()}
        self.bridges = {"mail-client": "5" * 64, "direct-clients": "6" * 64, "ingress-client": "7" * 64}
        self.exits = {role: 0 for role in self.containers}
        self.running = set(self.containers)
        self.starts = {role: "2026-06-02T03:04:05.123456789Z" for role in self.containers}
        networks = {"mail-link": "mail-client", "mcp": "direct-clients", "sign-in": "ingress-client"}
        self.configurations = {}
        for role, container in self.containers.items():
            network = networks.get(role)
            endpoints = {}
            if network is not None:
                ipam = {"IPv4Address": DIRECT_ADDRESS} if role == "mcp" else None
                endpoints[network] = {"IPAMConfig": ipam, "NetworkID": self.bridges[network]}
            self.configurations[role] = {
                "id": container, "networks": endpoints,
                "host": {"RestartPolicy": {"Name": "unless-stopped", "MaximumRetryCount": 0}, "Memory": 0},
            }
        host = SimpleNamespace(
            directory=self.directory, project="restart-fixture", image=DIRECT_IMAGE,
            mcp="mcp.example.invalid", issuer="login.example.invalid",
        )
        self.project = SimpleNamespace(
            host=host, observe=self.observe, _compose_bytes=self.compose_bytes,
            stop_reviewed=self.stop_reviewed, check_stopped=self.check_stopped, _inspect_bridge=self.inspect_bridge,
        )
        self.project.restart_reviewed = MethodType(self.installed.InstalledProject.restart_reviewed, self.project)
        self.stop_calls = 0
        self.start_calls = []
        self.probe_states = []

    def observe(self):
        return {
            "engine": self.ENGINE, "containers": self.containers.copy(), "networks": self.bridges.copy(),
            "volumes": {}, "imageId": "sha256:" + "e" * 64, "compose": "f" * 64,
        }

    def inspect_bridge(self, name, error):
        return {"Name": name, "Id": self.bridges[name], "Driver": "bridge", "Scope": "local", "Internal": False}

    def stop_reviewed(self, reviewed):
        self.assertEqual(reviewed["containers"], self.containers)
        self.assertTrue(self.probe_states, "Apply stopped the project before checking public HTTPS")
        self.assertEqual(self.probe_states[-1], set(self.containers))
        self.stop_calls += 1
        self.running.clear()
        if self.after_stop is not None:
            self.after_stop()

    def check_stopped(self, reviewed):
        self.installed.verify_service_shutdown(tuple(reviewed["containers"].values()))

    def probe_route(self, host):
        self.assertIs(host, self.project.host)
        self.probe_states.append(self.running.copy())
        return self.running == set(self.containers)

    def docker(self, *arguments, error, **options):
        if arguments[:2] == ("compose", "version"):
            return b"Docker Compose version v2.32.4\n"
        if arguments[:2] == ("info", "--format"):
            return (self.ENGINE + "\n").encode()
        if arguments[:3] == ("network", "inspect", "--format"):
            bridge = self.inspect_bridge(arguments[-1], error)
            return (json.dumps(bridge) + "\n").encode()

        command = arguments[1:] if arguments[:1] == ("container",) else arguments
        if command[:1] == ("start",):
            roles = [self.roles[value] for value in command[1:] if value != "--"]
            self.assertTrue(roles)
            self.assertEqual(len(roles), len(set(roles)), "A start repeated a container ID")
            self.start_calls.append(set(roles))
            for role in roles:
                self.running.add(role)
                self.starts[role] = "2026-06-02T03:04:10.123456789Z"
            if len(self.start_calls) == 1 and self.after_first_start is not None:
                self.after_first_start()
            return b"".join((self.containers[role] + "\n").encode() for role in roles)

        if command[:2] == ("inspect", "--format"):
            template = command[2]
            roles = [self.roles[value] for value in command[3:] if value != "--"]
            self.assertTrue(roles)
            return b"".join(self.inspect_container(role, template) for role in roles)
        self.fail(f"Unexpected Docker operation in the restart fixture: {arguments[:2]!r}")

    def inspect_container(self, role, template):
        status = "running" if role in self.running else "exited"
        health = "healthy" if role in self.running else "unhealthy"
        if ".HostConfig" in template and ".NetworkSettings.Networks" in template:
            value = json.dumps(self.configurations[role])
        elif ".State.OOMKilled" in template and ".State.ExitCode" in template:
            value = f"{status} {self.exits[role]} false"
        elif ".State.StartedAt" in template and ".RestartCount" in template:
            value = json.dumps({"status": status, "health": health, "startedAt": self.starts[role], "restartCount": 0})
        elif ".State.Health" in template and ".State.Status" in template:
            value = f"{status} {health}"
        elif ".State.Health" in template:
            value = health
        else:
            self.fail(f"Unexpected container inspection in the restart fixture: {template!r}")
        return (value + "\n").encode()


class RestartSafetyTests(RestartSimulation, unittest.TestCase):
    def apply_reviewed_restart(self, *, after_stop=None, after_first_start=None):
        self.reset_deployment()
        self.after_stop = after_stop
        self.after_first_start = after_first_start
        arguments = {"--directory": str(self.directory)}
        with (
            patch.object(self.restart, "installed_project", return_value=self.project),
            patch.object(self.restart, "docker_engine_id", return_value=self.ENGINE),
            patch.object(self.restart, "_docker", side_effect=self.docker),
            patch.object(self.installed, "_docker", side_effect=self.docker),
            patch.object(self.status, "installed_project", return_value=self.project),
            patch.object(self.status, "docker_engine_id", return_value=self.ENGINE),
            patch.object(self.status, "_docker", side_effect=self.docker),
            patch.object(self.stack, "_docker", side_effect=self.docker),
        ):
            plan = self.restart.restart("restart-plan", arguments, self.probe_route)
            self.assertEqual(plan.get("status"), "ready", "The unchanged fixture must produce an approved scope")
            self.assertEqual(plan.get("services"), sorted(self.containers))
            self.assertEqual(plan.get("currentImage"), DIRECT_IMAGE)
            self.assertIs(plan.get("downtime"), True)
            self.assertRegex(plan["approval"], r"\A[0-9a-f]{64}\Z")
            self.assertEqual(self.stop_calls, 0)
            self.assertEqual(self.start_calls, [])
            self.probe_states.clear()
            outcome = self.restart.restart(
                "restart-apply", arguments | {"--approve": plan["approval"]}, self.probe_route,
            )
        self.assertEqual(self.stop_calls, 1, "Apply must reach the reviewed stop exactly once")
        self.assertEqual(self.probe_states[0], set(self.containers))
        self.assertEqual(self.compose.read_bytes(), self.compose_bytes)
        return outcome

    def assert_safe_failure(self, outcome):
        self.assertEqual(outcome.get("status"), "error")
        self.assertTrue(outcome.get("check"))
        rendered = json.dumps(outcome)
        for private in (
            str(self.directory), *self.containers.values(), *self.bridges.values(),
            DIRECT_ADDRESS, "10.77.0.41", "mcp.example.invalid", "login.example.invalid",
        ):
            self.assertFalse(private in rendered, "The refusal disclosed private deployment evidence")

    def test_unchanged_stopped_services_restart_in_reviewed_groups(self):
        outcome = self.apply_reviewed_restart()
        self.assertEqual(outcome, {
            "status": "restarted", "services": sorted(self.containers),
            "currentImage": DIRECT_IMAGE, "route": "verified",
        })
        self.assertEqual(self.start_calls, self.START_GROUPS)
        self.assertEqual(self.running, set(self.containers))
        self.assertGreaterEqual(len(self.probe_states), 2)
        self.assertEqual(self.probe_states[-1], set(self.containers))

    def test_drift_detected_after_stop_leaves_all_groups_stopped(self):
        def change_restart_policy():
            self.configurations["mcp"]["host"]["RestartPolicy"]["Name"] = "no"

        def change_memory_limit():
            self.configurations["mcp"]["host"]["Memory"] = 64 * 1024 ** 2

        def change_ip_request():
            endpoint = self.configurations["mcp"]["networks"]["direct-clients"]
            endpoint["IPAMConfig"]["IPv4Address"] = "10.77.0.41"

        for change in (change_restart_policy, change_memory_limit, change_ip_request):
            with self.subTest(change=change.__name__):
                self.assert_safe_failure(self.apply_reviewed_restart(after_stop=change))
                self.assertEqual(self.start_calls, [])
                self.assertFalse(self.running)

    def test_drift_during_earlier_start_blocks_later_groups(self):
        def change_exit():
            self.exits["ponsonby"] = 137

        def change_configuration():
            self.configurations["ponsonby"]["host"]["Memory"] = 64 * 1024 ** 2

        def replace_bridge():
            self.bridges["direct-clients"] = "8" * 64

        for change in (change_exit, change_configuration, replace_bridge):
            with self.subTest(change=change.__name__):
                self.assert_safe_failure(self.apply_reviewed_restart(after_first_start=change))
                self.assertEqual(self.start_calls, [{"mail-link"}])
                self.assertEqual(self.running, {"mail-link"})


class UpgradeSafetyTests(unittest.TestCase):
    LEGACY_IMAGE = (
        "ghcr.io/void-deck/ponsonby-server@sha256:"
        "a4c082a6a765b573ef8f862efe04ff29269e6a68f2cd68a98ce441696d611f2f"
    )

    def setUp(self):
        checkout = Path(__file__).resolve().parents[1]
        module_paths = [str(checkout / "setup" / "bundle"), str(checkout / "deploy")]
        with patch.object(sys, "path", module_paths + sys.path):
            self.installed = import_module("installed")
            self.upgrade = import_module("upgrade")
            self.encrypted_backup = import_module("encrypted_backup")
            self.submission = import_module("submission")
            self.sending_model = import_module("sending")
            stack = import_module("first_install.stack")
            self.host = stack.Host
            self.sending = stack.Sending
            self.setup_error = stack.SetupError

    def shutdown_inspector(self, container_ids, rows):
        inspected = []
        state_by_id = dict(zip(container_ids, rows, strict=True))

        def inspect(*args, error, timeout=None):
            self.assertEqual(args[:3], ("container", "inspect", "--format"))
            template = args[3]
            for field in (".State.Status", ".State.ExitCode", ".State.OOMKilled"):
                self.assertIn(field, template)
            requested_ids = args[4:]
            if requested_ids[:1] == ("--",):
                requested_ids = requested_ids[1:]
            self.assertTrue(requested_ids)
            for container_id in requested_ids:
                self.assertIn(container_id, state_by_id)
            inspected.extend(requested_ids)
            return b"".join(state_by_id[container_id] for container_id in requested_ids)

        return inspect, inspected

    def test_every_reviewed_service_has_a_clean_exit(self):
        for service_count in (4, 5):
            with self.subTest(service_count=service_count):
                container_ids = [f"{index:012x}" + "a" * 52 for index in range(1, service_count + 1)]
                inspect, inspected = self.shutdown_inspector(
                    container_ids, [b"exited 0 false\n"] * service_count,
                )
                with patch.object(self.installed, "_docker", side_effect=inspect):
                    self.assertIsNone(self.installed.verify_service_shutdown(container_ids))
                self.assertCountEqual(set(inspected), container_ids)

    def test_refuses_shutdown_without_positive_state_for_every_service(self):
        container_ids = [f"{index:012x}" + "a" * 52 for index in range(1, 6)]
        clean_exit = b"exited 0 false\n"
        for condition, last_row in (
            ("service still running", b"running 0 false\n"),
            ("forced exit", b"exited 137 false\n"),
            ("failed drain", b"exited 1 false\n"),
            ("OOM despite exit zero", b"exited 0 true\n"),
            ("missing row", b""),
            ("extra row", clean_exit + clean_exit),
            ("truncated row", b"exited 0\n"),
            ("invalid exit code", b"exited PRIVATE-EXIT-STATE false\n"),
            ("invalid OOM state", b"exited 0 PRIVATE-OOM-STATE\n"),
        ):
            with self.subTest(condition=condition):
                inspect, _ = self.shutdown_inspector(container_ids, [clean_exit] * 4 + [last_row])
                with (
                    patch.object(self.installed, "_docker", side_effect=inspect),
                    self.assertRaises(self.setup_error) as failure,
                ):
                    self.installed.verify_service_shutdown(container_ids)

                message = str(failure.exception)
                for container_id in container_ids:
                    self.assertNotIn(container_id[:12], message)
                for row in last_row.decode().splitlines():
                    self.assertNotIn(row, message)
                self.assertNotIn("PRIVATE-", message)

    def test_upgrade_preflight_refusal_preserves_the_running_installation(self):
        for preflight in ("existingRoute", "image"):
            with (
                self.subTest(preflight=preflight),
                tempfile.TemporaryDirectory(prefix="ponsonby-upgrade-preflight-") as folder,
            ):
                parent = Path(folder).resolve()
                directory = parent / "installation"
                directory.mkdir(mode=0o700)
                compose = directory / "compose.yaml"
                original_compose = b"name: wizard-stack\nservices: {mcp: {image: original}}\n"
                compose.write_bytes(original_compose)
                compose.chmod(0o600)
                volume = parent / "volume"
                volume.mkdir(mode=0o700)
                enrollment = volume / "enrollment"
                original_state = b"original enrolled state\n"
                enrollment.write_bytes(original_state)
                existing_paths = set(parent.rglob("*"))
                original_identities = (compose.stat().st_ino, enrollment.stat().st_ino)
                host_fields = {
                    "directory": directory, "project": "wizard-stack",
                    "mcp": "mcp.example.invalid", "issuer": "login.example.invalid",
                    "sending": self.sending(),
                }
                original_host = SimpleNamespace(**host_fields, image="fixture@sha256:" + "a" * 64)
                target_host = SimpleNamespace(**host_fields, image="fixture@sha256:" + "b" * 64)
                observed = {
                    "engine": "fixture-engine", "networks": {}, "volumes": {},
                    "containers": {"mcp": "c" * 64},
                }
                current = SimpleNamespace(
                    host=original_host, _compose_bytes=original_compose, observe=Mock(return_value=observed),
                    owner_checks=Mock(), check_image=Mock(), stop_reviewed=Mock(), check_stopped=Mock(),
                    restart_reviewed=Mock(), mailbox_owners_active=Mock(return_value=True),
                )
                image_error = self.setup_error("Fixture image preflight refusal") if preflight == "image" else None
                target = SimpleNamespace(
                    host=target_host, _compose_bytes=b"name: pending-upgrade\n",
                    _prepare_image=Mock(side_effect=image_error), _installed_compose=Mock(),
                    _stop_connections=Mock(), check_image=Mock(),
                    mailbox_owners_active=Mock(return_value=True),
                )
                public_routes = Mock(return_value=preflight != "existingRoute")
                notify = Mock()
                backup = Mock()
                handled_signals = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)
                handlers = {kind: signal.getsignal(kind) for kind in handled_signals}
                directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    with (
                        patch.object(self.upgrade, "save_backup", backup),
                        self.assertRaises(self.setup_error) as refusal,
                    ):
                        self.upgrade.perform(
                            directory_fd, current, target, observed, notify, public_routes,
                            requires_activation=False,
                        )
                finally:
                    os.close(directory_fd)
                    for kind, handler in handlers.items():
                        signal.signal(kind, handler)

                outcome = refusal.exception.outcome
                self.assertEqual(outcome["preflight"], preflight)
                self.assertFalse({"stage", "recovery", "backup"} & outcome.keys())
                self.assertEqual([report.args[0] for report in notify.call_args_list], ["preparing"])
                if preflight == "existingRoute":
                    public_routes.assert_called_once_with(original_host)
                else:
                    target._prepare_image.assert_called_once()
                current.stop_reviewed.assert_not_called()
                current.restart_reviewed.assert_not_called()
                target._installed_compose.assert_not_called()
                target._stop_connections.assert_not_called()
                backup.assert_not_called()
                self.assertEqual(set(parent.rglob("*")), existing_paths)
                self.assertEqual(compose.read_bytes(), original_compose)
                self.assertEqual(enrollment.read_bytes(), original_state)
                self.assertEqual((compose.stat().st_ino, enrollment.stat().st_ino), original_identities)

    def test_same_image_requires_active_mailbox_owners(self):
        with tempfile.TemporaryDirectory(prefix="ponsonby-same-image-") as folder:
            directory = Path(folder).resolve()
            compose = directory / "compose.yaml"
            original = b"name: wizard-stack\nservices: {}\n"
            compose.write_bytes(original)
            compose.chmod(0o600)
            host = self.host(
                directory=directory, project="wizard-stack", image=DIRECT_IMAGE,
                mcp="mcp.example.invalid", issuer="login.example.invalid", mailcow="mail.example.invalid",
                proxy_network="ingress-client", mail_network="mail-client",
                imaps="dovecot-mailcow", https="nginx-mailcow", resolver="", entrypoint="websecure",
            )
            observed = {"containers": {"mcp": "c" * 64}}
            target = SimpleNamespace(host=host)
            for active in (True, False):
                with self.subTest(active=active):
                    installed = SimpleNamespace(
                        host=host, mailbox_owners_active=Mock(return_value=active),
                        stop_reviewed=Mock(), restart_reviewed=Mock(),
                    )
                    if active:
                        plan = self.upgrade.review(installed, target, observed)
                        self.assertEqual(plan["status"], "current")
                        self.assertIs(plan["downtime"], False)
                        self.assertEqual(plan["warnings"], [])
                        self.assertNotIn("approval", plan)
                    else:
                        with self.assertRaises(self.setup_error) as refusal:
                            self.upgrade.review(installed, target, observed)
                        message = str(refusal.exception)
                        self.assertRegex(message, r"(?i)activat")
                        self.assertRegex(message, r"(?i)offline.{0,80}recover")
                    installed.mailbox_owners_active.assert_called_once_with()
                    installed.stop_reviewed.assert_not_called()
                    installed.restart_reviewed.assert_not_called()
                    self.assertEqual(list(directory.iterdir()), [compose])
                    self.assertEqual(compose.read_bytes(), original)

    def upgrade_projects(self, directory, *, legacy=False, settings_only=False):
        installed_image = self.LEGACY_IMAGE if legacy else DIRECT_IMAGE
        replacement_image = installed_image if settings_only else DIRECT_IMAGE[:-64] + "b" * 64
        host = {
            "directory": directory, "project": "wizard-stack", "mcp": "mcp.example.invalid",
            "issuer": "login.example.invalid", "mailcow": "mail.example.invalid",
            "proxy_network": "ingress-client", "mail_network": "mail-client",
            "imaps": "dovecot-mailcow", "https": "nginx-mailcow", "resolver": "", "entrypoint": "websecure",
        }
        installed_host = self.host(**host, image=installed_image, chat_passkeys=False)
        target_host = self.host(**host, image=replacement_image, chat_passkeys=settings_only)
        observed = {
            "engine": "fixture-engine", "networks": {}, "volumes": {},
            "containers": {"mcp": "c" * 64}, "imageId": "sha256:" + "d" * 64, "compose": "e" * 64,
        }
        compose = b"name: wizard-stack\nservices: {mcp: {image: original}}\n"
        compose_path = directory / "compose.yaml"
        compose_path.write_bytes(compose)
        compose_path.chmod(0o600)
        installed = SimpleNamespace(
            host=installed_host, _compose_bytes=compose, observe=Mock(return_value=observed),
            owner_checks=Mock(return_value={"owner": "fixture"}), check_image=Mock(),
            mailbox_owners_active=Mock(), stop_reviewed=Mock(), check_stopped=Mock(),
            restart_reviewed=Mock(), _prepare_image=Mock(),
        )
        target = SimpleNamespace(
            host=target_host, _compose_bytes=b"name: wizard-stack\nservices: {mcp: {image: candidate}}\n",
            observe=Mock(return_value=observed), owner_checks=Mock(return_value={"owner": "fixture"}),
            mailbox_owners_active=Mock(), check_image=Mock(), _prepare_image=Mock(),
            _installed_compose=Mock(), _stop_connections=Mock(), activate_mailbox_owners=Mock(),
        )
        installed.candidate = Mock(return_value=target)
        return installed, target, observed

    def submission_upgrade(self, directory, *, https="172.21.94.1", bridge_identity="a" * 64):
        installed, target, observed = self.upgrade_projects(directory)
        gateway = "172.21.94.1"
        saved = self.sending(host="saved-mailcow", store_id="b" * 64, file_sent=True)
        installed.host = replace(installed.host, imaps=gateway, https=https, sending=saved)
        target.host = replace(target.host, imaps=gateway, https=https, sending=saved)
        observed["networks"] = {installed.host.mail_network: "a" * 64}
        installed.mailbox_owners_active.return_value = True
        installed._inspect_bridge = Mock(return_value={
            "Id": bridge_identity, "Name": installed.host.mail_network, "Driver": "bridge", "Scope": "local",
            "IPAM": {"Config": [{"Subnet": "172.21.94.0/24", "Gateway": gateway}]},
        })
        return installed, target, observed

    def test_adopted_direct_model_keeps_the_gateway_and_separate_approval_stores(self):
        gateway = "172.21.94.1"
        bridge_id = "a" * 64
        issuer = "login.example.invalid"
        recipe = direct_compose_fixture()
        adoption = {"project": DIRECT_PROJECT, "engine": "fixture-engine"}
        recipe["x-ponsonby-guided"] = adoption
        relay = recipe["services"]["mail-link"]
        endpoints = relay["environment"]
        endpoints["PONSONBY_MAILCOW_IMAPS_HOST"] = gateway
        endpoints["PONSONBY_MAILCOW_HTTPS_HOST"] = gateway
        bridge = {
            "Id": bridge_id, "Driver": "bridge", "Scope": "local",
            "IPAM": {"Config": [{"Subnet": "172.21.94.0/24", "Gateway": gateway}]},
        }
        selected = self.submission.private_gateway(
            endpoints["PONSONBY_MAILCOW_IMAPS_HOST"], endpoints["PONSONBY_MAILCOW_HTTPS_HOST"], bridge_id, bridge,
        )
        self.assertEqual(selected, gateway)

        saved = self.sending(host="saved-mailcow", store_id="b" * 64, file_sent=True)
        self.sending_model.configure_sending(recipe, issuer, saved)
        volumes = deepcopy(recipe["volumes"])
        attachments = deepcopy(relay["networks"])
        reader_mounts = deepcopy(recipe["services"]["ponsonby"]["volumes"])
        replacement = replace(saved, host=selected)
        self.sending_model.configure_sending(recipe, issuer, replacement)
        rendered = json.loads(json.dumps(recipe))

        self.assertEqual(rendered["services"]["mail-link"]["command"],
                         ["mail-link", "/run/ponsonby-mail-link", "--submission", gateway, "465"])
        self.assertEqual(rendered["services"]["mail-link"]["networks"], attachments)
        self.assertEqual(rendered["x-ponsonby-guided"], adoption)
        self.assertEqual(rendered["x-ponsonby-approved-sending"], {
            "store": "b" * 64, "host": gateway, "providerDoesNotFileSent": True,
        })
        self.assertIn("--provider-does-not-file-sent", rendered["services"]["ponsonby"]["command"])
        self.assertEqual(rendered["volumes"], volumes)
        expected_stores = {f"ponsonby-approval-{role}-{DIRECT_PROJECT}" for role in ("state", "anchor")}
        self.assertEqual({volume["name"] for volume in rendered["volumes"].values()
                          if volume["name"] in expected_stores and volume.get("external") is True}, expected_stores)
        self.assertEqual(rendered["services"]["ponsonby"]["volumes"], reader_mounts)
        self.assertEqual(self.sending_model.configured_sending(rendered), replacement)

    def test_upgrade_review_offers_the_verified_gateway_without_replacing_a_saved_choice(self):
        with tempfile.TemporaryDirectory(prefix="ponsonby-gateway-review-") as folder:
            installed, target, observed = self.submission_upgrade(Path(folder).resolve())
            with patch.object(subprocess, "run", side_effect=AssertionError("unexpected external command")):
                saved_plan = self.upgrade.review(installed, target, observed)
                target.host = replace(target.host, sending=replace(target.host.sending, host="172.21.94.1"))
                repair_plan = self.upgrade.review(installed, target, observed)
            expected_discovery = {"choiceRequired": False, "suggestedHost": "172.21.94.1"}
            self.assertEqual(saved_plan["submissionDiscovery"], expected_discovery)
            self.assertEqual(repair_plan["submissionDiscovery"], expected_discovery)
            self.assertEqual(saved_plan["approvedSending"], {
                "host": "saved-mailcow", "enabled": True, "providerDoesNotFileSent": True,
            })
            self.assertEqual(repair_plan["approvedSending"], {
                "host": "172.21.94.1", "enabled": True, "providerDoesNotFileSent": True,
            })
            self.assertIs(repair_plan["requiresEncryptedBackup"], True)
            self.assertNotEqual(saved_plan["approval"], repair_plan["approval"])
            installed.stop_reviewed.assert_not_called()

    def test_upgrade_review_rejects_unverified_numeric_routes_and_keeps_the_dns_choice(self):
        for case, options in (
            ("HTTPS uses a different endpoint", {"https": "webmail.example.invalid"}),
            ("bridge identity changed", {"bridge_identity": "c" * 64}),
        ):
            with self.subTest(case=case), tempfile.TemporaryDirectory(prefix="ponsonby-gateway-refusal-") as folder:
                installed, target, observed = self.submission_upgrade(Path(folder).resolve(), **options)
                with patch.object(subprocess, "run", side_effect=AssertionError("unexpected external command")):
                    saved_plan = self.upgrade.review(installed, target, observed)
                    target.host = replace(target.host, sending=replace(target.host.sending, host="172.21.94.1"))
                    with self.assertRaises(self.setup_error):
                        self.upgrade.review(installed, target, observed)
                self.assertEqual(saved_plan["submissionDiscovery"], {"choiceRequired": False, "suggestedHost": ""})
                self.assertEqual(saved_plan["approvedSending"], {
                    "host": "saved-mailcow", "enabled": True, "providerDoesNotFileSent": True,
                })

    def test_upgrade_review_accepts_an_explicit_dns_correction_for_a_stale_gateway(self):
        with tempfile.TemporaryDirectory(prefix="ponsonby-gateway-dns-correction-") as folder:
            installed, target, observed = self.submission_upgrade(Path(folder).resolve(), bridge_identity="c" * 64)
            saved = replace(installed.host.sending, host="172.21.94.1")
            installed.host = replace(installed.host, sending=saved)
            target.host = replace(target.host, sending=saved)
            with patch.object(subprocess, "run", side_effect=AssertionError("unexpected external command")):
                with self.assertRaises(self.setup_error):
                    self.upgrade.review(installed, target, observed)
                target.host = replace(target.host, sending=replace(saved, host="replacement-mailcow"))
                corrected = self.upgrade.review(installed, target, observed)
            self.assertEqual(corrected["submissionDiscovery"], {"choiceRequired": False, "suggestedHost": ""})
            self.assertEqual(corrected["approvedSending"], {
                "host": "replacement-mailcow", "enabled": True, "providerDoesNotFileSent": True,
            })
            self.assertIs(corrected["requiresEncryptedBackup"], True)
            installed.stop_reviewed.assert_not_called()

    def test_review_binds_sign_in_decision_to_observed_profile(self):
        with tempfile.TemporaryDirectory(prefix="ponsonby-upgrade-profile-") as folder:
            directory = Path(folder).resolve()
            installed, target, observed = self.upgrade_projects(directory)
            installed.mailbox_owners_active.side_effect = [True, False]
            unchanged = self.upgrade.review(installed, target, observed)
            first_activation = self.upgrade.review(installed, target, observed)

            self.assertEqual(unchanged["status"], "ready")
            self.assertIs(unchanged["requiresServerWideSignInConfirmation"], False)
            self.assertEqual(first_activation["status"], "ready")
            self.assertIs(first_activation["requiresServerWideSignInConfirmation"], True)
            self.assertRegex(unchanged["approval"], r"\A[0-9a-f]{64}\Z")
            self.assertRegex(first_activation["approval"], r"\A[0-9a-f]{64}\Z")
            self.assertNotEqual(unchanged["approval"], first_activation["approval"])
            self.assertEqual(installed.mailbox_owners_active.call_count, 2)
            target.mailbox_owners_active.assert_not_called()
            installed.stop_reviewed.assert_not_called()
            target._prepare_image.assert_not_called()
            self.assertEqual((directory / "compose.yaml").read_bytes(), installed._compose_bytes)

    def test_same_image_passkey_change_keeps_server_wide_sign_in_active(self):
        with tempfile.TemporaryDirectory(prefix="ponsonby-upgrade-settings-") as folder:
            installed, target, observed = self.upgrade_projects(Path(folder).resolve(), settings_only=True)
            installed.mailbox_owners_active.return_value = True
            plan = self.upgrade.review(installed, target, observed)

            self.assertEqual(plan["status"], "ready")
            self.assertEqual(plan["currentImage"], plan["image"])
            self.assertIs(plan["requiresServerWideSignInConfirmation"], False)
            installed.mailbox_owners_active.assert_called_once_with()
            target._prepare_image.assert_not_called()
            installed.stop_reviewed.assert_not_called()

    def test_pinned_legacy_plan_requires_first_activation_without_using_unsupported_status(self):
        with tempfile.TemporaryDirectory(prefix="ponsonby-upgrade-legacy-") as folder:
            installed, target, observed = self.upgrade_projects(Path(folder).resolve(), legacy=True)
            installed.mailbox_owners_active.side_effect = AssertionError("v0.2.1 has no status command")
            plan = self.upgrade.review(installed, target, observed)

            self.assertEqual(plan["status"], "ready")
            self.assertEqual(plan["currentImage"], self.LEGACY_IMAGE)
            self.assertIs(plan["requiresServerWideSignInConfirmation"], True)
            installed.mailbox_owners_active.assert_not_called()
            target._prepare_image.assert_not_called()
            installed.stop_reviewed.assert_not_called()

    def test_ordinary_status_error_blocks_review_without_preparation(self):
        with tempfile.TemporaryDirectory(prefix="ponsonby-upgrade-status-error-") as folder:
            directory = Path(folder).resolve()
            installed, target, observed = self.upgrade_projects(directory)
            installed.mailbox_owners_active.side_effect = self.setup_error("Fixture status check failed")
            with self.assertRaises(self.setup_error):
                self.upgrade.review(installed, target, observed)

            installed.mailbox_owners_active.assert_called_once_with()
            target._prepare_image.assert_not_called()
            installed.stop_reviewed.assert_not_called()
            target.activate_mailbox_owners.assert_not_called()
            self.assertEqual((directory / "compose.yaml").read_bytes(), installed._compose_bytes)

    @contextmanager
    def installed_upgrade_host(self, directory, installed):
        @contextmanager
        def lock_installation(requested_directory):
            self.assertEqual(Path(requested_directory), directory)
            directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                yield directory, directory_fd
            finally:
                os.close(directory_fd)

        handlers = {kind: signal.getsignal(kind) for kind in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)}
        try:
            with patch.multiple(
                self.upgrade,
                prerequisites=Mock(), lock_installation=lock_installation,
                read_project=Mock(return_value={"compose.yaml": installed._compose_bytes}),
                installed_project=Mock(return_value=installed),
            ):
                yield
        finally:
            for kind, handler in handlers.items():
                signal.signal(kind, handler)

    def test_gateway_apply_binds_bridge_and_requires_the_started_submission_socket(self):
        for outcome in ("verified", "socket failed", "bridge replaced"):
            with (
                self.subTest(outcome=outcome),
                tempfile.TemporaryDirectory(prefix="ponsonby-gateway-apply-") as folder,
            ):
                root = Path(folder).resolve()
                directory = root / "installation"
                directory.mkdir(mode=0o700)
                compose = directory / "compose.yaml"
                installed, target, observed = self.submission_upgrade(directory)
                target.mailbox_owners_active.return_value = True
                gateway = "172.21.94.1"
                selected = replace(installed.host.sending, host=gateway)
                target.host = replace(target.host, sending=selected)
                services = ("mcp", "sign-in", "event-delivery", "ponsonby", "mail-link")
                observed["containers"] = {role: f"{index:064x}" for index, role in enumerate(services, 1)}
                store_names = ("ponsonby-approval-state-wizard-stack", "ponsonby-approval-anchor-wizard-stack")
                stores = {name: ("a" * 32, f"2026-06-02T03:04:0{index}Z")
                          for index, name in enumerate(store_names)}
                observed["approvals"] = stores
                started = observed | {
                    "imageId": "sha256:" + "f" * 64,
                    "containers": {role: f"{index:064x}" for index, role in enumerate(services, 6)},
                }
                target.observe.return_value = started
                parent = root.stat()
                backup_path = root / "original.age"
                key_path = root / "recovery-identity"
                key_path.write_bytes(b"fixture recovery identity")
                key_path.chmod(0o600)
                key = self.encrypted_backup.RecoveryIdentity("age1fixture", b"fixture recovery identity", "/bin/false")
                backup = self.encrypted_backup.EncryptedBackup(backup_path, key, (parent.st_dev, parent.st_ino))
                archive = SimpleNamespace(backup=backup)
                saved_backup = b"fixture encrypted archive"
                checkpoints = []

                def verify_submission(project, observation, *, active=False):
                    self.assertIs(project, target)
                    self.assertEqual(project.host.sending, selected)
                    self.assertEqual(project.host.mailcow, "mail.example.invalid")
                    self.assertEqual(observation, started if active else observed)
                    if active:
                        target._installed_compose.assert_called_once()
                        self.assertEqual(compose.read_bytes(), target._compose_bytes)
                        self.assertEqual(backup_path.read_bytes(), saved_backup)
                        checkpoints.append("installed")
                        if outcome == "socket failed":
                            raise self.submission.SubmissionFailure("greeting")
                    else:
                        installed.stop_reviewed.assert_not_called()
                        self.assertEqual(compose.read_bytes(), installed._compose_bytes)
                        self.assertFalse(backup_path.exists())
                        checkpoints.append("preflight")

                def save_backup(project, staged_archive):
                    self.assertIs(project, installed)
                    self.assertIs(staged_archive, archive)
                    self.assertEqual(checkpoints, ["preflight"])
                    installed.stop_reviewed.assert_called_once_with(observed)
                    self.assertEqual(compose.read_bytes(), installed._compose_bytes)
                    backup_path.write_bytes(saved_backup)
                    return "e" * 64

                with (
                    self.installed_upgrade_host(directory, installed),
                    patch.object(subprocess, "run", side_effect=AssertionError("unexpected external command")),
                    patch.object(self.upgrade, "inspect_stores", return_value=stores),
                    patch.object(self.upgrade, "review_encrypted_backup", return_value=backup),
                    patch.object(self.upgrade, "stage_encrypted_backup", return_value=nullcontext(archive)),
                    patch.object(self.upgrade, "save_encrypted_backup", side_effect=save_backup) as save,
                    patch.object(self.upgrade, "verify_submission", side_effect=verify_submission) as verify,
                    patch.object(self.upgrade, "report_status") as report,
                ):
                    plan = self.upgrade.review(installed, target, observed, encrypted=backup)
                    self.assertEqual(plan["status"], "ready")
                    self.assertEqual(plan["approvedSending"], {
                        "enabled": True, "host": gateway, "providerDoesNotFileSent": True,
                    })
                    self.assertEqual(plan["submissionDiscovery"], {"choiceRequired": False, "suggestedHost": gateway})
                    self.assertEqual(plan["encryptedBackup"], backup.review())
                    arguments = {
                        "--directory": str(directory), "--approve": plan["approval"], "--submission-host": gateway,
                        "--provider-does-not-file-sent": "yes", "--backup-file": str(backup_path),
                        "--recovery-identity": str(key_path),
                    }
                    if outcome == "bridge replaced":
                        bridge = installed._inspect_bridge.return_value | {"Id": "c" * 64}
                        installed._inspect_bridge.return_value = bridge
                        installed.observe.return_value = observed | {"networks": {installed.host.mail_network: bridge["Id"]}}
                    route = Mock(return_value=True)
                    if outcome == "verified":
                        self.assertEqual(self.upgrade.run_upgrade("upgrade-apply", arguments, target.host.image, route), 0)
                    else:
                        with self.assertRaises(self.setup_error) as refusal:
                            self.upgrade.run_upgrade("upgrade-apply", arguments, target.host.image, route)

                statuses = [call.args[0] for call in report.call_args_list]
                if outcome == "bridge replaced":
                    verify.assert_not_called()
                    save.assert_not_called()
                    installed.stop_reviewed.assert_not_called()
                    self.assertNotIn("verified", statuses)
                    self.assertFalse(backup_path.exists())
                    self.assertEqual(compose.read_bytes(), installed._compose_bytes)
                    continue

                self.assertEqual(installed.candidate.call_args.kwargs["sending"], selected)
                self.assertEqual(checkpoints, ["preflight", "installed"])
                self.assertEqual(backup_path.read_bytes(), saved_backup)
                self.assertEqual(compose.read_bytes(), target._compose_bytes)
                if outcome == "socket failed":
                    failure = refusal.exception.outcome
                    self.assertEqual((failure["stage"], failure["submission"], failure["recovery"]),
                                     ("submission", "greeting", "isolated"))
                    self.assertEqual(failure["backup"], str(backup_path))
                    self.assertNotIn("verified", statuses)
                    target._stop_connections.assert_called_once_with({"mcp", "sign-in", "event-delivery"})
                else:
                    self.assertEqual(statuses[-1], "verified")
                    target._stop_connections.assert_not_called()

    def test_host_verifies_active_and_explicitly_approved_first_activation_upgrades(self):
        for active, legacy in ((True, False), (False, False), (False, True)):
            with (
                self.subTest(active=active, legacy=legacy),
                tempfile.TemporaryDirectory(prefix="ponsonby-upgrade-approved-") as folder,
            ):
                directory = Path(folder).resolve() / "installation"
                directory.mkdir(mode=0o700)
                installed, target, observed = self.upgrade_projects(directory, legacy=legacy)
                session_state = active
                if legacy:
                    installed.mailbox_owners_active.side_effect = AssertionError("v0.2.1 has no status command")
                else:
                    installed.mailbox_owners_active.side_effect = lambda: session_state
                target.mailbox_owners_active.side_effect = lambda: session_state
                target.observe.return_value = observed | {
                    "imageId": "sha256:" + "f" * 64, "containers": {"mcp": "e" * 64},
                }
                plan = self.upgrade.review(installed, target, observed)
                self.assertEqual(plan["status"], "ready")
                self.assertIs(plan["requiresServerWideSignInConfirmation"], not active)
                arguments = {"--directory": str(directory), "--approve": plan["approval"]}
                if not active:
                    arguments["--confirm-server-wide-sign-in"] = "yes"

                def activate():
                    nonlocal session_state
                    self.assertFalse(session_state)
                    installed.stop_reviewed.assert_called_once_with(observed)
                    backup.assert_called_once()
                    session_state = True

                target.activate_mailbox_owners.side_effect = activate
                route = Mock(return_value=True)
                with (
                    self.installed_upgrade_host(directory, installed),
                    patch.object(self.upgrade, "save_backup") as backup,
                    patch.object(self.upgrade, "report_status") as report,
                ):
                    result = self.upgrade.run_upgrade("upgrade-apply", arguments, target.host.image, route)

                self.assertEqual(result, 0)
                self.assertEqual([receipt.args for receipt in report.call_args_list].count(("verified",)), 1)
                self.assertEqual(report.call_args.args, ("verified",))
                verified = report.call_args.kwargs
                self.assertEqual(verified["image"], target.host.image)
                self.assertIs(verified["mailboxOwnersActive"], True)
                self.assertTrue(session_state)
                warnings = " ".join(verified["warnings"]).lower()
                if active:
                    self.assertIn("stays active", warnings)
                    target.activate_mailbox_owners.assert_not_called()
                else:
                    self.assertIn("reconnect", warnings)
                    target.activate_mailbox_owners.assert_called_once_with()
                if legacy:
                    installed.mailbox_owners_active.assert_not_called()
                backup.assert_called_once()
                installed.stop_reviewed.assert_called_once_with(observed)
                self.assertEqual(
                    [(probe.args, probe.kwargs) for probe in route.call_args_list],
                    [((installed.host,), {"check_passkeys": False, "check_connections": False}),
                     ((target.host,), {"check_passkeys": False, "check_connections": True})],
                )
                self.assertEqual((directory / "compose.yaml").read_bytes(), target._compose_bytes)

    def test_host_rejects_unconfirmed_activation_changed_approval_and_invalid_decision(self):
        for case in ("unconfirmed first activation", "profile changed", "wrong approval", "missing decision",
                     "malformed decision"):
            with (
                self.subTest(case=case),
                tempfile.TemporaryDirectory(prefix="ponsonby-upgrade-consent-") as folder,
            ):
                directory = Path(folder).resolve()
                installed, target, observed = self.upgrade_projects(directory)
                installed.mailbox_owners_active.return_value = case != "unconfirmed first activation"
                plan = self.upgrade.review(installed, target, observed)
                arguments = {"--directory": str(directory), "--approve": plan["approval"]}

                if case != "unconfirmed first activation":
                    arguments["--confirm-server-wide-sign-in"] = "yes"
                if case == "profile changed":
                    installed.mailbox_owners_active.return_value = False
                if case == "wrong approval":
                    arguments["--approve"] = "7" * 64
                review = Mock(wraps=self.upgrade.review)
                if case == "missing decision":
                    plan.pop("requiresServerWideSignInConfirmation")
                    review.return_value = plan
                if case == "malformed decision":
                    plan["requiresServerWideSignInConfirmation"] = "false"
                    review.return_value = plan

                route = Mock(return_value=True)
                with (
                    self.installed_upgrade_host(directory, installed),
                    patch.object(self.upgrade, "perform") as perform,
                    patch.object(self.upgrade, "review", review),
                    self.assertRaises(self.setup_error),
                ):
                    self.upgrade.run_upgrade("upgrade-apply", arguments, target.host.image, route)
                review.assert_called_once()
                perform.assert_not_called()
                route.assert_not_called()
                target._prepare_image.assert_not_called()
                installed.stop_reviewed.assert_not_called()
                target.activate_mailbox_owners.assert_not_called()
                self.assertEqual((directory / "compose.yaml").read_bytes(), installed._compose_bytes)

    def perform_with_profile_checks(self, directory, *, reviewed_active, before_stop, after_backup, legacy=False):
        installed, target, observed = self.upgrade_projects(directory, legacy=legacy)
        events = []
        compose = directory / "compose.yaml"
        session_state = directory.parent / "session-state"
        session_state.write_bytes(b"fixture sessions before upgrade\n")
        backup = Mock(side_effect=lambda *_: events.append("backup"))
        installed.stop_reviewed.side_effect = lambda *_: events.append("stop")
        target._installed_compose.side_effect = lambda *_args, **_kwargs: events.append("target started")
        target.activate_mailbox_owners.side_effect = lambda: session_state.write_bytes(b"activated\n")
        if legacy:
            installed.mailbox_owners_active.side_effect = AssertionError("v0.2.1 has no status command")
        else:
            installed.mailbox_owners_active.return_value = reviewed_active

        def target_status():
            if "stop" in events:
                self.assertIn("backup", events)
                events.append("status after backup")
                state = after_backup
            else:
                events.append("status before stop")
                state = before_stop
            self.assertEqual(compose.read_bytes(), installed._compose_bytes)
            self.assertEqual(session_state.read_bytes(), b"fixture sessions before upgrade\n")
            if isinstance(state, Exception):
                raise state
            return state

        target.mailbox_owners_active.side_effect = target_status

        def route(host, *, check_passkeys=False, check_connections=True):
            if host is installed.host:
                return True
            self.assertIs(host, target.host)
            self.assertIn("target started", events)
            return False

        signal_handlers = {kind: signal.getsignal(kind) for kind in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)}
        directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with (
                patch.object(self.upgrade, "save_backup", backup),
                self.assertRaises(self.setup_error) as refusal,
            ):
                self.upgrade.perform(
                    directory_fd, installed, target, observed, Mock(), route, requires_activation=not reviewed_active,
                )
        finally:
            os.close(directory_fd)
            for kind, handler in signal_handlers.items():
                signal.signal(kind, handler)

        target.activate_mailbox_owners.assert_not_called()
        self.assertEqual(session_state.read_bytes(), b"fixture sessions before upgrade\n")
        if legacy:
            installed.mailbox_owners_active.assert_not_called()
        if "target started" in events:
            self.assertEqual(compose.read_bytes(), target._compose_bytes)
            self.assertEqual(refusal.exception.outcome.get("stage"), "discovery")
        else:
            self.assertEqual(compose.read_bytes(), installed._compose_bytes)
        return events

    def test_active_upgrade_checks_profile_without_writing_sessions(self):
        with tempfile.TemporaryDirectory(prefix="ponsonby-upgrade-active-") as folder:
            directory = Path(folder).resolve() / "installation"
            directory.mkdir(mode=0o700)
            events = self.perform_with_profile_checks(directory, reviewed_active=True, before_stop=True, after_backup=True)
        self.assertEqual(events, ["status before stop", "stop", "backup", "status after backup", "target started"])

    def test_target_profile_refusal_precedes_downtime(self):
        error = self.setup_error("Fixture target could not verify the installed profile")
        for reviewed_active, before_stop, legacy in ((True, False, False), (True, error, False), (False, error, True)):
            with (
                self.subTest(reviewed_active=reviewed_active, before_stop=before_stop, legacy=legacy),
                tempfile.TemporaryDirectory(prefix="ponsonby-upgrade-preflight-profile-") as folder,
            ):
                directory = Path(folder).resolve() / "installation"
                directory.mkdir(mode=0o700)
                events = self.perform_with_profile_checks(
                    directory, reviewed_active=reviewed_active, before_stop=before_stop, after_backup=None, legacy=legacy,
                )
                self.assertEqual(events, ["status before stop"])

    def test_stopped_target_profile_refusal_preserves_sessions_and_compose(self):
        error = self.setup_error("Fixture stopped ledger could not be verified")
        for after_backup, legacy in ((True, False), (error, False), (True, True), (error, True)):
            with (
                self.subTest(after_backup=after_backup, legacy=legacy),
                tempfile.TemporaryDirectory(prefix="ponsonby-upgrade-stopped-profile-") as folder,
            ):
                directory = Path(folder).resolve() / "installation"
                directory.mkdir(mode=0o700)
                events = self.perform_with_profile_checks(
                    directory, reviewed_active=False, before_stop=False, after_backup=after_backup, legacy=legacy,
                )
                self.assertEqual(events, ["status before stop", "stop", "backup", "status after backup"])

    def test_upgrade_failure_preserves_recovery_state(self):
        services = ("mcp", "sign-in", "event-delivery", "ponsonby", "mail-link")
        connection_services = {"mcp", "sign-in", "event-delivery"}
        resources = {"engine": "fixture-engine", "networks": {}, "volumes": {}}
        current_observed = {
            **resources,
            "containers": {role: f"{index:064x}" for index, role in enumerate(services, start=1)},
        }
        target_observed = {
            **resources,
            "containers": {role: f"{index:064x}" for index, role in enumerate(services, start=6)},
        }
        current_compose = b"name: wizard-stack\nservices: {mcp: {image: original}}\n"
        target_compose = b"name: wizard-stack\nservices: {mcp: {image: candidate}}\n"
        target_state = b"fixture state written by the active target\n"
        activated_state = b"fixture session state after mailbox-owner activation\n"
        backup_contents = b"fixture copy of the original state\n"
        sync = os.fsync
        for scenario, stage, recovery in (
            ("forced shutdown", "stop", "checkOriginal"),
            ("lost activation receipt after a write", "mailboxOwners", "stopped"),
            ("interrupted activation after a write", "mailboxOwners", "stopped"),
            ("Compose sync failure after activation", "compose", "stopped"),
            ("discovery failure with isolation", "discovery", "isolated"),
            ("discovery and isolation failure", "discovery", "isolateNow"),
        ):
            with (
                self.subTest(scenario=scenario),
                tempfile.TemporaryDirectory(prefix="ponsonby-upgrade-discovery-") as folder,
                tempfile.TemporaryDirectory(prefix="ponsonby-upgrade-volume-") as volume,
            ):
                parent = Path(folder).resolve()
                directory = parent / "installation"
                directory.mkdir(mode=0o700)
                compose = directory / "compose.yaml"
                compose.write_bytes(current_compose)
                compose.chmod(0o600)
                state_marker = Path(volume) / "target-state"
                host = {
                    "directory": directory, "project": "wizard-stack",
                    "mcp": "mcp.example.invalid", "issuer": "login.example.invalid",
                    "connections": False,
                    "sending": self.sending(),
                }
                current_host = SimpleNamespace(**host, image="fixture@sha256:" + "a" * 64)
                target_host = SimpleNamespace(**host, image="fixture@sha256:" + "b" * 64)
                events = []

                def start_target(*args, **kwargs):
                    self.assertEqual(args[0], "up")
                    self.assertIn("current discovery passed", events)
                    self.assertIn("synced target Compose directory", events)
                    self.assertEqual(compose.read_bytes(), target_compose)
                    self.assertEqual(state_marker.read_bytes(), activated_state)
                    state_marker.write_bytes(target_state)
                    events.append("target started")

                def route(host, *, check_passkeys=False, check_connections=True):
                    if host == current_host:
                        events.append("current discovery passed")
                        return True
                    self.assertEqual(host, target_host)
                    self.assertIn("target started", events)
                    events.append("target discovery failed")
                    return False

                def isolate(allowed):
                    self.assertEqual(allowed, connection_services)
                    self.assertEqual(compose.read_bytes(), target_compose)
                    self.assertEqual(state_marker.read_bytes(), target_state)
                    self.assertIn("target discovery failed", events)
                    events.append("target isolation attempted")
                    if recovery == "isolateNow":
                        raise self.setup_error("Fixture could not isolate the active target")

                def check_stopped(observed):
                    self.assertEqual(observed, current_observed)
                    current.stop_reviewed.assert_called_with(current_observed)
                    if stage == "stop":
                        raise self.setup_error("Fixture service exited with status 137")

                def write_backup(_stack, path):
                    if recovery == "stopped":
                        path = Path(path)
                        path.mkdir(mode=0o700, exist_ok=True)
                        (path / "state.tar").write_bytes(backup_contents)

                backup = Mock(side_effect=write_backup)

                def activate_mailbox_owners():
                    backup.assert_called_once()
                    current.owner_checks.assert_called()
                    target.owner_checks.assert_called()
                    self.assertEqual(compose.read_bytes(), current_compose)
                    state_marker.write_bytes(activated_state)
                    if scenario == "lost activation receipt after a write":
                        raise self.setup_error("Fixture activation receipt lost after writing sessions")
                    if scenario == "interrupted activation after a write":
                        interrupt = signal.getsignal(signal.SIGTERM)
                        self.assertTrue(callable(interrupt), "Upgrade did not install an interruption handler")
                        interrupt(signal.SIGTERM, None)
                    events.append("activation returned")

                def sync_compose(descriptor):
                    metadata = os.fstat(descriptor)
                    if stat.S_ISREG(metadata.st_mode):
                        self.assertIn("activation returned", events)
                        self.assertEqual(state_marker.read_bytes(), activated_state)
                        self.assertEqual(compose.read_bytes(), current_compose)
                        events.append("syncing staged Compose")
                        if stage == "compose":
                            raise OSError(errno.ENOSPC, "fixture Compose sync failure")
                    sync(descriptor)
                    if stat.S_ISDIR(metadata.st_mode) and compose.read_bytes() == target_compose:
                        events.append("synced target Compose directory")

                current = SimpleNamespace(
                    host=current_host, _compose_bytes=current_compose,
                    observe=Mock(return_value=current_observed),
                    owner_checks=Mock(return_value={"owner": "fixture"}), check_image=Mock(),
                    stop_reviewed=Mock(), check_stopped=Mock(side_effect=check_stopped),
                    restart_reviewed=Mock(), mailbox_owners_active=Mock(return_value=False),
                )
                target = SimpleNamespace(
                    host=target_host, _compose_bytes=target_compose,
                    observe=Mock(return_value=target_observed),
                    owner_checks=Mock(return_value={"owner": "fixture"}), check_image=Mock(),
                    _prepare_image=Mock(), _installed_compose=start_target,
                    _stop_connections=Mock(side_effect=isolate),
                    activate_mailbox_owners=Mock(side_effect=activate_mailbox_owners),
                    mailbox_owners_active=Mock(return_value=False),
                )
                handled_signals = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)
                handlers = {kind: signal.getsignal(kind) for kind in handled_signals}
                directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    with (
                        patch.object(self.upgrade, "save_backup", backup),
                        patch.object(os, "fsync", side_effect=sync_compose),
                        self.assertRaises(self.upgrade.UpgradeFailure) as failure,
                    ):
                        self.upgrade.perform(
                            directory_fd, current, target, current_observed, Mock(), route,
                            requires_activation=True,
                        )
                finally:
                    os.close(directory_fd)
                    for kind, handler in handlers.items():
                        signal.signal(kind, handler)

                outcome = failure.exception.outcome
                self.assertEqual(outcome["stage"], stage)
                self.assertEqual(outcome["recovery"], recovery)
                self.assertNotIn("preflight", outcome)
                current.restart_reviewed.assert_not_called()
                current.stop_reviewed.assert_called_once_with(current_observed)
                current.check_stopped.assert_any_call(current_observed)
                if stage == "stop":
                    backup.assert_not_called()
                    self.assertNotIn("target started", events)
                    self.assertEqual(compose.read_bytes(), current_compose)
                    self.assertFalse(state_marker.exists())
                    target.activate_mailbox_owners.assert_not_called()
                    backup_path = outcome.get("backup")
                elif recovery == "stopped":
                    target.activate_mailbox_owners.assert_called_once()
                    self.assertNotIn("target started", events)
                    target._stop_connections.assert_not_called()
                    self.assertEqual(compose.read_bytes(), current_compose)
                    self.assertEqual(state_marker.read_bytes(), activated_state)
                    self.assertEqual("syncing staged Compose" in events, stage == "compose")
                    backed_up_stack, backup_path = backup.call_args.args
                    self.assertIs(backed_up_stack, current)
                    self.assertEqual(outcome.get("backup"), str(backup_path))
                else:
                    target.activate_mailbox_owners.assert_called_once()
                    self.assertIn("target isolation attempted", events)
                    self.assertEqual(compose.read_bytes(), target_compose)
                    self.assertEqual(state_marker.read_bytes(), target_state)
                    backup.assert_called_once()
                    backed_up_stack, backup_path = backup.call_args.args
                    self.assertIs(backed_up_stack, current)
                siblings = set(parent.iterdir()) - {directory}
                if backup_path is not None:
                    backup_directory = Path(backup_path)
                    self.assertEqual(backup_directory.parent, parent)
                    self.assertNotEqual(backup_directory, directory)
                    if recovery == "stopped":
                        self.assertIn(backup_directory, siblings)
                    if backup_directory in siblings:
                        self.assertTrue(backup_directory.is_dir())
                        self.assertFalse(backup_directory.is_symlink())
                        self.assertEqual(stat.S_IMODE(backup_directory.stat().st_mode) & 0o077, 0)
                        contents = backup_directory / "state.tar"
                        expected = [contents] if recovery == "stopped" else []
                        self.assertEqual(list(backup_directory.iterdir()), expected)
                        if recovery == "stopped":
                            self.assertEqual(contents.read_bytes(), backup_contents)
                        siblings.remove(backup_directory)
                self.assertEqual(siblings, set())


class ComposeWriteTests(unittest.TestCase):
    """Exercise the host module's atomic Compose replacement directly."""

    def test_file_sync_failure_preserves_original_compose(self):
        checkout = Path(__file__).resolve().parents[1]
        module_paths = [str(checkout / "setup" / "bundle"), str(checkout / "deploy")]
        original = b"name: wizard-stack\nservices: {}\n"
        replacement = b"name: wizard-stack\nservices: {owner: {image: candidate}}\n"
        sync_file = os.fsync
        attempted_file_sync = False

        with tempfile.TemporaryDirectory(prefix="ponsonby-compose-") as folder:
            directory = Path(folder)
            compose = directory / "compose.yaml"
            compose.write_bytes(original)
            compose.chmod(0o600)
            original_stat = compose.stat()

            def fail_staged_file_sync(descriptor):
                nonlocal attempted_file_sync
                staged = os.fstat(descriptor)
                if not stat.S_ISREG(staged.st_mode):
                    return sync_file(descriptor)
                attempted_file_sync = True
                self.assertNotEqual(staged.st_ino, original_stat.st_ino)
                self.assertEqual(stat.S_IMODE(staged.st_mode) & 0o077, 0)
                self.assertEqual(staged.st_size, len(replacement))
                self.assertEqual(compose.stat().st_ino, original_stat.st_ino)
                self.assertEqual(compose.read_bytes(), original)
                raise OSError(errno.ENOSPC, "fixture file sync failure")

            directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with (
                    patch.object(sys, "path", module_paths + sys.path),
                    patch.object(os, "fsync", side_effect=fail_staged_file_sync),
                ):
                    upgrade = import_module("upgrade")
                    with self.assertRaises(OSError) as failure:
                        upgrade.write_compose(directory_fd, replacement)
            finally:
                os.close(directory_fd)

            self.assertTrue(attempted_file_sync)
            self.assertEqual(failure.exception.errno, errno.ENOSPC)
            self.assertEqual(list(directory.iterdir()), [compose])
            self.assertEqual(compose.read_bytes(), original)
            saved = compose.stat()
            self.assertEqual(saved.st_ino, original_stat.st_ino)
            self.assertEqual(saved.st_mode, original_stat.st_mode)
            self.assertEqual(saved.st_mtime_ns, original_stat.st_mtime_ns)


class ApprovalStorageContractTests(unittest.TestCase):
    store_label = "io.void-deck.ponsonby.approval-store"
    claim_label = "io.void-deck.ponsonby.approval-claim"
    store = "a" * 64
    claim = "b" * 32
    project_name = "storage-fixture"
    names = (
        "ponsonby-approval-state-storage-fixture",
        "ponsonby-approval-anchor-storage-fixture",
    )

    def setUp(self):
        checkout = Path(__file__).resolve().parents[1]
        paths = [str(checkout / "setup" / "bundle"), str(checkout / "deploy")]
        with patch.object(sys, "path", paths + sys.path):
            self.storage = import_module("approval_storage")
            self.stack = import_module("first_install.stack")
            self.restore = import_module("restore")
            self.journal = import_module("restore_journal")
        sending = self.stack.Sending(store_id=self.store, host="mail.example.test")
        self.host = SimpleNamespace(project=self.project_name, sending=sending)
        self.project = SimpleNamespace(host=self.host, _helper=Mock())
        self.volumes = {}
        self.containers = {}
        self.creates = []
        self.foreign_claim_on_create = False
        docker = patch.object(self.storage, "_docker", side_effect=self.docker)
        docker.start()
        self.addCleanup(docker.stop)

    def volume(self, name, **overrides):
        return {
            "Name": name, "Driver": "local", "Options": None, "Scope": "local",
            "CreatedAt": "2026-01-01T00:00:00Z",
            "Mountpoint": f"/var/lib/docker/volumes/{name}/_data",
            "Labels": {self.store_label: self.store, self.claim_label: self.claim},
            **overrides,
        }

    def docker(self, *args, error):
        def values(*flags):
            return [
                args[index + 1] if argument == flag else argument.split("=", 1)[1]
                for index, argument in enumerate(args) for flag in flags
                if argument == flag or argument.startswith(flag + "=")
            ]

        if args[:2] == ("volume", "create"):
            name = (values("--name") or [args[-1]])[0]
            self.assertIn(name, self.names)
            self.creates.append(name)
            labels = dict(value.split("=", 1) for value in values("--label"))
            if self.foreign_claim_on_create:
                labels[self.claim_label] = self.claim
            self.volumes.setdefault(name, self.volume(name, Labels=labels))
            return f"{name}\n".encode()
        if args[:2] == ("volume", "ls"):
            filters = [value.removeprefix("name=") for value in values("--filter", "-f")
                       if value.startswith("name=")]
            return "".join(f"{name}\n" for name in self.volumes
                           if all(re.search(pattern, name) for pattern in filters)).encode()
        if args[:2] == ("container", "ls") or args[0] == "ps":
            return "".join(f"{identity}\n" for identity in self.containers).encode()
        if args[:2] in {("volume", "inspect"), ("container", "inspect")} or args[0] == "inspect":
            inventory = self.volumes if args[0] == "volume" else self.containers
            records = [inventory[name] for name in args if name in inventory]
            if not records:
                raise self.stack.SetupError(error)
            return ("".join(json.dumps(record) + "\n" for record in records)
                    if values("--format", "-f") else json.dumps(records) + "\n").encode()
        self.fail(f"Unexpected Docker command: {args[:2]}")

    def test_provision_claims_both_volumes_before_issuing_a_helper(self):
        def check_claims(*args, **kwargs):
            self.assertCountEqual(self.creates, self.names)
            state, anchor = (self.volumes[name]["Labels"] for name in self.names)
            self.assertEqual(state[self.store_label], self.store)
            self.assertEqual(anchor[self.store_label], self.store)
            self.assertRegex(state[self.claim_label], r"\A[0-9a-fA-F]{32}\Z")
            self.assertEqual(state[self.claim_label], anchor[self.claim_label])
            return b""

        self.project._helper.side_effect = check_claims
        self.storage.provision(self.project)
        self.project._helper.assert_called()

    def test_provision_refuses_either_preexisting_name_before_creating(self):
        for name in self.names:
            with self.subTest(name=name):
                self.volumes = {name: self.volume(name)}
                before = deepcopy(self.volumes)
                with self.assertRaises(self.stack.SetupError):
                    self.storage.provision(self.project)
                self.assertEqual(self.creates, [])
                self.assertEqual(self.volumes, before)
                self.project._helper.assert_not_called()

    def test_provision_refuses_a_foreign_claim_after_create(self):
        self.foreign_claim_on_create = True
        with self.assertRaises(self.stack.SetupError):
            self.storage.provision(self.project)
        self.assertTrue(self.creates)
        self.assertEqual(self.volumes[self.creates[0]]["Labels"][self.claim_label], self.claim)
        self.project._helper.assert_not_called()

    def test_inspection_refuses_split_identity_and_unsafe_local_volume_metadata(self):
        anchor = self.names[1]
        self.volumes = {name: self.volume(name) for name in self.names}
        self.storage.inspect_stores(self.host)
        for overrides in (
            {"Driver": "external"}, {"Options": {"type": "none", "o": "bind"}},
            {"Labels": {self.store_label: self.store}},
            {"Labels": {self.store_label: self.store, self.claim_label: "c" * 32}},
            {"Labels": {self.store_label: "d" * 64, self.claim_label: self.claim}},
        ):
            with self.subTest(overrides=overrides):
                self.volumes[anchor] = self.volume(anchor, **overrides)
                before = deepcopy(self.volumes)
                with self.assertRaises(self.stack.SetupError):
                    self.storage.inspect_stores(self.host)
                self.assertEqual(self.volumes, before)
                self.assertEqual(self.creates, [])

    def test_inspection_refuses_a_competing_active_volume_user(self):
        self.volumes = {name: self.volume(name) for name in self.names}
        self.containers["e" * 64] = {
            "Id": "e" * 64, "Name": "/other-reader", "State": {"Running": True, "Status": "running"},
            "Config": {"Labels": {"com.docker.compose.project": "other-project"}},
            "Mounts": [{"Type": "volume", "Name": self.names[0], "RW": True}],
        }
        with self.assertRaises(self.stack.SetupError):
            self.storage.inspect_stores(self.host)

    @staticmethod
    def open_journal_file(directory_fd, name, owner=0, create=False):
        flags = (os.O_WRONLY | os.O_CREAT | os.O_EXCL) if create else os.O_RDONLY
        descriptor = os.open(name, flags, 0o600, dir_fd=directory_fd)
        return os.fdopen(descriptor, "wb" if create else "rb")

    def read_restore_journal(self, directory, **receipt_fields):
        receipt = {field: character * 64 for field, character in zip(
            ("approval", "scope", "archive", "before", "after"), "12345", strict=True,
        )}
        receipt.update(baseline={}, **receipt_fields)
        marker = directory / ".ponsonby-restoring"
        marker.write_text(json.dumps(receipt) + "\n", encoding="ascii")
        marker.chmod(0o600)

        directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with patch.object(self.journal, "_private_file", side_effect=self.open_journal_file):
                return self.journal.read_journal(directory_fd)
        finally:
            os.close(directory_fd)

    def test_restore_journal_keeps_legacy_receipts_and_validates_the_saved_store_id(self):
        with tempfile.TemporaryDirectory(prefix="ponsonby-restore-journal-") as folder:
            directory = Path(folder)
            legacy = self.read_restore_journal(directory)
            self.assertEqual(legacy.receipt["approval"], "1" * 64)
            self.assertNotIn("approvalStore", legacy.receipt)
            pending = self.read_restore_journal(directory, approvalStore=self.store)
            self.assertEqual(pending.receipt["approvalStore"], self.store)
            for malformed in (None, 1, "", "a" * 63, "a" * 65, "g" * 64):
                with (
                    self.subTest(malformed=malformed),
                    self.assertRaises(self.stack.SetupError),
                ):
                    self.read_restore_journal(directory, approvalStore=malformed)

    def test_interrupted_restore_binds_the_saved_pair_after_compose_replacement(self):
        from dataclasses import replace

        self.volumes = {name: self.volume(name) for name in self.names}
        with tempfile.TemporaryDirectory(prefix="ponsonby-restore-storage-") as folder:
            directory = Path(folder).resolve()
            pending = self.read_restore_journal(directory, approvalStore=self.store)
            host = self.stack.Host(
                directory=directory, project=self.project_name,
                image="ghcr.io/example/server@sha256:" + "f" * 64,
                mcp="mcp.example.test", issuer="login.example.test", mailcow="mail.example.test",
                proxy_network="ingress-client", mail_network="mail-client",
                imaps="dovecot-mailcow", https="nginx-mailcow", resolver="", entrypoint="websecure",
                sending=self.host.sending,
            )
            previous_recipe = replace(host, sending=self.stack.Sending())
            ordinary_volumes = {"fixture-data": "2026-01-02T00:00:00Z"}
            project = SimpleNamespace(
                host=host, _containers=lambda: {}, _state_volumes=(),
                storage=lambda: ordinary_volumes.copy(), _image_id="sha256:" + "f" * 64,
            )

            def docker(*args, error):
                if args == ("info", "--format", "{{json .}}"):
                    return json.dumps({"DockerRootDir": str(directory), "SecurityOptions": []}).encode()
                return self.docker(*args, error=error)

            with (
                patch.object(self.restore, "docker_engine_id", return_value="fixture-engine"),
                patch.object(self.restore, "_docker", side_effect=docker),
            ):
                receipt_id = self.restore._restore_store_id(host, None)
                original = self.restore._inspect_stopped_storage(project, receipt_id)
                self.assertEqual(original.volume_creation_times, ordinary_volumes)
                self.assertEqual(original.approval_stores, {
                    name: (self.claim, "2026-01-01T00:00:00Z") for name in self.names
                })
                scope = self.restore._storage_scope(original, receipt_id)

                project.host = previous_recipe
                saved_id = self.restore._restore_store_id(previous_recipe, pending)
                self.assertEqual(saved_id, self.store)
                resumed = self.restore._inspect_stopped_storage(project, saved_id)
                self.assertEqual(self.restore._storage_scope(resumed, saved_id), scope)

                self.volumes[self.names[1]]["CreatedAt"] = "2026-01-03T00:00:00Z"
                replacement = self.restore._inspect_stopped_storage(project, saved_id)
                self.assertNotEqual(self.restore._storage_scope(replacement, saved_id), scope)
                self.assertEqual(replacement.volume_creation_times, ordinary_volumes)

                del self.volumes[self.names[1]]
                with self.assertRaises(self.stack.SetupError):
                    self.restore._inspect_stopped_storage(project, saved_id)
                self.assertEqual(set(self.volumes), {self.names[0]})
                self.assertEqual(self.creates, [])


    def test_restore_apply_persists_the_pair_and_resumes_after_replacing_compose(self):
        from contextlib import ExitStack

        for kind in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
            self.addCleanup(signal.signal, kind, signal.getsignal(kind))
        self.volumes = {name: self.volume(name) for name in self.names}
        original_volumes = deepcopy(self.volumes)
        with tempfile.TemporaryDirectory(prefix="ponsonby-restore-resume-") as folder:
            parent = Path(folder).resolve()
            directory = parent / "installation"
            recovery = parent / "recovery"
            directory.mkdir(mode=0o700)
            recovery.mkdir(mode=0o700)
            compose = directory / "compose.yaml"
            marker = directory / ".ponsonby-restoring"
            backup = recovery / "backup.age"
            identity = recovery / "identity.txt"
            backup.write_bytes(b"fixture encrypted backup")
            identity.write_bytes(b"fixture recovery identity")
            current_compose = b"name: storage-fixture\nservices: {mcp: {image: current}}\n"
            earlier_compose = b"name: storage-fixture\nservices: {mcp: {image: earlier}}\n"
            compose.write_bytes(current_compose)
            compose.chmod(0o600)
            resource = "https://mcp.example.test/mcp"
            issuer = "https://login.example.test"

            def project(content, character, sending, connections):
                image_id = "sha256:" + character * 64
                return SimpleNamespace(
                    host=SimpleNamespace(
                        directory=directory, project=self.project_name, image="fixture@" + image_id,
                        sending=sending, chat_passkeys=False, connections=connections,
                    ),
                    _image_id=image_id, _compose_bytes=content, check_image=Mock(),
                    check_chat_passkey_route=Mock(), recovery_warnings=lambda warnings: warnings,
                    _helper=Mock(),
                )

            current = project(current_compose, "f", self.host.sending, True)
            earlier = project(earlier_compose, "e", self.stack.Sending(), False)
            projects = {current_compose: current, earlier_compose: earlier}
            for installed in projects.values():
                installed.candidate = Mock(return_value=earlier)

            @contextmanager
            def installation(path, owner):
                self.assertEqual(Path(path), directory)
                descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    yield directory, descriptor
                finally:
                    os.close(descriptor)

            def read_compose(directory, fd, owner, preparation=None):
                status = compose.stat()
                return {"compose.yaml": compose.read_bytes()}, ((status.st_dev, status.st_ino), status.st_gid)

            checks = []

            def stopped_storage(installed, approval_store_id):
                checks.append((installed.host.sending.store_id, approval_store_id))
                stores = {
                    name: (volume["Labels"][self.claim_label], volume["CreatedAt"])
                    for name, volume in self.volumes.items()
                    if volume["Labels"][self.store_label] == approval_store_id
                }
                return self.restore.StoppedStorage("fixture-engine", {}, stores, installed._image_id, {})

            @contextmanager
            def ciphertext(path, owner):
                with backup.open("rb") as source:
                    yield source, "d" * 64

            def archive_entries(source, key, entries, enrollment, check_project):
                check_project({"compose.yaml": earlier_compose})
                return {}

            def replace_then_interrupt(fd, content, owner, group):
                staged = directory / "compose.staged"
                staged.write_bytes(content)
                staged.chmod(0o600)
                os.replace(staged, compose)
                raise OSError(errno.EIO, "fixture interruption after replacing Compose")

            reports = Mock()
            switch = Mock(side_effect=replace_then_interrupt)
            fixtures = {
                "_operator": os.getuid, "_installation": installation, "_read_compose": read_compose,
                "installed_project": lambda directory, files: projects[files["compose.yaml"]],
                "_recovery_program": lambda name: directory / name,
                "_read_identity": Mock(return_value=SimpleNamespace(recipient="fixture-recipient")),
                "prerequisites": Mock(), "_inspect_stopped_storage": stopped_storage,
                "_inventory": Mock(return_value={}), "_enrollment": Mock(return_value=(object(), (resource, issuer))),
                "_ciphertext": ciphertext, "_archive_entries": archive_entries, "_restore_files": Mock(),
                "_restore_compose": switch, "report_status": reports,
            }
            options = {
                "--directory": str(directory), "--backup-file": str(backup), "--recovery-identity": str(identity),
            }
            with ExitStack() as patches:
                for name, fixture in fixtures.items():
                    patches.enter_context(patch.object(self.restore, name, fixture))
                patches.enter_context(patch.object(self.journal, "_private_file", self.open_journal_file))
                self.restore.run_restore("restore-plan", options)
                self.assertEqual(reports.call_args.args, ("ready",))
                approved = reports.call_args.kwargs
                warnings = " ".join(approved["warnings"]).lower()
                self.assertRegex(warnings, r"(?:turns? off|disables?).*approved sending")
                self.assertRegex(warnings, r"(?:keep|preserve|retain).*both.*approval.*(?:volumes|stores)")
                apply = {**options, "--approve": approved["approval"]}
                self.assertFalse(marker.exists())

                with self.assertRaises(self.stack.SetupError):
                    self.restore.run_restore("restore-apply", apply)
                switch.assert_called_once()
                self.assertEqual(compose.read_bytes(), earlier_compose)
                self.assertTrue(marker.is_file())
                with installation(str(directory), os.getuid()) as (_, descriptor):
                    pending = self.journal.read_journal(descriptor)
                self.assertEqual(pending.receipt["approvalStore"], self.store)
                self.assertEqual(pending.receipt["approval"], approved["approval"])
                self.assertEqual(self.volumes, original_volumes)

                for volume in self.volumes.values():
                    volume["Labels"][self.claim_label] = "c" * 32
                changed_volumes = deepcopy(self.volumes)
                with self.assertRaises(self.stack.SetupError):
                    self.restore.run_restore("restore-apply", apply)
                self.assertTrue(marker.is_file())
                self.assertEqual(compose.read_bytes(), earlier_compose)
                self.assertEqual(self.volumes, changed_volumes)
                switch.assert_called_once()

                self.volumes = deepcopy(original_volumes)
                reports.reset_mock()
                self.restore.run_restore("restore-apply", apply)
                self.assertEqual(reports.call_args.args, ("restored",))
                self.assertIn(("", self.store), checks)
                self.assertFalse(marker.exists())
                self.assertEqual(compose.read_bytes(), earlier_compose)
                self.assertEqual(self.volumes, original_volumes)
                current._helper.assert_not_called()
                earlier._helper.assert_not_called()
                self.assertEqual(self.creates, [])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    binary = parser.parse_args().binary.resolve(strict=True)
    BINARY = str(binary)
    unittest.main(argv=[sys.argv[0]], verbosity=2)
