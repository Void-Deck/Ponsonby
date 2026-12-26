"""Black-box tests for ponsonby-setup using disposable Docker observations."""

import argparse
from contextlib import contextmanager
import fcntl
from html.parser import HTMLParser
import http.client
from http.cookies import SimpleCookie
import json
import os
from pathlib import Path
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
import unittest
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
elif args[:2] in (["container", "ls"], ["volume", "ls"]) or args[:1] == ["ps"]:
    project_filter = "label=com.docker.compose.project=setup-fixture"
    if project_filter in args or f"--filter={project_filter}" in args:
        kind = "volume" if args[0] == "volume" else "container"
        if state["occupied"] == kind:
            print("setup-fixture-old")
    elif any(arg.startswith(("network=", "--filter=network=")) for arg in args):
        for arg in args:
            network = arg.removeprefix("--filter=").removeprefix("network=")
            if network in state["networks"]:
                print(*state["networks"][network]["Containers"], sep="\n", end="")
    elif args[0] != "volume":
        for container in state["containers"]:
            print(json.dumps(container))
else:
    (root / "unsupported.docker").write_text(json.dumps(args))
    sys.exit("Docker call outside fixture contract")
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
        "occupied": "",
        "networks": networks,
        "containers": containers,
    }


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


def has_setup_question(content):
    rendered = re.sub(rb"\x1b\[[0-?]*[ -/]*[@-~]", b"", content)
    recent_lines = rendered.split(b"\n")[-6:]
    prompt = recent_lines[-1].strip()
    if not re.search(rb"(?:[?:>]|\[[^\[\]]+\])$", prompt):
        return False

    # Plain prompts may put the field label and example above the input marker.
    label = b" ".join(recent_lines)
    return re.search(
        rb"\b(?:hostname|host name|domain|dns|mcp|issuer|mailcow|docker host|"
        rb"installation|directory|project|network|local|remote)\b"
        rb"|\b(?:[a-z0-9][a-z0-9-]*\.)+[a-z][a-z0-9-]*\b",
        label,
        flags=re.IGNORECASE,
    ) is not None


def wait_for_setup_question(terminal):
    deadline = time.monotonic() + 10
    content = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(terminal, selectors.EVENT_READ)
        while len(content) < 8192:
            remaining = max(0, deadline - time.monotonic())
            if not selector.select(remaining):
                break
            fragment = os.read(terminal, 1024)
            if not fragment:
                break
            content.extend(fragment)
            if has_setup_question(content):
                return
    raise AssertionError("The narrow terminal did not show a setup field and input prompt")


class SetupCLI(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory(prefix="ponsonby-setup-")
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name).resolve()
        tools = self.root / "bin"
        tools.mkdir()
        for name, executable in (
            ("python3", sys.executable), ("openssl", shutil.which("openssl")),
        ):
            if executable is None:
                self.fail(f"Install the CLI prerequisite {name} before running this suite")
            (tools / name).symlink_to(executable)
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

    def save_docker_observations(self):
        (self.root / "docker.json").write_text(json.dumps(self.observations), encoding="utf-8")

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
                    ["container", "ls"], ["volume", "ls"],
                ),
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

    def test_help_and_noninteractive_default(self):
        help_result = self.command("--help")
        self.assertEqual(help_result.returncode, 0)
        for command in (b"inspect", b"plan", b"apply"):
            self.assertIn(command, help_result.stdout + help_result.stderr)
        default_result = self.command()
        self.assertNotEqual(default_result.returncode, 0)
        self.assertTrue((default_result.stdout + default_result.stderr).strip())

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

    def test_plan_rejects_invalid_config_without_echoing_it(self):
        cases = {
            "unknown field": {"unknown": "PRIVATE-FIXTURE-VALUE"},
            "wrong type": {"relayChecked": "PRIVATE-FIXTURE-VALUE"},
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
                    config = dict(self.config, **{field: hostname})
                    refused = self.command("plan", "--config", "-", input=json.dumps(config))
                    self.machine_response(refused, error=True)
                    self.assertNotIn(hostname.encode(), refused.stdout + refused.stderr)
        self.assertFalse(self.installation.exists())

    def test_plan_rejects_existing_installation_or_compose_project(self):
        for kind in ("container", "volume"):
            with self.subTest(kind=kind):
                self.observations["occupied"] = kind
                self.save_docker_observations()
                self.machine_response(
                    self.command("plan", "--config", "-", input=json.dumps(self.config)), error=True,
                )
        self.observations["occupied"] = ""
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
            with self.subTest(signum=signum), self.start_apply(self.plan()["approval"]) as process:
                waiting_line, buffered = first_line(process.stdout, 15)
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

    def test_plain_prompts_and_cancels_in_a_narrow_terminal(self):
        terminal, child_terminal = os.openpty()
        try:
            size = struct.pack("HHHH", 24, 32, 0, 0)
            fcntl.ioctl(child_terminal, termios.TIOCSWINSZ, size)
            with subprocess.Popen(
                [BINARY, "--plain"], env=self.env | {"TERM": "xterm"}, cwd=self.root,
                stdin=child_terminal, stdout=child_terminal, stderr=child_terminal,
                start_new_session=True, preexec_fn=claim_controlling_terminal,
            ) as process:
                try:
                    wait_for_setup_question(terminal)
                    self.assertIsNone(process.poll(), "The wizard exited before taking an answer")
                    with self.assertRaises(ConnectionRefusedError):
                        socket.create_connection(("127.0.0.1", 8766), timeout=2)
                    process.send_signal(signal.SIGINT)
                    process.wait(timeout=5)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=5)
        finally:
            os.close(child_terminal)
            os.close(terminal)
        self.assertFalse(self.installation.exists())
        self.assertEqual(list(self.private.iterdir()), [])
        self.assert_docker_calls_read_only()

    def docker_log(self):
        return (self.root / "docker.calls").read_bytes()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    binary = parser.parse_args().binary.resolve(strict=True)
    BINARY = str(binary)
    unittest.main(argv=[sys.argv[0]], verbosity=2)
