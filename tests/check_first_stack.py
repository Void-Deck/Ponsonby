"""Exercise the fresh-only installer contract with an optional local Linux AMD64 image."""

from argparse import ArgumentParser
from base64 import b64encode
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
from dataclasses import FrozenInstanceError, replace
from http.client import HTTPConnection
from importlib import import_module
import io
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile
from threading import Thread
from time import monotonic, sleep
import unittest
from unittest.mock import patch
from urllib.parse import urlencode
from uuid import uuid4

SOURCE = Path(__file__).resolve().parent
sys.path.insert(0, str(SOURCE))
sys.path.insert(0, str(SOURCE.parent / "deploy"))
sys.path.insert(0, str(SOURCE / "installed_upgrade"))

from check_enrollment import NO_INSTALLED_GRANTS, tls_context
from check_setup_browser import Page, REGISTRATION_FIELDS
from first_install import stack as first_install_stack
from first_install.enrollment import CheckFailed, CheckStage, MailcowRegistration, Registration
from first_install.stack import Host, SetupError, Stack
from first_install.wizard import open_wizard
from mailbox_consent import ConsentReader
from mailbox_peers import ALICE, BOB, MailboxPeers
from protocol import TOOLS, UPSTREAM_ID, UPSTREAM_SECRET


PREVIOUS_RELEASE_IMAGE = (
    "ghcr.io/void-deck/ponsonby-server@"
    "sha256:86c0bdd2af11a3755fb1672fb881948e34bb328a21124f23250e92e41b1cd949"
)
LOCAL_IMAGE = "sha256:" + "a" * 64
PUBLISHED_IMAGE = "ghcr.io/void-deck/ponsonby-server@sha256:" + "b" * 64
DOCKER_IMAGE = None
PREVIOUS_RELEASES = ()
PROJECT_LABEL = "com.docker.compose.project"
SERVICE_LABEL = "com.docker.compose.service"
INSTALL_RUN_LABEL = "io.void-deck.ponsonby.first-install"
TEST_LABEL = "org.void-deck.ponsonby.first-install-test"
VOLUMES = {
    "config": "62070:62070:700",
    "reader": "62070:62070:700",
    "key": "62070:62070:700",
    "grants": "62070:62070:700",
    "anchor": "62070:62070:700",
    "sessions": "62070:62070:700",
    "mcp-socket": "62070:62071:2750",
    "sign-in-socket": "62070:62072:2750",
    "mail-link-sockets": "62073:62070:2750",
}
TASK_VOLUMES = {"task-state": "62070:62070:700", "task-anchor": "62070:62070:700"}
MAILBOX_OWNER_VOLUMES = ("config", "key", "reader", "grants", "anchor", "sessions")
DATA_PATH = "/var/lib/ponsonby"
INSTALLATION_KEY_PATH = "/run/secrets/ponsonby-installation-key"
EVENT_VOLUME = "event-socket"
EVENT_PATH = "/run/ponsonby-events"
EVENT_CONTROL = "/run/ponsonby-control"
DIRECT_EVENTS = SOURCE.parent / "rust" / "packaging" / "compose.direct-events.yaml"


def host_choices(directory, project, image):
    return Host(
        directory=directory,
        project=project,
        mcp="mcp.example.test",
        issuer="sign-in.example.test",
        mailcow="mailcow.example.test",
        proxy_network=f"{project}-proxy",
        mail_network=f"{project}-mail",
        imaps=f"{project}-imaps",
        https=f"{project}-https",
        resolver="",
        entrypoint="websecure",
        image=image,
    )


class HostTests(unittest.TestCase):
    def setUp(self):
        self.host = host_choices(Path("/fresh-install"), "first-install", LOCAL_IMAGE)

    def test_accepts_distinct_names_and_no_resolver(self):
        self.host.validate()
        with self.assertRaises(FrozenInstanceError):
            self.host.mcp = "different.example.test"

    def test_accepts_explicit_local_id_and_published_digest(self):
        for image in (LOCAL_IMAGE, PUBLISHED_IMAGE):
            with self.subTest(image=image):
                host = replace(self.host, image=image)
                host.validate()
                self.assertEqual(host.image, image)

    def test_requires_an_explicit_supported_image(self):
        arguments = vars(self.host).copy()
        arguments.pop("image")
        with self.assertRaises(TypeError):
            Host(**arguments)
        for image in (
            "",
            PREVIOUS_RELEASE_IMAGE,
            "ghcr.io/void-deck/ponsonby-server:latest",
            "ghcr.io/void-deck/ponsonby-other@sha256:" + "a" * 64,
            "example.test/void-deck/ponsonby-server@sha256:" + "a" * 64,
            "a" * 64,
            "sha256:123456789abc",
            "sha256:" + "A" * 64,
            "sha256:" + "a" * 65,
            "sha256:" + "a" * 63 + "g",
            LOCAL_IMAGE + "\n",
        ):
            with self.subTest(image=image), self.assertRaises(SetupError):
                replace(self.host, image=image).validate()

    def test_rejects_invalid_values_and_collisions(self):
        for changes in (
            {"project": "../escaped"},
            {"mcp": "https://mcp.example.test"},
            {"issuer": "Sign-in.example.test"},
            {"mailcow": "mailcow..example.test"},
            {"issuer": self.host.mcp},
            {"mailcow": self.host.mcp},
            {"mailcow": self.host.issuer},
            {"proxy_network": "proxy\nforged"},
            {"mail_network": self.host.proxy_network},
            {"imaps": "imaps\x00hidden"},
            {"https": "mail\rhidden"},
            {"entrypoint": "websecure\nforged"},
            {"resolver": "resolver\tforged"},
        ):
            with self.subTest(changes=changes), self.assertRaises(SetupError):
                replace(self.host, **changes).validate()

    def test_event_network_is_optional_and_distinct(self):
        self.assertEqual(self.host.event_network, "")
        replace(self.host, event_network="first-install-events").validate()
        for network in (self.host.proxy_network, self.host.mail_network,
                        "host", "none", "bridge", "events\nforged"):
            with self.subTest(network=network), self.assertRaises(SetupError):
                replace(self.host, event_network=network).validate()

    def test_install_cli_exposes_event_network_option(self):
        help_result = subprocess.run(
            (sys.executable, "-I", "-B", str(SOURCE.parent / "Scripts" / "install"), "--help"),
            capture_output=True, timeout=15, check=True,
        )
        self.assertIn(b"--event-network", help_result.stdout)

    def test_installation_key_file_is_optional_and_requires_an_absolute_path(self):
        self.assertIsNone(self.host.installation_key_file)
        with self.assertRaises(SetupError):
            replace(self.host, installation_key_file=Path("private/installation.key")).validate()

        help_result = subprocess.run(
            (sys.executable, "-I", "-B", str(SOURCE.parent / "Scripts" / "install"), "--help"),
            capture_output=True, timeout=15, check=True,
        )
        self.assertTrue(b"--installation-key-file" in help_result.stdout,
                        "source installer does not advertise the external key option")


def docker(*arguments, directory=None, environment=None, timeout=180):
    command = ("docker", *arguments)
    result = subprocess.run(command, cwd=directory, env=environment, capture_output=True,
                            timeout=timeout, check=False)
    if result.returncode:
        raise RuntimeError(f"{command[:3]} failed with exit {result.returncode}")
    return result.stdout


def object_inspect(kind, identifier):
    return json.loads(docker(kind, "inspect", identifier))[0]


def release_checkout_matches(source, revision):
    completed = subprocess.run(("git", "-C", source, "rev-parse", "--show-toplevel", "HEAD"),
                               capture_output=True, timeout=15, check=False)
    rows = os.fsdecode(completed.stdout).splitlines()
    if completed.returncode != 0 or len(rows) != 2:
        return False
    root, head = rows
    return Path(root).resolve() == source.resolve() and head == revision


@contextmanager
def record_docker_runs(*modules):
    runs = []

    def record(run):
        def invoke(*arguments, **options):
            if arguments[:1] == ("run",):
                runs.append(arguments)
            return run(*arguments, **options)
        return invoke

    with ExitStack() as patches:
        for module in modules:
            patches.enter_context(patch.object(module, "_docker", side_effect=record(module._docker)))
        yield runs


def compose_startup_failure(stderr):
    diagnostic = stderr[-8192:].lower()
    categories = (
        ("mount rejected", (b"invalid mount config", b"error mounting", b"mount source path")),
        ("access denied", (b"permission denied", b"operation not permitted")),
        ("dependency failed", (b"dependency failed", b"depends on undefined service")),
        ("health check failed", (b"is unhealthy", b"health check failed")),
        ("container exited", (b"container exited", b"exited (")),
        ("wait deadline reached", (b"context deadline exceeded", b"timed out", b"timeout")),
        ("compose configuration rejected", (b"validating ", b"invalid compose")),
    )
    for category, markers in categories:
        if any(marker in diagnostic for marker in markers):
            return category
    return "compose failure cause unavailable"


PRIVATE_CONTAINER = r"""
set -eu
test "$(id -u)" -ne 0
awk '$5 == "/" && $6 ~ /(^|,)ro(,|$)/ {found=1} END {exit !found}' /proc/self/mountinfo
awk '$5 == "/run/ponsonby-mail-link" && $6 ~ /(^|,)ro(,|$)/ {found=1} END {exit !found}' /proc/self/mountinfo
has_tmpfs() {
    awk -v path="$1" '$5 == path && $0 ~ / - tmpfs / {found=1} END {exit !found}' /proc/self/mountinfo
}
has_tmpfs /work
"""

EMPTY_DURABLE_STORAGE = r"""
data_mounts=$(awk '$5 ~ /^\/var\/lib\/ponsonby\/[^/]+$/ {print $5}' /proc/self/mountinfo)
test "$(printf '%s\n' "$data_mounts" | wc -l)" -eq 6
for directory in $data_mounts; do
    mount_contents=$(ls -A "$directory")
    test -z "$mount_contents"
done
"""


def post_wizard(address, path, form, *, cookie=None):
    hostname, port = address
    connection = HTTPConnection(hostname, port, timeout=180)
    headers = {"Origin": f"http://{hostname}:{port}", "Content-Type": "application/x-www-form-urlencoded"}
    if cookie is not None:
        headers["Cookie"] = cookie
    try:
        connection.request("POST", path, body=urlencode(form).encode("ascii"), headers=headers)
        response = connection.getresponse()
        return response.status, response.headers, response.read().decode("utf-8")
    finally:
        connection.close()


class DockerStackTests(unittest.TestCase):
    def setUp(self):
        if DOCKER_IMAGE is None:
            self.skipTest("pass --docker --image with a candidate local Linux AMD64 image")
        daemon_platform = docker("info", "--format", "{{.OSType}}/{{.Architecture}}").decode().strip()
        self.assertIn(daemon_platform, {"linux/x86_64", "linux/amd64"})
        candidate = object_inspect("image", DOCKER_IMAGE)
        self.assertEqual(candidate["Id"], DOCKER_IMAGE)
        self.assertEqual((candidate["Os"], candidate["Architecture"]), ("linux", "amd64"))
        directory = self.enterContext(tempfile.TemporaryDirectory(prefix="ponsonby-first-install-"))
        project = f"ponsonby-fi-{uuid4().hex}"
        self.host = host_choices(Path(directory) / "install", project, DOCKER_IMAGE)
        self.volume_names = {
            suffix: f"{project}_{suffix}" for suffix in (*VOLUMES, *TASK_VOLUMES, EVENT_VOLUME)
        }

        self.assertEqual(self.project_containers(), [])
        self.assertFalse(set(self.volume_names.values()) & self.docker_volume_names())
        self.network_cleanup = self.enterContext(ExitStack())
        for name in (self.host.proxy_network, self.host.mail_network):
            self.create_network(name, "--internal")
        # Initial absence and a random project name bind cleanup to this test's exact resources.
        self.addCleanup(self.remove_volumes)
        self.addCleanup(self.remove_project_containers)

    def create_network(self, name, *options):
        network = docker("network", "create", *options, "--label", f"{TEST_LABEL}={self.host.project}", name)
        self.network_cleanup.callback(docker, "network", "rm", network.decode().strip())

    def create_event_network(self, name):
        self.create_network(name, "--driver", "bridge",
                            "--opt", "com.docker.network.bridge.enable_ip_masquerade=false")

    def project_containers(self):
        return docker(
            "container", "ls", "--all", "--quiet", "--no-trunc",
            "--filter", f"label={PROJECT_LABEL}={self.host.project}",
        ).decode().splitlines()

    def remove_project_containers(self):
        for identifier in self.project_containers():
            labels = object_inspect("container", identifier)["Config"]["Labels"]
            self.assertEqual(labels[PROJECT_LABEL], self.host.project)
            docker("container", "rm", "--force", identifier)

    @staticmethod
    def docker_volume_names():
        return set(docker("volume", "ls", "--quiet").decode().splitlines())

    def remove_volumes(self):
        for name in sorted(self.docker_volume_names() & set(self.volume_names.values())):
            docker("volume", "rm", name)

    def compose(self, *arguments):
        return docker("compose", "--file", "compose.yaml", *arguments, directory=self.host.directory)

    def assert_rejects_existing_state(self):
        self.host.directory.mkdir()
        sentinel = self.host.directory / "keep"
        sentinel.write_bytes(b"keep existing installation")
        with self.assertRaises(SetupError):
            Stack(self.host).prepare()
        self.assertEqual(list(self.host.directory.iterdir()), [sentinel])
        self.assertEqual(sentinel.read_bytes(), b"keep existing installation")
        sentinel.unlink()
        self.host.directory.rmdir()

        existing = docker(
            "container", "create", "--network", "none", "--label", f"{PROJECT_LABEL}={self.host.project}",
            "--entrypoint", "/bin/sh", self.host.image, "-c", "exit 0",
        ).decode().strip()
        with self.assertRaises(SetupError):
            Stack(self.host).prepare()
        self.assertFalse(self.host.directory.exists())
        self.assertEqual(self.project_containers(), [existing])
        self.assertEqual(object_inspect("container", existing)["State"]["Status"], "created")
        docker("container", "rm", existing)

        name = self.volume_names["config"]
        label = f"{TEST_LABEL}={self.host.project}"
        docker("volume", "create", "--label", label, name)
        with self.assertRaises(SetupError):
            Stack(self.host).prepare()
        self.assertFalse(self.host.directory.exists())
        self.assertEqual(self.project_containers(), [])
        self.assertEqual(object_inspect("volume", name)["Labels"][TEST_LABEL], self.host.project)
        docker("volume", "rm", name)

    def assert_compose_topology(self):
        compose = json.loads(self.compose("--profile", "*", "config", "--format", "json"))
        self.assertEqual(compose["name"], self.host.project)
        services = compose["services"]
        for name, service in services.items():
            with self.subTest(service=name):
                self.assertEqual(service["image"], self.host.image)
                self.assertFalse(service.get("ports"))
                self.assertFalse(any(mount["type"] == "bind" for mount in service.get("volumes", [])))
        self.assertEqual(services["ponsonby"]["network_mode"], "none")
        expected_origin = (
            "https://mcp-endpoint-098dba724f752c0f4518dcba8e40f244.web-sandbox.oaiusercontent.com"
        )
        origin_by_service = {
            name: service["environment"]["PONSONBY_CHAT_PASSKEY_ORIGIN"]
            for name, service in services.items()
            if "PONSONBY_CHAT_PASSKEY_ORIGIN" in service.get("environment", {})
        }
        self.assertEqual(origin_by_service, {"ponsonby": expected_origin} if self.host.chat_passkeys else {})
        webauthn_path = "/.well-known/webauthn"
        webauthn_services = [
            name for name, service in services.items()
            for key, rule in service.get("labels", {}).items()
            if key.startswith("traefik.http.routers.") and key.endswith(".rule") and webauthn_path in rule
        ]
        self.assertEqual(webauthn_services, ["sign-in"] if self.host.chat_passkeys else [])
        connections_router = f"traefik.http.routers.{self.host.project}-connections"
        http_routers = [
            (name, key, rule) for name, service in services.items()
            for key, rule in service.get("labels", {}).items()
            if key.startswith("traefik.http.routers.") and key.endswith(".rule")
        ]
        self.assertEqual({name for name, _, _ in http_routers}, {"mcp", "sign-in"})
        root_routers = [router for router in http_routers if re.search(r"\bPath\(\s*`/`\s*\)", router[2])]
        self.assertEqual(root_routers, [(
            "sign-in", f"{connections_router}.rule", f"Host(`{self.host.issuer}`) && Method(`GET`) && Path(`/`)",
        )])
        if self.host.event_network:
            self.assert_event_compose(compose, self.host.event_network)
        else:
            self.assertNotIn("event-delivery", services)
            self.assertNotIn("PONSONBY_EVENT_TRIAL_DIR", services["ponsonby"].get("environment", {}))
            self.assertFalse(any(mount["target"] == EVENT_PATH
                                 for mount in services["ponsonby"].get("volumes", [])))
            self.assertNotIn(EVENT_VOLUME, compose["volumes"])
        for service_name, network in (
            ("mcp", self.host.proxy_network),
            ("sign-in", self.host.proxy_network),
            ("mail-link", self.host.mail_network),
        ):
            networks = services[service_name]["networks"]
            self.assertEqual([compose["networks"][name]["name"] for name in networks], [network])
        self.assertIn("owner", services)

        for service_name, hostname, paths in (
            ("mcp", self.host.mcp, {
                "/mcp", "/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp",
            }),
            ("sign-in", self.host.issuer, {
                "/", "/.well-known/oauth-authorization-server", "/authorize", "/callback", "/token", "/revoke",
            }),
        ):
            labels = services[service_name]["labels"]
            self.assertEqual(labels["traefik.enable"], "true")
            self.assertEqual(labels["traefik.docker.network"], self.host.proxy_network)
            router_rules = {
                key.removesuffix(".rule"): rule for key, rule in labels.items()
                if key.startswith("traefik.http.routers.") and key.endswith(".rule")
            }
            self.assertTrue(router_rules, f"{service_name} needs a named TLS router")
            expect_webauthn = self.host.chat_passkeys and service_name == "sign-in"
            if expect_webauthn:
                paths.add(webauthn_path)
            webauthn_rules = [rule for rule in router_rules.values() if webauthn_path in rule]
            self.assertEqual(len(webauthn_rules), int(expect_webauthn))
            for rule in webauthn_rules:
                method = r"Method\(`GET`\)"
                path = r"Path\(`/\.well-known/webauthn`\)"
                self.assertRegex(rule, rf"\(\s*(?:{method}\s*&&\s*{path}|{path}\s*&&\s*{method})\s*\)")
            routed_paths = set()
            for router, rule in router_rules.items():
                self.assertEqual(re.findall(r"\bHost\(`([^`]+)`\)", rule), [hostname])
                self.assertNotIn("HostRegexp", rule)
                self.assertNotIn("PathPrefix", rule)
                self.assertNotIn("PathRegexp", rule)
                self.assertIn("&&", rule)
                matched_paths = re.findall(r"\bPath\(`([^`]+)`\)", rule)
                self.assertTrue(matched_paths, f"{router} needs an exact path matcher")
                routed_paths.update(matched_paths)
                self.assertEqual(labels[f"{router}.tls"], "true")
                self.assertEqual(labels[f"{router}.entrypoints"], self.host.entrypoint)
            self.assertEqual(routed_paths, paths)

    def assert_event_compose(self, compose, event_network):
        services = compose["services"]
        delivery = services["event-delivery"]
        self.assertEqual(delivery["image"], self.host.image)
        self.assertEqual(delivery["user"], "62070:62070")
        self.assertTrue(delivery["read_only"])
        self.assertFalse(delivery.get("privileged"))
        self.assertFalse(delivery.get("cap_add"))
        self.assertIn("ALL", delivery["cap_drop"])
        self.assertTrue(
            {"no-new-privileges", "no-new-privileges=true", "no-new-privileges:true"}
            & set(delivery["security_opt"])
        )
        self.assertEqual(delivery["logging"]["driver"], "none")
        self.assertFalse(delivery.get("ports"))
        self.assertFalse(delivery.get("expose"))
        self.assertFalse(delivery.get("secrets"))
        self.assertFalse(delivery.get("configs"))
        self.assertFalse(delivery.get("volumes_from"))

        (network,) = delivery["networks"]
        self.assertEqual(compose["networks"][network]["name"], event_network)
        self.assertTrue(compose["networks"][network]["external"])
        for name, service in services.items():
            if name != "event-delivery":
                actual_networks = {compose["networks"][key]["name"] for key in service.get("networks", {})}
                self.assertNotIn(event_network, actual_networks)

        reader = services["ponsonby"]
        self.assertEqual(reader["network_mode"], "none")
        self.assertEqual(reader["environment"]["PONSONBY_EVENT_TRIAL_DIR"], EVENT_PATH)
        self.assertEqual(compose["volumes"][EVENT_VOLUME]["name"], self.volume_names[EVENT_VOLUME])
        self.assertFalse(compose["volumes"][EVENT_VOLUME].get("external"))
        for name, service in services.items():
            with self.subTest(event_mounts=name):
                mounts = service.get("volumes", [])
                event_mounts = [mount for mount in mounts
                                if mount.get("source") == EVENT_VOLUME or mount["target"] == EVENT_PATH]
                if name not in {"event-delivery", "ponsonby"}:
                    self.assertEqual(event_mounts, [])
                    continue
                self.assertEqual(len(event_mounts), 1)
                mount = event_mounts[0]
                self.assertEqual((mount["type"], mount["source"], mount["target"]),
                                 ("volume", EVENT_VOLUME, EVENT_PATH))
                self.assertIs(mount.get("read_only", False), name == "ponsonby")
                if name == "event-delivery":
                    self.assertEqual([item for item in mounts if item["type"] != "tmpfs"], event_mounts)
                    tmpfs_paths = {item["target"] for item in mounts if item["type"] == "tmpfs"}
                    tmpfs_paths.update(item.split(":", 1)[0] for item in service.get("tmpfs", []))
                    self.assertIn(EVENT_CONTROL, tmpfs_paths)

    def assert_direct_event_overlay(self, original):
        self.assertEqual(set(original), {"ponsonby", "mcp", "sign-in", "mail-link"})
        event_network = f"{self.host.project}-events"
        self.create_network(event_network, "--internal")
        command = ("compose", "--file", "compose.yaml", "--file", str(DIRECT_EVENTS))
        config = ("--profile", "*", "config", "--format", "json")
        settings = {**os.environ, "PONSONBY_EVENT_IMAGE": self.host.image,
                    "PONSONBY_EVENT_NETWORK": event_network}

        def overlay(*arguments, environment=settings):
            return docker(*command, *arguments, directory=self.host.directory, environment=environment)

        compose = json.loads(overlay(*config))
        self.assert_event_compose(compose, event_network)
        for variable in ("PONSONBY_EVENT_IMAGE", "PONSONBY_EVENT_NETWORK"):
            with self.subTest(required=variable), self.assertRaises(RuntimeError):
                overlay(*config, environment={**settings, variable: ""})

        compose_path = self.host.directory / "compose.yaml"
        original_compose = compose_path.read_bytes()
        original_files = set(self.host.directory.iterdir())
        durable_volumes = [object_inspect("volume", self.volume_names[suffix]) for suffix in VOLUMES]
        doctor = NO_INSTALLED_GRANTS

        overlay("up", "-d", "--no-deps", "--wait", "event-delivery", "ponsonby")
        enabled = self.running_services()
        self.assertEqual(set(enabled), set(original) | {"event-delivery"})
        self.assertNotEqual(enabled["ponsonby"]["Id"], original["ponsonby"]["Id"])
        for name in ("event-delivery", "ponsonby"):
            self.assertEqual(enabled[name]["State"]["Health"]["Status"], "healthy")
        self.assert_original_installation_preserved(original, enabled, durable_volumes)
        self.assert_running_event_boundary(enabled, event_network)
        self.assertEqual(json.loads(overlay("run", "--rm", "--no-deps", "owner", "doctor-local")), doctor)
        self.assert_operator_trial_lifecycle(enabled)

        overlay("stop", "event-delivery")
        stopped = self.running_services()
        self.assertEqual(set(stopped), set(original))
        self.assertEqual(stopped["ponsonby"]["Id"], enabled["ponsonby"]["Id"])
        overlay("rm", "--force", "event-delivery")
        self.assertNotIn(enabled["event-delivery"]["Id"], self.project_containers())

        self.compose("up", "-d", "--no-deps", "--wait", "ponsonby")
        restored = self.running_services()
        self.assertEqual(set(restored), set(original))
        reader = restored["ponsonby"]
        self.assertNotEqual(reader["Id"], enabled["ponsonby"]["Id"])
        self.assertEqual(reader["State"]["Health"]["Status"], "healthy")
        self.assertEqual(reader["HostConfig"]["NetworkMode"], "none")
        self.assertFalse(any(entry.startswith("PONSONBY_EVENT_TRIAL_DIR=") for entry in reader["Config"]["Env"]))
        self.assertFalse(any(mount["Destination"] == EVENT_PATH for mount in reader["Mounts"]))
        self.wait_for_reader_event_state(reader["Id"], expected="disabled", seconds=5)
        self.assert_original_installation_preserved(original, restored, durable_volumes)
        self.assertEqual(json.loads(self.compose("run", "--rm", "--no-deps", "owner", "doctor-local")), doctor)
        self.assertEqual(set(self.host.directory.iterdir()), original_files)
        self.assertTrue(compose_path.read_bytes() == original_compose, "overlay changed the original Compose file")
        self.assertFalse(object_inspect("network", event_network)["Containers"])

    def assert_original_installation_preserved(self, original, current, durable_volumes):
        for name in sorted(original.keys() - {"ponsonby"}):
            with self.subTest(service=name):
                self.assertEqual(current[name]["Id"], original[name]["Id"])
                self.assertEqual(current[name]["State"]["StartedAt"], original[name]["State"]["StartedAt"])
                self.assertEqual(current[name]["State"]["Health"]["Status"], "healthy")
        old_mounts = {mount["Destination"]: mount for mount in original["ponsonby"]["Mounts"]}
        current_mounts = {mount["Destination"]: mount for mount in current["ponsonby"]["Mounts"]
                          if mount["Destination"] != EVENT_PATH}
        self.assertEqual(current_mounts, old_mounts)
        for volume in durable_volumes:
            with self.subTest(volume=volume["Name"]):
                self.assertEqual(object_inspect("volume", volume["Name"]), volume)

    def assert_running_event_boundary(self, running, event_network):
        delivery = running["event-delivery"]
        reader = running["ponsonby"]
        self.assertEqual(set(delivery["NetworkSettings"]["Networks"]), {event_network})
        self.assertEqual(reader["HostConfig"]["NetworkMode"], "none")
        self.assertFalse(delivery["HostConfig"]["PortBindings"])
        self.assertTrue(delivery["HostConfig"]["ReadonlyRootfs"])
        self.assertFalse(delivery["HostConfig"]["Privileged"])
        self.assertFalse(delivery["HostConfig"]["CapAdd"])
        self.assertIn("ALL", delivery["HostConfig"]["CapDrop"])
        self.assertTrue(
            {"no-new-privileges", "no-new-privileges=true", "no-new-privileges:true"}
            & set(delivery["HostConfig"]["SecurityOpt"])
        )
        self.assertEqual([mount["Destination"] for mount in delivery["Mounts"] if mount["Type"] != "tmpfs"],
                         [EVENT_PATH])
        self.assertEqual(delivery["HostConfig"]["LogConfig"]["Type"], "none")
        self.assertEqual(delivery["Config"]["User"], "62070:62070")
        self.assertIn(f"PONSONBY_EVENT_TRIAL_DIR={EVENT_PATH}", reader["Config"]["Env"])
        event_volume = object_inspect("volume", self.volume_names[EVENT_VOLUME])
        self.assertEqual(event_volume["Labels"][PROJECT_LABEL], self.host.project)
        for name, container in running.items():
            with self.subTest(runtime_event_mounts=name):
                mounts = [mount for mount in container["Mounts"]
                          if mount.get("Name") == event_volume["Name"] or mount["Destination"] == EVENT_PATH]
                if name not in {"event-delivery", "ponsonby"}:
                    self.assertEqual(mounts, [])
                    continue
                self.assertEqual(len(mounts), 1)
                mount = mounts[0]
                self.assertEqual((mount["Type"], mount["Name"], mount["Destination"]),
                                 ("volume", event_volume["Name"], EVENT_PATH))
                self.assertIs(mount["RW"], name == "event-delivery")

        script = r"""
awk '$5 == "/run/ponsonby-control" && $0 ~ / - tmpfs / {found=1} END {exit !found}' /proc/self/mountinfo
case "$(stat -c %a /run/ponsonby-control)" in *00) ;; *) exit 1 ;; esac
test -w /run/ponsonby-control
test ! -e /run/ponsonby-events/event.sock
test ! -L /run/ponsonby-events/event.sock
"""
        docker("exec", delivery["Id"], "/bin/sh", "-ec", script)

    def wait_for_reader_event_state(self, reader_id, *, expected, seconds):
        script = r"""
root=$1
socket="$root/event.sock"
active="$root/active"

probe_shared_lock() {
    # The descriptor stays read-only, and only the dedicated conflict status proves a held lock.
    flock --shared --nonblock --conflict-exit-code 42 9 9<"$1"
}

if test "$2" != disabled; then
    test -d "$root" && test ! -L "$root" || exit 21
    status=0
    probe_shared_lock "$root" || status=$?
    test "$status" -eq 42 || exit 22
fi
if test -L "$socket" || test -L "$active"; then
    exit 23
elif test -S "$socket"; then
    if test "$2" = active; then
        if ! test -e "$active"; then
            printf 'pending\n'
            exit 0
        fi
        test -d "$active" && test "$(stat -c %a "$active")" = 700 || exit 24
        status=0
        probe_shared_lock "$active" || status=$?
        case "$status" in
            42) ;;
            0) printf 'pending\n'; exit 0 ;;
            *) exit 25 ;;
        esac
    fi
    printf 'active\n'
elif test -e "$socket"; then
    exit 23
elif test -d "$active"; then
    printf 'pending\n'
elif test -e "$active"; then
    exit 24
else
    printf 'idle\n'
fi
"""
        receipt = b"active\n" if expected == "active" else b"idle\n"
        deadline = monotonic() + seconds
        while monotonic() < deadline:
            state = docker("exec", reader_id, "/bin/sh", "-ec", script,
                           "check-event-state", EVENT_PATH, expected, timeout=5)
            self.assertTrue(state in {b"active\n", b"idle\n", b"pending\n"},
                            "reader event probe returned no valid state")
            if state == receipt:
                return
            sleep(0.2)
        self.fail(f"running reader did not observe the {expected} event state")

    def assert_operator_trial_lifecycle(self, running):
        reader = running["ponsonby"]["Id"]
        delivery = running["event-delivery"]["Id"]
        self.wait_for_reader_event_state(reader, expected="idle", seconds=5)
        # The in-container supervisor targets only the CLI, even if the Docker attachment fails.
        command = (
            "docker", "exec", "-t", delivery,
            "timeout", "--foreground", "--signal=TERM", "--kill-after=5s", "20s",
            "/opt/ponsonby/ponsonby-stage", "event-trial", "--service", EVENT_CONTROL,
        )
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as client:
            try:
                self.wait_for_reader_event_state(reader, expected="active", seconds=12)
                self.assertIsNone(client.poll(), "the operator CLI exited before its scheduled TERM")
                self.assertEqual(client.wait(timeout=27), 124, "the operator trial did not end on timed TERM")
            finally:
                if client.poll() is None:
                    client.kill()
        self.wait_for_reader_event_state(reader, expected="idle", seconds=5)
        after_trial = self.running_services()
        self.assertEqual(
            {name: (container["Id"], container["State"]["StartedAt"]) for name, container in after_trial.items()},
            {name: (container["Id"], container["State"]["StartedAt"]) for name, container in running.items()},
        )

    def assert_event_network_refused(self, name):
        with self.subTest(event_network=name):
            with self.assertRaises(SetupError):
                Stack(replace(self.host, event_network=name)).prepare()
            self.assertFalse(self.host.directory.exists())
            self.assertEqual(self.project_containers(), [])
            self.assertFalse(set(self.volume_names.values()) & self.docker_volume_names())

    def running_services(self):
        running = {}
        for identifier in self.project_containers():
            container = object_inspect("container", identifier)
            if container["State"]["Running"]:
                self.assertEqual(container["Image"], self.host.image)
                service = container["Config"]["Labels"][SERVICE_LABEL]
                self.assertNotIn(service, running)
                running[service] = container
        return running

    def assert_volume_permissions(self, expected=VOLUMES):
        existing = self.docker_volume_names()
        self.assertEqual(existing & set(self.volume_names.values()),
                         {self.volume_names[suffix] for suffix in expected})
        mounts = []
        for suffix in expected:
            name = self.volume_names[suffix]
            mounts.extend(("--mount", f"type=volume,src={name},dst=/inspect/{suffix},readonly"))
        script = 'for mount in "$@"; do stat -c "%u:%g:%a" "$mount" || exit; done'
        permissions = docker(
            "run", "--rm", "--network", "none", "--read-only", "--user", "0:0",
            "--label", f"{PROJECT_LABEL}={self.host.project}", *mounts,
            "--entrypoint", "/bin/sh", self.host.image, "-c", script, "inspect-volumes",
            *(f"/inspect/{suffix}" for suffix in expected),
        ).decode().splitlines()
        self.assertEqual(dict(zip(expected, permissions, strict=True)), expected)

    def assert_private_container_boundary(self, stack):
        payload = b"fictional enrollment input\nsecond line\0"
        project_containers = set(self.project_containers())
        for temporary, check_storage in (
            (True, 'has_tmpfs /var/lib/ponsonby\ncontents=$(ls -A /var/lib/ponsonby)\ntest -z "$contents"\n'),
            (False, EMPTY_DURABLE_STORAGE),
        ):
            with self.subTest(temporary=temporary):
                script = PRIVATE_CONTAINER + check_storage + "cat > /work/input\ncat /work/input\n"
                self.assertEqual(stack.run_private(script, payload, temporary=temporary), payload)

        secret = f"fictional-{uuid4().hex}"
        captured = io.StringIO()
        with redirect_stdout(captured), redirect_stderr(captured), self.assertRaises(SetupError) as error:
            stack.run_private('input=$(cat)\nprintf "%s\\n" "$input"\nprintf "%s\\n" "$input" >&2\nexit 23\n',
                              secret.encode(), temporary=True)
        self.assertNotIn(secret, str(error.exception))
        self.assertNotIn(secret, captured.getvalue())
        self.assertEqual(set(self.project_containers()), project_containers)

    def assert_owner_helper_mounts(self, arguments, *, writable=(), calendar=False, image=None):
        options = arguments[1:arguments.index(image or self.host.image)]

        def option_values(name):
            return [option.partition("=")[2] or options[index + 1]
                    for index, option in enumerate(options) if option.partition("=")[0] == name]

        self.assertIn("--read-only", options)
        self.assertEqual(option_values("--network"), ["none"])
        self.assertEqual(option_values("--user"), ["62070:62070"])
        self.assertEqual(option_values("--cap-drop"), ["ALL"])
        self.assertEqual(option_values("--log-driver"), ["none"])
        self.assertTrue({"no-new-privileges", "no-new-privileges:true", "no-new-privileges=true"}
                        .intersection(option_values("--security-opt")))
        mounts = []
        for index, option in enumerate(options):
            flag, _, argument = option.partition("=")
            self.assertNotIn(flag, {"-v", "--volume", "--volumes-from", "--cap-add", "--privileged"})
            if flag != "--mount":
                continue
            fields = {}
            for field in (argument or options[index + 1]).split(","):
                name, separator, value = field.partition("=")
                fields[name] = value if separator else "true"
            source = fields.get("src", fields.get("source"))
            target = fields.get("dst", fields.get("target", fields.get("destination")))
            mounts.append((fields["type"], source, target, fields.get("readonly") == "true"))
        roles = MAILBOX_OWNER_VOLUMES + (tuple(TASK_VOLUMES) if calendar else ())
        expected = []
        for role in roles:
            if role == "key" and self.host.installation_key_file is not None:
                expected.append(("bind", str(self.host.installation_key_file), INSTALLATION_KEY_PATH, True))
            else:
                expected.append(("volume", self.volume_names[role], f"{DATA_PATH}/{role}", role not in writable))
        self.assertCountEqual(mounts, expected)

    @staticmethod
    def mailbox_owner_helpers(runs, verb):
        command = re.compile(r"(?<![\w-])" + re.escape(verb) + r"(?![\w-])")
        return [arguments for arguments in runs if any(command.search(str(value)) for value in arguments)]

    def assert_mailbox_owner_helper(self, runs, verb, *, writable=(), image=None):
        helpers = self.mailbox_owner_helpers(runs, verb)
        self.assertEqual(len(helpers), 1, f"expected one {verb} helper")
        self.assert_owner_helper_mounts(helpers[0], writable=writable, image=image)

    def installed_module(self):
        with patch.object(sys, "path", [str(SOURCE.parent / "setup" / "bundle"), *sys.path]):
            return import_module("installed")

    def assert_installed_owner_status(self, installed, project):
        with record_docker_runs(first_install_stack, installed) as runs:
            self.assertIs(project.mailbox_owners_active(), True)
        self.assert_mailbox_owner_helper(runs, "mailbox-owners-status", image=project.host.image)

    def assert_offline_owner_checks(self, installed, project):
        with record_docker_runs(first_install_stack, installed) as runs:
            checks = project.owner_checks()
        self.assertEqual(len(checks), 3)
        self.assertTrue(runs, "offline owner checks did not run a container")
        for arguments in runs:
            self.assert_owner_helper_mounts(arguments, calendar=project.host.calendar_storage,
                                            image=project.host.image)
        return checks

    def assert_stopped_owner_activation(self, installed, project):
        with record_docker_runs(first_install_stack, installed) as runs:
            project.activate_mailbox_owners()
        self.assert_mailbox_owner_helper(runs, "activate-mailbox-owners", writable=("sessions",),
                                         image=project.host.image)
        self.assertIs(project.mailbox_owners_active(), True)

    def assert_installed_owner_helpers(self, *, calendar=False):
        installed = self.installed_module()
        running = self.running_services()
        run = running["sign-in"]["Config"]["Labels"][INSTALL_RUN_LABEL]
        project = installed.InstalledProject(replace(self.host, calendar_storage=calendar), run)
        project.check_image()
        self.assert_installed_owner_status(installed, project)

        with record_docker_runs(first_install_stack, installed) as runs:
            with self.assertRaises(SetupError):
                project.activate_mailbox_owners()
        self.assertFalse(self.mailbox_owner_helpers(runs, "activate-mailbox-owners"))
        self.assertEqual({name: service["Id"] for name, service in self.running_services().items()},
                         {name: service["Id"] for name, service in running.items()})

        self.compose("stop")
        self.assertEqual(self.running_services(), {})
        self.assert_offline_owner_checks(installed, project)
        self.assert_stopped_owner_activation(installed, project)

        if calendar:
            self.compose("down")
            sessions = self.volume_names["sessions"]
            self.assertEqual(object_inspect("volume", sessions)["Labels"][INSTALL_RUN_LABEL], run)
            docker("volume", "rm", sessions)
            for operation in (project.mailbox_owners_active, project.activate_mailbox_owners, project.owner_checks):
                with self.subTest(operation=operation.__name__), self.assertRaises(SetupError):
                    operation()
                self.assertNotIn(sessions, self.docker_volume_names(), "the helper recreated missing storage")

    def test_opted_in_stack_exposes_the_exact_chat_passkey_origin_and_sign_in_get(self):
        self.host = replace(self.host, chat_passkeys=True)
        stack = Stack(self.host)
        stack.prepare()
        self.assert_compose_topology()
        stack.stop_link()

    def test_fresh_stack_enrolls_and_starts_without_live_mail(self):
        self.assert_rejects_existing_state()
        stack = Stack(self.host)
        stack.prepare()
        self.assertEqual(stat.S_IMODE(self.host.directory.stat().st_mode), 0o700)
        self.assert_compose_topology()
        running = self.running_services()
        self.assertEqual(set(running), {"mail-link"})
        self.assertEqual(running["mail-link"]["State"]["Health"]["Status"], "healthy")
        self.assert_volume_permissions()
        self.assert_private_container_boundary(stack)

        mailcow = MailcowRegistration(client_id="upstream", client_secret="fictional-secret")
        compose_path = self.host.directory / "compose.yaml"
        prepared_compose = compose_path.read_bytes()
        prepared_files = set(self.host.directory.iterdir())
        prepared_containers = set(self.project_containers())
        # The fake backend aliases have no provider on the isolated mail network.
        with self.assertRaises(CheckFailed) as error:
            Registration.generate(self.host, mailcow).check(stack)
        self.assertIs(error.exception.stage, CheckStage.PROVIDERS)
        self.assertEqual(stack.run_private("set -eu\n" + EMPTY_DURABLE_STORAGE, b"", temporary=False), b"")
        self.assertEqual(set(self.host.directory.iterdir()), prepared_files)
        self.assertTrue(compose_path.read_bytes() == prepared_compose, "provider check changed Compose configuration")
        self.assertEqual(set(self.project_containers()), prepared_containers)

        registration = Registration.generate(self.host, mailcow)
        with record_docker_runs(first_install_stack) as runs:
            registration.install(stack)
        self.assert_mailbox_owner_helper(runs, "activate-mailbox-owners", writable=("sessions",))
        stack.start()

        running = self.running_services()
        self.assertNotIn("owner", running)
        for name in ("ponsonby", "mcp", "sign-in", "mail-link"):
            self.assertEqual(running[name]["State"]["Health"]["Status"], "healthy")
        self.assertEqual(json.loads(self.compose("run", "--rm", "--no-deps", "owner", "doctor-local")),
                         NO_INSTALLED_GRANTS)

        stack.stop_link()
        after_stop = self.running_services()
        self.assertEqual({name: item["Id"] for name, item in after_stop.items()},
                         {name: item["Id"] for name, item in running.items()})
        self.assert_direct_event_overlay(after_stop)
        self.assert_installed_owner_helpers()

    def fixture_ownership_command(self, *command):
        prefix = ("sudo", "-n") if os.geteuid() != 0 else ()
        completed = subprocess.run((*prefix, *command), capture_output=True, timeout=15, check=False)
        self.assertEqual(completed.returncode, 0, "could not set disposable Docker fixture permissions")

    def write_external_key(self, path, material, mode=0o400):
        path.unlink(missing_ok=True)
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
            stream.write(material)
        path.chmod(mode)
        self.fixture_ownership_command("chown", "62070:62070", "--", path)

    @staticmethod
    def external_key_mount(path):
        return {"type": "bind", "source": str(path), "target": INSTALLATION_KEY_PATH,
                "read_only": True, "bind": {"create_host_path": False}}

    def stopped_volume_projection(self, roles, *command):
        mounts = []
        for role in roles:
            mounts.extend(("--mount", f"type=volume,src={self.volume_names[role]},"
                                      f"dst=/state/{role},readonly,volume-nocopy"))
        return docker("run", "--rm", "--pull=never", "--network", "none", "--read-only",
                      "--cap-drop=ALL", "--security-opt=no-new-privileges", "--log-driver=none",
                      "--user", "62070:62070", "--label", f"{PROJECT_LABEL}={self.host.project}",
                      *mounts, "--entrypoint", command[0], self.host.image, *command[1:])

    def installation_key_path(self):
        contents = self.stopped_volume_projection(("config",), "/bin/cat", "/state/config/config.json")
        return json.loads(contents)["keyFile"]

    def installation_config_entries(self):
        entries = self.stopped_volume_projection(("config",), "/usr/bin/find", "/state/config",
                                                 "-mindepth", "1", "-maxdepth", "1", "-printf", "%f\\0")
        return frozenset(entries.rstrip(b"\0").split(b"\0"))

    def assert_installation_key_configuration(self, key_file, mode, original_entries):
        self.assertEqual(self.installation_key_path(), key_file)
        actual_mode = self.stopped_volume_projection(("config",), "/usr/bin/stat", "-c", "%a",
                                                      "/state/config/config.json")
        self.assertTrue(actual_mode.strip() == mode.encode("ascii").lstrip(b"0"),
                        "the active configuration file lost its original mode")
        self.assertTrue(self.installation_config_entries() == original_entries,
                        "the offline switch left unexpected entries in the configuration volume")

    def stopped_state_archive(self, roles):
        return self.stopped_volume_projection(roles, "/bin/tar", "--sort=name", "--format=gnu",
                                              "-C", "/state", "-cf", "-", *roles)

    def assert_private_key_bytes(self, material, *outputs):
        for encoding in (material, material.hex().encode("ascii"), b64encode(material)):
            self.assertTrue(all(encoding not in output for output in outputs),
                            "installation key material appeared outside the mounted file")

    def compose_with_key_settings(self, files, *arguments, stdout=subprocess.PIPE, stderr=subprocess.PIPE):
        options = [option for path in files for option in ("--file", path)]
        return subprocess.run(("docker", "compose", *options, *arguments), cwd=self.host.directory,
                              stdout=stdout, stderr=stderr, timeout=90, check=False)

    def write_key_settings(self, filename, configuration):
        path = self.host.directory / filename
        path.write_text(json.dumps(configuration), encoding="ascii")
        return str(path)

    def set_stopped_config_mode(self, files, mode):
        completed = self.compose_with_key_settings(files, "run", "--rm", "--no-deps",
                                                   "--entrypoint", "/bin/chmod", "owner", mode,
                                                   f"{DATA_PATH}/config/config.json")
        self.assertEqual(completed.returncode, 0, "could not set the disposable installed config mode")

    def switch_installation_key(self, files, command, receipt, material):
        completed = self.compose_with_key_settings(files, "run", "--rm", "--no-deps", "owner", command)
        self.assertEqual(completed.returncode, 0, f"{command} refused the original installation key")
        self.assert_private_key_bytes(material, completed.stdout, completed.stderr)
        self.assertTrue(completed.stdout == receipt, f"{command} returned an unexpected receipt")

    def reader_startup_state(self):
        try:
            identifiers = docker(
                "container", "ls", "--all", "--quiet", "--no-trunc",
                "--filter", f"label={PROJECT_LABEL}={self.host.project}",
                "--filter", f"label={SERVICE_LABEL}=ponsonby", timeout=5,
            ).splitlines()
            if not identifiers:
                return "reader absent"
            if len(identifiers) != 1 or not re.fullmatch(rb"[0-9a-f]{64}", identifiers[0]):
                return "reader identity ambiguous"
            inspection = docker("container", "inspect", identifiers[0].decode("ascii"), timeout=5)
            record = json.loads(inspection)[0]
            state = record["State"]
            status = state.get("Status")
            health = (state.get("Health") or {}).get("Status")
        except (OSError, ValueError, RuntimeError, KeyError, IndexError, AttributeError, subprocess.TimeoutExpired):
            return "reader state unavailable"
        if status not in ("created", "running", "restarting", "removing", "paused", "exited", "dead"):
            status = "unknown"
        if health not in ("starting", "healthy", "unhealthy"):
            health = "unavailable"
        end = "no exit established"
        if status in ("exited", "dead", "restarting"):
            code = state.get("ExitCode")
            if code == 0:
                end = "zero exit"
            elif isinstance(code, int) and code > 0:
                end = "nonzero exit"
        return f"reader {status}, health {health}, {end}"

    def assert_compose_start(self, files, *arguments):
        with tempfile.TemporaryFile() as diagnostics:
            try:
                completed = self.compose_with_key_settings(files, *arguments, stdout=subprocess.DEVNULL,
                                                           stderr=diagnostics)
            except subprocess.TimeoutExpired:
                reason = f"compose startup deadline reached ({self.reader_startup_state()})"
                raise self.failureException(reason) from None
            except OSError:
                raise self.failureException("compose startup client could not launch") from None
            if completed.returncode != 0:
                size = diagnostics.seek(0, os.SEEK_END)
                diagnostics.seek(max(0, size - 8192))
                cause = compose_startup_failure(diagnostics.read(8192))
                self.fail(f"{cause} ({self.reader_startup_state()})")

    def assert_external_key_on_reader(self, path):
        connection = self.running_services()["ponsonby"]
        mounts = [mount for mount in connection["Mounts"]
                  if mount["Destination"] == INSTALLATION_KEY_PATH]
        self.assertEqual(len(mounts), 1, "reader needs one external key mount")
        mount, = mounts
        self.assertEqual((mount["Type"], Path(mount["Source"]), mount["RW"]), ("bind", path, False))
        self.assertFalse(any(item["Destination"] == f"{DATA_PATH}/key" for item in connection["Mounts"]))

    def test_fresh_external_key_is_mounted_read_only_and_kept_out_of_managed_state(self):
        path = self.host.directory.parent / "external-installation.key"
        material = secrets.token_bytes(32)
        self.host = replace(self.host, installation_key_file=path)
        with self.assertRaises(SetupError):
            Stack(self.host).prepare()
        self.assertFalse(self.host.directory.exists(), "a missing external key created a project directory")
        self.assertEqual(self.project_containers(), [])
        self.assertFalse(set(self.volume_names.values()) & self.docker_volume_names())

        self.write_external_key(path, material, mode=0o600)
        stack = Stack(self.host)
        stack.prepare()
        compose = json.loads(self.compose("--profile", "*", "config", "--format", "json"))
        self.assertNotIn("key", compose["volumes"])
        for name, service in compose["services"].items():
            with self.subTest(service=name):
                mounts = [mount for mount in service.get("volumes", []) if mount["type"] == "bind"]
                expected = [(str(path), INSTALLATION_KEY_PATH, True)] if name in {"owner", "ponsonby"} else []
                self.assertEqual([(mount["source"], mount["target"], mount.get("read_only")) for mount in mounts],
                                 expected)

        script = PRIVATE_CONTAINER + f"""
key={INSTALLATION_KEY_PATH}
awk -v path="$key" '$5 == path && $6 ~ /(^|,)ro(,|$)/ {{found=1}} END {{exit !found}}' /proc/self/mountinfo
[ "$(stat -c '%u:%h:%a:%s' "$key")" = "62070:1:600:32" ]
printf '%s\\n' external-key-mounted
"""
        self.assertTrue(stack.run_private(script, b"", temporary=True) == b"external-key-mounted\n",
                        "isolated enrollment did not verify the read-only external mount")
        mailcow = MailcowRegistration(client_id=UPSTREAM_ID, client_secret=UPSTREAM_SECRET)
        with record_docker_runs(first_install_stack) as runs:
            Registration.generate(self.host, mailcow).install(stack)
        self.assert_mailbox_owner_helper(runs, "activate-mailbox-owners", writable=("sessions",))
        self.assertEqual(self.installation_key_path(), INSTALLATION_KEY_PATH)
        try:
            stack.start()
        except SetupError:
            reason = f"fresh external-key stack startup failed ({self.reader_startup_state()})"
            raise self.failureException(reason) from None
        self.assert_external_key_on_reader(path)
        self.assertEqual(self.running_services()["ponsonby"]["State"]["Health"]["Status"], "healthy")
        doctor = self.compose("run", "--rm", "--no-deps", "owner", "doctor-local")
        self.assertEqual(json.loads(doctor), NO_INSTALLED_GRANTS)
        container = self.running_services()["ponsonby"]
        runtime_config = json.dumps(container["Config"], ensure_ascii=True).encode("ascii")
        logs = b""
        if container["HostConfig"]["LogConfig"]["Type"] != "none":
            logs = docker("container", "logs", container["Id"])
        self.compose("stop")
        mail_overlay, reader = self.fictional_mailboxes()
        self.start_fictional_mail_reader(("compose.yaml",), mail_overlay, reader)
        sessions, references = self.authorize_fictional_mailboxes(reader)
        self.assert_fictional_mailboxes(reader, sessions, references)
        self.compose("stop")
        self.start_fictional_mail_reader(("compose.yaml",), mail_overlay, reader)
        self.assert_external_key_on_reader(path)
        self.assert_fictional_mailboxes(reader, sessions, references)
        self.compose("stop")
        roles = tuple(role for role in VOLUMES if role != "key")
        self.assert_volume_permissions({role: VOLUMES[role] for role in roles})
        archive = self.stopped_state_archive(("config", "reader", "grants", "anchor", "sessions"))
        project_files = [file.read_bytes() for file in self.host.directory.rglob("*") if file.is_file()]
        self.assert_private_key_bytes(material, archive, doctor, runtime_config, logs, *project_files)
        self.assertEqual((path.stat().st_size, stat.S_IMODE(path.stat().st_mode)), (32, 0o600))

    def fictional_mailboxes(self):
        root = self.host.directory.parent
        authority = root / "mail-fixture-ca.pem"
        context = tls_context(root / "mail-fixture-tls", authority, self.host.mailcow, create_authority=True)
        authority.chmod(0o644)
        self.fixture_ownership_command("chown", "0:0", "--", authority)
        permissions = authority.lstat()
        self.assertEqual((permissions.st_uid, stat.S_IMODE(permissions.st_mode)), (0, 0o644))
        relay, ingress, sign_in = (root / name for name in ("relay", "ingress", "sign-in"))
        for directory in (relay, ingress, sign_in):
            directory.mkdir(mode=0o700)
        restore_owner = f"{os.getuid()}:{os.getgid()}"
        # Restore the three bind directories after container cleanup, before the temporary root is removed.
        self.network_cleanup.callback(self.fixture_ownership_command, "chown", restore_owner, "--",
                                      relay, ingress, sign_in)
        host_group = os.getegid()
        self.fixture_ownership_command("chown", f"62070:{host_group}", "--", ingress, sign_in)
        self.fixture_ownership_command("chmod", "2750", "--", ingress, sign_in)
        peers = self.enterContext(MailboxPeers(context).serve(relay))
        relay_sockets = tuple(relay.iterdir())
        self.fixture_ownership_command("chown", "62073:62070", "--", *relay_sockets, relay)
        self.fixture_ownership_command("chmod", "0660", "--", *relay_sockets)
        self.fixture_ownership_command("chmod", "2750", "--", relay)

        relay_path = "/run/ponsonby-mail-link"
        mcp_path = "/run/ponsonby-ingress"
        oauth_path = "/run/ponsonby-sign-in"
        ca_path = "/etc/ssl/certs/ca-certificates.crt"
        mounts = [
            {"type": "bind", "source": str(source), "target": target, "read_only": read_only,
             "bind": {"create_host_path": False}}
            for source, target, read_only in ((authority, ca_path, True), (relay, relay_path, True),
                                              (ingress, mcp_path, False), (sign_in, oauth_path, False))
        ]
        overlay = self.write_key_settings("fictional-mail.compose.yaml", {"services": {"ponsonby": {"volumes": mounts}}})
        config = json.loads(self.stopped_volume_projection(("config",), "/bin/cat", "/state/config/config.json"))
        client_secret = self.stopped_volume_projection(("reader",), "/bin/cat", "/state/reader/client-secret")
        reader = ConsentReader(ingress / "mcp.sock", sign_in / "oauth.sock", config["oauth"]["clientId"],
                               client_secret.decode("ascii").strip(), peers)
        return overlay, reader

    def start_fictional_mail_reader(self, files, overlay, reader):
        self.fixture_ownership_command("rm", "-f", "--", reader.mcp, reader.issuer)
        self.assert_compose_start((*files, overlay), "up", "-d", "--no-deps", "--force-recreate", "ponsonby")
        deadline = monotonic() + 20
        observed = []
        while monotonic() < deadline:
            observed.clear()
            for socket in (reader.mcp, reader.issuer):
                try:
                    permissions = socket.lstat()
                except FileNotFoundError:
                    break
                observed.append((permissions.st_gid, permissions.st_mode))
            if observed == [(os.getegid(), stat.S_IFSOCK | 0o660)] * 2:
                return
            sleep(0.1)
        cause = "fictional socket deadline reached" if len(observed) < 2 else "fictional socket permissions differ"
        self.fail(f"{cause} ({self.reader_startup_state()})")

    def authorize_fictional_mailboxes(self, reader):
        choices = {"listing": "on", "body": "on"}
        sessions = tuple(reader.connect_mailbox(mailbox, choices, password=mailbox.password)
                         for mailbox in (ALICE, BOB))
        self.assertTrue(sessions[0].access != sessions[1].access, "two mailboxes received one access credential")
        references = tuple(reader.list_message(session.access, mailbox)
                           for session, mailbox in zip(sessions, (ALICE, BOB), strict=True))
        return sessions, references

    def assert_fictional_mailboxes(self, reader, sessions, references):
        for mailbox, session, reference, other_reference in zip(
            (ALICE, BOB), sessions, references, reversed(references), strict=True,
        ):
            reader.check_tools(session.access, TOOLS)
            reader.list_message(session.access, mailbox)
            reader.message_body(session.access, reference, mailbox)
            reader.denied_body(session.access, other_reference)

    def test_adopts_a_distinct_key_file_rejects_bad_sources_and_reverts_to_managed(self):
        stack = Stack(self.host)
        stack.prepare()
        mailcow = MailcowRegistration(client_id=UPSTREAM_ID, client_secret=UPSTREAM_SECRET)
        Registration.generate(self.host, mailcow).install(stack)
        managed = "compose.yaml"
        mail_overlay, reader = self.fictional_mailboxes()
        self.start_fictional_mail_reader((managed,), mail_overlay, reader)
        original_doctor = self.compose("run", "--rm", "--no-deps", "owner", "doctor-local")
        sessions, references = self.authorize_fictional_mailboxes(reader)
        self.assert_fictional_mailboxes(reader, sessions, references)
        self.compose("stop")
        self.assertEqual(self.running_services(), {})

        material = self.stopped_volume_projection(("key",), "/bin/cat", "/state/key/grant.key")
        self.assertEqual(len(material), 32)
        path = self.host.directory.parent / "external-installation.key"
        wrong_key = bytes((material[0] ^ 1,)) + material[1:]
        config_write = self.write_key_settings("switch-key.compose.yaml", {"services": {"owner": {"volumes": [
            {"type": "volume", "source": "config", "target": f"{DATA_PATH}/config", "read_only": False,
             "volume": {"nocopy": True}},
        ]}}})
        candidate = self.write_key_settings("key-candidate.compose.yaml", {"services": {"owner": {
            "volumes": [self.external_key_mount(path)],
        }}})
        owner = ("run", "--rm", "--no-deps", "owner")
        managed_switch = (managed, config_write)
        adoption = (*managed_switch, candidate)
        managed_key_file = f"{DATA_PATH}/key/grant.key"
        adopted_receipt = b'{"status":"installation-key-adopted"}\n'
        managed_receipt = b'{"status":"installation-key-managed"}\n'
        original_entries = self.installation_config_entries()
        self.assertTrue(b"config.json" in original_entries, "the active configuration file is missing")

        self.write_external_key(path, material)
        self.set_stopped_config_mode(managed_switch, "0600")
        self.assert_installation_key_configuration(managed_key_file, "0600", original_entries)
        self.switch_installation_key(adoption, "adopt-installation-key", adopted_receipt, material)
        self.assert_installation_key_configuration(INSTALLATION_KEY_PATH, "0600", original_entries)
        self.switch_installation_key(managed_switch, "use-managed-installation-key", managed_receipt, material)
        self.assert_installation_key_configuration(managed_key_file, "0600", original_entries)

        self.set_stopped_config_mode(managed_switch, "0400")
        self.assert_installation_key_configuration(managed_key_file, "0400", original_entries)
        roles = ("reader", "grants", "anchor", "sessions", "key")
        original = self.stopped_state_archive((*roles, "config"))
        protected = self.stopped_state_archive(roles)

        self.write_external_key(path, wrong_key)
        refused = self.compose_with_key_settings(adoption, *owner, "adopt-installation-key")
        self.assertNotEqual(refused.returncode, 0, "adoption accepted a key for a different installation")
        self.assert_private_key_bytes(wrong_key, refused.stdout, refused.stderr)
        self.assertTrue(original == self.stopped_state_archive((*roles, "config")),
                        "rejected adoption changed the stopped installation")

        self.write_external_key(path, material)
        self.switch_installation_key(adoption, "adopt-installation-key", adopted_receipt, material)
        self.assert_installation_key_configuration(INSTALLATION_KEY_PATH, "0400", original_entries)
        self.assertTrue(protected == self.stopped_state_archive(roles),
                        "adoption changed durable state outside the configuration volume")

        external = json.loads(self.compose("--profile", "*", "config", "--format", "json"))
        for name in ("owner", "ponsonby"):
            service = external["services"][name]
            service["volumes"] = [mount for mount in service["volumes"] if mount["target"] != f"{DATA_PATH}/key"]
            service["volumes"].append(self.external_key_mount(path))
        del external["volumes"]["key"]
        external_file = self.write_key_settings("external-key.compose.yaml", external)
        self.assert_compose_start((external_file,), "up", "-d", "--wait", "--wait-timeout", "30")
        self.assert_external_key_on_reader(path)
        self.compose("stop")

        # The managed key stays mounted here to distinguish refusal from an accidental fallback.
        adopted_state = self.stopped_state_archive((*roles, "config"))
        for case, contents, mode in (
            ("missing", None, 0o400), ("unreadable", material, 0o000),
            ("malformed", material[:-1], 0o400), ("incorrect", wrong_key, 0o400),
        ):
            with self.subTest(source=case):
                path.unlink(missing_ok=True)
                if contents is not None:
                    self.write_external_key(path, contents, mode)
                refused = self.compose_with_key_settings((managed, candidate), *owner, "verify-upgrade")
                self.assertNotEqual(refused.returncode, 0, "owner accepted an unavailable or incorrect source")
                self.assert_private_key_bytes(material, refused.stdout, refused.stderr)
                if contents is not None:
                    self.assert_private_key_bytes(contents, refused.stdout, refused.stderr)
                refused = self.compose_with_key_settings((external_file,), "up", "-d", "--no-deps",
                                                         "--force-recreate", "--wait", "--wait-timeout", "10",
                                                         "ponsonby")
                self.assertNotEqual(refused.returncode, 0, "reader started with an unavailable or incorrect source")
                running = self.running_services().get("ponsonby")
                if running is not None:
                    self.assertNotEqual(running["State"]["Health"]["Status"], "healthy")
                self.assert_private_key_bytes(material, refused.stdout, refused.stderr)
                self.assertTrue(adopted_state == self.stopped_state_archive((*roles, "config")),
                                "refusal changed durable state or generated a replacement key")
                if case == "missing":
                    self.assertFalse(path.exists(), "a missing secret path was recreated")

        self.write_external_key(path, material)
        verified = self.compose_with_key_settings((external_file,), *owner, "verify-upgrade")
        self.assertEqual(verified.returncode, 0, "owner did not recover when the correct key was restored")
        self.assert_private_key_bytes(material, verified.stdout, verified.stderr)
        self.start_fictional_mail_reader((external_file,), mail_overlay, reader)
        self.assert_external_key_on_reader(path)
        self.assert_fictional_mailboxes(reader, sessions, references)
        sessions = tuple(reader.refresh(session) for session in sessions)
        self.assert_fictional_mailboxes(reader, sessions, references)
        doctor = self.compose_with_key_settings((external_file,), *owner, "doctor-local")
        self.assertEqual(doctor.returncode, 0)
        self.assert_private_key_bytes(material, doctor.stdout, doctor.stderr)
        self.assertEqual(json.loads(doctor.stdout), json.loads(original_doctor))
        self.compose("stop")

        self.switch_installation_key(managed_switch, "use-managed-installation-key", managed_receipt, material)
        self.assert_installation_key_configuration(managed_key_file, "0400", original_entries)
        self.assertTrue(material == self.stopped_volume_projection(("key",), "/bin/cat", "/state/key/grant.key"),
                        "the managed key changed during adoption or rollback")
        self.start_fictional_mail_reader((managed,), mail_overlay, reader)
        self.assertEqual(json.loads(self.compose(*owner, "doctor-local")), json.loads(original_doctor))
        self.assert_fictional_mailboxes(reader, sessions, references)

    def test_offline_key_verification_refuses_a_second_mount_of_the_managed_key(self):
        stack = Stack(self.host)
        stack.prepare()
        mailcow = MailcowRegistration(client_id="upstream", client_secret="fictional-secret")
        Registration.generate(self.host, mailcow).install(stack)
        stack.stop_link()
        self.assertEqual(self.running_services(), {})
        stopped_containers = set(self.project_containers())

        installation = "/var/lib/ponsonby"
        candidate_mount = "/key-candidate"
        mounts = []
        for suffix in ("config", "key", "reader", "grants", "anchor", "sessions"):
            mounts.extend(("--mount", f"type=volume,src={self.volume_names[suffix]},"
                                      f"dst={installation}/{suffix},readonly,volume-nocopy"))

        script = r"""
installation=$1
candidate=$2
kind=$3
managed="$installation/key/grant.key"
if test "$kind" = copy; then
    umask 077
    cat "$managed" > "$candidate"
    chmod 400 "$candidate"
else
    awk -v path="${candidate%/*}" '$5 == path && $6 ~ /(^|,)ro(,|$)/ {found=1} END {exit !found}' /proc/self/mountinfo
fi
test -f "$candidate"
test "$(readlink -f "$candidate")" = "$candidate"
test "$(wc -c < "$candidate")" -eq 32
case "$(stat -c '%u:%h:%a' "$candidate")" in
    "$(id -u):1:400"|"$(id -u):1:600") ;;
    *) exit 21 ;;
esac
managed_identity=$(stat -c '%d:%i' "$managed")
candidate_identity=$(stat -c '%d:%i' "$candidate")
if test "$kind" = copy; then
    test "$candidate_identity" != "$managed_identity"
else
    test "$candidate_identity" = "$managed_identity"
fi
exec /opt/ponsonby/ponsonby-stage owner-installed "$installation" verify-installation-key "$candidate"
"""
        for kind, additional_mount in (
            ("copy", ("--tmpfs", f"{candidate_mount}:rw,nosuid,nodev,noexec,mode=0700,uid=62070,gid=62070")),
            ("alias", ("--mount", f"type=volume,src={self.volume_names['key']},"
                                  f"dst={candidate_mount},readonly,volume-nocopy")),
        ):
            with self.subTest(kind=kind):
                result = subprocess.run(
                    (
                        "docker", "run", "--rm", "--pull=never", "--network", "none", "--read-only",
                        "--cap-drop=ALL", "--security-opt=no-new-privileges", "--log-driver=none",
                        "--user", "62070:62070", "--label", f"{PROJECT_LABEL}={self.host.project}",
                        *mounts, *additional_mount, "--entrypoint", "/bin/sh", self.host.image,
                        "-ec", script, "verify-key-fixture", installation, f"{candidate_mount}/grant.key", kind,
                    ),
                    capture_output=True, timeout=60, check=False,
                )
                if kind == "copy":
                    self.assertEqual(result.returncode, 0, "verification of the distinct mounted copy failed")
                    self.assertTrue(result.stdout == b'{"status":"installation-key-verified"}\n',
                                    "mounted copy returned an unexpected receipt")
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertTrue(result.stdout == b"", "aliased key produced unexpected stdout")
                    self.assertTrue(result.stderr == b"Installed owner command refused.\n",
                                    "aliased key did not reach the expected CLI refusal")

        self.assertEqual(self.running_services(), {})
        self.assertEqual(set(self.project_containers()), stopped_containers)

    def test_configured_event_delivery_starts_healthy_and_idle(self):
        event_network = f"{self.host.project}-events"
        self.assert_event_network_refused(event_network)
        internal_network = f"{event_network}-internal"
        self.create_network(internal_network, "--internal")
        self.assert_event_network_refused(internal_network)

        self.create_event_network(event_network)
        occupant = docker(
            "container", "create", "--network", event_network, "--read-only",
            "--label", f"{TEST_LABEL}={self.host.project}", "--entrypoint", "/bin/sh",
            self.host.image, "-c", "sleep 300",
        ).decode().strip()
        try:
            docker("container", "start", occupant)
            self.assert_event_network_refused(event_network)
            self.assertTrue(object_inspect("container", occupant)["State"]["Running"])
        finally:
            docker("container", "rm", "--force", occupant)

        self.host = replace(self.host, event_network=event_network)
        stack = Stack(self.host)
        stack.prepare()
        self.assert_compose_topology()
        self.assertEqual(set(self.running_services()), {"mail-link"})

        mailcow = MailcowRegistration(client_id="upstream", client_secret="fictional-secret")
        Registration.generate(self.host, mailcow).install(stack)
        stack.start()
        running = self.running_services()
        self.assertEqual(set(running), {"ponsonby", "mcp", "sign-in", "mail-link", "event-delivery"})
        for name, container in running.items():
            with self.subTest(service=name):
                self.assertEqual(container["State"]["Health"]["Status"], "healthy")
        self.assert_running_event_boundary(running, event_network)
        self.assert_operator_trial_lifecycle(running)
        self.assertEqual(json.loads(self.compose("run", "--rm", "--no-deps", "owner", "doctor-local")),
                         NO_INSTALLED_GRANTS)

        isolated_services = {"mcp", "sign-in", "event-delivery"}
        compose_path = self.host.directory / "compose.yaml"
        compose_bytes = compose_path.read_bytes()
        compose_stat = compose_path.stat()
        project_volumes = self.docker_volume_names() & set(self.volume_names.values())
        volumes = {name: object_inspect("volume", name) for name in project_volumes}
        container_ids = [container["Id"] for container in running.values()]

        stack._stop_connections(isolated_services)

        self.assertCountEqual(self.project_containers(), container_ids)
        for service, previous in running.items():
            with self.subTest(service=service):
                current = object_inspect("container", previous["Id"])
                state = current["State"]
                self.assertCountEqual(current["Mounts"], previous["Mounts"])
                self.assertEqual(state["StartedAt"], previous["State"]["StartedAt"])
                if service in isolated_services:
                    self.assertEqual(state["Status"], "exited")
                    self.assertFalse(state["Running"])
                else:
                    self.assertEqual(state["Status"], "running")
                    self.assertTrue(state["Running"])
                    self.assertEqual(state["Health"]["Status"], "healthy")
        self.assertTrue(compose_path.read_bytes() == compose_bytes, "isolation changed Compose configuration")
        self.assertEqual(compose_path.stat().st_ino, compose_stat.st_ino)
        self.assertEqual(compose_path.stat().st_mtime_ns, compose_stat.st_mtime_ns)
        self.assertEqual(self.docker_volume_names() & set(self.volume_names.values()), project_volumes)
        for name, volume in volumes.items():
            with self.subTest(volume=name):
                current = object_inspect("volume", name)
                for field in ("Name", "CreatedAt", "Driver", "Labels", "Mountpoint", "Options", "Scope"):
                    self.assertEqual(current.get(field), volume.get(field), field)

    def enroll_advanced_wizard(self):
        code = secrets.token_urlsafe(24)
        captured = io.StringIO()
        failures = []
        stages = {}

        def observe(owner, method, label):
            original = getattr(owner, method)

            def call(*args, **kwargs):
                stages[label] = "entered"
                result = original(*args, **kwargs)
                stages[label] = "completed"
                return result

            return patch.object(owner, method, call)

        # The native enrollment test verifies provider TLS. Bypass only that check here so the
        # actual browser, installation and Compose startup can run on isolated Docker networks.
        with (
            redirect_stdout(captured), redirect_stderr(captured),
            patch.object(Registration, "check", autospec=True) as provider_check,
            observe(Stack, "prepare", "stack preparation"),
            observe(Registration, "install", "registration installation"),
            observe(Stack, "run_private", "private helper"),
            observe(Stack, "activate_mailbox_owners", "mailbox owner activation"),
            observe(Stack, "start", "stack startup"),
            open_wizard(self.host, code, port=0, lifetime=60) as server,
        ):
            self.assertEqual(server.server_address[0], "127.0.0.1")

            def serve():
                try:
                    server.serve()
                except Exception as error:
                    failures.append(type(error).__name__)

            worker = Thread(target=serve, daemon=True)
            worker.start()
            try:
                status, headers, body = post_wizard(server.server_address, "/unlock", {"code": code})
                self.assertEqual(status, 200)
                fields = Page(body).fields("token")
                self.assertEqual(len(fields), 1)
                self.assertTrue(fields[0].get("value"))
                cookie = headers.get("Set-Cookie", "").split(";", 1)[0] or None
                form = {
                    **REGISTRATION_FIELDS, "token": fields[0]["value"], "mailcow": self.host.mailcow,
                    "history_unlimited": "on", "zone": "America/Los_Angeles",
                }
                status, _, _ = post_wizard(server.server_address, "/install", form, cookie=cookie)
                if status >= 400:
                    progress = ", ".join(f"{label} {state}" for label, state in stages.items())
                    self.fail(f"enrollment HTTP {status} ({progress or 'no enrollment operation entered'})")
                worker.join(timeout=10)
                self.assertTrue(server.completed, "the advanced wizard did not install and start the stack")
                provider_check.assert_called_once()
            finally:
                worker.join(timeout=65)
                self.assertFalse(worker.is_alive(), "the advanced Docker wizard did not stop")
                self.assertEqual(failures, [])

    def test_advanced_wizard_installs_task_storage_on_docker(self):
        with record_docker_runs(first_install_stack) as runs:
            self.enroll_advanced_wizard()
        self.assert_mailbox_owner_helper(runs, "activate-mailbox-owners", writable=("sessions",))
        self.assert_compose_topology()
        self.assert_volume_permissions({**VOLUMES, **TASK_VOLUMES})
        compose = json.loads(self.compose("--profile", "*", "config", "--format", "json"))
        running = self.running_services()
        self.assertEqual(set(running), {"ponsonby", "mcp", "sign-in", "mail-link"})
        for name, container in running.items():
            with self.subTest(service=name):
                self.assertEqual(container["State"]["Health"]["Status"], "healthy")
        for suffix in TASK_VOLUMES:
            target = f"/var/lib/ponsonby/{suffix}"
            expected_name = self.volume_names[suffix]
            for service, definition in compose["services"].items():
                with self.subTest(volume=suffix, service=service):
                    mounts = [mount for mount in definition.get("volumes", []) if mount["target"] == target]
                    if service not in {"owner", "ponsonby"}:
                        self.assertEqual(mounts, [])
                        continue
                    self.assertEqual(len(mounts), 1)
                    self.assertEqual(mounts[0]["type"], "volume")
                    self.assertEqual(compose["volumes"][mounts[0]["source"]]["name"], expected_name)
                    self.assertIs(mounts[0].get("read_only", False), service == "owner")
            actual = [mount for mount in running["ponsonby"]["Mounts"] if mount["Destination"] == target]
            self.assertEqual(len(actual), 1)
            self.assertEqual(actual[0]["Name"], expected_name)
            self.assertIs(actual[0]["RW"], True)

        command = r"""
set -eu
for path in /var/lib/ponsonby/task-state /var/lib/ponsonby/task-anchor; do
    awk -v path="$path" '$5 == path && $6 ~ /(^|,)ro(,|$)/ {found=1} END {exit !found}' /proc/self/mountinfo
    test -n "$(ls -A "$path")"
done
cat /var/lib/ponsonby/config/account-calendars.json
"""
        policy = json.loads(self.compose("run", "--rm", "--no-deps", "--entrypoint", "/bin/sh", "owner", "-c", command))
        self.assertEqual(policy["davHistoryDays"], 0)
        self.assertEqual(policy["zone"], "America/Los_Angeles")
        self.assertTrue(policy["storeId"])
        for name in ("availability", "details", "location", "write", "allowCreation",
                     "taskRead", "taskWrite", "taskDelete"):
            self.assertIs(policy[name], True, name)
        self.assertEqual(json.loads(self.compose("run", "--rm", "--no-deps", "owner", "doctor-local")),
                         NO_INSTALLED_GRANTS)

        self.assert_installed_owner_helpers(calendar=True)

    def test_advanced_fresh_activation_with_external_key(self):
        key = self.host.directory.parent / "external-installation.key"
        self.write_external_key(key, secrets.token_bytes(32), mode=0o600)
        self.host = replace(self.host, installation_key_file=key)
        with record_docker_runs(first_install_stack) as runs:
            self.enroll_advanced_wizard()
        self.assert_mailbox_owner_helper(runs, "activate-mailbox-owners", writable=("sessions",))
        roles = {role: permissions for role, permissions in VOLUMES.items() if role != "key"}
        self.assert_volume_permissions(roles | TASK_VOLUMES)
        self.assert_external_key_on_reader(key)

    def enroll_release_wizard(self, source):
        script = """\
from pathlib import Path
import sys

directory, project, image = sys.argv[1:]
sys.path.insert(0, str(Path.cwd() / "tests"))
import check_first_stack as release

release.DOCKER_IMAGE = image
fixture = release.DockerStackTests()
fixture.host = release.host_choices(Path(directory), project, image)
fixture.enroll_advanced_wizard()
"""
        completed = subprocess.run(
            (sys.executable, "-I", "-B", "-c", script, self.host.directory, self.host.project, self.host.image),
            cwd=source, capture_output=True, timeout=260, check=False,
        )
        self.assertEqual(completed.returncode, 0, "the release wizard could not enroll its fixture")

    def test_upgrade_owner_helpers_on_release_storage(self):
        if not PREVIOUS_RELEASES:
            self.skipTest("pass --previous-image and --previous-source for a release")
        installed = self.installed_module()
        original = self.host
        for index, (image, source_checkout) in enumerate(PREVIOUS_RELEASES, start=1):
            with self.subTest(release_image=image):
                release = object_inspect("image", image)
                self.assertTrue((release["Id"], release["Os"], release["Architecture"]) == (image, "linux", "amd64"),
                                "the previous image must be the requested Linux AMD64 image")
                labels = release["Config"].get("Labels") or {}
                revision = labels.get("org.opencontainers.image.revision")
                self.assertTrue(isinstance(revision, str) and re.fullmatch(r"[0-9a-f]{40}", revision) is not None,
                                "the previous image must declare a full source revision")
                self.assertTrue(release_checkout_matches(source_checkout, revision),
                                "the previous source checkout must match the previous image revision")
                self.host = replace(original, directory=original.directory.with_name(f"release-{index}"), image=image)
                try:
                    self.enroll_release_wizard(source_checkout)
                    self.assert_volume_permissions(VOLUMES | TASK_VOLUMES)
                    run = self.running_services()["sign-in"]["Config"]["Labels"][INSTALL_RUN_LABEL]
                    source_host = replace(self.host, calendar_storage=True)
                    source = installed.InstalledProject(source_host, run)
                    target = installed.InstalledProject(replace(source_host, image=original.image), run)
                    source.check_image()
                    target.check_image()

                    self.assert_installed_owner_status(installed, source)
                    self.compose("stop")
                    self.assertEqual(self.running_services(), {})
                    source_checks = self.assert_offline_owner_checks(installed, source)
                    target_checks = self.assert_offline_owner_checks(installed, target)
                    self.assertTrue(source_checks == target_checks,
                                    "the candidate must preserve the offline owner check results")
                    self.assert_stopped_owner_activation(installed, target)
                finally:
                    self.remove_project_containers()
                    self.remove_volumes()

    def test_abort_before_activation_stops_only_the_owned_relay(self):
        outsider = docker(
            "container", "create", "--network", self.host.mail_network,
            "--label", f"{TEST_LABEL}={self.host.project}", "--entrypoint", "/bin/sh",
            self.host.image, "-c", "sleep 300",
        ).decode().strip()
        self.addCleanup(docker, "container", "rm", "--force", outsider)
        docker("container", "start", outsider)

        stack = Stack(self.host)
        stack.prepare()
        self.assertEqual(set(self.running_services()), {"mail-link"})
        stack.stop_link()
        self.assertEqual(self.running_services(), {})
        self.assertTrue(object_inspect("container", outsider)["State"]["Running"])

    def test_activation_refuses_recreated_proxy_network(self):
        unrelated_network = self.host.proxy_network
        unrelated_id = object_inspect("network", unrelated_network)["Id"]
        outsider = docker(
            "container", "create", "--network", unrelated_id,
            "--label", f"{TEST_LABEL}={self.host.project}", "--entrypoint", "/bin/sh",
            self.host.image, "-c", "sleep 300",
        ).decode().strip()
        self.addCleanup(docker, "container", "rm", "--force", outsider)
        docker("container", "start", outsider)

        proxy_network = f"{self.host.project}-reviewed-proxy"
        self.host = replace(self.host, proxy_network=proxy_network)
        reviewed_cleanup = self.network_cleanup.enter_context(ExitStack())
        reviewed_id = docker(
            "network", "create", "--internal", "--label", f"{TEST_LABEL}={self.host.project}", proxy_network,
        ).decode().strip()
        reviewed_cleanup.callback(docker, "network", "rm", reviewed_id)
        stack = Stack(self.host)
        stack.prepare()
        try:
            mailcow = MailcowRegistration(client_id="upstream", client_secret="fictional-secret")
            Registration.generate(self.host, mailcow).install(stack)
            self.assertEqual(json.loads(self.compose("run", "--rm", "--no-deps", "owner", "doctor-local")),
                             NO_INSTALLED_GRANTS)
            self.assertEqual(set(self.running_services()), {"mail-link"})
            self.assertFalse(object_inspect("network", reviewed_id)["Containers"])
            docker("network", "rm", reviewed_id)
            reviewed_cleanup.pop_all()
            self.create_network(proxy_network, "--internal")
            replacement_id = object_inspect("network", proxy_network)["Id"]
            self.assertNotEqual(replacement_id, reviewed_id)

            with self.assertRaises(SetupError):
                stack.start()
            self.assertLessEqual(set(self.running_services()), {"mail-link"})
        finally:
            stack.stop_link()

        self.assertEqual(self.running_services(), {})
        self.assertFalse(object_inspect("network", replacement_id)["Containers"])
        unrelated = object_inspect("container", outsider)
        self.assertTrue(unrelated["State"]["Running"])
        self.assertEqual(unrelated["NetworkSettings"]["Networks"][unrelated_network]["NetworkID"], unrelated_id)


if __name__ == "__main__":
    parser = ArgumentParser(add_help=False)
    parser.add_argument("--docker", action="store_true")
    parser.add_argument("--image")
    parser.add_argument("--previous-image", action="append", default=[])
    parser.add_argument("--previous-source", type=Path, action="append", default=[])
    options, unittest_arguments = parser.parse_known_args()
    if options.docker:
        if options.image is None or not re.fullmatch(r"sha256:[0-9a-f]{64}", options.image):
            parser.error("--docker requires --image sha256:<64 lowercase hex> for a local candidate")
        if any(not re.fullmatch(r"sha256:[0-9a-f]{64}", image) for image in options.previous_image):
            parser.error("--previous-image requires sha256:<64 lowercase hex> for a local release")
        if len(set(options.previous_image + [options.image])) != len(options.previous_image) + 1:
            parser.error("the candidate and previous images must have distinct IDs")
        if len(options.previous_image) != len(options.previous_source):
            parser.error("use one --previous-source for each --previous-image")
        if any(not source.is_absolute() or not (source / "tests" / "check_first_stack.py").is_file()
               for source in options.previous_source):
            parser.error("--previous-source requires an absolute release checkout with the first-stack fixture")
        DOCKER_IMAGE = options.image
        PREVIOUS_RELEASES = tuple(zip(options.previous_image, options.previous_source, strict=True))
    elif options.image is not None or options.previous_image or options.previous_source:
        parser.error("--image, --previous-image and --previous-source are only valid with --docker")
    unittest.main(argv=[sys.argv[0], *unittest_arguments])
