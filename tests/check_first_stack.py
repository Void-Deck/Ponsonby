"""Exercise the fresh-only installer contract with an optional local Linux AMD64 image."""

from argparse import ArgumentParser
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from dataclasses import FrozenInstanceError, replace
from http.client import HTTPConnection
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

from check_setup_browser import Page, REGISTRATION_FIELDS
from first_install.enrollment import CheckFailed, CheckStage, MailcowRegistration, Registration
from first_install.stack import Host, SetupError, Stack
from first_install.wizard import open_wizard


PREVIOUS_RELEASE_IMAGE = (
    "ghcr.io/void-deck/ponsonby-server@"
    "sha256:86c0bdd2af11a3755fb1672fb881948e34bb328a21124f23250e92e41b1cd949"
)
LOCAL_IMAGE = "sha256:" + "a" * 64
PUBLISHED_IMAGE = "ghcr.io/void-deck/ponsonby-server@sha256:" + "b" * 64
DOCKER_IMAGE = None
PROJECT_LABEL = "com.docker.compose.project"
SERVICE_LABEL = "com.docker.compose.service"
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


def docker(*arguments, directory=None, environment=None, timeout=180):
    command = ("docker", *arguments)
    result = subprocess.run(command, cwd=directory, env=environment, capture_output=True,
                            timeout=timeout, check=False)
    if result.returncode:
        raise RuntimeError(f"{command[:3]} failed with exit {result.returncode}")
    return result.stdout


def object_inspect(kind, identifier):
    return json.loads(docker(kind, "inspect", identifier))[0]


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
                "/.well-known/oauth-authorization-server", "/authorize", "/callback", "/token", "/revoke",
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
        doctor = {"listEnabled": True, "plainTextBody": True}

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

        mailcow = MailcowRegistration(client_id="upstream", client_secret="fictional-secret",
                                      listing=True, body=True)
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
        registration.install(stack)
        stack.start()

        running = self.running_services()
        self.assertNotIn("owner", running)
        for name in ("ponsonby", "mcp", "sign-in", "mail-link"):
            self.assertEqual(running[name]["State"]["Health"]["Status"], "healthy")
        self.assertEqual(json.loads(self.compose("run", "--rm", "--no-deps", "owner", "doctor-local")),
                         {"listEnabled": True, "plainTextBody": True})

        stack.stop_link()
        after_stop = self.running_services()
        self.assertEqual({name: item["Id"] for name, item in after_stop.items()},
                         {name: item["Id"] for name, item in running.items()})
        self.assert_direct_event_overlay(after_stop)

    def test_offline_key_verification_refuses_a_second_mount_of_the_managed_key(self):
        stack = Stack(self.host)
        stack.prepare()
        mailcow = MailcowRegistration(client_id="upstream", client_secret="fictional-secret",
                                      listing=True, body=True)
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

        mailcow = MailcowRegistration(client_id="upstream", client_secret="fictional-secret",
                                      listing=True, body=True)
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
                         {"listEnabled": True, "plainTextBody": True})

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

        # The native enrollment test verifies provider TLS. Bypass only that check here so the
        # actual browser, installation and Compose startup can run on isolated Docker networks.
        with redirect_stdout(captured), redirect_stderr(captured), patch.object(
            Registration, "check", autospec=True,
        ) as provider_check, open_wizard(self.host, code, port=0, lifetime=60) as server:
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
                    "listing": "on", "preview": "on", "search": "on", "create_calendar": "on",
                    "task_read": "on", "task_write": "on", "history_unlimited": "on",
                }
                status, _, _ = post_wizard(server.server_address, "/install", form, cookie=cookie)
                self.assertLess(status, 400)
                worker.join(timeout=10)
                self.assertTrue(server.completed, "the advanced wizard did not install and start the stack")
                provider_check.assert_called_once()
            finally:
                worker.join(timeout=65)
                self.assertFalse(worker.is_alive(), "the advanced Docker wizard did not stop")
                self.assertEqual(failures, [])

    def test_advanced_wizard_installs_task_storage_on_docker(self):
        self.enroll_advanced_wizard()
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
        self.assertIs(policy["allowCreation"], True)
        self.assertIs(policy["taskRead"], True)
        self.assertIs(policy["taskWrite"], True)
        self.assertEqual(policy["davHistoryDays"], 0)
        self.assertTrue(policy["storeId"])
        for name in ("availability", "details", "location", "write", "taskDelete"):
            self.assertIs(policy[name], False, name)
        self.assertEqual(json.loads(self.compose("run", "--rm", "--no-deps", "owner", "doctor-local")),
                         {"listEnabled": True, "plainTextBody": False})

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
            mailcow = MailcowRegistration(client_id="upstream", client_secret="fictional-secret",
                                          listing=True, body=True)
            Registration.generate(self.host, mailcow).install(stack)
            self.assertEqual(json.loads(self.compose("run", "--rm", "--no-deps", "owner", "doctor-local")),
                             {"listEnabled": True, "plainTextBody": True})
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
    options, unittest_arguments = parser.parse_known_args()
    if options.docker:
        if options.image is None or not re.fullmatch(r"sha256:[0-9a-f]{64}", options.image):
            parser.error("--docker requires --image sha256:<64 lowercase hex> for a local candidate")
        DOCKER_IMAGE = options.image
    elif options.image is not None:
        parser.error("--image is only valid with --docker")
    unittest.main(argv=[sys.argv[0], *unittest_arguments])
