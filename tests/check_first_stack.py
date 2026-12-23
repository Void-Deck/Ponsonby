"""Exercise the fresh-only installer contract with an optional local Linux AMD64 image."""

from argparse import ArgumentParser
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import FrozenInstanceError, replace
import io
import json
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy"))

from first_install.enrollment import MailcowRegistration, Registration
from first_install.stack import Host, SetupError, Stack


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


def docker(*arguments, directory=None):
    command = ("docker", *arguments)
    result = subprocess.run(command, cwd=directory, capture_output=True, timeout=180, check=False)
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
        self.volume_names = {suffix: f"{project}_{suffix}" for suffix in VOLUMES}

        self.assertEqual(self.project_containers(), [])
        self.assertFalse(set(self.volume_names.values()) & self.docker_volume_names())
        for name in (self.host.proxy_network, self.host.mail_network):
            network = docker("network", "create", "--internal", "--label", f"{TEST_LABEL}={project}", name)
            self.addCleanup(docker, "network", "rm", network.decode().strip())
        # Initial absence and a random project name bind cleanup to this test's exact resources.
        self.addCleanup(self.remove_volumes)
        self.addCleanup(self.remove_project_containers)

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

    def assert_volume_permissions(self):
        existing = self.docker_volume_names()
        mounts = []
        for suffix, name in self.volume_names.items():
            self.assertIn(name, existing)
            mounts.extend(("--mount", f"type=volume,src={name},dst=/inspect/{suffix},readonly"))
        script = 'for mount in "$@"; do stat -c "%u:%g:%a" "$mount" || exit; done'
        permissions = docker(
            "run", "--rm", "--network", "none", "--read-only", "--user", "0:0",
            "--label", f"{PROJECT_LABEL}={self.host.project}", *mounts,
            "--entrypoint", "/bin/sh", self.host.image, "-c", script, "inspect-volumes",
            *(f"/inspect/{suffix}" for suffix in VOLUMES),
        ).decode().splitlines()
        self.assertEqual(dict(zip(VOLUMES, permissions, strict=True)), VOLUMES)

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
        with self.assertRaises(SetupError):
            Registration.generate(self.host, mailcow).check(stack)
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
