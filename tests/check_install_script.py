"""Offline acceptance tests for the piped Ponsonby setup launcher."""

import copy
import errno
import hashlib
import io
import json
import math
import os
import pty
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from html.parser import HTMLParser
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[1]
LAUNCHER = REPOSITORY / "setup/install.sh"
BOOTSTRAP_URL = "https://void-deck.github.io/Ponsonby/install.sh"
SHORT_INSTALL_COMMAND = f"curl -qfsS {BOOTSTRAP_URL} | sh"
DOCUMENTED_RELEASE = "v0.3.1"
PINNED_INSTALL_COMMAND = f"{SHORT_INSTALL_COMMAND} -s -- --release {DOCUMENTED_RELEASE}"
PINNED_UPGRADE_COMMAND = f"{PINNED_INSTALL_COMMAND} -- upgrade --directory /srv/ponsonby"
BOOTSTRAP_COMMAND = (
    f'(setup=$(curl -qfsS {BOOTSTRAP_URL}) && [ -n "$setup" ] && sh -c "$setup")'
)
REPOSITORY_API = "https://api.github.com/repos/Void-Deck/Ponsonby"
API = f"{REPOSITORY_API}/releases"
DEVELOPMENT_WORKFLOW_PATH = ".github/workflows/publish-image.yml"
DEVELOPMENT_RUNS = (
    f"{REPOSITORY_API}/actions/workflows/publish-image.yml/runs"
    "?branch=main&event=workflow_run&status=success&per_page=10"
)
DEVELOPMENT_PACKAGE_JOB = "Package the development installer"
VERSIONED_INSTALLER_JOB = "Publish the versioned installer"
REPOSITORY_ID = 1507871327
DOWNLOAD = "https://github.com/Void-Deck/Ponsonby/releases/download"
TAG = "v1.2.3"
INSTALLER = rb"""#!/bin/sh
printf ran > "$INSTALL_TEST_EXECUTION"
if [ "$INSTALL_TEST_GUIDED" = yes ]; then
    printf 'Fixture question? '
    IFS= read -r answer || exit 73
    printf 'Fixture received <%s>\n' "$answer"
fi
exec "$INSTALL_TEST_PYTHON" -c '
import json, os, sys
json.dump({"argv": sys.argv[1:], "cwd": os.getcwd()}, sys.stdout)
sys.stdout.write("\n")
sys.exit(int(os.environ["INSTALL_TEST_STATUS"]))
' "$@"
"""
CHECKSUMS = hashlib.sha256(INSTALLER).hexdigest().encode() + b"  ponsonby-setup\n"

CURL_DOUBLE = r"""
import json
import os
import stat
import sys
from pathlib import Path

arguments = sys.argv[1:]
fixture = Path(os.environ["INSTALL_TEST_FIXTURE"])
urls = [argument for argument in arguments if argument.startswith(("https://", "http://"))]
url = urls[0] if len(urls) == 1 else None
if url == os.environ["INSTALL_TEST_BOOTSTRAP_URL"]:
    (fixture / "bootstrap-requests").write_text(json.dumps(arguments))
    response = os.environ["INSTALL_TEST_BOOTSTRAP_RESPONSE"]
    if response == "partial":
        sys.stdout.buffer.write(b"first() { :; }\nsecond() { :; }\n")
        sys.exit(18)
    if response == "failed":
        sys.stdout.buffer.write(b'printf ran > "$INSTALL_TEST_EXECUTION"\n')
        sys.exit(18)
    if response == "empty":
        sys.exit(0)
    if response == "truncated":
        launcher = Path(os.environ["INSTALL_TEST_LAUNCHER"]).read_bytes()
        sys.stdout.buffer.write(launcher.rstrip()[:-1])
        sys.exit(18)
    sys.stdout.buffer.write(Path(os.environ["INSTALL_TEST_LAUNCHER"]).read_bytes())
    sys.exit(0)
output = None
for index, argument in enumerate(arguments):
    if argument in ("--output", "-o") and index + 1 < len(arguments):
        output = Path(arguments[index + 1])
    elif argument.startswith("--output="):
        output = Path(argument.split("=", 1)[1])
    elif argument.startswith("-o") and len(argument) > 2:
        output = Path(argument[2:])
with (fixture / "requests").open("a") as requests:
    parent = output.parent if output is not None else None
    requests.write(json.dumps({
        "url": url,
        "argv": arguments,
        "parent": str(parent.resolve()) if parent is not None else None,
        "mode": stat.S_IMODE(parent.stat().st_mode) if parent is not None else None,
    }) + "\n")
response = json.loads((fixture / "responses.json").read_text()).get(url)
if response is None or output is None:
    sys.exit(22)
if response["file"] is not None:
    output.write_bytes((fixture / response["file"]).read_bytes())
sys.exit(response["status"])
"""

SSH_DOUBLE = r"""
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

arguments = sys.argv[1:]
fixture = Path(os.environ["INSTALL_TEST_FIXTURE"])
home = fixture / "remote home"
remote_tmp = fixture / "remote tmp"
options = arguments[:-2]
terminal = "-t" in options or "-tt" in options
lose_response = not terminal and os.environ.get("INSTALL_TEST_SSH_LOSE_RESPONSE") == "yes"
if lose_response:
    print("Fixture SSH transfer started.", file=sys.stderr, flush=True)
request = {
    "destination": arguments[-2],
    "terminal": terminal,
    "stdin_tty": os.isatty(0),
}
payload = None if terminal else sys.stdin.buffer.read()
if payload is not None:
    request["sha256"] = hashlib.sha256(payload).hexdigest()
with (fixture / "ssh-requests").open("a") as log:
    log.write(json.dumps(request) + "\n")
environment = dict(os.environ, HOME=str(home), TMPDIR=str(remote_tmp), INSTALL_TEST_OS="Linux")
result = subprocess.run(
    ["/bin/sh", "-c", arguments[-1]],
    input=payload,
    stdout=subprocess.DEVNULL if lose_response else None,
    cwd=home,
    env=environment,
    check=False,
)
if lose_response and result.returncode == 0:
    (fixture / "ssh-response-lost").touch()
    sys.exit(255)
if payload is not None and os.environ["INSTALL_TEST_SSH_TAMPER"] == "yes" and result.returncode == 0:
    staged = [
        entry
        for root in (home, remote_tmp)
        for entry in root.rglob("*")
        if entry.is_file() and entry.read_bytes() == payload
    ]
    if len(staged) != 1:
        sys.exit(96)
    with staged[0].open("ab") as installer:
        installer.write(b"\n# changed in remote staging\n")
    (fixture / "ssh-tampered").touch()
sys.exit(result.returncode)
"""

SSH_INSTALLER = b"""#!/usr/bin/env python3
# Fictional installer payload with UTF-8 bytes: \xc3\xa9
import json
import os
import stat
import sys
from pathlib import Path

installer = Path(sys.argv[0]).resolve(strict=True)
Path(os.environ["INSTALL_TEST_EXECUTION"]).write_text(json.dumps({
    "argv": sys.argv[1:],
    "stdin_tty": os.isatty(0),
    "path": str(installer),
    "mode": stat.S_IMODE(installer.stat().st_mode),
    "parent_mode": stat.S_IMODE(installer.parent.stat().st_mode),
}))
print("Fixture question? ", end="", flush=True)
answer = sys.stdin.readline().rstrip("\\n")
print(f"Fixture received <{answer}>")
sys.exit(int(os.environ["INSTALL_TEST_STATUS"]))
"""


CONTROL_TTY = """
import fcntl
import os
import sys
import termios

fcntl.ioctl(sys.stdout.fileno(), termios.TIOCSCTTY, 0)
os.execv("/bin/bash", ["bash", "-c", *sys.argv[1:]])
"""


class CodeText(HTMLParser):
    def __init__(self):
        super().__init__()
        self.blocks = []
        self.current = None

    def handle_starttag(self, tag, attrs):
        if tag == "code":
            self.current = []

    def handle_data(self, data):
        if self.current is not None:
            self.current.append(data)

    def handle_endtag(self, tag):
        if tag == "code" and self.current is not None:
            self.blocks.append("".join(self.current).strip())
            self.current = None


def asset(name, data):
    return {
        "name": name,
        "state": "uploaded",
        "size": len(data),
        "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
        "browser_download_url": "https://example.invalid/untrusted/" + name,
    }


def development_run(number, attempt=1):
    return {
        "id": 8000 + number,
        "run_number": number,
        "run_attempt": attempt,
        "check_suite_id": 12000 + number,
        "workflow_id": 464723409,
        "repository": {"id": REPOSITORY_ID},
        "head_repository": {"id": REPOSITORY_ID},
        "path": DEVELOPMENT_WORKFLOW_PATH,
        "event": "workflow_run",
        "head_branch": "main",
        "head_sha": hashlib.sha256(str(number).encode()).hexdigest()[:40],
        "status": "completed",
        "conclusion": "success",
    }


def development_jobs(run, *, versioned=False):
    jobs = [
        ("Publish the tested image to GHCR", "success"),
        (DEVELOPMENT_PACKAGE_JOB, "skipped" if versioned else "success"),
        (VERSIONED_INSTALLER_JOB, "success" if versioned else "skipped"),
    ]
    return [
        {
            "id": run["id"] * 10 + index,
            "name": name,
            "status": "completed",
            "conclusion": conclusion,
            "run_id": run["id"],
            "run_attempt": run["run_attempt"],
            "head_branch": run["head_branch"],
            "head_sha": run["head_sha"],
        }
        for index, (name, conclusion) in enumerate(jobs)
    ]


def development_artifact(run, archive, *, artifact_id=None):
    return {
        "id": artifact_id if artifact_id is not None else 16000 + run["run_number"],
        "name": f"ponsonby-setup-linux-amd64-{run['head_sha']}-{run['run_attempt']}",
        "expired": False,
        "size_in_bytes": len(archive),
        "digest": "sha256:" + hashlib.sha256(archive).hexdigest(),
        "archive_download_url": "https://example.invalid/unused-authenticated-download",
        "workflow_run": {
            "id": run["id"],
            "head_sha": run["head_sha"],
            "head_branch": run["head_branch"],
            "repository_id": REPOSITORY_ID,
            "head_repository_id": REPOSITORY_ID,
        },
    }


def development_archive(entries=None):
    if entries is None:
        entries = [("ponsonby-setup", INSTALLER), ("SHA256SUMS", CHECKSUMS)]
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        for name, contents in entries:
            if isinstance(name, str):
                entry = zipfile.ZipInfo(name)
                entry.create_system = 3
                entry.external_attr = (stat.S_IFREG | 0o644) << 16
            else:
                entry = name
            archive.writestr(entry, contents, compress_type=zipfile.ZIP_DEFLATED)
    return data.getvalue()


def curl_option(arguments, *names):
    for index, argument in enumerate(arguments):
        if argument in names and index + 1 < len(arguments):
            return arguments[index + 1]
        for name in names:
            if argument.startswith(name + "="):
                return argument.split("=", 1)[1]
    raise AssertionError(f"curl did not set {names}")


class InstallScriptTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="ponsonby-launcher-test-")
        self.addCleanup(temporary.cleanup)
        self.fixture = Path(temporary.name).resolve()
        self.cwd = self.fixture / "original working directory"
        self.tmp = self.fixture / "downloads with spaces"
        self.bin = self.fixture / "bin"
        for directory in (self.cwd, self.tmp, self.bin):
            directory.mkdir()
        self.existing = self.tmp / "preexisting"
        self.existing.write_text("leave this alone\n")
        self.execution = self.fixture / "executed"
        self.environment = {
            "PATH": str(self.bin) + os.pathsep + os.defpath,
            "HOME": str(self.fixture),
            "TMPDIR": str(self.tmp),
            "LC_ALL": "C",
            "https_proxy": "http://127.0.0.1:1",
            "http_proxy": "http://127.0.0.1:1",
            "INSTALL_TEST_FIXTURE": str(self.fixture),
            "INSTALL_TEST_BOOTSTRAP_URL": BOOTSTRAP_URL,
            "INSTALL_TEST_BOOTSTRAP_RESPONSE": "success",
            "INSTALL_TEST_LAUNCHER": str(LAUNCHER),
            "INSTALL_TEST_EXECUTION": str(self.execution),
            "INSTALL_TEST_PYTHON": sys.executable,
            "INSTALL_TEST_GUIDED": "no",
            "INSTALL_TEST_STATUS": "0",
            "INSTALL_TEST_OS": "Linux",
            "INSTALL_TEST_ARCH": "x86_64",
        }
        (self.bin / "uname").write_text(
            '#!/bin/sh\n'
            'case "$1" in\n'
            '    -s) printf "%s\\n" "$INSTALL_TEST_OS" ;;\n'
            '    -m) printf "%s\\n" "$INSTALL_TEST_ARCH" ;;\n'
            '    *) exit 2 ;;\n'
            'esac\n'
        )
        (self.bin / "curl").write_text("#!/usr/bin/env python3\n" + CURL_DOUBLE)
        for command in self.bin.iterdir():
            command.chmod(0o755)
        (self.bin / "python3").symlink_to(sys.executable)
        self.release = {
            "tag_name": TAG,
            "draft": False,
            "prerelease": False,
            "assets": [asset("ponsonby-setup", INSTALLER), asset("SHA256SUMS", CHECKSUMS)],
        }
        self.responses = {
            f"{API}/latest": {"file": "release.json", "status": 0},
            f"{API}/tags/{TAG}": {"file": "release.json", "status": 0},
            f"{DOWNLOAD}/{TAG}/ponsonby-setup": {"file": "installer", "status": 0},
            f"{DOWNLOAD}/{TAG}/SHA256SUMS": {"file": "checksums", "status": 0},
        }
        (self.fixture / "installer").write_bytes(INSTALLER)
        (self.fixture / "checksums").write_bytes(CHECKSUMS)

    def release_fixture(self):
        (self.fixture / "release.json").write_text(json.dumps(self.release))

    def run_launcher(self, *arguments, shell="/bin/sh"):
        (self.fixture / "responses.json").write_text(json.dumps(self.responses))
        return subprocess.run(
            [shell, "-s", "--", *arguments],
            input=LAUNCHER.read_bytes(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=self.cwd,
            env=self.environment,
            start_new_session=True,
            timeout=10,
            check=False,
        )

    def requests(self):
        log = self.fixture / "requests"
        if not log.exists():
            return []
        return [json.loads(line) for line in log.read_text().splitlines()]

    def assert_cleanup(self):
        self.assertEqual(list(self.tmp.iterdir()), [self.existing])
        self.assertEqual(self.existing.read_text(), "leave this alone\n")

    def assert_verified_downloads(self, metadata_url, *, tag=TAG):
        requests = self.requests()
        self.assertTrue(requests)
        self.assertEqual(requests[0]["url"], metadata_url)
        self.assertCountEqual(
            [request["url"] for request in requests[1:]],
            [f"{DOWNLOAD}/{tag}/ponsonby-setup", f"{DOWNLOAD}/{tag}/SHA256SUMS"],
        )
        self.assert_private_https_requests(requests)

    def assert_private_https_requests(self, requests):
        for request in requests:
            arguments = request["argv"]
            self.assertEqual(arguments[0], "-q")
            self.assertEqual(curl_option(arguments, "--proto"), "=https")
            self.assertEqual(curl_option(arguments, "--proto-redir"), "=https")
            timeout = float(curl_option(arguments, "--max-time", "-m"))
            self.assertTrue(math.isfinite(timeout) and timeout > 0)
            self.assertTrue(Path(request["parent"]).is_relative_to(self.tmp))
            self.assertNotEqual(Path(request["parent"]), self.tmp)
            self.assertEqual(request["mode"] & 0o077, 0)

    def assert_refused(self, *arguments, metadata_requested=True):
        self.execution.unlink(missing_ok=True)
        (self.fixture / "requests").unlink(missing_ok=True)
        result = self.run_launcher(*arguments)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.stdout, b"")
        self.assertFalse(self.execution.exists())
        self.assert_cleanup()
        if metadata_requested:
            self.assertTrue(self.requests(), "launcher refused before contacting the fixture")

    def test_default_release_preserves_literal_arguments_cwd_and_status(self):
        arguments = ["upgrade", "plan", "--directory", "/a path", "", "$(false)", "*"]
        self.release_fixture()
        self.environment["INSTALL_TEST_STATUS"] = "29"
        result = self.run_launcher("--", *arguments)
        self.assertEqual(result.returncode, 29, result.stderr)
        self.assertEqual(
            result.stdout,
            (json.dumps({"argv": arguments, "cwd": str(self.cwd)}) + "\n").encode(),
        )
        self.assert_verified_downloads(f"{API}/latest")
        self.assert_cleanup()

    def test_operator_agent_commands_run_without_a_terminal(self):
        self.release_fixture()
        self.environment["INSTALL_TEST_STATUS"] = "29"
        for operation in ("status", "doctor"):
            with self.subTest(operation=operation):
                (self.fixture / "requests").unlink(missing_ok=True)
                arguments = [operation, "--directory", "/srv/an existing project"]
                result = self.run_launcher("--", *arguments)
                self.assertEqual(result.returncode, 29, result.stderr)
                self.assertEqual(json.loads(result.stdout), {"argv": arguments, "cwd": str(self.cwd)})
                self.assert_verified_downloads(f"{API}/latest")
                self.assert_cleanup()

    def test_explicit_release_under_posix_shells(self):
        self.release_fixture()
        shells = {"/bin/sh"}
        for name in ("dash", "bash"):
            executable = shutil.which(name)
            if executable:
                shells.add(executable)
        for shell in sorted(shells):
            with self.subTest(shell=shell):
                (self.fixture / "requests").unlink(missing_ok=True)
                result = self.run_launcher("--release", TAG, "--", "inspect", shell=shell)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout)["argv"], ["inspect"])
                self.assert_verified_downloads(f"{API}/tags/{TAG}")
                self.assert_cleanup()

    def test_forwards_an_explicit_empty_first_argument_without_a_tty(self):
        self.release_fixture()
        self.environment["INSTALL_TEST_STATUS"] = "29"
        result = self.run_launcher("--", "")
        self.assertEqual(result.returncode, 29, result.stderr)
        self.assertEqual(json.loads(result.stdout)["argv"], [""])
        self.assert_verified_downloads(f"{API}/latest")
        self.assert_cleanup()

    def test_accepts_an_independently_pinned_installer_digest(self):
        self.release_fixture()
        digest = hashlib.sha256(INSTALLER).hexdigest()
        result = self.run_launcher("--sha256", digest, "--", "inspect")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["argv"], ["inspect"])
        self.assert_verified_downloads(f"{API}/latest")
        self.assert_cleanup()

    def test_rejects_a_mismatched_independent_digest_pin(self):
        self.release_fixture()
        self.assert_refused("--sha256", "0" * 64, "--", "inspect")

    def test_rejects_unsupported_os_and_architecture_before_download(self):
        self.release_fixture()
        for name, value in (("INSTALL_TEST_OS", "Darwin"), ("INSTALL_TEST_ARCH", "aarch64")):
            with self.subTest(name=name):
                original = self.environment[name]
                self.environment[name] = value
                try:
                    self.assert_refused("--", "inspect", metadata_requested=False)
                    self.assertEqual(self.requests(), [])
                finally:
                    self.environment[name] = original

    def test_rejects_nonstable_or_mismatched_release_metadata(self):
        original = copy.deepcopy(self.release)
        cases = [
            ("null draft flag", {"draft": None}, ()),
            ("numeric draft flag", {"draft": 0}, ()),
            ("draft", {"draft": True}, ()),
            ("prerelease", {"prerelease": True}, ()),
            ("prerelease tag", {"tag_name": "v1.2.3-rc.1"}, ()),
            ("short tag", {"tag_name": "v1.2"}, ()),
            ("extra component", {"tag_name": "v1.2.3.4"}, ()),
            ("tag with trailing newline", {"tag_name": TAG + "\n"}, ()),
            ("mismatched tag", {"tag_name": "v1.2.4"}, ("--release", TAG)),
        ]
        for label, override, options in cases:
            with self.subTest(label=label):
                self.release = original | override
                self.release_fixture()
                self.assert_refused(*options, "--", "inspect")
                self.assertEqual(len(self.requests()), 1)

    def test_rejects_missing_duplicate_or_invalid_asset_metadata(self):
        original = copy.deepcopy(self.release["assets"])
        cases = [
            ("missing checksum asset", [original[0]]),
            ("duplicate installer", [*original, original[0]]),
            ("duplicate checksum file", [*original, original[1]]),
            ("pending installer", [original[0] | {"state": "new"}, original[1]]),
            ("malformed installer digest", [original[0] | {"digest": "sha256:" + "F" * 64}, original[1]]),
            ("malformed checksum size", [original[0], original[1] | {"size": "82"}]),
        ]
        for label, assets in cases:
            with self.subTest(label=label):
                self.release["assets"] = assets
                self.release_fixture()
                self.assert_refused("--", "inspect")
                self.assertEqual(len(self.requests()), 1)

    def test_rejects_unavailable_or_truncated_release_without_fallback(self):
        (self.fixture / "release.json").write_bytes(b'{"tag_name":')
        for status in (0, 22):
            with self.subTest(curl_status=status):
                self.responses[f"{API}/latest"]["status"] = status
                self.assert_refused("--", "inspect")
                self.assertEqual([request["url"] for request in self.requests()], [f"{API}/latest"])

    def test_unavailable_explicit_release_does_not_fall_back_to_latest(self):
        self.release_fixture()
        self.responses[f"{API}/tags/{TAG}"] = {"file": None, "status": 22}
        self.assert_refused("--release", TAG, "--", "inspect")
        self.assertEqual([request["url"] for request in self.requests()], [f"{API}/tags/{TAG}"])

    def test_rejects_valid_checksum_bytes_with_a_false_metadata_digest(self):
        self.release["assets"][1]["digest"] = "sha256:" + "0" * 64
        self.release_fixture()
        self.assert_refused("--", "inspect")
        self.assertIn(f"{DOWNLOAD}/{TAG}/SHA256SUMS", [r["url"] for r in self.requests()])

    def test_rejects_failed_download_even_when_output_bytes_are_complete(self):
        self.release_fixture()
        for name in ("ponsonby-setup", "SHA256SUMS"):
            with self.subTest(asset=name):
                response = self.responses[f"{DOWNLOAD}/{TAG}/{name}"]
                response["status"] = 18
                try:
                    self.assert_refused("--", "inspect")
                    self.assertIn(f"{DOWNLOAD}/{TAG}/{name}", [r["url"] for r in self.requests()])
                finally:
                    response["status"] = 0

    def test_rejects_truncated_installer_and_same_size_corruption(self):
        self.release_fixture()
        for contents in (INSTALLER[:-1], b"X" + INSTALLER[1:]):
            with self.subTest(size=len(contents)):
                (self.fixture / "installer").write_bytes(contents)
                self.assert_refused("--", "inspect")
                self.assertIn(f"{DOWNLOAD}/{TAG}/ponsonby-setup", [r["url"] for r in self.requests()])

    def test_rejects_invalid_checksum_content_even_with_matching_asset_metadata(self):
        variants = [
            CHECKSUMS.rstrip(b"\n"),
            CHECKSUMS + b"\n",
            CHECKSUMS.replace(b"  ", b" "),
            b"0" * 64 + CHECKSUMS[64:],
            CHECKSUMS[:64].upper() + CHECKSUMS[64:],
        ]
        for contents in variants:
            with self.subTest(contents=contents):
                self.release["assets"][1] = asset("SHA256SUMS", contents)
                self.release_fixture()
                (self.fixture / "checksums").write_bytes(contents)
                self.assert_refused("--", "inspect")
                self.assert_verified_downloads(f"{API}/latest")

    def test_rejects_guided_mode_without_a_controlling_tty(self):
        self.release_fixture()
        self.assert_refused(metadata_requested=False)

    def write_development_response(self, url, contents):
        name = "response-" + hashlib.sha256(url.encode()).hexdigest()
        (self.fixture / name).write_bytes(contents)
        self.responses[url] = {"file": name, "status": 0}

    def write_development_list(self, url, key, entries):
        self.write_development_response(
            url, json.dumps({"total_count": len(entries), key: entries}).encode(),
        )

    def prepare_development_run(self, run, *, versioned=False):
        run_url = f"{REPOSITORY_API}/actions/runs/{run['id']}"
        jobs_url = f"{run_url}/attempts/{run['run_attempt']}/jobs"
        artifacts_url = run_url + "/artifacts"
        archive = development_archive()
        artifact = development_artifact(run, archive)
        download_url = (
            f"https://nightly.link/Void-Deck/Ponsonby/suites/{run['check_suite_id']}"
            f"/artifacts/{artifact['id']}"
        )
        self.write_development_list(jobs_url, "jobs", development_jobs(run, versioned=versioned))
        if not versioned:
            self.write_development_list(artifacts_url, "artifacts", [artifact])
            self.write_development_response(download_url, archive)
        return jobs_url, artifacts_url, download_url

    def assert_development_refused(self, urls, *options):
        self.assert_refused("--development", *options, "--", "inspect")
        self.assertEqual([request["url"] for request in self.requests()], urls)

    def test_development_selects_latest_package_and_current_attempt(self):
        older, selected, versioned = development_run(51), development_run(53, 2), development_run(54)
        older_jobs_url, _, _ = self.prepare_development_run(older)
        jobs_url, artifacts_url, download_url = self.prepare_development_run(selected)
        versioned_jobs_url, _, _ = self.prepare_development_run(versioned, versioned=True)
        self.write_development_list(DEVELOPMENT_RUNS, "workflow_runs", [older, versioned, selected])
        archive = development_archive()
        previous_attempt = selected | {"run_attempt": 1}
        self.write_development_list(artifacts_url, "artifacts", [
            development_artifact(previous_attempt, archive, artifact_id=15100),
            development_artifact(selected, archive),
        ])
        self.environment["INSTALL_TEST_STATUS"] = "29"
        self.environment["GH_TOKEN"] = "fixture-gh-token-unused"
        self.environment["GITHUB_TOKEN"] = "fixture-github-token-unused"
        arguments = ["upgrade", "plan", "--directory", "/srv/a path", "", "$(false)", "*"]
        result = self.run_launcher(
            "--development", "--sha256", hashlib.sha256(INSTALLER).hexdigest(), "--", *arguments,
        )
        self.assertEqual(result.returncode, 29, result.stderr)
        self.assertEqual(
            result.stdout,
            (json.dumps({"argv": arguments, "cwd": str(self.cwd)}) + "\n").encode(),
        )
        self.assertTrue(self.execution.is_file())
        requests = self.requests()
        self.assertEqual(requests[0]["url"], DEVELOPMENT_RUNS)
        self.assertCountEqual(
            [request["url"] for request in requests if request["url"] != older_jobs_url],
            [DEVELOPMENT_RUNS, versioned_jobs_url, jobs_url, artifacts_url, download_url],
        )
        self.assert_private_https_requests(requests)
        for request in requests:
            curl_arguments = "\n".join(request["argv"])
            for secret in (self.environment["GH_TOKEN"], self.environment["GITHUB_TOKEN"]):
                self.assertNotIn(secret, curl_arguments)
        self.assert_cleanup()

    def test_development_bootstrap_reads_the_actual_controlling_tty(self):
        run = development_run(51)
        urls = self.prepare_development_run(run)
        self.write_development_list(DEVELOPMENT_RUNS, "workflow_runs", [run])
        (self.fixture / "responses.json").write_text(json.dumps(self.responses))
        self.environment["INSTALL_TEST_GUIDED"] = "yes"
        command = (
            BOOTSTRAP_COMMAND.removesuffix(")")
            + " sh --development -- upgrade --directory /srv/ponsonby-direct)"
        )
        transcript = self.run_terminal(command)
        self.assertIn(b"Fixture received <fictional answer>", transcript)
        log = self.fixture / "bootstrap-requests"
        self.assertEqual(json.loads(log.read_text()), ["-qfsS", BOOTSTRAP_URL])
        self.assertEqual([request["url"] for request in self.requests()], [DEVELOPMENT_RUNS, *urls])
        self.assert_cleanup()

    def test_development_has_no_stable_fallback_when_only_versioned_runs_succeeded(self):
        run = development_run(51)
        jobs_url, _, _ = self.prepare_development_run(run, versioned=True)
        self.write_development_list(DEVELOPMENT_RUNS, "workflow_runs", [run])
        self.release_fixture()
        self.assert_development_refused([DEVELOPMENT_RUNS, jobs_url])

    def test_development_rejects_invalid_selector_before_download(self):
        for options in (
            ("--development", "--development"),
            ("--development", "--release", TAG),
            ("--release", TAG, "--development"),
        ):
            with self.subTest(options=options):
                self.assert_refused(*options, "--", "inspect", metadata_requested=False)
                self.assertEqual(self.requests(), [])

    def test_development_refuses_untrusted_run_identity_without_fallback(self):
        older, newest = development_run(51), development_run(52)
        self.prepare_development_run(older)
        self.prepare_development_run(newest)
        self.release_fixture()
        for field, value in (
            ("workflow_id", 464723410),
            ("head_repository", {"id": REPOSITORY_ID + 1}),
            ("head_sha", newest["head_sha"].upper()),
            ("run_attempt", True),
            ("event", "workflow_dispatch"),
        ):
            with self.subTest(field=field):
                self.write_development_list(DEVELOPMENT_RUNS, "workflow_runs", [newest | {field: value}, older])
                self.assert_development_refused([DEVELOPMENT_RUNS])

    def test_development_refuses_unproven_versioned_or_ambiguous_jobs(self):
        older, newest = development_run(51), development_run(52, 2)
        self.prepare_development_run(older)
        jobs_url, _, _ = self.prepare_development_run(newest)
        self.write_development_list(DEVELOPMENT_RUNS, "workflow_runs", [newest, older])
        image, package, versioned = development_jobs(newest)
        cases = [
            ("wrong attempt", [image, package | {"run_attempt": 1}, versioned]),
            ("unknown skipped package", [image, package | {"conclusion": "skipped"}, versioned]),
            ("ambiguous package", [image, package, versioned, package | {"id": 30001}]),
        ]
        for label, jobs in cases:
            with self.subTest(label=label):
                self.write_development_list(jobs_url, "jobs", jobs)
                self.assert_development_refused([DEVELOPMENT_RUNS, jobs_url])

    def test_development_requires_one_available_artifact_bound_to_the_selected_run(self):
        older, selected = development_run(51), development_run(52, 2)
        self.prepare_development_run(older)
        jobs_url, artifacts_url, _ = self.prepare_development_run(selected)
        self.write_development_list(DEVELOPMENT_RUNS, "workflow_runs", [selected, older])
        archive = development_archive()
        artifact = development_artifact(selected, archive)
        prior_artifact = development_artifact(selected | {"run_attempt": 1}, archive, artifact_id=15100)
        wrong_repository = artifact["workflow_run"] | {"repository_id": REPOSITORY_ID + 1}
        wrong_run = artifact["workflow_run"] | {"id": older["id"]}
        cases = [
            ("prior attempt only", [prior_artifact]),
            ("current attempt expired", [prior_artifact, artifact | {"expired": True}]),
            ("wrong repository", [artifact | {"workflow_run": wrong_repository}]),
            ("wrong run", [artifact | {"workflow_run": wrong_run}]),
            ("invalid digest", [artifact | {"digest": "sha256:" + "A" * 64}]),
            ("duplicate current attempt", [artifact, artifact | {"id": 30001}]),
        ]
        for label, artifacts in cases:
            with self.subTest(label=label):
                self.write_development_list(artifacts_url, "artifacts", artifacts)
                self.assert_development_refused([DEVELOPMENT_RUNS, jobs_url, artifacts_url])
        with self.subTest(label="incomplete listing"):
            self.write_development_response(
                artifacts_url, json.dumps({"total_count": 2, "artifacts": [artifact]}).encode(),
            )
            self.assert_development_refused([DEVELOPMENT_RUNS, jobs_url, artifacts_url])

    def test_development_refuses_unverified_archive_transfer_without_fallback(self):
        older, selected = development_run(51), development_run(52, 2)
        self.prepare_development_run(older)
        jobs_url, artifacts_url, download_url = self.prepare_development_run(selected)
        self.write_development_list(DEVELOPMENT_RUNS, "workflow_runs", [selected, older])
        archive = development_archive()
        artifact = development_artifact(selected, archive)
        cases = [
            ("wrong size", {"size_in_bytes": len(archive) + 1}, 0),
            ("wrong digest", {"digest": "sha256:" + "0" * 64}, 0),
            ("failed transfer with complete bytes", {}, 18),
        ]
        for label, override, curl_status in cases:
            with self.subTest(label=label):
                self.write_development_list(artifacts_url, "artifacts", [artifact | override])
                self.responses[download_url]["status"] = curl_status
                self.assert_development_refused([DEVELOPMENT_RUNS, jobs_url, artifacts_url, download_url])

    def test_development_refuses_malformed_archives_with_valid_transfer_metadata(self):
        selected = development_run(52)
        jobs_url, artifacts_url, download_url = self.prepare_development_run(selected)
        self.write_development_list(DEVELOPMENT_RUNS, "workflow_runs", [selected])
        installer = ("ponsonby-setup", INSTALLER)
        checksums = ("SHA256SUMS", CHECKSUMS)
        linked_installer = zipfile.ZipInfo("ponsonby-setup")
        linked_installer.create_system = 3
        linked_installer.external_attr = (stat.S_IFLNK | 0o777) << 16
        cases = [
            ("malformed ZIP", b"not an archive"),
            ("extra path", development_archive([installer, checksums, ("inner/extra", b"extra")])),
            ("linked installer", development_archive([(linked_installer, INSTALLER), checksums])),
            ("checksum mismatch", development_archive([installer, ("SHA256SUMS", b"0" * 64 + CHECKSUMS[64:])])),
            ("extra checksum line", development_archive([installer, ("SHA256SUMS", CHECKSUMS + b"\n")])),
        ]
        for label, archive in cases:
            with self.subTest(label=label):
                self.write_development_list(artifacts_url, "artifacts", [development_artifact(selected, archive)])
                self.write_development_response(download_url, archive)
                self.assert_development_refused([DEVELOPMENT_RUNS, jobs_url, artifacts_url, download_url])

    def test_development_rejects_a_mismatched_independent_digest_pin(self):
        run = development_run(51)
        urls = self.prepare_development_run(run)
        self.write_development_list(DEVELOPMENT_RUNS, "workflow_runs", [run])
        self.assert_development_refused([DEVELOPMENT_RUNS, *urls], "--sha256", "0" * 64)

    def prepare_ssh(self):
        self.ssh_home = self.fixture / "remote home"
        self.ssh_tmp = self.fixture / "remote tmp"
        for directory in (self.ssh_home, self.ssh_tmp):
            directory.mkdir()
        self.ssh_keep = self.ssh_tmp / "preexisting"
        self.ssh_keep.write_text("unrelated server file")
        self.ssh_installer = self.fixture / "already downloaded installer"
        self.ssh_installer.write_bytes(SSH_INSTALLER)
        self.ssh_digest = hashlib.sha256(SSH_INSTALLER).hexdigest()
        self.environment["INSTALL_TEST_SSH_TAMPER"] = "no"
        (self.fixture / "responses.json").write_text("{}")
        ssh = self.bin / "ssh"
        ssh.write_text("#!/usr/bin/env python3\n" + SSH_DOUBLE)
        ssh.chmod(0o755)

    def ssh_requests(self):
        log = self.fixture / "ssh-requests"
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def ssh_arguments(self, destination="operator@server.example.org"):
        return [
            "--ssh", destination, "--installer", str(self.ssh_installer),
            "--sha256", self.ssh_digest,
        ]

    def assert_ssh_transport(self, destination):
        self.assertEqual(self.ssh_requests(), [
            {
                "destination": destination, "terminal": False, "stdin_tty": False,
                "sha256": self.ssh_digest,
            },
            {"destination": destination, "terminal": True, "stdin_tty": True},
        ])

    def assert_ssh_cleanup(self):
        self.assertEqual(list(self.ssh_home.iterdir()), [])
        self.assertEqual(list(self.ssh_tmp.iterdir()), [self.ssh_keep])
        self.assertEqual(self.ssh_keep.read_text(), "unrelated server file")
        self.assertEqual(self.requests(), [])
        self.assertEqual(self.ssh_installer.read_bytes(), SSH_INSTALLER)
        self.assert_cleanup()

    def test_ssh_guided_upgrade_preserves_terminal_arguments_and_status(self):
        cases = [
            ("operator@server.example.org", "Darwin", [], 0),
            ("server-alias", "Linux", ["--plain"], 29),
        ]
        self.prepare_ssh()
        for destination, local_os, plain, status in cases:
            with self.subTest(destination=destination, local_os=local_os, status=status):
                self.execution.unlink(missing_ok=True)
                (self.fixture / "ssh-requests").unlink(missing_ok=True)
                self.environment["INSTALL_TEST_STATUS"] = str(status)
                self.environment["INSTALL_TEST_OS"] = local_os
                upgrade = ["upgrade", "--directory", "/srv/a project's $(printf literal)", *plain]
                args = [*self.ssh_arguments(destination), "--", *upgrade]
                transcript = self.run_ssh_terminal(*args, status=status)
                self.assertIn(b"Fixture received <fictional answer>", transcript)
                execution = json.loads(self.execution.read_text())
                self.assertEqual(execution["argv"], upgrade)
                self.assertTrue(execution["stdin_tty"])
                staged = Path(execution["path"])
                self.assertTrue(staged.is_relative_to(self.ssh_home) or staged.is_relative_to(self.ssh_tmp))
                self.assertFalse(staged.exists())
                installer_is_private = execution["mode"] & 0o077 == 0
                parent_is_private = execution["parent_mode"] & 0o077 == 0
                self.assertTrue(installer_is_private or parent_is_private, execution)
                self.assert_ssh_transport(destination)
                self.assert_ssh_cleanup()

    def test_ssh_refuses_remote_checksum_change_after_upload(self):
        self.prepare_ssh()
        self.environment["INSTALL_TEST_SSH_TAMPER"] = "yes"
        args = [*self.ssh_arguments(), "--", "upgrade", "--directory", "/srv/ponsonby"]
        self.run_ssh_terminal(*args, status=None)
        self.assertTrue((self.fixture / "ssh-tampered").exists(), self.ssh_requests())
        self.assertFalse(self.execution.exists())
        self.assert_ssh_cleanup()

    def test_ssh_reports_staged_path_if_upload_response_is_lost(self):
        self.prepare_ssh()
        self.environment["INSTALL_TEST_SSH_LOSE_RESPONSE"] = "yes"
        destination = "operator@server.example.org"
        args = [*self.ssh_arguments(destination), "--", "upgrade", "--directory", "/srv/ponsonby"]
        transcript = self.run_ssh_terminal(*args, status=None)
        diagnostic, start, _ = transcript.partition(b"Fixture SSH transfer started.")
        self.assertTrue(start, transcript)

        self.assertTrue((self.fixture / "ssh-response-lost").exists(), diagnostic)
        staged = [
            entry.resolve(strict=True)
            for root in (self.ssh_home, self.ssh_tmp)
            for entry in root.rglob("*")
            if entry.is_file() and entry.read_bytes() == SSH_INSTALLER
        ]
        self.assertEqual(len(staged), 1, diagnostic)
        path_hints = [os.fsencode(staged[0])]
        if staged[0].is_relative_to(self.ssh_home):
            relative = os.fsencode(staged[0].relative_to(self.ssh_home))
            path_hints.extend([b"$HOME/" + relative, b"~/" + relative])
        self.assertTrue(any(hint in diagnostic for hint in path_hints), diagnostic)
        self.assertEqual(self.ssh_requests(), [{
            "destination": destination, "terminal": False, "stdin_tty": False,
            "sha256": self.ssh_digest,
        }])
        self.assertFalse(self.execution.exists())
        self.assertEqual(self.ssh_keep.read_text(), "unrelated server file")
        self.assertEqual(self.requests(), [])
        self.assertEqual(self.ssh_installer.read_bytes(), SSH_INSTALLER)
        self.assert_cleanup()

    def test_ssh_refuses_invalid_request_before_contacting_the_server(self):
        self.prepare_ssh()
        options = self.ssh_arguments()
        upgrade = ["--", "upgrade", "--directory", "/srv/ponsonby"]
        link = self.fixture / "installer link"
        link.symlink_to(self.ssh_installer)
        cases = [
            ("empty pin", [*options[:-1], "", *upgrade]),
            ("missing pin", [*options[:-2], *upgrade]),
            ("different pin", [*options[:-1], "0" * 64, *upgrade]),
            ("upper-case pin", [*options[:-1], self.ssh_digest.upper(), *upgrade]),
            ("option-like host", [*self.ssh_arguments("-oProxyCommand=false"), *upgrade]),
            ("unsafe name", [*self.ssh_arguments("operator@server;false"), *upgrade]),
            ("release selector", [*options, "--release", TAG, *upgrade]),
            ("symlink", [*options[:3], str(link), *options[4:], *upgrade]),
            ("directory input", [*options[:3], str(self.cwd), *options[4:], *upgrade]),
            ("relative directory", [*options, *upgrade[:-1], "relative/directory"]),
            ("extra argument", [*options, *upgrade, "--yes"]),
        ]
        cases.extend(
            (operation, [*options, "--", *operation.split(), "--directory", "/srv/ponsonby"])
            for operation in ("inspect", "upgrade plan", "upgrade apply")
        )
        for label, args in cases:
            with self.subTest(label=label):
                self.execution.unlink(missing_ok=True)
                (self.fixture / "ssh-requests").unlink(missing_ok=True)
                self.run_ssh_terminal(*args, status=None)
                self.assertEqual(self.ssh_requests(), [])
                self.assertFalse(self.execution.exists())
                self.assert_ssh_cleanup()

    def test_ssh_refuses_without_a_tty_before_contacting_the_server(self):
        self.prepare_ssh()
        args = [*self.ssh_arguments(), "--", "upgrade", "--directory", "/srv/ponsonby"]
        result = subprocess.run(
            ["/bin/sh", str(LAUNCHER), *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            cwd=self.cwd,
            env=self.environment,
            start_new_session=True,
            timeout=10,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.ssh_requests(), [])
        self.assertFalse(self.execution.exists())
        self.assert_ssh_cleanup()

    def test_short_install_is_first_in_all_published_locations(self):
        site = CodeText()
        site.feed((REPOSITORY / "site/index.html").read_text(encoding="utf-8"))
        site.close()
        published = {
            "README.md": (REPOSITORY / "README.md").read_text(encoding="utf-8").splitlines(),
            "setup/README.md": (REPOSITORY / "setup/README.md").read_text(encoding="utf-8").splitlines(),
            "site/index.html": site.blocks,
        }
        for location, lines in published.items():
            with self.subTest(location=location):
                commands = [
                    line.strip()
                    for line in lines
                    if "curl " in line and BOOTSTRAP_URL in line
                ]
                self.assertTrue(commands, "no launcher commands found")
                self.assertEqual(commands[0], SHORT_INSTALL_COMMAND)

    def test_guides_show_pinned_upgrade_and_keep_the_guarded_alternative(self):
        for location in ("README.md", "setup/README.md"):
            with self.subTest(location=location):
                readme = (REPOSITORY / location).read_text(encoding="utf-8")
                commands = [line.strip() for line in readme.splitlines()]
                self.assertIn(PINNED_UPGRADE_COMMAND, commands)
                if location == "setup/README.md":
                    self.assertIn(PINNED_INSTALL_COMMAND, commands)
                    self.assertIn(BOOTSTRAP_COMMAND, commands)

    def test_documented_command_refuses_failed_or_empty_bootstrap_downloads(self):
        for response in ("partial", "failed", "empty"):
            with self.subTest(response=response):
                log = self.fixture / "bootstrap-requests"
                log.unlink(missing_ok=True)
                self.environment["INSTALL_TEST_BOOTSTRAP_RESPONSE"] = response
                result = subprocess.run(
                    ["/bin/bash", "-c", BOOTSTRAP_COMMAND],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    cwd=self.cwd,
                    env=self.environment,
                    start_new_session=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(json.loads(log.read_text()), ["-qfsS", BOOTSTRAP_URL])
                self.assertNotEqual(result.returncode, 0, result.stderr)
                self.assertFalse(self.execution.exists())
                self.assertEqual(self.requests(), [])
                self.assert_cleanup()

    def test_guarded_install_reads_the_actual_controlling_tty(self):
        self.assert_guided_terminal(BOOTSTRAP_COMMAND)
        self.assert_bootstrap_request()

    def test_short_install_reads_the_actual_controlling_tty(self):
        self.assert_guided_terminal(SHORT_INSTALL_COMMAND)
        self.assert_bootstrap_request()

    def test_short_install_does_not_start_a_release_after_a_truncated_launcher_download(self):
        self.release_fixture()
        (self.fixture / "responses.json").write_text(json.dumps(self.responses))
        self.environment["INSTALL_TEST_BOOTSTRAP_RESPONSE"] = "truncated"
        self.run_terminal(SHORT_INSTALL_COMMAND, status=None, check_status=False)
        self.assert_bootstrap_request()
        self.assertEqual(self.requests(), [])
        self.assertFalse(self.execution.exists())
        self.assert_cleanup()

    def test_pinned_upgrade_selects_the_release_and_forwards_terminal_arguments(self):
        self.release["tag_name"] = DOCUMENTED_RELEASE
        self.responses.update({
            f"{API}/tags/{DOCUMENTED_RELEASE}": {"file": "release.json", "status": 0},
            f"{DOWNLOAD}/{DOCUMENTED_RELEASE}/ponsonby-setup": {"file": "installer", "status": 0},
            f"{DOWNLOAD}/{DOCUMENTED_RELEASE}/SHA256SUMS": {"file": "checksums", "status": 0},
        })
        self.assert_guided_terminal(
            PINNED_UPGRADE_COMMAND,
            release=DOCUMENTED_RELEASE,
            installer_arguments=("upgrade", "--directory", "/srv/ponsonby"),
        )
        self.assert_bootstrap_request()

    def assert_bootstrap_request(self):
        log = self.fixture / "bootstrap-requests"
        self.assertEqual(json.loads(log.read_text()), ["-qfsS", BOOTSTRAP_URL])

    def test_manage_reads_the_actual_controlling_tty(self):
        arguments = ("manage", "--directory", "/srv/an existing project", "--plain")
        self.assert_guided_terminal(
            'file=$1; shift; cat "$file" | sh -s -- -- "$@"', "sh", str(LAUNCHER), *arguments,
            installer_arguments=arguments,
        )

    def test_piped_launcher_reads_the_actual_controlling_tty(self):
        self.assert_guided_terminal('cat "$1" | sh', "sh", str(LAUNCHER))

    def assert_guided_terminal(
        self, source, *arguments, release=None, installer_arguments=None,
    ):
        self.release_fixture()
        (self.fixture / "responses.json").write_text(json.dumps(self.responses))
        self.environment["INSTALL_TEST_GUIDED"] = "yes"
        transcript = self.run_terminal(source, *arguments)
        self.assertIn(b"Fixture received <fictional answer>", transcript)
        if installer_arguments is not None:
            invocation = {"argv": installer_arguments, "cwd": str(self.cwd)}
            self.assertIn(json.dumps(invocation).encode(), transcript.splitlines())
        if release is None:
            self.assert_verified_downloads(f"{API}/latest")
        else:
            self.assert_verified_downloads(f"{API}/tags/{release}", tag=release)
        self.assert_cleanup()

    def run_ssh_terminal(self, *arguments, status):
        return self.run_terminal(
            'exec sh "$@"', "sh", str(LAUNCHER), *arguments, status=status, attach_stdin=True,
        )

    def run_terminal(self, source, *arguments, status=0, attach_stdin=False, check_status=True):
        master, slave = pty.openpty()
        try:
            child = subprocess.Popen(
                [sys.executable, "-I", "-c", CONTROL_TTY, source, *arguments],
                stdin=slave if attach_stdin else subprocess.DEVNULL,
                stdout=slave,
                stderr=slave,
                cwd=self.cwd,
                env=self.environment,
                start_new_session=True,
            )
        except BaseException:
            os.close(master)
            raise
        finally:
            os.close(slave)

        transcript = bytearray()
        answered = False
        deadline = time.monotonic() + 10
        try:
            while time.monotonic() < deadline:
                remaining = max(0, deadline - time.monotonic())
                if not select.select([master], [], [], remaining)[0]:
                    break
                try:
                    chunk = os.read(master, 4096)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    break
                if not chunk:
                    break
                transcript.extend(chunk)
                if status is not None and not answered and b"Fixture question? " in transcript:
                    os.write(master, b"fictional answer\n")
                    answered = True
            completed = child.wait(timeout=2)
            if check_status:
                if status is None:
                    self.assertNotEqual(completed, 0, bytes(transcript))
                else:
                    self.assertTrue(answered, bytes(transcript))
                    self.assertEqual(completed, status, bytes(transcript))
        finally:
            os.close(master)
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait(timeout=2)
        return bytes(transcript)


if __name__ == "__main__":
    unittest.main()
