"""Offline acceptance tests for the piped Ponsonby setup launcher."""

import copy
import errno
import hashlib
import json
import math
import os
import pty
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from html.parser import HTMLParser
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[1]
LAUNCHER = REPOSITORY / "setup/install.sh"
BOOTSTRAP_URL = "https://void-deck.github.io/Ponsonby/install.sh"
BOOTSTRAP_COMMAND = (
    f'(setup=$(curl -qfsS {BOOTSTRAP_URL}) && [ -n "$setup" ] && sh -c "$setup")'
)
API = "https://api.github.com/repos/Void-Deck/Ponsonby/releases"
DOWNLOAD = "https://github.com/Void-Deck/Ponsonby/releases/download"
TAG = "v1.2.3"
INSTALLER = rb"""#!/bin/sh
printf ran > "$INSTALL_TEST_EXECUTION"
if [ "$INSTALL_TEST_GUIDED" = yes ]; then
    printf 'Fixture question? '
    IFS= read -r answer || exit 73
    printf 'Fixture received <%s>\n' "$answer"
else
    exec "$INSTALL_TEST_PYTHON" -c '
import json, os, sys
json.dump({"argv": sys.argv[1:], "cwd": os.getcwd()}, sys.stdout)
sys.stdout.write("\n")
sys.exit(int(os.environ["INSTALL_TEST_STATUS"]))
' "$@"
fi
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

    def assert_verified_downloads(self, metadata_url):
        requests = self.requests()
        self.assertTrue(requests)
        self.assertEqual(requests[0]["url"], metadata_url)
        self.assertCountEqual(
            [request["url"] for request in requests[1:]],
            [f"{DOWNLOAD}/{TAG}/ponsonby-setup", f"{DOWNLOAD}/{TAG}/SHA256SUMS"],
        )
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

    def test_documented_bootstrap_command_matches_in_all_published_locations(self):
        for relative_path in ("README.md", "setup/README.md"):
            with self.subTest(path=relative_path):
                lines = (REPOSITORY / relative_path).read_text(encoding="utf-8").splitlines()
                self.assertIn(BOOTSTRAP_COMMAND, [line.strip() for line in lines])
        parser = CodeText()
        parser.feed((REPOSITORY / "site/index.html").read_text(encoding="utf-8"))
        parser.close()
        self.assertIn(BOOTSTRAP_COMMAND, parser.blocks)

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

    def test_documented_command_reads_the_actual_controlling_tty(self):
        self.assert_guided_terminal(BOOTSTRAP_COMMAND)
        log = self.fixture / "bootstrap-requests"
        self.assertEqual(json.loads(log.read_text()), ["-qfsS", BOOTSTRAP_URL])

    def test_piped_launcher_reads_the_actual_controlling_tty(self):
        self.assert_guided_terminal('cat "$1" | sh', "sh", str(LAUNCHER))

    def assert_guided_terminal(self, source, *arguments):
        self.release_fixture()
        (self.fixture / "responses.json").write_text(json.dumps(self.responses))
        self.environment["INSTALL_TEST_GUIDED"] = "yes"
        master, slave = pty.openpty()
        try:
            child = subprocess.Popen(
                [sys.executable, "-I", "-c", CONTROL_TTY, source, *arguments],
                stdin=subprocess.DEVNULL,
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
                if not answered and b"Fixture question? " in transcript:
                    os.write(master, b"fictional answer\n")
                    answered = True
            self.assertTrue(answered, bytes(transcript))
            self.assertIn(b"Fixture received <fictional answer>", transcript)
            self.assertEqual(child.wait(timeout=2), 0, bytes(transcript))
        finally:
            os.close(master)
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait(timeout=2)
        self.assert_verified_downloads(f"{API}/latest")
        self.assert_cleanup()


if __name__ == "__main__":
    unittest.main()
