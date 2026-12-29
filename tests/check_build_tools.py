"""Offline contract tests for the image and installer prerequisite checks."""

import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest


REPOSITORY = Path(__file__).resolve().parents[1]
HOST = ("uname", "-sm")
SERVER = ("docker", "version", "--format", "{{.Server.Os}}/{{.Server.Arch}}")
BUILDX_VERSION = ("docker", "buildx", "version")
BUILDX_INSPECT = ("docker", "buildx", "inspect")
GO_VERSION = ("go", "-C", "setup", "version")
GO_TARGET = ("go", "-C", "setup", "env", "GOOS", "GOARCH")
TIMEOUT = ("timeout", "--version")
CURL = ("curl", "--version")
CURL_WITHOUT_CONFIG = ("curl", "--disable", "--version")
CURL_VERSION = "curl 8.5.0 (x86_64-pc-linux-gnu) libcurl/8.5.0 OpenSSL/3.0.13\n"

PROBE_OUTPUT = {
    HOST: "Linux x86_64\n",
    SERVER: "linux/amd64\n",
    BUILDX_VERSION: "github.com/docker/buildx v0.24.0 0123456789ab\n",
    BUILDX_INSPECT: (
        "Name:          default\n"
        "Driver:        docker\n"
        "Nodes:\n"
        "Name:      default\n"
        "Status:    running\n"
        "Platforms: linux/amd64, linux/amd64/v2, linux/arm64\n"
    ),
    GO_VERSION: "go version go1.27.5 linux/amd64\n",
    GO_TARGET: "linux\namd64\n",
    ("openssl", "version"): "OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)\n",
    TIMEOUT: "timeout (GNU coreutils) 9.4\n",
    ("git", "--version"): "git version 2.43.0\n",
    ("jq", "--version"): "jq-1.7\n",
    ("skopeo", "--version"): "skopeo version 1.17.0\n",
    ("gh", "--version"): "gh version 2.80.0 (2025-09-17)\n",
    ("cmp", "--version"): "cmp (GNU diffutils) 3.10\n",
    ("sha256sum", "--version"): "sha256sum (GNU coreutils) 9.4\n",
    CURL: CURL_VERSION + "Protocols: http https\n",
    CURL_WITHOUT_CONFIG: CURL_VERSION + "Protocols: http https\n",
}
IMAGE_TOOLS = {"uname", "git", "docker", "jq", "timeout", "cmp"}
STAGE_TOOLS = IMAGE_TOOLS | {"openssl", "skopeo"}
PUBLISH_IMAGE_TOOLS = STAGE_TOOLS | {"sha256sum"}
SETUP_TOOLS = {"uname", "git", "go", "openssl", "sha256sum"}
TOOLS_BY_MODE = {
    "image": IMAGE_TOOLS,
    "stage": STAGE_TOOLS,
    "publish": PUBLISH_IMAGE_TOOLS,
    "release-image": PUBLISH_IMAGE_TOOLS | {"gh"},
    "setup": SETUP_TOOLS,
    "release-setup": SETUP_TOOLS | {"gh", "skopeo", "curl"},
}
PRIVATE_MARKER = "SYNTHETIC-PREREQUISITE-DETAIL"
UNTRUSTED_OUTPUT = f"::error::{PRIVATE_MARKER}\n"

COMMAND_DOUBLE = r"""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

directory = Path(__file__).parent
command = [Path(sys.argv[0]).name, *sys.argv[1:]]
with (directory / "calls.jsonl").open("a", encoding="utf-8") as calls:
    calls.write(json.dumps(command) + "\n")
responses = json.loads((directory / "responses.json").read_text(encoding="utf-8"))
response = next((value for args, value in responses if args == command), None)
if response is None:
    sys.exit(93)
if command[0] == "go" and (os.environ.get("GOWORK"), os.environ.get("CGO_ENABLED")) != ("off", "0"):
    sys.exit(94)
if response.get("wait"):
    time.sleep(30)
if response.get("signal"):
    os.kill(os.getpid(), signal.SIGTERM)
sys.stdout.write(response.get("stdout", ""))
sys.stderr.write(response.get("stderr", ""))
if response.get("hold"):
    sys.stdout.flush()
    sys.stderr.flush()
    keepalive = os.open(directory / "active.fifo", os.O_WRONLY)
    descendant = subprocess.Popen(
        [sys.executable, "-I", "-B", "-c", "import time; time.sleep(30)"], pass_fds=(keepalive,),
    )
    receipt = directory / "active.json"
    pending = receipt.with_suffix(".tmp")
    pending.write_text(json.dumps({"group": os.getpgrp(), "pids": [os.getpid(), descendant.pid]}))
    pending.replace(receipt)
    time.sleep(30)
    os.close(keepalive)
sys.exit(response.get("exit", 0))
"""


PYTHON_TIMEOUT_DOUBLE = r"""
from pathlib import Path
import subprocess
import sys

args = sys.argv[1:]
if args == ["--version"]:
    print("timeout (GNU coreutils) 9.4")
    sys.exit(0)
if len(args) != 7 or args[:2] != ["--kill-after=1s", "5s"]:
    sys.exit(93)
if Path(args[2]).name != "python3" or args[3:6] != ["-I", "-B", "-c"]:
    sys.exit(93)
Path(__file__).with_name("timed-python").touch()
sys.exit(subprocess.run(args[2:], timeout=5, check=False).returncode)
"""


class BuildToolChecks(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="ponsonby-build-tools-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.commands = self.directory / "bin"
        self.commands.mkdir()
        self.calls = self.commands / "calls.jsonl"
        self.responses = self.commands / "responses.json"

    def configure(self, available, *, overrides=None, broken=None, shell=False):
        self.calls.write_text("", encoding="utf-8")
        responses = {args: {"stdout": output} for args, output in PROBE_OUTPUT.items()}
        responses.update(overrides or {})
        self.responses.write_text(json.dumps(list(responses.items())), encoding="utf-8")
        for tool in {args[0] for args in PROBE_OUTPUT}:
            path = self.commands / tool
            path.unlink(missing_ok=True)
            if tool in available:
                interpreter = "/no-such-build-tool-interpreter" if tool == broken else sys.executable
                path.write_text(f"#!{interpreter}\n{COMMAND_DOUBLE}", encoding="utf-8")
                path.chmod(0o700)
        if shell:
            python = self.commands / "python3"
            python.unlink(missing_ok=True)
            python.symlink_to(sys.executable)
            for tool in ("basename", "cat", "dirname", "mkdir", "mktemp", "readlink", "realpath", "rm"):
                path = shutil.which(tool, path="/usr/bin:/bin")
                if path:
                    command = self.commands / tool
                    command.unlink(missing_ok=True)
                    command.symlink_to(path)

    def configure_python_startup(self, available=(), *, overrides=None):
        self.configure(set(available) | {"timeout"}, overrides=overrides, shell=True)
        for receipt in ("timed-python", "python-calls"):
            (self.commands / receipt).unlink(missing_ok=True)
        timeout = self.commands / "timeout"
        timeout.write_text(f"#!{sys.executable}\n{PYTHON_TIMEOUT_DOUBLE}", encoding="utf-8")

    def install_noisy_python(self):
        interpreter = self.commands / "python3"
        interpreter.unlink()
        interpreter.write_text(
            "#!/bin/sh\n"
            'directory=${0%/*}\n'
            'if [ -f "$directory/timed-python" ]; then call=timed; else call=untimed; fi\n'
            'printf "%s\\n" "$call" >> "$directory/python-calls"\n'
            f"printf '%s\\n' '::error::{PRIVATE_MARKER}'\n"
            f"printf '%s\\n' '::error::{PRIVATE_MARKER}' >&2\nexit 17\n",
            encoding="utf-8",
        )
        interpreter.chmod(0o700)

    def start(self, *arguments):
        environment = {
            "PATH": str(self.commands),
            "HOME": str(self.directory),
            "LC_ALL": "C",
            "GOWORK": str(self.directory / "unrelated.go.work"),
            "CGO_ENABLED": "1",
        }
        return subprocess.Popen(
            arguments, cwd=REPOSITORY, env=environment, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, start_new_session=True,
        )

    @staticmethod
    def stop_group(group):
        try:
            os.killpg(group, signal.SIGKILL)
        except ProcessLookupError:
            pass

    def invoke(self, *arguments):
        with self.start(*arguments) as process:
            try:
                stdout, stderr = process.communicate(timeout=20)
            finally:
                self.stop_group(process.pid)
            return subprocess.CompletedProcess(arguments, process.returncode, stdout, stderr)

    def check(self, mode):
        return self.invoke(sys.executable, "-I", "-B", "Scripts/check-build-tools", mode)

    def assert_probe_calls(self):
        calls = [tuple(json.loads(line)) for line in self.calls.read_text(encoding="utf-8").splitlines()]
        for args in calls:
            self.assertIn(args, PROBE_OUTPUT, f"unexpected tool operation: {args}")
        return calls

    def assert_failure(self, result, tool, reason):
        self.assertNotEqual(result.returncode, 0)
        self.assertLess(len(result.stdout) + len(result.stderr), 2048, "diagnostic exceeded its budget")
        diagnostic = (result.stdout + result.stderr).decode("utf-8", errors="replace")
        self.assertNotIn(PRIVATE_MARKER, diagnostic)
        self.assertNotIn("::error::", diagnostic)
        self.assertRegex(diagnostic, re.compile(r"prerequisit|preflight|check|probe", re.I))
        self.assertRegex(diagnostic, re.compile(tool, re.I))
        self.assertRegex(diagnostic, re.compile(reason, re.I))
        return self.assert_probe_calls()

    def test_each_mode_checks_its_own_tools_and_succeeds_quietly(self):
        for mode, tools in TOOLS_BY_MODE.items():
            with self.subTest(mode=mode):
                self.configure(tools)
                result = self.check(mode)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b"", b""))
                calls = self.assert_probe_calls()
                self.assertEqual({args[0] for args in calls}, tools)
                if "docker" in tools:
                    self.assertTrue({SERVER, BUILDX_VERSION, BUILDX_INSPECT}.issubset(calls))
                if "go" in tools:
                    self.assertTrue({GO_VERSION, GO_TARGET}.issubset(calls))

    def test_missing_required_tools_fail_in_each_mode(self):
        for mode, tools in TOOLS_BY_MODE.items():
            for tool in sorted(tools):
                with self.subTest(mode=mode, tool=tool):
                    self.configure(tools - {tool})
                    self.assert_failure(self.check(mode), rf"\b{tool}\b", r"missing|not found|unavailable")

    def test_wrong_host_uses_observed_architecture(self):
        self.configure(IMAGE_TOOLS, overrides={HOST: {"stdout": "Linux aarch64\n"}})
        self.assert_failure(self.check("image"), r"uname|host|runner", r"x86_64|amd64")

    def test_wrong_docker_server_platform_uses_server_version(self):
        self.configure(IMAGE_TOOLS, overrides={SERVER: {"stdout": "linux/arm64\n"}})
        calls = self.assert_failure(self.check("image"), "docker", r"amd64|architecture|platform")
        self.assertIn(SERVER, calls)

    def test_builder_platform_must_come_from_platform_list(self):
        unsupported_builder = "Name: native\nPlatforms: linux/arm64\nLabels: expected=linux/amd64\n"
        self.configure(IMAGE_TOOLS, overrides={BUILDX_INSPECT: {"stdout": unsupported_builder}})
        calls = self.assert_failure(self.check("image"), "buildx", r"amd64|architecture|platform")
        self.assertIn(BUILDX_INSPECT, calls)

    def test_go_toolchain_must_be_native_linux_amd64(self):
        for mode in ("setup", "release-setup"):
            with self.subTest(mode=mode):
                self.configure(TOOLS_BY_MODE[mode], overrides={
                    GO_VERSION: {"stdout": "go version go1.27.5 linux/arm64\n"},
                })
                calls = self.assert_failure(
                    self.check(mode), r"\bgo\b", r"amd64|architecture|platform",
                )
                self.assertIn(GO_VERSION, calls)

    def test_go_effective_target_must_be_linux_amd64(self):
        for mode in ("setup", "release-setup"):
            for target in ("linux\narm64\n", f"linux\namd64\n{UNTRUSTED_OUTPUT}"):
                with self.subTest(mode=mode, target=target):
                    self.configure(TOOLS_BY_MODE[mode], overrides={GO_TARGET: {"stdout": target}})
                    calls = self.assert_failure(
                        self.check(mode), r"\bgo\b", r"target|amd64|architecture|platform|invalid",
                    )
                    self.assertIn(GO_TARGET, calls)

    def test_timeout_must_be_gnu(self):
        self.configure(IMAGE_TOOLS, overrides={TIMEOUT: {"stdout": "timeout (BusyBox) 1.36.1\n"}})
        self.assert_failure(self.check("image"), "timeout", "gnu")

    def test_release_setup_requires_curl_with_https_support(self):
        http_only = {"stdout": CURL_VERSION + "Protocols: http\n"}
        self.configure(TOOLS_BY_MODE["release-setup"], overrides={
            CURL: http_only, CURL_WITHOUT_CONFIG: http_only,
        })
        self.assert_failure(self.check("release-setup"), "curl", "https")

    def test_docker_failure_reports_exit_without_raw_output(self):
        self.configure(IMAGE_TOOLS, overrides={
            SERVER: {"stdout": UNTRUSTED_OUTPUT, "stderr": UNTRUSTED_OUTPUT, "exit": 17},
        })
        calls = self.assert_failure(self.check("image"), "docker", r"(exit|status|code)[^\n]*\b17\b")
        self.assertIn(SERVER, calls)

    def test_failed_launch_is_distinct_from_a_nonzero_exit(self):
        self.configure(SETUP_TOOLS, broken="go")
        self.assert_failure(self.check("setup"), r"\bgo\b", r"launch|start|execute|unavailable|not found")

    def test_signal_reports_signal_without_raw_output(self):
        self.configure(IMAGE_TOOLS, overrides={BUILDX_INSPECT: {"signal": True}})
        self.assert_failure(self.check("image"), "buildx", r"(signal[^\n]*\b15\b)|SIGTERM")

    def test_external_termination_stops_active_probe_and_its_descendant(self):
        self.configure(IMAGE_TOOLS, overrides={
            SERVER: {"hold": True, "stdout": UNTRUSTED_OUTPUT, "stderr": UNTRUSTED_OUTPUT},
        })
        arguments = (sys.executable, "-I", "-B", "Scripts/check-build-tools", "image")
        receipt = self.commands / "active.json"
        keepalive = self.commands / "active.fifo"
        os.mkfifo(keepalive, mode=0o600)
        reader = os.open(keepalive, os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, reader)
        with self.start(*arguments) as checker:
            try:
                deadline = time.monotonic() + 5
                while not receipt.exists() and checker.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(receipt.exists(), "Docker probe did not report that it started")
                calls_before_signal = self.assert_probe_calls()
                self.assertIn(SERVER, calls_before_signal)
                with self.assertRaises(BlockingIOError):
                    os.read(reader, 1)
                checker.send_signal(signal.SIGTERM)
                stdout, stderr = checker.communicate(timeout=5)
                result = subprocess.CompletedProcess(arguments, checker.returncode, stdout, stderr)
                self.assertEqual(
                    self.assert_failure(result, "docker", r"signal|terminat|cancel"),
                    calls_before_signal,
                )
                # Both fixture processes hold the FIFO open until they exit.
                readable, _, _ = select.select([reader], [], [], 2)
                self.assertTrue(readable, "probe or its descendant survived cancellation")
                self.assertEqual(os.read(reader, 1), b"")
            finally:
                if receipt.exists():
                    active = json.loads(receipt.read_text(encoding="utf-8"))
                    self.stop_group(active["group"])
                self.stop_group(checker.pid)

    def test_stalled_docker_server_probe_has_a_deadline(self):
        self.configure(IMAGE_TOOLS, overrides={SERVER: {"wait": True}})
        self.assert_failure(self.check("image"), "docker", r"timed out|timeout|deadline")

    def test_oversized_builder_output_is_refused_without_raw_output(self):
        self.configure(IMAGE_TOOLS, overrides={
            BUILDX_INSPECT: {"stdout": PROBE_OUTPUT[BUILDX_INSPECT] + UNTRUSTED_OUTPUT * 40000},
        })
        self.assert_failure(self.check("image"), "buildx", r"output.*(large|limit|bound)|oversiz|excess")

    def test_malformed_docker_platform_is_refused_without_raw_output(self):
        self.configure(IMAGE_TOOLS, overrides={SERVER: {"stdout": f"linux/amd64\n{UNTRUSTED_OUTPUT}"}})
        self.assert_failure(self.check("image"), "docker", r"invalid|unexpected|amd64|architecture|platform")

    def test_build_entry_stops_before_staging(self):
        stage_directory = self.directory / "stage"
        self.configure(TOOLS_BY_MODE["stage"], overrides={SERVER: {"exit": 17}}, shell=True)
        result = self.invoke("/bin/bash", "Scripts/build-image", "--stage", str(stage_directory))
        calls = self.assert_failure(result, "docker", r"(exit|status|code)[^\n]*\b17\b")
        self.assertIn(SERVER, calls)
        self.assertFalse(stage_directory.exists())

    def test_setup_entry_stops_before_packaging(self):
        self.configure_python_startup(SETUP_TOOLS, overrides={GO_VERSION: {"exit": 17}})
        result = self.invoke("/bin/bash", "Scripts/package-setup")
        calls = self.assert_failure(result, r"\bgo\b", r"(exit|status|code)[^\n]*\b17\b")
        self.assertIn(GO_VERSION, calls)
        self.assertTrue((self.commands / "timed-python").exists())

    def test_release_setup_entry_refuses_missing_gh_without_blocking_local_setup(self):
        self.configure_python_startup(TOOLS_BY_MODE["release-setup"] - {"gh"})
        result = self.invoke("/bin/bash", "Scripts/package-setup", "--release")
        self.assert_failure(result, r"\bgh\b", r"missing|not found|unavailable")
        self.assertTrue((self.commands / "timed-python").exists())
        local = self.check("setup")
        self.assertEqual((local.returncode, local.stdout, local.stderr), (0, b"", b""))
        self.assert_probe_calls()

    def test_python_startup_reports_missing_interpreter(self):
        self.configure_python_startup()
        (self.commands / "python3").unlink()
        result = self.invoke("/bin/bash", "Scripts/check-build-python")
        self.assert_failure(result, "python3?", r"missing|not found|unavailable|required")
        self.assertFalse((self.commands / "timed-python").exists())

    def test_python_startup_reports_exit_without_raw_output(self):
        self.configure_python_startup()
        self.install_noisy_python()
        result = self.invoke("/bin/bash", "Scripts/check-build-python")
        self.assert_failure(result, "python3?", r"(exit|status|code)[^\n]*\b17\b")
        self.assertEqual((self.commands / "python-calls").read_text(encoding="utf-8"), "timed\n")

    def test_setup_entries_refuse_missing_python_before_checking_other_tools(self):
        for mode, arguments in (("setup", ()), ("release-setup", ("--release",))):
            with self.subTest(mode=mode):
                self.configure_python_startup(TOOLS_BY_MODE[mode])
                (self.commands / "python3").unlink()
                result = self.invoke("/bin/bash", "Scripts/package-setup", *arguments)
                calls = self.assert_failure(result, "python3?", r"missing|not found|unavailable|required")
                self.assertEqual(calls, [])
                self.assertFalse((self.commands / "timed-python").exists())

    def test_setup_entries_stop_after_one_bounded_python_failure(self):
        for mode, arguments in (("setup", ()), ("release-setup", ("--release",))):
            with self.subTest(mode=mode):
                self.configure_python_startup(TOOLS_BY_MODE[mode])
                self.install_noisy_python()
                result = self.invoke("/bin/bash", "Scripts/package-setup", *arguments)
                calls = self.assert_failure(result, "python3?", r"(exit|status|code)[^\n]*\b17\b")
                self.assertEqual(calls, [])
                self.assertEqual((self.commands / "python-calls").read_text(encoding="utf-8"), "timed\n")


if __name__ == "__main__":
    unittest.main()
