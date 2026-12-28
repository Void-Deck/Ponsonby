# SPDX-License-Identifier: AGPL-3.0-only
"""Check publication authority and report bounded, credential-free command failures."""

from contextlib import contextmanager, suppress
import json
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import sys
import tempfile
import time


REPOSITORY = "Void-Deck/Ponsonby"
PACKAGE = "ghcr.io/void-deck/ponsonby-server"
VERSION = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[0-9]+)?")
MANIFEST_LIMIT = 4 * 1024**2
STDERR_LIMIT = 64 * 1024
CURL_CAUSES = {
    6: "dns", 7: "connection", 22: "http-error", 28: "timeout",
    35: "tls", 47: "redirect-limit", 60: "certificate", 63: "output-limit",
}


def require(condition, message):
    if not condition:
        raise SystemExit(message)


class OutputLimit(Exception):
    pass


def capture(child, data, limit, timeout):
    """Drain both pipes under one deadline, including the wait after EOF."""
    deadline = time.monotonic() + timeout
    stdout, stderr = bytearray(), bytearray()
    with selectors.DefaultSelector() as pipes:
        pipes.register(child.stdout, selectors.EVENT_READ, (stdout, limit))
        pipes.register(child.stderr, selectors.EVENT_READ, (stderr, STDERR_LIMIT))
        if child.stdin:
            pipes.register(child.stdin, selectors.EVENT_WRITE)
        while pipes.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            for key, _ in pipes.select(remaining):
                if key.fileobj is child.stdin:
                    try:
                        data = data[os.write(key.fd, data[:512]):]
                    except BrokenPipeError:
                        data = b""
                    if not data:
                        pipes.unregister(key.fileobj)
                        child.stdin.close()
                    continue
                buffer, cap = key.data
                block = os.read(key.fd, min(65536, cap - len(buffer) + 1))
                if not block:
                    pipes.unregister(key.fileobj)
                elif len(buffer) + len(block) > cap:
                    raise OutputLimit
                else:
                    buffer.extend(block)
    child.wait(timeout=max(0, deadline - time.monotonic()))
    return stdout, stderr


class Publication:
    """One invocation. A write stays unverified until all readbacks succeed."""

    def __init__(self):
        self.write_pending = False
        self.defer_cancel = False
        self.stopping = False
        self.cancel_signal = None
        self.begin("preflight", "inputs")

    def cancel(self, signum, frame):
        # A late signal must not interrupt teardown or replace the primary failure.
        if self.cancel_signal or self.stopping:
            return
        self.cancel_signal = signum
        if not self.defer_cancel:
            self.check_cancelled()

    def check_cancelled(self):
        if self.cancel_signal:
            self.observation = f" signal={self.cancel_signal}"
            self.fail("cancelled")

    def begin(self, phase, operation, asset=None):
        self.step = f"phase={phase} operation={operation}"
        if asset:
            self.step += f" asset={asset}"
        self.observation = ""

    def verified(self):
        self.write_pending = False

    def summary(self, message, digest):
        self.begin("summary", "report")
        # Flush once here so a closed summary pipe fails inside the publisher.
        data = f"{message}\n{digest}\n".encode("ascii")
        self.check(os.write(sys.stdout.fileno(), data) == len(data), "local-io")

    def fail(self, cause):
        self.stopping = True
        outcome = " outcome=unresolved" if self.write_pending else ""
        raise SystemExit(f"Publication failed {self.step}{self.observation} cause={cause}{outcome}")

    def check(self, condition, cause="invalid-response"):
        if not condition:
            self.fail(cause)

    def run(self, phase, operation, command, *, timeout, limit, data=None, env=None,
            asset=None, absent=None):
        self.begin(phase, operation, asset)
        self.defer_cancel = True
        try:
            child = subprocess.Popen(
                command, env=env, start_new_session=True,
                stdin=subprocess.PIPE if data else subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
        except OSError as error:
            self.defer_cancel = False
            self.check_cancelled()
            self.observation = " launch=failed"
            if isinstance(error, FileNotFoundError):
                self.fail("not-found")
            if isinstance(error, PermissionError):
                self.fail("permission-denied")
            self.fail("unknown")
        if phase == "write":
            self.write_pending = True
        try:
            with child:
                try:
                    # Popen now has a cleanup owner, even if cancelled during launch.
                    self.defer_cancel = False
                    self.check_cancelled()
                    stdout, stderr = capture(child, data, limit, timeout)
                except BaseException:
                    self.stopping = True
                    # A helper can keep pipes open after its parent exits.
                    with suppress(ProcessLookupError):
                        os.killpg(child.pid, signal.SIGKILL)
                    raise
        except (TimeoutError, subprocess.TimeoutExpired):
            self.observation = f" timeout={timeout}s"
            self.fail("timeout")
        except OutputLimit:
            self.observation = " capture=stopped"
            self.fail("output-limit")
        except OSError:
            self.fail("command-io")

        code = child.returncode
        if code < 0:
            self.observation = f" signal={-code}"
            self.fail("unknown")
        self.observation = f" exit={code}"
        if code == 0:
            return stdout
        if code == 1 and absent and not stdout and absent(stderr):
            return None
        self.fail(CURL_CAUSES.get(code, "unknown") if command[0] == "curl" else "unknown")

    @contextmanager
    def workspace(self, prefix):
        # Defer cancellation until the private directory has a cleanup owner.
        self.defer_cancel = True
        directory = tempfile.TemporaryDirectory(prefix=prefix)
        try:
            self.defer_cancel = False
            self.check_cancelled()
            yield Path(directory.name)
        except BaseException:
            self.stopping = True
            with suppress(OSError):
                directory.cleanup()
            raise
        else:
            self.defer_cancel = True
            self.begin("cleanup", "private-directory")
            try:
                directory.cleanup()
            except OSError:
                self.check_cancelled()
                self.fail("local-io")
            self.defer_cancel = False
            self.check_cancelled()


def run_publisher(publish, directory):
    report = Publication()

    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, report.cancel)
    try:
        publish(directory, report)
    except SystemExit as error:
        if report.cancel_signal:
            print(error, file=sys.stderr)
            signal.signal(report.cancel_signal, signal.SIG_DFL)
            os.kill(os.getpid(), report.cancel_signal)
        raise
    except OSError:
        report.fail("local-io")
    except (ValueError, TypeError, KeyError, RecursionError):
        report.fail("invalid-response")


def upstream_refs(report, phase, *names):
    output = report.run(phase, "git-refs",
                        ["git", "ls-remote", f"https://github.com/{REPOSITORY}.git", *names],
                        timeout=30, limit=64 * 1024)
    refs = {}
    for row in output.decode("ascii").splitlines():
        sha, name = row.split("\t")
        report.check(name in names and name not in refs and re.fullmatch("[0-9a-f]{40}", sha))
        refs[name] = sha
    return refs


def publication_tag(source, *, release_only=False):
    require(os.environ["GITHUB_REPOSITORY"] == REPOSITORY
            and os.environ["GITHUB_REPOSITORY_ID"] == "1507871327"
            and os.environ["GITHUB_EVENT_NAME"] == "workflow_run"
            and os.environ["GITHUB_REF"] == "refs/heads/main"
            and re.fullmatch("[0-9a-f]{40}", source), "Invalid publisher identity.")
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
    run = event["workflow_run"]
    require(event["action"] == "completed" and run["conclusion"] == "success"
            and run["head_repository"]["id"] == 1507871327 and run["head_sha"] == source,
            "Invalid upstream run.")
    if release_only:
        require(run["event"] == "release" and run["status"] == "completed",
                "Expected a completed versioned release.")
    if run["event"] == "push":
        require(run["path"] == ".github/workflows/verify.yml" and run["status"] == "completed"
                and run["head_branch"] == "main", "Invalid development run.")
        return f"dev-{source}"
    version = run["display_title"]
    require(run["event"] == "release" and run["path"] == ".github/workflows/image.yml"
            and len(version) <= 128 and VERSION.fullmatch(version), "Invalid release run.")
    return version


def check_publication(source, tag_name, token, report, phase):
    main = "refs/heads/main"
    if tag_name == f"dev-{source}":
        refs = upstream_refs(report, phase, main)
        report.check(refs.get(main) == source, "main-mismatch")
        return
    ref = f"refs/tags/{tag_name}"
    peeled = ref + "^{}"
    refs = upstream_refs(report, phase, main, ref, peeled)
    report.check(refs.get(main) == source, "main-mismatch")
    report.check(ref in refs and refs.get(peeled, refs[ref]) == source, "tag-mismatch")
    output = report.run(
        phase, "release-api", ["gh", "api", f"repos/{REPOSITORY}/releases/tags/{tag_name}"],
        env={**os.environ, "GH_TOKEN": token}, timeout=30, limit=8 * 1024**2,
    )
    release = json.loads(output)
    report.check(release["tag_name"] == tag_name and release["draft"] is False
                 and release["published_at"], "release-mismatch")
    return release
