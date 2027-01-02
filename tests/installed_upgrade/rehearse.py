#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Rehearse rc.1 to rc.3 and rollback with an already-issued fictional OAuth session."""
from argparse import ArgumentParser
from contextlib import ExitStack, contextmanager
from http.client import HTTPException
import importlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from uuid import uuid4

SOURCE = Path(__file__).resolve().parent
sys.path.insert(0, str(SOURCE))

from protocol import (
    ConsentFlow, HOLDER, MAILCOW, OTHER, TOOLS, Reader, ReaderLifecycleError, ReaderLifetime, ReaderOutcome,
    RehearsalError, SyntheticPeers, require,
)
from rehearsal_diagnostics import Operation, rehearsal_cleanup, rehearsal_operation

WORK_DATA = "/var/lib/ponsonby"
STAGE = "/opt/ponsonby/ponsonby-stage"
REHEARSAL_CA = "/fixture/ca.pem"
RELAY = "/run/ponsonby-mail-link"
INGRESS = "/run/ponsonby-ingress"
SIGN_IN = "/run/ponsonby-sign-in"
DOCKER = ("docker", "--host", "unix:///var/run/docker.sock")
DOCKER_ENV = {name: value for name, value in os.environ.items()
              if name not in {"DOCKER_CONTEXT", "DOCKER_HOST", "DOCKER_TLS", "DOCKER_TLS_VERIFY"}}
REHEARSAL_LABEL = "org.void-deck.ponsonby.rehearsal"
VERIFIED = {"status": "verified", "consent": "unchanged"}
PERMISSIONS = {"listEnabled": True, "plainTextBody": True}
ENABLED = {"status": "multi-mailbox-enabled"}


def exec_command(command, *, stdin=None, environment=None, timeout=35):
    return subprocess.run(command, input=stdin, env=environment, capture_output=True, timeout=timeout, check=False)


def result_stdout(result, operation):
    require(result.returncode == 0, f"{operation} failed (exit {result.returncode})")
    return result.stdout


def docker(*arguments, stdin=None, timeout=35):
    return exec_command((*DOCKER, *arguments), stdin=stdin, environment=DOCKER_ENV, timeout=timeout)


def inspect_image(image, expected_reference, expected_revision):
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", image) is not None, "pass full local image IDs")
    require(re.fullmatch(r"ghcr\.io/void-deck/ponsonby-server@sha256:[0-9a-f]{64}",
                         expected_reference or "") is not None, "pass full immutable Ponsonby Server image references")
    require(re.fullmatch(r"[0-9a-f]{40}", expected_revision or "") is not None, "pass full OCI source revisions")
    rows = json.loads(result_stdout(docker("image", "inspect", image), "local image inspect"))
    require(isinstance(rows, list) and len(rows) == 1, "local image identity was ambiguous")
    row = rows[0]
    require(row["Id"] == image and (row["Os"], row["Architecture"]) == ("linux", "amd64"),
            "local image ID or Linux/amd64 platform differs")
    require(expected_reference in (row.get("RepoDigests") or []), "local registry digest membership differs")
    labels = row["Config"].get("Labels") or {}
    require(labels.get("org.opencontainers.image.revision") == expected_revision, "image source revision differs")


class Execution:
    def __init__(self, install, native):
        self.install = install
        self.native = native
        self.diagnostic_peers = None
        self.work = install.work
        self.mcp = self.work / "mcp"
        self.oauth = self.work / "oauth"
        self.relay = self.work / "relay"
        self.ca = install.inputs / "ca.pem"
        for directory in (self.mcp, self.oauth, self.relay):
            directory.mkdir(mode=0o700)
        self.mcp_socket = self.mcp / "mcp.sock"
        self.oauth_socket = self.oauth / "oauth.sock"

    def command(self, image, *args, writable=(), stdin=None):
        if self.native:
            return exec_command((image, *args), stdin=stdin)
        name = f"ponsonby-rehearsal-{uuid4().hex}"
        try:
            return docker("run", "--rm", "--interactive", *self.docker_options(name, writable),
                          image, *args, stdin=stdin)
        finally:
            self.remove_owned_container(name)

    def installed(self, image, operation, *args, writable=()):
        with rehearsal_operation(Operation.OWNER_COMMAND):
            result = self.command(image, "owner-installed", self.install.stage_root, operation, *args, writable=writable)
            return json.loads(result_stdout(result, operation))

    def docker_options(self, name, writable):
        args = ["--name", name, "--label", f"{REHEARSAL_LABEL}={name}",
                "--pull=never", "--platform=linux/amd64", "--network=none", "--read-only",
                "--cap-drop=ALL", "--security-opt=no-new-privileges", "--log-driver=none",
                "--user", f"{os.getuid()}:{os.getgid()}", "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,mode=1777"]
        args.extend(self.mount(self.install.inputs, "/fixture", read_only=True))
        args.extend(self.data_mounts(writable))
        return args + ["--entrypoint", STAGE]

    def data_mounts(self, writable):
        args = self.mount(self.install.data, WORK_DATA, read_only=True)
        for entry in writable:
            args.extend(self.mount(self.install.data / entry, f"{WORK_DATA}/{entry}", read_only=False))
        return args

    def docker_reader_options(self):
        return []

    @staticmethod
    def mount(source, target, *, read_only):
        return ["--mount", f"type=bind,source={source},target={target}" + (",readonly" if read_only else "")]

    @staticmethod
    def container_id(name):
        result = docker("container", "ls", "--all", "--no-trunc", "--quiet",
                        "--filter", f"name=^/{re.escape(name)}$")
        identifiers = result_stdout(result, "rehearsal container listing").decode("ascii").splitlines()
        if not identifiers:
            return None
        require(len(identifiers) == 1 and re.fullmatch(r"[0-9a-f]{64}", identifiers[0]),
                "rehearsal container listing returned an invalid identity")
        return identifiers[0]

    def container_status(self, name):
        identifier = self.container_id(name)
        if identifier is None:
            return None
        result = docker("container", "inspect", identifier)
        rows = json.loads(result_stdout(result, "rehearsal container inspection"))
        require(isinstance(rows, list) and len(rows) == 1, "rehearsal container inspection was ambiguous")
        row = rows[0]
        labels = row["Config"].get("Labels") or {}
        require(row["Id"] == identifier and row["Name"] == "/" + name and
                labels.get(REHEARSAL_LABEL) == name, "container ownership differs")
        return row

    def remove_owned_container(self, name):
        row = self.container_status(name)
        if row is not None:
            result_stdout(docker("container", "rm", "--force", row["Id"]), "rehearsal container cleanup")
            require(self.container_id(name) is None, "rehearsal container cleanup could not confirm absence")

    @contextmanager
    def listening(self, image, *, environment=None, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                  native_arguments=()):
        peers = self.diagnostic_peers
        number = peers.reader_lifetime.number + 1 if peers is not None else 0

        def track(phase):
            if peers is not None:
                peers.reader_lifetime = ReaderLifetime(number, phase)

        track("starting")
        try:
            with ExitStack() as reader:
                with rehearsal_operation(Operation.READER_STARTUP):
                    running = reader.enter_context(self._listening(image, environment, stdout, stderr, native_arguments))
                track("running")
                try:
                    with rehearsal_operation(Operation.READER_EXCHANGE):
                        yield running
                finally:
                    track("stopping")
                with rehearsal_operation(Operation.READER_SHUTDOWN):
                    reader.close()
        except BaseException:
            track("unverified-stop")
            raise
        else:
            track("stopped")

    @contextmanager
    def _listening(self, image, environment, stdout, stderr, native_arguments):
        for path in (self.mcp_socket, self.oauth_socket):
            if path.exists():
                require(stat.S_ISSOCK(path.lstat().st_mode), "unexpected prior listener path")
                path.unlink()
        if self.native:
            process = subprocess.Popen((image, "serve-installed", self.install.stage_root,
                                        str(self.ca), str(self.mcp_socket), str(self.oauth_socket), str(self.relay),
                                        *native_arguments),
                                       env=environment, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr)

            def kill_if_running():
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)

            def require_running(reason):
                exit_status = process.poll()
                if exit_status is not None:
                    raise ReaderLifecycleError(reason, ReaderOutcome.EXITED, exit_status=exit_status)
                return True

            with rehearsal_cleanup(kill_if_running, Operation.READER_CLEANUP):
                self.wait_ready(lambda: require_running("installed reader stopped before creating its listeners"))
                yield
                require_running("native reader stopped before shutdown")
                process.terminate()
                exit_status = process.wait(timeout=10)
                if exit_status != 0:
                    raise ReaderLifecycleError("native reader did not stop cleanly", ReaderOutcome.ABNORMAL_SHUTDOWN,
                                               exit_status=exit_status)
            return

        require(environment is None and stdout == stderr == subprocess.DEVNULL and not native_arguments,
                "reader environment, output and argument overrides require a native fixture")
        name = f"ponsonby-rehearsal-{uuid4().hex}"
        options = self.docker_options(name, ("sessions",))
        mounts = self.mount(self.mcp, INGRESS, read_only=False)
        mounts += self.mount(self.oauth, SIGN_IN, read_only=False)
        mounts += self.mount(self.relay, RELAY, read_only=True)

        def container_running():
            state = (self.container_status(name) or {}).get("State", {})
            if state.get("Running", False):
                return True
            if state.get("Status") == "exited":
                raise ReaderLifecycleError("installed reader stopped before creating its listeners", ReaderOutcome.EXITED,
                                           exit_status=state.get("ExitCode"))
            return False

        with rehearsal_cleanup(lambda: self.remove_owned_container(name), Operation.READER_CLEANUP):
            result_stdout(docker("run", "--detach", *mounts, *options, *self.docker_reader_options(),
                                 image, "serve-installed",
                                 WORK_DATA, REHEARSAL_CA, INGRESS + "/mcp.sock", SIGN_IN + "/oauth.sock", RELAY),
                          "start installed reader")
            row = self.container_status(name)
            if row is None:
                raise ReaderLifecycleError("installed reader container was missing", ReaderOutcome.NOT_RUNNING)
            require(row["Image"] == image and row["HostConfig"]["NetworkMode"] == "none" and
                    not row["HostConfig"]["PortBindings"], "installed reader image or isolation differs")
            self.wait_ready(container_running)
            yield row
            result_stdout(docker("container", "stop", "--timeout", "10", row["Id"]), "stop installed reader")
            state = (self.container_status(name) or {}).get("State")
            if state is None or state["Running"] or state["ExitCode"] != 0:
                observed_exit = state and not state["Running"] and state.get("Status") == "exited"
                exit_status = state["ExitCode"] if observed_exit else None
                raise ReaderLifecycleError("installed reader did not stop cleanly", ReaderOutcome.ABNORMAL_SHUTDOWN,
                                           exit_status=exit_status)

    def wait_ready(self, running):
        deadline = monotonic() + 12
        while monotonic() < deadline:
            if not running():
                raise ReaderLifecycleError("installed reader stopped before creating its listeners",
                                           ReaderOutcome.NOT_RUNNING)
            if all(path.exists() and stat.S_ISSOCK(path.lstat().st_mode)
                   for path in (self.mcp_socket, self.oauth_socket)):
                return
            sleep(0.15)
        raise ReaderLifecycleError("installed reader did not create both Unix listeners in time",
                                   ReaderOutcome.LISTENER_TIMEOUT)


def clone_sessions(source, destination, snapshot):
    shutil.copytree(source, destination)
    require(snapshot(source) == snapshot(destination), "sessions copy differs in files, bytes, modes or ownership")


def ensure_access(runtime, image, expected):
    require(runtime.installed(image, "verify-upgrade") == VERIFIED, "verify-upgrade receipt differs")
    require(runtime.installed(image, "inbox-access", "--status") == expected, "inbox grant revision or policy changed")
    require(runtime.installed(image, "doctor-local") == PERMISSIONS, "doctor-local permissions differ")


def verify_holder(reader, original, original_reference):
    reader.check_tools(original, TOOLS, client_card=False)
    reader.list_message(original, HOLDER)
    reader.message_body(original, original_reference, HOLDER)


def run_rehearsal(options, work, fixture):
    runtime = Execution(fixture.Installation(work, not options.native), options.native)
    install = runtime.install
    tls_fixture = importlib.import_module("check_enrollment")
    context = tls_fixture.tls_context(work / "tls", runtime.ca, "mailcow.example.test", create_authority=True)
    runtime.ca.chmod(0o400)
    # The TLS helper creates the CA key beside its certificate. The reader requires only public CA bytes.
    runtime.ca.with_suffix(".key").unlink()
    access = install.prepare_enrollment(legacy=True)
    access["listFields"] = ["subject"]
    enrollment = json.loads(install.config_file.read_bytes())["oauth"]
    client_secret = (install.data / "reader" / "client-secret").read_text(encoding="ascii").strip()
    require(enrollment["mailcowOrigin"] == MAILCOW, "fixture Mailcow origin differs")
    previous, candidate = options.previous, options.candidate
    initialized = runtime.command(previous, "owner", install.stage_owner_file, "initialize",
                                  writable=fixture.DIRECTORIES)
    result_stdout(initialized, "initialize legacy holder enrollment")

    before = runtime.installed(previous, "inbox-access", "--status")
    updated = runtime.command(previous, "owner", install.stage_owner_file, "inbox-access", "--stdin-json",
                              writable=("grants", "anchor"),
                              stdin=json.dumps({**access, "expectedRevision": before["revision"]}).encode("ascii"))
    result_stdout(updated, "configure legacy inbox grant")
    granted = runtime.installed(previous, "inbox-access", "--status")
    revision = granted["revision"]
    require(re.fullmatch(r"[0-9a-f]{32}", revision) and revision != before["revision"] and
            granted["listEnabled"] is True and granted["plainTextBody"] is True and
            granted["listFields"] == ["subject"], "expected a new, nonempty inbox grant revision")
    ensure_access(runtime, previous, granted)
    print("PASS legacy owner initialization and nonempty grant", flush=True)

    peers = SyntheticPeers(context)
    reader = Reader(runtime.mcp_socket, runtime.oauth_socket, enrollment["clientId"], client_secret, peers)
    sessions = install.data / "sessions"
    backup = work / "offline-sessions"
    with peers.serve(runtime.relay):
        with runtime.listening(previous):
            original = reader.connect(HOLDER)
            reader.check_tools(original.access, TOOLS, client_card=False)
            original_reference = reader.list_message(original.access, HOLDER)
            reader.message_body(original.access, original_reference, HOLDER)
        require((sessions / "sign-in.sqlite").is_file() and (sessions / "sign-in.sqlite").stat().st_size > 0,
                "stopped legacy reader did not retain a sign-in ledger")
        clone_sessions(sessions, backup, fixture.snapshot)
        backup_snapshot = fixture.snapshot(backup)
        protected = {path: value for path, value in fixture.snapshot(install.data).items()
                     if path.parts[:1] != ("sessions",)}
        print("PASS original runtime issued a usable session and stopped for complete sessions backup", flush=True)

        ensure_access(runtime, candidate, granted)
        with runtime.listening(candidate):
            verify_holder(reader, original.access, original_reference)
            reader.connect(OTHER, flow=ConsentFlow.REFUSED_MAILBOX)
        print("PASS candidate before activation reused the original bearer and refused the second mailbox", flush=True)

        before_activation = fixture.snapshot(sessions)
        require(runtime.installed(candidate, "enable-multi-mailbox", writable=("sessions",)) == ENABLED,
                "multi-mailbox activation receipt differs")
        after_activation = fixture.snapshot(sessions)
        require(after_activation != before_activation, "activation did not persist a sessions change")
        require(runtime.installed(candidate, "enable-multi-mailbox", writable=("sessions",)) == ENABLED and
                fixture.snapshot(sessions) == after_activation, "repeat activation changed the migrated sessions")
        ensure_access(runtime, candidate, granted)

        with runtime.listening(candidate):
            verify_holder(reader, original.access, original_reference)
            other_session = reader.connect(OTHER, flow=ConsentFlow.LIST_ONLY)
            require(other_session.access != original.access, "second mailbox did not receive a distinct bearer")
            reader.check_tools(other_session.access, frozenset({"list_messages"}), client_card=False)
            other_reference = reader.list_message(other_session.access, OTHER)
            require(other_reference != original_reference, "different mailboxes reused a message reference")
            reader.denied_body(other_session.access, original_reference)
            reader.denied_body(other_session.access, other_reference)
            other_body_session = reader.connect(OTHER, flow=ConsentFlow.RECONNECT_FOR_BODY)
            require(other_body_session.access not in {original.access, other_session.access},
                    "secondary reconnect did not issue a distinct bearer")
            reader.check_tools(other_body_session.access, TOOLS, client_card=False)
            reader.message_body(other_body_session.access, other_reference, OTHER)
            reader.denied_body(other_body_session.access, original_reference)
            reader.denied_body(original.access, other_reference)
            reader.message_body(original.access, original_reference, HOLDER)
            verify_holder(reader, reader.refresh(original).access, original_reference)
        print("PASS activated candidate preserved the original access and refresh and served an isolated second mailbox",
              flush=True)

        require(fixture.snapshot(backup) == backup_snapshot, "offline sessions backup changed")
        require({path: value for path, value in fixture.snapshot(install.data).items()
                 if path.parts[:1] != ("sessions",)} == protected, "outside-sessions installation state changed")
        shutil.rmtree(sessions)
        clone_sessions(backup, sessions, fixture.snapshot)
        require(fixture.snapshot(sessions) == backup_snapshot, "complete restored sessions differ")
        ensure_access(runtime, previous, granted)

        with runtime.listening(previous):
            verify_holder(reader, original.access, original_reference)
            reader.rpc(other_session.access, "tools/list", status=401)
            reader.rpc(other_body_session.access, "tools/list", status=401)
            verify_holder(reader, reader.refresh(original).access, original_reference)
    print("PASS rollback restored all sessions files, original access, refresh, reference and grant revision", flush=True)


def parse_options():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--public-source", type=Path, required=True,
                        help="trusted pinned public rc.3 checkout or unpacked source archive")
    parser.add_argument("--previous", required=True, help="already-loaded original local image ID")
    parser.add_argument("--candidate", required=True, help="already-loaded candidate local image ID")
    parser.add_argument("--previous-ref", help="original immutable GHCR reference (required for Docker)")
    parser.add_argument("--candidate-ref", help="candidate immutable GHCR reference (required for Docker)")
    parser.add_argument("--previous-revision", help="original full OCI source revision label (required for Docker)")
    parser.add_argument("--candidate-revision", help="candidate full OCI source revision label (required for Docker)")
    parser.add_argument("--scratch-root", type=Path, default=Path("/tmp"),
                        help="short directory on the operator host for private temporary state")
    parser.add_argument("--native", action="store_true", help="instead use two absolute compiled stage paths; supplementary")
    return parser.parse_args()


def main():
    options = parse_options()
    os.umask(0o077)
    require(os.getuid() != 0, "run as a non-root user")
    require(options.previous != options.candidate, "two distinct executable identities are required")
    scratch_root = options.scratch_root.resolve(strict=True)
    if options.native:
        for binary in (options.previous, options.candidate):
            path = Path(binary)
            require(path.is_absolute() and path.is_file() and os.access(path, os.X_OK), "pass two absolute stage paths")
        require(Path(options.previous).resolve() != Path(options.candidate).resolve(), "native stages resolve to the same file")
    else:
        require(all(not any(character in str(path) for character in ",\"'\r\n")
                    for path in (options.scratch_root, scratch_root)),
                "Docker scratch root contains a comma, quote or line break")
        require(platform.system() == "Linux" and platform.machine() in {"x86_64", "amd64"},
                "use the local Linux AMD64 Docker host to bind Unix sockets")
        security = json.loads(result_stdout(docker("info", "--format", "{{json .SecurityOptions}}"), "local Docker info"))
        require(not any("rootless" in option or "userns" in option for option in (security or [])),
                "the offline bind test expects local identity-mapped Docker")
        inspect_image(options.previous, options.previous_ref, options.previous_revision)
        inspect_image(options.candidate, options.candidate_ref, options.candidate_revision)
        print("PASS immutable registry digests, source revision labels and Linux/amd64 image identities", flush=True)
    sys.path.insert(0, str(options.public_source.resolve() / "tests"))
    fixture = importlib.import_module("check_migration")
    with TemporaryDirectory(prefix="ponsonby-upgrade-", dir=scratch_root) as directory:
        longest_socket = Path(directory) / "relay" / "https.sock"
        require(len(os.fsencode(longest_socket)) < 104, "socket path too long; use a short scratch root")
        run_rehearsal(options, Path(directory), fixture)
    mode = "supplementary native rehearsal" if options.native else "offline Docker image rehearsal"
    print(f"PASS {mode} complete; synthetic scratch removed")


if __name__ == "__main__":
    try:
        main()
    except (RehearsalError, OSError, HTTPException, ValueError, AttributeError, TypeError, KeyError, ImportError,
            subprocess.SubprocessError) as error:
        reason = str(error) if isinstance(error, RehearsalError) else type(error).__name__
        raise SystemExit(f"FAIL: {reason}") from None
