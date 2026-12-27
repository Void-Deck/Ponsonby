#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Test failed calendar pending-marker writes in a disposable native Linux reader."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parent
sys.path.insert(0, str(SOURCE))

import account_calendar as calendar
import event_trial as trial
import live_change_crash as crash
from live_change_peers import ChangePeers
import live_changes as changes
import live_events as live
import mailbox_consent as mail
from mailbox_peers import ALICE, BOB
from protocol import PeerRehearsalError, RehearsalError, Session, require

CASES = ("clean", "create", "existing", "file-sync", "directory-open", "directory-sync",
         "replacement", "missing-marker", "background-file-sync")
BEFORE_CREATION = {"create", "existing"}
SHIM = SOURCE / "calendar_pending_fault.c"


class StoragePeers(ChangePeers):
    def __init__(self, context):
        super().__init__(context)
        self.calendar_requests = []

    def respond(self, tls, method, path, headers, query, address):
        self.calendar_requests.append(address)
        super().respond(tls, method, path, headers, query, address)


@contextmanager
def reader_process(runtime, stage, stdout, stderr, *, variables=None, pass_fds=()):
    for path in (runtime.mcp_socket, runtime.oauth_socket):
        if path.exists():
            require(stat.S_ISSOCK(path.lstat().st_mode), "unexpected old reader listener")
            path.unlink()
    command = (stage, "serve-installed", runtime.install.stage_root, str(runtime.ca), str(runtime.mcp_socket),
               str(runtime.oauth_socket), str(runtime.relay))
    environment = {**os.environ, **(variables or {})}
    if variables is None:
        environment.pop("LD_PRELOAD", None)
    with subprocess.Popen(command, env=environment, pass_fds=pass_fds, stdin=subprocess.DEVNULL,
                          stdout=stdout, stderr=stderr) as process:
        try:
            runtime.wait_ready(lambda: process.poll() is None)
            yield process
            require(process.poll() is not None, "test omitted the reader shutdown")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)


def compile_shim(directory):
    library = directory / "calendar_pending_fault.so"
    built = subprocess.run(("cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
                            "-pthread", str(SHIM), "-o", str(library), "-ldl"),
                           capture_output=True, check=False, timeout=30)
    require(built.returncode == 0, "could not build the Linux calendar storage fixture")
    return library


def wait_for_injection(receipt, expected, *, timeout):
    deadline = monotonic() + timeout
    while monotonic() < deadline:
        raw = receipt.read_bytes()
        if raw:
            result = re.fullmatch(rb"([a-z-]+) (calendar-[a-zA-Z0-9_-]+\.pending) ([0-9]+)\n", raw)
            if result:
                stage, name, inode = result.groups()
                require(stage.decode("ascii") == expected, "the wrong filesystem operation was witnessed")
                return name.decode("ascii"), int(inode)
            require(b"\n" not in raw, "the filesystem witness was invalid")
        sleep(0.02)
    raise RehearsalError("the Linux fixture did not witness the expected filesystem operation")


def require_marker(path, inode):
    metadata = path.lstat()
    require(inode > 0 and metadata.st_ino == inode and stat.S_ISREG(metadata.st_mode),
            "the reader did not preserve the exact foreign marker")


def require_private_output(output, offset, values):
    output.seek(offset)
    diagnostics = output.read(256 * 1024 + 1)
    require(len(diagnostics) <= 256 * 1024, "unbounded reader diagnostics in the storage fixture")
    require(all(value.encode() not in diagnostics for value in values if value),
            "reader diagnostics exposed a private fixture path, account, credential, or identifier")
    return diagnostics


def approved_task(reader):
    alice, bob = crash.approve(reader)
    list_ref = calendar.native_task_list_ref(reader, bob)
    remote_task = changes.save_task(reader, bob, list_ref, crash.TASK_TITLE,
                                    "040edc20-c4bb-4fe3-912b-7839a5bdf367")
    arguments = crash.stored_task_reference(reader, bob, list_ref)
    before = crash.task_revision(reader, bob, arguments, "before the storage fault")
    crash.check_independent_calendar(reader, alice)
    return alice, bob, remote_task, arguments, before


def require_empty_anchor(anchor):
    require(not any(anchor.glob("calendar-*.pending")), "fixture started with a pending check")


def exercise(stage, library, work, case):
    runtime, reader = calendar.install_tasks(stage, work, StoragePeers, task_writes=True)
    peers = reader.peers
    anchor = runtime.install.data / "task-anchor"
    receipt = work / "fault-receipt"
    armed = work / "armed"
    background = case.startswith("background-")
    fault = case.removeprefix("background-")
    post_create = fault != "clean" and fault not in BEFORE_CREATION
    with (live.notify_peer(work / "notify") as listener,
          patch.dict(os.environ, {trial.TRIAL_ENV: str(work / "notify")}),
          ThreadPoolExecutor(1) as worker,
          (work / "reader.stdout").open("w+b", buffering=0) as stdout,
          (work / "reader.stderr").open("w+b", buffering=0) as stderr,
          receipt.open("wb", buffering=0) as witness):
        listener.settimeout(changes.POLL_DEADLINE)
        variables = {"LD_PRELOAD": str(library), "PONSONBY_FIXTURE_ANCHOR": str(anchor),
                     "PONSONBY_FIXTURE_FAULT": fault, "PONSONBY_FIXTURE_ARM": str(armed),
                     "PONSONBY_FIXTURE_RECEIPT_FD": str(witness.fileno())}
        subscription_id = ""
        if background:
            with peers.serve(runtime.relay), reader_process(runtime, stage, stdout, stderr) as child:
                alice, bob, remote_task, arguments, before = approved_task(reader)
                client = trial.TrialClient(reader, alice, bob)
                request = changes.parameters(changes.TASK, "pending-storage")
                since = len(peers.events)
                subscription = live.subscribe(client, worker, listener, bob, request)
                subscription_id = subscription["id"]
                changes.wait_for_reads(peers, listener, since, crash.COMBINED_POLL, "registered task baseline")
                require(crash.wait_for_shutdown(child, crash.start_shutdown(child)) == 0,
                        "reader did not stop cleanly after the successful subscription baseline")
            require_empty_anchor(anchor)
            crash.retire_relay_sockets(runtime)
            # The first reader and its peer are stopped. The restarted subscription is the
            # only combined-calendar operation that can reach the now-armed fixture.
            start = len(peers.calendar_requests)
            stdout_start = os.fstat(stdout.fileno()).st_size
            stderr_start = os.fstat(stderr.fileno()).st_size
            armed.touch(exist_ok=False)

        with peers.serve(runtime.relay), reader_process(runtime, stage, stdout, stderr, variables=variables,
                                                       pass_fds=(witness.fileno(),)) as child:
            operation_failure = None
            if not background:
                alice, bob, remote_task, arguments, before = approved_task(reader)
                require_empty_anchor(anchor)
                start = len(peers.calendar_requests)
                stdout_start = os.fstat(stdout.fileno()).st_size
                stderr_start = os.fstat(stderr.fileno()).st_size
                armed.touch(exist_ok=False)
                try:
                    if fault == "clean":
                        require(crash.task_revision(reader, bob, arguments, "with a healthy anchor") == before,
                                "clean pending-marker check changed the task revision")
                    else:
                        crash.check_task_refused(reader, bob, arguments)
                except RehearsalError as failure:
                    operation_failure = failure

            marker_name, inode = wait_for_injection(receipt, fault, timeout=25 if background else 12)
            require((inode == 0) == (fault in {"create", "missing-marker"}),
                    "marker existence disagreed with the injected phase")
            if operation_failure is not None:
                raise operation_failure
            marker = anchor / marker_name
            if fault in {"existing", "replacement"}:
                require_marker(marker, inode)
            if fault == "existing":
                require(marker.read_bytes() == b"fictional preexisting marker\n",
                        "the reader changed the preexisting marker")

            if fault == "missing-marker":
                require_empty_anchor(anchor)
                credentials = (bob.access, bob.refresh)
                del bob
                # The first HTTP exchange has closed. Use the same authorization on a
                # fresh connection so a revoked token cannot explain the second refusal.
                bob = Session(*credentials)
                retry = reader.call_json(bob, "get_task", arguments)
                require(retry == {"status": "unavailable", "message": "Task unavailable."},
                        "the same reader reopened the task after its pending marker disappeared")

            crash.check_independent_calendar(reader, alice)
            shutdown_stderr_start = os.fstat(stderr.fileno()).st_size
            exit_code = crash.wait_for_shutdown(child, crash.start_shutdown(child))
            require(exit_code > 0 if post_create else exit_code == 0,
                    "the reader reported the wrong graceful-shutdown outcome")
            private = (str(work), marker_name, marker_name.removeprefix("calendar-").removesuffix(".pending"),
                       remote_task, peers.members[remote_task].uid, crash.TASK_TITLE, *arguments.values(),
                       ALICE.address, ALICE.password, BOB.address, BOB.password, alice.access, alice.refresh,
                       bob.access, bob.refresh, subscription_id)
        require_private_output(stdout, stdout_start, private)
        diagnostics = require_private_output(stderr, stderr_start, private)
        if post_create:
            shutdown_diagnostics = diagnostics[shutdown_stderr_start - stderr_start:]
            require(b"calendar storage" in shutdown_diagnostics.lower(),
                    "graceful shutdown did not identify the calendar storage failure on stderr")
        provider_observed = BOB.address in peers.calendar_requests[start:]
        require(provider_observed == (fault == "clean"),
                "combined calendar provider activity disagreed with the marker outcome")
        require(ALICE.address in peers.calendar_requests[start:],
                "separate appointment calendar did not independently reach the provider")
        live.expect_no_delivery(listener, 0, "the failed or clean pending check")

        if fault in {"existing", "replacement"}:
            require_marker(marker, inode)
        if fault == "existing":
            # Remove only the marker supplied by the fixture, after proving the reader kept it.
            marker.unlink()
        if not post_create:
            require(not any(anchor.glob("calendar-*.pending")), "a successful or pre-create check left a new marker")

        if fault == "missing-marker":
            # This fault removed the durable marker, so only the live reader was tested.
            return

        crash.retire_relay_sockets(runtime)
        restart_stdout_start = os.fstat(stdout.fileno()).st_size
        restart_stderr_start = os.fstat(stderr.fileno()).st_size
        with peers.serve(runtime.relay), reader_process(runtime, stage, stdout, stderr) as child:
            crash.check_independent_calendar(reader, alice)
            if post_create:
                crash.check_task_refused(reader, bob, arguments)
                live.expect_no_delivery(listener, 0, "restart with an uncertain combined calendar")
            else:
                require(crash.task_revision(reader, bob, arguments, "after an uninstrumented restart") == before,
                        "the clean or pre-create check left persistent calendar failure")
            exit_code = crash.wait_for_shutdown(child, crash.start_shutdown(child))
            require(exit_code >= 0 if post_create else exit_code == 0,
                    "the restarted reader did not stop normally")
        require_private_output(stdout, restart_stdout_start, private)
        require_private_output(stderr, restart_stderr_start, private)
        if fault == "replacement":
            require_marker(marker, inode)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--scratch-root", type=Path, default=Path("/tmp").resolve())
    parser.add_argument("--case", choices=CASES)
    options = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() == 0:
        parser.error("run with a native Linux candidate as an unprivileged account")
    scratch = options.scratch_root
    if not scratch.is_absolute() or scratch.resolve() != scratch or not scratch.is_dir():
        parser.error("--scratch-root must be an existing canonical absolute directory")
    os.umask(0o077)
    selected = [options.case] if options.case else CASES
    try:
        stage = mail.binary_path(options.candidate)
        with TemporaryDirectory(prefix="pnfault-", dir=scratch) as build:
            library = compile_shim(Path(build))
            for case in selected:
                print(f"CHECK calendar pending storage {case}", flush=True)
                with TemporaryDirectory(prefix="pnstore-", dir=scratch) as work:
                    exercise(stage, library, Path(work), case)
                print(f"PASS calendar pending storage {case}", flush=True)
    except PeerRehearsalError as failure:
        print(f"Calendar pending storage failed: {failure.peer_failure.safe_diagnostic()}", file=sys.stderr)
        return 1
    except RehearsalError as failure:
        print(f"Calendar pending storage failed: {failure}", file=sys.stderr)
        return 1
    except Exception as failure:
        print(f"Calendar pending storage fixture failed ({type(failure).__name__})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
