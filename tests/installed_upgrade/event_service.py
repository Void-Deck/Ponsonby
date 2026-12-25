#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the installed event delivery daemon and its private trial lifecycle."""

from argparse import ArgumentParser
from contextlib import contextmanager
import errno
import json
import os
from pathlib import Path
import pty
import re
from select import select
import signal
import socket
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep

sys.path.insert(0, str(Path(__file__).resolve().parent))
from protocol import RehearsalError, require


WAIT_SECONDS = 10
HEALTH_SECONDS = 4
TERMINAL_LIMIT = 16384
TRIAL_LINE = re.compile(rb"(?:\A|\n)Trial code ([0-9a-f]{32})\r?\n")
OFFER_ID = "fictional-event-service-subscription"
OFFER_URL = "https://fictional-callback.invalid/event-service"
OFFER_SECRET = "whsec_" + "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU="
OFFER_FIELDS = tuple(value.encode("ascii") for value in (OFFER_ID, OFFER_URL, OFFER_SECRET))


def await_state(predicate, reason):
    limit = monotonic() + WAIT_SECONDS
    while monotonic() < limit:
        if predicate():
            return
        sleep(0.02)
    raise RehearsalError(reason)


def secure_socket(path):
    info = path.lstat()
    require(stat.S_ISSOCK(info.st_mode), f"{path.name} is not a socket")
    require(stat.S_IMODE(info.st_mode) == 0o600, f"{path.name} is not private")
    require(info.st_uid == os.geteuid(), f"{path.name} has the wrong owner")
    return info


def is_absent(path):
    return not os.path.lexists(path)


def require_private_output(output, codes=()):
    require(b"Trial code " not in output, "nonterminal output exposed a trial prompt")
    require(not any(value in output for value in (*OFFER_FIELDS, *codes)),
            "nonterminal output disclosed trial or fictional offer material")


def run(command, *, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=WAIT_SECONDS):
    return subprocess.run(command, stdin=stdin, stdout=stdout, stderr=subprocess.PIPE,
                          timeout=timeout, check=False)


def require_refusal(command, reason, *, codes=()):
    result = run(command)
    require(result.returncode > 0, f"{reason} did not return a controlled refusal")
    require_private_output(result.stdout + result.stderr, codes)


@contextmanager
def process(command, **streams):
    with subprocess.Popen(command, **streams) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.kill()
                child.communicate(timeout=WAIT_SECONDS)


@contextmanager
def terminal():
    controller, device = pty.openpty()
    try:
        with os.fdopen(device, "r+b", buffering=0) as subordinate:
            yield controller, subordinate
    finally:
        os.close(controller)


def terminal_chunk(controller, timeout):
    readable, _, _ = select([controller], [], [], timeout)
    if not readable:
        return None
    try:
        return os.read(controller, 4096)
    except OSError as error:
        if error.errno != errno.EIO:
            raise
        return b""  # Linux reports PTY hangup as EIO, macOS can return EOF.


def available_terminal_output(controller):
    output = bytearray()
    while chunk := terminal_chunk(controller, 0):
        output.extend(chunk)
        require(len(output) <= TERMINAL_LIMIT, "trial terminal exceeded the output limit")
    return bytes(output)


def await_trial_code(controller):
    output = bytearray()
    deadline = monotonic() + WAIT_SECONDS
    while (remaining := deadline - monotonic()) > 0:
        chunk = terminal_chunk(controller, remaining)
        if not chunk:
            break
        output.extend(chunk)
        require(len(output) <= TERMINAL_LIMIT, "trial terminal exceeded the output limit")
        match = TRIAL_LINE.search(output)
        if match:
            return match[1]
    raise RehearsalError("the trial terminal did not display a complete trial code")


@contextmanager
def terminal_client(command):
    with terminal() as (controller, device):
        with process(command, stdin=device, stdout=device, stderr=subprocess.PIPE) as client:
            device.close()
            yield client, controller


def require_nonterminal_refusals(command):
    for terminal_stream in ("neither", "stdin", "stdout"):
        with terminal() as (controller, device):
            stdin = device if terminal_stream == "stdin" else subprocess.DEVNULL
            stdout = device if terminal_stream == "stdout" else subprocess.PIPE
            result = run(command, stdin=stdin, stdout=stdout)
            require(result.returncode > 0,
                    f"trial accepted an invocation with terminal streams set to {terminal_stream}")
            output = (result.stdout or b"") + result.stderr + available_terminal_output(controller)
            require_private_output(output)


def require_busy_refusal(command, active_code):
    with terminal_client(command) as (client, controller):
        try:
            _, stderr = client.communicate(timeout=WAIT_SECONDS)
        except subprocess.TimeoutExpired:
            raise RehearsalError("second terminal did not promptly refuse the busy trial") from None
        require(client.returncode > 0, "second terminal accepted a concurrent trial")
        require_private_output(stderr + available_terminal_output(controller), (active_code,))


def reject_fictional_offer(endpoint, code):
    wrong_code = b"0" * 32 if code != b"0" * 32 else b"1" * 32
    offer = {"trial": wrong_code.decode("ascii"), "url": OFFER_URL,
             "secret": OFFER_SECRET, "id": OFFER_ID}
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(WAIT_SECONDS)
        connection.connect(str(endpoint))
        connection.sendall(json.dumps(offer).encode("ascii") + b"\n")
        with connection.makefile("rb") as response:
            require(response.readline(256) == b"failed\n", "trial did not refuse an unauthorized offer")
    return wrong_code


def check_directory_refusals(serve, health, shared, control, work):
    require_refusal([*serve[:-2], shared, shared], "shared and control directory alias")
    alias = work / "alias"
    alias.symlink_to(shared, target_is_directory=True)
    try:
        require_refusal([*serve[:-2], alias, control], "shared directory symlink")
    finally:
        alias.unlink()
    for directory in (shared, control):
        directory.chmod(0o755)
        try:
            require_refusal(serve, f"insecure {directory.name} directory")
            require(is_absent(control / "control.sock"), "unsafe startup created a control endpoint")
            require(is_absent(shared / "event.sock"), "unsafe startup created an event endpoint")
        finally:
            directory.chmod(0o700)
    sentinel = work / "sentinel"
    sentinel.write_bytes(b"unrelated fictional data\n")
    control_path = control / "control.sock"
    control_path.write_bytes(sentinel.read_bytes())
    try:
        require_refusal(serve, "regular file at the control socket path")
        require_refusal(health, "regular file in place of a live control socket")
        require(control_path.read_bytes() == sentinel.read_bytes(), "unsafe startup altered the control file")
    finally:
        control_path.unlink()
    event_path = shared / "event.sock"
    event_path.symlink_to(sentinel)
    try:
        require_refusal(serve, "symlink at the event socket path")
        require(event_path.is_symlink() and event_path.readlink() == sentinel,
                "unsafe startup replaced the event symlink")
        require(sentinel.read_bytes() == b"unrelated fictional data\n", "unsafe startup altered a symlink target")
    finally:
        event_path.unlink()


def await_ready(daemon, health, control_path):
    def responds():
        require(daemon.poll() is None, "event delivery daemon exited before readiness")
        if is_absent(control_path):
            return False
        result = run(health, timeout=HEALTH_SECONDS)
        require_private_output(result.stdout + result.stderr)
        return result.returncode == 0

    await_state(responds, "event delivery daemon did not answer health checks")
    secure_socket(control_path)


def require_healthy(health, codes=()):
    result = run(health, timeout=HEALTH_SECONDS)
    require(result.returncode == 0, "event health did not answer successfully")
    require_private_output(result.stdout + result.stderr, codes)


def require_unresponsive_refusal(daemon, health, control_path):
    def is_stopped():
        pid, status = os.waitpid(daemon.pid, os.WNOHANG | os.WUNTRACED)
        if pid == 0:
            return False
        require(os.WIFSTOPPED(status), "delivery daemon exited while the fixture paused it")
        return True

    daemon.send_signal(signal.SIGSTOP)
    try:
        # Observe the transition before issuing health, so the server cannot still answer.
        await_state(is_stopped, "delivery daemon did not enter the stopped state")
        secure_socket(control_path)
        result = run(health, timeout=HEALTH_SECONDS)
        require(result.returncode > 0, "health accepted a stopped daemon with a reachable socket")
        require_private_output(result.stdout + result.stderr)
    finally:
        daemon.send_signal(signal.SIGCONT)
    require_healthy(health)


def exercise(stage, work):
    shared, control = work / "shared", work / "control"
    for directory in (shared, control):
        directory.mkdir(mode=0o700)
    control_path = control / "control.sock"
    event_path = shared / "event.sock"
    serve = [stage, "event-delivery", shared, control]
    health = [stage, "event-health", control]
    trial = [stage, "event-trial", "--service", control]
    require_refusal(health, "health before the daemon starts")
    check_directory_refusals(serve, health, shared, control, work)
    isolated = dict(stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    with process(serve, **isolated) as daemon:
        await_ready(daemon, health, control_path)
        require(is_absent(event_path), "idle service exposed the event socket")
        require_unresponsive_refusal(daemon, health, control_path)
        control_identity = secure_socket(control_path)
        require_refusal(serve, "second daemon with the same socket directories")
        require(secure_socket(control_path).st_ino == control_identity.st_ino,
                "competing daemon replaced the live control socket")
        require_nonterminal_refusals(trial)
        require(is_absent(event_path), "a refused nonterminal invocation armed the event socket")

        with terminal_client(trial) as (first, terminal_output):
            first_code = await_trial_code(terminal_output)
            await_state(lambda: not is_absent(event_path), "active trial never exposed the event socket")
            event_identity = secure_socket(event_path)
            require_healthy(health, (first_code,))
            wrong_code = reject_fictional_offer(event_path, first_code)
            require_busy_refusal(trial, first_code)
            require(first.poll() is None, "a refused offer or competing client ended the active trial")
            require(secure_socket(event_path).st_ino == event_identity.st_ino,
                    "a refused offer or competing client replaced the event socket")
            first.terminate()
            _, stderr = first.communicate(timeout=WAIT_SECONDS)
            require_private_output(stderr, (first_code, wrong_code))

        await_state(lambda: is_absent(event_path), "client exit did not remove the event socket")
        require(daemon.poll() is None, "client exit stopped the delivery daemon")
        require_healthy(health, (first_code, wrong_code))

        with terminal_client(trial) as (second, terminal_output):
            second_code = await_trial_code(terminal_output)
            require(second_code != first_code, "new trial reused the previous trial code")
            await_state(lambda: not is_absent(event_path), "second trial did not expose the event socket")
            secure_socket(event_path)
            daemon.kill()
            stdout, stderr = daemon.communicate(timeout=WAIT_SECONDS)
            require(daemon.returncode == -signal.SIGKILL, "crash fixture did not kill the daemon")
            codes = (first_code, second_code, wrong_code)
            require_private_output(stdout + stderr, codes)
            _, client_stderr = second.communicate(timeout=WAIT_SECONDS)
            require_private_output(client_stderr, codes)

    secure_socket(control_path)
    secure_socket(event_path)
    require_refusal(health, "health with only a stale control socket", codes=codes)
    with process(serve, **isolated) as restarted:
        await_ready(restarted, health, control_path)
        require(is_absent(event_path), "daemon restart retained or replayed the prior trial")
        with terminal_client(trial) as (third, terminal_output):
            third_code = await_trial_code(terminal_output)
            require(third_code not in (first_code, second_code), "daemon restart reused a prior trial code")
            await_state(lambda: not is_absent(event_path), "trial after restart did not expose the event socket")
            secure_socket(event_path)
            codes = (*codes, third_code)
            require_healthy(health, codes)
            restarted.terminate()
            stdout, stderr = restarted.communicate(timeout=WAIT_SECONDS)
            require_private_output(stdout + stderr, codes)
            _, client_stderr = third.communicate(timeout=WAIT_SECONDS)
            require_private_output(client_stderr, codes)

    require(is_absent(event_path), "SIGTERM left the event socket behind")
    require(is_absent(control_path), "SIGTERM left the control socket behind")
    require_refusal(health, "health after SIGTERM", codes=codes)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--scratch-root", default=Path("/tmp"), type=Path)
    arguments = parser.parse_args()
    stage = arguments.candidate.resolve()
    scratch = arguments.scratch_root.resolve()
    if not stage.is_file() or not os.access(stage, os.X_OK):
        parser.error("--candidate must be an executable stage")
    if not scratch.is_dir():
        parser.error("--scratch-root must be an existing directory")
    try:
        with TemporaryDirectory(prefix="pes-", dir=scratch) as temporary:
            exercise(stage, Path(temporary))
    except RehearsalError as failure:
        parser.exit(1, f"Installed event service failed: {failure}\n")
    except (OSError, subprocess.SubprocessError) as failure:
        parser.exit(1, f"Installed event service fixture failed ({type(failure).__name__})\n")
    print("Installed event delivery service journeys passed")


if __name__ == "__main__":
    main()
