"""Settle one installer and its descendants in the SSH server's PID namespace."""

import ctypes
import fcntl
import os
from pathlib import Path
import signal
import subprocess
import sys
from time import monotonic, sleep


GRACE_SECONDS = 45
POLL_SECONDS = 0.1
PR_SET_CHILD_SUBREAPER = 36


def finish_descendants(cancelled):
    # A subreaper adopts helpers even when they changed process group or session.
    # Adopted PIDs cannot be reused until this process reaps them.
    child_list = Path(f"/proc/self/task/{os.getpid()}/children")
    signalled = set()
    while True:
        try:
            child, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if child:
            signalled.discard(child)
            continue
        if cancelled():
            for descendant in map(int, child_list.read_text(encoding="ascii").split()):
                if descendant not in signalled:
                    try:
                        os.kill(descendant, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                    signalled.add(descendant)
        sleep(POLL_SECONDS)


def launch(control, arguments):
    interrupted = False

    def interrupt(_signum, _frame):
        nonlocal interrupted
        interrupted = True

    def cancelled():
        return interrupted or (control / "cancel").exists()

    for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, interrupt)
    if ctypes.CDLL(None, use_errno=True).prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
        return 1
    with (control / "lease").open("rb") as lease:
        fcntl.flock(lease, fcntl.LOCK_EX)
        if cancelled() or (control / "started").exists() or (control / "settled").exists():
            return 1
        (control / "started").touch(mode=0o600, exist_ok=False)
        try:
            process = subprocess.Popen(arguments, stdin=subprocess.DEVNULL, start_new_session=True)
        except OSError:
            finish_descendants(lambda: True)
            (control / "settled").touch(mode=0o600, exist_ok=False)
            raise
        with process as child:
            sent = False
            while child.poll() is None:
                if cancelled() and not sent:
                    child.terminate()
                    sent = True
                sleep(POLL_SECONDS)
        finish_descendants(lambda: cancelled() or child.returncode != 0)
        (control / "settled").touch(mode=0o600, exist_ok=False)
        return child.returncode if child.returncode >= 0 else 128 - child.returncode


def settle(control):
    (control / "cancel").touch(mode=0o600)
    deadline = monotonic() + GRACE_SECONDS
    with (control / "lease").open("rb") as lease:
        while monotonic() < deadline:
            try:
                fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                sleep(POLL_SECONDS)
                continue
            if not (control / "started").exists():
                # A launch delayed by failed transport must see cancellation under this lease.
                (control / "settled").touch(mode=0o600)
            return 0 if (control / "settled").exists() else 1
    return 1


def main():
    operation, directory, *arguments = sys.argv[1:]
    control = Path(directory)
    if operation == "run" and arguments:
        return launch(control, arguments)
    if operation == "settle" and not arguments:
        return settle(control)
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except OSError:
        sys.exit("Could not establish the SSH install process state.")
