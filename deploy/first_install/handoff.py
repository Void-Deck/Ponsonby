# SPDX-License-Identifier: AGPL-3.0-only
"""Hand a running loopback wizard to an operator or another local program."""

from contextlib import contextmanager, suppress
import json
import math
import os
from pathlib import Path
import re
import resource
import secrets
import shutil
import signal
import stat
import sys
import time

from .stack import Host, SetupError
from .wizard import open_wizard

_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_CANCEL_SIGNALS = {signal.SIGINT, signal.SIGTERM, signal.SIGHUP}
_SSH_DESTINATION = re.compile(r"(?:[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}@)?[A-Za-z0-9][A-Za-z0-9_.-]{0,252}")
_CODE_PARENT_ERROR = "Choose an absolute code file path in an existing private directory with mode 0700."


def report_status(status, **fields):
    print(json.dumps({"status": status, **fields}), flush=True)


def _cancel_setup(_signal, _frame):
    raise KeyboardInterrupt


@contextmanager
def _defer_cancellation():
    # A pending signal can interrupt file creation after the syscall succeeds.
    previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, _CANCEL_SIGNALS)
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)


@contextmanager
def _code_parent(raw_path):
    path = Path(raw_path)
    if path.anchor != "/" or not path.name or ".." in path.parts or os.fspath(raw_path).endswith("/"):
        raise SetupError(_CODE_PARENT_ERROR)

    parent = None
    try:
        try:
            parent = os.open("/", _DIRECTORY_FLAGS)
            for component in path.parent.parts[1:]:
                child = os.open(component, _DIRECTORY_FLAGS, dir_fd=parent)
                os.close(parent)
                parent = child
            metadata = os.fstat(parent)
        except (OSError, ValueError):
            raise SetupError(_CODE_PARENT_ERROR) from None
        if metadata.st_uid != os.geteuid() or stat.S_IMODE(metadata.st_mode) != 0o700:
            raise SetupError(_CODE_PARENT_ERROR)
        yield parent, path.name
    finally:
        if parent is not None:
            os.close(parent)


@contextmanager
def _write_code(raw_path, code):
    if raw_path is None:
        yield
        return

    descriptor = None
    # Keep the verified directory and file open until cleanup. A renamed parent
    # or a replacement at the original path must not redirect removal.
    with _code_parent(raw_path) as (parent, name):
        try:
            with _defer_cancellation():
                try:
                    descriptor = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                         0o600, dir_fd=parent)
                    with open(descriptor, "w", encoding="ascii", closefd=False) as code_file:
                        code_file.write(code + "\n")
                except (OSError, ValueError):
                    raise SetupError("Could not create the private code file. Choose an unused file name.") from None
            yield
        finally:
            if descriptor is not None:
                with _defer_cancellation():
                    try:
                        with suppress(FileNotFoundError):
                            entry = os.stat(name, dir_fd=parent, follow_symlinks=False)
                            if os.path.samestat(entry, os.fstat(descriptor)):
                                os.unlink(name, dir_fd=parent)
                    except OSError:
                        raise SetupError("Could not remove the private code file. Remove it before trying again.") from None
                    finally:
                        os.close(descriptor)


def valid_ssh(value: str) -> bool:
    return value == "" or _SSH_DESTINATION.fullmatch(value) is not None


def _show_browser_instructions(url, code, forward, expires_in):
    if forward:
        print("Copy this command into a second terminal on the computer running your browser.")
        print(f"\n    {forward}\n")
        print("Keep the second terminal open. If another tunnel uses this port, close it and run the command again.")
        print("Press Ctrl+C in the second terminal to close the tunnel when setup ends.")
    print(f"Open {url} in your browser on this host or through the SSH port forward.")
    minutes = math.ceil(expires_in / 60)
    duration = f"about {minutes} minutes" if minutes > 1 else f"{expires_in} seconds"
    print(f"You have {duration} to enter this one-time code and complete the form.\n\n    {code}\n")
    print("Keep the installer terminal open. Keep the code and the client secret private.", flush=True)


def _show_time_left(minutes):
    unit = "minute" if minutes == 1 else "minutes"
    print(f"{minutes} {unit} left to finish setup in your browser.", flush=True)


def _serve_setup(host, ssh, code_path, wizard_options):
    code = secrets.token_urlsafe(24)
    with open_wizard(host, code, **wizard_options) as server, _write_code(code_path, code):
        authority = server.authority
        url = f"http://{authority}/"
        forward = f"ssh -N -o ExitOnForwardFailure=yes -L {authority}:{authority} {ssh}" if ssh else None
        expires_in = max(0, math.ceil(server.deadline - time.monotonic()))
        if code_path is None:
            _show_browser_instructions(url, code, forward, expires_in)
        else:
            waiting = {"url": url, "expiresInSeconds": expires_in}
            if forward:
                waiting["forward"] = forward
            report_status("waiting", **waiting)
        server.serve(on_minute=_show_time_left if code_path is None else None)
        if not server.completed:
            raise SetupError(server.failure or "Setup closed without confirming activation.")

    mcp = f"https://{host.mcp}/mcp"
    if code_path is not None:
        report_status("installed", mcp=mcp)
    else:
        services = "five" if host.event_network else "four"
        print(f"All {services} services are healthy. Keep {host.directory}/compose.yaml and the Docker volumes.")


def run_install(host: Host, ssh: str = "", code_file: Path | str | None = None, **wizard_options) -> None:
    host.validate(system_only=True)
    if not valid_ssh(ssh):
        raise SetupError("Use an SSH host alias or user@host.")
    if code_file is None and not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise SetupError("Start setup interactively in a private terminal.")
    if os.path.lexists(host.directory):
        raise SetupError("Choose a new directory. Setup cannot replace an installation.")
    if not all(shutil.which(tool) for tool in ("docker", "openssl")):
        raise SetupError("Install Docker with Compose and OpenSSL on this host first.")
    with installation_signals():
        _serve_setup(host, ssh, code_file, wizard_options)


@contextmanager
def installation_signals():
    previous_umask = os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    handlers = {sig: signal.signal(sig, _cancel_setup) for sig in _CANCEL_SIGNALS}
    try:
        yield
    finally:
        for sig, previous in handlers.items():
            signal.signal(sig, previous)
        os.umask(previous_umask)
