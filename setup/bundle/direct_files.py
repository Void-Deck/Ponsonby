# SPDX-License-Identifier: AGPL-3.0-only
"""The small, closed set of files used by an existing direct HTTPS project."""

import ctypes
import fcntl
from hashlib import sha256
import json
import os
import re
import secrets
import stat
from tempfile import TemporaryDirectory

from first_install.stack import _DIRECTORY_FLAGS, _trusted_parent, SetupError
from plan import unique_settings

BASE = "compose.yaml"
OVERRIDE = "compose.override.yaml"
EVENTS = "compose.direct-events.yaml"
ENV = ".env"
PREVIOUS = "compose.previous.yaml"
EXTRA_FILES = (OVERRIDE, EVENTS, ENV)
LIMITS = {BASE: 1024 * 1024, OVERRIDE: 8192, EVENTS: 16384, ENV: 8192, PREVIOUS: 1024 * 1024}
_FILES = "Check the direct Compose files. Use regular private files owned by the installation account."
_CHANGED = "The direct project changed. Check the stopped project and its backup before continuing."
_SWITCH = "The project needs a writable local directory with Linux atomic directory exchange support."


class UnexpectedProjectFiles(SetupError):
    """The active files do not belong to this installation layout."""


def read_file(fd, name, owner):
    source = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    with os.fdopen(source, "rb") as stream:
        info = os.fstat(source)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600 or not 0 < info.st_size <= LIMITS[name]):
            raise SetupError(f"Check {name}. Use a regular file owned by the installation account with mode 0600.")
        raw = stream.read(LIMITS[name] + 1)
        current = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if (len(raw) != info.st_size or not os.path.samestat(info, current)
                or info.st_size != current.st_size or info.st_mtime_ns != current.st_mtime_ns
                or info.st_ctime_ns != current.st_ctime_ns):
            raise SetupError(_CHANGED)
        return raw


def project_file_names(directory, fd, ignored):
    names = set(os.listdir(fd)) - set(ignored)
    if not os.path.samestat(os.fstat(fd), directory.lstat()) or BASE not in names:
        raise UnexpectedProjectFiles(_FILES)
    if names - LIMITS.keys():
        raise UnexpectedProjectFiles(
            "Unexpected files or unfinished upgrade in the project. Check overrides and recovery files.")
    if (ENV in names) != (EVENTS in names):
        raise UnexpectedProjectFiles("Keep the original event delivery file and its .env settings together.")
    return tuple(name for name in LIMITS if name in names)


def read_project(directory, fd, *, owner=None, ignored=()):
    if owner is None:
        owner = os.geteuid()
    files = {}
    for name in project_file_names(directory, fd, ignored):
        try:
            files[name] = read_file(fd, name, owner)
        except OSError:
            raise SetupError(f"Check {name}. Use a private regular file owned by the installation account.") from None
    return files


def compose_model(raw):
    # Older direct installers prepended two comments. They are not evidence
    # of trust. The entire parsed recipe still has to match the bundled one.
    if raw.startswith(b"#"):
        header = re.match(rb"# Ponsonby layout [0-9a-f]{64}\n# Ponsonby compose [0-9a-f]{64}\n", raw)
        if not header:
            raise SetupError("Check the generated direct Compose header and JSON body.")
        raw = raw[header.end():]
    try:
        model = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_settings)
        if not isinstance(model, dict):
            raise ValueError
        return model
    except (ValueError, RecursionError):
        raise SetupError("Use a generated JSON Compose file. Follow the manual guide for custom YAML.") from None


def file_digest(files):
    hashes = {name: sha256(raw).hexdigest() for name, raw in files.items()}
    return sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()


def _exchange(parent, first, second):
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    # RENAME_EXCHANGE keeps the project path present throughout the switch.
    if rename is None or rename(parent, os.fsencode(first), parent, os.fsencode(second), 2) != 0:
        raise SetupError(_SWITCH)


def check_exchange(directory, fd):
    """Exercise the filesystem before stopping services or starting a restore."""
    try:
        with _trusted_parent(directory, owner=os.fstat(fd).st_uid) as parent:
            if os.fstat(fd).st_dev != os.fstat(parent).st_dev or os.path.ismount(directory):
                raise SetupError(_SWITCH)
            with TemporaryDirectory(dir=directory.parent) as scratch:
                probe = os.open(scratch, _DIRECTORY_FLAGS)
                try:
                    for name in ("first", "second"):
                        os.mkdir(name, mode=0o700, dir_fd=probe)
                    _exchange(probe, "first", "second")
                    os.fsync(probe)
                finally:
                    os.close(probe)
    except OSError:
        raise SetupError(_SWITCH) from None


def exchange_project(directory, fd, original, replacement, *, completed_journal=None):
    """Commit all pins together. Only the project files move, never Docker storage."""
    metadata = os.fstat(fd)
    owner = metadata.st_uid
    ignored = (completed_journal,) if completed_journal else ()
    stage = ".ponsonby-switch-" + secrets.token_hex(16)
    with _trusted_parent(directory, owner=owner) as parent:
        os.mkdir(stage, mode=0o700, dir_fd=parent)
        staged = os.open(stage, _DIRECTORY_FLAGS, dir_fd=parent)
        written = {}
        try:
            fcntl.flock(staged, fcntl.LOCK_EX | fcntl.LOCK_NB)
            os.fchmod(staged, 0o700)
            for name, data in replacement.items():
                output = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=staged)
                with os.fdopen(output, "wb") as stream:
                    written[name] = os.fstat(output)
                    if os.geteuid() != owner:
                        os.fchown(output, owner, metadata.st_gid)
                    os.fchmod(output, 0o600)
                    stream.write(data)
                    stream.flush()
                    os.fsync(output)
            if os.geteuid() != owner:
                os.fchown(staged, owner, metadata.st_gid)
            os.fsync(staged)
            if (read_project(directory.with_name(stage), staged, owner=owner) != replacement
                    or read_project(directory, fd, owner=owner, ignored=ignored) != original):
                raise SetupError(_CHANGED)
            # Both names are direct children of the same trusted parent. Hold
            # locks on both directories until the caller owns the new one.
            previous = {name: os.stat(name, dir_fd=fd, follow_symlinks=False)
                        for name in (*original, *ignored)}
            old = os.dup(fd)
            try:
                _exchange(parent, stage, directory.name)
                # Keep the previous generation until the switch is durable
                # and both locked directories have been checked again.
                written = None
                os.dup2(staged, fd, inheritable=False)
                staged, old = old, staged
            finally:
                os.close(old)
            os.fsync(parent)
            if (read_project(directory.with_name(stage), staged, owner=owner, ignored=ignored) != original
                    or read_project(directory, fd, owner=owner) != replacement):
                raise SetupError(_CHANGED)
            written = previous
        finally:
            try:
                if written is not None and os.path.samestat(
                        os.fstat(staged), os.stat(stage, dir_fd=parent, follow_symlinks=False)):
                    for name, expected in written.items():
                        if not os.path.samestat(expected, os.stat(name, dir_fd=staged, follow_symlinks=False)):
                            raise SetupError(_CHANGED)
                        os.unlink(name, dir_fd=staged)
                    os.rmdir(stage, dir_fd=parent)
                    os.fsync(parent)
            finally:
                os.close(staged)
