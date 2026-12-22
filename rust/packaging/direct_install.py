# SPDX-License-Identifier: AGPL-3.0-only
"""Switch the Compose definition on current data, under the project directory lock."""

import hashlib
import os
from pathlib import Path
import stat
import tempfile


ACTIVE = "compose.yaml"
BACKUP = "compose.previous.yaml"
INTENT = ".ponsonby-upgrading.yaml"
RETAINED_BACKUP = ".ponsonby-retained-backup.yaml"


def read_record(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022
                or not 0 < info.st_size <= 1024 * 1024):
            raise ValueError
        content = source.read(1024 * 1024 + 1)
        if len(content) != info.st_size:
            raise ValueError
        return content


def _save(path, data, descriptor):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".direct-", delete=False) as stream:
        staged = Path(stream.name)
        try:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(staged, path)
            os.fsync(descriptor)
        finally:
            staged.unlink(missing_ok=True)


def _read_optional(path):
    return read_record(path) if os.path.lexists(path) else None


def switch(directory, previous, candidate, actions, *, rollback, retained_backup_digest):
    """The intent always identifies the Rust candidate, including during rollback."""
    active, backup, pending = (directory / name for name in (ACTIVE, BACKUP, INTENT))
    retained_backup = directory / RETAINED_BACKUP
    current = read_record(active)
    resuming = os.path.lexists(pending)
    if current not in (previous, candidate) or previous == candidate:
        raise ValueError
    if resuming and read_record(pending) != candidate:
        raise ValueError
    previous_backup = _read_optional(backup)
    if resuming and previous_backup is None:
        raise ValueError
    staged = _read_optional(retained_backup)
    if not isinstance(retained_backup_digest, str) or len(retained_backup_digest) != 64:
        raise ValueError
    # The temporary copy belongs to the predecessor's receipt. Until the backup
    # is replaced, both files hold the exact same bytes.
    if staged is not None:
        if (not resuming or hashlib.sha256(staged).hexdigest() != retained_backup_digest
                or previous_backup not in (previous, staged)):
            raise ValueError
    if current == previous:
        if (previous_backup is not None and previous_backup != previous
                and hashlib.sha256(previous_backup).hexdigest() != retained_backup_digest):
            raise ValueError
    elif previous_backup != previous:
        raise ValueError
    if not resuming and current == candidate and not rollback:
        actions.verify_rust()
        return
    if not resuming and current == previous and rollback:
        raise ValueError

    def check_checkpoint(active_bytes):
        if (read_record(active) != active_bytes or read_record(pending) != candidate
                or _read_optional(backup) != previous_backup or _read_optional(retained_backup) != staged):
            raise ValueError

    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)

    def discard_retained_backup():
        nonlocal staged
        if staged is not None:
            retained_backup.unlink()
            os.fsync(descriptor)
            staged = None

    try:
        if not resuming:
            if not rollback:
                actions.preflight()
                if (read_record(active) != previous or _read_optional(backup) != previous_backup
                        or os.path.lexists(pending) or os.path.lexists(retained_backup)):
                    raise ValueError
                if previous_backup is None:
                    # A durable intent always has a recoverable predecessor.
                    _save(backup, previous, descriptor)
                    previous_backup = previous
            _save(pending, candidate, descriptor)
        check_checkpoint(current)
        if not rollback and previous_backup != previous:
            if previous_backup is not None and staged is None:
                _save(retained_backup, previous_backup, descriptor)
                staged = previous_backup
            _save(backup, previous, descriptor)
            previous_backup = previous
            check_checkpoint(current)
        actions.drain()
        check_checkpoint(current)
        if rollback and current == candidate:
            # Discard this backup while the candidate is still active so a retry
            # cannot mistake the rollback for an abort before activation.
            discard_retained_backup()
        # Compose records this exact filename on the live service containers.
        target = previous if rollback else candidate
        if current != target:
            _save(active, target, descriptor)
        check_checkpoint(target)
        if not rollback and staged is not None:
            discard_retained_backup()
            check_checkpoint(target)
        if rollback:
            actions.start_previous()
            actions.verify_previous()
        else:
            actions.start_rust()
            actions.verify_rust()
        check_checkpoint(target)
        if staged is not None:
            # An aborted switch preserves the active release's original rollback target.
            os.replace(retained_backup, backup)
            os.fsync(descriptor)
            previous_backup, staged = staged, None
            check_checkpoint(target)
        pending.unlink()
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
