# SPDX-License-Identifier: AGPL-3.0-only
"""Crash recovery for the original installation's offline restore."""

from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
import json
import os
import re

from backup import _private_file
from encrypted_backup import _same_file
from first_install.stack import SetupError
from plan import unique_settings


MARKER = ".ponsonby-restoring"
RECOVERY = "An interrupted restore needs the same archive, project and approval. Leave the installation offline."
_LIMIT = 24 * 1024 * 1024
_DIGEST = re.compile(r"[0-9a-f]{64}")


def preparation_name(approval):
    if not _DIGEST.fullmatch(approval):
        raise SetupError(RECOVERY)
    return ".ponsonby-restore-preparing-" + approval


def path_digest(name):
    return sha256(name.encode()).hexdigest()


@dataclass(frozen=True)
class Journal:
    receipt: dict
    writes: tuple[str, ...]
    tail: bytes
    info: os.stat_result

    @property
    def active(self):
        return self.writes[-1] if self.writes else None

    def check_resume(self, scope, archive, before, after, entries, archived, *, compose_staged):
        receipt = self.receipt
        if (receipt["archive"] != archive or receipt["scope"] != scope or receipt["after"] != after
                or before not in (receipt["before"], receipt["after"])):
            raise SetupError(RECOVERY)
        # Compose is staged only after every volume write has been verified.
        # A same-image restore may start and finish with identical Compose bytes.
        switched = before != receipt["before"]
        if compose_staged and (switched or receipt["before"] == after):
            raise SetupError(RECOVERY)
        originals = receipt["baseline"]
        seen = set()
        changes = []
        for name, target in archived.items():
            entry = entries[name]
            if entry.directory:
                continue
            path = path_digest(name)
            seen.add(path)
            original = originals.get(path)
            if original is None:
                raise SetupError(RECOVERY)
            position = len(changes)
            if original != target:
                changes.append(path)
                # Each synced line permits exactly one file to be in flight.
                if path == self.active and not self.tail:
                    continue
            if entry.digest != (target if position < len(self.writes) else original):
                raise SetupError(RECOVERY)
        if seen != originals.keys() or tuple(changes[:len(self.writes)]) != self.writes:
            raise SetupError(RECOVERY)
        if switched or compose_staged:
            if (self.tail or tuple(changes) != self.writes or
                    any(entry.digest != archived[name] for name, entry in entries.items())):
                raise SetupError(RECOVERY)
        # A partial final line never authorizes a write. Accept only a prefix
        # of the next expected operation, with all previous files complete.
        if self.tail and (len(changes) <= len(self.writes)
                          or not changes[len(self.writes)].encode("ascii").startswith(self.tail)):
            raise SetupError(RECOVERY)

    @contextmanager
    def progress(self, fd):
        handle = os.open(MARKER, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(handle, "ab", buffering=0) as progress:
            if not _same_file(self.info, os.fstat(handle)):
                raise SetupError(RECOVERY)
            if self.tail:
                progress.truncate(self.info.st_size - len(self.tail))
            # A previously interrupted sync must complete before any volume write.
            os.fsync(handle)
            os.fsync(fd)
            yield progress


def read_journal(fd):
    try:
        with _private_file(fd, MARKER, owner=0) as marker:
            info = os.fstat(marker.fileno())
            if info.st_size > _LIMIT:
                raise SetupError(RECOVERY)
            header = marker.readline(_LIMIT + 1)
            if not header.endswith(b"\n"):
                raise SetupError(RECOVERY)
            value = json.loads(header, object_pairs_hook=unique_settings)
            writes = []
            tail = b""
            while line := marker.readline(66):
                if re.fullmatch(rb"[0-9a-f]{1,64}", line) and not marker.read(1):
                    tail = line
                    break
                if not re.fullmatch(rb"[0-9a-f]{64}\n", line):
                    raise SetupError(RECOVERY)
                writes.append(line[:-1].decode("ascii"))
            if not _same_file(info, os.stat(MARKER, dir_fd=fd, follow_symlinks=False)):
                raise SetupError(RECOVERY)
    except FileNotFoundError:
        return None
    except (OSError, ValueError, SetupError):
        raise SetupError(RECOVERY) from None
    fields = {"approval", "scope", "archive", "before", "after", "baseline"}
    if isinstance(value, dict) and "approvalStore" in value:
        fields.add("approvalStore")
    if not isinstance(value, dict) or value.keys() != fields:
        raise SetupError(RECOVERY)
    baseline = value["baseline"]
    if not isinstance(baseline, dict) or not all(
        _DIGEST.fullmatch(name) and isinstance(digest, str) and _DIGEST.fullmatch(digest)
        for name, digest in baseline.items()
    ) or not all(isinstance(value[name], str) and _DIGEST.fullmatch(value[name])
                 for name in fields - {"baseline"}):
        raise SetupError(RECOVERY)
    return Journal(value, tuple(writes), tail, info)


def start_journal(fd, receipt):
    # Only called after a complete revalidation of the original approved plan.
    # No volume can have changed until this file has been atomically published.
    stage = preparation_name(receipt["approval"])
    data = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
    if len(data) + 65 * len(receipt["baseline"]) > _LIMIT:
        raise SetupError(RECOVERY)
    if stage in os.listdir(fd):
        with _private_file(fd, stage, owner=0) as partial:
            if not data.startswith(partial.read(len(data) + 1)):
                raise SetupError(RECOVERY)
        os.unlink(stage, dir_fd=fd)
    with _private_file(fd, stage, create=True, owner=0) as marker:
        if marker.write(data) != len(data):
            raise SetupError(RECOVERY)
        marker.flush()
        os.fsync(marker.fileno())
        if MARKER in os.listdir(fd) or not _same_file(
            os.fstat(marker.fileno()), os.stat(stage, dir_fd=fd, follow_symlinks=False)
        ):
            raise SetupError(RECOVERY)
        os.rename(stage, MARKER, src_dir_fd=fd, dst_dir_fd=fd)
        info = os.fstat(marker.fileno())
    os.fsync(fd)
    return Journal(receipt, (), b"", info)


def begin_write(progress, name):
    record = path_digest(name).encode("ascii") + b"\n"
    handle = progress.fileno()
    if os.fstat(handle).st_size + len(record) > _LIMIT or progress.write(record) != len(record):
        raise SetupError(RECOVERY)
    os.fsync(handle)
