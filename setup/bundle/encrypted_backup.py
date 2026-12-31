# SPDX-License-Identifier: AGPL-3.0-only
"""Stream a stopped installation through age and read back the stored bytes."""

from contextlib import contextmanager
from dataclasses import dataclass, field
from hashlib import file_digest, sha256
import io
import os
from pathlib import Path
import re
import secrets
from selectors import DefaultSelector, EVENT_READ, EVENT_WRITE
import shutil
import stat
import subprocess
import tarfile
import time
from typing import BinaryIO

from backup import (
    _ARCHIVE_TIMEOUT, _TAR_RECORD_SIZE, _archive_padding, _private_file,
    _verify_archive_members, _volume_archive, compose_inputs,
)
from direct_files import BASE, ENV, EVENTS, EXTRA_FILES, LIMITS, compose_model
from first_install.stack import SetupError, _STATE_VOLUMES, _trusted_parent


_FORMAT = "age-tar-v1"
_IDENTITY_ERROR = "Supply a private file with one native X25519 age recovery identity."
_DESTINATION_ERROR = "Choose a new backup file in your own private folder (0700) outside the installation."
_VERIFY_ERROR = "Could not verify the encrypted backup. Check the file and its separate recovery identity."
_SAVE_ERROR = "Could not save and verify the encrypted backup. Keep the last verified backup."
_IDENTITY_LIMIT = 8192
_CALENDAR_ROLES = ("task-state", "task-anchor")
_BACKUP_OPTIONS = {"--backup-file", "--recovery-identity"}


@dataclass(frozen=True)
class RecoveryIdentity:
    recipient: str
    identity: bytes = field(repr=False)
    age: str


@dataclass(frozen=True)
class EncryptedBackup:
    path: Path
    key: RecoveryIdentity
    parent_identity: tuple[int, int]

    def review(self):
        return dict(format=_FORMAT, destination=str(self.path), recipient=self.key.recipient)


def _absolute_file(value: str, error: str) -> Path:
    path = Path(value)
    if path.anchor != "/" or not path.name or ".." in path.parts or not value.isprintable():
        raise SetupError(error)
    return path


def _identity_bytes(value: str, owner: int) -> bytes:
    path = _absolute_file(value, _IDENTITY_ERROR)
    try:
        with _trusted_parent(path, owner=owner) as parent:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            with os.fdopen(fd, "rb") as source:
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner
                        or stat.S_IMODE(info.st_mode) not in (0o400, 0o600) or info.st_nlink != 1):
                    raise SetupError(_IDENTITY_ERROR)
                key_file = source.read(_IDENTITY_LIMIT + 1)
        keys = [line for line in key_file.splitlines() if line.strip() and not line.startswith(b"#")]
        if (len(key_file) > _IDENTITY_LIMIT or len(keys) != 1
                or not re.fullmatch(b"AGE-SECRET-KEY-1[A-Z0-9]{58}", keys[0])):
            raise SetupError(_IDENTITY_ERROR)
        return keys[0] + b"\n"
    except (SetupError, OSError):
        raise SetupError(_IDENTITY_ERROR) from None


def _read_identity(value: str, *, owner: int | None = None,
                   tools: tuple[str, str] | None = None) -> RecoveryIdentity:
    age, keygen = tools if tools is not None else (shutil.which("age"), shutil.which("age-keygen"))
    if not age or not keygen:
        raise SetupError("Install age and age-keygen to use an encrypted upgrade backup.")
    identity = _identity_bytes(value, os.geteuid() if owner is None else owner)
    try:
        result = subprocess.run([keygen, "-y"], input=identity, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, check=True, timeout=10, start_new_session=True)
        if not re.fullmatch(b"age1[a-z0-9]{58}\n", result.stdout):
            raise SetupError(_IDENTITY_ERROR)
        return RecoveryIdentity(result.stdout[:-1].decode("ascii"), identity, age)
    except (SetupError, OSError, subprocess.SubprocessError):
        raise SetupError(_IDENTITY_ERROR) from None


def _file_identity(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


@contextmanager
def _destination_parent(path: Path):
    try:
        with _trusted_parent(path) as parent:
            info = os.fstat(parent)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise SetupError(_DESTINATION_ERROR)
            yield parent
    except OSError:
        raise SetupError(_DESTINATION_ERROR) from None


def _require_unused(parent, name):
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise SetupError("The encrypted backup file already exists. Choose a new file.")


def review_encrypted_backup(options, directory: Path, installation_fd: int) -> EncryptedBackup:
    path = _absolute_file(options["--backup-file"], _DESTINATION_ERROR)
    if path.is_relative_to(directory):
        raise SetupError(_DESTINATION_ERROR)
    with _destination_parent(path) as parent:
        if os.path.samestat(os.fstat(parent), os.fstat(installation_fd)):
            raise SetupError(_DESTINATION_ERROR)
        _require_unused(parent, path.name)
        return EncryptedBackup(path, _read_identity(options["--recovery-identity"]),
                               _file_identity(os.fstat(parent)))


def recheck_backup_inputs(backup: EncryptedBackup, identity_path: str):
    """Confirm the selected files without starting another process at the stop boundary."""
    if (_identity_bytes(identity_path, os.geteuid()) != backup.key.identity
            or shutil.which("age") != backup.key.age):
        raise SetupError(_IDENTITY_ERROR)
    with _destination_parent(backup.path) as parent:
        if _file_identity(os.fstat(parent)) != backup.parent_identity:
            raise SetupError(_DESTINATION_ERROR)
        _require_unused(parent, backup.path.name)


class _AgePipe(io.RawIOBase):
    def __init__(self, stream, events, timeout=_ARCHIVE_TIMEOUT):
        self.fd = stream.fileno()
        self.events = events
        self.deadline = time.monotonic() + timeout
        self.selector = DefaultSelector()
        try:
            os.set_blocking(self.fd, False)
            self.selector.register(self.fd, events)
        except BaseException:
            self.selector.close()
            raise

    def close(self):
        self.selector.close()
        super().close()

    def readable(self):
        return self.events == EVENT_READ

    def writable(self):
        return self.events == EVENT_WRITE

    def _ready(self):
        if not self.selector.select(self.remaining()):
            raise TimeoutError

    def remaining(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        return remaining

    def readinto(self, buffer):
        self._ready()
        return os.readv(self.fd, [buffer])

    def write(self, data):
        pending = memoryview(data)
        while pending:
            self._ready()
            pending = pending[os.write(self.fd, pending):]
        return len(data)


class _VolumeReadback:
    def __init__(self, stream, header):
        self.header = header
        self.stream = stream
        self.digest = sha256()
        self.size = 0
        self.tail = b""

    def read(self, size):
        prefix = self.header[:size]
        self.header = self.header[len(prefix):]
        block = prefix + self.stream.read(size - len(prefix))
        self.digest.update(block)
        self.size += len(block)
        self.tail = (self.tail + block)[-(_TAR_RECORD_SIZE + 1024):]
        return block

    def verify_end(self, end):
        padding = _archive_padding(end)
        self.read(padding + 1)
        if self.size != end + padding or self.tail[-padding:] != bytes(padding):
            raise SetupError(_VERIFY_ERROR)


class _VolumeMember(tarfile.TarInfo):
    def _proc_member(self, archive):
        if self.type == tarfile.GNUTYPE_LONGNAME:
            if not 0 < self.size <= 4096:
                raise SetupError(_VERIFY_ERROR)
        elif self.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE) or self.size < 0:
            raise SetupError(_VERIFY_ERROR)
        return super()._proc_member(archive)


def _compose_header(name, size):
    entry = tarfile.TarInfo(name)
    entry.mode = 0o600
    entry.size = size
    return entry.tobuf(format=tarfile.GNU_FORMAT)


def _read_compose_member(stream, header, name):
    entry = tarfile.TarInfo.frombuf(header, "utf-8", "strict")
    if not 0 < entry.size <= LIMITS[name] or header != _compose_header(name, entry.size):
        raise SetupError(_VERIFY_ERROR)
    compose = stream.read(entry.size)
    padding = (-entry.size) % tarfile.BLOCKSIZE
    if len(compose) != entry.size or stream.read(padding) != bytes(padding):
        raise SetupError(_VERIFY_ERROR)
    return compose


def _read_inputs(stream):
    header = stream.read(tarfile.BLOCKSIZE)
    files = {BASE: _read_compose_member(stream, header, BASE)}
    header = stream.read(tarfile.BLOCKSIZE)
    for name in EXTRA_FILES:
        if header.startswith(name.encode() + b"\0"):
            files[name] = _read_compose_member(stream, header, name)
            header = stream.read(tarfile.BLOCKSIZE)
    if (EVENTS in files) != (ENV in files):
        raise SetupError(_VERIFY_ERROR)
    return files, header


def _durable_roles(compose):
    volumes = compose_model(compose)["volumes"]
    if not isinstance(volumes, dict) or not all(role in volumes for role in _STATE_VOLUMES):
        raise SetupError(_VERIFY_ERROR)
    calendar = tuple(role for role in _CALENDAR_ROLES if role in volumes)
    if calendar and calendar != _CALENDAR_ROLES:
        raise SetupError(_VERIFY_ERROR)
    return _STATE_VOLUMES + calendar


@contextmanager
def _age_process(command, **options):
    with subprocess.Popen(command, stderr=subprocess.DEVNULL, bufsize=0, start_new_session=True,
                          **options) as process:
        try:
            yield process
        finally:
            if process.poll() is None:
                process.kill()


def check_age_round_trip(key: RecoveryIdentity):
    """Exercise both age commands on a disposable sample before planned downtime."""
    sample = secrets.token_bytes(32)
    with _age_process([key.age, "--encrypt", "--recipient", key.recipient],
                      stdin=subprocess.PIPE, stdout=subprocess.PIPE) as writer:
        writer.stdin.write(sample)
        writer.stdin.close()
        source = writer.stdout.fileno()
        with _age_process([key.age, "--decrypt", "--identity", "-", f"/dev/fd/{source}"],
                          pass_fds=(source,), stdin=subprocess.PIPE, stdout=subprocess.PIPE) as reader:
            reader.stdin.write(key.identity)
            reader.stdin.close()
            with _AgePipe(reader.stdout, EVENT_READ, timeout=10) as pipe, io.BufferedReader(pipe) as stream:
                if (stream.read(len(sample) + 1) != sample or reader.wait(timeout=pipe.remaining()) != 0
                        or writer.wait(timeout=pipe.remaining()) != 0):
                    raise SetupError(_VERIFY_ERROR)


def _decrypt(source, key: RecoveryIdentity, expected_compose: bytes | dict[str, bytes] | None = None, *,
             check_compose=None, check_project=None, visit=None):
    source_fd = source.fileno()
    command = [key.age, "--decrypt", "--identity", "-", f"/dev/fd/{source_fd}"]
    try:
        with _age_process(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, pass_fds=(source_fd,)) as process:
            process.stdin.write(key.identity)
            process.stdin.close()
            with _AgePipe(process.stdout, EVENT_READ) as pipe, io.BufferedReader(pipe) as stream:
                files, header = _read_inputs(stream)
                compose = files[BASE]
                if expected_compose is not None:
                    expected = {BASE: expected_compose} if isinstance(expected_compose, bytes) else expected_compose
                    if files != expected:
                        raise SetupError(_VERIFY_ERROR)
                if check_compose is not None:
                    if files.keys() != {BASE}:
                        raise SetupError(_VERIFY_ERROR)
                    check_compose(compose)
                if check_project is not None:
                    check_project(files)
                volumes = _VolumeReadback(stream, header)
                with tarfile.open(fileobj=volumes, mode="r|", tarinfo=_VolumeMember) as archive:
                    _verify_archive_members(archive, _durable_roles(compose), path_budget=16 * 1024 * 1024, visit=visit)
                    end = archive.offset
                volumes.verify_end(end)
                if process.wait(timeout=pipe.remaining()) != 0:
                    raise SetupError(_VERIFY_ERROR)
                return volumes.digest.hexdigest()
    except SetupError:
        if visit is not None:
            raise
        raise SetupError(_VERIFY_ERROR) from None
    except (OSError, EOFError, ValueError, TypeError, KeyError, RecursionError,
            subprocess.SubprocessError, tarfile.TarError):
        raise SetupError(_VERIFY_ERROR) from None


def verify_encrypted_backup(options):
    path = _absolute_file(options["--backup-file"], _VERIFY_ERROR)
    key = _read_identity(options["--recovery-identity"])
    try:
        with _trusted_parent(path) as parent, _private_file(parent, path.name) as source:
            _decrypt(source, key)
    except (SetupError, OSError):
        raise SetupError(_VERIFY_ERROR) from None
    return path


def _encrypt(stack, key, output):
    with _age_process([key.age, "--encrypt", "--recipient", key.recipient],
                      stdin=subprocess.PIPE, stdout=output) as process:
        with _AgePipe(process.stdin, EVENT_WRITE) as pipe:
            for name, content in compose_inputs(stack).items():
                pipe.write(_compose_header(name, len(content)))
                pipe.write(content)
                pipe.write(bytes((-len(content)) % tarfile.BLOCKSIZE))
            copied = _volume_archive(stack, pipe)
            process.stdin.close()
            if process.wait(timeout=pipe.remaining()) != 0:
                raise SetupError(_SAVE_ERROR)
    os.fsync(output.fileno())
    return copied


@dataclass(frozen=True)
class StagedArchive:
    backup: EncryptedBackup
    parent: int
    name: str
    output: BinaryIO


@contextmanager
def stage_encrypted_backup(backup: EncryptedBackup):
    """Prove the filesystem permits private writes and new links before downtime."""
    with _destination_parent(backup.path) as parent:
        if _file_identity(os.fstat(parent)) != backup.parent_identity:
            raise SetupError(_DESTINATION_ERROR)
        _require_unused(parent, backup.path.name)
        name = ".ponsonby-backup-" + secrets.token_hex(16)
        with _private_file(parent, name, create=True) as output:
            original = os.fstat(output.fileno())
            try:
                output.write(bytes(1))
                output.flush()
                os.fsync(output.fileno())
                output.seek(0)
                output.truncate()
                probe = name + "-probe"
                os.link(name, probe, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
                os.unlink(probe, dir_fd=parent)
                os.fsync(parent)
                yield StagedArchive(backup, parent, name, output)
            finally:
                current = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if not os.path.samestat(original, current):
                    raise SetupError(_DESTINATION_ERROR)
                os.unlink(name, dir_fd=parent)
                os.fsync(parent)


def save_encrypted_backup(stack, archive: StagedArchive) -> str:
    backup, parent = archive.backup, archive.parent
    try:
        copied = _encrypt(stack, backup.key, archive.output)
        staged = os.fstat(archive.output.fileno())
        with _private_file(parent, archive.name) as source:
            if not _same_file(staged, os.fstat(source.fileno())):
                raise SetupError(_SAVE_ERROR)
            stored = _decrypt(source, backup.key, compose_inputs(stack))
            # Hash the same ciphertext we decrypted, before publishing its name.
            source.seek(0)
            checksum = file_digest(source, "sha256").hexdigest()
        if stored != copied or stored != _volume_archive(stack):
            raise SetupError(_SAVE_ERROR)
        with _destination_parent(backup.path) as current_parent:
            current = os.stat(archive.name, dir_fd=parent, follow_symlinks=False)
            if (_file_identity(os.fstat(current_parent)) != backup.parent_identity
                    or not _same_file(staged, current)):
                raise SetupError(_DESTINATION_ERROR)
            os.link(archive.name, backup.path.name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
        return checksum
    except (SetupError, OSError, ValueError, subprocess.SubprocessError):
        raise SetupError(_SAVE_ERROR) from None


def verify_published_backup(backup: EncryptedBackup, saved, checksum):
    """Reopen the final name after removing the staging link and restarting services."""
    with _destination_parent(backup.path) as parent:
        if _file_identity(os.fstat(parent)) != backup.parent_identity:
            raise SetupError(_VERIFY_ERROR)
        with _private_file(parent, backup.path.name) as source:
            opened = os.fstat(source.fileno())
            # Unlinking the temporary name changes ctime on the shared inode.
            if (not os.path.samestat(opened, saved) or opened.st_size != saved.st_size
                    or opened.st_mtime_ns != saved.st_mtime_ns
                    or file_digest(source, "sha256").hexdigest() != checksum):
                raise SetupError(_VERIFY_ERROR)
            with _destination_parent(backup.path) as current:
                if (_file_identity(os.fstat(current)) != backup.parent_identity
                        or not _same_file(opened, os.stat(backup.path.name, dir_fd=current, follow_symlinks=False))):
                    raise SetupError(_VERIFY_ERROR)


def _same_file(staged, current):
    return (os.path.samestat(staged, current) and staged.st_size == current.st_size
            and staged.st_mtime_ns == current.st_mtime_ns and staged.st_ctime_ns == current.st_ctime_ns)
