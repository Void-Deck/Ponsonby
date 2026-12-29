# SPDX-License-Identifier: AGPL-3.0-only
"""Save and verify a stopped installation's private recovery copy."""

from hashlib import file_digest, sha256
import os
from pathlib import Path
import secrets
from selectors import DefaultSelector, EVENT_READ
import stat
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import time
from typing import BinaryIO, Callable

from direct_files import BASE, EXTRA_FILES
from first_install.stack import (
    Stack, SetupError, _DIRECTORY_FLAGS, _HELPER_LABEL, _ID, _PLATFORM,
    _container_ids, _docker, _mount, _trusted_parent,
)


_BACKUP_ERROR = "Could not save and verify the private upgrade backup."
_ARCHIVE_ERROR = "Could not verify the stopped Docker volume backup."
_ARCHIVE_TIMEOUT = 300
_TAR_RECORD_SIZE = 20 * 512
_STATE_OWNER = 62070


def _stream_archive(container: str, output: BinaryIO | None) -> str:
    digest = sha256()
    deadline = time.monotonic() + _ARCHIVE_TIMEOUT
    # Use the same local daemon and isolated CLI settings as first-install.
    with TemporaryDirectory(prefix="ponsonby-backup-docker-") as config, DefaultSelector() as selector:
        env = {
            "PATH": os.environ.get("PATH", os.defpath), "LC_ALL": "C",
            "DOCKER_HOST": "unix:///var/run/docker.sock", "DOCKER_CONFIG": config,
        }
        with subprocess.Popen(
            ["docker", "container", "start", "--attach", container], env=env,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0,
        ) as process:
            try:
                if process.stdout is None or process.stderr is None:
                    raise SetupError(_ARCHIVE_ERROR)
                selector.register(process.stdout, EVENT_READ)
                selector.register(process.stderr, EVENT_READ)
                while selector.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise SetupError(_ARCHIVE_ERROR)
                    for event, _ in selector.select(remaining):
                        stream = event.fileobj
                        block = stream.read(1024 * 1024)
                        if not block:
                            selector.unregister(stream)
                        elif stream is process.stderr:
                            # GNU tar can warn about omitted sockets and still exit zero.
                            raise SetupError(_ARCHIVE_ERROR)
                        else:
                            digest.update(block)
                            if output is not None:
                                output.write(block)
                if process.wait(timeout=max(0, deadline - time.monotonic())) != 0:
                    raise SetupError(_ARCHIVE_ERROR)
            finally:
                if process.poll() is None:
                    process.kill()
    return digest.hexdigest()


def _volume_archive(stack: Stack, output: BinaryIO | None = None) -> str:
    label = f"{_HELPER_LABEL}={secrets.token_hex(16)}"
    mounts = []
    for role in stack._state_volumes:
        mounts.extend(("--mount", _mount(stack._volume(role), f"/volumes/{role}", read_only=True)))
    container = None
    try:
        raw = _docker(
            "container", "create", "--pull", "never", "--platform", _PLATFORM, "--network", "none",
            "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
            "--log-driver", "none", "--user", f"{_STATE_OWNER}:{_STATE_OWNER}",
            "--label", label, "--env", "LC_ALL=C", "--env", "TAR_OPTIONS=",
            *mounts, "--entrypoint", "/bin/tar", stack._image_id, "--create", "--sort=name",
            "--format=gnu", "--numeric-owner", "--blocking-factor=20", "--file=-",
            "--directory=/volumes", "--", *stack._state_volumes, error=_ARCHIVE_ERROR,
        )
        identity = raw.decode("ascii").strip()
        if not _ID.fullmatch(identity):
            raise SetupError(_ARCHIVE_ERROR)
        container = identity
        digest = _stream_archive(container, output)
        # A closed attach stream alone cannot establish container completion.
        state = _docker("container", "inspect", "--format", "{{.State.Status}} {{.State.ExitCode}}",
                        container, error=_ARCHIVE_ERROR)
        if state.strip() != b"exited 0":
            raise SetupError(_ARCHIVE_ERROR)
        return digest
    finally:
        matches = [container] if container else _container_ids(label)
        cleanup_error = "Could not remove the disposable backup container."
        if len(matches) > 1:
            raise SetupError(cleanup_error)
        if matches:
            _docker("container", "rm", "--force", matches[0], error=cleanup_error)


def _verify_archive_members(archive: tarfile.TarFile, roles: tuple[str, ...], *,
                            path_budget: int | None = None,
                            visit: Callable[[tarfile.TarFile, tarfile.TarInfo], None] | None = None) -> None:
    roots, directories, seen = set(), set(), set()
    for member in iter(archive.next, None):
        archive.members.clear()
        if path_budget is not None:
            path_budget -= 128 + len(member.name) * 4
            if path_budget < 0:
                raise SetupError(_ARCHIVE_ERROR)
        parts = member.name.split("/")
        if (parts[0] not in roles or any(part in ("", ".", "..") for part in parts)
                or member.name in seen or not (member.isdir() or member.isreg())):
            raise SetupError(_ARCHIVE_ERROR)
        if len(parts) == 1:
            if (not member.isdir() or (member.uid, member.gid) != (_STATE_OWNER, _STATE_OWNER)
                    or member.mode != 0o700):
                raise SetupError(_ARCHIVE_ERROR)
            roots.add(member.name)
        elif "/".join(parts[:-1]) not in directories:
            raise SetupError(_ARCHIVE_ERROR)
        if member.isdir():
            directories.add(member.name)
        seen.add(member.name)
        if visit is not None:
            visit(archive, member)
    if roots != set(roles):
        raise SetupError(_ARCHIVE_ERROR)


def _archive_padding(end: int) -> int:
    return 1024 + (-(end + 1024) % _TAR_RECORD_SIZE)


def _verify_archive(stream: BinaryIO, roles: tuple[str, ...]) -> None:
    with tarfile.open(fileobj=stream, mode="r:") as archive:
        _verify_archive_members(archive, roles)
        end = archive.offset
    # Python's tar reader accepts EOF after a whole member. Require both GNU
    # tar end blocks and the complete final padded record.
    padding = _archive_padding(end)
    stream.seek(end)
    if stream.read(padding + 1) != bytes(padding):
        raise SetupError(_ARCHIVE_ERROR)


def _private_file(directory: int, name: str, *, create: bool = False, owner: int | None = None) -> BinaryIO:
    if owner is None:
        owner = os.geteuid()
    flags = os.O_NOFOLLOW | os.O_NONBLOCK
    flags |= os.O_WRONLY | os.O_CREAT | os.O_EXCL if create else os.O_RDONLY
    fd = os.open(name, flags, 0o600, dir_fd=directory)
    try:
        if create:
            os.fchmod(fd, 0o600)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise SetupError(_BACKUP_ERROR)
        return os.fdopen(fd, "wb" if create else "rb")
    except BaseException:
        os.close(fd)
        raise


def _write_checked(directory: int, name: str, data: bytes) -> None:
    with _private_file(directory, name, create=True) as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    with _private_file(directory, name) as stream:
        if stream.read(len(data) + 1) != data:
            raise SetupError(_BACKUP_ERROR)


def compose_inputs(stack):
    files = getattr(stack, "files", {})
    return {BASE: stack._compose_bytes, **{name: files[name] for name in EXTRA_FILES if name in files}}


def save_backup(stack: Stack, directory: Path) -> None:
    """Populate the caller's private staging directory while services stay stopped."""
    try:
        with _trusted_parent(directory) as parent:
            fd = os.open(directory.name, _DIRECTORY_FLAGS, dir_fd=parent)
            try:
                info = os.fstat(fd)
                if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700 or os.listdir(fd):
                    raise SetupError(_BACKUP_ERROR)
                inputs = compose_inputs(stack)
                for name, content in inputs.items():
                    _write_checked(fd, name, content)
                with _private_file(fd, "state.tar", create=True) as stream:
                    copied = _volume_archive(stack, stream)
                    stream.flush()
                    os.fsync(stream.fileno())
                with _private_file(fd, "state.tar") as stream:
                    _verify_archive(stream, stack._state_volumes)
                    stream.seek(0)
                    stored = file_digest(stream, "sha256").hexdigest()
                # Both complete trees must agree, including every file's content and metadata.
                if stored != copied or stored != _volume_archive(stack):
                    raise SetupError(_ARCHIVE_ERROR)
                manifest = "".join(f"{sha256(data).hexdigest()}  {name}\n" for name, data in inputs.items())
                manifest += f"{stored}  state.tar\n"
                _write_checked(fd, "SHA256SUMS", manifest.encode("ascii"))
                os.fsync(fd)
            finally:
                os.close(fd)
    except (OSError, ValueError, EOFError, RecursionError, subprocess.SubprocessError, tarfile.TarError):
        raise SetupError(_BACKUP_ERROR) from None
