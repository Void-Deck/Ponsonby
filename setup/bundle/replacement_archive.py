# SPDX-License-Identifier: AGPL-3.0-only
"""Validate and install durable files from a verified replacement-host archive."""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from hashlib import sha256
import os
import stat

from backup import _STATE_OWNER
from encrypted_backup import _decrypt
from first_install.stack import SetupError, _DIRECTORY_FLAGS, _IMAGE_ID, _PUBLIC_PACKAGE
from installed import wizard_project
from restore import (
    _ARCHIVE_LIMIT, _BLOCK, _CONFIG, _copy_file, _digest_contents, _enrollment_identity, _inventory, _mount_id,
)


_LAYOUT = "The backup has an invalid durable file layout. Keep the installation offline."
_CHANGED = "The restored files do not match the reviewed backup. Keep the installation offline."
DRAFT_IDENTITY = "The archive contains draft history or selections tied to the original disk. Keep the project offline."
_WIZARD_FILES = {
    _CONFIG, "key/grant.key", "reader/issuer.pem", "reader/issuer-private.pem",
    "reader/client-secret", "reader/mailcow-client-secret",
    "anchor/grant-anchor.sqlite", "sessions/sign-in.sqlite",
}


@dataclass(frozen=True)
class ArchivedEntry:
    mode: int
    size: int
    digest: str | None

    @property
    def is_directory(self):
        return self.digest is None


def _check_draft_identity(name):
    leaf = name.rsplit("/", 1)[-1]
    databases = ("outbox-ledger.sqlite", "outbox-selection.sqlite")
    if name.startswith("sessions/outbox-selection/"):
        databases += ("selection.sqlite",)
    for database in databases:
        if leaf == database or leaf.startswith(database + "-"):
            raise SetupError(DRAFT_IDENTITY)


def require_compatible_image(archived_image: str, installer_image: str) -> None:
    """Admit a public digest pair or one exact local image for a rehearsal."""
    if (isinstance(archived_image, str) and isinstance(installer_image, str)
            and archived_image == installer_image and _IMAGE_ID.fullmatch(archived_image)):
        return
    for image in (archived_image, installer_image):
        if (not isinstance(image, str) or not image.startswith(_PUBLIC_PACKAGE)
                or not _IMAGE_ID.fullmatch(image.removeprefix(_PUBLIC_PACKAGE))):
            raise SetupError("Use a verified public installer or the exact local image saved in the backup.")


def review_archive(source, recovery_key, directory, installer_image):
    project = None
    entries = {}
    remaining = _ARCHIVE_LIMIT

    def check_compose(compose):
        nonlocal project
        project = wizard_project(directory, compose)
        if project.host.sending.store_id:
            raise SetupError("This installation has independent approval storage. Preserve both original volumes "
                             "and use the manual recovery guide.")
        # Upgrade-created archives pin the release being replaced. The trusted
        # backup digest admits its image, and the daemon must already have it.
        require_compatible_image(project.host.image, installer_image)

    def record(tar, member):
        nonlocal remaining
        name = member.name
        _check_draft_identity(name)
        if (not name.isprintable() or len(os.fsencode(name)) > 4096 or name.count("/") > 64
                or any(len(os.fsencode(part)) > 255 for part in name.split("/"))):
            raise SetupError(_LAYOUT)
        if ((member.uid, member.gid) != (_STATE_OWNER, _STATE_OWNER) or member.mode & ~0o700
                or member.linkname or (member.isdir() and member.size != 0)):
            raise SetupError(_LAYOUT)
        required = 0o700 if member.isdir() else 0o400
        if member.mode & required != required:
            raise SetupError(_LAYOUT)
        digest = None
        if not member.isdir():
            remaining -= member.size
            if remaining < 0:
                raise SetupError("Use a backup with at most 4 GiB of durable data.")
            if name == "key/grant.key" and member.size != 32:
                raise SetupError(_LAYOUT)
            with tar.extractfile(member) as data:
                if name == _CONFIG:
                    if not 0 < member.size <= _BLOCK:
                        raise SetupError(_LAYOUT)
                    config = data.read(_BLOCK + 1)
                    if len(config) != member.size:
                        raise SetupError(_LAYOUT)
                    _, route = _enrollment_identity(config)
                    project.check_chat_passkey_route(*route)
                    digest = sha256(config).hexdigest()
                else:
                    digest = _digest_contents(data, member.size)
        entries[name] = ArchivedEntry(member.mode, member.size, digest)

    source.seek(0)
    _decrypt(source, recovery_key, check_compose=check_compose, visit=record)
    files = {name for name, entry in entries.items() if not entry.is_directory and entry.size}
    if not _WIZARD_FILES <= files or files.isdisjoint({"grants/grant-snapshot-0", "grants/grant-snapshot-1"}):
        raise SetupError("The backup lacks required enrollment, access or installation key files.")
    return project, entries


@contextmanager
def _destination(roots, name):
    role, *parts = name.split("/")
    with ExitStack() as folders:
        fd = roots[role]
        mount = _mount_id(fd)
        for component in parts[:-1]:
            fd = os.open(component, _DIRECTORY_FLAGS, dir_fd=fd)
            folders.callback(os.close, fd)
            info = os.fstat(fd)
            if _mount_id(fd) != mount or (info.st_uid, info.st_gid) != (_STATE_OWNER, _STATE_OWNER):
                raise SetupError(_CHANGED)
        yield fd, parts[-1], mount


def restore_files(source, recovery_key, compose, roots, entries):
    def write(tar, member):
        name = member.name
        if "/" not in name:
            return
        entry = entries[name]
        with _destination(roots, name) as (parent, leaf, mount):
            if entry.is_directory:
                os.mkdir(leaf, 0o700, dir_fd=parent)
                fd = os.open(leaf, _DIRECTORY_FLAGS, dir_fd=parent)
                try:
                    if _mount_id(fd) != mount or os.fstat(fd).st_uid != 0 or os.listdir(fd):
                        raise SetupError(_CHANGED)
                    os.fchown(fd, _STATE_OWNER, _STATE_OWNER)
                    os.fchmod(fd, entry.mode)
                    os.fsync(fd)
                finally:
                    os.close(fd)
            else:
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                with os.fdopen(os.open(leaf, flags, 0o600, dir_fd=parent), "wb") as target:
                    fd = target.fileno()
                    info = os.fstat(fd)
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or _mount_id(fd) != mount:
                        raise SetupError(_CHANGED)
                    with tar.extractfile(member) as data:
                        _copy_file(data, target, entry.digest, entry.size)
                    os.fchown(fd, _STATE_OWNER, _STATE_OWNER)
                    os.fchmod(fd, entry.mode)
                    os.fsync(fd)
            os.fsync(parent)

    source.seek(0)
    _decrypt(source, recovery_key, compose, visit=write)


def verify_files(durable_roots, entries):
    actual = _inventory(durable_roots)
    if actual.keys() != entries.keys() or any(
        (item.mode, item.directory, item.digest) != (entries[name].mode, entries[name].is_directory, entries[name].digest)
        for name, item in actual.items()
    ):
        raise SetupError(_CHANGED)
