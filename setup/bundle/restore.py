# SPDX-License-Identifier: AGPL-3.0-only
"""Restore an authenticated archive to the stopped original volumes."""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, replace
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import signal
import stat
import sys
from tempfile import TemporaryFile

from backup import _BACKUP_ERROR, _STATE_OWNER, _private_file
from discovery import docker_engine_id, prerequisites
from encrypted_backup import _BACKUP_OPTIONS, _absolute_file, _decrypt, _read_identity, _same_file
from first_install.handoff import report_status
from first_install.stack import Sending, SetupError, _DIRECTORY_FLAGS, _STATE, _docker, _json_object, _trusted_parent
from approval_storage import inspect_stores
from direct import DirectProject, installed_project
from direct_files import (
    BASE, LIMITS, PREVIOUS, UnexpectedProjectFiles, check_exchange, exchange_project, file_digest, project_file_names,
)
from plan import unique_settings
import restore_journal as journal


_CHANGED = "The stopped project or its files changed. Check the installation before continuing."
_LAYOUT = "The backup and original durable volume layout must match. Keep the installation offline."
_LEDGER = "A draft ledger or its SQLite sidecar differs from the backup. Keep the original files and stop."
_KEY = "The archive and installation must have the same installation key."
_DISK = "Could not read or write the stopped installation. Check private storage and available space."
_COMPOSE_STAGE = ".ponsonby-restore-compose"
_CONFIG = "config/config.json"
_BLOCK = 1024 * 1024
_ARCHIVE_LIMIT = 4 * 1024 ** 3
_TREE_BUDGET = 16 * 1024 * 1024
_WARNINGS = [
    "Use a backup from trusted storage and confirm the original draft ledgers are in place.",
    "Keep a separate recovery copy of the current stopped state before applying.",
    "Review intervening permission changes, revoked access, sessions and pending deliveries before approving.",
    "Keep the project offline after restore until the mailbox holder reviews access and pending deliveries.",
]


def _fingerprint(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _identity(info):
    return info.st_dev, info.st_ino


def _operator():
    if sys.platform != "linux" or os.geteuid() != 0:
        raise SetupError("Run offline restore with local root access, using sudo from the installation account.")
    uid = os.environ.get("SUDO_UID", "0")
    if not re.fullmatch(r"[0-9]{1,10}", uid) or int(uid) >= 2 ** 32 - 1:
        raise SetupError("Run sudo from the installation account.")
    return int(uid)


def _recovery_program(name):
    for directory in ("/usr/bin", "/bin", "/usr/local/bin"):
        try:
            executable = (Path(directory) / name).resolve(strict=True)
            with _trusted_parent(executable, owner=0) as parent:
                info = os.stat(executable.name, dir_fd=parent, follow_symlinks=False)
                if (stat.S_ISREG(info.st_mode) and info.st_uid == 0
                        and not info.st_mode & 0o6022 and info.st_mode & 0o100):
                    return str(executable)
        except FileNotFoundError:
            continue
    raise SetupError("Install trusted system copies of age and age-keygen before restoring.")


@contextmanager
def _installation(value, owner, *, layout_error=_LAYOUT):
    directory = _absolute_file(value, layout_error)
    if "," in value:
        raise SetupError(layout_error)
    with _trusted_parent(directory, owner=owner) as parent:
        fd = os.open(directory.name, _DIRECTORY_FLAGS, dir_fd=parent)
        try:
            info = os.fstat(fd)
            if info.st_uid != owner or stat.S_IMODE(info.st_mode) != 0o700:
                raise SetupError(layout_error)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise SetupError("Another setup command is using this installation.") from None
            yield directory, fd
        finally:
            os.close(fd)


def _read_compose(directory, fd, owner, preparation=None):
    ignored = []
    if journal.MARKER in os.listdir(fd):
        ignored = [journal.MARKER, _COMPOSE_STAGE]
    elif preparation:
        ignored = [preparation]
    files = {}
    identities = {}
    for name in project_file_names(directory, fd, ignored):
        with _private_file(fd, name, owner=owner) as source:
            info = os.fstat(source.fileno())
            content = source.read(LIMITS[name] + 1)
            if (not 0 < len(content) <= LIMITS[name]
                    or not _same_file(info, os.stat(name, dir_fd=fd, follow_symlinks=False))):
                raise SetupError(_CHANGED)
            files[name] = content
            identities[name] = (_identity(info), info.st_gid)
    return files, identities[BASE]


@contextmanager
def _ciphertext(path, owner):
    # Copy only ciphertext. Subsequent passes use the same anonymous file.
    with _trusted_parent(path, owner=owner) as parent, _private_file(parent, path.name, owner=owner) as source:
        folder = os.fstat(parent)
        if folder.st_uid != owner or stat.S_IMODE(folder.st_mode) != 0o700:
            raise SetupError("Use a mode 0600 archive in a private mode 0700 backup folder.")
        initial = os.fstat(source.fileno())
        if not 0 < initial.st_size <= _ARCHIVE_LIMIT:
            raise SetupError("Use an encrypted archive up to 4 GiB.")
        with TemporaryFile("w+b") as copy:
            digest = sha256()
            length = 0
            while block := source.read(_BLOCK):
                length += len(block)
                if length > initial.st_size:
                    raise SetupError(_CHANGED)
                digest.update(block)
                copy.write(block)
            readback = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            if length != initial.st_size or not _same_file(initial, readback):
                raise SetupError(_CHANGED)
            copy.flush()
            copy.seek(0)
            yield copy, digest.hexdigest()


@dataclass(frozen=True)
class StoppedStorage:
    engine_id: str
    volume_creation_times: dict[str, str]
    approval_stores: dict[str, tuple[str, str]]
    image_id: str
    paths: dict[str, Path]


def _restore_store_id(host, pending):
    return pending.receipt.get("approvalStore", "") if pending else host.sending.store_id


def _storage_scope(storage, approval_store_id):
    # Preserve the scope of legacy receipts that predate approval storage.
    identity = [storage.engine_id, storage.volume_creation_times]
    if approval_store_id:
        identity.extend([approval_store_id, storage.approval_stores])
    return identity


def _inspect_stopped_storage(project, approval_store_id):
    # A wizard restore can stop after replacing Compose but before removing
    # its progress journal. The older recipe may not name the two stores.
    # Retain their identity for checks only. Never restore either volume.
    host = project.host
    if host.sending.store_id != approval_store_id:
        if host.sending.store_id or not approval_store_id:
            raise SetupError(journal.RECOVERY)
        host = replace(host, sending=Sending(approval_store_id))

    info = _json_object(_docker("info", "--format", "{{json .}}", error=_LAYOUT), _LAYOUT)
    security = info.get("SecurityOptions")
    if not isinstance(security, list) or any(
        not isinstance(option, str) or option.startswith(("name=rootless", "name=userns"))
        for option in security
    ):
        raise SetupError("Use the original rootful Docker daemon without user namespace remapping.")
    root = _absolute_file(info["DockerRootDir"], _LAYOUT)
    volumes = project.storage()
    stores = inspect_stores(host)
    if project._containers():
        raise SetupError("Remove the stopped project's containers with docker compose down. Keep its named volumes.")
    for volume in (*volumes, *stores):
        result = _docker("container", "ls", "--all", "--quiet", "--filter", "volume=" + volume, error=_LAYOUT)
        if result.strip():
            raise SetupError("A container still uses a project volume. Leave the installation offline.")
    paths = {}
    for role in project._state_volumes:
        name = project._volume(role)
        raw = _docker("volume", "inspect", "--format", "{{.Mountpoint}}", name, error=_LAYOUT)
        expected = root / "volumes" / name / "_data"
        if raw != os.fsencode(expected) + b"\n":
            raise SetupError(_LAYOUT)
        paths[role] = expected
    return StoppedStorage(docker_engine_id(), volumes, stores, project._image_id, paths)


def _mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", "rb") as source:
        for line in source:
            if line.startswith(b"mnt_id:"):
                return int(line.split()[1])
    raise SetupError(_LAYOUT)


def _open_root(path):
    with _trusted_parent(path, owner=0) as parent:
        fd = os.open(path.name, _DIRECTORY_FLAGS, dir_fd=parent)
        try:
            if _mount_id(fd) != _mount_id(parent):
                raise SetupError(_LAYOUT)
        except BaseException:
            os.close(fd)
            raise
        return fd


def _check_roots(paths, roots):
    for role, path in paths.items():
        current = _open_root(path)
        try:
            if not os.path.samestat(os.fstat(current), os.fstat(roots[role])):
                raise SetupError(_CHANGED)
        finally:
            os.close(current)


@dataclass(frozen=True)
class Entry:
    device: int
    inode: int
    directory: bool
    mode: int
    digest: str | None

    @property
    def identity(self):
        return self.device, self.inode

    @property
    def layout_identity(self):
        return self.device, self.inode, self.directory, self.mode


def _same_entry(info, original):
    return (_identity(info) == original.identity and stat.S_IMODE(info.st_mode) == original.mode
            and (stat.S_ISDIR(info.st_mode) if original.directory
                 else stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
            and (info.st_uid, info.st_gid) == (_STATE_OWNER, _STATE_OWNER))


def _entry(info, directory, digest):
    entry = Entry(*_identity(info), directory, stat.S_IMODE(info.st_mode), digest)
    if not _same_entry(info, entry) or entry.mode & 0o7077:
        raise SetupError(_LAYOUT)
    return entry


def _inventory(roots, *, resuming=False):
    entries = {}
    budget = _TREE_BUDGET
    # During recovery, a large file can grow before another one shrinks.
    # A mix of both snapshots still fits within their combined limits.
    bytes_remaining = _ARCHIVE_LIMIT * (2 if resuming else 1)

    def collect(directory, path, device, mount):
        nonlocal budget, bytes_remaining
        with os.scandir(directory) as listing:
            for file in listing:
                name = file.name
                child = f"{path}/{name}"
                budget -= 128 + len(child) * 4
                if budget < 0 or not name.isprintable() or len(child) > 4096:
                    raise SetupError(_LAYOUT)
                info = file.stat(follow_symlinks=False)
                if info.st_dev != device:
                    raise SetupError(_LAYOUT)
                if stat.S_ISDIR(info.st_mode):
                    entry = _entry(info, True, None)
                    entries[child] = entry
                    nested = os.open(name, _DIRECTORY_FLAGS, dir_fd=directory)
                    try:
                        if not _same_entry(os.fstat(nested), entry) or _mount_id(nested) != mount:
                            raise SetupError(_CHANGED)
                        collect(nested, child, device, mount)
                    finally:
                        os.close(nested)
                elif stat.S_ISREG(info.st_mode):
                    bytes_remaining -= info.st_size
                    if bytes_remaining < 0 or info.st_size > _ARCHIVE_LIMIT:
                        raise SetupError("Use original durable volumes with at most 4 GiB of data.")
                    with _open_volume_file(directory, name) as stream:
                        if _mount_id(stream.fileno()) != mount:
                            raise SetupError(_LAYOUT)
                        contents = _digest_contents(stream, info.st_size)
                        if not _same_file(info, os.fstat(stream.fileno())):
                            raise SetupError(_CHANGED)
                        entries[child] = _entry(info, False, contents)
                else:
                    raise SetupError(_LAYOUT)

    for role, fd in roots.items():
        root = os.fstat(fd)
        entries[role] = _entry(root, True, None)
        if entries[role].mode != 0o700:
            raise SetupError(_LAYOUT)
        collect(fd, role, root.st_dev, _mount_id(fd))
    return entries


def _digest_contents(stream, size):
    digest = sha256()
    remaining = size
    while remaining:
        block = stream.read(min(_BLOCK, remaining))
        if not block:
            raise SetupError(_CHANGED)
        digest.update(block)
        remaining -= len(block)
    if stream.read(1):
        raise SetupError(_CHANGED)
    return digest.hexdigest()


def _open_volume_file(directory, name, *, write=False):
    access = os.O_RDWR if write else os.O_RDONLY
    fd = os.open(name, access | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    try:
        info = os.fstat(fd)
        _entry(info, False, None)
        return os.fdopen(fd, "r+b" if write else "rb")
    except BaseException:
        os.close(fd)
        raise


@contextmanager
def _destination(roots, name, entries):
    role, *parts = name.split("/")
    with ExitStack() as folders:
        fd = roots[role]
        mount = _mount_id(fd)
        path = role
        for component in parts[:-1]:
            path += "/" + component
            fd = os.open(component, _DIRECTORY_FLAGS, dir_fd=fd)
            folders.callback(os.close, fd)
            if not _same_entry(os.fstat(fd), entries[path]) or _mount_id(fd) != mount:
                raise SetupError(_CHANGED)
        with _open_volume_file(fd, parts[-1], write=True) as stream:
            if not _same_entry(os.fstat(stream.fileno()), entries[name]) or _mount_id(stream.fileno()) != mount:
                raise SetupError(_CHANGED)
            yield stream


def _ledger(name):
    leaf = name.rsplit("/", 1)[-1]
    return leaf == "outbox-ledger.sqlite" or leaf.startswith("outbox-ledger.sqlite-")


def _enrollment_identity(config):
    try:
        data = json.loads(config, object_pairs_hook=unique_settings)
        expected = {"stateDir": f"{_STATE}/grants", "anchorDir": f"{_STATE}/anchor",
                    "keyFile": f"{_STATE}/key/grant.key"}
        oauth = data["oauth"]
        expected_oauth = {"stateDir": f"{_STATE}/sessions", "mode": "mailcow",
                          "publicKeyFile": f"{_STATE}/reader/issuer.pem",
                          "privateKeyFile": f"{_STATE}/reader/issuer-private.pem",
                          "clientSecretFile": f"{_STATE}/reader/client-secret",
                          "mailcowClientSecretFile": f"{_STATE}/reader/mailcow-client-secret"}
        ids = tuple(data[name] for name in ("ownerId", "connectionId", "mailboxId"))
        if (data["schema"] == 2 and expected.items() <= data.items() and expected_oauth.items() <= oauth.items()
                and all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{32}", value) for value in ids)):
            return ids, (oauth.get("resource"), oauth.get("issuer"))
    except (KeyError, AttributeError, TypeError, ValueError, RecursionError):
        pass
    raise SetupError("Restore needs the original local enrollment and installation key.")


def _enrollment(roots, entries):
    key = entries.get("key/grant.key")
    if key is None or key.directory:
        raise SetupError(_KEY)
    with _open_volume_file(roots["key"], "grant.key") as source:
        if not _same_entry(os.fstat(source.fileno()), key) or os.fstat(source.fileno()).st_size != 32:
            raise SetupError(_KEY)
    with _open_volume_file(roots["config"], "config.json") as source:
        return _enrollment_identity(source.read(_BLOCK + 1))


def _archive_entries(archive, key, entries, enrollment, check_project):
    archived = {}

    def record(tar, member):
        entry = entries.get(member.name)
        if (entry is None or (member.uid, member.gid) != (_STATE_OWNER, _STATE_OWNER)
                or member.mode != entry.mode or member.isdir() != entry.directory
                or member.linkname or (member.isdir() and member.size != 0)):
            raise SetupError(_LAYOUT)
        digest = None
        if not entry.directory:
            with tar.extractfile(member) as source:
                if member.name == _CONFIG:
                    config = source.read(_BLOCK + 1)
                    if len(config) > _BLOCK or _enrollment_identity(config) != enrollment:
                        raise SetupError(_LAYOUT)
                    digest = sha256(config).hexdigest()
                    if digest != entry.digest:
                        raise SetupError("The original configuration differs from the backup.")
                else:
                    digest = _digest_contents(source, member.size)
        if _ledger(member.name) and (entry.directory or digest != entry.digest):
            raise SetupError(_LEDGER)
        if member.name.startswith("key/") and digest != entry.digest:
            raise SetupError(_KEY)
        archived[member.name] = digest

    archive.seek(0)
    _decrypt(archive, key, check_project=check_project, visit=record)
    if archived.keys() != entries.keys():
        if any(_ledger(name) for name in entries.keys() - archived.keys()):
            raise SetupError(_LEDGER)
        raise SetupError(_LAYOUT)
    return archived


def _copy_file(source, target, expected, size):
    digest = sha256()
    remaining = size
    while block := source.read(_BLOCK):
        if target.write(block) != len(block):
            raise SetupError(_DISK)
        digest.update(block)
        remaining -= len(block)
    if digest.hexdigest() != expected or remaining != 0:
        raise SetupError(_CHANGED)
    target.truncate()
    target.flush()
    os.fsync(target.fileno())


def _restore_files(source, key, compose, roots, entries, archived, progress, active):
    def replace(tar, member):
        name = member.name
        entry = entries[name]
        if entry.digest == archived[name]:
            if not entry.directory and active == journal.path_digest(name):
                # The previous process may have stopped just before syncing.
                with _destination(roots, name, entries) as output:
                    os.fsync(output.fileno())
            return
        if active != journal.path_digest(name):
            journal.begin_write(progress, name)
        with tar.extractfile(member) as stream, _destination(roots, name, entries) as output:
            before = _digest_contents(output, os.fstat(output.fileno()).st_size)
            if before != entry.digest:
                raise SetupError(_CHANGED)
            output.seek(0)
            _copy_file(stream, output, archived[name], member.size)

    source.seek(0)
    _decrypt(source, key, compose, visit=replace)


def _restore_compose(fd, content, owner, group):
    try:
        info = os.stat(_COMPOSE_STAGE, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        pass
    else:
        # This fixed stage is used only while a validated private restore marker exists.
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, owner) or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600:
            raise SetupError(journal.RECOVERY)
        with _private_file(fd, _COMPOSE_STAGE, owner=info.st_uid) as partial:
            if not content.startswith(partial.read(len(content) + 1)):
                raise SetupError(journal.RECOVERY)
        os.unlink(_COMPOSE_STAGE, dir_fd=fd)
    with _private_file(fd, _COMPOSE_STAGE, create=True, owner=0) as output:
        os.fchown(output.fileno(), owner, group)
        os.fchmod(output.fileno(), 0o600)
        output.write(content)
        output.flush()
        os.fsync(output.fileno())
        if not _same_file(os.fstat(output.fileno()), os.stat(_COMPOSE_STAGE, dir_fd=fd, follow_symlinks=False)):
            raise SetupError(_CHANGED)
        os.replace(_COMPOSE_STAGE, "compose.yaml", src_dir_fd=fd, dst_dir_fd=fd)
    os.fsync(fd)


def _interrupted(_signal, _frame):
    raise KeyboardInterrupt


@dataclass
class RestoreChecks:
    """Expose the last operation without logging paths, command output or secrets."""

    stage: str = "installation"

    def failure(self, error):
        if isinstance(error, UnexpectedProjectFiles):
            # The base determines whether an overlay is allowed. Preserve
            # the original layout diagnosis even when this is learned later.
            if self.stage == "settings":
                self.stage = "installation"
            error = SetupError(_LAYOUT)
        if isinstance(error, SetupError):
            failure = error
            reason = {
                _CHANGED: "changed", _LAYOUT: "layout", _LEDGER: "ledger", _KEY: "key",
                _BACKUP_ERROR: "private", journal.RECOVERY: "interrupted",
            }.get(str(error), "unavailable")
        else:
            failure = SetupError(_DISK)
            if isinstance(error, PermissionError):
                reason = "access"
            elif isinstance(error, FileNotFoundError):
                reason = "missing"
            elif isinstance(error, (ValueError, KeyError, TypeError, RecursionError)):
                reason = "invalid"
            else:
                reason = "unknown"
        failure.outcome = {"stage": self.stage, "reason": reason}
        return failure


def _restore(command, options, checks):
    owner = _operator()
    plan_only = command == "restore-plan"
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, _interrupted)
    backup = _absolute_file(options["--backup-file"], "Choose the absolute path to the private encrypted backup.")
    identity = _absolute_file(options["--recovery-identity"], "Choose the absolute path to the private recovery identity.")
    with _installation(options["--directory"], owner) as (directory, fd), ExitStack() as resources:
        if backup.is_relative_to(directory) or identity.is_relative_to(directory):
            raise SetupError("Keep the backup and recovery identity outside the installation.")
        pending = journal.read_journal(fd)
        if pending is not None and (plan_only or options["--approve"] != pending.receipt["approval"]):
            raise SetupError(journal.RECOVERY)
        preparation = None if plan_only or pending else journal.preparation_name(options["--approve"])
        current, compose_identity = _read_compose(directory, fd, owner, preparation)
        checks.stage = "settings"
        project = installed_project(directory, current)
        checks.stage = "tools"
        tools = _recovery_program("age"), _recovery_program("age-keygen")
        checks.stage = "identity"
        key = _read_identity(str(identity), owner=owner, tools=tools)
        checks.stage = "prerequisites"
        prerequisites()
        checks.stage = "images"
        project.check_image()
        checks.stage = "storage"
        approval_store_id = _restore_store_id(project.host, pending)
        storage = _inspect_stopped_storage(project, approval_store_id)
        checks.stage = "volumes"
        paths = storage.paths
        roots = {}
        for role, path in paths.items():
            root = _open_root(path)
            resources.callback(os.close, root)
            roots[role] = root
        checks.stage = "inventory"
        entries = _inventory(roots, resuming=pending is not None)
        checks.stage = "enrollment"
        enrollment = _enrollment(roots, entries)
        _, route = enrollment
        project.check_chat_passkey_route(*route)
        checks.stage = "ciphertext"
        source, backup_digest = resources.enter_context(_ciphertext(backup, owner))
        scope = _fingerprint([_identity(os.fstat(fd)), _storage_scope(storage, approval_store_id),
                              {name: entry.layout_identity for name, entry in entries.items()}, key.recipient])
        archived_compose = None
        target = None

        def check_compose(compose):
            nonlocal archived_compose, target
            checks.stage = "archivedSettings"
            target = installed_project(directory, compose)
            # A rollback may turn sending off but cannot move, replace, or
            # reactivate approval authority. Never write to either store.
            current_sending = project.host.sending
            archived_sending = target.host.sending
            if ((archived_sending.store_id and archived_sending.store_id != current_sending.store_id)
                    or (archived_sending.host and archived_sending != current_sending)):
                raise SetupError(_LAYOUT)
            if isinstance(project, DirectProject):
                if (not isinstance(target, DirectProject)
                        or project.restore_settings_digest() != target.restore_settings_digest()):
                    raise SetupError(_LAYOUT)
            elif isinstance(target, DirectProject):
                raise SetupError(_LAYOUT)
            elif project.candidate(target.host.image, target.host.chat_passkeys,
                                   sending=archived_sending,
                                   connections=target.host.connections)._compose_bytes != compose[BASE]:
                raise SetupError(_LAYOUT)
            target.check_chat_passkey_route(*route)
            checks.stage = "archivedImage"
            target.check_image()
            checks.stage = "members"
            archived_compose = compose

        checks.stage = "archive"
        archived = _archive_entries(source, key, entries, enrollment, check_compose)
        checks.stage = "approval"
        replacement = archived_compose.copy()
        if PREVIOUS in current:
            replacement[PREVIOUS] = current[PREVIOUS]
        direct = isinstance(project, DirectProject)
        if direct:
            before, after = file_digest(current), file_digest(replacement)
        else:
            # Keep interrupted wizard restores resumable with the original journal.
            before, after = sha256(current[BASE]).hexdigest(), sha256(replacement[BASE]).hexdigest()
        counts = dict.fromkeys(roots, 0)
        for name, entry in entries.items():
            if entry.digest != archived[name]:
                counts[name.split("/", 1)[0]] += 1
        warnings = target.recovery_warnings(_WARNINGS)
        if project.host.sending.host and not target.host.sending.host:
            warnings = [*warnings, "Restoring this backup turns off approved sending."]
        if approval_store_id and not target.host.sending.store_id:
            warnings = [*warnings, "Keep both approval volumes. The older settings cannot reattach them. "
                        "Leave sending off and preserve the current approval history and anchor."]
        plan = dict(directory=str(directory), project=project.host.project, backupDigest=backup_digest,
                    currentImage=project.host.image, image=target.host.image, changes=counts,
                    warnings=warnings)
        approval = _fingerprint([plan, scope, storage.image_id, target._image_id, before, after,
                                 compose_identity, {name: entry.digest for name, entry in entries.items()}])
        if plan_only:
            report_status("ready", approval=approval, **plan)
            return
        approved = options["--approve"]
        if pending is None:
            if approval != approved:
                raise SetupError("The backup or installation differs from the approved plan. Review a fresh restore plan.")
            receipt = dict(approval=approved, scope=scope, archive=backup_digest, before=before, after=after,
                           baseline={journal.path_digest(name): entry.digest for name, entry in entries.items()
                                     if not entry.directory})
            if approval_store_id:
                receipt["approvalStore"] = approval_store_id
        else:
            pending.check_resume(scope, backup_digest, before, after, entries, archived,
                                 compose_staged=_COMPOSE_STAGE in os.listdir(fd))
        _check_roots(paths, roots)
        if (_read_compose(directory, fd, owner, preparation) != (current, compose_identity)
                or _inspect_stopped_storage(project, approval_store_id) != storage
                or _inventory(roots, resuming=pending is not None) != entries):
            raise SetupError(_CHANGED)
        if direct:
            check_exchange(directory, fd)
        checks.stage = "progress"
        try:
            if pending is None:
                pending = journal.start_journal(fd, receipt)
            checks.stage = "applying"
            with pending.progress(fd) as progress:
                _restore_files(source, key, archived_compose, roots, entries, archived, progress, pending.active)
            _check_roots(paths, roots)
            checks.stage = "completion"
            restored = _inventory(roots)
            if (restored.keys() != entries.keys() or any(
                entry.layout_identity != entries[name].layout_identity or entry.digest != archived[name]
                for name, entry in restored.items()
            ) or _inspect_stopped_storage(project, approval_store_id) != storage
                    or _read_compose(directory, fd, owner) != (current, compose_identity)):
                raise SetupError(_CHANGED)
            if direct:
                # The directory exchange also retires the completed journal.
                exchange_project(directory, fd, current, replacement, completed_journal=journal.MARKER)
            else:
                if current != replacement or _COMPOSE_STAGE in os.listdir(fd):
                    _restore_compose(fd, replacement[BASE], owner, compose_identity[1])
                if _read_compose(directory, fd, owner)[0] != replacement:
                    raise SetupError(_CHANGED)
                os.unlink(journal.MARKER, dir_fd=fd)
            os.fsync(fd)
        except (SetupError, KeyboardInterrupt, OSError):
            raise SetupError(journal.RECOVERY) from None
        report_status("restored", project=plan["project"], image=plan["image"], backupDigest=backup_digest)


def run_restore(command, options):
    required = {"--directory"} | _BACKUP_OPTIONS
    if command == "restore-apply":
        required.add("--approve")
    if options.keys() != required:
        raise SetupError("Check the required restore options with --help.")
    checks = RestoreChecks()
    try:
        _restore(command, options, checks)
    except (SetupError, OSError, ValueError, KeyError, TypeError, RecursionError) as error:
        raise checks.failure(error) from None
    return 0
