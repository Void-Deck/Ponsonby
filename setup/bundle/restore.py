# SPDX-License-Identifier: AGPL-3.0-only
"""Restore an authenticated archive to the stopped original wizard volumes."""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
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

from backup import _STATE_OWNER, _private_file
from discovery import docker_engine_id, prerequisites
from encrypted_backup import _BACKUP_OPTIONS, _absolute_file, _decrypt, _read_identity, _same_file
from first_install.handoff import report_status
from first_install.stack import SetupError, _DIRECTORY_FLAGS, _STATE, _docker, _json_object, _trusted_parent
from installed import wizard_project
from plan import unique_settings


_CHANGED = "The stopped project or its files changed. Check the installation before continuing."
_LAYOUT = "The backup and original durable volume layout must match. Keep the installation offline."
_LEDGER = "A draft ledger or its SQLite sidecar differs from the backup. Keep the original files and stop."
_KEY = "The archive and installation must have the same installation key."
_RECOVERY = "An interrupted restore needs the same archive, project and approval. Leave the installation offline."
_DISK = "Could not read or write the stopped installation. Check private storage and available space."
_MARKER = ".ponsonby-restoring"
_COMPOSE_STAGE = ".ponsonby-restore-compose"
_CONFIG = "config/config.json"
_BLOCK = 1024 * 1024
_ARCHIVE_LIMIT = 4 * 1024 ** 3
_TREE_BUDGET = 16 * 1024 * 1024
_MARKER_LIMIT = 24 * 1024 * 1024
_DIGEST = re.compile(r"[0-9a-f]{64}")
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
def _installation(value, owner):
    directory = _absolute_file(value, _LAYOUT)
    if "," in value:
        raise SetupError(_LAYOUT)
    with _trusted_parent(directory, owner=owner) as parent:
        fd = os.open(directory.name, _DIRECTORY_FLAGS, dir_fd=parent)
        try:
            info = os.fstat(fd)
            if info.st_uid != owner or stat.S_IMODE(info.st_mode) != 0o700:
                raise SetupError(_LAYOUT)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise SetupError("Another setup command is using this installation.") from None
            yield directory, fd
        finally:
            os.close(fd)


def _read_compose(directory, fd, owner):
    names = set(os.listdir(fd))
    allowed = {"compose.yaml", _MARKER, _COMPOSE_STAGE} if _MARKER in names else {"compose.yaml"}
    if not os.path.samestat(os.fstat(fd), directory.lstat()) or "compose.yaml" not in names or names - allowed:
        raise SetupError(_LAYOUT)
    with _private_file(fd, "compose.yaml", owner=owner) as source:
        info = os.fstat(source.fileno())
        compose = source.read(_BLOCK + 1)
        if (not 0 < len(compose) <= _BLOCK
                or not _same_file(info, os.stat("compose.yaml", dir_fd=fd, follow_symlinks=False))):
            raise SetupError(_CHANGED)
        return compose, (_identity(info), info.st_gid)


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


def _volume_paths(project):
    info = _json_object(_docker("info", "--format", "{{json .}}", error=_LAYOUT), _LAYOUT)
    security = info.get("SecurityOptions")
    if not isinstance(security, list) or any(
        not isinstance(option, str) or option.startswith(("name=rootless", "name=userns"))
        for option in security
    ):
        raise SetupError("Use the original rootful Docker daemon without user namespace remapping.")
    root = _absolute_file(info["DockerRootDir"], _LAYOUT)
    volumes = project.storage()
    if project._containers():
        raise SetupError("Remove the stopped project's containers with docker compose down. Keep its named volumes.")
    for volume in volumes:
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
    return (docker_engine_id(), volumes, project._image_id), paths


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
    def stable(self):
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


def _inventory(roots):
    entries = {}
    budget = _TREE_BUDGET
    bytes_remaining = _ARCHIVE_LIMIT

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
                    if bytes_remaining < 0:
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
            return ids
    except (KeyError, AttributeError, TypeError, ValueError, RecursionError):
        pass
    raise SetupError("Restore needs the original local wizard enrollment and installation key.")


def _enrollment(roots, entries):
    key = entries.get("key/grant.key")
    if key is None or key.directory:
        raise SetupError(_KEY)
    with _open_volume_file(roots["key"], "grant.key") as source:
        if not _same_entry(os.fstat(source.fileno()), key) or os.fstat(source.fileno()).st_size != 32:
            raise SetupError(_KEY)
    with _open_volume_file(roots["config"], "config.json") as source:
        return _enrollment_identity(source.read(_BLOCK + 1))


def _archive_entries(archive, key, entries, enrollment, check_compose):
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
                        raise SetupError("The original wizard configuration differs from the backup.")
                else:
                    digest = _digest_contents(source, member.size)
        if _ledger(member.name) and (entry.directory or digest != entry.digest):
            raise SetupError(_LEDGER)
        if member.name.startswith("key/") and digest != entry.digest:
            raise SetupError(_KEY)
        archived[member.name] = digest

    archive.seek(0)
    _decrypt(archive, key, check_compose=check_compose, visit=record)
    if archived.keys() != entries.keys():
        if any(_ledger(name) for name in entries.keys() - archived.keys()):
            raise SetupError(_LEDGER)
        raise SetupError(_LAYOUT)
    return archived


def _path_digest(name):
    return sha256(name.encode()).hexdigest()


def _read_marker(fd):
    try:
        with _private_file(fd, _MARKER, owner=0) as marker:
            info = os.fstat(marker.fileno())
            if info.st_size > _MARKER_LIMIT:
                raise SetupError(_RECOVERY)
            header = marker.readline(_MARKER_LIMIT + 1)
            if not header.endswith(b"\n"):
                raise SetupError(_RECOVERY)
            value = json.loads(header, object_pairs_hook=unique_settings)
            active = None
            while line := marker.readline(66):
                if not re.fullmatch(rb"[0-9a-f]{64}\n", line):
                    raise SetupError(_RECOVERY)
                active = line[:-1].decode("ascii")
            if not _same_file(info, os.stat(_MARKER, dir_fd=fd, follow_symlinks=False)):
                raise SetupError(_RECOVERY)
    except FileNotFoundError:
        return None
    except (OSError, ValueError, SetupError):
        raise SetupError(_RECOVERY) from None
    fields = {"approval", "scope", "archive", "before", "after", "baseline"}
    if not isinstance(value, dict) or value.keys() != fields:
        raise SetupError(_RECOVERY)
    baseline = value["baseline"]
    if not isinstance(baseline, dict) or not all(
        _DIGEST.fullmatch(name) and isinstance(digest, str) and _DIGEST.fullmatch(digest)
        for name, digest in baseline.items()
    ) or not all(isinstance(value[name], str) and _DIGEST.fullmatch(value[name])
                 for name in fields - {"baseline"}):
        raise SetupError(_RECOVERY)
    if active is not None and active not in baseline:
        raise SetupError(_RECOVERY)
    return value, active, info


def _write_marker(fd, value):
    data = json.dumps(value, separators=(",", ":")).encode("ascii") + b"\n"
    if len(data) + 65 * len(value["baseline"]) > _MARKER_LIMIT:
        raise SetupError(_RECOVERY)
    with _private_file(fd, _MARKER, create=True, owner=0) as marker:
        marker.write(data)
        marker.flush()
        os.fsync(marker.fileno())
        info = os.fstat(marker.fileno())
    os.fsync(fd)
    return info


@contextmanager
def _progress(fd, reviewed):
    handle = os.open(_MARKER, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    with os.fdopen(handle, "ab", buffering=0) as progress:
        if not _same_file(reviewed, os.fstat(handle)):
            raise SetupError(_RECOVERY)
        yield progress


def _active_file(progress, name):
    record = _path_digest(name).encode("ascii") + b"\n"
    handle = progress.fileno()
    if os.fstat(handle).st_size + len(record) > _MARKER_LIMIT or progress.write(record) != len(record):
        raise SetupError(_RECOVERY)
    os.fsync(handle)


def _check_resume(receipt, active, scope, archive, before, after, entries, archived):
    if (receipt["archive"] != archive or receipt["scope"] != scope or receipt["after"] != after
            or before not in (receipt["before"], receipt["after"])):
        raise SetupError(_RECOVERY)
    originals = receipt["baseline"]
    seen = set()
    before_active = active is not None
    for name, after_digest in archived.items():
        entry = entries[name]
        if entry.directory:
            continue
        path = _path_digest(name)
        seen.add(path)
        original = originals.get(path)
        if original is None:
            raise SetupError(_RECOVERY)
        # Earlier writes finished before this active record was synced.
        # Only this file can contain a partial write.
        if path == active:
            if original == after_digest:
                raise SetupError(_RECOVERY)
            before_active = False
        elif entry.digest != (after_digest if before_active else original):
            raise SetupError(_RECOVERY)
    if before_active or seen != originals.keys():
        raise SetupError(_RECOVERY)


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
            return
        if active != _path_digest(name):
            _active_file(progress, name)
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
            raise SetupError(_RECOVERY)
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


def _restore(command, options):
    owner = _operator()
    plan_only = command == "restore-plan"
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, _interrupted)
    backup = _absolute_file(options["--backup-file"], "Choose the absolute path to the private encrypted backup.")
    identity = _absolute_file(options["--recovery-identity"], "Choose the absolute path to the private recovery identity.")
    with _installation(options["--directory"], owner) as (directory, fd), ExitStack() as resources:
        if backup.is_relative_to(directory) or identity.is_relative_to(directory):
            raise SetupError("Keep the backup and recovery identity outside the installation.")
        pending = _read_marker(fd)
        if pending is not None and (plan_only or options["--approve"] != pending[0]["approval"]):
            raise SetupError(_RECOVERY)
        current, compose_identity = _read_compose(directory, fd, owner)
        project = wizard_project(directory, current)
        tools = _recovery_program("age"), _recovery_program("age-keygen")
        key = _read_identity(str(identity), owner=owner, tools=tools)
        prerequisites()
        project.check_image()
        docker, paths = _volume_paths(project)
        roots = {}
        for role, path in paths.items():
            root = _open_root(path)
            resources.callback(os.close, root)
            roots[role] = root
        entries = _inventory(roots)
        enrollment = _enrollment(roots, entries)
        source, backup_digest = resources.enter_context(_ciphertext(backup, owner))
        scope = _fingerprint([_identity(os.fstat(fd)), [docker[0], docker[1]],
                              {name: entry.stable for name, entry in entries.items()}, key.recipient])
        archived_compose = None
        target = None

        def check_compose(compose):
            nonlocal archived_compose, target
            target = wizard_project(directory, compose)
            if project.candidate(target.host.image)._compose_bytes != compose:
                raise SetupError(_LAYOUT)
            target.check_image()
            archived_compose = compose

        archived = _archive_entries(source, key, entries, enrollment, check_compose)
        before, after = sha256(current).hexdigest(), sha256(archived_compose).hexdigest()
        counts = dict.fromkeys(roots, 0)
        for name, entry in entries.items():
            if entry.digest != archived[name]:
                counts[name.split("/", 1)[0]] += 1
        plan = dict(directory=str(directory), project=project.host.project, backupDigest=backup_digest,
                    currentImage=project.host.image, image=target.host.image, changes=counts, warnings=_WARNINGS)
        approval = _fingerprint([plan, scope, docker[2], target._image_id, before, after,
                                 compose_identity, {name: entry.digest for name, entry in entries.items()}])
        if plan_only:
            report_status("ready", approval=approval, **plan)
            return
        approved = options["--approve"]
        if pending is None:
            if approval != approved:
                raise SetupError("The backup or installation differs from the approved plan. Review a fresh restore plan.")
            receipt = dict(approval=approved, scope=scope, archive=backup_digest, before=before, after=after,
                           baseline={_path_digest(name): entry.digest for name, entry in entries.items()
                                     if not entry.directory})
            active = None
        else:
            receipt, active, marker_info = pending
            _check_resume(receipt, active, scope, backup_digest, before, after, entries, archived)
        _check_roots(paths, roots)
        if (_read_compose(directory, fd, owner) != (current, compose_identity)
                or _volume_paths(project) != (docker, paths) or _inventory(roots) != entries):
            raise SetupError(_CHANGED)
        try:
            if pending is None:
                marker_info = _write_marker(fd, receipt)
            with _progress(fd, marker_info) as progress:
                _restore_files(source, key, archived_compose, roots, entries, archived, progress, active)
            _check_roots(paths, roots)
            restored = _inventory(roots)
            if (restored.keys() != entries.keys() or any(
                entry.stable != entries[name].stable or entry.digest != archived[name]
                for name, entry in restored.items()
            ) or _volume_paths(project) != (docker, paths)
                    or _read_compose(directory, fd, owner) != (current, compose_identity)):
                raise SetupError(_CHANGED)
            if current != archived_compose or _COMPOSE_STAGE in os.listdir(fd):
                _restore_compose(fd, archived_compose, owner, compose_identity[1])
            if _read_compose(directory, fd, owner)[0] != archived_compose:
                raise SetupError(_CHANGED)
            os.unlink(_MARKER, dir_fd=fd)
            os.fsync(fd)
        except (SetupError, KeyboardInterrupt, OSError):
            raise SetupError(_RECOVERY) from None
        report_status("restored", project=plan["project"], image=plan["image"], backupDigest=backup_digest)


def run_restore(command, options):
    required = {"--directory"} | _BACKUP_OPTIONS
    if command == "restore-apply":
        required.add("--approve")
    if options.keys() != required:
        raise SetupError("Check the required restore options with --help.")
    try:
        _restore(command, options)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        raise SetupError(_DISK) from None
    return 0
