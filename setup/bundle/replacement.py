# SPDX-License-Identifier: AGPL-3.0-only
"""Prepare a replacement wizard installation without starting any services."""

from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
import json
import os
import re
import secrets
import signal
import stat

from backup import _private_file
from discovery import prerequisites
from encrypted_backup import _absolute_file, _read_identity, _same_file
from first_install.handoff import report_status
from first_install.stack import SetupError, _trusted_parent
from replacement_archive import DRAFT_IDENTITY, restore_files, review_archive, verify_files
from replacement_storage import LABEL, create_volumes, require_target, target_engine, verify_volumes
from restore import (
    _ciphertext, _fingerprint, _identity, _installation, _interrupted, _operator, _recovery_program,
)


_MARKER = ".ponsonby-recovering"
_COMPOSE_STAGE = ".ponsonby-recover-compose"
_BAD_DIGEST = "Supply the independently recorded lowercase SHA-256 checksum of the encrypted backup."
_MISMATCH = "The encrypted backup does not match the independently recorded checksum."
_DIRECTORY = "Use a new empty mode 0700 installation directory owned by the recovery operator."
_QUARANTINE = "Keep the replacement installation offline. Preserve the recovery marker, files and volumes for review."
_WARNINGS = [
    "Keep the lost installation isolated and prevent automation from starting either project.",
    "Review changed grants, revoked access, sessions and pending deliveries before enabling access.",
    "Recovery leaves all services stopped. Verify enrollment and permissions offline before starting.",
]


@dataclass
class RecoveryChecks:
    stage: str = "installation"
    quarantined: bool = False

    def failure(self, error):
        if self.quarantined:
            message = _QUARANTINE
            reason = "quarantined"
        elif isinstance(error, SetupError):
            message = str(error)
            reason = {
                _BAD_DIGEST: "checksum", _MISMATCH: "checksum", _DIRECTORY: "directory",
                DRAFT_IDENTITY: "ledger",
            }.get(message, "refused")
        elif isinstance(error, KeyboardInterrupt):
            message = "Replacement recovery was interrupted. Keep the project offline."
            reason = "interrupted"
        elif isinstance(error, PermissionError):
            message = "Check access to the private backup and replacement storage."
            reason = "access"
        else:
            message = "Could not complete the replacement checks. Check private storage and local Docker."
            reason = "unavailable"
        failure = SetupError(message)
        failure.outcome = {"stage": self.stage, "reason": reason}
        return failure


def _check_directory(directory, fd, owner, names):
    opened = os.fstat(fd)
    with _trusted_parent(directory, owner=owner) as parent:
        current = os.stat(directory.name, dir_fd=parent, follow_symlinks=False)
    if (not os.path.samestat(opened, current) or opened.st_uid != owner
            or stat.S_IMODE(opened.st_mode) != 0o700 or set(os.listdir(fd)) != names):
        raise SetupError(_DIRECTORY)


def _quarantine(fd, project, engine, approval, attempt, checks):
    record = {
        "schema": 1, "approval": approval, "project": project.host.project,
        "engine": engine.identity, "volumeLabel": LABEL, "attempt": attempt,
    }
    with _private_file(fd, _MARKER, create=True, owner=0) as marker:
        checks.quarantined = True
        marker.write((json.dumps(record, sort_keys=True) + "\n").encode())
        marker.flush()
        os.fsync(marker.fileno())
        identity = os.fstat(marker.fileno())
    os.fsync(fd)
    return identity


def _stage_compose(fd, compose, owner):
    with _private_file(fd, _COMPOSE_STAGE, create=True, owner=0) as target:
        target.write(compose)
        target.flush()
        os.fchown(target.fileno(), owner, os.fstat(fd).st_gid)
        os.fchmod(target.fileno(), 0o600)
        os.fsync(target.fileno())
        if not _same_file(os.fstat(target.fileno()), os.stat(_COMPOSE_STAGE, dir_fd=fd, follow_symlinks=False)):
            raise SetupError(_QUARANTINE)
    os.fsync(fd)


def _publish_compose(directory, fd, compose, owner, marker):
    _check_directory(directory, fd, owner, {_MARKER, _COMPOSE_STAGE})
    if not _same_file(marker, os.stat(_MARKER, dir_fd=fd, follow_symlinks=False)):
        raise SetupError(_QUARANTINE)
    with _private_file(fd, _COMPOSE_STAGE, owner=owner) as source:
        if source.read(len(compose) + 1) != compose:
            raise SetupError(_QUARANTINE)
        info = os.fstat(source.fileno())
        # Pin the checked file descriptor. linkat refuses to replace an existing name.
        os.link(f"/proc/self/fd/{source.fileno()}", "compose.yaml", dst_dir_fd=fd, follow_symlinks=True)
        if (not os.path.samestat(info, os.stat("compose.yaml", dir_fd=fd, follow_symlinks=False))
                or not os.path.samestat(info, os.stat(_COMPOSE_STAGE, dir_fd=fd, follow_symlinks=False))):
            raise SetupError(_QUARANTINE)
        os.unlink(_COMPOSE_STAGE, dir_fd=fd)
    os.fsync(fd)
    with _private_file(fd, "compose.yaml", owner=owner) as source:
        if not os.path.samestat(info, os.fstat(source.fileno())) or source.read(len(compose) + 1) != compose:
            raise SetupError(_QUARANTINE)
    _check_directory(directory, fd, owner, {_MARKER, "compose.yaml"})
    if not _same_file(marker, os.stat(_MARKER, dir_fd=fd, follow_symlinks=False)):
        raise SetupError(_QUARANTINE)
    os.unlink(_MARKER, dir_fd=fd)
    os.fsync(fd)


def _recover(command, options, installer_image, checks):
    owner = _operator()
    expected_digest = options["--backup-sha256"]
    if not re.fullmatch(r"[0-9a-f]{64}", expected_digest):
        raise SetupError(_BAD_DIGEST)
    backup = _absolute_file(options["--backup-file"], "Choose the absolute path to the private encrypted backup.")
    identity = _absolute_file(options["--recovery-identity"], "Choose the absolute path to the private recovery identity.")
    installation = _installation(options["--directory"], owner, layout_error=_DIRECTORY)
    with installation as (directory, fd), ExitStack() as resources:
        if _MARKER in os.listdir(fd):
            checks.quarantined = True
            raise SetupError(_QUARANTINE)
        _check_directory(directory, fd, owner, set())
        if backup.is_relative_to(directory) or identity.is_relative_to(directory):
            raise SetupError("Keep the backup and recovery identity outside the replacement installation.")
        checks.stage = "ciphertext"
        source, digest = resources.enter_context(_ciphertext(backup, owner))
        if digest != expected_digest:
            raise SetupError(_MISMATCH)
        checks.stage = "identity"
        tools = _recovery_program("age"), _recovery_program("age-keygen")
        key = _read_identity(str(identity), owner=owner, tools=tools)
        checks.stage = "engine"
        prerequisites()
        checks.stage = "archive"
        project, entries = review_archive(source, key, directory, installer_image)
        image = project.host.image
        compose = project._compose_bytes
        checks.stage = "target"
        engine = target_engine(project)
        checks.stage = "approval"
        plan = {"directory": str(directory), "project": project.host.project, "image": image,
                "backupDigest": digest, "warnings": project.recovery_warnings(_WARNINGS)}
        folder = os.fstat(fd)
        approval = _fingerprint([plan, owner, folder.st_gid, _identity(folder), engine.review(), key.recipient,
                                 sha256(compose).hexdigest()])
        if command == "recover-plan":
            report_status("ready", approval=approval, **plan)
            return
        if options["--approve"] != approval:
            raise SetupError("The backup or target differs from the approved plan. Review a fresh recovery plan.")
        require_target(project, engine)
        _check_directory(directory, fd, owner, set())
        checks.stage = "reservation"
        attempt = secrets.token_hex(16)
        marker = _quarantine(fd, project, engine, approval, attempt, checks)
        checks.stage = "volumes"
        created, roots = create_volumes(project, engine, attempt, resources)
        verify_volumes(project, engine, attempt, created)
        durable_roots = {role: roots[role] for role in project._state_volumes}
        checks.stage = "files"
        restore_files(source, key, compose, durable_roots, entries)
        verify_files(durable_roots, entries)
        checks.stage = "compose"
        _stage_compose(fd, compose, owner)
        verify_volumes(project, engine, attempt, created)
        _publish_compose(directory, fd, compose, owner, marker)
        checks.quarantined = False
        report_status("recovered", directory=str(directory), project=plan["project"], image=image, backupDigest=digest)


def run_replacement(command, options, image):
    required = {"--directory", "--backup-file", "--recovery-identity", "--backup-sha256"}
    if command == "recover-apply":
        required.add("--approve")
    if command not in ("recover-plan", "recover-apply") or options.keys() != required:
        raise SetupError("Check the required recovery options with --help.")
    checks = RecoveryChecks()
    handlers = {sig: signal.signal(sig, _interrupted) for sig in (signal.SIGHUP, signal.SIGTERM)}
    try:
        _recover(command, options, image, checks)
    except (SetupError, KeyboardInterrupt, OSError, ValueError, KeyError, TypeError, RecursionError) as error:
        raise checks.failure(error) from None
    finally:
        for sig, handler in handlers.items():
            signal.signal(sig, handler)
    return 0
