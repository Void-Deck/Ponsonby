# SPDX-License-Identifier: AGPL-3.0-only
"""Review and perform one operator-approved, image-only upgrade."""

from contextlib import ExitStack, contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import signal
import tempfile

from backup import save_backup
from discovery import prerequisites
from encrypted_backup import (
    _BACKUP_OPTIONS, review_encrypted_backup, save_encrypted_backup, stage_encrypted_backup,
    verify_encrypted_backup,
)
from first_install.handoff import report_status
from first_install.stack import SetupError, _trusted_parent
from direct import DirectProject, installed_project
from direct_files import check_exchange, exchange_project, read_project
from installed import lock_installation, read_compose


class UpgradeFailure(SetupError):
    """An error after downtime began, with a bounded outcome for SSH clients."""

    def __init__(self, message, stage, recovery, backup):
        super().__init__(message)
        self.outcome = dict(stage=stage, recovery=recovery, backup=str(backup))


@contextmanager
def preflight(check):
    """Name a failed check without claiming downtime, a backup or recovery."""
    try:
        yield
    except SetupError as error:
        error.outcome = {**getattr(error, "outcome", {}), "preflight": check}
        raise
    except (OSError, ValueError, KeyError, TypeError):
        message = "Check the installation files and Docker access before planning another upgrade."
        if check == "backupDirectory":
            message = "Check the available space and permissions beside the installation folder."
        error = SetupError(message)
        error.outcome = {"preflight": check}
        raise error from None


def review(installed, target, observed, encrypted=None):
    host = installed.host
    plan = dict(status="ready", directory=str(host.directory), project=host.project,
                backupParent=str(host.directory.parent), services=sorted(observed["containers"]),
                currentImage=host.image, image=target.host.image, downtime=True,
                warnings=["A new tool can require fresh approval and alert subscriptions for each mailbox."])
    if isinstance(installed, DirectProject):
        plan["direct"] = installed.preview()
    if encrypted is not None:
        plan.update(backupParent=str(encrypted.path.parent), encryptedBackup=encrypted.review())
    if host.image == target.host.image:
        plan.update(status="current", downtime=False, warnings=[])
    else:
        facts = [plan, observed]
        if encrypted is not None:
            facts.append(encrypted.parent_identity)
        reviewed = json.dumps(facts, sort_keys=True, separators=(",", ":"))
        plan["approval"] = sha256(reviewed.encode()).hexdigest()
    return plan


def write_compose(fd, content):
    name = ".ponsonby-upgrading"
    temporary = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
    with os.fdopen(temporary, "wb") as stream:
        staged = os.fstat(temporary)
        try:
            os.fchmod(temporary, 0o600)
            stream.write(content)
            stream.flush()
            os.fsync(temporary)
            if not os.path.samestat(staged, os.stat(name, dir_fd=fd, follow_symlinks=False)):
                raise SetupError("The staged Compose file changed during the upgrade.")
            os.replace(name, "compose.yaml", src_dir_fd=fd, dst_dir_fd=fd)
        except OSError:
            if os.path.samestat(staged, os.stat(name, dir_fd=fd, follow_symlinks=False)):
                os.unlink(name, dir_fd=fd)
            raise


def _interrupted(_signal, _frame):
    raise KeyboardInterrupt


def perform(fd, installed, target, observed, notify, route, encrypted=None):
    directory = installed.host.directory

    def unchanged(project=installed):
        if isinstance(project, DirectProject):
            if read_project(directory, fd) != project.files:
                raise SetupError("The direct Compose files changed during the upgrade.")
        elif read_compose(directory, fd) != project._compose_bytes:
            raise SetupError("The installation files changed during the upgrade.")

    notify("preparing", "Checking the new image before stopping services.")
    with preflight("image"):
        target._prepare_image()
        target.check_image()
    with preflight("installation"):
        unchanged()
        if isinstance(installed, DirectProject):
            check_exchange(directory, fd)
    with preflight("existingRoute"):
        if not route(installed.host):
            raise SetupError("The existing public addresses failed verification. Check DNS, certificates and Traefik.")
    with preflight("installation"):
        if installed.observe() != observed:
            raise SetupError("The running project changed. Review a fresh upgrade plan.")
        unchanged()
    stage = None
    try:
        with ExitStack() as resources:
            if encrypted is None:
                with preflight("backupDirectory"):
                    backup = Path(tempfile.mkdtemp(prefix="ponsonby-backup-", dir=directory.parent))
                backup_kind = "backup folder"
                stopping = f"Stopping services. The private backup folder is {backup}"
            else:
                with preflight("encryptedBackup"):
                    archive = resources.enter_context(stage_encrypted_backup(encrypted))
                backup = encrypted.path
                backup_kind = "encrypted backup file"
                stopping = f"Stopping services. The encrypted backup file is {backup}"
            notify("stopping", stopping, backup=str(backup))
            # Finish or recover even if the SSH session disconnects during downtime.
            # A caught signal resets on exec, so Docker retains normal signal handling.
            for sig in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM):
                signal.signal(sig, lambda *_: None)
            stage = "stop"
            installed.stop_reviewed(observed)
            installed.check_stopped(observed)
            stage = "backup"
            if encrypted is None:
                save_backup(installed, backup)
                with _trusted_parent(backup) as parent:
                    os.fsync(parent)
                receipt = f"Verified the stopped backup in {backup}"
            else:
                checksum = save_encrypted_backup(installed, archive)
                receipt = (f"Verified the encrypted backup in {backup}\n"
                           f"Backup SHA-256: {checksum}\nSave this checksum separately from the archive.")
        notify("backedUp", receipt, backup=str(backup))
        stage = "originalEnrollment"
        baseline = installed.owner_checks()
        stage = "targetEnrollment"
        if target.owner_checks() != baseline:
            raise SetupError("The new image reported different sign-in or mailbox permissions.")
        stage = "compose"
        installed.check_stopped(observed)
        unchanged()
        try:
            if isinstance(installed, DirectProject):
                exchange_project(directory, fd, installed.files, target.files)
            else:
                write_compose(fd, target._compose_bytes)
        except OSError:
            raise SetupError("Could not save the new Compose file. Check disk space and permissions.") from None
    except (SetupError, OSError, ValueError, KeyError, TypeError) as failure:
        if stage is None:
            raise
        # Neither the requested image nor the backup has had writable access.
        # Restart only the original containers if their identity still matches.
        reason = str(failure) if isinstance(failure, SetupError) else "Could not verify the stopped installation."
        try:
            unchanged()
            installed.check_stopped(observed)
            installed.restart_reviewed(observed)
            if installed.observe() != observed or not route(installed.host):
                raise SetupError("Check the original services.")
        except (SetupError, OSError, ValueError, KeyError, TypeError):
            raise UpgradeFailure(
                f"{reason} Check Compose and the original services before retrying. Check the {backup_kind} at {backup}.",
                stage, "checkOriginal", backup,
            ) from None
        raise UpgradeFailure(
            f"{reason} The original services restarted and passed the public checks.",
            stage, "originalVerified", backup,
        ) from None

    try:
        os.fsync(fd)
        stage = "start"
        target._installed_compose("up", "-d", "--wait", "--wait-timeout", "120", timeout=145,
                                  error="The upgraded services did not become healthy.")
        stage = "health"
        live = target.observe()
        unchanged(target)
        if any(live[key] != observed[key] for key in ("engine", "networks", "volumes")):
            raise SetupError("The installation changed during startup.")
        stage = "discovery"
        if not route(target.host):
            raise SetupError("The upgraded public sign-in checks failed.")
    except (SetupError, OSError, ValueError, KeyError, TypeError) as failure:
        # Never rewind a session ledger after the candidate could have served
        # requests. Even a failed external probe cannot establish that it didn't.
        reason = str(failure) if isinstance(failure, SetupError) else "Could not verify the upgrade."
        try:
            target._stop_connections({"mcp", "sign-in", "event-delivery"})
            state = "The public services and notifications were stopped."
            recovery = "isolated"
        except SetupError:
            state = "Isolate public access and notifications now."
            recovery = "isolateNow"
        raise UpgradeFailure(
            f"{reason} {state} Check the installation and review recovery from {backup}. No backup was restored.",
            stage, recovery, backup,
        ) from None
    notify("verified", "The upgraded services and public addresses passed. Keep the backup and previous image. "
           "If prompted, reconnect each mailbox and check its alerts.",
           image=target.host.image, backup=str(backup), project=target.host.project,
           mcp=f"https://{target.host.mcp}/mcp")


def run_upgrade(command, options, image, route):
    plan_only = command == "upgrade-plan"
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, _interrupted)

    if command == "upgrade-verify-backup":
        if options.keys() != _BACKUP_OPTIONS:
            raise SetupError("Supply both --backup-file and --recovery-identity to verify an encrypted backup.")
        verified = verify_encrypted_backup(options)
        report_status("verified", backup=str(verified))
        return 0

    required = {"--directory"} if plan_only else {"--directory", "--approve"}
    adopt = options.pop("--adopt", None)
    if adopt is not None and (plan_only or adopt != "yes"):
        raise SetupError("Confirm adoption only when applying the reviewed direct upgrade.")
    with_encryption = options.keys() == required | _BACKUP_OPTIONS
    if options.keys() != required and not with_encryption:
        raise SetupError("Check the required upgrade options with --help.")

    def notify(status, text, **fields):
        try:
            if command == "upgrade-interactive":
                print(text, flush=True)
            else:
                report_status(status, **fields)
        except OSError:
            # Losing the progress stream must not interrupt a stopped upgrade.
            if status in {"preparing", "stopping", "verified"}:
                raise

    with lock_installation(options["--directory"]) as (directory, fd):
        files = read_project(directory, fd)
        prerequisites()
        installed = installed_project(directory, files)
        observed = installed.observe()
        target = installed.candidate(image)
        with preflight("encryptedBackup"):
            encrypted = review_encrypted_backup(options, directory, fd) if with_encryption else None
        plan = review(installed, target, observed, encrypted)
        if plan_only:
            print(json.dumps(plan))
            return 0
        if options["--approve"] != plan.get("approval"):
            raise SetupError("The installation or target differs from the approved plan. Review a new upgrade plan.")
        needs_adoption = plan.get("direct", {}).get("adoptionRequired", False)
        if needs_adoption != (adopt == "yes"):
            raise SetupError("Review the direct settings. Use --adopt only to approve the first upgrade.")
        perform(fd, installed, target, observed, notify, route, encrypted)
        return 0
