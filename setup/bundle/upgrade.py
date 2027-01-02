# SPDX-License-Identifier: AGPL-3.0-only
"""Review and perform one operator-approved upgrade."""

from contextlib import ExitStack, contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import signal
import tempfile

from approval_storage import inspect_stores, provision, require_unused_names
from sending import requested_sending
from submission import (
    SubmissionFailure, discover_submission, gateway_choice, require_gateway, verify_submission,
)
from backup import save_backup
from discovery import prerequisites
from encrypted_backup import (
    _BACKUP_OPTIONS, review_encrypted_backup, save_encrypted_backup, stage_encrypted_backup,
    verify_encrypted_backup,
)
from first_install.handoff import report_status
from first_install.stack import SetupError, _PUBLIC_PACKAGE, _trusted_parent
from direct import DirectProject, installed_project
from direct_files import check_exchange, exchange_project, read_project
from installed import lock_installation, read_compose
from upgrade_route import RouteCheckFailed


# These published images predate mailbox-owners-status. They can never
# waive consent. The target must verify the ledger before services stop.
_PRE_ACTIVATION_IMAGES = {
    _PUBLIC_PACKAGE + "sha256:f9dfdd6931ce0a3577c4701bca24aac1efc393df2203bde1e37dd385acb87e2f",  # rc.2
    _PUBLIC_PACKAGE + "sha256:9d4217aa0527396a2753504859aed7eaea51af7c2372c5847dffcc5c65ae6eeb",  # rc.3
    _PUBLIC_PACKAGE + "sha256:13f889db7541274b16871ce6fd56f4f6e70b3f88d5b971fe3916258b69352051",  # 0.2.0
    _PUBLIC_PACKAGE + "sha256:a4c082a6a765b573ef8f862efe04ff29269e6a68f2cd68a98ce441696d611f2f",  # 0.2.1
    _PUBLIC_PACKAGE + "sha256:8b41a1d591f0181f2f1dd88d3bab42366431773f9d73302a4162ac29ebf513a8",  # external-key preview
    _PUBLIC_PACKAGE + "sha256:b4d03f1bc3bd3ba54bd95679aab5bd7b190a31fd38497bef246e03ef6a2c0bdc",  # 0.3.0
}

_SERVER_WIDE_WARNING = (
    "Server-wide sign-in will let every active Mailcow mailbox connect to Ponsonby. "
    "Each owner approves their own connection and chooses what their assistant may access."
)
_RECONNECT_WARNING = (
    "Every mailbox must reconnect on first activation of mailbox-owner sign-in. "
    "Ask owners to review permissions and check their alert subscriptions."
)


def sign_in_warnings(requires_activation):
    if requires_activation:
        return [_SERVER_WIDE_WARNING, _RECONNECT_WARNING]
    return ["Server-wide sign-in stays active. Each mailbox owner still controls access. "
            "Ask owners to review permissions and check their alert subscriptions."]


def requires_owner_activation(project):
    active = project.mailbox_owners_active()
    if type(active) is not bool:
        raise SetupError("Could not verify the sign-in setting. Check the installation before continuing.")
    return not active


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
                currentImage=host.image, image=target.host.image, downtime=True, warnings=[])
    sending_change = host.sending != target.host.sending
    change_route = sending_change and bool(host.sending.store_id or target.host.sending.store_id)
    plan.update(connectionsUrl=f"https://{host.issuer}/authorize?view=connections",
                approvedSending=target.host.sending.review(), requiresEncryptedBackup=change_route)
    chat_passkeys = target.host.chat_passkey_review()
    if isinstance(installed, DirectProject):
        plan["direct"] = installed.preview()
    if encrypted is not None:
        plan.update(backupParent=str(encrypted.path.parent), encryptedBackup=encrypted.review())
    same_image = host.image == target.host.image
    network_id = observed.get("networks", {}).get(host.mail_network)
    gateway = gateway_choice(installed, observed)
    require_gateway(target.host.sending.host, gateway)
    discovery = {
        "choiceRequired": not same_image and not host.sending.decided,
        "suggestedHost": gateway or ("" if host.sending.decided else discover_submission(network_id)),
    }
    with preflight("installation"):
        requires_activation = host.image in _PRE_ACTIVATION_IMAGES or requires_owner_activation(installed)
    if same_image and requires_activation:
        raise SetupError("This image still needs mailbox-owner activation. "
                         "Follow the offline recovery guide before starting the new service.")
    if (same_image and host.chat_passkeys == target.host.chat_passkeys
            and not sending_change and host.connections == target.host.connections):
        plan.update(status="current", downtime=False)
    else:
        plan["requiresServerWideSignInConfirmation"] = requires_activation
        plan["warnings"] = sign_in_warnings(requires_activation)
        if target.host.sending.store_id:
            plan["warnings"].append("Keep both approval volumes outside installer backups. Protect the anchor "
                                    "independently and never restore or roll it back with the approval history.")
        if sending_change and target.host.sending.host:
            plan["warnings"].append("Verify authenticated Mailcow submission over TLS on port 465 with no "
                                    "implicit relay. Anyone with an unused review link can read the draft.")
        # The discovery hint is optional when keeping sending off. Bind the
        # operator's explicit decline even though sending remains disabled.
        facts = [plan, observed, target.host.sending.declined]
        if target.host.sending.host:
            facts.append(discovery)
        if host.chat_passkeys or target.host.chat_passkeys:
            facts.append(chat_passkeys)
        if encrypted is not None:
            facts.append(encrypted.parent_identity)
        reviewed = json.dumps(facts, sort_keys=True, separators=(",", ":"))
        plan["approval"] = sha256(reviewed.encode()).hexdigest()
    plan["submissionDiscovery"] = discovery
    plan["chatPasskeys"] = chat_passkeys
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


def activate_stopped_project(target):
    """Wait for the offline writer to exit before honoring termination."""
    terminated = False

    def request_stop(_signal, _frame):
        nonlocal terminated
        terminated = True

    previous = signal.signal(signal.SIGTERM, request_stop)
    try:
        target.activate_mailbox_owners()
    finally:
        signal.signal(signal.SIGTERM, previous)
    if terminated:
        raise SetupError("Termination requested during mailbox-owner activation.")


def perform(fd, installed, target, observed, notify, route, encrypted=None, *, requires_activation):
    directory = installed.host.directory

    def verify_sign_in():
        if requires_owner_activation(target) is not requires_activation:
            raise SetupError("The sign-in setting differs from the approved plan. Check the installation.")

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
    checking_submission = bool(target.host.sending.host)
    if checking_submission:
        with preflight("submission"):
            verify_submission(target, observed)
    with preflight("installation"):
        if installed.observe() != observed:
            raise SetupError("The running project changed. Review a fresh upgrade plan.")
        unchanged()
        verify_sign_in()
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
            if checking_submission:
                stopping = "Verified the Mailcow certificate and SMTP greeting. " + stopping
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
        installed.check_stopped(observed)
        unchanged()
    except (SetupError, OSError, ValueError, KeyError, TypeError) as failure:
        if stage is None:
            raise
        # Neither the requested image nor the backup has had writable access.
        # Restart only the original containers if their identity still matches.
        reason = str(failure) if isinstance(failure, SetupError) else "Could not verify the stopped installation."
        recovery_check = "configuration"
        try:
            unchanged()
            recovery_check = "stopped"
            installed.check_stopped(observed)
            recovery_check = "restart"
            installed.restart_reviewed(observed)
            recovery_check = "installation"
            if installed.observe() != observed:
                raise SetupError("Check the original services.")
            recovery_check = "discovery"
            if not route(installed.host):
                raise SetupError("Check public sign-in.")
        except (SetupError, OSError, ValueError, KeyError, TypeError) as recovery_failure:
            if isinstance(recovery_failure, RouteCheckFailed):
                reason = f"{reason} {recovery_failure}"
            error = UpgradeFailure(
                f"{reason} Check Compose and the original services before retrying. Check the {backup_kind} at {backup}.",
                stage, "checkOriginal", backup,
            )
            error.outcome["recoveryCheck"] = recovery_check
            if isinstance(recovery_failure, RouteCheckFailed):
                error.outcome.update(recovery_failure.outcome)
            raise error from None
        raise UpgradeFailure(
            f"{reason} The original services restarted and passed the public checks.",
            stage, "originalVerified", backup,
        ) from None

    try:
        # A contradictory ledger or a lost activation reply makes automatic
        # restart unsafe. Keep the verified backup and leave services stopped.
        stage = "mailboxOwners"
        verify_sign_in()
        if requires_activation:
            activate_stopped_project(target)
        installed.check_stopped(observed)
        unchanged()
        approvals = observed.get("approvals", {})
        if target.host.sending.store_id and not installed.host.sending.store_id:
            stage = "approvalStorage"
            approvals = provision(target)
        stage = "compose"
        if isinstance(installed, DirectProject):
            exchange_project(directory, fd, installed.files, target.files)
        else:
            write_compose(fd, target._compose_bytes)
        os.fsync(fd)
        installed.check_stopped(observed)
        unchanged(target)
        if inspect_stores(target.host) != approvals:
            raise SetupError("Approval storage changed before startup. Leave the reader stopped.")
        stage = "start"
        target._installed_compose("up", "-d", "--wait", "--wait-timeout", "120", timeout=145,
                                  error="The upgraded services did not become healthy.")
        stage = "health"
        live = target.observe()
        unchanged(target)
        if (live.get("approvals", {}) != approvals
                or any(live[key] != observed[key] for key in ("engine", "networks", "volumes"))):
            raise SetupError("The installation changed during startup.")
        if checking_submission:
            stage = "submission"
            verify_submission(target, live, active=True)
            if target.observe() != live:
                raise SetupError("The installation changed during the submission check.")
            unchanged(target)
        stage = "discovery"
        if not route(target.host):
            raise SetupError("The upgraded public sign-in checks failed.")
    except (SetupError, OSError, ValueError, KeyError, TypeError) as failure:
        # The activation may already have changed sessions, even without a receipt.
        reason = str(failure) if isinstance(failure, SetupError) else "Could not verify the upgrade."
        if stage in {"mailboxOwners", "approvalStorage", "compose"}:
            try:
                installed.check_stopped(observed)
            except (SetupError, OSError, ValueError, KeyError, TypeError):
                pass
            else:
                raise UpgradeFailure(
                    f"{reason} The installation is stopped. Review recovery using the verified backup at {backup}.",
                    stage, "stopped", backup,
                ) from None
        try:
            target._stop_connections({"mcp", "sign-in", "event-delivery"})
            state = "The public services and notifications were stopped."
            recovery = "isolated"
        except SetupError:
            state = "Isolate public access and notifications now."
            recovery = "isolateNow"
        error = UpgradeFailure(
            f"{reason} {state} Check the installation and review recovery from {backup}.",
            stage, recovery, backup,
        )
        if isinstance(failure, (RouteCheckFailed, SubmissionFailure)):
            error.outcome.update(failure.outcome)
        raise error from None
    warnings = sign_in_warnings(requires_activation)
    notify("verified", "The upgraded services and public addresses passed. Keep the backup and previous image. "
           + " ".join(warnings) + f"\nYour connections: https://{target.host.issuer}/authorize?view=connections",
           image=target.host.image, backup=str(backup), project=target.host.project,
           mcp=f"https://{target.host.mcp}/mcp", mailboxOwnersActive=True,
           connectionsUrl=f"https://{target.host.issuer}/authorize?view=connections",
           approvedSending=target.host.sending.review(), warnings=warnings)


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
    sign_in = options.pop("--confirm-server-wide-sign-in", None)
    if sign_in is not None and (plan_only or sign_in != "yes"):
        raise SetupError("Confirm server-wide sign-in only when applying the reviewed upgrade.")
    adopt = options.pop("--adopt", None)
    if adopt is not None and (plan_only or adopt != "yes"):
        raise SetupError("Confirm adoption only when applying the reviewed direct upgrade.")
    chat_passkeys = options.pop("--chat-passkeys", None)
    if chat_passkeys not in (None, "on", "off"):
        raise SetupError("Choose on or off for --chat-passkeys.")
    enabled = chat_passkeys == "on" if chat_passkeys is not None else None
    sending_options = {key: options.pop(key) for key in ("--submission-host", "--provider-does-not-file-sent")
                       if key in options}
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
        sending = requested_sending(installed.host.sending, sending_options, observed)
        if sending.store_id and not installed.host.sending.store_id:
            require_unused_names(installed.host)
        target = installed.candidate(image, enabled, sending=sending)
        with preflight("encryptedBackup"):
            encrypted = review_encrypted_backup(options, directory, fd) if with_encryption else None
        plan = review(installed, target, observed, encrypted)
        if plan_only:
            print(json.dumps(plan))
            return 0
        if options["--approve"] != plan.get("approval"):
            raise SetupError("The installation or target differs from the approved plan. Review a new upgrade plan.")
        if plan["requiresEncryptedBackup"] and encrypted is None:
            raise SetupError("Use an encrypted backup to change approved sending. Review a new plan.")
        requires_activation = plan.get("requiresServerWideSignInConfirmation")
        if type(requires_activation) is not bool:
            raise SetupError("Could not verify the sign-in setting. Review a new upgrade plan.")
        if requires_activation and sign_in != "yes":
            raise SetupError("Review the plan and supply --confirm-server-wide-sign-in to enable server-wide sign-in.")
        needs_adoption = plan.get("direct", {}).get("adoptionRequired", False)
        if needs_adoption != (adopt == "yes"):
            raise SetupError("Review the direct settings. Use --adopt only to approve the first upgrade.")
        def verify_route(host):
            # Always verify OAuth. An operator must still be able to
            # disable a broken optional route on the original installation.
            replacement = host is target.host
            changed = installed.host.chat_passkeys != target.host.chat_passkeys
            return route(host, check_passkeys=replacement and (changed or host.chat_passkeys),
                         check_connections=replacement)

        perform(fd, installed, target, observed, notify, verify_route, encrypted,
                requires_activation=requires_activation)
        return 0
