# SPDX-License-Identifier: AGPL-3.0-only
"""Restart in place, optionally taking an approved backup during downtime."""

from contextlib import contextmanager, nullcontext
from hashlib import sha256
import json
import os
import re
import signal
import subprocess

from backup_request import BackupRequest
from direct import installed_project
from direct_files import file_digest, read_project
from discovery import docker_engine_id
from encrypted_backup import verify_published_backup
from first_install.stack import SetupError, _docker, _json_object
from installed import lock_installation, verify_service_shutdown
from status import FailedCheck, _observe_services, _verify_files
from submission import verify_submission


def _settings(containers):
    # Docker can change resource limits and network membership without changing
    # the container ID. Exclude live addresses and endpoint IDs released on stop.
    view = ('{"id":{{json .Id}},"host":{{json .HostConfig}},'
            '"networks":{{json .NetworkSettings.Networks}}}')
    error = "Could not confirm the reviewed container settings."
    identities = sorted(containers.values())
    rows = _docker("container", "inspect", "--format", view, *identities, error=error).splitlines()
    facts = []
    for identity, row in zip(identities, rows, strict=True):
        item = _json_object(row, error)
        if item["id"] != identity or not isinstance(item["host"], dict):
            raise SetupError(error)
        endpoints = {name: endpoint.get("IPAMConfig") for name, endpoint in item["networks"].items()}
        facts.append((identity, item["host"], endpoints))
    return sha256(json.dumps(facts, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _observe(project, engine):
    observed = _observe_services(project, engine)
    return {**observed, "settings": _settings(observed["containers"])}


def _approval(directory, descriptor, files, observed, backup):
    identity = os.fstat(descriptor)
    scope = ["ponsonby-restart-v1", str(directory), identity.st_dev, identity.st_ino,
             file_digest(files), observed]
    if backup is not None:
        scope[0] = "ponsonby-backup-v1"
        scope.append(backup.commitment())
    return sha256(json.dumps(scope, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@contextmanager
def _finish_restart():
    # Once downtime begins, finish the one approved operation even on SSH loss.
    # A caught handler, unlike SIG_IGN, is reset when Docker is executed.
    handlers = {}
    try:
        for sig in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM):
            handlers[sig] = signal.signal(sig, lambda *_: None)
        yield
    finally:
        for sig, handler in handlers.items():
            signal.signal(sig, handler)


def _verify_restarted(before, after):
    if any(after.get(key) != value for key, value in before.items() if key != "service_starts"):
        raise SetupError()
    for role, (started, _) in before["service_starts"].items():
        if after["service_starts"][role][0] == started:
            raise SetupError()


def restart(command, args, probe_route):
    make_backup = command in ("backup-plan", "backup-apply")
    apply = command in ("restart-apply", "backup-apply")
    required = {"--directory", "--approve"} if apply else {"--directory"}
    if make_backup:
        required.update(("--backup-file", "--recovery-identity"))
    if args.keys() != required or (apply and not re.fullmatch("[a-f0-9]{64}", args["--approve"])):
        return dict(status="error", check="installation")
    phase = "installation"
    try:
        with lock_installation(args["--directory"], read_only=not apply,
                               require_backup_parent=False) as (directory, fd):
            phase = "destination"
            backup = BackupRequest.prepare(args, directory, fd) if make_backup else None
            phase = "installation"
            files = read_project(directory, fd)
            project = installed_project(directory, files)
            phase = "services"
            _docker("compose", "version", error="Could not verify Docker Compose.")
            engine = docker_engine_id()
            before = _observe(project, engine)
            _verify_files(directory, fd, files)
            approval = _approval(directory, fd, files, before, backup)
            scope = dict(services=sorted(before["containers"]), currentImage=project.host.image)
            if not apply:
                if backup:
                    phase = "destination"
                    backup.recheck()
                    scope["encryptedBackup"] = backup.target.review()
                return dict(status="ready", approval=approval, downtime=True, **scope)
            if approval != args["--approve"]:
                return dict(status="error", check="approval")

            phase = "route"
            if not probe_route(project.host):
                raise SetupError()

            def check_scope():
                _verify_files(directory, fd, files)
                if docker_engine_id() != engine or _settings(before["containers"]) != before["settings"]:
                    raise SetupError()

            def check_before_start(selected):
                check_scope()
                for name, identity in before["networks"].items():
                    if project._inspect_bridge(name, "Check the reviewed network.")["Id"] != identity:
                        raise SetupError()
                verify_service_shutdown(selected)

            phase = "destination"
            with (backup.stage() if backup else nullcontext()) as archive:
                phase = "approval"
                check_scope()
                if _observe(project, engine) != before:
                    raise SetupError()
                _verify_files(directory, fd, files)
                if backup:
                    phase = "destination"
                    backup.recheck()
                with _finish_restart():
                    phase = "stop"
                    project.stop_reviewed(before)
                    project.check_stopped(before)
                    if backup:
                        phase = "backup"
                        check_scope()
                        checksum = backup.save(project, archive)
                        saved = os.fstat(archive.output.fileno())
                        project.check_stopped(before)
                    phase = "start"
                    project.restart_reviewed(before, before_start=check_before_start)
                    phase = "verification"
                    after = _observe(project, engine)
                    _verify_restarted(before, after)
                    if not make_backup:
                        verify_submission(project, after, active=True)
                    if not probe_route(project.host) or _observe(project, engine) != after:
                        raise SetupError()
                    _verify_files(directory, fd, files)
                phase = "finalization"
            if backup:
                verify_published_backup(backup.target, saved, checksum)
                return dict(status="backedUp", backupDigest=checksum, route="verified", **scope)
            return dict(status="restarted", route="verified", **scope)
    except (FailedCheck, SetupError, OSError, subprocess.SubprocessError, KeyboardInterrupt, ValueError,
            TypeError, KeyError, AttributeError, RecursionError):
        return dict(status="error", check=phase)
