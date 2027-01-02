# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only installation and public route checks for the operator."""

from contextlib import contextmanager
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import stat
import subprocess

from direct import DirectProject, installed_project
from direct_files import read_project
from discovery import docker_engine_id
from first_install.stack import (
    SetupError, _docker, _EVENT_SERVICE, _IMAGE_ID, _json_object, _PUBLIC_PACKAGE, _SERVICES, _trusted_parent,
)
from installed import lock_installation, ServiceMismatch, WizardProject
from submission import SubmissionFailure, verify_submission


_ROLES = (_SERVICES - {"owner"}) | {_EVENT_SERVICE}
_DOCKER_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,9})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)


class FailedCheck(Exception):
    def __init__(self, name, service=None):
        self.name = name
        self.service = service


@contextmanager
def _check(name):
    try:
        yield
    except ServiceMismatch as error:
        role = error.outcome["service"]
        raise FailedCheck(name, role if role in _ROLES else None) from None
    except (SetupError, OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError,
            AttributeError, RecursionError):
        raise FailedCheck(name) from None


def _verify_files(directory, descriptor, expected):
    with _trusted_parent(directory) as parent:
        current = os.stat(directory.name, dir_fd=parent, follow_symlinks=False)
        held = os.fstat(descriptor)
        if (not os.path.samestat(current, held) or held.st_uid != os.geteuid()
                or stat.S_IMODE(held.st_mode) != 0o700 or read_project(directory, descriptor) != expected):
            raise SetupError()


def _service_starts(containers):
    error = "Could not confirm services are running."
    view = ('{"status":{{json .State.Status}},"health":{{json .State.Health.Status}},'
            '"startedAt":{{json .State.StartedAt}},"restartCount":{{json .RestartCount}}}')
    rows = _docker("container", "inspect", "--format", view, *containers.values(), error=error).splitlines()
    if len(rows) != len(containers):
        raise SetupError(error)

    service_starts = {}
    for role, row in zip(containers, rows):
        state = _json_object(row, error)
        # A paused container can retain its last health result, and a restart can reset it.
        if state.get("status") != "running" or state.get("health") != "healthy":
            raise ServiceMismatch(role, "health")
        started_at = state.get("startedAt")
        restart_count = state.get("restartCount")
        if not isinstance(started_at, str) or not _DOCKER_TIMESTAMP.fullmatch(started_at):
            raise SetupError(error)
        if datetime.fromisoformat(started_at) == datetime.min.replace(tzinfo=timezone.utc):
            raise SetupError(error)
        if type(restart_count) is not int or restart_count < 0:
            raise SetupError(error)
        # Preserve the original nanoseconds beyond datetime's microsecond precision.
        service_starts[role] = (started_at, restart_count)
    return service_starts


def _observe_services(project, engine):
    with _check("services"):
        observed = project.observe()
        service_starts = _service_starts(observed["containers"])
    with _check("docker"):
        if observed["engine"] != engine or docker_engine_id() != engine:
            raise SetupError()
    return {**observed, "service_starts": service_starts}


def inspect_installation(path, installer_image, probe_route=None, *, include_settings=False):
    try:
        with _check("installation"):
            if str(Path(path)) != path or not _IMAGE_ID.fullmatch(installer_image.removeprefix(_PUBLIC_PACKAGE)):
                raise SetupError()
            with lock_installation(path, read_only=True) as (directory, descriptor):
                files = read_project(directory, descriptor)
                with _check("docker"):
                    engine = docker_engine_id()
                    _docker("compose", "version", error="Could not verify Docker Compose.")
                project = installed_project(directory, files)
                observed = _observe_services(project, engine)
                _verify_files(directory, descriptor, files)
                route = "unchecked"
                if probe_route is not None:
                    with _check("route"):
                        if not probe_route(project.host):
                            raise SetupError()
                    try:
                        verify_submission(project, observed, active=True)
                    except SubmissionFailure as failure:
                        return dict(status="error", check="submission", stage=failure.stage)
                    except (SetupError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                        return dict(status="error", check="submission", stage="unknown")
                    if _observe_services(project, engine) != observed:
                        raise FailedCheck("services")
                    _verify_files(directory, descriptor, files)
                    route = "verified"
                current_image = project.host.image
                result = dict(status="healthy", services=sorted(observed["containers"]), currentImage=current_image,
                              installerImage=installer_image, matchesInstaller=current_image == installer_image,
                              route=route)
                if include_settings:
                    layout = {DirectProject: "direct", WizardProject: "wizard"}.get(type(project))
                    if not layout:
                        raise FailedCheck("installation")
                    result.update(layout=layout, calendarStorage=project.host.calendar_storage)
                return result
    except FailedCheck as failure:
        fields = dict(status="error", check=failure.name)
        if failure.service is not None:
            fields["service"] = failure.service
        return fields
