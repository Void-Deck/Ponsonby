# SPDX-License-Identifier: AGPL-3.0-only
"""Identify and provision private local volumes on the replacement Docker engine."""

from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import stat

from first_install.stack import (
    SetupError, _DIRECTORY_FLAGS, _EVENT_VOLUME, _PROJECT_LABEL, _RUN_LABEL, _VOLUME_LABEL,
    _docker, _json_object, _trusted_parent,
)
from discovery import docker_engine_id
from encrypted_backup import _absolute_file
from restore import _mount_id, _open_root


LABEL = "io.void-deck.ponsonby.replacement"
_ENGINE = "Use a dedicated local Linux AMD64 rootful Docker engine without user namespace remapping."
_OCCUPIED = "The replacement Docker engine or project is in use. Keep existing resources untouched."
_VOLUME = "Could not verify ownership and isolation of a fresh replacement volume."
_STALE = "The Docker engine, networks, image or volume inventory changed. Review the replacement host."


def _filesystem_identity(fd):
    info = os.fstat(fd)
    return info.st_dev, info.st_ino, _mount_id(fd)


@dataclass(frozen=True)
class ReplacementEngine:
    identity: str
    volume_directory: Path
    storage_identity: tuple[int, int, int]
    networks: tuple[str, ...]
    image_id: str

    def review(self):
        return [self.identity, str(self.volume_directory), self.storage_identity, self.networks, self.image_id]


@contextmanager
def _volume_directory(directory):
    with _trusted_parent(directory, owner=0) as parent:
        fd = os.open(directory.name, _DIRECTORY_FLAGS, dir_fd=parent)
        try:
            info = os.fstat(fd)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise SetupError(_ENGINE)
            yield fd
        finally:
            os.close(fd)


def target_engine(project, expected_volumes=()):
    info = _json_object(_docker("info", "--format", "{{json .}}", error=_ENGINE), _ENGINE)
    security = info.get("SecurityOptions")
    if not isinstance(security, list) or any(
        not isinstance(option, str) or option.startswith(("name=rootless", "name=userns")) for option in security
    ):
        raise SetupError(_ENGINE)
    root = _absolute_file(info["DockerRootDir"], _ENGINE)
    if project.host.directory.is_relative_to(root):
        raise SetupError("Choose an installation directory outside Docker storage.")
    if _docker("container", "ls", "--all", "--quiet", error=_OCCUPIED).strip():
        raise SetupError(_OCCUPIED)
    if _docker("network", "ls", "--quiet", "--filter", f"label={_PROJECT_LABEL}={project.host.project}",
               error=_OCCUPIED).strip():
        raise SetupError(_OCCUPIED)
    if project._project_volumes() != {os.fsencode(name) for name in expected_volumes}:
        raise SetupError(_OCCUPIED)
    directory = root / "volumes"
    possible_roles = set(project._volumes)
    if project.host.event_network:
        possible_roles.add(_EVENT_VOLUME)
    with _volume_directory(directory) as fd:
        storage_identity = _filesystem_identity(fd)
        # Refuse unregistered on-disk directories before Docker can reuse them.
        for role in sorted(possible_roles):
            name = project._volume(role)
            if name in expected_volumes:
                continue
            try:
                os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            raise SetupError(_OCCUPIED)
    networks = project.check_networks()
    project.check_image()
    identity = docker_engine_id()
    if info["ID"] != identity:
        raise SetupError(_STALE)
    return ReplacementEngine(identity, directory, storage_identity, networks, project._image_id)


def require_target(project, engine, volumes=()):
    if target_engine(project, volumes) != engine:
        raise SetupError(_STALE)


@dataclass(frozen=True)
class ReplacementVolume:
    path: Path
    created_at: str
    root_identity: tuple[int, int, int]


def _volume_labels(project, role, attempt):
    return {_RUN_LABEL: project._run, _PROJECT_LABEL: project.host.project, _VOLUME_LABEL: role, LABEL: attempt}


def _inspect_volume(project, engine, role, attempt):
    name = project._volume(role)
    detail = _json_object(_docker("volume", "inspect", "--format", "{{json .}}", name, error=_VOLUME), _VOLUME)
    path = engine.volume_directory / name / "_data"
    created = detail.get("CreatedAt")
    if (detail.get("Name") != name or detail.get("Driver") != "local" or detail.get("Scope") != "local"
            or detail.get("Mountpoint") != str(path) or detail.get("Options") not in (None, {})
            or detail.get("Labels") != _volume_labels(project, role, attempt)
            or not isinstance(created, str) or not created):
        raise SetupError(_VOLUME)
    return path, created


def _expected_mode(project, role):
    owner, mode = project._volumes[role]
    user, group = map(int, owner.split(":"))
    return user, group, int(mode, 8)


def _check_mode(fd, project, role):
    info = os.fstat(fd)
    if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != _expected_mode(project, role):
        raise SetupError(_VOLUME)


def create_volumes(project, engine, attempt, resources):
    created = {}
    roots = {}
    for role in sorted(project._volumes):
        require_target(project, engine, {project._volume(item) for item in created})
        name = project._volume(role)
        args = ["volume", "create", "--driver", "local"]
        for key, value in _volume_labels(project, role, attempt).items():
            args.extend(("--label", f"{key}={value}"))
        if _docker(*args, name, error=_VOLUME).strip() != os.fsencode(name):
            raise SetupError(_VOLUME)
        path, created_at = _inspect_volume(project, engine, role, attempt)
        fd = _open_root(path)
        resources.callback(os.close, fd)
        info = os.fstat(fd)
        if (info.st_uid, info.st_gid) != (0, 0) or _mount_id(fd) != engine.storage_identity[2] or os.listdir(fd):
            raise SetupError(_VOLUME)
        user, group, mode = _expected_mode(project, role)
        os.fchown(fd, user, group)
        os.fchmod(fd, mode)
        os.fsync(fd)
        _check_mode(fd, project, role)
        with _volume_directory(engine.volume_directory) as parent:
            if _filesystem_identity(parent) != engine.storage_identity:
                raise SetupError(_STALE)
            volume = os.open(name, _DIRECTORY_FLAGS, dir_fd=parent)
            try:
                os.fsync(volume)
                os.fsync(parent)
            finally:
                os.close(volume)
        roots[role] = fd
        created[role] = ReplacementVolume(path, created_at, _filesystem_identity(fd))
    return created, roots


def verify_volumes(project, engine, attempt, created):
    require_target(project, engine, {project._volume(role) for role in created})
    for role, record in created.items():
        path, created_at = _inspect_volume(project, engine, role, attempt)
        fd = _open_root(path)
        try:
            if record != ReplacementVolume(path, created_at, _filesystem_identity(fd)):
                raise SetupError(_VOLUME)
            _check_mode(fd, project, role)
            if role not in project._state_volumes and os.listdir(fd):
                raise SetupError(_VOLUME)
        finally:
            os.close(fd)
