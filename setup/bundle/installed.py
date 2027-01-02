# SPDX-License-Identifier: AGPL-3.0-only
"""Verify an installed project against a known recipe and its live services."""

from contextlib import contextmanager
from dataclasses import replace
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import time

from approval_storage import inspect_stores
from discovery import docker_engine_id
from first_install.stack import (
    Host, OwnerOperation, SetupError, Stack, _DIRECTORY_FLAGS, _EVENT_SERVICE, _RUN_LABEL,
    _CHAT_PASSKEY_ENV, _PUBLIC_PACKAGE, _docker, _json_object, _trusted_parent,
    _is_dns_name, configure_connections, chat_passkey_origin, configure_chat_passkeys, configured_chat_passkey_origin,
)
from plan import unique_settings
from sending import STORES, configure_sending, configured_sending, has_connections, store_name


_LAYOUT = ("Choose an unchanged wizard installation. Use the manual upgrade guide "
           "for older or customized projects.")
_CHANGED = "The installation changed. Check its files and services before reviewing a new plan."


class ServiceMismatch(SetupError):
    """Name only known service roles and checks. Never echo a Docker observation."""

    def __init__(self, name, check):
        super().__init__(f"The {name} service did not match the installation during the {check} check. "
                         "Check service health and use the manual upgrade guide for custom settings.")
        self.outcome = {"service": name, "check": check}


@contextmanager
def lock_installation(path, *, read_only=False, require_backup_parent=True):
    directory = Path(path)
    if (directory.anchor != "/" or not directory.name or ".." in directory.parts
            or not path.isprintable()):
        raise SetupError("Choose the absolute path to the private installation folder.")
    # Compose joins config_files with commas. A single path containing one
    # cannot be distinguished from multiple files using the running labels.
    if "," in path:
        raise SetupError("The folder path contains a comma. Use the manual upgrade guide "
                         "so you can check the Compose files.")
    with _trusted_parent(directory) as parent:
        fd = os.open(directory.name, _DIRECTORY_FLAGS, dir_fd=parent)
        try:
            info = os.fstat(fd)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise SetupError("Use the installation account and a private folder with permissions 0700.")
            try:
                access = fcntl.LOCK_SH if read_only else fcntl.LOCK_EX
                fcntl.flock(fd, access | fcntl.LOCK_NB)
            except BlockingIOError:
                raise SetupError("Another operation is using this installation.") from None
            if require_backup_parent and not read_only and not os.access(".", os.W_OK | os.X_OK, dir_fd=parent):
                raise SetupError("The upgrade needs space for a private backup beside the installation.")
            yield directory, fd
        finally:
            os.close(fd)


def read_compose(directory, fd):
    if not os.path.samestat(os.fstat(fd), directory.lstat()) or os.listdir(fd) != ["compose.yaml"]:
        raise SetupError(_LAYOUT)
    source = os.open("compose.yaml", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    with os.fdopen(source, "rb") as stream:
        info = os.fstat(source)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 1024 * 1024):
            raise SetupError(_LAYOUT)
        return stream.read(1024 * 1024 + 1)


def wizard_project(directory, raw):
    # Extract only validated inputs. Never hand an unrecognized file to Compose,
    # which could resolve extra files, environment variables or other resources.
    try:
        model = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_settings)
        project = model["name"]
        services = model["services"]
        networks = model["networks"]
        mail = services["mail-link"]["environment"]
        sign_in = services["sign-in"]["labels"]
        router = f"traefik.http.routers.{project}-sign-in"

        def domain(service):
            rule = services[service]["labels"][f"traefik.http.routers.{project}-{service}.rule"]
            match = re.match(r"Host\(`([a-z0-9.-]+)`\) && ", rule)
            if not match:
                raise SetupError(_LAYOUT)
            return match[1]

        host = Host(directory=directory, project=project, image=services["ponsonby"]["image"],
                    mcp=domain("mcp"), issuer=domain("sign-in"), mailcow="",
                    proxy_network=networks["traefik"]["name"], mail_network=networks["mailcow"]["name"],
                    event_network=networks["event-egress"]["name"] if _EVENT_SERVICE in services else "",
                    imaps=mail["PONSONBY_MAILCOW_IMAPS_HOST"], https=mail["PONSONBY_MAILCOW_HTTPS_HOST"],
                    entrypoint=sign_in[router + ".entrypoints"], resolver=sign_in.get(router + ".tls.certresolver", ""),
                    calendar_storage="task-state" in model["volumes"],
                    connections=has_connections(model), sending=configured_sending(model),
                    chat_passkeys=configured_chat_passkey_origin(model) is not None)
        host.validate(system_only=True)
        run = sign_in[_RUN_LABEL]
        if not re.fullmatch("[a-f0-9]{32}", run):
            raise SetupError(_LAYOUT)
        stack = WizardProject(host, run)
        # Match the original encoding as well as the entire recipe. This rejects
        # YAML extensions, extra services, changed mounts and mixed image pins.
        if (json.dumps(model, indent=2) + "\n").encode() != raw:
            raise SetupError(_LAYOUT)
        recipe = json.loads(stack._render())
        configure_sending(recipe, host.issuer, host.sending)
        # Compose exports the original YAML anchor as an unused extension.
        # Its digest stays at the first installation. Only services run images.
        if "x-application" in recipe:
            anchor = model["x-application"]["image"]
            if not re.fullmatch(r"ghcr\.io/void-deck/ponsonby@sha256:[0-9a-f]{64}", anchor):
                raise SetupError(_LAYOUT)
            recipe["x-application"]["image"] = anchor
        if (json.dumps(recipe, indent=2) + "\n").encode() != raw:
            raise SetupError(_LAYOUT)
        stack._compose_bytes = raw
        return stack
    except (KeyError, AttributeError, ValueError, TypeError, RecursionError):
        raise SetupError(_LAYOUT) from None


def verify_service_shutdown(container_ids: list[str]) -> None:
    # Docker stop can succeed after forcing a stuck service to exit. The
    # reader also returns a failure if it could not finish accepted requests.
    error = "Could not confirm a clean shutdown. Check the original services before continuing."
    if not container_ids:
        raise SetupError(error)
    view = "{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}"
    states = _docker("container", "inspect", "--format", view, *container_ids, error=error)
    if states.splitlines() != [b"exited 0 false"] * len(container_ids):
        raise SetupError(error)


class InstalledProject(Stack):
    def _volume(self, role):
        if role in STORES:
            return store_name(self.host.project, role)
        return super()._volume(role)

    def _service_model(self):
        return json.loads(self._compose_bytes)["services"]

    def _config_paths(self):
        return str(self.host.directory / "compose.yaml")

    def _hash_input(self):
        return self._compose_bytes

    def __init__(self, host, run):
        super().__init__(host)
        self._run = run
        self._entrypoint = None

    def check_chat_passkey_route(self, resource, issuer):
        if not self.host.chat_passkeys:
            return
        error = "The ChatGPT passkey testing address does not match the installed assistant and sign-in names."
        if not isinstance(resource, str) or not re.fullmatch(r"https://[a-z0-9.-]+/mcp", resource):
            raise SetupError(error)
        domain = resource[8:-4]
        if (not _is_dns_name(domain) or domain == self.host.issuer or self.host.mcp not in ("", domain)
                or issuer != f"https://{self.host.issuer}"):
            raise SetupError(error)
        origin = self._service_model()["ponsonby"]["environment"][_CHAT_PASSKEY_ENV]
        if origin != chat_passkey_origin(resource):
            raise SetupError(error)

    def recovery_warnings(self, warnings):
        if self.host.sending.store_id:
            warnings = [*warnings, "Preserve both current approval volumes. The backup excludes them. "
                        "Do not restore an older approval history or anchor."]
        if not self.host.chat_passkeys:
            return warnings
        origin = self._service_model()["ponsonby"]["environment"][_CHAT_PASSKEY_ENV]
        return [*warnings, f"This backup enables ChatGPT passkey tests. Starting it will let {origin} "
                f"request passkeys for every mailbox on https://{self.host.issuer}. "
                "Only continue if you still trust this address."]

    def check_image(self):
        image = self._inspect_image()
        self._entrypoint = image["Config"]["Entrypoint"]
        if self.host.image.startswith(_PUBLIC_PACKAGE):
            labels = image["Config"]["Labels"]
            if (labels.get("org.opencontainers.image.source") != "https://github.com/Void-Deck/Ponsonby"
                    or not re.fullmatch("[0-9a-f]{40}", labels.get("org.opencontainers.image.revision", ""))):
                raise SetupError("Check the source and revision of the installed Ponsonby image.")

    def storage(self):
        volumes = self._check_volume_ownership(require_event=bool(self.host.event_network))
        if not all(volumes.values()):
            raise SetupError(_CHANGED)
        return volumes

    def service_hashes(self):
        # Recompute from admitted bytes, never from a file another process
        # could replace while Compose is reading it. External resources only.
        error = "Docker Compose could not verify the installed service settings."
        raw = _docker(*self._compose_args(Path("-")), "--project-directory", str(self.host.directory),
                      "config", "--hash", "*", payload=self._hash_input(), error=error)
        hashes = {}
        for row in raw.decode("ascii").splitlines():
            service, _, digest = row.partition(" ")
            if service in hashes or not re.fullmatch("[0-9a-f]{64}", digest):
                raise SetupError(error)
            hashes[service] = digest
        if hashes.keys() != self._services - {"owner"}:
            raise SetupError(error)
        return hashes

    def observe(self):
        self.check_image()
        for name in (self.host.proxy_network, self.host.mail_network, self.host.event_network):
            if name:
                self._inspect_bridge(name, _CHANGED)
        ids = self._owned_project()
        if ids.keys() != self._services - {"owner"}:
            raise SetupError("Start all installed services and check their health before upgrading.")
        if self.host.event_network:
            self._event_bridge(ids[_EVENT_SERVICE])
        services = self._service_model()
        hashes = self.service_hashes()
        for service, container in ids.items():
            self._check_container(service, container, services[service], hashes[service])
        approvals = inspect_stores(self.host, ids["ponsonby"])
        return dict(engine=docker_engine_id(), networks=self._network_ids.copy(), approvals=approvals,
                    volumes=self.storage(), containers=ids, imageId=self._image_id,
                    compose=sha256(self._compose_bytes).hexdigest())

    def _check_container(self, name, container, service, config_hash):
        view = ('{"health":{{json .State.Health.Status}},"mounts":{{json .Mounts}},'
                '"labels":{{json .Config.Labels}},"env":{{json .Config.Env}},'
                '"entrypoint":{{json .Config.Entrypoint}},"command":{{json .Config.Cmd}},'
                '"user":{{json .Config.User}},"host":{{json .HostConfig}}}')
        item = _json_object(_docker("container", "inspect", "--format", view, container, error=_CHANGED), _CHANGED)
        labels = item["labels"]
        if labels.get("com.docker.compose.config-hash") != config_hash:
            raise ServiceMismatch(name, "configuration")
        if item["health"] != "healthy":
            raise ServiceMismatch(name, "health")
        if item["user"] != service["user"]:
            raise ServiceMismatch(name, "user")
        if item["command"] != service["command"]:
            raise ServiceMismatch(name, "command")
        # Compose serializes an inherited entry point as null. An explicit
        # empty list, in contrast, clears the entry point from the image.
        entrypoint = service.get("entrypoint")
        if item["entrypoint"] != (self._entrypoint if entrypoint is None else entrypoint):
            raise ServiceMismatch(name, "entrypoint")
        expected_env = {f"{key}={value}" for key, value in service.get("environment", {}).items()}
        host = item["host"]
        if (host["Privileged"] or not host["ReadonlyRootfs"] or host.get("CapAdd")
                or host.get("CapDrop") != ["ALL"] or host.get("Init") is not True
                or host.get("PortBindings") or host.get("PublishAllPorts")
                or (service.get("network_mode") == "none" and host["NetworkMode"] != "none")):
            raise ServiceMismatch(name, "security")
        if (not service["labels"].items() <= labels.items()
                or labels.get("com.docker.compose.project.config_files") != self._config_paths()):
            raise ServiceMismatch(name, "labels")
        actual_env = item["env"] or ()
        if not expected_env.issubset(actual_env):
            raise ServiceMismatch(name, "runtime")
        # Image defaults and duplicate assignments must not activate this explicit opt-in.
        chat_passkey_env = [entry for entry in actual_env if entry.partition("=")[0] == _CHAT_PASSKEY_ENV]
        if chat_passkey_env != [entry for entry in expected_env if entry.startswith(_CHAT_PASSKEY_ENV + "=")]:
            raise ServiceMismatch(name, "runtime")
        # Docker update can change these settings without changing either the
        # container ID or Compose labels. The wizard sets no resource limits.
        limits = ("CpuShares", "CpuPeriod", "CpuQuota", "CpuRealtimePeriod", "CpuRealtimeRuntime",
                  "CpusetCpus", "CpusetMems", "NanoCpus", "Memory", "MemoryReservation",
                  "MemorySwap", "BlkioWeight", "PidsLimit")
        if host["RestartPolicy"]["Name"] != service["restart"]:
            raise ServiceMismatch(name, "restart")
        if any(host.get(key) for key in limits):
            raise ServiceMismatch(name, "limits")
        expected = {mount["target"]: (self._volume(mount["source"]), not mount.get("read_only", False))
                    for mount in service["volumes"]}
        for mount in item["mounts"]:
            if (mount["Type"] == "tmpfs" and mount["Destination"] == "/run/ponsonby-control"
                    and service.get("tmpfs")):
                continue
            if mount["Type"] != "volume" or expected.pop(mount["Destination"], None) != (mount["Name"], mount["RW"]):
                raise ServiceMismatch(name, "mounts")
        if expected:
            raise ServiceMismatch(name, "mounts")

    def stop_reviewed(self, reviewed):
        # Close the public entry points before the reader and leave its
        # dependencies available during shutdown. Never stop by project name.
        ids = reviewed["containers"]
        for group in (("mcp", "sign-in"), ("ponsonby",), ("mail-link", _EVENT_SERVICE)):
            _docker("container", "stop", "--time", "35", *(ids[key] for key in group if key in ids),
                    timeout=90, error="Could not stop the reviewed containers. Check the original services.")

    def restart_reviewed(self, reviewed, *, before_start=None):
        ids = reviewed["containers"]
        error = "Could not restart the original services."
        deadline = time.monotonic() + 120
        for group in (("mail-link", _EVENT_SERVICE), ("ponsonby",), ("mcp", "sign-in")):
            selected = [ids[key] for key in group if key in ids]
            if before_start is not None:
                before_start(selected)
            _docker("container", "start", *selected, error=error, timeout=45)
            while True:
                states = _docker("container", "inspect", "--format", "{{.State.Health.Status}}",
                                 *selected, error=error).splitlines()
                if states == [b"healthy"] * len(selected):
                    break
                if time.monotonic() >= deadline or set(states) - {b"healthy", b"starting"}:
                    raise SetupError(error)
                time.sleep(1)

    def check_stopped(self, reviewed):
        if (self.storage() != reviewed["volumes"] or docker_engine_id() != reviewed["engine"]
                or set(self._containers()) != set(reviewed["containers"].values())):
            raise SetupError(_CHANGED)
        for name, identity in reviewed["networks"].items():
            if self._inspect_bridge(name, _CHANGED)["Id"] != identity:
                raise SetupError(_CHANGED)
        verify_service_shutdown(list(reviewed["containers"].values()))
        if inspect_stores(self.host) != reviewed["approvals"]:
            raise SetupError(_CHANGED)
        for role in self._state_volumes:
            if _docker("container", "ls", "--quiet", "--filter", "volume=" + self._volume(role), error=_CHANGED):
                raise SetupError("Another container is using Ponsonby's storage. Leave the installation stopped.")

    def mailbox_owners_active(self):
        """A matching image does not establish which OAuth profile is in use."""
        error = "Could not verify mailbox-owner activation. Check the installation before continuing."
        status = self._installed_owner(OwnerOperation.MAILBOX_OWNERS_STATUS, error=error)
        if status == {"status": "activation-required"}:
            return False
        if status != {"status": "mailbox-owners-active"}:
            raise SetupError(error)
        return True

    def activate_mailbox_owners(self):
        """Activate the verified stopped project before switching the Compose image."""
        self._activate_mailbox_owners()

    def owner_checks(self):
        error = "The offline enrollment or permission check failed."

        def owner(operation: OwnerOperation):
            return self._installed_owner(operation, error=error)

        if owner(OwnerOperation.VERIFY_UPGRADE) != {"status": "verified", "consent": "unchanged"}:
            raise SetupError(error)
        grant = owner(OwnerOperation.INBOX_ACCESS_STATUS)
        read = owner(OwnerOperation.INBOX_READ_STATE_STATUS)
        doctor = owner(OwnerOperation.DOCTOR_ROUTE_IDENTITY)
        if (not grant.get("revision") or grant["revision"] != read.get("revision")
                or doctor["route"][:2] != [f"https://{self.host.mcp}/mcp", f"https://{self.host.issuer}"]):
            raise SetupError(error)
        return grant, read, doctor


class WizardProject(InstalledProject):
    def candidate(self, image, chat_passkeys=None, *, sending=None, connections=True):
        enabled = self.host.chat_passkeys if chat_passkeys is None else chat_passkeys
        target = WizardProject(replace(self.host, image=image, chat_passkeys=enabled, connections=connections,
                                       sending=sending or self.host.sending), self._run)
        target.host.validate(system_only=True)
        model = json.loads(self._compose_bytes)
        for service in model["services"].values():
            service["image"] = image
        origin = target.host.chat_passkey_origin if enabled else None
        configure_connections(model, self.host.issuer, connections)
        configure_chat_passkeys(model, origin)
        configure_sending(model, self.host.issuer, target.host.sending)
        target._compose_bytes = (json.dumps(model, indent=2) + "\n").encode()
        return target
