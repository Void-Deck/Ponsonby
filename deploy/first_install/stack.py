# SPDX-License-Identifier: AGPL-3.0-only
"""Provision the system Docker resources for one fresh installation."""

from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import Enum
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Network
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import time
from tempfile import TemporaryDirectory


_PUBLIC_PACKAGE = "ghcr.io/void-deck/ponsonby-server@"
_MAILBOX_ONLY_DIGEST = "sha256:86c0bdd2af11a3755fb1672fb881948e34bb328a21124f23250e92e41b1cd949"
_IMAGE_ID = re.compile(r"sha256:[a-f0-9]{64}")
_PLATFORM = "linux/amd64"
_RECIPE = Path(__file__).resolve().parents[2] / "rust/packaging/compose.direct.yaml"
_EVENT_RECIPE = _RECIPE.with_name("compose.direct-events.yaml")
_PROJECT_LABEL = "com.docker.compose.project"
_VOLUME_LABEL = "com.docker.compose.volume"
_RUN_LABEL = "io.void-deck.ponsonby.first-install"
_HELPER_LABEL = "io.void-deck.ponsonby.first-install-helper"
_STATE = "/var/lib/ponsonby"
EXTERNAL_INSTALLATION_KEY = "/run/secrets/ponsonby-installation-key"
_RELAY = "/run/ponsonby-mail-link"
_STATE_VOLUMES = ("config", "key", "reader", "grants", "anchor", "sessions")
_CALENDAR_VOLUMES = ("task-state", "task-anchor")
_INSPECTION_VOLUMES = _STATE_VOLUMES + _CALENDAR_VOLUMES
_VOLUMES = {
    **dict.fromkeys(_STATE_VOLUMES, ("62070:62070", "0700")),
    "mcp-socket": ("62070:62071", "2750"),
    "sign-in-socket": ("62070:62072", "2750"),
    "mail-link-sockets": ("62073:62070", "2750"),
}
_SERVICES = {"owner", "ponsonby", "mail-link", "mcp", "sign-in"}
_EVENT_SERVICE = "event-delivery"
_EVENT_NETWORK = "event-egress"
_EVENT_VOLUME = "event-socket"
_EVENT_SOCKET_PATH = "/run/ponsonby-events"
_EVENT_VOLUME_OPTIONS = {
    "type": "tmpfs",
    "device": "tmpfs",
    "o": "nosuid,nodev,noexec,uid=62070,gid=62070,mode=0700",
}
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_DOCKER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_ID = re.compile(r"[a-f0-9]{64}")
_HOST_SETTINGS_ERROR = "Invalid first-install host settings."
_CHAT_PASSKEY_ENV = "PONSONBY_CHAT_PASSKEY_ORIGIN"
_CHAT_PASSKEY_SUFFIX = ".web-sandbox.oaiusercontent.com"
_CHAT_PASSKEY_ROUTE = " || (Method(`GET`) && Path(`/.well-known/webauthn`)))"
_CHAT_PASSKEY_ORIGIN = re.compile(r"https://mcp-endpoint-[a-f0-9]{32}" + re.escape(_CHAT_PASSKEY_SUFFIX))
_EXTERNAL_KEY_ERROR = ("Could not use the external installation key. Check its private file, path, "
                       "ownership and permissions.")


class OwnerOperation(Enum):
    # The mailbox-owner commands in v0.3.1 and later check enrollment and
    # consent using the core state volumes.
    MAILBOX_OWNERS_STATUS = ("mailbox-owners-status", _STATE_VOLUMES)
    SUBMISSION_IDENTITY = ("submission-identity", _STATE_VOLUMES)
    ACTIVATE_MAILBOX_OWNERS = ("activate-mailbox-owners", _STATE_VOLUMES, "sessions")
    VERIFY_UPGRADE = ("verify-upgrade", _INSPECTION_VOLUMES)
    INBOX_ACCESS_STATUS = ("inbox-access --status", _INSPECTION_VOLUMES)
    INBOX_READ_STATE_STATUS = ("inbox-read-state status", _INSPECTION_VOLUMES)
    DOCTOR_ROUTE_IDENTITY = ("doctor-local --route-identity", _INSPECTION_VOLUMES)

    def __init__(self, command: str, volumes: tuple[str, ...], writable_volume: str | None = None):
        self.command = command
        self.volumes = volumes
        self.writable_volume = writable_volume


class SetupError(Exception):
    """A setup failure whose message is safe to show to the operator."""


def _is_dns_name(value: object) -> bool:
    if not isinstance(value, str) or len(value) > 253:
        return False
    labels = value.split(".")
    return all(_DNS_LABEL.fullmatch(label) for label in labels) and not labels[-1].isdigit()


def private_ipv4(value: object) -> bool:
    """Only canonical RFC 1918 literals can describe a private bridge gateway."""
    if not isinstance(value, str):
        return False
    try:
        address = IPv4Address(value)
    except ValueError:
        return False
    return str(address) == value and any(
        address in IPv4Network(block) for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    )


def chat_passkey_origin(resource: str) -> str:
    digest = sha256(resource.encode("ascii")).hexdigest()[:32]
    return f"https://mcp-endpoint-{digest}{_CHAT_PASSKEY_SUFFIX}"


def configured_chat_passkey_origin(model: dict) -> str | None:
    environment = model["services"]["ponsonby"].get("environment", {})
    if _CHAT_PASSKEY_ENV not in environment:
        return None
    origin = environment[_CHAT_PASSKEY_ENV]
    if not isinstance(origin, str) or not _CHAT_PASSKEY_ORIGIN.fullmatch(origin):
        raise ValueError
    return origin


def configure_issuer_route(model: dict, name: str, issuer: str, condition: str | None) -> None:
    """Expose only the selected paths on the existing private-log sign-in router."""
    labels = model["services"]["sign-in"]["labels"]
    prefix = f"traefik.http.routers.{model['name']}-"
    for option in ("rule", "entrypoints", "tls", "tls.certresolver",
                   "observability.accesslogs", "observability.tracing", "service"):
        key = prefix + name + "." + option
        source = prefix + "sign-in." + option
        if condition is None:
            labels.pop(key, None)
        elif option == "rule":
            labels[key] = f"Host(`{issuer}`) && {condition}"
        elif source in labels:
            labels[key] = labels[source]


def configure_connections(model: dict, issuer: str, enabled: bool) -> None:
    condition = "Method(`GET`) && Path(`/`)" if enabled else None
    configure_issuer_route(model, "connections", issuer, condition)


def configure_chat_passkeys(model: dict, origin: str | None) -> None:
    """Update the reader and sign-in route in a trusted Compose model."""
    previous = configured_chat_passkey_origin(model)
    if previous == origin:
        return
    services = model["services"]
    reader = services["ponsonby"]
    labels = services["sign-in"]["labels"]
    rule = f"traefik.http.routers.{model['name']}-sign-in.rule"
    if origin is None:
        del reader["environment"][_CHAT_PASSKEY_ENV]
        if not reader["environment"]:
            del reader["environment"]
        labels[rule] = labels[rule].removesuffix(_CHAT_PASSKEY_ROUTE) + ")"
        return
    reader.setdefault("environment", {})[_CHAT_PASSKEY_ENV] = origin
    if previous is None:
        labels[rule] = labels[rule].removesuffix(")") + _CHAT_PASSKEY_ROUTE


@dataclass(frozen=True)
class Sending:
    # A disabled installation still owns its existing history. Only an
    # installation with no store can ever provision a new pair.
    store_id: str = ""
    host: str = ""
    file_sent: bool = False
    declined: bool = False

    def __post_init__(self):
        if type(self.declined) is not bool or (self.declined and self.store_id):
            raise SetupError("Check the saved approved sending choice.")
        if (type(self.file_sent) is not bool or not isinstance(self.host, str)
                or self.host == "off" or (self.host and not (_is_dns_name(self.host) or private_ipv4(self.host)))
                or (not self.host and self.file_sent)):
            raise SetupError("Choose a Mailcow server name or the verified private gateway. Only offer Sent copies with a host.")
        if not isinstance(self.store_id, str) or ((self.store_id or self.host) and not re.fullmatch("[0-9a-f]{64}", self.store_id)):
            raise SetupError("Check the original approval storage identity.")

    def review(self):
        return dict(enabled=bool(self.host), host=self.host, providerDoesNotFileSent=self.file_sent)

    @property
    def decided(self) -> bool:
        return self.declined or bool(self.store_id)


@dataclass(frozen=True)
class Host:
    directory: Path
    project: str
    mcp: str
    issuer: str
    mailcow: str
    proxy_network: str
    mail_network: str
    imaps: str
    https: str
    resolver: str
    entrypoint: str
    image: str
    calendar_storage: bool = False
    event_network: str = ""
    installation_key_file: Path | None = field(default=None, repr=False)
    chat_passkeys: bool = False
    connections: bool = True
    sending: Sending = Sending()

    @property
    def chat_passkey_origin(self) -> str:
        return chat_passkey_origin(f"https://{self.mcp}/mcp")

    def chat_passkey_review(self) -> dict[str, str | bool]:
        return {
            "origin": self.chat_passkey_origin,
            "enabled": self.chat_passkeys,
            "issuer": f"https://{self.issuer}",
        }

    def validate(self, *, system_only: bool = False) -> None:
        if not isinstance(self.image, str) or not _IMAGE_ID.fullmatch(self.image.removeprefix(_PUBLIC_PACKAGE)):
            raise SetupError("Choose a full local image ID or a digest of the public Ponsonby server package.")
        if self.image == _PUBLIC_PACKAGE + _MAILBOX_ONLY_DIGEST:
            raise SetupError("The v0.1.0-rc.1 image does not support server-wide setup.")
        directory = self.directory
        if (not isinstance(directory, Path) or directory.anchor != "/" or not directory.name
                or ".." in directory.parts or not str(directory).isprintable()):
            raise SetupError("Use an absolute path to a new folder without parent references.")
        key_file = self.installation_key_file
        if key_file is not None:
            absolute_file = isinstance(key_file, Path) and key_file.anchor == "/" and key_file.name
            if (not absolute_file or ".." in key_file.parts or not str(key_file).isprintable()
                    or any(char in str(key_file) for char in (",", "$", '"'))):
                raise SetupError(_EXTERNAL_KEY_ERROR)
        if not isinstance(self.project, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", self.project):
            raise SetupError("Start the project name with a lowercase letter or digit. Use up to 63 lowercase letters, digits, underscores or hyphens.")
        hostnames = (self.mcp, self.issuer) if system_only else (self.mcp, self.issuer, self.mailcow)
        if not all(_is_dns_name(name) for name in hostnames) or len(set(hostnames)) != len(hostnames):
            raise SetupError(_HOST_SETTINGS_ERROR)
        if not all(_is_dns_name(alias) for alias in (self.imaps, self.https)):
            raise SetupError("Check both Mailcow server names. Omit the protocol, port and path.")
        for field, name in (("Traefik network", self.proxy_network), ("Mailcow network", self.mail_network),
                            ("notification network", self.event_network), ("Traefik entry point", self.entrypoint),
                            ("certificate resolver", self.resolver)):
            if not isinstance(name, str) or (name and not _DOCKER_NAME.fullmatch(name)):
                raise SetupError(f"Check the {field} name. Use letters, digits, dots, underscores or hyphens.")
        networks = (self.proxy_network, self.mail_network)
        if self.event_network:
            networks += (self.event_network,)
        if not self.entrypoint:
            raise SetupError("Enter the Traefik entry point for HTTPS.")
        if len(set(networks)) != len(networks) or any(name in ("", "bridge", "host", "none") for name in networks):
            raise SetupError("Choose a different custom Docker network for each connection.")


def _docker(*arguments: str, error: str, timeout: int = 15,
            payload: bytes | None = None, settings: dict[str, str] | None = None) -> bytes:
    try:
        # Ignore ambient Docker contexts, registry settings, Compose overrides and .env files.
        with TemporaryDirectory(prefix="ponsonby-docker-") as client_config:
            env = {
                "PATH": os.environ.get("PATH", os.defpath),
                "LC_ALL": "C",
                "DOCKER_HOST": "unix:///var/run/docker.sock",
                "DOCKER_CONFIG": client_config,
                "COMPOSE_DISABLE_ENV_FILE": "1",
                **(settings or {}),
            }
            output = subprocess.run(
                ["docker", *arguments], env=env, check=True, timeout=timeout,
                stdin=subprocess.DEVNULL if payload is None else None, input=payload,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            ).stdout
    except (OSError, subprocess.SubprocessError, ValueError):
        raise SetupError(error) from None
    if len(output) > 1024 * 1024:
        raise SetupError(error)
    return output


def _json_object(raw: bytes, error: str) -> dict:
    try:
        value = json.loads(raw)
    except (UnicodeError, ValueError, RecursionError):
        raise SetupError(error) from None
    if not isinstance(value, dict):
        raise SetupError(error)
    return value


@contextmanager
def _trusted_parent(directory: Path, *, owner: int | None = None):
    if owner is None:
        owner = os.geteuid()
    parent = os.open("/", _DIRECTORY_FLAGS)
    try:
        for component in directory.parent.parts[1:]:
            entry = os.open(component, _DIRECTORY_FLAGS, dir_fd=parent)
            os.close(parent)
            parent = entry
            info = os.fstat(parent)
            trusted_owner = info.st_uid in (0, owner)
            trusted_mode = not info.st_mode & 0o022 or bool(info.st_mode & stat.S_ISVTX)
            if not trusted_owner or not trusted_mode:
                raise SetupError("The installation directory needs a trusted existing parent.")
        yield parent
    finally:
        os.close(parent)


def _mount(name: str, target: str, *, read_only: bool = False) -> str:
    base = f"type=volume,source={name},target={target},volume-nocopy"
    return f"{base},readonly" if read_only else base


class Stack:
    def __init__(self, host: Host):
        self.host = host
        self._services = _SERVICES | {_EVENT_SERVICE} if host.event_network else _SERVICES
        self._network_ids: dict[str, str] = {}
        self._calendar_volumes = _CALENDAR_VOLUMES if host.calendar_storage else ()
        self._state_volumes = _STATE_VOLUMES + self._calendar_volumes
        self._volumes = {**_VOLUMES, **dict.fromkeys(self._calendar_volumes, ("62070:62070", "0700"))}
        self._external_key_identity = None
        if host.installation_key_file is not None:
            self._state_volumes = tuple(role for role in self._state_volumes if role != "key")
            del self._volumes["key"]
        self._run = secrets.token_hex(16)
        self._compose_bytes = b""
        self._image_id = ""
        self._link_requested = False
        self._gateway_services: tuple[str, ...] = ()
        self._prepared = False
        self._activation_requested = False

    def _observe_external_key(self) -> tuple[int, int, int, int] | None:
        source = self.host.installation_key_file
        if source is None:
            return None
        try:
            if source.resolve(strict=True) != source or source.is_relative_to(self.host.directory.resolve()):
                raise SetupError(_EXTERNAL_KEY_ERROR)
            info = source.lstat()
        except (OSError, RuntimeError):
            raise SetupError(_EXTERNAL_KEY_ERROR) from None
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 62070 or info.st_nlink != 1
                or info.st_size != 32 or stat.S_IMODE(info.st_mode) not in (0o400, 0o600)):
            raise SetupError(_EXTERNAL_KEY_ERROR)
        return info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns

    def _confirm_external_key(self) -> None:
        if self._observe_external_key() != self._external_key_identity:
            raise SetupError(_EXTERNAL_KEY_ERROR)

    def _volume(self, role: str) -> str:
        return f"{self.host.project}_{role}"

    def _compose_args(self, file: Path) -> tuple[str, ...]:
        return ("compose", "--env-file", "/dev/null", "--project-name", self.host.project, "--file", str(file))

    def _render(self) -> bytes:
        host = self.host
        # Render the base networks as distinct from one another before moving MCP onto Traefik.
        template_mcp_network = "ponsonby-first-install-render"
        while template_mcp_network in (host.proxy_network, host.mail_network, host.event_network):
            template_mcp_network += "-unused"
        settings = {
            "COMPOSE_PROJECT_NAME": host.project,
            "PONSONBY_IMAGE_DIGEST": host.image.removeprefix(_PUBLIC_PACKAGE),
            "PONSONBY_SIGN_IN_HOST": host.issuer,
            "PONSONBY_TRAEFIK_NETWORK": host.proxy_network,
            "PONSONBY_TRAEFIK_ENTRYPOINT": host.entrypoint,
            "PONSONBY_TRAEFIK_CERT_RESOLVER": host.resolver,
            "PONSONBY_MCP_NETWORK": template_mcp_network,
            "PONSONBY_MAILCOW_NETWORK": host.mail_network,
            "PONSONBY_MAILCOW_IMAPS_HOST": host.imaps,
            "PONSONBY_MAILCOW_HTTPS_HOST": host.https,
        }
        error = "The pinned Compose recipe could not be rendered safely."
        arguments = self._compose_args(_RECIPE)
        volumes = set(_VOLUMES)
        network_names = {"mailcow": host.mail_network, "traefik": host.proxy_network,
                         "mcp-clients": template_mcp_network}
        if host.event_network:
            arguments += ("--file", str(_EVENT_RECIPE))
            settings.update(PONSONBY_EVENT_IMAGE=host.image, PONSONBY_EVENT_NETWORK=host.event_network)
            volumes.add(_EVENT_VOLUME)
            network_names[_EVENT_NETWORK] = host.event_network
        output = _docker(*arguments, "--profile", "owner", "config", "--format", "json",
                         settings=settings, error=error)
        model = _json_object(output, error)
        try:
            services = model["services"]
            if services.keys() != self._services or model["volumes"].keys() != volumes:
                raise SetupError(error)
            for role in _VOLUMES:
                volume = model["volumes"][role]
                if volume.get("external") is not True or volume.get("name") != self._volume(role):
                    raise SetupError(error)
            networks = model["networks"]
            if networks.keys() != network_names.keys():
                raise SetupError(error)
            for key, name in network_names.items():
                if networks[key].get("external") is not True or networks[key].get("name") != name:
                    raise SetupError(error)
            for name, service in services.items():
                if any(service.get(option) for option in ("ports", "privileged", "cap_add", "devices", "volumes_from")):
                    raise SetupError(error)
                if (service.get("platform") != _PLATFORM or service.get("pull_policy") != "never"
                        or service.get("read_only") is not True or service.get("cap_drop") != ["ALL"]):
                    raise SetupError(error)
                mount_sources = volumes if name in ("ponsonby", _EVENT_SERVICE) else _VOLUMES
                for volume in service.get("volumes", ()):
                    if volume.get("type") != "volume" or volume.get("source") not in mount_sources:
                        raise SetupError(error)
                service["image"] = host.image
                service["labels"] = {"traefik.enable": "false", _RUN_LABEL: self._run}
            if host.event_network:
                self._check_event_recipe(model, error)
                model["volumes"][_EVENT_VOLUME]["labels"] = {_RUN_LABEL: self._run}
            for role in self._calendar_volumes:
                model["volumes"][role] = {"external": True, "name": self._volume(role)}
                for service in ("ponsonby", "owner"):
                    services[service]["volumes"].append({
                        "type": "volume", "source": role, "target": f"{_STATE}/{role}",
                        "read_only": service == "owner", "volume": {"nocopy": True},
                    })
            if host.installation_key_file is not None:
                del model["volumes"]["key"]
                for service in ("ponsonby", "owner"):
                    mounts = services[service]["volumes"]
                    key_mounts = [index for index, mount in enumerate(mounts) if mount["source"] == "key"]
                    if len(key_mounts) != 1:
                        raise SetupError(error)
                    index = key_mounts[0]
                    if mounts[index].get("target") != f"{_STATE}/key" or mounts[index].get("read_only") is not True:
                        raise SetupError(error)
                    mounts[index] = {
                        "type": "bind", "source": str(host.installation_key_file),
                        "target": EXTERNAL_INSTALLATION_KEY, "read_only": True,
                        "bind": {"create_host_path": False},
                    }
            del model["networks"]["mcp-clients"]
            mcp = services["mcp"]
            mcp["networks"]["traefik"] = mcp["networks"].pop("mcp-clients")
            protected = "/.well-known/oauth-protected-resource"
            mcp["labels"] = self._route(
                "mcp", host.mcp, f"Path(`/mcp`) || (Method(`GET`) && (Path(`{protected}`) || Path(`{protected}/mcp`)))",
            )
            services["sign-in"]["labels"] = self._route(
                "sign-in", host.issuer,
                "(Method(`GET`) && (Path(`/.well-known/oauth-authorization-server`) || Path(`/callback`)))"
                " || ((Method(`GET`) || Method(`POST`)) && Path(`/authorize`))"
                " || (Method(`POST`) && (Path(`/token`) || Path(`/revoke`)))",
            )
            configure_connections(model, host.issuer, host.connections)
            if host.chat_passkeys:
                configure_chat_passkeys(model, host.chat_passkey_origin)
        except (KeyError, TypeError, AttributeError):
            raise SetupError(error) from None
        # JSON is valid Compose YAML and preserves interpolation results as literal strings.
        return (json.dumps(model, indent=2) + "\n").encode("utf-8")

    def _check_event_recipe(self, model: dict, error: str) -> None:
        socket_volume = model["volumes"][_EVENT_VOLUME]
        if (socket_volume.get("external") or socket_volume.get("name") != self._volume(_EVENT_VOLUME)
                or socket_volume.get("driver") != "local" or socket_volume.get("driver_opts") != _EVENT_VOLUME_OPTIONS):
            raise SetupError(error)
        reader = model["services"]["ponsonby"]
        delivery = model["services"][_EVENT_SERVICE]
        if (reader.get("network_mode") != "none" or reader.get("networks")
                or reader["environment"].get("PONSONBY_EVENT_TRIAL_DIR") != _EVENT_SOCKET_PATH
                or delivery.get("network_mode") or delivery["networks"].keys() != {_EVENT_NETWORK}
                or delivery.get("user") != "62070:62070" or delivery.get("logging") != {"driver": "none"}
                or delivery.get("security_opt") != ["no-new-privileges:true"]
                or len(delivery["volumes"]) != 1):
            raise SetupError(error)
        for service, read_only in ((reader, True), (delivery, False)):
            mounts = [mount for mount in service["volumes"] if mount.get("source") == _EVENT_VOLUME]
            if len(mounts) != 1:
                raise SetupError(error)
            mount = mounts[0]
            if (mount.get("target") != _EVENT_SOCKET_PATH or mount.get("read_only", False) is not read_only
                    or mount.get("volume", {}).get("nocopy") is not True):
                raise SetupError(error)

    def _route(self, service: str, domain: str, paths: str) -> dict[str, str]:
        router_name = f"{self.host.project}-{service}"
        router = f"traefik.http.routers.{router_name}"
        labels = {
            _RUN_LABEL: self._run,
            "traefik.enable": "true",
            "traefik.docker.network": self.host.proxy_network,
            f"{router}.rule": f"Host(`{domain}`) && ({paths})",
            f"{router}.entrypoints": self.host.entrypoint,
            f"{router}.tls": "true",
            f"{router}.observability.accesslogs": "false",
            f"{router}.observability.tracing": "false",
            f"{router}.service": router_name,
            f"traefik.http.services.{router_name}.loadbalancer.server.port": "8080",
        }
        if self.host.resolver:
            labels[f"{router}.tls.certresolver"] = self.host.resolver
        return labels

    def _containers(self) -> list[str]:
        return _container_ids(f"{_PROJECT_LABEL}={self.host.project}")

    def _project_volumes(self) -> set[bytes]:
        error = "Could not check the Docker project volume inventory."
        prefix = f"{self.host.project}_".encode("ascii")
        base = ("volume", "ls", "--format", "{{.Name}}")
        named = _docker(*base, error=error).splitlines()
        labeled = _docker(*base, "--filter", f"label={_PROJECT_LABEL}={self.host.project}",
                          error=error).splitlines()
        return {name for name in named if name.startswith(prefix)} | set(labeled)

    def _check_empty_project(self) -> None:
        if self._containers() or self._project_volumes():
            raise SetupError("The Docker project already has containers or volumes.")

    def _inspect_bridge(self, name: str, error: str) -> dict:
        raw = _docker("network", "inspect", "--format", "{{json .}}", name, error=error)
        item = _json_object(raw, error)
        network_id = item.get("Id")
        if (item.get("Name") != name or item.get("Driver") != "bridge" or item.get("Scope") != "local"
                or item.get("ConfigOnly") or not isinstance(network_id, str) or not _ID.fullmatch(network_id)):
            raise SetupError(error)
        if self._network_ids.setdefault(name, network_id) != network_id:
            raise SetupError("A Docker network was replaced. Check your network settings before continuing.")
        return item

    def _event_bridge(self, container: str = "") -> str:
        error = "The event egress network must be a dedicated local bridge with outbound access."
        item = self._inspect_bridge(self.host.event_network, error)
        network_id = item["Id"]
        if item.get("Internal") is not False or item.get("Ingress") or item.get("ConfigOnly"):
            raise SetupError(error)
        if "Containers" not in item:
            raise SetupError(error)
        endpoints = item["Containers"]
        if endpoints is None:
            endpoints = {}
        expected = {container} if container else set()
        if not isinstance(endpoints, dict) or endpoints.keys() != expected:
            raise SetupError(error)
        # A stopped container can be configured for the network without an active endpoint.
        attached = _docker("container", "ls", "--all", "--no-trunc", "--format", "{{.ID}}",
                           "--filter", f"network={network_id}", error=error)
        if set(attached.splitlines()) != {value.encode("ascii") for value in expected}:
            raise SetupError(error)
        return network_id

    def preflight(self) -> tuple[str, ...]:
        error = "First install requires the local Linux amd64 Docker engine and system Compose plugin."
        if _docker("version", "--format", "{{.Server.Os}}/{{.Server.Arch}}", error=error).strip() != b"linux/amd64":
            raise SetupError(error)
        _docker("compose", "version", error=error)
        self._check_empty_project()
        return self.check_networks()

    def check_networks(self) -> tuple[str, ...]:
        error = "The selected Docker networks must be existing, distinct local bridges."
        names = (self.host.proxy_network, self.host.mail_network)
        network_ids = [self._inspect_bridge(name, error)["Id"] for name in names]
        if self.host.event_network:
            network_ids.append(self._event_bridge())
        if len(set(network_ids)) != len(network_ids):
            raise SetupError(error)
        return tuple(network_ids)

    def _prepare_image(self) -> None:
        reference = self.host.image
        public = reference.startswith(_PUBLIC_PACKAGE)
        error = "Could not verify the selected Linux AMD64 Ponsonby image."
        if public:
            _docker("pull", "--platform", _PLATFORM, reference, timeout=300, error=error)
        self._inspect_image()

    def _inspect_image(self) -> dict:
        reference = self.host.image
        public = reference.startswith(_PUBLIC_PACKAGE)
        error = "Could not verify the selected Linux AMD64 Ponsonby image."
        raw = _docker("image", "inspect", "--format", "{{json .}}", reference, error=error)
        image = _json_object(raw, error)
        image_id = image.get("Id")
        digests = image.get("RepoDigests")
        if (image.get("Os") != "linux" or image.get("Architecture") != "amd64"
                or not isinstance(image_id, str) or not _IMAGE_ID.fullmatch(image_id)):
            raise SetupError(error)
        if public and (not isinstance(digests, list) or reference not in digests):
            raise SetupError(error)
        if not public and image_id != reference:
            raise SetupError(error)
        self._image_id = image_id
        return image

    def _volume_labels_match(self, name: str, labels: dict) -> bool:
        return labels.get(_RUN_LABEL) == self._run

    def _verify_volume(self, name: str) -> str:
        error = "A Docker project volume is missing or belongs to another installation."
        raw = _docker("volume", "inspect", "--format", "{{json .}}", name, error=error)
        item = _json_object(raw, error)
        labels = item.get("Labels")
        if (item.get("Name") != name or item.get("Driver") != "local" or item.get("Scope") != "local"
                or not isinstance(labels, dict) or not self._volume_labels_match(name, labels)
                or labels.get(_PROJECT_LABEL) != self.host.project):
            raise SetupError(error)
        options = item.get("Options")
        if name == self._volume(_EVENT_VOLUME):
            if options != _EVENT_VOLUME_OPTIONS or labels.get(_VOLUME_LABEL) != _EVENT_VOLUME:
                raise SetupError(error)
        elif options not in (None, {}):
            raise SetupError(error)
        return item.get("CreatedAt", "")

    def _check_volume_ownership(self, *, require_event: bool = False) -> dict[str, str]:
        names = {self._volume(role) for role in self._volumes}
        project_volumes = self._project_volumes()
        event_volume = self._volume(_EVENT_VOLUME)
        # Compose owns this tmpfs volume and may create it while starting the mail link.
        if self.host.event_network and (require_event or event_volume.encode("ascii") in project_volumes):
            names.add(event_volume)
        if project_volumes != {name.encode("ascii") for name in names}:
            raise SetupError("The Docker project volume inventory changed.")
        return {name: self._verify_volume(name) for name in sorted(names)}

    def _provision(self) -> None:
        mounts, check, provision = [], [], []
        for role, (owner, mode) in self._volumes.items():
            name = self._volume(role)
            # Docker can return an existing volume on create. Claim config first and prove each label.
            _docker("volume", "create", "--driver", "local", "--label", f"{_RUN_LABEL}={self._run}",
                    "--label", f"{_PROJECT_LABEL}={self.host.project}", name,
                    error="Could not create the fresh Docker volumes.")
            self._verify_volume(name)
            target = f"/volumes/{role}"
            mounts.extend(("--mount", _mount(name, target)))
            check.extend((f"contents=$(find {target} -mindepth 1 -maxdepth 1 -print -quit)", 'test -z "$contents"'))
            provision.extend((f"chown {owner} {target}", f"chmod {mode} {target}",
                              f'test "$(stat -c %u:%g:%a {target})" = {owner}:{mode.lstrip("0")}'))
        self._check_volume_ownership()
        self._helper(
            ("--user", "0:0", "--cap-add", "CHOWN", "--cap-add", "FOWNER", "--cap-add", "FSETID", *mounts),
            "\n".join(check + provision), error="Could not initialize the empty Docker volumes.",
        )

    def _helper(self, arguments: tuple[str, ...], script: str, *, error: str, payload: bytes | None = None) -> bytes:
        attempt = secrets.token_hex(16)
        label = f"{_HELPER_LABEL}={attempt}"
        base = (
            "run", "--rm", "--pull", "never", "--platform", _PLATFORM, "--network", "none",
            "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--log-driver", "none",
            "--name", f"{self.host.project}-first-install-{attempt}", "--label", label, "--entrypoint", "/bin/sh",
        )
        try:
            return _docker(*base, *arguments, self._image_id, "-ec", script, payload=payload, error=error, timeout=120)
        except (SetupError, KeyboardInterrupt):
            # Killing the client may leave its --rm container alive. Remove only this helper.
            matches = _container_ids(label)
            if len(matches) > 1:
                raise SetupError("Could not establish disposable setup container ownership.") from None
            if matches:
                _docker("container", "rm", "--force", matches[0], error="Could not remove the disposable setup container.")
            raise

    def _installed_owner(self, operation: OwnerOperation, *, error: str) -> dict:
        mounts = ["--user", "62070:62070"]
        for role in self._state_volumes:
            if role not in operation.volumes:
                continue
            # Docker can create a missing named volume even with volume-nocopy.
            name = self._volume(role)
            self._verify_volume(name)
            mount = _mount(name, f"{_STATE}/{role}", read_only=role != operation.writable_volume)
            mounts.extend(("--mount", mount))
        if (source := self.host.installation_key_file) is not None:
            mounts.extend(("--mount", f"type=bind,source={source},target={EXTERNAL_INSTALLATION_KEY},readonly"))
        self._confirm_external_key()
        raw = self._helper(
            tuple(mounts), f"exec /opt/ponsonby/ponsonby-stage owner-installed {_STATE} {operation.command}",
            error=error,
        )
        self._confirm_external_key()
        return _json_object(raw, error)

    def _activate_mailbox_owners(self) -> None:
        error = "Could not confirm mailbox-owner access in the stopped installation."
        sessions = self._volume("sessions")
        if _docker("container", "ls", "--quiet", "--filter", f"volume={sessions}", error=error):
            raise SetupError("A running container is using Ponsonby's sessions. Keep the installation stopped.")
        receipt = self._installed_owner(OwnerOperation.ACTIVATE_MAILBOX_OWNERS, error=error)
        if receipt != {"status": "mailbox-owners-active"}:
            raise SetupError(error)

    def _write_configuration(self, parent: int) -> None:
        directory = self.host.directory
        os.mkdir(directory.name, 0o700, dir_fd=parent)
        fd = os.open(directory.name, _DIRECTORY_FLAGS, dir_fd=parent)
        try:
            os.fchmod(fd, 0o700)
            file_fd = os.open("compose.yaml", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
            with os.fdopen(file_fd, "wb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(self._compose_bytes)
        finally:
            os.close(fd)

    def _installed_compose(self, *arguments: str, error: str, timeout: int = 15) -> None:
        file = self.host.directory / "compose.yaml"
        diagnostic = "The private installation Compose file changed."
        try:
            with _trusted_parent(self.host.directory) as parent:
                directory = os.open(self.host.directory.name, _DIRECTORY_FLAGS, dir_fd=parent)
                try:
                    identity = os.fstat(directory)
                    if identity.st_uid != os.geteuid() or stat.S_IMODE(identity.st_mode) != 0o700:
                        raise SetupError(diagnostic)
                    fd = os.open(file.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
                    with os.fdopen(fd, "rb") as stream:
                        info = os.fstat(fd)
                        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                                or stream.read(len(self._compose_bytes) + 1) != self._compose_bytes):
                            raise SetupError(diagnostic)
                finally:
                    os.close(directory)
        except OSError:
            raise SetupError(diagnostic) from None
        _docker(*self._compose_args(file), *arguments, error=error, timeout=timeout)

    def _matches_project(self, labels: dict) -> bool:
        return labels.get(_RUN_LABEL) == self._run and labels.get(_PROJECT_LABEL) == self.host.project

    def _check_endpoint(self, service: str, endpoint: dict) -> None:
        if endpoint.get("NetworkID") != self._network_ids[self._service_bridges()[service]]:
            raise SetupError("A service joined an unexpected Docker network. Check the installation.")

    def _service_bridges(self) -> dict[str, str]:
        return {"mail-link": self.host.mail_network, "mcp": self.host.proxy_network,
                "sign-in": self.host.proxy_network, _EVENT_SERVICE: self.host.event_network}

    def _owned_project(self) -> dict[str, str]:
        error = "The Docker project has an unexpected container."
        services = {}
        view = ('{"labels":{{json .Config.Labels}},"image":{{json .Image}},'
                '"networks":{{json .NetworkSettings.Networks}},"running":{{json .State.Running}}}')
        bridges = self._service_bridges()
        for container in self._containers():
            item = _json_object(_docker("container", "inspect", "--format", view, container, error=error), error)
            labels = item.get("labels")
            if not isinstance(labels, dict):
                raise SetupError(error)
            service = labels.get("com.docker.compose.service")
            if (not self._matches_project(labels)
                    or item.get("image") != self._image_id or item.get("running") is not True
                    or not isinstance(service, str)
                    or service not in self._services or service in services):
                raise SetupError(error)
            if service in bridges:
                name = bridges[service]
                networks = item.get("networks")
                if (not isinstance(networks, dict) or networks.keys() != {name}
                        or not isinstance(networks[name], dict) or name not in self._network_ids):
                    raise SetupError("A service joined an unexpected Docker network. Check the installation.")
                self._check_endpoint(service, networks[name])
            services[service] = container
        return services

    def prepare(self) -> None:
        self.host.validate()
        self._external_key_identity = self._observe_external_key()
        try:
            with _trusted_parent(self.host.directory) as parent:
                try:
                    os.stat(self.host.directory.name, dir_fd=parent, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    raise SetupError("The installation directory already exists.")
                self.preflight()
                self._prepare_image()
                self._compose_bytes = self._render()
                # A pull can take minutes. Recheck the reviewed networks and
                # project before writing anything into the installation.
                self._check_empty_project()
                self.check_networks()
                self._confirm_external_key()
                self._write_configuration(parent)
        except FileExistsError:
            raise SetupError("The installation directory already exists.") from None
        except OSError:
            raise SetupError("Could not reserve the private installation directory.") from None
        self._installed_compose("config", "--quiet", error="The generated Compose configuration was refused.")
        self._check_empty_project()
        self._provision()
        if self._containers():
            raise SetupError("The Docker project already has containers.")
        self.check_networks()
        self._link_requested = True
        self._installed_compose("up", "--detach", "--no-deps", "--no-recreate", "--wait", "--wait-timeout", "45", "mail-link",
                                timeout=60, error="The private Mailcow link did not become healthy.")
        if self._owned_project().keys() != {"mail-link"}:
            raise SetupError("The private Mailcow link was not established in isolation.")
        self._prepared = True

    def run_private(self, script: str, payload: bytes, *, temporary: bool) -> bytes:
        if not self._prepared or self._activation_requested:
            raise SetupError("Private enrollment requires a prepared inactive installation.")
        self._check_volume_ownership()
        if self._owned_project().keys() != {"mail-link"}:
            raise SetupError("Private enrollment requires the isolated Mailcow link.")
        tmpfs = "rw,nosuid,nodev,noexec,uid=62070,gid=62070,mode=0700"
        arguments = ["-i", "--user", "62070:62070", "--tmpfs", f"/work:{tmpfs}", "--workdir", "/work",
                     "--mount", _mount(self._volume("mail-link-sockets"), _RELAY, read_only=True)]
        source = self.host.installation_key_file
        if source is not None:
            mount = f"type=bind,source={source},target={EXTERNAL_INSTALLATION_KEY},readonly"
            arguments.extend(("--mount", mount))
        if temporary:
            arguments.extend(("--tmpfs", f"{_STATE}:{tmpfs}"))
        else:
            for role in self._state_volumes:
                arguments.extend(("--mount", _mount(self._volume(role), f"{_STATE}/{role}")))
        self._confirm_external_key()
        result = self._helper(tuple(arguments), script, payload=payload,
                              error="The private enrollment container reported a failure.")
        self._confirm_external_key()
        return result

    def activate_mailbox_owners(self) -> None:
        if not self._prepared or self._activation_requested:
            raise SetupError("Mailbox-owner activation requires a prepared inactive installation.")
        volumes = self._check_volume_ownership()
        links = self._owned_project()
        if links.keys() != {"mail-link"}:
            raise SetupError("Mailbox-owner activation requires the isolated Mailcow link.")
        self._activate_mailbox_owners()
        if self._check_volume_ownership() != volumes or self._owned_project() != links:
            raise SetupError("The Docker project changed during mailbox-owner activation.")

    def start(self) -> None:
        if not self._prepared or self._activation_requested:
            raise SetupError("Service activation requires a prepared inactive installation.")
        self._check_volume_ownership()
        if self._owned_project().keys() != {"mail-link"}:
            raise SetupError("The Docker project changed before activation.")
        self.check_networks()
        self._confirm_external_key()
        # Only the reader can create the fresh ingress sockets. Until it starts,
        # both proxies close requests and cannot pass health checks. Start the
        # networked services without dependencies and verify their actual
        # attachments before allowing either socket to become available.
        self._gateway_services = ("mcp", "sign-in")
        if self.host.event_network:
            self._gateway_services += (_EVENT_SERVICE,)
        self._installed_compose("up", "--detach", "--no-deps", "--no-recreate", *self._gateway_services,
                                timeout=60, error="Could not prepare the network connections.")
        staged = self._owned_project()
        if staged.keys() != {"mail-link", *self._gateway_services}:
            raise SetupError("The Docker project changed while preparing network connections.")
        if self.host.event_network:
            self._check_volume_ownership(require_event=True)
            self._event_bridge(staged[_EVENT_SERVICE])

        # Never let a second compose up implicitly create a missing gateway.
        self._activation_requested = True
        try:
            self._confirm_external_key()
            self._installed_compose("up", "--detach", "--no-deps", "--no-recreate", "--wait",
                                    "--wait-timeout", "90", "ponsonby", timeout=110,
                                    error="The installed reader did not become healthy.")
            self._wait_for_connections(staged)
            if self.host.event_network:
                self._check_volume_ownership(require_event=True)
                self._event_bridge(staged[_EVENT_SERVICE])
        except (SetupError, KeyboardInterrupt):
            # Preserve the reader, its private mail link and all durable state.
            self._stop_connections(set(self._gateway_services))
            raise

    def _wait_for_connections(self, staged: dict[str, str]) -> None:
        error = "The installed network services did not become healthy."
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            installed = self._owned_project()
            if installed.keys() != {"ponsonby", *staged} or not staged.items() <= installed.items():
                raise SetupError("The network services changed during startup.")
            # The socket probes can fail while no reader is listening. Allow
            # the next health checks to observe the newly started reader.
            states = _docker("container", "inspect", "--format", "{{.State.Health.Status}}",
                             *staged.values(), error=error, timeout=5).splitlines()
            if states == [b"healthy"] * len(staged):
                return
            time.sleep(1)
        raise SetupError(error)

    def _connection_candidates(self) -> list[str]:
        return _container_ids(f"{_RUN_LABEL}={self._run}")

    def _stop_connections(self, allowed: set[str]) -> None:
        # Check the attempt, project and service before stopping exact IDs.
        error = "Could not establish ownership of the temporary network services."
        selected = {}
        for container in self._connection_candidates():
            raw = _docker("container", "inspect", "--format", "{{json .Config.Labels}}", container, error=error)
            labels = _json_object(raw, error)
            service = labels.get("com.docker.compose.service")
            if (not self._matches_project(labels)
                    or not isinstance(service, str) or service not in self._services):
                raise SetupError(error)
            if service in allowed:
                if service in selected:
                    raise SetupError(error)
                selected[service] = container
        if selected:
            _docker("container", "stop", "--time", "10", *selected.values(), timeout=60,
                    error="Could not stop the temporary network services.")

    def stop_link(self) -> None:
        if self._link_requested and not self._activation_requested:
            self._stop_connections({"mail-link", *self._gateway_services})
            self._link_requested = False
            self._prepared = False


def _container_ids(label: str) -> list[str]:
    error = "Could not establish Docker container ownership."
    output = _docker("container", "ls", "--all", "--no-trunc", "--format", "{{.ID}}", "--filter", f"label={label}",
                     error=error)
    try:
        ids = output.decode("ascii").splitlines()
    except UnicodeError:
        raise SetupError(error) from None
    if not all(_ID.fullmatch(value) for value in ids):
        raise SetupError(error)
    return ids
