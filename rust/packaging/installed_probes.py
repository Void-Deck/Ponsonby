# SPDX-License-Identifier: AGPL-3.0-only

import ipaddress
import json
import os
import pwd
import re
import secrets
import select
import stat
import subprocess
import time
from urllib.parse import urlsplit

ROOT = "/var/lib/ponsonby"
STAGE = "/opt/ponsonby/ponsonby-stage"
LINK_DIRECTORY = "/run/ponsonby-mail-link"
LINK_VOLUME = "mail-link-sockets"
PROVIDERS_VERIFIED = b'{"status":"providers-verified"}\n'
CORE_VOLUMES = {"config", "key", "reader", "grants", "anchor", "sessions"}
TASK_VOLUMES = {"task-state", "task-anchor"}
UNSUPPORTED_IMAGE = (
    "ghcr.io/void-deck/ponsonby@sha256:"
    "1a2a05dcc41d14a9eadd808111f22fe1b5c88b50882ef61c9addc3671f3a2725"
)
CONTAINER_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
NO_NEW_PRIVILEGES = (["no-new-privileges"], ["no-new-privileges:true"], ["no-new-privileges=true"])
UNEXPECTED_HOST_OPTIONS = (
    "Privileged", "CapAdd", "GroupAdd", "Tmpfs", "Devices", "DeviceRequests", "ExtraHosts",
    "Dns", "DnsOptions", "DnsSearch", "PortBindings", "PublishAllPorts",
)
PROBE_ERRORS = (
    OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, IndexError,
    AttributeError, RecursionError,
)


def docker_env() -> dict[str, str]:
    """Use only the designated local Docker socket and exclude inherited overrides."""
    uid = os.getuid()
    default = "unix:///var/run/docker.sock"
    host = os.environ.get("DOCKER_HOST") or default
    if host != default:
        path = host.removeprefix("unix://")
        if (not re.fullmatch(r"unix:///[-a-zA-Z0-9_./]+", host) or path != os.path.realpath(path)
                or not stat.S_ISSOCK(os.lstat(path).st_mode)):
            raise ValueError("Use a local Docker socket.")
    return {
        "HOME": os.environ.get("HOME") or pwd.getpwuid(uid).pw_dir,
        "PATH": os.environ.get("PATH") or os.defpath,
        "DOCKER_HOST": host,
    }


def docker_output(*arguments: str, limit: int = 131072, timeout: float = 8) -> bytes:
    """Capture bounded private Docker output from a fixed caller command."""
    deadline = time.monotonic() + timeout
    with subprocess.Popen(
        ["docker", *arguments],
        env=docker_env(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as process:
        output = bytearray()
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([process.stdout], [], [], remaining)[0]:
                    raise ValueError
                chunk = os.read(process.stdout.fileno(), min(4096, limit + 1 - len(output)))
                if not chunk:
                    break
                output.extend(chunk)
                if len(output) > limit:
                    raise ValueError
            remaining = deadline - time.monotonic()
            if remaining <= 0 or process.wait(timeout=remaining) != 0:
                raise ValueError
            return bytes(output)
        finally:
            if process.poll() is None:
                process.kill()


def _unique_fields(pairs):
    pairs = list(pairs)
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError
    return fields


def _json(output):
    return json.loads(output.decode("utf-8"), object_pairs_hook=_unique_fields)


def _record(output, *, newline):
    """Read the one compact record actually written by the Rust binary."""
    value = _json(output)
    if not isinstance(value, dict) or _encoded(value, newline=newline) != output:
        raise ValueError
    return value


def _encoded(value, *, newline):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode() + (
        b"\n" if newline else b""
    )


def _inspect(kind, identity):
    values = _json(docker_output(kind, "inspect", identity))
    if not isinstance(values, list) or len(values) != 1 or not isinstance(values[0], dict):
        raise ValueError
    return values[0]


def _id(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _image_id(value):
    return isinstance(value, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", value) is not None


def _local_volume(name):
    volume = _inspect("volume", name)
    if (volume["Name"], volume["Driver"], volume["Scope"]) != (name, "local", "local"):
        raise ValueError
    if volume["Options"] not in (None, {}):
        raise ValueError


def _read_only_volume(name, target):
    return f"type=volume,source={name},target={target},readonly,volume-nocopy"


def _mount(service, key, target, *, read_only):
    mounts = [mount for mount in service["volumes"] if mount["target"] == target]
    if len(mounts) != 1:
        raise ValueError
    mount = mounts[0]
    if (mount["type"], mount["source"], mount.get("read_only", False)) != ("volume", key, read_only):
        raise ValueError


def _enrollment_mounts(model, *, read_only):
    owner = model["services"]["owner"]
    roles = {mount["source"] for mount in owner["volumes"]}
    if roles not in (CORE_VOLUMES, CORE_VOLUMES | TASK_VOLUMES) or len(roles) != len(owner["volumes"]):
        raise ValueError
    for role in roles:
        _mount(owner, role, f"{ROOT}/{role}", read_only=read_only)
    return roles


def _run_probe(project, image, mounts, command, labels):
    attempt = secrets.token_hex(16)
    label = f"io.void-deck.ponsonby.probe={attempt}"
    # Avoid Compose inheritance and its environment, other mounts and default networks.
    privileges = [
        "--rm", "--pull", "never", "--platform", "linux/amd64", "--init", "--network", "none",
        "--read-only", "--user", "62070:62070", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true", "--log-driver", "none", "--no-healthcheck",
        "--name", f"{project}-probe-{attempt}", "--label", label, "--entrypoint", STAGE,
    ]
    for extra_label in labels:
        privileges.extend(("--label", extra_label))
    mount_args = [argument for mount in mounts for argument in ("--mount", mount)]
    try:
        return docker_output("run", *privileges, *mount_args, image, *command, timeout=30, limit=4096)
    except (OSError, subprocess.SubprocessError, ValueError):
        # A stopped Docker CLI can leave its --rm container alive. Select only this attempt.
        matches = docker_output(
            "container", "ls", "--all", "--no-trunc", "--filter", f"label={label}", "--format", "{{.ID}}",
            limit=256,
        ).decode("ascii").splitlines()
        if len(matches) == 1 and _id(matches[0]):
            docker_output("container", "rm", "--force", matches[0], limit=256)
        raise


def _provider_command(ca_file):
    # Independent invocations could authenticate different enrollments.
    return ["verify-upgrade", ROOT, "--providers", LINK_DIRECTORY, ca_file]


def _owner_diagnosis(output, *, check_route):
    owner = _record(output, newline=True)
    fields = {"listEnabled", "plainTextBody"}
    if set(owner) != (fields | {"route"} if check_route else fields):
        raise ValueError
    if any(type(owner[key]) is not bool for key in fields):
        raise ValueError
    if check_route:
        route = owner["route"]
        if not isinstance(route, list) or len(route) != 3:
            raise ValueError
        resource, issuer, stable_callback = route
        if not all(isinstance(url, str) and url for url in (resource, issuer)) or stable_callback is not True:
            raise ValueError
    return owner


def _verify_proxy_identity(container_id, route):
    resource, issuer, _ = route
    output = docker_output("exec", container_id, "/opt/ponsonby/probe-http", "identity", "--proxy", limit=4096)
    if output != _encoded({"resource": resource, "authorization_servers": [issuer]}, newline=False):
        raise ValueError


DIRECT_IMAGE = "ghcr.io/void-deck/ponsonby@"
DIRECT_CA_FILE = "/etc/ssl/certs/ca-certificates.crt"
DIRECT_NETWORKS = {"ponsonby": None, "mail-link": "mailcow", "mcp": "mcp-clients", "sign-in": "traefik"}
DIRECT_SOCKETS = {"mcp-socket", "sign-in-socket", LINK_VOLUME}


def _direct_image(reference):
    if not reference.startswith(DIRECT_IMAGE) or not _image_id(reference.removeprefix(DIRECT_IMAGE)):
        raise ValueError
    image = _inspect("image", reference)
    digests = image["RepoDigests"]
    if not isinstance(digests, list) or reference not in digests:
        raise ValueError
    if not _image_id(image["Id"]) or (image["Os"], image["Architecture"]) != ("linux", "amd64"):
        raise ValueError
    if image["Config"].get("Volumes") not in (None, {}):
        raise ValueError
    return image


def direct_image_id(reference: str) -> str:
    """Resolve the pulled Linux/amd64 Rust application from its exact repository digest."""
    try:
        if reference == UNSUPPORTED_IMAGE:
            raise ValueError
        image = _direct_image(reference)
        if image["Config"]["Entrypoint"] != [STAGE]:
            raise ValueError
        return image["Id"]
    except PROBE_ERRORS:
        raise ValueError("The pinned Rust application image could not be verified.") from None


def _direct_layout(model):
    project, services = model["name"], model["services"]
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", project):
        raise ValueError
    if set(services) != {*DIRECT_NETWORKS, "owner"}:
        raise ValueError
    reference = services["owner"]["image"]
    if any(service["image"] != reference for service in services.values()):
        raise ValueError
    roles = _enrollment_mounts(model, read_only=True)
    expected = roles | DIRECT_SOCKETS
    volumes = {key: definition["name"] for key, definition in model["volumes"].items()}
    if volumes != {key: f"{project}_{key}" for key in expected}:
        raise ValueError
    if any(volume.get("external") is not True for volume in model["volumes"].values()):
        raise ValueError
    return project, reference, roles, volumes


def _direct_address(model):
    settings = model["services"]["mcp"]["networks"]["mcp-clients"] or {}
    address = settings.get("ipv4_address")
    if address is None:
        return None
    if not isinstance(address, str):
        raise ValueError
    return ipaddress.IPv4Address(address)


def _direct_bridge(model, container, role):
    service = model["services"][role]
    settings = container["NetworkSettings"]["Networks"]
    mode = container["HostConfig"]["NetworkMode"]
    key = DIRECT_NETWORKS[role]
    if key is None:
        if mode != "none" or set(settings) - {"none"}:
            raise ValueError
        isolated = settings.get("none") or {}
        if isolated.get("IPAddress") or isolated.get("GlobalIPv6Address"):
            raise ValueError
        return None

    definition = model["networks"][key]
    name = definition["name"]
    if definition.get("external") is not True or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name):
        raise ValueError
    if set(service["networks"]) != {key} or set(settings) != {name}:
        raise ValueError
    bridge = _inspect("network", name)
    endpoint = settings[name]
    if (bridge["Name"], bridge["Driver"], bridge["Scope"]) != (name, "bridge", "local"):
        raise ValueError
    if not _id(bridge["Id"]) or endpoint["NetworkID"] != bridge["Id"] or mode not in (name, bridge["Id"]):
        raise ValueError
    if role == "mcp" and (address := _direct_address(model)) is not None:
        if ipaddress.IPv4Address(endpoint["IPAddress"]) != address:
            raise ValueError
    aliases = (service["networks"][key] or {}).get("aliases", [])
    if aliases and not set(aliases).issubset(endpoint["Aliases"] or []):
        raise ValueError
    return bridge["Id"], endpoint.get("EndpointID"), endpoint.get("IPAddress")


def _direct_container(model, role, container, reference, image_id, volumes):
    config, host, state = (container[key] for key in ("Config", "HostConfig", "State"))
    service = model["services"][role]
    health = service["healthcheck"]["test"]
    if (config["Image"], container["Image"], config["User"]) != (reference, image_id, service["user"]):
        raise ValueError
    running = state["Running"] is True and state["Status"] == "running"
    uninterrupted = state["Paused"] is False and state["Restarting"] is False and not state.get("Dead")
    if not running or not uninterrupted:
        raise ValueError
    if state["Health"]["Status"] != "healthy" or config["Healthcheck"]["Test"] != health:
        raise ValueError
    if host["ReadonlyRootfs"] is not True or host["CapDrop"] != ["ALL"] or host["Init"] is not True:
        raise ValueError
    if host["SecurityOpt"] not in NO_NEW_PRIVILEGES or any(host.get(key) for key in UNEXPECTED_HOST_OPTIONS):
        raise ValueError
    if any(host.get(key) for key in ("PidMode", "UTSMode", "UsernsMode", "VolumesFrom", "Links")):
        raise ValueError
    if host.get("IpcMode") not in (None, "", "none", "private", "shareable"):
        raise ValueError

    entrypoint = service.get("entrypoint") or [STAGE]
    command = service.get("command") or []
    if config["Entrypoint"] != entrypoint or (config.get("Cmd") or []) != command:
        raise ValueError
    if container["Path"] != entrypoint[0] or (container["Args"] or []) != [*entrypoint[1:], *command]:
        raise ValueError
    environment = _unique_fields(item.split("=", 1) for item in config["Env"])
    if environment != {"PATH": CONTAINER_PATH, **(service.get("environment") or {})}:
        raise ValueError
    traefik = {key: value for key, value in config["Labels"].items() if key.lower().startswith("traefik.")}
    expected_labels = {key: value for key, value in service["labels"].items() if key.lower().startswith("traefik.")}
    if traefik != expected_labels:
        raise ValueError

    mounted = container["Mounts"]
    if any(mount.get("Driver") != "local" or type(mount["RW"]) is not bool for mount in mounted):
        raise ValueError
    mounts = [(mount["Type"], mount.get("Name"), mount["Destination"], mount["RW"]) for mount in mounted]
    expected = [("volume", volumes[mount["source"]], mount["target"], not mount.get("read_only", False))
                for mount in service["volumes"] if mount["type"] == "volume"]
    if len(expected) != len(service["volumes"]) or sorted(mounts) != sorted(expected):
        raise ValueError
    bridge = _direct_bridge(model, container, role)
    started, restarts = state["StartedAt"], container["RestartCount"]
    if not isinstance(started, str) or not started or type(restarts) is not int or restarts < 0:
        raise ValueError
    return container["Id"], started, restarts, bridge


def _direct_running(model, roles, reference, image_id, volumes):
    project = model["name"]
    ids = docker_output(
        "container", "ls", "--no-trunc", "--format", "{{.ID}}",
        "--filter", f"label=com.docker.compose.project={project}", limit=4096,
    ).decode("ascii").splitlines()
    if len(ids) != len(roles) or len(set(ids)) != len(roles) or not all(_id(item) for item in ids):
        raise ValueError
    running = {}
    for container_id in ids:
        container = _inspect("container", container_id)
        labels = container["Config"]["Labels"]
        role = labels["com.docker.compose.service"]
        if role not in roles or role in running or container["Id"] != container_id:
            raise ValueError
        if labels["com.docker.compose.project"] != project or labels["com.docker.compose.oneoff"].lower() != "false":
            raise ValueError
        running[role] = _direct_container(model, role, container, reference, image_id, volumes)
    return running


def _direct_owner_mounts(roles, volumes):
    return [_read_only_volume(volumes[key], f"{ROOT}/{key}") for key in sorted(roles)]


def _verify_direct_enrollment(project, image_id, mounts):
    offline = _run_probe(project, image_id, mounts, ["verify-upgrade", ROOT], [])
    if offline != b'{"status":"verified","consent":"unchanged"}\n':
        raise ValueError


def verify_direct_enrollment(model: dict) -> None:
    """Check a Rust rollback target against the current stores without its provider."""
    try:
        project, reference, roles, volumes = _direct_layout(model)
        image_id = direct_image_id(reference)
        for name in volumes.values():
            _local_volume(name)
        _verify_direct_enrollment(project, image_id, _direct_owner_mounts(roles, volumes))
    except PROBE_ERRORS:
        raise ValueError("The rollback image could not verify the current enrollment.") from None


def verify_direct_candidate(model: dict, live: dict, *, running_ids=None) -> tuple:
    """Verify offline enrollment and authenticate over the unchanged live Mailcow relay."""
    try:
        project, reference, roles, volumes = _direct_layout(model)
        live_project, live_ref, _, live_volumes = _direct_layout(live)
        if project != live_project or volumes != live_volumes:
            raise ValueError
        if model["services"]["mail-link"]["environment"] != live["services"]["mail-link"]["environment"]:
            raise ValueError
        if model["networks"]["mailcow"]["name"] != live["networks"]["mailcow"]["name"]:
            raise ValueError
        if _direct_address(model) != _direct_address(live):
            raise ValueError
        if model["networks"]["mcp-clients"]["name"] != live["networks"]["mcp-clients"]["name"]:
            raise ValueError

        image_id = direct_image_id(reference)
        for name in volumes.values():
            _local_volume(name)
        if live_ref == reference:
            live_roles, live_id = {"mail-link"}, image_id
        else:
            live_roles = DIRECT_NETWORKS.keys()
            live_id = direct_image_id(live_ref)
        # An interrupted drain may leave just part of the original project.
        # Bind each surviving service to the exact locked inventory.
        if running_ids is not None:
            if "mail-link" not in running_ids or not running_ids.keys() <= DIRECT_NETWORKS.keys():
                raise ValueError
            live_roles = running_ids.keys()
        running = _direct_running(live, live_roles, live_ref, live_id, volumes)
        if running_ids is not None and running_ids != {role: item[0] for role, item in running.items()}:
            raise ValueError

        mounts = _direct_owner_mounts(roles, volumes)
        _verify_direct_enrollment(project, image_id, mounts)
        if _direct_running(live, live_roles, live_ref, live_id, volumes) != running:
            raise ValueError
        _mount(model["services"]["ponsonby"], LINK_VOLUME, LINK_DIRECTORY, read_only=True)
        mounts.append(_read_only_volume(volumes[LINK_VOLUME], LINK_DIRECTORY))
        command = _provider_command(DIRECT_CA_FILE)
        if _run_probe(project, image_id, mounts, command, []) != PROVIDERS_VERIFIED:
            raise ValueError
        if _direct_running(live, live_roles, live_ref, live_id, volumes) != running:
            raise ValueError
        return running["mail-link"]
    except PROBE_ERRORS:
        raise ValueError("The saved enrollment or authenticated Mailcow connection could not be verified.") from None


def verify_direct_relay(model: dict, proof: tuple, roles) -> None:
    """Pin the relay process and network endpoint as services start in stages."""
    try:
        _, reference, _, volumes = _direct_layout(model)
        image = direct_image_id(reference)
        if _direct_running(model, roles, reference, image, volumes)["mail-link"] != proof:
            raise ValueError
    except PROBE_ERRORS:
        raise ValueError("The tested Mailcow relay could not be confirmed.") from None


def revoke_direct_sessions(model: dict) -> None:
    """Revoke offline with only the existing session store writable."""
    try:
        project, reference, _, volumes = _direct_layout(model)
        image_id = direct_image_id(reference)
        for key in CORE_VOLUMES:
            _local_volume(volumes[key])
        mounts = _direct_owner_mounts(CORE_VOLUMES - {"sessions"}, volumes)
        mounts.append(f"type=volume,source={volumes['sessions']},target={ROOT}/sessions,volume-nocopy")
        if _run_probe(project, image_id, mounts, ["revoke-installed", ROOT], []) != b'{"revoked":true}\n':
            raise ValueError
    except PROBE_ERRORS:
        raise ValueError("Session revocation could not be confirmed.") from None


def _direct_diagnosis(project, image_id, roles, volumes, check_route):
    command = ["owner-installed", ROOT, "doctor-local"]
    if check_route:
        command.append("--route-identity")
    output = _run_probe(project, image_id, _direct_owner_mounts(roles, volumes), command, [])
    owner = _owner_diagnosis(output, check_route=check_route)
    if check_route:
        resource, issuer, _ = owner["route"]
        if _direct_origin(resource, "/mcp") == _direct_origin(issuer, ""):
            raise ValueError
    return owner


def _direct_origin(value, path):
    address = urlsplit(value)
    if (not re.fullmatch(r"https://[!-~]{1,1016}", value) or not address.hostname
            or address.username is not None or address.password is not None
            or address.path != path or any(ch in value for ch in ("?", "#", "\\"))
            or address.port == 0):
        raise ValueError
    return address.hostname, address.port or 443


def direct_candidate_route(model: dict) -> list:
    """Read the candidate's saved identity without starting any network service."""
    try:
        project, reference, roles, volumes = _direct_layout(model)
        image_id = direct_image_id(reference)
        for name in volumes.values():
            _local_volume(name)
        return _direct_diagnosis(project, image_id, roles, volumes, True)["route"]
    except PROBE_ERRORS:
        raise ValueError("The candidate route identity could not be verified.") from None


def direct_doctor(model: dict, check_route: bool) -> dict:
    """Return the offline diagnosis and bind optional route identity to the live proxy."""
    try:
        project, reference, roles, volumes = _direct_layout(model)
        image_id = direct_image_id(reference)
        for name in volumes.values():
            _local_volume(name)
        running = _direct_running(model, DIRECT_NETWORKS.keys(), reference, image_id, volumes)
        owner = _direct_diagnosis(project, image_id, roles, volumes, check_route)
        if check_route:
            _verify_proxy_identity(running["mcp"][0], owner["route"])
        if _direct_running(model, DIRECT_NETWORKS.keys(), reference, image_id, volumes) != running:
            raise ValueError
        return owner
    except PROBE_ERRORS:
        raise ValueError("The active direct installation or requested route could not be verified.") from None
