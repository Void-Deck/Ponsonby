"""Check ownership, isolation and network membership for a direct deployment."""
from http.client import HTTPException, HTTPSConnection
import ipaddress
import json
import os
import re
import signal
import ssl
import stat
import subprocess
from urllib.parse import urlsplit
from urllib.request import parse_http_list

MCP_METADATA_PATH = "/.well-known/oauth-protected-resource"
MCP_METADATA_LIMIT = 8192
AUTH_TOKEN = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
AUTH_TOKEN68 = re.compile(r"[A-Za-z0-9._~+/-]+=*")
# RFC 9110 quoted-string, including quoted pairs and HTTP field bytes above ASCII.
AUTH_QUOTED_STRING = r'"(?:[\t\x20-\x21\x23-\x5b\x5d-\x7e\x80-\xff]|\\[\t\x20-\x7e\x80-\xff])*"'
AUTH_LIST_MEMBER = re.compile(rf'([^",]*(?:{AUTH_QUOTED_STRING}[^",]*)*)(?:,|\Z)')
AUTH_CHALLENGE = re.compile(rf"({AUTH_TOKEN})(?:[ \t]+([^ \t].*))?")
AUTH_PARAMETER = re.compile(
    rf"({AUTH_TOKEN})[ \t]*=[ \t]*({AUTH_QUOTED_STRING}|{AUTH_TOKEN})"
)


class ProjectInstallError(OSError):
    pass


def unique_metadata_fields(fields):
    document = dict(fields)
    if len(document) != len(fields):
        raise ValueError
    return document


def has_bearer_metadata_challenge(headers, metadata_url):
    bearer_parameters = None
    parameters = None
    for header in headers:
        offset = 0
        while offset < len(header):
            member = AUTH_LIST_MEMBER.match(header, offset)
            if member is None:
                return False
            offset = member.end()
            value = member[1].strip(" \t")
            if not value:
                continue

            # A comma can introduce another parameter or a new challenge.
            parameter = AUTH_PARAMETER.fullmatch(value)
            if parameter is None:
                challenge = AUTH_CHALLENGE.fullmatch(value)
                if challenge is None:
                    return False
                scheme, credentials = challenge.groups()
                if credentials is not None:
                    parameter = AUTH_PARAMETER.fullmatch(credentials)
                    if parameter is None and not AUTH_TOKEN68.fullmatch(credentials):
                        return False
                parameters = {} if parameter is not None else None
                if scheme.lower() == "bearer":
                    if bearer_parameters is not None or parameters is None:
                        return False
                    bearer_parameters = parameters

            if parameter is not None:
                name, value = parameter.groups()
                name = name.lower()
                if parameters is None or name in parameters:
                    return False
                parameters[name] = value

    if bearer_parameters is None:
        return False
    metadata = bearer_parameters.get("resource_metadata")
    if metadata is None:
        return False
    if metadata.startswith('"'):
        # Membership and quoting are already validated. Decode only this value.
        metadata = parse_http_list(metadata)[0][1:-1]
    return metadata == metadata_url


def trusted_output_path(output):
    if output.name in ("", ".."):
        raise ProjectInstallError("Choose a new or empty output directory with an existing parent.")
    parent = output.parent.resolve(strict=True)
    for ancestor in reversed((parent, *parent.parents)):
        info = ancestor.lstat()
        trusted_owner = info.st_uid in (0, os.geteuid())
        writable = bool(info.st_mode & 0o022)
        sticky = bool(info.st_mode & stat.S_ISVTX)
        if not stat.S_ISDIR(info.st_mode) or not trusted_owner or (writable and not sticky):
            raise ProjectInstallError("Choose an output path protected from writes by other users.")
    return parent / output.name


def verify_mcp_bridge_proxy(docker, network, proxy):
    diagnostic = (
        "The selected --mcp-bridge-proxy must name a running container attached to the configured MCP Docker bridge."
    )
    if not isinstance(network, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", network):
        raise ProjectInstallError(diagnostic)
    try:
        network_view = "{{json .Name}}{{println}}{{json .Id}}{{println}}{{json .Driver}}"
        name, network_id, driver = map(json.loads, docker("network", "inspect", "--format", network_view,
                                                         network).splitlines())
        if name != network or not isinstance(network_id, str) or not network_id or driver != "bridge":
            raise ValueError
        proxy_view = (
            "{{json .Name}}{{println}}{{json .State.Status}}{{println}}"
            "{{range .NetworkSettings.Networks}}{{json .NetworkID}}{{println}}{{end}}"
        )
        name, status, *attachments = map(json.loads, docker("container", "inspect", "--format", proxy_view,
                                                           proxy).splitlines())
        if name != f"/{proxy}" or status != "running" or network_id not in attachments:
            raise ValueError
    except (ProjectInstallError, ValueError) as error:
        raise ProjectInstallError(diagnostic) from error


PROJECT_CONTAINER_FIELDS = r'''{
    "id":{{json .Id}},
    "project":{{json (index .Config.Labels "com.docker.compose.project")}},
    "service":{{json (index .Config.Labels "com.docker.compose.service")}},
    "directory":{{json (index .Config.Labels "com.docker.compose.project.working_dir")}},
    "file":{{json (index .Config.Labels "com.docker.compose.project.config_files")}},
    "oneoff":{{json (index .Config.Labels "com.docker.compose.oneoff")}},
    "status":{{json .State.Status}},
    "health":{{if .State.Health}}{{json .State.Health.Status}}{{else}}null{{end}},
    "mail_link_socket_check":{{if and .Config.Healthcheck (eq (len .Config.Healthcheck.Test) 2)
        (eq (index .Config.Healthcheck.Test 0) "CMD-SHELL")
        (eq (index .Config.Healthcheck.Test 1) "test -S /run/ponsonby-mail-link/imaps.sock && test -S /run/ponsonby-mail-link/https.sock")
        }}true{{else}}false{{end}},
    "configured_image":{{json .Config.Image}},
    "image_id":{{json .Image}}
}'''


def project_docker_output(environment, arguments, *, timeout=8):
    result = subprocess.run(
        ["docker", *arguments], env=environment, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=timeout,
    )
    if len(result.stdout) > COMPOSE_LIMIT:
        raise ValueError
    return result.stdout.decode("utf-8")


def installed_project_containers(environment, selector, output, project, service_names, *, has_address_override, reject_other_directories=False):
    base_file = str(output / "compose.yaml")
    config_files = (base_file,)
    # Compose can leave other services on the original file list when replacing MCP.
    if has_address_override:
        config_files += (f"{base_file},{output / MCP_ADDRESS_OVERRIDE}",)
    lines = project_docker_output(environment, ["container", "ls", "--all", "--no-trunc", *selector, "--format", "{{.ID}}"]).splitlines()
    if len(lines) > 32 or not all(re.fullmatch(r"[0-9a-f]{64}", value) for value in lines):
        raise ValueError
    if not lines:
        return {}
    query = ["container", "inspect", "--format", " ".join(PROJECT_CONTAINER_FIELDS.split()), *lines]
    inspected = project_docker_output(environment, query).splitlines()
    if len(inspected) != len(lines):
        raise ValueError
    containers = {}
    for expected_id, result in zip(lines, inspected):
        value = json.loads(result)
        if not isinstance(value, dict) or value.get("id") != expected_id:
            raise ValueError
        if value.get("project") != project:
            raise ValueError
        if value.get("directory") != str(output) and not reject_other_directories:
            continue
        oneoff = value.get("oneoff")
        if not isinstance(oneoff, str):
            raise ValueError
        oneoff = oneoff.lower()
        if oneoff == "true":
            continue
        if oneoff != "false" or value.get("directory") != str(output) or value.get("file") not in config_files:
            raise ValueError
        service = value.get("service")
        if not isinstance(service, str) or service not in service_names or service in containers:
            raise ValueError
        containers[service] = value
    return containers


def check_mcp_frontend(model, environment, *, mcp_bridge_proxy=None, override_address=None, installed_directory=None, resuming=False):
    """Admit the selected backend address before Compose replaces any containers."""
    mcp = model["services"].get("mcp")
    if mcp is None:
        if mcp_bridge_proxy is not None:
            raise ProjectInstallError("--mcp-bridge-proxy requires the private HTTP connection.")
        return

    def docker(*args):
        try:
            return subprocess.check_output(
                ["docker", *args], env=environment, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                text=True, timeout=10,
            ).strip()
        except (OSError, subprocess.SubprocessError) as error:
            raise ProjectInstallError("Could not verify the MCP frontend network on the local Docker engine.") from error

    network_key = "mcp-clients"
    settings = (mcp.get("networks") or {}).get(network_key) or {}
    address = override_address or settings.get("ipv4_address")
    if mcp_bridge_proxy is not None:
        if address:
            raise ProjectInstallError("--mcp-bridge-proxy cannot be used with a reserved MCP IPv4 address.")
        network = (model.get("networks") or {}).get(network_key, {}).get("name")
        verify_mcp_bridge_proxy(docker, network, mcp_bridge_proxy)
        return
    if not address:
        modes = docker("container", "ls", "--filter", "label=com.docker.compose.service=traefik",
                       "--format", "{{.Networks}}").splitlines()
        if any("host" in networks.split(",") for networks in modes):
            raise ProjectInstallError(
                "Detected host-networked Traefik. Select the container that routes MCP with "
                "--mcp-bridge-proxy CONTAINER, or render a reviewed configuration with --mcp-ipv4 ADDRESS "
                "and a reserved private bridge address."
            )
        return

    try:
        network = model["networks"][network_key]["name"]
        ip = ipaddress.IPv4Address(address)
        projection = "{{json .Driver}}{{println}}{{json .IPAM.Config}}{{println}}{{json .Containers}}"
        driver, pools, endpoints = map(json.loads, docker("network", "inspect", "--format",
                                                         projection, network).splitlines())
        if driver != "bridge" or not isinstance(pools, list):
            raise ValueError
        for pool in pools:
            subnet = ipaddress.ip_network(pool["Subnet"])
            if ip.version == subnet.version and ip in subnet:
                break
        else:
            raise ValueError
        reserved = {subnet.network_address, subnet.broadcast_address}
        for value in [pool.get("Gateway"), *(pool.get("AuxiliaryAddresses") or {}).values()]:
            if value:
                reserved.add(ipaddress.ip_address(value))
        allocation_range = ipaddress.ip_network(pool.get("IPRange") or pool["Subnet"])
        if ip in reserved or ip in allocation_range:
            raise ValueError
        if endpoints is None:
            endpoints = {}
        occupants = {container for container, endpoint in endpoints.items()
                     if endpoint.get("IPv4Address") and ipaddress.ip_interface(endpoint["IPv4Address"]).ip == ip}
    except (KeyError, AttributeError, TypeError, ValueError) as error:
        raise ProjectInstallError(
            "Choose a reserved IPv4 address in the MCP bridge subnet, outside its explicit Docker IP range. "
            "The subnet, broadcast, gateway and auxiliary addresses are unavailable."
        ) from error
    if override_address is not None:
        selector = ["--filter", f"label=com.docker.compose.project={model['name']}",
                    "--filter", "label=com.docker.compose.service=mcp"]
        try:
            services = installed_project_containers(
                environment, selector, installed_directory, model["name"], {"mcp"}, has_address_override=True, reject_other_directories=True,
            )
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            raise ProjectInstallError("Could not establish the identity of the installed MCP adapter.") from error
        adapter = services.get("mcp")
        if resuming and not occupants and (not adapter or adapter["status"] != "running"):
            return
        if not adapter or adapter["status"] != "running" or occupants != {adapter["id"]}:
            raise ProjectInstallError("The installed MCP adapter does not own the reserved override address. Review the live route.")
        return
    if occupants:
        owned = docker("container", "ls", "--all", "--no-trunc", "--filter",
                       f"label=com.docker.compose.project={model['name']}", "--filter",
                       "label=com.docker.compose.service=mcp", "--format", "{{.ID}}").splitlines()
        if not occupants.issubset(owned):
            raise ProjectInstallError("Another Docker endpoint already uses the selected MCP upstream address.")
