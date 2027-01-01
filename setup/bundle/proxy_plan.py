# SPDX-License-Identifier: AGPL-3.0-only
"""Review private Docker upstreams for an existing Caddy or Nginx edge."""

from ipaddress import ip_address

from first_install.stack import _DOCKER_NAME, _ID, _docker, _json_object, SetupError
from ingress import docker_proxy
from plan import new_host, preflight_new_host, read_settings, settings


_PROTECTED_RESOURCE = "/.well-known/oauth-protected-resource"
_ROUTES = {
    "mcp": (
        ("mcp", ("/mcp",), ()),
        ("discovery", (_PROTECTED_RESOURCE, f"{_PROTECTED_RESOURCE}/mcp"), ("GET",)),
    ),
    "sign-in": (
        ("discovery", ("/.well-known/oauth-authorization-server", "/callback"), ("GET",)),
        ("authorize", ("/authorize",), ("GET", "POST")),
        ("token", ("/token", "/revoke"), ("POST",)),
    ),
}
_UPSTREAM_PORT = 8080
_REQUIRED_EDGE = "Choose a running Caddy or Nginx container with a non-loopback TCP 443 publication to its own port 443."
_REQUIRED_BRIDGE = "Use a dedicated internal Docker bridge with only the selected proxy attached."
_REQUIRED_FRONTEND = "Keep the proxy attached to a separate non-internal Docker bridge for its HTTPS publication."
_BRIDGE_PEER_TRAFFIC = "com.docker.network.bridge.enable_icc"
_CONTAINER_VIEW = (
    '{"id":{{json .Id}},"name":{{json .Name}},"running":{{json .State.Running}},'
    '"status":{{json .State.Status}},"image":{{json .Config.Image}},"networks":{{json .NetworkSettings.Networks}},'
    '"https":{{json (index .NetworkSettings.Ports "443/tcp")}}}'
)


def _alias(role):
    return f"ponsonby-private-{role}"


def _https_bindings(published):
    if not isinstance(published, list) or not published:
        raise SetupError(_REQUIRED_EDGE)
    addresses = set()
    for binding in published:
        try:
            host_ip = binding["HostIp"]
            port = binding["HostPort"]
            if not isinstance(host_ip, str) or len(host_ip) > 45 or "%" in host_ip:
                raise ValueError
            address = ip_address(host_ip)
        except (KeyError, TypeError, ValueError):
            raise SetupError(_REQUIRED_EDGE) from None
        mapped = getattr(address, "ipv4_mapped", None)
        if not isinstance(port, str) or not 1 <= len(port) <= 5 or not port.isascii() or not port.isdecimal():
            raise SetupError(_REQUIRED_EDGE)
        if not 1 <= int(port) <= 65535:
            raise SetupError(_REQUIRED_EDGE)
        host_address = mapped or address
        if port == "443" and not (host_address.is_loopback or host_address.is_multicast or host_address.is_link_local):
            addresses.add(str(address))
    if not addresses:
        raise SetupError(_REQUIRED_EDGE)
    return sorted(addresses)


def _review_private_bridge(stack, container, identity, attachment):
    bridge = stack._inspect_bridge(stack.host.proxy_network, _REQUIRED_BRIDGE)
    network_id = bridge["Id"]
    containers = bridge.get("Containers")
    if (bridge.get("Internal") is not True or bridge.get("Ingress") is not False
            or not isinstance(containers, dict) or containers.keys() != {identity}
            or attachment.get("NetworkID") != network_id):
        raise SetupError(_REQUIRED_BRIDGE)

    member = containers[identity]
    if not isinstance(member, dict) or member.get("Name") != container:
        raise SetupError(_REQUIRED_BRIDGE)
    endpoint_id = member.get("EndpointID")
    if not isinstance(endpoint_id, str) or not _ID.fullmatch(endpoint_id) or attachment.get("EndpointID") != endpoint_id:
        raise SetupError(_REQUIRED_BRIDGE)

    options = bridge.get("Options")
    if not isinstance(options, dict):
        raise SetupError(_REQUIRED_BRIDGE)
    if options.get(_BRIDGE_PEER_TRAFFIC, "true") != "true":
        raise SetupError("Allow traffic between containers on the dedicated internal Docker bridge.")

    aliases = {container.lower()}
    for field in ("Aliases", "DNSNames"):
        names = attachment.get(field)
        if names is not None:
            if not isinstance(names, list) or not all(isinstance(alias, str) for alias in names):
                raise SetupError(_REQUIRED_BRIDGE)
            aliases.update(alias.lower().removesuffix(".") for alias in names)
    if any(_alias(role) in aliases for role in _ROUTES):
        raise SetupError("A private Ponsonby upstream name already belongs to the proxy. Choose a dedicated bridge without that alias.")

    # A created container may have a configured network name but no network ID yet.
    for selector in (bridge["Name"], network_id):
        attached = _docker("container", "ls", "--all", "--no-trunc", "--format", "{{.ID}}",
                           "--filter", f"network={selector}", error=_REQUIRED_BRIDGE)
        if attached.splitlines() != [identity.encode("ascii")]:
            raise SetupError(_REQUIRED_BRIDGE)


def _require_frontend(networks, private_name):
    private_id = networks[private_name]["NetworkID"]
    attached = {}
    for name, endpoint in networks.items():
        if name == private_name:
            continue
        if not _DOCKER_NAME.fullmatch(name) or not isinstance(endpoint, dict):
            raise SetupError(_REQUIRED_FRONTEND)
        network_id = endpoint.get("NetworkID")
        if not isinstance(network_id, str) or not _ID.fullmatch(network_id) or network_id == private_id:
            raise SetupError(_REQUIRED_FRONTEND)
        attached[name] = network_id
    if not attached:
        raise SetupError(_REQUIRED_FRONTEND)

    output = _docker("network", "inspect", "--format", "{{json .}}", *attached, error=_REQUIRED_FRONTEND)
    has_frontend = False
    for line in output.splitlines():
        network = _json_object(line, _REQUIRED_FRONTEND)
        name = network.get("Name")
        if not isinstance(name, str) or name not in attached:
            raise SetupError(_REQUIRED_FRONTEND)
        if network.get("Id") != attached.pop(name):
            raise SetupError(_REQUIRED_FRONTEND)
        is_local_bridge = network.get("Driver") == "bridge" and network.get("Scope") == "local"
        allows_external_connections = network.get("Internal") is False and network.get("Ingress") is False
        if is_local_bridge and allows_external_connections and network.get("ConfigOnly", False) is False:
            has_frontend = True
    if attached or not has_frontend:
        raise SetupError(_REQUIRED_FRONTEND)


def _review_proxy(stack, kind, container):
    edge = _json_object(
        _docker("container", "inspect", "--format", _CONTAINER_VIEW, container, error=_REQUIRED_EDGE),
        _REQUIRED_EDGE,
    )
    identity = edge.get("id")
    image = edge.get("image")
    if not isinstance(identity, str) or not _ID.fullmatch(identity) or not isinstance(image, str):
        raise SetupError(_REQUIRED_EDGE)
    is_running = edge.get("running") is True and edge.get("status") == "running"
    if not is_running or edge.get("name") != f"/{container}" or docker_proxy(image, container) != kind:
        raise SetupError(_REQUIRED_EDGE)
    addresses = _https_bindings(edge.get("https"))

    name = stack.host.proxy_network
    networks = edge.get("networks")
    if not isinstance(networks, dict) or not isinstance(networks.get(name), dict):
        raise SetupError(_REQUIRED_BRIDGE)
    if {stack.host.mail_network, stack.host.event_network}.intersection(networks):
        raise SetupError("Keep the selected proxy separate from the Mailcow and notification bridges.")
    _review_private_bridge(stack, container, identity, networks[name])
    _require_frontend(networks, name)
    return addresses

def _routing_model(network):
    return {
        "networks": {"edge": {"name": network, "external": True}},
        "services": {
            role: {"networks": {"edge": {"aliases": [_alias(role)]}}, "labels": {"traefik.enable": "false"}}
            for role in _ROUTES
        },
    }


def _path_pattern(paths):
    alternatives = "|".join(path.replace(".", "[.]") for path in paths)
    return f"^(?:{alternatives})(?:[?]|$)"


def _caddy_site(role, domain):
    lines = [f"https://{domain} {{", "    log_skip"]
    for name, paths, methods in _ROUTES[role]:
        lines.extend((
            f"    @{name} {{",
            f"        vars_regexp {{orig_uri}} {_path_pattern(paths)}",
        ))
        if methods:
            lines.append(f"        method {' '.join(methods)}")
        lines.extend((
            "    }",
            f"    handle @{name} {{",
            f"        reverse_proxy {_alias(role)}:{_UPSTREAM_PORT} {{",
            "            header_up -Forwarded",
            "        }",
            "    }",
        ))
    lines.extend(("    respond 404", "}"))
    return "\n".join(lines)


def _nginx_site(role, domain):
    authority = domain.replace(".", "[.]")
    lines = [
        "server {",
        "    listen 443 ssl;",
        f"    server_name {domain};",
        f"    ssl_certificate /etc/nginx/tls/{domain}/fullchain.pem;",
        f"    ssl_certificate_key /etc/nginx/tls/{domain}/privkey.pem;",
        "    access_log off;",
        "    error_log /dev/null;",
        "",
        f'    if ($http_host !~* "^{authority}(:443)?$") {{ return 404; }}',
        "    resolver 127.0.0.11 valid=10s;",
        "    resolver_timeout 3s;",
        f"    set $ponsonby_upstream {_alias(role)}:{_UPSTREAM_PORT};",
        "    proxy_http_version 1.1;",
        "    proxy_set_header Host $http_host;",
        '    proxy_set_header Connection "";',
        '    proxy_set_header Forwarded "";',
        '    proxy_set_header X-Forwarded-For "";',
        "    proxy_set_header X-Forwarded-Host $http_host;",
        "    proxy_set_header X-Forwarded-Proto https;",
        "    proxy_request_buffering off;",
        "    proxy_buffering off;",
        "    proxy_cache off;",
        "    proxy_next_upstream off;",
        "    proxy_redirect off;",
    ]
    for _, paths, methods in _ROUTES[role]:
        for path in paths:
            lines.extend((
                "",
                f"    location = {path} {{",
                f'        if ($request_uri !~ "{_path_pattern((path,))}") {{ return 404; }}',
            ))
            if methods:
                lines.append(f'        if ($request_method !~ "^({"|".join(methods)})$") {{ return 404; }}')
            lines.extend(("        proxy_pass http://$ponsonby_upstream;", "    }"))
    lines.extend(("", "    location / { return 404; }", "}"))
    return "\n".join(lines)


def plan_proxy(args, image, check_public_names):
    if args.keys() != {"--config", "--proxy", "--proxy-container"}:
        raise SetupError("Use proxy plan --config FILE --proxy caddy|nginx --proxy-container NAME.")
    kind, container = args["--proxy"], args["--proxy-container"]
    if kind not in ("caddy", "nginx") or not _DOCKER_NAME.fullmatch(container):
        raise SetupError("Choose caddy or nginx and enter its exact Docker container name.")
    config = settings(read_settings(args["--config"]))
    if config["chatPasskeys"]:
        raise SetupError("ChatGPT passkey testing requires the supported Traefik route.")
    host = new_host(config, image)
    stack, _ = preflight_new_host(host, system_only=True)
    bindings = _review_proxy(stack, kind, container)
    check_public_names(host)

    requirements = [
        "Confirm both public names reach this proxy on TCP 443 and have trusted certificates.",
        "Keep the proxy on its separate publishing bridge and attach these upstreams only to the internal bridge.",
        "Keep enrollment and owner administration private.",
        "Disable request and response logging, tracing and capture in the proxy and every upstream layer.",
        "Verify the public MCP challenge, both discovery documents and Mailcow sign-in before connecting.",
    ]
    if kind == "caddy":
        render = _caddy_site
        requirements.append(
            "Use Caddy 2.8 or newer. Exclude http.log and http.handlers.reverse_proxy from every runtime logger. "
            "Keep debug disabled and review the existing automatic HTTPS redirect policy."
        )
    else:
        render = _nginx_site
        requirements.append(
            "Use your existing HTTPS listen addresses and real certificate paths. Ensure other layers and "
            "the default virtual host cannot log these requests."
        )
    proxy_config = "\n\n".join(render(role, name) for role, name in (("mcp", host.mcp), ("sign-in", host.issuer)))
    return dict(status="planned", proxy=kind, proxyContainer=container, proxyNetwork=host.proxy_network,
                httpsBindings=bindings, compose=_routing_model(host.proxy_network),
                proxyConfig=proxy_config + "\n", requirements=requirements)
