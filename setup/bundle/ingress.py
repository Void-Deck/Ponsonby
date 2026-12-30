# SPDX-License-Identifier: AGPL-3.0-only
"""Read advisory local address, port and proxy observations for new setup."""

import ipaddress
import json
import os
import re
import selectors
import subprocess
import time


WEB_PORTS = (80, 443)
PROXIES = {"traefik", "caddy", "nginx"}
MAILCOW_NGINX = re.compile(r"(?:^|[_-])nginx-mailcow(?:[-_]\d+)?$")
SS_PROCESS = re.compile(rb'"([a-z]+)",pid=[0-9]+,fd=[0-9]+')
PORT_RANGE = re.compile(r"([0-9]{1,5})(?:-([0-9]{1,5}))?")


def host_observation(*command):
    # The tools are optional. Bound both the time and the private output even
    # on busy hosts, and never send their diagnostics to the operator's terminal.
    limit = 1024 * 1024
    deadline = time.monotonic() + 3
    output = bytearray()
    try:
        with subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={"PATH": os.environ.get("PATH", os.defpath), "LC_ALL": "C"},
        ) as child:
            try:
                with selectors.DefaultSelector() as ready:
                    ready.register(child.stdout, selectors.EVENT_READ)
                    while ready.select(max(0, deadline - time.monotonic())):
                        chunk = os.read(child.stdout.fileno(), min(65536, limit - len(output) + 1))
                        if not chunk:
                            if child.wait(timeout=max(0, deadline - time.monotonic())) == 0:
                                return bytes(output)
                            break
                        output.extend(chunk)
                        if len(output) > limit or time.monotonic() >= deadline:
                            break
            finally:
                if child.poll() is None:
                    child.kill()
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def host_addresses(output):
    if output is None:
        return [], "unavailable"
    try:
        interfaces = json.loads(output)
        if not isinstance(interfaces, list):
            raise ValueError
        addresses = set()
        for interface in interfaces:
            if not isinstance(interface["addr_info"], list):
                raise ValueError
            for entry in interface["addr_info"]:
                if not isinstance(entry["local"], str):
                    raise ValueError
                address = ipaddress.ip_address(entry["local"].split("%", 1)[0])
                if entry.get("tentative") or entry.get("dadfailed"):
                    continue
                if not (address.is_loopback or address.is_unspecified or address.is_multicast):
                    addresses.add(str(address))
        return sorted(addresses), "observed"
    except (KeyError, TypeError, ValueError, RecursionError):
        return [], "unavailable"


def binding_address(value):
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    address = value.split("%", 1)[0]
    return address if address == "*" else str(ipaddress.ip_address(address))


def listener_owner(processes):
    # Only name the proxy if every visible owner agrees. A partial match
    # could hide a second process with punctuation in its name.
    if not processes.startswith(b"users:((") or not processes.endswith(b"))"):
        return "unknown"
    owners = set()
    for process in processes[8:-2].split(b"),("):
        match = SS_PROCESS.fullmatch(process)
        if not match:
            return "unknown"
        owners.add(match[1].decode("ascii"))
    return next(iter(owners)) if len(owners) == 1 and owners <= PROXIES else "unknown"


def socket_endpoint(value, *, peer=False):
    address, separator, port = value.rpartition(b":")
    if not separator:
        raise ValueError
    normalized = binding_address(address.decode("ascii"))
    if peer and port == b"*":
        return normalized, None
    if not 1 <= len(port) <= 5 or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError
    return normalized, int(port)


def host_listeners(output):
    if output is None:
        return set(), "unavailable"
    listeners = set()
    status = "observed"
    for row in output.splitlines():
        if not row.strip():
            continue
        columns = row.split(maxsplit=5)
        if (len(columns) < 5 or columns[0] != b"LISTEN"
                or not all(queue.isdigit() for queue in columns[1:3])):
            status = "unavailable"
            continue
        try:
            bound_address, port = socket_endpoint(columns[3])
            socket_endpoint(columns[4], peer=True)
        except ValueError:
            status = "unavailable"
            continue
        if port in WEB_PORTS:
            owner = listener_owner(columns[5].strip()) if len(columns) == 6 else "unknown"
            listeners.add((port, bound_address, owner))
    return listeners, status


def docker_proxy(image, name):
    repository = image.split("@", 1)[0].split("/")
    repository[-1] = repository[-1].split(":", 1)[0]
    if repository[-2:] == ["mailcow", "nginx"] or MAILCOW_NGINX.search(name):
        return "mailcow"
    return repository[-1] if repository[-1] in PROXIES else "unknown"


def published_listeners(ports, owner):
    for item in ports.split(","):
        host, separator, target = item.strip().partition("->")
        if not separator or not target.endswith("/tcp"):
            continue
        address, separator, span = host.rpartition(":")
        match = PORT_RANGE.fullmatch(span)
        if not separator or not match:
            continue
        try:
            bound_address = binding_address(address)
        except ValueError:
            continue
        first, last = int(match[1]), int(match[2] or match[1])
        if not 1 <= first <= last <= 65535:
            continue
        for port in WEB_PORTS:
            if first <= port <= last:
                yield port, bound_address, owner


def ingress_guidance(proxies, listeners, addresses, address_status, listener_status):
    if "traefik" in proxies:
        return ("traefik", "Review the observed bindings and confirm Traefik serves both public names.")
    if {"caddy", "nginx"}.intersection(proxies):
        return ("existing-proxy", "Consider reusing the detected proxy. This installer supports Traefik only. "
                "Pause setup if you intend to use a different proxy.")
    if listeners or "mailcow" in proxies:
        return ("investigate", "Keep existing services running. Check whether you can use another address or an existing proxy. "
                "Continue only if you have configured Traefik.")
    if address_status == listener_status == "observed" and any(
        not ipaddress.ip_address(address).is_link_local for address in addresses
    ):
        return ("standalone-https", "Consider standalone HTTPS when it becomes available. "
                "Confirm the intended address and ports are free before any change. "
                "This installer supports Traefik only.")
    return ("investigate", "Confirm the host addresses and TCP ports 80 and 443. Continue only if you have configured Traefik.")


def inspect_ingress(containers):
    addresses, address_status = host_addresses(host_observation("ip", "-j", "address", "show", "up"))
    sockets, listener_status = host_listeners(host_observation("ss", "-H", "-ltnp"))
    published, proxies = set(), set()
    for container in containers:
        owner = docker_proxy(container["Image"], container["Names"])
        if owner != "unknown":
            proxies.add(owner)
        ports = container.get("Ports")
        if isinstance(ports, str):
            published.update(published_listeners(ports, owner))

    listeners = published.copy()
    published_endpoints = {(port, address) for port, address, _ in published}
    for port, address, owner in sockets:
        if (port, address) in published_endpoints:
            continue
        # An nginx process alone cannot distinguish native ingress from
        # Mailcow using host networking. Only a separate Docker hint can.
        if owner == "nginx" and "mailcow" in proxies:
            owner = "unknown"
        if owner != "unknown":
            proxies.add(owner)
        listeners.add((port, address, owner))

    recommendation, guidance = ingress_guidance(proxies, listeners, addresses, address_status, listener_status)
    return dict(addresses=addresses, addressStatus=address_status, listenerStatus=listener_status,
                listeners=[dict(address=address, port=port, owner=owner)
                           for port, address, owner in sorted(listeners)],
                proxies=sorted(proxies), recommendation=recommendation,
                supportedModes=["traefik"], guidance=guidance)
