# SPDX-License-Identifier: AGPL-3.0-only
"""Forward TLS only between the isolated fixture bridge and its fixed mail peers."""

from contextlib import ExitStack
from ipaddress import IPv4Address, IPv4Network
import os
import re
import selectors
import socket
import sys
from threading import BoundedSemaphore, Thread
from time import monotonic


PORTS = (443, 465, 993)
PRIVATE_RANGES = tuple(IPv4Network(value) for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
READY = b"fixture-gateway-ready\n"
STREAM_TIMEOUT = 20
BYTE_LIMIT = 64 * 1024
WORKERS = 6


def forward(client, destination, gateway, slots):
    try:
        with client, socket.create_connection(destination, timeout=3, source_address=(gateway, 0)) as peer:
            connections = {client: peer, peer: client}
            deadline = monotonic() + STREAM_TIMEOUT
            remaining = BYTE_LIMIT
            with selectors.DefaultSelector() as selector:
                for connection in connections:
                    connection.settimeout(2)
                    selector.register(connection, selectors.EVENT_READ)
                while selector.get_map() and remaining:
                    readable = selector.select(max(0, deadline - monotonic()))
                    if not readable or monotonic() >= deadline:
                        return
                    for key, _ in readable:
                        source = key.fileobj
                        target = connections[source]
                        packet = source.recv(min(remaining, 8192))
                        if packet:
                            target.sendall(packet)
                            remaining -= len(packet)
                            if remaining == 0:
                                return
                        else:
                            selector.unregister(source)
                            target.shutdown(socket.SHUT_WR)
    except OSError:
        return
    finally:
        slots.release()


def run(device, gateway_text, subnet_text, targets, duration):
    uid, gid = (int(os.environ[name]) for name in ("SUDO_UID", "SUDO_GID"))
    subnet = IPv4Network(subnet_text)
    gateway = IPv4Address(gateway_text)
    addresses = tuple(IPv4Address(target) for target in targets)
    reserved = {subnet.network_address, subnet.broadcast_address, gateway}
    if (uid <= 0 or gid <= 0 or not re.fullmatch(r"br-[a-f0-9]{12}", device)
            or gateway not in subnet or not any(subnet.subnet_of(private) for private in PRIVATE_RANGES)
            or gateway in {subnet.network_address, subnet.broadcast_address}
            or len(addresses) != len(PORTS) or not 1 <= duration <= 1100
            or any(address not in subnet or address in reserved for address in addresses)):
        raise ValueError("invalid private fixture input")

    slots = BoundedSemaphore(WORKERS)
    with ExitStack() as cleanup, selectors.DefaultSelector() as selector:
        listeners = {}
        for port, target in zip(PORTS, addresses, strict=True):
            listener = cleanup.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode("ascii") + b"\0")
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((str(gateway), port))
            listeners[listener] = (str(target), port)

        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)
        if os.getresuid() != (uid, uid, uid) or os.getresgid() != (gid, gid, gid) or os.getgroups():
            raise RuntimeError("fixture listener retained privilege")
        for listener in listeners:
            listener.listen(WORKERS)
            listener.setblocking(False)
            selector.register(listener, selectors.EVENT_READ)
        selector.register(sys.stdin.buffer, selectors.EVENT_READ)
        sys.stdout.buffer.write(READY)
        sys.stdout.buffer.flush()

        deadline = monotonic() + duration
        while monotonic() < deadline:
            for key, _ in selector.select(max(0, deadline - monotonic())):
                if key.fileobj is sys.stdin.buffer:
                    return
                listener = key.fileobj
                client, (source, _) = listener.accept()
                if IPv4Address(source) not in subnet or not slots.acquire(blocking=False):
                    client.close()
                    continue
                Thread(target=forward, args=(client, listeners[listener], str(gateway), slots), daemon=True).start()
        raise RuntimeError("fixture gateway lifetime expired")


if __name__ == "__main__":
    try:
        device, gateway, subnet, https, submission, imaps, duration = sys.argv[1:]
        run(device, gateway, subnet, (https, submission, imaps), int(duration))
    except (KeyError, OSError, RuntimeError, ValueError):
        print("The private fixture gateway could not complete.", file=sys.stderr)
        raise SystemExit(1) from None
