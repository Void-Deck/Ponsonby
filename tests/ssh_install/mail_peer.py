"""Serve a TLS connection without accessing any mailbox or account."""

from collections import Counter
from pathlib import Path
import socket
import ssl
import struct
import sys
from threading import Thread
import time


PEER_EVENTS = (
    "ready", "tcp-accepted", "tls-handshake-ok", "tls-handshake-abrupt",
    "tls-handshake-timeout", "tls-handshake-certificate-alert", "tls-handshake-error",
    "tls-close-notify-received", "tls-close-ok", "tls-close-abrupt",
    "tls-close-timeout", "tls-close-unexpected-data", "tls-close-error", "peer-unavailable",
)
PEER_COUNTS = struct.Struct("!" + "I" * len(PEER_EVENTS))
SUBMISSION_PORT = 465
SUBMISSION_GREETING = b"220 submission.example.org fixture ready\r\n"


def server_context(certificate, key):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.options |= ssl.OP_NO_TICKET
    context.num_tickets = 0
    context.load_cert_chain(certificate, key)
    return context


def _close_events(tls, *, timeout=1):
    tls.settimeout(timeout)
    try:
        # With ragged EOF suppression disabled, an empty read means close-notify.
        if tls.recv(1):
            yield "tls-close-unexpected-data"
            return
        yield "tls-close-notify-received"
        with tls.unwrap():
            yield "tls-close-ok"
    except (ssl.SSLEOFError, ConnectionResetError, BrokenPipeError):
        yield "tls-close-abrupt"
    except (TimeoutError, socket.timeout):
        yield "tls-close-timeout"
    except OSError:
        yield "tls-close-error"


def connection_events(context, connection, *, submission, withhold_greeting):
    try:
        tls = context.wrap_socket(connection, server_side=True, suppress_ragged_eofs=False)
    except (ssl.SSLEOFError, ConnectionResetError):
        yield "tls-handshake-abrupt"
    except (TimeoutError, socket.timeout):
        yield "tls-handshake-timeout"
    except ssl.SSLError as error:
        if error.reason in (
            "TLSV1_ALERT_UNKNOWN_CA", "SSLV3_ALERT_BAD_CERTIFICATE",
            "SSLV3_ALERT_CERTIFICATE_UNKNOWN", "SSLV3_ALERT_CERTIFICATE_EXPIRED",
        ):
            yield "tls-handshake-certificate-alert"
        else:
            yield "tls-handshake-error"
    except OSError:
        yield "tls-handshake-error"
    else:
        with tls:
            yield "tls-handshake-ok"
            if submission and not withhold_greeting:
                try:
                    tls.sendall(SUBMISSION_GREETING)
                except OSError:
                    yield "tls-close-error"
                    return
            yield from _close_events(tls, timeout=20 if withhold_greeting else 1)


def _record(directory, counts, event):
    counts[event] = min(counts[event] + 1, 0xFFFFFFFF)
    pending = directory / "counts.pending"
    pending.write_bytes(PEER_COUNTS.pack(*(counts[name] for name in PEER_EVENTS)))
    pending.chmod(0o600)
    pending.replace(directory / "counts")


def serve(port, observations, counts):
    context = server_context("/fixture/server.pem", "/fixture/server.key")
    with socket.create_server(("0.0.0.0", port)) as listener:
        _record(observations, counts, "ready")
        while True:
            connection, _ = listener.accept()
            with connection:
                _record(observations, counts, "tcp-accepted")
                connection.settimeout(3)
                submission = port == SUBMISSION_PORT
                withhold = submission and (observations / "withhold-greeting").is_file()
                for event in connection_events(context, connection, submission=submission, withhold_greeting=withhold):
                    _record(observations, counts, event)


def probe(ca, endpoints):
    context = ssl.create_default_context(cafile=ca)
    deadline = time.monotonic() + 10
    for endpoint in endpoints:
        hostname, port, address = endpoint.split(":")
        while True:
            try:
                resolved = {
                    endpoint[4][0]
                    for endpoint in socket.getaddrinfo(
                        hostname, int(port), family=socket.AF_INET, type=socket.SOCK_STREAM,
                    )
                }
                if resolved != {address}:
                    return 1
                with socket.create_connection((address, int(port)), timeout=2) as connection:
                    with context.wrap_socket(connection, server_hostname="mail.example.org") as tls:
                        if int(port) == SUBMISSION_PORT:
                            with tls.makefile("rb") as response:
                                if response.readline(128) != SUBMISSION_GREETING:
                                    return 1
                        with tls.unwrap():
                            break
            except OSError:
                if time.monotonic() >= deadline:
                    return 1
                time.sleep(0.2)
    return 0


def serve_peer(port, observations):
    counts = Counter()
    try:
        serve(port, observations, counts)
    except (OSError, ValueError):
        try:
            _record(observations, counts, "peer-unavailable")
        except OSError:
            pass
        return False
    return True


if __name__ == "__main__":
    if sys.argv[1] == "probe":
        raise SystemExit(probe(sys.argv[2], sys.argv[3:]))
    observations = Path("/observations")
    port = int(sys.argv[1])
    if sys.argv[2:] == ["gateway-submission"] and port == 443:
        gateway_observations = observations / "gateway-submission"
        # Keep this peer available while the separate saved DNS alias is absent.
        Thread(target=serve_peer, args=(SUBMISSION_PORT, gateway_observations), daemon=True).start()
    elif sys.argv[2:]:
        raise SystemExit(1)
    if not serve_peer(port, observations):
        raise SystemExit(1) from None
