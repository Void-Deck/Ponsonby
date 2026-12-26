"""Serve a TLS connection without accessing any mailbox or account."""

import socket
import ssl
import sys
import time


PEER_EVENTS = (
    "ready", "tcp-accepted", "tls-ok", "tls-closed", "tls-timeout",
    "tls-certificate-alert", "tls-error", "peer-unavailable",
)


def server_context(certificate, key):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.options |= ssl.OP_NO_TICKET
    context.num_tickets = 0
    context.load_cert_chain(certificate, key)
    return context


def handshake(context, connection):
    try:
        with context.wrap_socket(connection, server_side=True):
            return "tls-ok"
    except ssl.SSLEOFError:
        return "tls-closed"
    except TimeoutError:
        return "tls-timeout"
    except ssl.SSLError as error:
        if error.reason in (
            "TLSV1_ALERT_UNKNOWN_CA", "SSLV3_ALERT_BAD_CERTIFICATE",
            "SSLV3_ALERT_CERTIFICATE_UNKNOWN", "SSLV3_ALERT_CERTIFICATE_EXPIRED",
        ):
            return "tls-certificate-alert"
        return "tls-error"
    except OSError:
        return "tls-error"


def serve(port):
    context = server_context("/fixture/server.pem", "/fixture/server.key")
    with socket.create_server(("0.0.0.0", port)) as listener:
        print("ready", flush=True)
        while True:
            connection, _ = listener.accept()
            with connection:
                print("tcp-accepted", flush=True)
                connection.settimeout(3)
                print(handshake(context, connection), flush=True)


def probe(ca, endpoints):
    context = ssl.create_default_context(cafile=ca)
    deadline = time.monotonic() + 10
    for endpoint in endpoints:
        hostname, port = endpoint.split(":")
        while True:
            try:
                with socket.create_connection((hostname, int(port)), timeout=2) as connection:
                    with context.wrap_socket(connection, server_hostname="mail.example.org"):
                        break
            except OSError:
                if time.monotonic() >= deadline:
                    return 1
                time.sleep(0.2)
    return 0


if __name__ == "__main__":
    if sys.argv[1] == "probe":
        raise SystemExit(probe(sys.argv[2], sys.argv[3:]))
    try:
        serve(int(sys.argv[1]))
    except (OSError, ValueError):
        print("peer-unavailable", flush=True)
        raise SystemExit(1) from None
