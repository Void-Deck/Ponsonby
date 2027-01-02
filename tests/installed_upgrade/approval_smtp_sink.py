# SPDX-License-Identifier: AGPL-3.0-only
"""A single-transaction implicit TLS SMTP sink with no delivery path."""

from base64 import b64decode
from contextlib import contextmanager
from email import policy
from email.parser import BytesParser
from hmac import compare_digest
import select
import socket
from ssl import SSLEOFError
from threading import Event
from time import monotonic

from protocol import require

PASSWORD = "fictional-sink-only"
MAX_MESSAGE = 8192
SOCKET_TIMEOUT = 5


def credentials(mailbox):
    return b"\0" + mailbox.encode("ascii") + b"\0" + PASSWORD.encode("ascii")


class DataReplyGate:
    def __init__(self):
        # Start before the HTTP decision, so this bound cannot extend the SMTP deadline.
        self.deadline = monotonic() + SOCKET_TIMEOUT
        self.data_requested = Event()
        self.release_reply = Event()
        self.reply_sent = None

    def remaining(self):
        return max(0, self.deadline - monotonic())

    def wait_for_data(self):
        require(self.data_requested.wait(self.remaining()), "SMTP did not reach the held DATA reply")

    def send(self, tls):
        self.data_requested.set()
        require(self.release_reply.wait(self.remaining()) and self.remaining() > 0,
                "SMTP peer did not release 354 within the original deadline")
        tls.sendall(b"354 enter fictional message\r\n")
        self.reply_sent = monotonic()

    def require_timely_reply(self):
        require(self.reply_sent is not None and self.reply_sent < self.deadline,
                "SMTP peer did not send 354 within the original deadline")


class ApprovalSmtpSink:
    def __init__(self, listener, tls_context):
        self.listener = listener
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(SOCKET_TIMEOUT)
        self.port = listener.getsockname()[1]
        self.tls_context = tls_context

    def require_idle(self, stage):
        readable, _, _ = select.select([self.listener], [], [], 0)
        require(not readable, f"SMTP was contacted {stage}")

    @contextmanager
    def envelope(self, sender, draft):
        connection, peer = self.listener.accept()
        with connection:
            require(peer[0] == "127.0.0.1", "SMTP peer did not originate on IPv4 loopback")
            connection.settimeout(SOCKET_TIMEOUT)
            with self.tls_context.wrap_socket(connection, server_side=True) as tls, tls.makefile("rb") as stream:
                tls.sendall(b"220 mailcow.example.test fictional SMTP sink\r\n")
                require(smtp_line(stream).upper().startswith(b"EHLO "), "SMTP client did not use EHLO")
                tls.sendall(b"250-mailcow.example.test\r\n250 AUTH PLAIN\r\n")
                auth = smtp_line(stream).split(b" ", 2)
                require(len(auth) >= 2 and [part.upper() for part in auth[:2]] == [b"AUTH", b"PLAIN"],
                        "SMTP client did not use AUTH PLAIN")
                if len(auth) == 2:
                    tls.sendall(b"334 \r\n")
                    encoded = smtp_line(stream)
                else:
                    encoded = auth[2]
                observed = b64decode(encoded, validate=True)
                require(compare_digest(observed, credentials(sender)), "SMTP submitted unexpected synthetic credentials")
                tls.sendall(b"235 authenticated\r\n")
                mail = smtp_line(stream)
                require(mail[:10].upper() == b"MAIL FROM:" and mail[10:] == f"<{sender}>".encode("ascii"),
                        "SMTP envelope used the wrong sender")
                tls.sendall(b"250 sender accepted\r\n")
                pending = [f"<{address}>".encode("ascii") for group in ("to", "cc", "bcc")
                           for address in draft[group]]
                for _ in range(len(pending)):
                    recipient = smtp_line(stream)
                    require(recipient[:8].upper() == b"RCPT TO:" and recipient[8:] in pending,
                            "SMTP envelope had a missing, extra or incorrect recipient")
                    pending.remove(recipient[8:])
                    tls.sendall(b"250 recipient accepted\r\n")
                require(smtp_line(stream).upper() == b"DATA", "SMTP did not start DATA after accepting all recipients")
                yield tls, stream

    def receive_message(self, sender, draft, *, final_reply=True, gate=None):
        with self.envelope(sender, draft) as (tls, stream):
            if gate is None:
                tls.sendall(b"354 enter fictional message\r\n")
            else:
                gate.send(tls)
            require_message(read_message(stream), sender, draft)
            if final_reply:
                tls.sendall(b"250 accepted by the local fixture\r\n")

    def receive_no_data(self, sender, draft, gate):
        with self.envelope(sender, draft) as (tls, stream):
            gate.send(tls)
            try:
                first_byte = stream.read(1)
            except (ConnectionResetError, SSLEOFError):
                first_byte = b""
            require(not first_byte, "SMTP transmitted message data after the grant was withdrawn")


def smtp_line(stream):
    line = stream.readline(1025)
    require(2 <= len(line) <= 1024 and line.endswith(b"\r\n"),
            "SMTP received an incomplete or oversized line")
    return line[:-2]


def read_message(stream):
    content = bytearray()
    while len(content) < MAX_MESSAGE:
        line = smtp_line(stream)
        if line == b".":
            return bytes(content)
        if line.startswith(b"."):
            require(line.startswith(b".."), "SMTP did not dot-stuff a message line")
            line = line[1:]
        content.extend(line + b"\r\n")
    require(False, "SMTP received oversized DATA")


def require_message(raw, sender, draft):
    message = BytesParser(policy=policy.default).parsebytes(raw)
    require(not message.defects and message.get_content_type() == "text/plain" and not message.is_multipart(),
            "SMTP DATA did not contain one plain-text message")
    require("Bcc" not in message and "X-Ponsonby-Reply" not in message,
            "SMTP DATA exposed a blind recipient header or a private reply marker")
    require(message.get("Subject") == draft["subject"], "SMTP subject differed from the reviewed draft")
    for name, expected in (("From", [sender]), ("To", draft["to"]), ("Cc", draft["cc"])):
        fields = message.get_all(name, [])
        require(len(fields) == 1 and [address.addr_spec for address in fields[0].addresses] == expected,
                f"SMTP {name} header differed from the reviewed draft")
    body = message.get_content().replace("\r\n", "\n")
    require(body.removesuffix("\n") == draft["body"], "SMTP body differed from the reviewed draft")
