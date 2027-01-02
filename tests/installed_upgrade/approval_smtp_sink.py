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
EHLO_REPLY = b"250-mailcow.example.test\r\n250 AUTH PLAIN\r\n"
AUTH_CHALLENGE = b"334 \r\n"
SENDER_ACCEPTED = b"250 sender accepted\r\n"
DATA_CONTINUE = b"354 enter fictional message\r\n"
MESSAGE_ACCEPTED = b"250 accepted by the local fixture\r\n"
REFUSAL_DETAILS = (
    "synthetic-smtp-detail",
    "fixture-recipient@example.test",
    "fixture-secret-smtp-reply",
    "https://mailcow.example.test/private-fixture-review",
)
REFUSAL_TEXT = " ".join(REFUSAL_DETAILS).encode("ascii")
MALFORMED_FINAL_REPLY = b"not an SMTP status " + REFUSAL_TEXT + b"\r\n"


def credentials(mailbox, password=PASSWORD):
    return b"\0" + mailbox.encode("ascii") + b"\0" + password.encode("ascii")


class ReplyGate:
    def __init__(self, phase):
        # Start before the HTTP decision, so this bound cannot extend the SMTP deadline.
        self.deadline = monotonic() + SOCKET_TIMEOUT
        self.phase = phase
        self.reply_pending = Event()
        self.release_reply = Event()
        self.completed = None

    def remaining(self):
        return max(0, self.deadline - monotonic())

    def wait_until_pending(self):
        require(self.reply_pending.wait(self.remaining()), f"SMTP did not reach the held {self.phase} reply")

    def send(self, tls, reply, *, may_close=False):
        self.reply_pending.set()
        require(self.release_reply.wait(self.remaining()) and self.remaining() > 0,
                f"SMTP peer did not release the {self.phase} reply within the original deadline")
        try:
            tls.sendall(reply)
        except (BrokenPipeError, ConnectionResetError, SSLEOFError):
            require(may_close, f"SMTP disconnected before the held {self.phase} reply")
        self.completed = monotonic()

    def require_timely_reply(self):
        require(self.completed is not None and self.completed < self.deadline,
                f"SMTP peer did not finish the held {self.phase} exchange within the original deadline")


class ApprovalSmtpSink:
    def __init__(self, listener, tls_context, *, passwords=None):
        self.listener = listener
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(SOCKET_TIMEOUT)
        self.port = listener.getsockname()[1]
        self.tls_context = tls_context
        self.passwords = passwords

    def require_idle(self, stage):
        readable, _, _ = select.select([self.listener], [], [], 0)
        require(not readable, f"SMTP was contacted {stage}")

    @contextmanager
    def transaction(self):
        connection, peer = self.listener.accept()
        with connection:
            require(peer[0] == "127.0.0.1", "SMTP peer did not originate on IPv4 loopback")
            connection.settimeout(SOCKET_TIMEOUT)
            with self.tls_context.wrap_socket(connection, server_side=True) as tls, tls.makefile("rb") as stream:
                yield tls, stream

    @staticmethod
    def read_ehlo(tls, stream):
        tls.sendall(b"220 mailcow.example.test fictional SMTP sink\r\n")
        require(smtp_line(stream).upper().startswith(b"EHLO "), "SMTP client did not use EHLO")

    def read_auth_request(self, tls, stream):
        self.read_ehlo(tls, stream)
        tls.sendall(EHLO_REPLY)
        auth = smtp_line(stream).split(b" ", 2)
        require(len(auth) >= 2 and [part.upper() for part in auth[:2]] == [b"AUTH", b"PLAIN"],
                "SMTP client did not use AUTH PLAIN")
        return auth[2] if len(auth) == 3 else None

    def require_credentials(self, sender, encoded):
        observed = b64decode(encoded, validate=True)
        password = PASSWORD if self.passwords is None else self.passwords[sender]
        require(compare_digest(observed, credentials(sender, password)),
                "SMTP did not authenticate with the expected synthetic mailbox credential")

    def read_credentials(self, tls, stream, sender):
        encoded = self.read_auth_request(tls, stream)
        if encoded is None:
            tls.sendall(AUTH_CHALLENGE)
            encoded = smtp_line(stream)
        self.require_credentials(sender, encoded)

    def read_sender(self, tls, stream, sender):
        self.read_credentials(tls, stream, sender)
        tls.sendall(b"235 authenticated\r\n")
        mail = smtp_line(stream)
        require(mail[:10].upper() == b"MAIL FROM:" and mail[10:] == f"<{sender}>".encode("ascii"),
                "SMTP envelope used the wrong sender")

    @staticmethod
    def read_recipient(stream, pending):
        recipient = smtp_line(stream)
        require(recipient[:8].upper() == b"RCPT TO:" and recipient[8:] in pending,
                "SMTP envelope had a missing, extra or incorrect recipient")
        return recipient[8:]

    @contextmanager
    def envelope(self, sender, draft):
        with self.transaction() as (tls, stream):
            self.read_sender(tls, stream, sender)
            tls.sendall(SENDER_ACCEPTED)
            pending = [f"<{address}>".encode("ascii") for group in ("to", "cc", "bcc")
                       for address in draft[group]]
            for _ in range(len(pending)):
                pending.remove(self.read_recipient(stream, pending))
                tls.sendall(b"250 recipient accepted\r\n")
            require(smtp_line(stream).upper() == b"DATA", "SMTP did not start DATA after accepting all recipients")
            yield tls, stream

    def receive_message(self, sender, draft, *, final_reply=MESSAGE_ACCEPTED, gate=None, before_acceptance=None):
        with self.envelope(sender, draft) as (tls, stream):
            if gate is None:
                tls.sendall(DATA_CONTINUE)
            else:
                gate.send(tls, DATA_CONTINUE)
            require_message(read_message(stream), sender, draft)
            if final_reply is not None:
                if final_reply == MESSAGE_ACCEPTED and before_acceptance is not None:
                    before_acceptance()
                tls.sendall(final_reply)

    def close_before_tls(self):
        connection, peer = self.listener.accept()
        with connection:
            require(peer[0] == "127.0.0.1", "SMTP transport did not originate on IPv4 loopback")

    def omit_authentication(self):
        with self.transaction() as (tls, stream):
            self.read_ehlo(tls, stream)
            tls.sendall(b"250 mailcow.example.test " + REFUSAL_TEXT + b"\r\n")
            require_closed(tls, stream, "SMTP sent another command without advertised authentication")

    def refuse_authentication(self, sender):
        with self.transaction() as (tls, stream):
            self.read_credentials(tls, stream, sender)
            tls.sendall(b"535 5.7.8 " + REFUSAL_TEXT + b"\r\n")
            require_closed(tls, stream, "SMTP continued after authentication was refused")

    def refuse_sender(self, sender, status=b"550 5.1.0"):
        with self.transaction() as (tls, stream):
            self.read_sender(tls, stream, sender)
            tls.sendall(status + b" " + REFUSAL_TEXT + b"\r\n")
            require_closed(tls, stream, "SMTP disclosed recipients after the sender was refused")

    def refuse_recipient(self, sender, draft, status=b"550 5.1.1"):
        with self.transaction() as (tls, stream):
            self.read_sender(tls, stream, sender)
            tls.sendall(SENDER_ACCEPTED)
            pending = [f"<{address}>".encode("ascii") for group in ("to", "cc", "bcc")
                       for address in draft[group]]
            pending.remove(self.read_recipient(stream, pending))
            tls.sendall(b"250 recipient accepted\r\n")
            self.read_recipient(stream, pending)
            tls.sendall(status + b" " + REFUSAL_TEXT + b"\r\n")
            require_closed(tls, stream, "SMTP continued after an envelope recipient was refused")

    def refuse_data_command(self, sender, draft, status=b"554 5.7.1"):
        with self.envelope(sender, draft) as (tls, stream):
            tls.sendall(status + b" " + REFUSAL_TEXT + b"\r\n")
            require_closed(tls, stream, "SMTP transmitted message data after the DATA command was refused")

    def refuse_message(self, sender, draft, status=b"554 5.7.1"):
        with self.envelope(sender, draft) as (tls, stream):
            tls.sendall(DATA_CONTINUE)
            require_message(read_message(stream), sender, draft)
            tls.sendall(status + b" " + REFUSAL_TEXT + b"\r\n")
            require_closed(tls, stream, "SMTP continued after a definitive final rejection")

    def disconnect_before_data(self, sender, draft):
        with self.envelope(sender, draft):
            # Close without authorizing the message body or giving a refusal reason.
            pass

    def withhold_data_reply(self, sender, draft, observation_timeout):
        with self.envelope(sender, draft) as (tls, stream):
            # Leave DATA unanswered until the client enforces its own deadline.
            tls.settimeout(observation_timeout)
            require_closed(tls, stream, "SMTP continued without a reply authorizing the body")

    def receive_no_data(self, sender, draft, gate):
        with self.envelope(sender, draft) as (tls, stream):
            gate.send(tls, DATA_CONTINUE)
            require(not first_byte(stream), "SMTP transmitted message data after the grant was withdrawn")

    def receive_no_auth(self, gate):
        with self.transaction() as (tls, stream):
            self.read_ehlo(tls, stream)
            gate.send(tls, EHLO_REPLY, may_close=True)
            require_closed(tls, stream, "SMTP continued after withdrawal before authentication")

    def receive_no_challenge_response(self, gate):
        with self.transaction() as (tls, stream):
            require(self.read_auth_request(tls, stream) is None,
                    "SMTP disclosed credentials before receiving the required empty challenge")
            gate.send(tls, AUTH_CHALLENGE, may_close=True)
            require_closed(tls, stream, "SMTP answered the authentication challenge after withdrawal")

    def receive_no_recipients(self, sender, gate):
        with self.transaction() as (tls, stream):
            self.read_sender(tls, stream, sender)
            gate.send(tls, SENDER_ACCEPTED, may_close=True)
            require_closed(tls, stream, "SMTP continued after withdrawal before disclosing recipients")


def first_byte(stream):
    try:
        return stream.read(1)
    except (ConnectionResetError, SSLEOFError):
        return b""


def require_closed(tls, stream, failure):
    first = first_byte(stream)
    if first.upper() == b"Q":
        require(stream.readline(6).upper() == b"UIT\r\n", failure)
        tls.sendall(b"221 closing fictional connection\r\n")
        first = first_byte(stream)
    require(not first, failure)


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


def require_message(raw, sender, draft, *, sent_copy=False):
    message = BytesParser(policy=policy.default).parsebytes(raw)
    boundary = "private Sent copy" if sent_copy else "SMTP DATA"
    require(not message.defects and message.get_content_type() == "text/plain" and not message.is_multipart(),
            f"{boundary} did not contain one plain-text message")
    require("X-Ponsonby-Reply" not in message, f"{boundary} exposed a private reply marker")
    require(message.get("Subject") == draft["subject"], f"{boundary} subject differed from the reviewed draft")
    addresses = [("From", [sender]), ("To", draft["to"]), ("Cc", draft["cc"])]
    if sent_copy:
        addresses.append(("Bcc", draft["bcc"]))
    else:
        require("Bcc" not in message, "SMTP DATA exposed a blind recipient header")
    for name, expected in addresses:
        fields = message.get_all(name, [])
        require(len(fields) == 1 and [address.addr_spec for address in fields[0].addresses] == expected,
                f"{boundary} {name} header differed from the reviewed draft")
    body = message.get_content().replace("\r\n", "\n")
    require(body.removesuffix("\n") == draft["body"], f"{boundary} body differed from the reviewed draft")
