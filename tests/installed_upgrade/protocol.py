# SPDX-License-Identifier: AGPL-3.0-only
"""Fictional peers and public OAuth/MCP probes for the installed-image rehearsal."""
from __future__ import annotations

from base64 import b64encode, urlsafe_b64encode
from collections import namedtuple
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum, auto
from hashlib import sha256
from hmac import compare_digest
from html.parser import HTMLParser
from http.client import HTTPConnection
import json
import re
import secrets
import shlex
import socket
import threading
from urllib.parse import parse_qs, urlencode, urlsplit

from rehearsal_diagnostics import Operation, rehearsal_cleanup, rehearsal_operation

ISSUER = "https://sign-in.example.test"
RESOURCE = "https://mcp.example.test/mcp"
MAILCOW = "https://mailcow.example.test"
REDIRECT = "https://chatgpt.com/connector_platform_oauth_redirect"
SCOPE = "ponsonby.inbox.interactive offline_access"
UPSTREAM_ID = "fictional-client"
UPSTREAM_SECRET = "fictional-secret"
Account = namedtuple("Account", "address password subject body")
Session = namedtuple("Session", "access refresh")
ReaderLifetime = namedtuple("ReaderLifetime", "number phase")
HOLDER = Account("reader@example.test", "fictional-legacy-imap-password",
                 "Fictional redwood inventory", "The fictional redwood inventory is complete.")
OTHER = Account("bob-fixture@example.test", "app-credential-bob-fictional",
                "Fictional paper telescope", "The fictional paper telescope is complete.")
TOOLS = frozenset({"get_message", "list_messages"})
MESSAGE_SEQUENCE = 1
MESSAGE_UID = 707
MAX_HTTP = 65536


class RehearsalError(Exception):
    """An operator-safe stage and failure reason."""


class RehearsalTimeout(RehearsalError):
    """A rehearsal operation exceeded its existing deadline."""


class ReaderOutcome(Enum):
    EXITED = "reader-exited"
    LISTENER_TIMEOUT = "listener-timeout"
    NOT_RUNNING = "reader-not-running"
    ABNORMAL_SHUTDOWN = "abnormal-shutdown"


class ReaderLifecycleError(RehearsalError):
    """A reader lifecycle failure with its exit status when observed."""

    def __init__(self, reason: str, outcome: ReaderOutcome, *, exit_status: int | None = None):
        super().__init__(reason)
        self.outcome = outcome
        self.exit_status = exit_status


class RequestLineClosed(RehearsalError):
    """The peer received EOF before any request-line bytes."""


class PeerOutcome(Enum):
    REQUEST_LINE_CLOSED = "connection closed before its request line"
    PROTOCOL_CHECK_FAILED = "protocol check failed"
    INVALID_DATA = "invalid data"
    TRANSPORT_FAILED = "transport failed"
    BROKEN_PIPE = "broken pipe"
    CONNECTION_RESET = "connection reset"
    TIMEOUT = "timeout"
    FIXTURE_FAILED = "fixture failed"
    WORKER_DID_NOT_STOP = "worker did not stop"

    @classmethod
    def from_transport_error(cls, error):
        if isinstance(error, BrokenPipeError):
            return cls.BROKEN_PIPE
        if isinstance(error, ConnectionResetError):
            return cls.CONNECTION_RESET
        if isinstance(error, TimeoutError):
            return cls.TIMEOUT
        return cls.TRANSPORT_FAILED


@dataclass(frozen=True)
class PeerFailure:
    peer: str
    operation: str
    started: ReaderLifetime
    current: ReaderLifetime
    outcome: PeerOutcome
    detail: str

    def diagnostic(self):
        return f"{self.exchange_label()}: {self.detail}"

    def safe_diagnostic(self):
        return f"{self.exchange_label()}: {self.outcome.value}"

    def exchange_label(self):
        # The listener name, operation and lifetime are assigned by the fixture.
        return (f"synthetic peer {self.peer}, operation {self.operation}, "
                f"reader {self.started.number} {self.started.phase} to {self.current.number} {self.current.phase}")


class PeerRehearsalError(RehearsalError):
    def __init__(self, peer_failure):
        super().__init__(peer_failure.diagnostic())
        self.peer_failure = peer_failure


class ConsentFlow(Enum):
    HOLDER = auto()
    REFUSED_MAILBOX = auto()
    LIST_ONLY = auto()
    RECONNECT_FOR_BODY = auto()


def require(condition, reason):
    if not condition:
        raise RehearsalError(reason)


def pkce(verifier):
    return urlsafe_b64encode(sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")


def form_query(query, name):
    values = parse_qs(query, keep_blank_values=True).get(name, [])
    require(len(values) == 1 and values[0], f"expected one nonempty OAuth {name}")
    return values[0]


def basic(client, password):
    return "Basic " + b64encode(f"{client}:{password}".encode("ascii")).decode("ascii")


class UnixHTTP(HTTPConnection):
    def __init__(self, address):
        super().__init__("localhost", timeout=9)
        self.address = address

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(str(self.address))


def request(address, method, path, *, headers=None, body=None, form=None, on_sent=None):
    headers = {"Connection": "close", **(headers or {})}
    if form is not None:
        body = urlencode(form).encode("ascii")
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    send, read = HTTP_OPERATIONS.get(path.partition("?")[0], (Operation.HTTP_SEND, Operation.HTTP_READ))
    with request_connection(address) as connection:
        with rehearsal_operation(send):
            connection.request(method, path, body=body, headers=headers)
            if on_sent is not None:
                on_sent(connection.sock)
        with rehearsal_operation(read):
            response = connection.getresponse()
            data = response.read(MAX_HTTP + 1)
            require(len(data) <= MAX_HTTP, "oversized reader HTTP response")
            return response.status, response.headers, data


HTTP_OPERATIONS = {
    "/mcp": (Operation.MCP_SEND, Operation.MCP_READ),
    "/authorize": (Operation.OAUTH_AUTHORIZE_SEND, Operation.OAUTH_AUTHORIZE_READ),
    "/callback": (Operation.OAUTH_CALLBACK_SEND, Operation.OAUTH_CALLBACK_READ),
    "/token": (Operation.OAUTH_TOKEN_SEND, Operation.OAUTH_TOKEN_READ),
    "/revoke": (Operation.OAUTH_REVOKE_SEND, Operation.OAUTH_REVOKE_READ),
}


@contextmanager
def request_connection(address):
    connection = UnixHTTP(address)
    with rehearsal_cleanup(connection.close, Operation.HTTP_CLOSE):
        yield connection


def redirect(status, headers, expected):
    require(status == 302, f"OAuth redirect expected, saw HTTP {status}")
    location = headers.get_all("Location", [])
    require(len(location) == 1, "expected one OAuth Location")
    url = urlsplit(location[0])
    reference = urlsplit(expected)
    require((url.scheme, url.netloc, url.path) ==
            (reference.scheme, reference.netloc, reference.path) and not url.fragment,
            "OAuth redirect target differs from its registered synthetic URL")
    return url.query


def cookie(headers):
    active = [value.split(";", 1)[0] for value in headers.get_all("Set-Cookie", [])
              if value.startswith("__Host-ponsonby-signin-") and
              "max-age=0" not in value.lower().replace(" ", "")]
    require(len(active) == 1, "expected one active browser binding")
    return active[0]


class Consent(HTMLParser):
    def __init__(self, response):
        super().__init__()
        self.fields = []
        self.feed(response.decode("utf-8"))

    def hidden(self, name):
        fields = [field.get("value") for field in self.fields
                  if field.get("type") == "hidden" and field.get("name") == name]
        require(len(fields) == 1 and fields[0], f"expected one hidden consent {name}")
        return fields[0]

    def handle_starttag(self, tag, attributes):
        if tag == "input":
            self.fields.append(dict(attributes))

    def password_fields(self):
        return [field for field in self.fields if field.get("name") == "password" and
                field.get("type") == "password" and "disabled" not in field]


class SyntheticPeers:
    def __init__(self, context):
        self.context = context
        self.approved_transaction = None
        self.pending_profile = None
        self.events = []
        self.errors = []
        self.imap_connections = 0
        self.reader_lifetime = ReaderLifetime(0, "untracked")
        self._exchange = threading.local()

    def exchange_phase(self, phase):
        self._exchange.phase = phase

    def peer_failure(self, peer, started, outcome, detail):
        return PeerFailure(peer, self._exchange.phase, started, self.reader_lifetime, outcome, detail)

    @contextmanager
    def serve(self, directory, *, stop=None):
        if stop is None:
            stop = threading.Event()
        listeners = []
        workers = []
        primary_failure = None
        try:
            for name, protocol in (("https", self.https), ("imaps", self.imaps)):
                listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                listeners.append(listener)
                listener.bind(str(directory / (name + ".sock")))
                listener.listen(4)
                listener.settimeout(0.2)
                worker = threading.Thread(target=self.accept, args=(listener, name, protocol, stop), daemon=True)
                worker.start()
                workers.append(worker)
            yield self
        except BaseException as failure:
            primary_failure = failure
            raise
        finally:
            stop.set()
            for worker in workers:
                worker.join(timeout=7)
            for listener in listeners:
                listener.close()
            workers_running = any(worker.is_alive() for worker in workers)
            if primary_failure is None:
                require(not workers_running, "synthetic peer did not stop")
                self.require_healthy()
            elif getattr(primary_failure, "coincident_peer_failure", None) is None:
                reported = primary_failure.peer_failure if isinstance(primary_failure, PeerRehearsalError) else None
                coincident = next((failure for failure in self.errors if failure is not reported), None)
                if coincident is not None:
                    primary_failure.coincident_peer_failure = coincident
                elif workers_running:
                    lifetime = self.reader_lifetime
                    primary_failure.coincident_peer_failure = PeerFailure(
                        "relay", "drain", lifetime, lifetime, PeerOutcome.WORKER_DID_NOT_STOP, "",
                    )

    def accept(self, listener, name, protocol, stop):
        while not stop.is_set():
            self.exchange_phase("accept")
            try:
                connection, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError as error:
                outcome = PeerOutcome.from_transport_error(error)
                self.errors.append(self.peer_failure(name, self.reader_lifetime, outcome,
                                                     type(error).__name__))
                return
            started = self.reader_lifetime
            try:
                with connection:
                    # An accept already in progress can return after retirement begins.
                    if stop.is_set():
                        return
                    self.exchange_phase("connection-setup")
                    if name == "imaps":
                        self.imap_connections += 1
                    connection.settimeout(5)
                    self.exchange_phase("tls-handshake")
                    with self.context.wrap_socket(connection, server_side=True) as tls:
                        self.exchange_phase("request")
                        protocol(tls)
                        self.exchange_phase("connection-close")
            except RehearsalError as error:
                outcome = PeerOutcome.PROTOCOL_CHECK_FAILED
                if isinstance(error, RequestLineClosed):
                    outcome = PeerOutcome.REQUEST_LINE_CLOSED
                self.errors.append(self.peer_failure(name, started, outcome, str(error)))
            except OSError as error:
                outcome = PeerOutcome.from_transport_error(error)
                self.errors.append(self.peer_failure(name, started, outcome,
                                                     f"transport failed ({type(error).__name__})"))
            except ValueError as error:
                self.errors.append(self.peer_failure(name, started, PeerOutcome.INVALID_DATA,
                                                     f"transport failed ({type(error).__name__})"))
            except Exception:
                self.errors.append(self.peer_failure(name, started, PeerOutcome.FIXTURE_FAILED, "fixture failed"))

    def approve(self, account, challenge):
        require(self.approved_transaction is None and self.pending_profile is None,
                "synthetic OAuth transaction already pending")
        code = secrets.token_urlsafe(24)
        self.approved_transaction = (account, challenge, code)
        return code

    def https(self, tls):
        self.exchange_phase("https-request-line")
        with tls.makefile("rb") as stream:
            first_line = stream.readline(2049)
            if not first_line:
                raise RequestLineClosed("synthetic HTTPS connection closed before its request line")
            method, path, version = first_line.decode("ascii").strip().split()
            require(version == "HTTP/1.1", "unexpected synthetic HTTP version")
            headers = {}
            for _ in range(30):
                line = stream.readline(4097)
                if line == b"\r\n":
                    break
                require(line.endswith(b"\r\n"), "unframed synthetic HTTP headers")
                name, value = line.decode("ascii").split(":", 1)
                require(name.lower() not in headers, "duplicate synthetic HTTP header")
                headers[name.lower()] = value.strip()
            else:
                raise RehearsalError("too many synthetic HTTP headers")
            length = int(headers.get("content-length", "0"))
            require(0 <= length <= 8192, "synthetic provider request exceeded the bound")
            body = stream.read(length).decode("ascii")
        if (method, path) == ("POST", "/oauth/token"):
            require(self.approved_transaction is not None, "unexpected synthetic token exchange")
            account, challenge, code = self.approved_transaction
            require(compare_digest(headers.get("authorization", ""), basic(UPSTREAM_ID, UPSTREAM_SECRET)),
                    "synthetic upstream client authentication differs")
            require(form_query(body, "grant_type") == "authorization_code" and
                    form_query(body, "redirect_uri") == ISSUER + "/callback" and
                    compare_digest(form_query(body, "code"), code) and
                    compare_digest(pkce(form_query(body, "code_verifier")), challenge),
                    "synthetic upstream code or PKCE binding differs")
            token = secrets.token_urlsafe(24)
            self.approved_transaction = None
            self.pending_profile = (account, token)
            self.events.append(("upstream-token", account.address))
            reply = {"token_type": "Bearer", "access_token": token}
            self.exchange_phase("oauth-token-response")
        elif (method, path) == ("GET", "/oauth/profile"):
            require(self.pending_profile is not None and not body, "unexpected synthetic profile request")
            account, token = self.pending_profile
            require(compare_digest(headers.get("authorization", ""), "Bearer " + token),
                    "synthetic upstream profile authentication differs")
            self.pending_profile = None
            self.events.append(("upstream-profile", account.address))
            reply = {"success": True, "active": True, "username": account.address, "email": account.address}
            self.exchange_phase("oauth-profile-response")
        else:
            raise RehearsalError("unexpected synthetic provider route")
        data = json.dumps(reply).encode("ascii")
        tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
                    + f"Content-Length: {len(data)}\r\n\r\n".encode("ascii") + data)

    def imaps(self, tls):
        tls.sendall(b"* OK [CAPABILITY IMAP4rev1] synthetic mailbox ready\r\n")
        account = None
        selected = False
        with tls.makefile("rb") as stream:
            for _ in range(24):
                line = stream.readline(2049)
                if not line:
                    return
                require(line.endswith(b"\r\n"), "unframed synthetic IMAP line")
                tag, arguments = line.decode("ascii").rstrip("\r\n").split(" ", 1)
                verb, _, argument = arguments.partition(" ")
                verb = verb.upper()
                if verb == "CAPABILITY":
                    reply = f"* CAPABILITY IMAP4rev1\r\n{tag} OK CAPABILITY\r\n"
                elif verb == "LOGIN":
                    login, password = shlex.split(argument)
                    matches = [person for person in (HOLDER, OTHER)
                               if login == person.address and compare_digest(password, person.password)]
                    require(account is None and len(matches) == 1, "IMAP did not authenticate the expected fixture")
                    account = matches[0]
                    self.events.append(("imap-login", account.address))
                    reply = f"{tag} OK LOGIN\r\n"
                elif verb == "EXAMINE":
                    require(account is not None, "IMAP EXAMINE preceded authentication")
                    require(argument.strip('"').upper() == "INBOX", "IMAP EXAMINE selected a non-INBOX folder")
                    selected = True
                    self.events.append(("imap-examine", account.address))
                    reply = ("* FLAGS (\\Seen)\r\n* 1 EXISTS\r\n* 0 RECENT\r\n"
                             f"* OK [UIDVALIDITY 303] identity\r\n* OK [UIDNEXT {MESSAGE_UID + 1}] next message\r\n"
                             f"{tag} OK [READ-ONLY] EXAMINE\r\n")
                elif selected and (verb == "SEARCH" or argument.upper().startswith("SEARCH ") and verb == "UID"):
                    number = MESSAGE_UID if verb == "UID" else MESSAGE_SEQUENCE
                    reply = f"* SEARCH {number}\r\n{tag} OK SEARCH\r\n"
                elif selected and (verb == "FETCH" or argument.upper().startswith("FETCH ") and verb == "UID"):
                    reply = self.fetch(account, tag, verb, argument.upper())
                elif verb == "NOOP" and account is not None:
                    reply = f"{tag} OK NOOP\r\n"
                elif verb == "LOGOUT":
                    tls.sendall(f"* BYE done\r\n{tag} OK LOGOUT\r\n".encode("ascii"))
                    return
                else:
                    raise RehearsalError("unexpected synthetic IMAP operation")
                tls.sendall(reply.encode("ascii"))
        raise RehearsalError("too many commands in a synthetic IMAP exchange")

    def fetch(self, account, tag, verb, argument):
        fields = argument.removeprefix("FETCH ") if verb == "UID" else argument
        selector, items = fields.split(" ", 1)
        number = MESSAGE_UID if verb == "UID" else MESSAGE_SEQUENCE
        if selector not in {str(number), f"{number}:{number}"}:
            return f"{tag} OK FETCH\r\n"
        items = items.removeprefix("(").removesuffix(")").removeprefix("UID ").removesuffix(" UID")
        if items == "UID":
            return f"* {MESSAGE_SEQUENCE} FETCH (UID {MESSAGE_UID})\r\n{tag} OK FETCH\r\n"
        match = re.fullmatch(r"BODY\.PEEK\[([^\]]*)\](?:<0\.\d+>)?", items)
        require(match is not None, "synthetic IMAP expected a read-only BODY.PEEK fetch")
        section = match[1]
        if section == "HEADER.FIELDS (SUBJECT)":
            self.events.append(("imap-subject", account.address))
            literal = f"Subject: {account.subject}\r\n\r\n"
        elif section == "HEADER.FIELDS (CONTENT-TYPE CONTENT-DISPOSITION CONTENT-TRANSFER-ENCODING)":
            literal = "Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"
        elif section == "TEXT":
            self.events.append(("imap-body", account.address))
            literal = account.body
        else:
            raise RehearsalError("synthetic IMAP requested an unexpected message section")
        origin = "<0>" if "<0." in items else ""
        return (f"* {MESSAGE_SEQUENCE} FETCH (UID {MESSAGE_UID} BODY[{section}]{origin} {{{len(literal)}}}\r\n"
                f"{literal})\r\n{tag} OK FETCH\r\n")

    def require_healthy(self):
        if self.errors:
            raise PeerRehearsalError(self.errors[0])

    def checked_events(self, start):
        self.require_healthy()
        return self.events[start:]


class Reader:
    def __init__(self, mcp, issuer, client_id, client_secret, peers):
        self.mcp = mcp
        self.issuer = issuer
        self.client_id = client_id
        self.client_secret = client_secret
        self.peers = peers

    def connect(self, account, *, flow=ConsentFlow.HOLDER):
        begin_at = len(self.peers.events)
        verifier = secrets.token_urlsafe(48)
        state = secrets.token_urlsafe(24)
        query = urlencode({"response_type": "code", "client_id": self.client_id, "redirect_uri": REDIRECT,
                           "resource": RESOURCE, "scope": SCOPE, "code_challenge": pkce(verifier),
                           "code_challenge_method": "S256", "state": state})
        status, headers, _ = request(self.issuer, "GET", "/authorize?" + query)
        upstream_query = redirect(status, headers, MAILCOW + "/oauth/authorize")
        require(form_query(upstream_query, "client_id") == UPSTREAM_ID and
                form_query(upstream_query, "redirect_uri") == ISSUER + "/callback" and
                form_query(upstream_query, "code_challenge_method") == "S256",
                "synthetic upstream registration did not match")
        upstream_state = form_query(upstream_query, "state")
        upstream_challenge = form_query(upstream_query, "code_challenge")
        require(upstream_state != state and upstream_challenge != pkce(verifier),
                "synthetic upstream transaction did not use independent proof")
        code = self.peers.approve(account, upstream_challenge)
        query = urlencode({"state": upstream_state, "code": code})
        status, headers, page = request(self.issuer, "GET", "/callback?" + query,
                                        headers={"Cookie": cookie(headers)})
        upstream = [("upstream-token", account.address), ("upstream-profile", account.address)]
        require(self.peers.checked_events(begin_at) == upstream, "callback did not verify the synthetic upstream profile")
        if flow is ConsentFlow.REFUSED_MAILBOX:
            location = headers.get("Location")
            require((200 <= status < 500) and
                    (not location or "code" not in parse_qs(urlsplit(location).query)),
                    "single-mailbox candidate issued a second-mailbox code or failed")
            controls = Consent(page)
            require(not any(field.get("name") in {"csrf", "password"} for field in controls.fields),
                    "single-mailbox candidate offered a second-mailbox consent form")
            return None
        require(status == 200 and account.address.encode("ascii") in page, "mailbox consent page was unavailable")
        controls = Consent(page)
        password_fields = controls.password_fields()
        fields = {"decision": "allow", "state": controls.hidden("state"), "csrf": controls.hidden("csrf")}
        if flow is ConsentFlow.LIST_ONLY:
            require(len(password_fields) == 1, "initial secondary consent needs one password field")
            fields.update(listing="on", password=account.password)
        elif flow is ConsentFlow.RECONNECT_FOR_BODY:
            require(all("required" not in field for field in password_fields), "reconnect required a new password")
            fields.update(listing="on", body="on")
        else:
            require(not password_fields, "enrolled holder consent offered a password field")
        status, headers, _ = request(self.issuer, "POST", "/authorize",
                                     headers={"Origin": ISSUER, "Cookie": cookie(headers)}, form=fields)
        expected_events = upstream if flow is ConsentFlow.HOLDER else upstream + [("imap-login", account.address)]
        require(self.peers.checked_events(begin_at) == expected_events, "consent did not follow the expected IMAP policy")
        query = redirect(status, headers, REDIRECT)
        require(form_query(query, "state") == state, "client OAuth state did not round trip")
        session = self.request_tokens(
            {"grant_type": "authorization_code", "code": form_query(query, "code"),
             "code_verifier": verifier, "redirect_uri": REDIRECT},
            "authorization-code exchange",
        )
        require(self.peers.checked_events(begin_at) == expected_events, "token exchange contacted IMAP")
        return session

    def refresh(self, original):
        begin_at = len(self.peers.events)
        successor = self.request_tokens({"grant_type": "refresh_token", "refresh_token": original.refresh},
                                        "refresh-token exchange")
        require(successor.access != original.access and successor.refresh != original.refresh,
                "refresh-token exchange did not issue successor credentials")
        require(self.peers.checked_events(begin_at) == [], "refresh contacted a synthetic provider")
        return successor

    def request_tokens(self, form, operation):
        status, _, data = request(self.issuer, "POST", "/token", form=form,
                                  headers={"Authorization": basic(self.client_id, self.client_secret)})
        require(status == 200, f"{operation} returned HTTP {status}")
        token = json.loads(data)
        access = token.get("access_token")
        refresh = token.get("refresh_token")
        require(token.get("token_type", "").lower() == "bearer" and token.get("scope") == SCOPE and
                isinstance(access, str) and access and isinstance(refresh, str) and refresh,
                "real issuer did not return both scoped credentials")
        return Session(access, refresh)

    def rpc(self, token, method, params=None, *, status=200):
        body = {"jsonrpc": "2.0", "id": 7, "method": method}
        if params is not None:
            body["params"] = params
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                   "MCP-Protocol-Version": "2025-11-25"}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        actual, _, data = request(self.mcp, "POST", "/mcp", headers=headers, body=json.dumps(body))
        require(actual == status, f"MCP {method} expected HTTP {status}, saw {actual}")
        if status != 200:
            return None
        envelope = json.loads(data)
        require(envelope.get("id") == 7 and envelope.get("jsonrpc") == "2.0" and
                "error" not in envelope and isinstance(envelope.get("result"), dict),
                f"MCP {method} did not return its JSON-RPC result")
        return envelope["result"]

    def check_tools(self, token, expected, *, client_card=True):
        if client_card:
            expected = expected | {"check_client_capabilities"}
        self.rpc(None, "tools/list", status=401)
        self.rpc("synthetic-invalid-token", "tools/list", status=401)
        tools = self.rpc(token, "tools/list").get("tools")
        require(isinstance(tools, list) and len(tools) == len(expected) and
                all(isinstance(entry, dict) for entry in tools) and
                {entry.get("name") for entry in tools} == expected, "session tool permissions differ")

    @staticmethod
    def check_read(events, account, operation):
        verbs = [verb for verb, _ in events]
        require(all(address == account.address for _, address in events) and
                verbs[:2] == ["imap-login", "imap-examine"] and
                [verb for verb in verbs[2:] if verb != "imap-examine"] == [operation],
                "reader did not fetch from the intended IMAP mailbox (" + ", ".join(verbs) + ")")

    def list_message(self, token, account):
        start = len(self.peers.events)
        result = self.rpc(token, "tools/call", {"name": "list_messages", "arguments": {"limit": 1}})
        events = self.peers.checked_events(start)
        items = result.get("content")
        require(not result.get("isError") and isinstance(items, list) and len(items) == 1 and
                items[0].get("type") == "text", "listing was declined")
        messages = json.loads(items[0]["text"]).get("messages")
        require(isinstance(messages, list) and len(messages) == 1 and messages[0].get("subject") == account.subject,
                "listing did not return the selected mailbox's unique subject")
        reference = messages[0].get("reference")
        require(isinstance(reference, str) and reference, "message reference missing")
        self.check_read(events, account, "imap-subject")
        return reference

    def message_body(self, token, reference, account):
        start = len(self.peers.events)
        result = self.rpc(token, "tools/call", {"name": "get_message", "arguments": {"reference": reference}})
        events = self.peers.checked_events(start)
        require(result == {"content": [{"type": "text", "text": account.body}]},
                "original reference did not resolve to the expected mailbox body")
        self.check_read(events, account, "imap-body")

    def denied_body(self, token, reference):
        start = len(self.peers.events)
        connections = self.peers.imap_connections
        result = self.rpc(token, "tools/call", {"name": "get_message", "arguments": {"reference": reference}})
        require(result == {"isError": True, "content": [{"type": "text", "text": "Message unavailable."}]},
                "reader did not deny the message body")
        require(self.peers.checked_events(start) == [] and self.peers.imap_connections == connections,
                "denied message body contacted IMAP")
