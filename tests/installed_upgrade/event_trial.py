#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the installed OAuth/MCP event trial using a fictional local broker."""

from argparse import ArgumentParser
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from contextlib import ExitStack, closing, contextmanager
from datetime import datetime
import errno
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
from select import select
import socket
import sqlite3
import stat
import sys
from tempfile import TemporaryDirectory
from time import sleep, time
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

import mailbox_consent as mail
from protocol import RehearsalError, request, require


TRIAL_ENV = "PONSONBY_EVENT_TRIAL_DIR"
NAME = "ponsonby.test"
URL = "https://chatgpt.com/fictional-ponsonby-trial"
SECRET = "whsec_" + b64encode(bytes(range(224, 256))).decode("ascii")
INITIALIZE = {"protocolVersion": "2025-11-25", "capabilities": {},
              "clientInfo": {"name": "fictional-event-trial", "version": "1"}}
OMITTED = object()
INACTIVITY_SECONDS = 30 * 24 * 60 * 60


def subscription(*, ttl=OMITTED):
    parameters = {"name": NAME, "arguments": {"trial": secrets.token_hex(16)},
                  "delivery": {"mode": "webhook", "url": URL, "secret": SECRET}, "cursor": None}
    if ttl is not OMITTED:
        parameters["ttlMs"] = ttl
    return parameters


class TrialClient:
    def __init__(self, reader, alice, bob):
        self.reader = reader
        self.alice = alice
        self.bob = bob
        self.hidden = tuple(value.encode("ascii") for value in (
            SECRET, alice.access, alice.refresh, bob.access, bob.refresh, reader.client_secret,
            mail.ALICE.password, mail.BOB.password,
        ))

    def rpc(self, session, method, parameters=None, *, authenticated=True, allow_bad_request=False):
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                   "MCP-Protocol-Version": "2025-11-25"}
        if session is not None:
            headers["Authorization"] = "Bearer " + session.access
        payload = {"jsonrpc": "2.0", "id": 19, "method": method}
        if parameters is not None:
            payload["params"] = parameters
        status, response_headers, body = request(self.reader.mcp, "POST", "/mcp", headers=headers,
                                                 body=json.dumps(payload))
        fields = [body, *(value.encode("utf-8") for _, value in response_headers.items())]
        require(not any(secret in field for secret in self.hidden for field in fields),
                f"{method} response disclosed a synthetic credential")
        if authenticated and allow_bad_request and status == 400:
            return None
        require(status == (200 if authenticated else 401), f"{method} returned unexpected HTTP {status}")
        if not authenticated:
            return None
        try:
            envelope = json.loads(body)
        except (ValueError, UnicodeError):
            raise RehearsalError(f"{method} returned invalid JSON") from None
        require(isinstance(envelope, dict) and envelope.get("jsonrpc") == "2.0" and envelope.get("id") == 19,
                f"{method} returned an invalid JSON-RPC envelope")
        require(("result" in envelope) != ("error" in envelope), f"{method} returned an ambiguous outcome")
        return envelope


def result(envelope, operation):
    value = envelope.get("result")
    require(isinstance(value, dict), f"{operation} did not return a result object")
    return value


def require_error(envelope, operation, *, code=None):
    outcome = envelope.get("error")
    require(isinstance(outcome, dict) and type(outcome.get("code")) is int,
            f"{operation} did not return a JSON-RPC error")
    if code is not None:
        require(outcome["code"] == code, f"{operation} returned the wrong JSON-RPC error code")


@contextmanager
def trial_lock(directory):
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        require(not os.get_inheritable(descriptor), "fictional broker lock can be inherited")
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(descriptor)


@contextmanager
def trial_broker(directory):
    directory.mkdir(mode=0o700)
    endpoint = directory / "event.sock"
    with trial_lock(directory), socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(endpoint))
        endpoint.chmod(0o600)
        listener.listen(8)
        listener.settimeout(5)
        active = directory / "active"
        active.mkdir(mode=0o700)
        with trial_lock(active):
            yield listener


def no_callback(listener, operation):
    ready, _, _ = select([listener], [], [], 0.05)
    require(not ready, f"{operation} opened an unexpected broker connection")


def line(stream):
    try:
        data = stream.readline(4097)
    except TimeoutError:
        raise RehearsalError("fictional broker timed out waiting for a protocol message") from None
    require(not data or (len(data) <= 4096 and data.endswith(b"\n")), "invalid broker message framing")
    return data


def broker_request(stream, parameters):
    try:
        message = json.loads(line(stream))
    except (ValueError, UnicodeError):
        raise RehearsalError("broker did not receive one JSON object") from None
    require(isinstance(message, dict), "broker request was not a JSON object")
    identifier = message.get("id")
    require(isinstance(identifier, str) and identifier, "broker request did not carry a subscription ID")
    expected = {"id": identifier, "trial": parameters["arguments"]["trial"],
                "url": parameters["delivery"]["url"], "secret": parameters["delivery"]["secret"]}
    require(message == expected, "broker request did not carry the exact fictional subscription fields")
    return identifier


@contextmanager
def negotiate(client, workers, listener, session, parameters, *, verify=True):
    pending = workers.submit(client.rpc, session, "events/subscribe", parameters)
    try:
        connection, _ = listener.accept()
    except TimeoutError:
        raise RehearsalError("new subscription did not reach the fictional broker") from None
    with connection, connection.makefile("rb", buffering=0) as stream:
        connection.settimeout(5)
        identifier = broker_request(stream, parameters)
        try:
            pending.result(timeout=0.15)
        except FutureTimeout:
            pass
        else:
            raise RehearsalError("subscription replied before the broker's challenge outcome")
        if not verify:
            connection.sendall(b"failed\n")
            require_error(pending.result(timeout=5), "failed challenge", code=-32015)
            require(line(stream) == b"", "challenge failure armed or retained its broker stream")
            yield None, None, None
            return

        connection.sendall(b"verified\n")
        response = result(pending.result(timeout=5), "verified subscription")
        completed = time()
        require(response.get("id") == identifier and "cursor" in response and response["cursor"] is None
                and response.get("truncated") is False, "verified subscription changed its result identity or cursor")
        refresh_before = response.get("refreshBefore")
        require(isinstance(refresh_before, str) and re.fullmatch(
            r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z", refresh_before, flags=re.ASCII) is not None,
            "subscription refreshBefore must be UTC with three fractional digits and suffix Z")
        try:
            refresh_time = datetime.fromisoformat(refresh_before).timestamp()
        except ValueError:
            raise RehearsalError("subscription refreshBefore was an invalid date or time") from None
        ttl = parameters.get("ttlMs") or 300_000
        require(refresh_time <= completed + min(ttl, 300_000) / 1000 + 1,
                "subscription refreshBefore exceeded the granted lifetime")
        require(line(stream) == b"armed\n", "verified subscription did not arm its broker stream")
        yield connection, stream, response


def allow_fire(connection, stream):
    connection.sendall(b"fire\n")
    require(line(stream) == b"allow\n", "valid trial did not allow its fictional delivery")
    ready, _, _ = select([connection], [], [], 0.15)
    if ready:
        require(line(stream) == b"", "valid trial sent an extra broker message")


def refuse_fire(connection, stream, operation):
    try:
        connection.sendall(b"fire\n")
        response = line(stream)
    except OSError as error:
        if error.errno not in {errno.EPIPE, errno.ECONNRESET, errno.ENOTCONN}:
            raise
        return
    require(response in {b"", b"deny\n"}, f"{operation} allowed a withdrawn trial to deliver")


def cancellation(parameters):
    return {"name": parameters["name"], "arguments": parameters["arguments"],
            "delivery": {"mode": "webhook", "url": parameters["delivery"]["url"]}}


def initialization(client, session, *, enabled):
    response = result(client.rpc(session, "initialize", INITIALIZE), "initialize")
    capabilities = response.get("capabilities")
    require(isinstance(capabilities, dict), "initialize did not include capabilities")
    if enabled:
        require(capabilities.get("events") == {}, "initialize did not advertise the trial capability")
    else:
        require("events" not in capabilities, "initialize advertised the disabled trial capability")


def check_authentication(client, listener):
    parameters = subscription()
    for method, params in (("initialize", INITIALIZE), ("events/list", None), ("events/subscribe", parameters),
                           ("events/unsubscribe", cancellation(parameters))):
        client.rpc(None, method, params, authenticated=False)
        no_callback(listener, f"unauthenticated {method}")


def check_disabled_discovery(client, session):
    initialization(client, session, enabled=False)
    envelope = client.rpc(session, "events/list")
    if "error" in envelope:
        require_error(envelope, "disabled event discovery")
    else:
        require(result(envelope, "disabled event discovery").get("events") == [],
                "event discovery returned an event with the trial disabled")


def check_disabled(client, listener):
    check_disabled_discovery(client, client.alice)
    parameters = subscription()
    require_error(client.rpc(client.alice, "events/subscribe", parameters), "disabled subscription")
    no_callback(listener, "disabled event operations")


def schema_field(schema, field, operation):
    require(isinstance(schema, dict) and schema.get("type") == "object", f"{operation} omitted its object schema")
    required = schema.get("required")
    fields = schema.get("properties")
    require(required == [field] and isinstance(fields, dict) and set(fields) == {field},
            f"{operation} did not declare the single required field")
    value = fields[field]
    require(isinstance(value, dict) and value.get("type") == "string", f"{operation} field was not a string")
    return value


def check_discovery(client, session):
    discovery = result(client.rpc(session, "events/list"), "events/list")
    events = discovery.get("events")
    require(isinstance(events, list) and len(events) == 1 and isinstance(events[0], dict),
            "event discovery did not return exactly one event")
    event, = events
    require(event.get("name") == NAME and event.get("delivery") == ["webhook"],
            "event discovery did not advertise only the fictional webhook trial")
    trial = schema_field(event.get("inputSchema"), "trial", "trial input")
    schema_field(event.get("payloadSchema"), "receipt", "trial payload")
    pattern = trial.get("pattern")
    require(isinstance(pattern, str), "trial input schema did not declare lowercase hexadecimal validation")
    minimum = trial.get("minLength", 0)
    maximum = trial.get("maxLength", 100)
    require(type(minimum) is int and type(maximum) is int and minimum <= 32 <= maximum,
            "trial input schema rejected a valid trial ID length")
    require(re.search(pattern, "abcdef0123456789" * 2), "trial input schema rejected a valid trial ID")
    for malformed in ("a" * 31, "a" * 33, "A" * 32, "z" * 32, "!" + "a" * 32):
        require(not (minimum <= len(malformed) <= maximum and re.search(pattern, malformed)),
                "trial input schema accepted a malformed trial ID")


def check_invalid(client, listener):
    valid = subscription()
    delivery = valid["delivery"]
    invalid = (
        ("unknown event", {"name": "ponsonby.mail.received"}),
        ("invalid delivery mode", {"delivery": {**delivery, "mode": "sse"}}),
        ("missing webhook secret", {"delivery": {"mode": "webhook", "url": URL}}),
        ("unpadded webhook secret", {"delivery": {**delivery, "secret": SECRET.rstrip("=")}}),
        ("URL-safe webhook secret", {"delivery": {**delivery, "secret": SECRET.replace("+", "-").replace("/", "_")}}),
        ("short webhook secret", {"delivery": {**delivery, "secret": "whsec_YQ=="}}),
        ("missing trial argument", {"arguments": {}}),
        ("unknown trial argument", {"arguments": {**valid["arguments"], "other": "fictional"}}),
        ("uppercase trial argument", {"arguments": {"trial": "A" * 32}}),
        ("short trial argument", {"arguments": {"trial": "a" * 31}}),
        ("non-string trial argument", {"arguments": {"trial": 1}}),
        ("unexpected subscription ID", {"id": "fictional-id"}),
        ("non-null cursor", {"cursor": "fictional-cursor"}),
        ("zero TTL", {"ttlMs": 0}),
        ("negative TTL", {"ttlMs": -1}),
        ("fractional TTL", {"ttlMs": 1.5}),
        ("boolean TTL", {"ttlMs": True}),
        ("string TTL", {"ttlMs": "1000"}),
    )
    for operation, mutations in invalid:
        require_error(client.rpc(client.alice, "events/subscribe", {**valid, **mutations}), operation)
        no_callback(listener, operation)


def check_duplicate(client, listener, parameters, expected):
    replay = result(client.rpc(client.alice, "events/subscribe", parameters), "duplicate subscription")
    require(replay.get("id") == expected["id"], "duplicate subscription changed its ID")
    require(replay.get("refreshBefore") == expected["refreshBefore"], "duplicate subscription renewed its deadline")
    require("cursor" in replay and replay["cursor"] is None and replay.get("truncated") is False,
            "duplicate subscription changed its cursor or truncation")
    no_callback(listener, "duplicate subscription")


def check_unsubscribe(client, workers, listener):
    parameters = subscription(ttl=None)
    with negotiate(client, workers, listener, client.alice, parameters) as (connection, stream, _):
        cancel = cancellation(parameters)
        for _ in range(2):
            require(result(client.rpc(client.alice, "events/unsubscribe", cancel), "unsubscribe") == {},
                    "unsubscribe was not idempotent")
        refuse_fire(connection, stream, "unsubscribe")
        no_callback(listener, "unsubscribe")


def check_isolation(client, workers, listener):
    parameters = subscription(ttl=600_000)
    with negotiate(client, workers, listener, client.alice, parameters) as (connection, stream, response):
        check_duplicate(client, listener, parameters, response)
        require_error(client.rpc(client.bob, "events/subscribe", parameters), "other-mailbox subscription replacement")
        no_callback(listener, "other-mailbox subscription replacement")
        cancel = cancellation(parameters)
        foreign = client.rpc(client.bob, "events/unsubscribe", cancel)
        if "result" in foreign:
            require(result(foreign, "other-mailbox unsubscribe") == {}, "other-mailbox unsubscribe exposed a result")
        else:
            require_error(foreign, "other-mailbox unsubscribe")
        no_callback(listener, "other-mailbox unsubscribe")
        require_error(client.rpc(client.alice, "events/unsubscribe", {**cancel, "id": {}}), "unexpected cancellation ID")
        no_callback(listener, "malformed unsubscribe")
        allow_fire(connection, stream)


def check_restart(runtime, stage, client, workers, listener):
    parameters = subscription()
    with ExitStack() as service:
        service.enter_context(runtime.listening(stage))
        with negotiate(client, workers, listener, client.bob, parameters) as (connection, stream, _):
            service.close()
            refuse_fire(connection, stream, "service shutdown")

    with runtime.listening(stage):
        initialization(client, client.bob, enabled=True)
        no_callback(listener, "restart of armed subscription")


def check_stale_discovery(client, session, directory, live_socket, live_marker):
    endpoint = directory / "event.sock"
    active = directory / "active"
    stale_socket = endpoint.lstat()
    stale_marker = active.lstat()
    require((stale_socket.st_dev, stale_socket.st_ino) == (live_socket.st_dev, live_socket.st_ino),
            "fictional broker shutdown did not leave the original socket entry")
    require(stat.S_ISSOCK(stale_socket.st_mode) and stat.S_IMODE(stale_socket.st_mode) == 0o600
            and stale_socket.st_uid == os.geteuid(), "stale broker socket lost its private socket metadata")
    require((stale_marker.st_dev, stale_marker.st_ino) == (live_marker.st_dev, live_marker.st_ino),
            "fictional broker shutdown did not leave the original active marker")
    require(stat.S_ISDIR(stale_marker.st_mode) and stat.S_IMODE(stale_marker.st_mode) == 0o700
            and stale_marker.st_uid == os.geteuid() and not any(active.iterdir()),
            "stale active marker was not an empty private directory")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
        require(probe.connect_ex(str(endpoint)) == errno.ECONNREFUSED, "stale broker socket still accepted connections")
    try:
        with trial_lock(directory), trial_lock(active):
            pass  # Release both probes before testing discovery with neither directory locked.
    except BlockingIOError:
        raise RehearsalError("closed fictional broker still holds a trial directory lock") from None
    check_disabled_discovery(client, session)
    # A recovering daemon can acquire the shared lock before removing the stale marker.
    for path in (directory, active):
        with trial_lock(path):
            check_disabled_discovery(client, session)


def inactivity_deadlines(runtime):
    ledger = runtime.install.data / "sessions" / "sign-in.sqlite"
    require(ledger.is_file(), "disposable installation did not create its sign-in ledger")
    with closing(sqlite3.connect(ledger.as_uri() + "?mode=ro", uri=True, timeout=2)) as database:
        rows = database.execute("SELECT session_id, expires_at FROM session").fetchall()
    require(all(isinstance(identifier, str) and identifier and type(expiry) is int for identifier, expiry in rows),
            "disposable ledger returned invalid session deadlines")
    return dict(rows)


def check_tool_renews_inactivity(runtime, reader, bob):
    previous = inactivity_deadlines(runtime)
    began = int(time())
    reader.list_message(bob.access, mail.BOB)
    finished = int(time())
    current = inactivity_deadlines(runtime)
    require(current.keys() == previous.keys(), "ordinary listing changed the disposable session identities")
    changed = [identifier for identifier in current if current[identifier] != previous[identifier]]
    require(len(changed) == 1, "ordinary listing did not advance exactly one session's inactivity deadline")
    identifier, = changed
    expiry = current[identifier]
    require(expiry > previous[identifier] and began <= expiry - INACTIVITY_SECONDS <= finished,
            "ordinary listing did not renew the thirty-day inactivity deadline")


def exercise(stage, work):
    runtime, reader = mail.install_runtime(work, stage)
    directory = work / "event"
    with reader.peers.serve(runtime.relay), ExitStack() as broker, ThreadPoolExecutor(max_workers=2) as workers:
        listener = broker.enter_context(trial_broker(directory))
        with patch.dict(os.environ):
            os.environ.pop(TRIAL_ENV, None)
            with runtime.listening(stage):
                alice = reader.connect_mailbox(mail.ALICE, mail.LISTING, password=mail.ALICE.password)
                bob = reader.connect_mailbox(mail.BOB, mail.LISTING, password=mail.BOB.password)
                client = TrialClient(reader, alice, bob)
                provider_start = len(reader.peers.events)
                imap_start = reader.peers.imap_connections
                check_disabled(client, listener)

        with patch.dict(os.environ, {TRIAL_ENV: str(directory)}):
            with runtime.listening(stage):
                active_deadlines = inactivity_deadlines(runtime)
                require(len(active_deadlines) >= 2, "disposable ledger did not record both renewable grants")
                sleep(1.1)  # A same-second activity write could otherwise leave an identical deadline.
                check_authentication(client, listener)
                initialization(client, alice, enabled=True)
                check_discovery(client, alice)
                no_callback(listener, "event discovery")
                check_invalid(client, listener)

                rejected = subscription()
                with negotiate(client, workers, listener, alice, rejected, verify=False):
                    no_callback(listener, "failed webhook challenge")
                with negotiate(client, workers, listener, alice, rejected) as (connection, stream, _):
                    require(inactivity_deadlines(runtime) == active_deadlines,
                            "event discovery or a verified subscription changed an inactivity deadline")
                    allow_fire(connection, stream)
                require(inactivity_deadlines(runtime) == active_deadlines,
                        "successful trial delivery changed an inactivity deadline")

                check_isolation(client, workers, listener)
                check_unsubscribe(client, workers, listener)

                expires = subscription(ttl=1500)
                with negotiate(client, workers, listener, bob, expires) as (connection, stream, _):
                    sleep(1.8)
                    refuse_fire(connection, stream, "subscription TTL expiry")
                require(inactivity_deadlines(runtime) == active_deadlines,
                        "event delivery, unsubscribe or trial expiry changed an inactivity deadline")

                revoked = subscription()
                with negotiate(client, workers, listener, alice, revoked) as (connection, stream, _):
                    reader.revoke(alice)
                    client.rpc(alice, "events/list", authenticated=False)
                    refuse_fire(connection, stream, "OAuth revocation")

                surviving_deadlines = inactivity_deadlines(runtime)
                sleep(1.1)
                remains = subscription()
                with negotiate(client, workers, listener, bob, remains) as (connection, stream, _):
                    allow_fire(connection, stream)
                require(inactivity_deadlines(runtime) == surviving_deadlines,
                        "the surviving mailbox's successful trial changed an inactivity deadline")

            check_restart(runtime, stage, client, workers, listener)

            with runtime.listening(stage):
                initialization(client, bob, enabled=True)
                check_discovery(client, bob)
                no_callback(listener, "discovery before the broker closes")
                live_socket = (directory / "event.sock").lstat()
                live_marker = (directory / "active").lstat()
                broker.close()
                check_stale_discovery(client, bob, directory, live_socket, live_marker)
                require(reader.peers.checked_events(provider_start) == [] and reader.peers.imap_connections == imap_start,
                        "event trial operations contacted a provider")
                check_tool_renews_inactivity(runtime, reader, bob)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True, help="Absolute installed stage executable path")
    parser.add_argument("--scratch-root", type=Path, required=True, help="Canonical temporary parent directory")
    options = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Run the installed rehearsal as an unprivileged account")
    if not options.candidate.is_absolute() or not options.candidate.is_file():
        parser.error("--candidate must name an existing binary by absolute path")
    if (not options.scratch_root.is_absolute() or options.scratch_root.resolve() != options.scratch_root
            or not options.scratch_root.is_dir()):
        parser.error("--scratch-root must be an existing canonical absolute directory")
    os.umask(0o077)
    try:
        with TemporaryDirectory(prefix="pevt-", dir=options.scratch_root) as work:
            exercise(options.candidate, Path(work))
    except RehearsalError as failure:
        print(f"Installed event trial failed: {failure}", file=sys.stderr)
        return 1
    except Exception as failure:
        print(f"Installed event fixture failed ({type(failure).__name__})", file=sys.stderr)
        return 1
    print("Installed event discovery, challenge, one-off delivery, isolation, cancellation and inactivity passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
