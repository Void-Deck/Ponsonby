#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise owner connection controls in disposable Chromium against an installed stage."""

from argparse import ArgumentParser
from base64 import b64encode
from contextlib import contextmanager
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from select import PIPE_BUF, select
import signal
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic
from urllib.parse import parse_qs, urlencode, urlsplit

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

from event_trial import TRIAL_ENV, no_callback
from live_events import ACTION, inbox_review, notify_peer, rotate
from mailbox_consent import BODY, LISTING, binary_path, install_runtime
from mailbox_owner_peers import ExistingOwnerDraftPeers
from mailbox_owners import CONNECTIONS, activate, prepare_owner
from mailbox_peers import ALICE, BOB
from oauth_diagnostics import exchange_rendered_approval
from protocol import ISSUER, MAILCOW, RehearsalError, UPSTREAM_ID, form_query, request, require
from renewable_access import require_renewable

ISSUER_HOST = urlsplit(ISSUER).hostname
ACCOUNTS = {"owner": ALICE, "other": BOB}
MAX_FORM = 8192
MAX_CONTROL = 16384
BROWSER_DEADLINE = 120
BROWSER_STOP_SIGNALS = (signal.SIGINT, signal.SIGTERM)
# Report Node's exit without asking the outer harness to reap the group leader first.
DRIVER_GROUP_LEADER = """
import json
import subprocess
import sys

status = subprocess.run(sys.argv[1:], check=False).returncode
print(json.dumps({"operation": "driver-exit", "status": status}), flush=True)
"""


def browser_tls(work):
    certificate = work / "browser.pem"
    key = work / "browser.key"
    commands = (
        ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", f"/CN={ISSUER_HOST}", "-keyout", str(key), "-out", str(certificate)],
        ["pkey", "-in", str(key), "-pubout", "-outform", "DER"],
    )
    public_key = None
    for command in commands:
        result = subprocess.run(["openssl", *command], capture_output=True, timeout=15, check=False)
        require(result.returncode == 0, "could not prepare the ephemeral Chromium TLS pin")
        public_key = result.stdout
    require(public_key, "ephemeral Chromium TLS pin is missing")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    key.unlink()
    return context, b64encode(sha256(public_key).digest()).decode("ascii")


class IssuerRequest(BaseHTTPRequestHandler):
    """Forward only the browser journey to its assigned local issuer socket."""

    def setup(self):
        self.request.settimeout(8)
        super().setup()

    def log_message(self, *_):
        pass

    def do_GET(self):
        if self.path == "/favicon.ico":
            self.send_response_only(204)
            self.end_headers()
        else:
            self.forward()

    def do_POST(self):
        self.forward()

    def forward(self):
        try:
            self.forward_issuer_request()
        except Exception as failure:
            # Server exception logs include request lines. Store only controlled diagnostic text.
            self.server.failure = (str(failure) if type(failure) is RehearsalError
                                   else "browser bridge could not forward the local issuer request")
            self.send_response_only(502)
            self.end_headers()

    def forward_issuer_request(self):
        target = urlsplit(self.path)
        require(self.headers.get("Host") == ISSUER_HOST and not target.netloc and not target.scheme
                and not target.fragment
                and (self.path == CONNECTIONS or (self.command == "GET" and target.path == "/callback")),
                "browser requested a route outside owner connections")
        headers = {name: self.headers[name] for name in ("Host", "Cookie", "Origin", "Referer", "Content-Type")
                   if name in self.headers}
        body = None
        action = None
        if self.command == "POST":
            length = int(self.headers.get("Content-Length", "0"))
            require(0 < length <= MAX_FORM and headers.get("Origin") == ISSUER
                    and headers.get("Content-Type") == "application/x-www-form-urlencoded"
                    and bool(headers.get("Cookie")), "browser form omitted its origin, binding or body")
            body = self.rfile.read(length)
            require(len(body) == length, "browser form transport was truncated")
            action = form_query(body.decode("ascii"), "action")
        status, response_headers, page = request(self.server.issuer, self.command, self.path,
                                                 headers=headers, body=body)
        if status == 200:
            require(response_headers.get("Cache-Control") == "no-store"
                    and response_headers.get("Location") is None,
                    "browser page did not retain its cache and redirect protections")
        require(not any(marker in page for marker in self.server.private),
                "browser response exposed a credential or mailbox content")
        if action is not None:
            self.server.actions.append((action, status))
        self.send_response_only(status)
        for name, value in response_headers.items():
            if name.lower() not in {"connection", "content-length", "transfer-encoding"}:
                self.send_header(name, value)
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)


class IssuerBridge(ThreadingHTTPServer):
    def get_request(self):
        connection, address = super().get_request()
        # The timeout covers the full TLS handshake and bounds accept-loop shutdown.
        connection.settimeout(8)
        try:
            return self.tls.wrap_socket(connection, server_side=True), address
        except OSError:
            connection.close()
            raise

    def handle_error(self, *_):
        self.failure = "local issuer bridge request failed"


@contextmanager
def serve_browser_issuer(work, issuer, private):
    context, pin = browser_tls(work)
    with IssuerBridge(("127.0.0.1", 0), IssuerRequest) as server:
        server.issuer = issuer
        server.private = private
        server.failure = None
        server.actions = []
        server.tls = context
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server, pin
        finally:
            server.shutdown()
            worker.join()


def approve_profile(reader, role, destination, private):
    account = ACCOUNTS[role]
    target = urlsplit(destination)
    require((target.scheme, target.netloc, target.path) == ("https", urlsplit(MAILCOW).netloc, "/oauth/authorize")
            and not target.fragment, "browser followed an unexpected sign-in destination")
    require(form_query(target.query, "scope") == "profile"
            and form_query(target.query, "redirect_uri") == ISSUER + "/callback"
            and form_query(target.query, "client_id") == UPSTREAM_ID
            and form_query(target.query, "code_challenge_method") == "S256",
            "connection management requested something other than the fictional mailbox profile")
    code = reader.peers.approve(account, form_query(target.query, "code_challenge"))
    private.append(code.encode("ascii"))
    return ISSUER + "/callback?" + urlencode({"state": form_query(target.query, "state"), "code": code})


def replay_controls(reader, message):
    body = message["body"]
    cookie = message["cookie"]
    require(isinstance(body, str) and 0 < len(body) <= MAX_FORM
            and form_query(body, "action") in {"review", "disconnect"}
            and isinstance(cookie, str) and 0 < len(cookie) <= MAX_FORM
            and cookie.startswith("__Host-ponsonby-controls="),
            "browser did not supply a local form and controls cookie")
    status, headers, _ = request(reader.issuer, "POST", CONNECTIONS, body=body.encode("ascii"),
                                 headers={"Origin": ISSUER, "Cookie": cookie,
                                          "Content-Type": "application/x-www-form-urlencoded"})
    require(400 <= status < 500 and headers.get("Location") is None,
            "foreign, stale or signed-out controls were accepted")


def require_post(bridge, expected):
    require(bool(bridge.actions), "keyboard activation did not submit a real browser form")
    actual, status = bridge.actions.pop(0)
    require(not bridge.actions and (expected is None or actual == expected)
            and 200 <= status < 400, "real browser form submitted an unexpected action or failed")


def browser_messages(stream):
    descriptor = stream.fileno()
    os.set_blocking(descriptor, False)
    pending = bytearray()
    deadline = monotonic() + BROWSER_DEADLINE
    while monotonic() < deadline:
        ready, _, _ = select([descriptor], [], [], max(0, deadline - monotonic()))
        if not ready:
            break
        chunk = os.read(descriptor, MAX_CONTROL + 1)
        if not chunk:
            require(not pending, "Chromium sent an incomplete rehearsal message")
            return
        pending.extend(chunk)
        while (end := pending.find(b"\n")) >= 0:
            require(end < MAX_CONTROL, "Chromium sent an oversized rehearsal message")
            require(monotonic() < deadline, "Chromium exceeded the rehearsal deadline")
            line = bytes(pending[:end])
            del pending[:end + 1]
            yield json.loads(line)
        require(len(pending) < MAX_CONTROL, "Chromium sent an oversized rehearsal message")
    raise RehearsalError("Chromium exceeded the rehearsal deadline")


def browser_reply(descriptor, reply):
    frame = json.dumps(reply).encode("ascii") + b"\n"
    require(len(frame) <= PIPE_BUF, "Chromium reply is too large for an atomic pipe write")
    try:
        require(os.write(descriptor, frame) == len(frame), "Chromium reply was truncated")
    except OSError:
        raise RehearsalError("Chromium stopped accepting rehearsal replies") from None


def complete_checkpoint(name, steps, index, submitted):
    require(index < len(steps) and name == steps[index][0],
            "Chromium duplicated, skipped or reordered a rehearsal checkpoint")
    _, expected_posts, check = steps[index]
    require(tuple(submitted) == expected_posts, "Chromium checkpoint omitted or reordered browser form submissions")
    check()


def interrupt_rehearsal(signum, _frame):
    raise RehearsalError(f"owner browser rehearsal interrupted by {signal.Signals(signum).name}")


def wait_for_browser_eof(stream):
    descriptor = stream.fileno()
    os.set_blocking(descriptor, False)
    deadline = monotonic() + 15
    while monotonic() < deadline:
        ready, _, _ = select([descriptor], [], [], max(0, deadline - monotonic()))
        if not ready or not os.read(descriptor, MAX_CONTROL):
            return


def close_browser_driver(browser, *, allow_grace):
    try:
        browser.stdin.close()
        if allow_grace:
            wait_for_browser_eof(browser.stdout)
    finally:
        # The unreaped child owns this session ID even if Node or the group leader already exited.
        try:
            os.killpg(browser.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        finally:
            browser.stdout.close()
            browser.wait(timeout=5)


@contextmanager
def browser_driver(command, environment):
    browser = None
    interrupted = None
    interrupt_during_run = False
    primary_failure = None

    def record_interrupt(signum, _frame):
        nonlocal interrupted, interrupt_during_run
        if interrupted is None:
            interrupted = signum
        if interrupt_during_run:
            interrupt_during_run = False
            interrupt_rehearsal(interrupted, None)

    # Defer the exception while acquiring or releasing the group. Keep the leader waitable until group cleanup.
    previous_handlers = {kind: signal.getsignal(kind) for kind in BROWSER_STOP_SIGNALS}
    previous_child_handler = signal.getsignal(signal.SIGCHLD)
    try:
        try:
            for kind in BROWSER_STOP_SIGNALS:
                signal.signal(kind, record_interrupt)
            signal.signal(signal.SIGCHLD, signal.SIG_DFL)
            leader = [sys.executable, "-I", "-B", "-c", DRIVER_GROUP_LEADER, *command]
            browser = subprocess.Popen(leader, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       stderr=subprocess.DEVNULL, env=environment, start_new_session=True)
            interrupt_during_run = True
            if interrupted is not None:
                interrupt_during_run = False
                interrupt_rehearsal(interrupted, None)
            yield browser
            interrupt_during_run = False
        except BaseException as error:
            interrupt_during_run = False
            primary_failure = error
            raise
    finally:
        try:
            if browser is not None:
                close_browser_driver(browser, allow_grace=primary_failure is not None or interrupted is not None)
        except (OSError, subprocess.SubprocessError):
            if primary_failure is None:
                raise RehearsalError("Chromium driver did not stop within its cleanup deadline") from None
        finally:
            try:
                signal.signal(signal.SIGCHLD, previous_child_handler)
                signal.signal(signal.SIGTERM, previous_handlers[signal.SIGTERM])
            finally:
                signal.signal(signal.SIGINT, previous_handlers[signal.SIGINT])
        if interrupted is not None and primary_failure is None:
            interrupt_rehearsal(interrupted, None)


def run_browser(work, reader, private, steps):
    with serve_browser_issuer(work, reader.issuer, private) as (bridge, pin):
        config = {"issuer": ISSUER, "mailcow": MAILCOW, "port": bridge.server_port,
                  "pin": pin, "owners": {role: account.address for role, account in ACCOUNTS.items()}}
        command = ["node", str(SOURCE / "owner_connections_browser.mjs"), json.dumps(config)]
        environment = {**os.environ, "TMPDIR": str(work)}
        completed = 0
        submitted = []
        driver_status = None
        with browser_driver(command, environment) as browser:
            replies = browser.stdin.fileno()
            os.set_blocking(replies, False)
            for message in browser_messages(browser.stdout):
                require(bridge.failure is None, bridge.failure)
                require(isinstance(message, dict), "Chromium sent an invalid rehearsal operation")
                operation = message.get("operation")
                if operation == "driver-exit":
                    driver_status = message.get("status")
                    break
                if operation == "failure":
                    # The driver sends only its own assertion labels.
                    raise RehearsalError("Chromium: " + message["label"])
                require(completed < len(steps), "Chromium sent another operation after its final checkpoint")
                reply = None
                if operation == "profile":
                    reply = approve_profile(reader, message["role"], message["url"], private)
                elif operation == "replay":
                    replay_controls(reader, message)
                elif operation == "post":
                    action = message["action"]
                    require_post(bridge, action)
                    submitted.append(action)
                elif operation == "checkpoint":
                    complete_checkpoint(message.get("name"), steps, completed, submitted)
                    submitted.clear()
                    completed += 1
                else:
                    raise RehearsalError("Chromium sent an unknown rehearsal operation")
                browser_reply(replies, reply)
            require(type(driver_status) is int, "Chromium rehearsal ended before the driver reported its exit")
            require(driver_status == 0, "Chromium driver did not exit successfully")
            require(completed == len(steps), "Chromium exited before all three rehearsal checkpoints")
            require(bridge.failure is None and not bridge.actions,
                    "browser left a failed or unmatched form submission")


def exercise(stage, work):
    runtime, reader = install_runtime(work, stage, peer_type=ExistingOwnerDraftPeers)
    peers = reader.peers
    broker = work / "notify"
    with peers.serve(runtime.relay), notify_peer(broker) as listener:
        activate(runtime, stage, peers)
        environment = {**os.environ, TRIAL_ENV: str(broker)}
        with runtime.listening(stage, environment=environment):
            review = prepare_owner(reader, ALICE, password=ALICE.password)
            spare = reader.finish_prepared(ALICE, review, {**LISTING, **BODY})
            review = inbox_review(reader, ALICE)
            target = require_renewable(exchange_rendered_approval(reader, review, {
                "listing": True, "body": False, "renew": True, ACTION: True,
            }), "monitoring and listing without message body access")
            review = prepare_owner(reader, BOB, password=BOB.password)
            other = reader.finish_prepared(BOB, review, LISTING)
            private = [item.encode("ascii") for item in (
                ALICE.subject, ALICE.body, ALICE.password, BOB.subject, BOB.body, BOB.password,
                reader.client_secret, *target, *spare, *other,
            )]

            def cancelled():
                nonlocal target
                reader.list_message(target.access, ALICE)
                target = rotate(reader, target)
                private.extend(value.encode("ascii") for value in target)
                reader.list_message(target.access, ALICE)

            def disconnected():
                nonlocal other, spare
                reader.expect_revoked(target)
                reader.list_message(spare.access, ALICE)
                spare = reader.refresh(spare)
                reader.list_message(spare.access, ALICE)
                other = reader.refresh(other)
                reader.list_message(other.access, BOB)
                private.extend(value.encode("ascii") for value in (*spare, *other))

            def finished():
                reader.expect_revoked(spare)
                reader.list_message(other.access, BOB)
                renewed = reader.refresh(other)
                reader.list_message(renewed.access, BOB)
                require(not any(peers.seen.values()), "management changed mailbox read state")

            first_profile = len(peers.events)
            # Sign-out has no action-value assertion in the driver. It verifies the label and the cleared controls.
            run_browser(work, reader, private, (
                ("cancelled", ("review", "close"), cancelled),
                ("disconnected", ("review", "disconnect"), disconnected),
                ("finished", ("review", "disconnect", None), finished),
            ))
            profiles = [address for event, address in peers.checked_events(first_profile)
                        if event == "upstream-profile"]
            require(profiles == [ALICE.address, BOB.address, ALICE.address, ALICE.address, ALICE.address, BOB.address],
                    "browser journey did not verify the intended Mailcow identities")
            no_callback(listener, "connection management without a subscription")
    print("PASS owner connections in 390 px Chromium using the keyboard and the native installed service", flush=True)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True, help="absolute executable native ponsonby-stage")
    parser.add_argument("--scratch-root", type=Path, default=Path("/tmp"), help="short private Unix socket parent")
    args = parser.parse_args()
    os.umask(0o077)
    require(os.getuid() != 0, "run as a non-root user")
    stage = binary_path(args.candidate)
    with TemporaryDirectory(prefix="pon-owner-ui-", dir=args.scratch_root.resolve(strict=True)) as scratch:
        exercise(stage, Path(scratch))


if __name__ == "__main__":
    for kind in BROWSER_STOP_SIGNALS:
        signal.signal(kind, interrupt_rehearsal)
    try:
        main()
    except RehearsalError as error:
        raise SystemExit(f"FAIL: {error}") from None
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit("FAIL: local owner browser fixture could not complete") from None
