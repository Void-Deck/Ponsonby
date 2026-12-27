# SPDX-License-Identifier: AGPL-3.0-only
"""One operator, one installation, one short-lived loopback listener."""

from contextlib import suppress
from dataclasses import replace
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
import math
import re
import secrets
import socket
import threading
import time
from urllib.parse import parse_qsl

from . import pages
from .enrollment import CheckFailed, CheckStage, Client, MailcowRegistration, Registration, RegistrationRefused
from .limits import FLAGS, NAMES, Limits
from .stack import SetupError, Stack

_CHECK_MESSAGES = {
    CheckStage.FILES: "Could not prepare temporary setup files. Check the space available to Docker.",
    CheckStage.PERMISSIONS: "Could not apply the initial inbox permissions. Check your choices.",
    CheckStage.LOCAL: "Could not verify the local settings. Check the image version and registration details.",
    CheckStage.PROVIDERS: "Could not verify Mailcow. Check the server name, TLS certificates and private network.",
}

_REQUIRED = {"token", "mailcow", "client_id", "client_secret", "redirect", "saved"}
_OPTIONAL = {"listing", "body"} | FLAGS


class _Wizard(HTTPServer):
    # An operator can restart after cancellation while a closed loopback
    # connection remains in TIME_WAIT. Never share an active listening port.
    allow_reuse_address = True

    def __init__(self, host, code, port, lifetime, stack_factory, registration_factory):
        self.host = host
        self.stack_factory = stack_factory
        self.registration_factory = registration_factory
        self.deadline = time.monotonic() + lifetime
        self.code = code
        self.attempts = 5
        self.checks = 3
        self.completed = self.closed = False
        self.failure = None
        self.token = self.stack = self.client = None
        super().__init__(("127.0.0.1", port), _Handler)
        self.authority = f"127.0.0.1:{self.server_port}"

    def serve(self, *, on_minute=None):
        # Serial admission. A second request cannot enter while a save is running.
        try:
            previous = math.ceil((self.deadline - time.monotonic()) / 60)
            while not self.closed:
                remaining = self.deadline - time.monotonic()
                if remaining <= 0:
                    break
                minutes = math.ceil(remaining / 60)
                if on_minute and minutes < previous:
                    on_minute(minutes)
                    previous = minutes
                self.timeout = min(0.25, remaining)
                self.handle_request()
            if not self.closed:
                self.failure = "The 15-minute setup session expired before activation."
        finally:
            self.server_close()
            if self.stack is not None and not self.completed:
                try:
                    self.stack.stop_link()
                except SetupError as error:
                    if self.failure:
                        raise SetupError(f"{self.failure} {error}") from None
                    raise

    def finish_request(self, request, client_address):
        # A socket timeout alone resets on every byte. Bound the entire read,
        # without interrupting a verified activation or its result page.
        def stop_reading():
            with suppress(OSError):
                request.shutdown(socket.SHUT_RD)

        remaining = max(0, self.deadline - time.monotonic())
        timer = threading.Timer(min(8, remaining), stop_reading)
        timer.start()
        try:
            with suppress(ConnectionError):
                super().finish_request(request, client_address)
        finally:
            timer.cancel()
            timer.join()

    def handle_error(self, request, client_address):
        # Never use the base server's traceback or HTTP request logging.
        if not self.completed and not self.failure:
            self.failure = "An unexpected setup error occurred. Inspect the project before restarting."
        self.closed = True

    def form(self, message=""):
        self.token = secrets.token_urlsafe(32)
        return pages.registration(self.host, self.client, self.token, message)

    def unlock(self, data):
        if self.code is None or set(data) != {"code"}:
            return 403, None
        if not secrets.compare_digest(self.code.encode(), data["code"].encode()):
            self.attempts -= 1
            self.closed = self.attempts == 0
            if self.closed:
                self.failure = "Five setup codes were rejected. Start a new session."
            return 403, None
        self.code = None
        self.client = Client()
        return 200, self.form()

    def install(self, data):
        if not self.token or not secrets.compare_digest(self.token.encode(), data.get("token", "").encode()):
            return 403, None
        self.token = None
        if (not _REQUIRED <= data.keys() <= (_REQUIRED | _OPTIONAL | NAMES)
                or any(data.get(key, "on") != "on" for key in _OPTIONAL | {"saved"})):
            return 400, self.form("Review the fields and confirm you saved the client settings.")
        limits = Limits.from_form(data)
        host = replace(self.host, mailcow=data["mailcow"], calendar_storage=limits.needs_storage)
        mailcow = MailcowRegistration(data["client_id"], data["client_secret"],
                                      "listing" in data, "body" in data, data["redirect"], limits)
        try:
            host.validate()
            mailcow.validate()
            if limits.task_read and not limits.create_calendar:
                raise ValueError("Offer calendar creation for tasks on a fresh server.")
        except SetupError:
            return 400, self.form("Check the Mailcow server name. Use a separate DNS name without https:// or a path.")
        except ValueError as error:
            return 400, self.form(str(error))

        if self.stack is not None and limits.needs_storage and not self.has_storage:
            return 400, self.form("Restart setup with a fresh project to add calendar storage.")
        registration = self.registration_factory(host, mailcow, self.client)
        if self.stack is None:
            self.has_storage = limits.needs_storage
            self.stack = self.stack_factory(host)
            self.stack.prepare()
        try:
            registration.check(self.stack)
        except RegistrationRefused:
            return 400, self.form("Ponsonby could not initialize this registration. "
                                  "Check the exact HTTPS callback, client settings and image version.")
        except SetupError as error:
            message = (_CHECK_MESSAGES[error.stage] if isinstance(error, CheckFailed) else
                       "Could not verify the private setup container. Check Docker and the installation network.")
            self.checks -= 1
            if not self.checks:
                raise SetupError(f"Setup stopped after three attempts. {message}") from None
            return 422, self.form(message + " Enter the registration details again.")
        if time.monotonic() >= self.deadline:
            raise SetupError("Setup expired during verification.")
        self.closed = True
        registration.install(self.stack)
        self.stack.start()
        self.completed = True
        return 200, pages.success(host)


class _Handler(BaseHTTPRequestHandler):
    timeout = 4
    server_version = "Ponsonby"
    sys_version = ""

    def log_message(self, *args):
        pass

    def send_error(self, code, *args):
        self.reply(code, None)

    def reply(self, status, page):
        if page is None:
            page = pages.page("Request refused", "<p>Check the setup code or return to the latest form.</p>")
        body = page.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; "
                         "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def allowed(self):
        return (self.headers.get_all("Host") == [self.server.authority]
                and time.monotonic() < self.server.deadline
                and self.requestline.split()[1] == self.path)

    def do_GET(self):
        if not self.allowed() or self.path != "/" or self.server.code is None:
            return self.reply(403, None)
        self.reply(200, pages.unlock())

    def fields(self):
        length = self.headers.get("Content-Length", "")
        if (not re.fullmatch(r"[0-9]{1,5}", length) or not 0 < int(length) <= 16384
                or self.headers.get_all("Content-Length") != [length]
                or "Transfer-Encoding" in self.headers
                or self.headers.get_all("Content-Type") != ["application/x-www-form-urlencoded"]):
            raise ValueError
        raw = self.rfile.read(int(length))
        if len(raw) != int(length) or re.search(rb"%(?![0-9a-fA-F]{2})", raw):
            raise ValueError
        pairs = parse_qsl(raw.decode("ascii"), keep_blank_values=True, strict_parsing=True,
                          max_num_fields=len(_REQUIRED | _OPTIONAL | NAMES), errors="strict")
        if len(dict(pairs)) != len(pairs):
            raise ValueError
        return dict(pairs)

    def do_POST(self):
        if (not self.allowed() or self.path not in ("/unlock", "/install")
                or self.headers.get_all("Origin") != ["http://" + self.server.authority]):
            return self.reply(403, None)
        try:
            fields = self.fields()
        except ValueError:
            return self.reply(400, None)
        if time.monotonic() >= self.server.deadline:
            return self.reply(403, None)
        try:
            action = self.server.unlock if self.path == "/unlock" else self.server.install
            status, page = action(fields)
        except SetupError as error:
            self.server.closed = True
            self.server.failure = str(error)
            status, page = 503, pages.page("Setup stopped", f"<p>{escape(str(error))}</p>"
                                            "<p>Check the installer terminal before trying again.</p>")
        self.reply(status, page)


def open_wizard(host, code, *, port=8766, lifetime=900, stack_factory=Stack,
                registration_factory=Registration.generate):
    return _Wizard(host, code, port, lifetime, stack_factory, registration_factory)
