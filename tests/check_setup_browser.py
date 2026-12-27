"""Installer browser contract over loopback HTTP with fictional providers."""

from contextlib import contextmanager, redirect_stderr, redirect_stdout
from html import unescape
from html.parser import HTMLParser
from http.client import HTTPConnection
from io import StringIO
from pathlib import Path
import re
import secrets
from socket import SO_LINGER, SOL_SOCKET, create_connection
from struct import pack
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic
import unittest
from unittest.mock import Mock
from urllib.parse import urlencode, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy"))

from first_install.enrollment import CheckFailed, CheckStage, MailcowRegistration, Registration, RegistrationRefused
from first_install.stack import Host, SetupError
from first_install.wizard import open_wizard


MAILCOW = "mail.example.test"
MCP = "mcp.example.test"
ISSUER = "auth.example.test"
REDIRECT = "https://chatgpt.com/connector_platform_oauth_redirect"
REJECTED_MAILBOX_PASSWORD = "fictional-imap-password+123"
REJECTED_MAILBOX_ADDRESS = "owner@example.test"
LOCAL_IMAGE = "sha256:" + "a" * 64
MAILCOW_CLIENT_SECRET = "fictional-mailcow-secret&456"
REGISTRATION_DIAGNOSTIC = "Fictional owner validation diagnostic"
PROVIDER_DIAGNOSTIC = "Fictional provider failure"
STARTUP_DIAGNOSTIC = "The local service could not start."
REGISTRATION_FIELDS = {
    "mailcow": MAILCOW,
    "client_id": "fictional-mailcow-client",
    "client_secret": MAILCOW_CLIENT_SECRET,
    "redirect": REDIRECT,
    "saved": "on",
}

PERMISSION_CHECKBOXES = (
    "listing",
    "body",
    "preview",
    "search",
    "full_text",
    "read_state",
    "archive",
    "draft_read",
    "draft_write",
    "availability",
    "details",
    "location",
    "calendar_write",
    "create_calendar",
    "task_read",
    "task_write",
    "task_delete",
    "history_unlimited",
)
PERMISSION_DEFAULTS = {"archive_path": "Archive", "draft_path": "Drafts", "zone": "UTC"}


class Page(HTMLParser):
    def __init__(self, body):
        super().__init__()
        self.inputs = []
        self.forms = []
        self.resources = []
        self.links = []
        self.text = []
        self.feed(body)

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "input":
            self.inputs.append(attributes)
        if tag == "form":
            self.forms.append(attributes)
        if tag == "a" and attributes.get("href"):
            self.links.append(attributes["href"])
        for name in ("src", "srcset", "poster"):
            if attributes.get(name):
                self.resources.append(attributes[name])
        for element, name in (("link", "href"), ("object", "data")):
            if tag == element and attributes.get(name):
                self.resources.append(attributes[name])

    def handle_data(self, data):
        if data.strip():
            self.text.append(data.strip())

    def fields(self, name):
        return [field for field in self.inputs if field.get("name") == name]


class StackProbe:
    def __init__(self):
        self.hosts = []
        self.registrations = []
        self.calls = []
        self.failed_checks = 0
        self.check_failures = []
        self.refuse_registration = False
        self.start_failure = None

    def stack(self, host):
        self.hosts.append(host)
        return self

    def registration(self, host, mailcow, client):
        self.registrations.append((host, mailcow, client))
        return self

    def prepare(self):
        self.calls.append("prepare")

    def check(self, stack):
        if stack is not self:
            raise AssertionError("Provider check received a different stack")
        self.calls.append("check")
        if self.refuse_registration:
            self.refuse_registration = False
            raise RegistrationRefused(f"{REGISTRATION_DIAGNOSTIC} containing {MAILCOW_CLIENT_SECRET}")
        if self.check_failures:
            raise self.check_failures.pop(0)
        if self.failed_checks:
            self.failed_checks -= 1
            raise SetupError(f"{PROVIDER_DIAGNOSTIC} containing {MAILCOW_CLIENT_SECRET}")

    def install(self, stack):
        if stack is not self:
            raise AssertionError("Registration received a different stack")
        self.calls.append("install")

    def start(self):
        self.calls.append("start")
        if self.start_failure is not None:
            raise SetupError(self.start_failure)

    def stop_link(self):
        self.calls.append("stop_link")


class Browser:
    def __init__(self, address):
        self.hostname, self.port = address
        self.authority = f"{self.hostname}:{self.port}"
        self.origin = f"http://{self.authority}"
        self.cookie = None

    def request(self, method, path, form=None, *, raw=None, headers=None):
        body = raw if form is None else urlencode(form).encode("ascii")
        request_headers = {"Host": self.authority}
        if method == "POST":
            request_headers["Origin"] = self.origin
        if body is not None:
            request_headers["Content-Type"] = "application/x-www-form-urlencoded"
        if self.cookie is not None:
            request_headers["Cookie"] = self.cookie
        request_headers.update(headers or {})
        connection = HTTPConnection(self.hostname, self.port, timeout=3)
        try:
            connection.putrequest(method, path, skip_host=True)
            for name, value in request_headers.items():
                if value is not None:
                    connection.putheader(name, value)
            if body is not None:
                connection.putheader("Content-Length", str(len(body)))
            connection.endheaders(body)
            response = connection.getresponse()
            cookie = response.getheader("Set-Cookie")
            if cookie is not None:
                self.cookie = cookie.split(";", 1)[0]
            return response.status, response.headers, response.read().decode("utf-8")
        finally:
            connection.close()


class BrowserContract(unittest.TestCase):
    @contextmanager
    def wizard(self, *, lifetime=4, with_events=False):
        provider = StackProbe()
        code = secrets.token_urlsafe(24)
        stdout = StringIO()
        stderr = StringIO()
        worker_errors = []
        event_settings = {"event_network": "example-events"} if with_events else {}
        with TemporaryDirectory() as directory, redirect_stdout(stdout), redirect_stderr(stderr):
            host = Host(
                directory=Path(directory), project="ponsonby", mcp=MCP, issuer=ISSUER,
                mailcow="", proxy_network="example-proxy", mail_network="example-mail",
                imaps="example-imaps", https="example-https", resolver="example-resolver",
                entrypoint="example-entrypoint", image=LOCAL_IMAGE, **event_settings,
            )
            with open_wizard(
                host, code, port=0, lifetime=lifetime,
                stack_factory=provider.stack, registration_factory=provider.registration,
            ) as server:
                self.assertEqual(server.server_address[0], "127.0.0.1")

                def serve():
                    try:
                        server.serve()
                    except Exception as error:
                        worker_errors.append(type(error).__name__)

                worker = Thread(target=serve, daemon=True)
                worker.start()
                try:
                    yield server, Browser(server.server_address), code, provider, worker
                finally:
                    worker.join(timeout=lifetime + 2)
                    self.assertFalse(worker.is_alive(), "Wizard thread did not stop")
                    self.assertEqual(worker_errors, [], "Wizard thread raised an exception")
                    self.assert_secrets_omitted(stdout.getvalue() + stderr.getvalue(), code)

    def assert_secrets_omitted(self, text, *secrets_to_omit):
        for secret in (REJECTED_MAILBOX_PASSWORD, REJECTED_MAILBOX_ADDRESS, MAILCOW_CLIENT_SECRET, *secrets_to_omit):
            encoded = urlencode({"v": secret}).removeprefix("v=")
            self.assertFalse(secret in text or encoded in text, "Wizard exposed a secret")

    def protected_page(self, response, code):
        _, headers, body = response
        self.assert_secrets_omitted(str(headers) + body, code)
        cache_directives = [directive.strip().lower() for directive in
                            headers.get("Cache-Control", "").split(",")]
        self.assertIn("no-store", cache_directives)
        policy = headers.get("Content-Security-Policy", "")
        directives = [directive.split() for directive in policy.split(";")]
        self.assertIn(["frame-ancestors", "'none'"], directives)
        page = Page(body)
        for resource in page.resources:
            scheme, authority, *_ = urlsplit(resource)
            self.assertFalse(authority or (scheme and scheme != "data"),
                             "Wizard page loads an external resource")
        return page

    def install_token(self, page):
        fields = page.fields("token")
        self.assertEqual(len(fields), 1, "Expected one install token field")
        self.assertEqual(fields[0].get("type"), "hidden")
        token = fields[0].get("value", "")
        self.assertTrue(token, "Install token is empty")
        return token

    def unlock(self, browser, code):
        response = browser.request("POST", "/unlock", {"code": code})
        self.assertIn(response[0], range(200, 300))
        page = self.protected_page(response, code)
        self.assertTrue(any(form.get("action") == "/install" and
                            form.get("method", "get").lower() == "post"
                            for form in page.forms))
        self.assertIn(f"https://{MCP}", response[2])
        self.assertIn(f"https://{ISSUER}/callback", response[2])
        self.assertCountEqual(
            [field["name"] for field in page.inputs if "name" in field],
            [*REGISTRATION_FIELDS, "token", *PERMISSION_CHECKBOXES, *PERMISSION_DEFAULTS],
        )
        for name in PERMISSION_CHECKBOXES:
            fields = page.fields(name)
            self.assertEqual(len(fields), 1, f"Expected one {name} option")
            self.assertEqual(fields[0].get("type"), "checkbox")
            self.assertEqual(fields[0].get("value", "on"), "on")
            self.assertNotIn("checked", fields[0])
        for name, value in PERMISSION_DEFAULTS.items():
            self.assertEqual(len(page.fields(name)), 1, f"Expected one {name} setting")
            self.assertEqual(page.fields(name)[0].get("value", value), value)
        return self.install_token(page), unescape(response[2])

    def assert_rejected(self, response, code):
        status, headers, body = response
        self.assertLess(status, 500, "Invalid browser input raised a server error")
        self.assert_secrets_omitted(str(headers) + body, code)

    def test_only_root_offers_pairing_and_only_first_unlock_discloses_client(self):
        with self.wizard() as (server, browser, code, provider, worker):
            root = browser.request("GET", "/")
            self.assertEqual(root[0], 200)
            page = self.protected_page(root, code)
            self.assertEqual(len(page.fields("code")), 1)
            self.assertTrue(any(form.get("action") == "/unlock" and
                                form.get("method", "get").lower() == "post"
                                for form in page.forms))
            for path in ("/unlock", "/install", "/unrecognized"):
                unexpected_page = Page(browser.request("GET", path)[2])
                self.assertFalse(unexpected_page.fields("code"))
                self.assertFalse(unexpected_page.fields("token"))

            token, registration_page = self.unlock(browser, code)
            second_unlock = browser.request("POST", "/unlock", {"code": code})
            self.assertFalse(Page(second_unlock[2]).fields("token"))
            response = browser.request("POST", "/install", {**REGISTRATION_FIELDS, "token": token})
            worker.join(timeout=2)
            self.assertFalse(worker.is_alive(), "Successful install did not stop the wizard")
            self.assertTrue(server.completed)
            self.assertEqual(provider.calls, ["prepare", "check", "install", "start"])
            self.assertEqual(len(provider.hosts), 1)
            self.assertEqual(len(provider.registrations), 1)
            registered_host, mailcow, client = provider.registrations[0]
            self.assertEqual(provider.hosts[0], registered_host)
            self.assertEqual(registered_host.mailcow, MAILCOW)
            self.assertEqual(registered_host.mcp, MCP)
            self.assertEqual(registered_host.issuer, ISSUER)
            self.assertEqual(mailcow.client_id, REGISTRATION_FIELDS["client_id"])
            self.assertEqual(mailcow.redirect, REDIRECT)
            self.assertTrue(mailcow.client_secret == MAILCOW_CLIENT_SECRET,
                            "Mailcow client secret changed")
            self.assertIs(mailcow.listing, False)
            self.assertIs(mailcow.body, False)
            self.assertTrue(bool(client.identifier and client.secret), "Client credentials are empty")
            self.assertTrue(client.identifier in registration_page and
                            client.secret in registration_page,
                            "Downstream credentials were missing before activation")
            self.assert_secrets_omitted(str(root[1]) + root[2], client.secret, token)
            self.assert_secrets_omitted(str(second_unlock[1]) + second_unlock[2],
                                        code, client.secret, token)
            self.assert_secrets_omitted(str(response[1]) + response[2], code, token)

    def test_install_confirmation_defers_assistant_connection_until_public_verification(self):
        for with_events, service_count in ((False, "four|4"), (True, "five|5")):
            with self.subTest(with_events=with_events), self.wizard(with_events=with_events) as (
                server, browser, code, provider, worker
            ):
                token, _ = self.unlock(browser, code)
                response = browser.request("POST", "/install", {**REGISTRATION_FIELDS, "token": token})
                worker.join(timeout=2)
                self.assertFalse(worker.is_alive())
                self.assertTrue(server.completed)
                self.assertEqual(provider.calls, ["prepare", "check", "install", "start"])
                self.assertEqual(response[0], 200)
                page = Page(response[2])
                self.assert_secrets_omitted(str(response[1]) + response[2], code, token)
                text = " ".join(page.text)
                self.assertRegex(text, rf"(?i)\b(?:{service_count}) services are healthy\b")
                self.assertRegex(
                    text, r"(?i)\b(?:return|go back|check|look)[^.!?]{0,70}\b(?:installer )?terminal\b",
                )
                requirement = re.search(
                    r"(?i)(?=[^.!?]{0,180}\bboth public addresses\b)"
                    r"(?=[^.!?]{0,180}\b(?:verif\w+|pass(?:ed)?)\b)"
                    r"[^.!?]{0,180}\b(?:before (?:you )?connect(?:ing)?|"
                    r"connect only (?:after|once)|do not connect[^.!?]{0,70}\buntil)\b[^.!?]*",
                    text,
                )
                self.assertIsNotNone(requirement, "The browser did not defer connection until both public checks")
                self.assertNotRegex(text, r"(?i)\b(?:you can now connect|connect your assistant now)\b")
                for block in page.text:
                    self.assertNotRegex(
                        block, r"(?i)^\s*(?:Ponsonby|setup|installation)(?: is)? ready(?: to connect)?[.!]?\s*$",
                    )
                self.assertNotIn(f"https://{MCP}/mcp", page.links)
                after_checks = text[requirement.end():]
                self.assertRegex(after_checks, r"(?i)\b(?:consent|(?:approve|allow) access)\b")
                if with_events:
                    self.assertRegex(
                        after_checks, r"(?i)\b(?:to receive notifications[,\s]+approve them|approve notifications)"
                        r"\s+on\s+allow\s+access\b",
                    )
                    self.assertRegex(
                        after_checks, r"(?i)\bsubscribe\s+(?:to\s+notifications\s+)?(?:separately\s+)?"
                        r"(?:for\s+(?:each|every)\s+mailbox|per\s+mailbox)\b",
                    )

    def test_unlock_requires_exact_host_and_same_origin(self):
        with self.wizard(lifetime=2) as (server, browser, code, provider, _):
            for headers in ({"Host": None}, {"Host": "other.example.test"},
                            {"Origin": None}, {"Origin": "http://other.example.test"}):
                with self.subTest(headers=headers):
                    response = browser.request("POST", "/unlock", {"code": code}, headers=headers)
                    self.assert_rejected(response, code)
                    self.assertFalse(Page(response[2]).fields("token"))
            self.unlock(browser, code)
            self.assertFalse(server.completed)
            self.assertEqual(provider.calls, [])

    def test_five_rejections_stop_pairing(self):
        with self.wizard() as (server, browser, code, provider, worker):
            for attempt in range(5):
                with self.subTest(attempt=attempt + 1):
                    response = browser.request("POST", "/unlock", {"code": "incorrect"})
                    self.assert_rejected(response, code)
                    self.assertFalse(Page(response[2]).fields("token"))
            worker.join(timeout=2)
            self.assertFalse(worker.is_alive(), "Five failed unlock attempts did not stop pairing")
            self.assertFalse(server.completed)
            self.assertEqual(provider.calls, [])

    def test_unfinished_pairing_expires(self):
        with self.wizard(lifetime=1) as (server, browser, code, provider, worker):
            self.unlock(browser, code)
            worker.join(timeout=2)
            self.assertFalse(worker.is_alive(), "Wizard did not exit when pairing expired")
            self.assertFalse(server.completed)
            self.assertEqual(provider.calls, [])

    def test_incomplete_request_cannot_extend_wizard_lifetime(self):
        lifetime = 0.45
        tolerance = 0.40
        with self.wizard(lifetime=lifetime) as (server, browser, _, provider, worker):
            with create_connection((browser.hostname, browser.port), timeout=1) as client:
                deadline = monotonic() + lifetime + tolerance
                unfinished_header = f"GET / HTTP/1.1\r\nHost: {browser.authority}\r\nX-Pending: "
                client.sendall(unfinished_header.encode("ascii"))
                while worker.is_alive() and monotonic() < deadline:
                    worker.join(timeout=min(0.05, max(0, deadline - monotonic())))
                    if worker.is_alive():
                        try:
                            client.sendall(b"a")
                        except (BrokenPipeError, ConnectionResetError):
                            worker.join(timeout=max(0, deadline - monotonic()))
                            break
                self.assertFalse(worker.is_alive(), "An incomplete request kept the wizard open")
            self.assertFalse(server.completed)
            self.assertEqual(provider.calls, [])

    def test_incomplete_request_disconnect_leaves_setup_available(self):
        with self.wizard() as (server, browser, code, provider, worker):
            with create_connection((browser.hostname, browser.port), timeout=1) as client:
                partial_request = (
                    "POST /unlock HTTP/1.1\r\n"
                    f"Host: {browser.authority}\r\n"
                    f"Origin: {browser.origin}\r\n"
                    "Content-Type: application/x-www-form-urlencoded\r\n"
                    "Content-Length: 64\r\n\r\ncode="
                )
                client.sendall(partial_request.encode("ascii"))
                worker.join(timeout=0.05)
                # Reset the connection mid-request to exercise an abrupt transport failure.
                client.setsockopt(SOL_SOCKET, SO_LINGER, pack("ii", 1, 0))

            token, _ = self.unlock(browser, code)
            response = browser.request("POST", "/install", {**REGISTRATION_FIELDS, "token": token})
            worker.join(timeout=2)
            self.assertFalse(worker.is_alive(), "Successful setup did not stop the wizard")
            self.assertTrue(server.completed)
            self.assertEqual(provider.calls, ["prepare", "check", "install", "start"])
            self.assert_secrets_omitted(str(response[1]) + response[2], code, token)

    def test_install_rejects_invalid_requests_before_registration(self):
        cases = (
            ("missing host", {}, {"Host": None}, ""),
            ("wrong host", {}, {"Host": "other.example.test"}, ""),
            ("missing origin", {}, {"Origin": None}, ""),
            ("wrong origin", {}, {"Origin": "http://other.example.test"}, ""),
            ("unknown field", {"proxy_network": "other-network"}, {}, ""),
            ("duplicate field", {}, {}, "&saved=on"),
            ("oversized body", {"client_secret": "a" * (16 * 1024 + 1)}, {}, ""),
            ("malformed form encoding", {"client_secret": None}, {}, "&client_secret=fictional%GGsecret"),
            ("wrong media type", {}, {"Content-Type": "text/plain"}, ""),
            ("missing token", {"token": None}, {}, ""),
            ("wrong token", {"token": "invalid-install-token"}, {}, ""),
            ("missing saved confirmation", {"saved": None}, {}, ""),
            ("mailbox address", {"mailbox": REJECTED_MAILBOX_ADDRESS}, {}, ""),
            ("mailbox username", {"username": REJECTED_MAILBOX_ADDRESS}, {}, ""),
            ("mailbox password", {"password": REJECTED_MAILBOX_PASSWORD}, {}, ""),
            ("invalid listing checkbox", {"listing": "true"}, {}, ""),
            ("invalid body checkbox", {"body": "false"}, {}, ""),
            ("malformed new checkbox", {"listing": "on", "search": "true"}, {}, ""),
            ("field search without listing", {"search": "on"}, {}, ""),
            ("mark-read without listing", {"read_state": "on"}, {}, ""),
            ("body search without body", {"listing": "on", "search": "on", "full_text": "on"}, {}, ""),
            ("availability without explicit calendar history", {"availability": "on"}, {}, ""),
            ("task read without explicit calendar history", {"task_read": "on", "create_calendar": "on"}, {}, ""),
            ("task read without calendar creation", {"task_read": "on", "history_unlimited": "on"}, {}, ""),
            ("calendar location without details", {"location": "on", "history_unlimited": "on"}, {}, ""),
            ("calendar write without details", {"calendar_write": "on", "history_unlimited": "on"}, {}, ""),
            ("calendar creation without write", {"details": "on", "create_calendar": "on",
                                                  "history_unlimited": "on"}, {}, ""),
            ("task write without read", {"task_write": "on", "history_unlimited": "on"}, {}, ""),
            ("task deletion without write", {"task_read": "on", "task_delete": "on", "create_calendar": "on",
                                               "history_unlimited": "on"}, {}, ""),
            ("invalid mailcow", {"mailcow": f"https://{MAILCOW}/"}, {}, ""),
            ("wrong redirect", {"redirect": REDIRECT + "/"}, {}, ""),
        )
        for case, fields, headers, body_suffix in cases:
            with self.subTest(case=case), self.wizard(lifetime=1) as (
                server, browser, code, provider, _
            ):
                token, _ = self.unlock(browser, code)
                form = {**REGISTRATION_FIELDS, "token": token, **fields}
                body = urlencode({name: value for name, value in form.items() if value is not None})
                body += body_suffix
                response = browser.request("POST", "/install", raw=body.encode("ascii"),
                                           headers=headers)
                self.assert_rejected(response, code)
                self.assertFalse(server.completed)
                self.assertEqual(len(provider.registrations), 0)
                self.assertNotIn("check", provider.calls)
                self.assertNotIn("install", provider.calls)
                self.assertNotIn("start", provider.calls)

    def test_custom_callback_preserves_non_default_port_and_path_case(self):
        redirect = "https://assistant.example.test:8443/Accounts/MailCallback"
        with self.wizard() as (server, browser, code, provider, worker):
            token, _ = self.unlock(browser, code)
            response = browser.request("POST", "/install", {
                **REGISTRATION_FIELDS, "token": token, "redirect": redirect,
            })
            worker.join(timeout=2)
            self.assertFalse(worker.is_alive(), "Successful custom callback setup did not stop the wizard")
            self.assertTrue(server.completed)
            self.assertEqual(provider.calls, ["prepare", "check", "install", "start"])
            self.assertEqual(len(provider.registrations), 1)
            self.assertEqual(provider.registrations[0][1].redirect, redirect)
            self.assert_secrets_omitted(str(response[1]) + response[2], code, token)

    def test_rejects_noncanonical_custom_callbacks_before_provider_check(self):
        callbacks = (
            "http://assistant.example.test:8443/Accounts/MailCallback",
            "https://Assistant.example.test:8443/Accounts/MailCallback",
            "https://assistant.example.test:443/Accounts/MailCallback",
            "https://assistant.example.test:8443/Accounts/./MailCallback",
            "https://assistant.example.test:8443/Stale/../Accounts/MailCallback",
            "https://assistant.example.test:8443/Accounts/%2e/MailCallback",
            "https://assistant.example.test:8443/Stale/.%2E/Accounts/MailCallback",
        )
        for redirect in callbacks:
            with self.subTest(redirect=redirect), self.wizard(lifetime=1) as (
                server, browser, code, provider, _
            ):
                token, _ = self.unlock(browser, code)
                response = browser.request("POST", "/install", {
                    **REGISTRATION_FIELDS, "token": token, "redirect": redirect,
                })
                self.assert_rejected(response, code)
                self.assertFalse(server.completed)
                self.assertFalse({"check", "install", "start"}.intersection(provider.calls))

    def test_listing_and_body_permissions_are_independent(self):
        for listing, body in ((True, False), (False, True), (True, True)):
            with self.subTest(listing=listing, body=body), self.wizard() as (
                server, browser, code, provider, worker
            ):
                token, _ = self.unlock(browser, code)
                form = {**REGISTRATION_FIELDS, "token": token}
                for name, granted in (("listing", listing), ("body", body)):
                    if granted:
                        form[name] = "on"
                response = browser.request("POST", "/install", form)
                worker.join(timeout=2)
                self.assertTrue(server.completed)
                self.assertEqual(len(provider.registrations), 1)
                mailcow = provider.registrations[0][1]
                self.assertIs(mailcow.listing, listing)
                self.assertIs(mailcow.body, body)
                self.assert_secrets_omitted(str(response[1]) + response[2], code, token)

    def test_operator_can_offer_mail_features_and_keep_others_off(self):
        cases = (
            ({"listing", "body", "search", "full_text", "read_state"}, {}),
            ({"listing", "preview", "search"}, {}),
            ({"archive", "draft_read", "draft_write"},
             {"archive_path": "Private/Projects", "draft_path": "Private/Drafts"}),
        )
        for checked, names in cases:
            with self.subTest(checked=checked), self.wizard() as (
                server, browser, code, provider, worker
            ):
                token, _ = self.unlock(browser, code)
                form = {**REGISTRATION_FIELDS, "token": token, **names,
                        **{name: "on" for name in sorted(checked)}}
                response = browser.request("POST", "/install", form)
                worker.join(timeout=2)
                self.assertFalse(worker.is_alive(), "Successful install did not stop the wizard")
                self.assertTrue(server.completed)
                self.assertEqual(provider.calls, ["prepare", "check", "install", "start"])
                self.assertEqual(len(provider.registrations), 1)
                mailcow = provider.registrations[0][1]
                for name in ("listing", "body"):
                    self.assertIs(getattr(mailcow, name), name in checked)
                for name in ("preview", "search", "full_text", "read_state", "archive", "draft_read", "draft_write"):
                    self.assertIs(getattr(mailcow.limits, name), name in checked)
                for name in ("archive_path", "draft_path"):
                    self.assertEqual(getattr(mailcow.limits, name), names.get(name, PERMISSION_DEFAULTS[name]))
                self.assert_secrets_omitted(str(response[1]) + response[2], code, token)

    def test_task_read_can_create_its_calendar_without_appointment_permissions(self):
        with self.wizard() as (server, browser, code, provider, worker):
            token, _ = self.unlock(browser, code)
            response = browser.request("POST", "/install", {
                **REGISTRATION_FIELDS, "token": token, "task_read": "on",
                "create_calendar": "on", "history_unlimited": "on",
            })
            worker.join(timeout=2)
            self.assertFalse(worker.is_alive(), "Successful install did not stop the wizard")
            self.assertTrue(server.completed)
            self.assertEqual(provider.calls, ["prepare", "check", "install", "start"])
            self.assertEqual(len(provider.registrations), 1)
            limits = provider.registrations[0][1].limits
            for name in ("task_read", "create_calendar", "history_unlimited"):
                self.assertIs(getattr(limits, name), True, name)
            for name in ("availability", "details", "location", "calendar_write", "task_write", "task_delete"):
                self.assertIs(getattr(limits, name), False, name)
            self.assert_secrets_omitted(str(response[1]) + response[2], code, token)

    def test_provider_failure_requires_fresh_token_before_retry(self):
        with self.wizard() as (server, browser, code, provider, worker):
            provider.failed_checks = 1
            token, _ = self.unlock(browser, code)
            original_form = {**REGISTRATION_FIELDS, "token": token}
            failure = browser.request("POST", "/install", original_form)
            self.assertFalse(PROVIDER_DIAGNOSTIC in failure[2] or
                             PROVIDER_DIAGNOSTIC in str(failure[1]),
                             "The browser disclosed the provider error")
            self.assertFalse(server.completed)
            self.assertIn("check", provider.calls)
            self.assertNotIn("install", provider.calls)
            self.assertNotIn("start", provider.calls)
            corrected_token = self.install_token(self.protected_page(failure, code))
            self.assertTrue(corrected_token != token, "Provider failure reused the install token")

            replay = browser.request("POST", "/install", original_form)
            self.assert_rejected(replay, code)
            self.assertEqual(len(provider.registrations), 1)
            self.assertNotIn("start", provider.calls)
            self.assertFalse(server.completed)

            corrected_secret = "fictional-corrected-client-secret+789"
            corrected = {**original_form, "token": corrected_token, "client_secret": corrected_secret}
            response = browser.request("POST", "/install", corrected)
            worker.join(timeout=2)
            self.assertTrue(server.completed)
            self.assertEqual(len(provider.registrations), 2)
            self.assertTrue(provider.registrations[-1][1].client_secret == corrected_secret,
                            "Corrected client secret did not reach enrollment")
            self.assertTrue(provider.calls.index("install") < provider.calls.index("start"))
            self.assertEqual(provider.calls.count("start"), 1)
            self.assert_secrets_omitted(str(response[1]) + response[2],
                                        code, corrected_token, corrected_secret)

    def test_callback_refusal_leaves_all_provider_attempts_available(self):
        with self.wizard() as (server, browser, code, provider, worker):
            provider.refuse_registration = True
            provider.failed_checks = 2
            token, original_page = self.unlock(browser, code)
            refused = browser.request("POST", "/install", {
                **REGISTRATION_FIELDS, "token": token, "redirect": "https://assistant.example.test/InitialCallback",
            })
            self.assertEqual(refused[0], 400)
            self.assertFalse(server.completed)
            self.assertEqual(provider.calls.count("check"), 1)
            self.assertNotIn("install", provider.calls)
            self.assertNotIn("start", provider.calls)
            self.assertNotIn(REGISTRATION_DIAGNOSTIC, str(refused[1]) + refused[2])

            page = self.protected_page(refused, code)
            original_text = set(Page(original_page).text)
            feedback = " ".join(text for text in page.text if text not in original_text)
            self.assertRegex(feedback, r"(?i)\bcallback\b")
            self.assertEqual(len(page.fields("redirect")), 1)
            next_token = self.install_token(page)
            self.assertNotEqual(next_token, token)

            form = {**REGISTRATION_FIELDS, "redirect": "https://assistant.example.test/RegisteredCallback"}
            for expected_checks in (2, 3):
                with self.subTest(checks=expected_checks):
                    failed = browser.request("POST", "/install", {**form, "token": next_token})
                    self.assertFalse(server.completed)
                    self.assertEqual(provider.calls.count("check"), expected_checks)
                    self.assertNotIn("install", provider.calls)
                    self.assertNotIn("start", provider.calls)
                    self.assertNotIn(PROVIDER_DIAGNOSTIC, str(failed[1]) + failed[2])
                    retry_token = self.install_token(self.protected_page(failed, code))
                    self.assertNotEqual(retry_token, next_token)
                    next_token = retry_token

            successful = browser.request("POST", "/install", {**form, "token": next_token})
            worker.join(timeout=2)
            self.assertFalse(worker.is_alive(), "Successful retry did not stop the wizard")
            self.assertTrue(server.completed)
            self.assertEqual(provider.calls.count("check"), 4)
            self.assertEqual(provider.calls[-2:], ["install", "start"])
            self.assertEqual(provider.calls.count("start"), 1)
            self.assert_secrets_omitted(str(successful[1]) + successful[2], code, next_token)

    def test_check_failures_report_each_stage_and_stop_after_three_attempts(self):
        stage_feedback = {
            CheckStage.FILES: r"(?i)\btemporary\b.*\bfiles\b",
            CheckStage.PERMISSIONS: r"(?i)\binbox\b.*\bpermissions\b",
            CheckStage.LOCAL: r"(?i)\blocal(?:\s+setup)?\s+settings\b",
            CheckStage.PROVIDERS: r"(?i)(?=.*\bMailcow\b)(?=.*\bTLS\b)(?=.*\bnetwork\b)",
            None: r"(?i)\bprivate\s+setup\s+container\b",
        }
        for stages in ((CheckStage.FILES, CheckStage.PERMISSIONS, CheckStage.LOCAL),
                       (CheckStage.LOCAL, None, CheckStage.PROVIDERS)):
            with self.subTest(stages=stages), self.wizard(lifetime=10) as (server, browser, code, provider, worker):
                provider.check_failures = [
                    CheckFailed(stage) if stage is not None else
                    SetupError(f"{PROVIDER_DIAGNOSTIC} containing {MAILCOW_CLIENT_SECRET}")
                    for stage in stages
                ]
                token, original_page = self.unlock(browser, code)
                original_text = set(Page(original_page).text)
                used_tokens = set()
                for attempt, stage in enumerate(stages, start=1):
                    with self.subTest(attempt=attempt):
                        used_tokens.add(token)
                        response = browser.request("POST", "/install", {**REGISTRATION_FIELDS, "token": token})
                        self.assertEqual(response[0], 422 if attempt < 3 else 503)
                        page = self.protected_page(response, code)
                        self.assertNotIn(PROVIDER_DIAGNOSTIC, str(response[1]) + response[2])
                        feedback = " ".join(text for text in page.text if text not in original_text)
                        self.assertRegex(feedback, stage_feedback[stage])
                        for other_stage, pattern in stage_feedback.items():
                            if other_stage != stage:
                                self.assertNotRegex(feedback, pattern)
                        if attempt < 3:
                            token = self.install_token(page)
                            self.assertNotIn(token, used_tokens)
                        else:
                            self.assertEqual(page.fields("token"), [])
                            self.assertRegex(feedback, r"(?i)\b(?:three|3)\b.{0,40}\b(?:attempts|checks)\b")
                            self.assertNotRegex(feedback, r"(?i)\b(?:three|3)\s+(?:failed\s+)?(?:Mailcow|provider)\b")
                worker.join(timeout=1)
                self.assertFalse(worker.is_alive(), "Terminal check failure left the wizard accepting requests")
                self.assertFalse(server.completed)
                self.assertEqual(provider.calls, ["prepare", "check", "check", "check", "stop_link"])

    def test_expiry_after_provider_failure_stops_prepared_link_once(self):
        with self.wizard(lifetime=1.5) as (server, browser, code, provider, worker):
            provider.failed_checks = 1
            token, _ = self.unlock(browser, code)
            response = browser.request("POST", "/install", {**REGISTRATION_FIELDS, "token": token})
            self.install_token(self.protected_page(response, code))
            worker.join(timeout=0.1)
            self.assertTrue(worker.is_alive(), "The wizard should still accept corrected credentials")
            self.assertIn("prepare", provider.calls)
            self.assertIn("check", provider.calls)
            self.assertNotIn("stop_link", provider.calls)

            worker.join(timeout=2)
            self.assertFalse(worker.is_alive(), "The wizard did not exit after credentials expired")
            self.assertFalse(server.completed)
            self.assertEqual(provider.calls.count("stop_link"), 1)
            self.assertNotIn("install", provider.calls)
            self.assertNotIn("start", provider.calls)

    def test_terminal_startup_failure_reports_safe_operator_diagnostic(self):
        with self.wizard() as (server, browser, code, provider, worker):
            provider.start_failure = STARTUP_DIAGNOSTIC
            token, _ = self.unlock(browser, code)
            response = browser.request("POST", "/install", {**REGISTRATION_FIELDS, "token": token})
            worker.join(timeout=2)
            self.assertFalse(worker.is_alive(), "Wizard did not stop after a terminal startup error")
            self.assertFalse(server.completed)
            self.assertEqual(provider.calls.count("start"), 1)
            self.assertIsInstance(server.failure, str)
            self.assertTrue(server.failure == STARTUP_DIAGNOSTIC,
                            "The originating terminal did not receive the safe startup diagnosis")
            self.assert_secrets_omitted(server.failure, code, token)
            self.assert_secrets_omitted(str(response[1]) + response[2], code, token)


class RegistrationCheckContract(unittest.TestCase):
    def test_provider_success_requires_exact_receipt(self):
        with TemporaryDirectory() as directory:
            host = Host(
                directory=Path(directory) / "install", project="ponsonby", mcp=MCP, issuer=ISSUER,
                mailcow=MAILCOW, proxy_network="example-proxy", mail_network="example-mail",
                imaps="example-imaps", https="example-https", resolver="example-resolver",
                entrypoint="example-entrypoint", image=LOCAL_IMAGE,
            )
            registration = Registration.generate(host, MailcowRegistration(
                client_id="fictional-mailcow-client", client_secret=MAILCOW_CLIENT_SECRET,
                listing=True, body=True,
            ))
            stack = Mock(spec=["run_private"])
            receipt = b'{"status":"providers-verified"}\n'
            stack.run_private.return_value = receipt
            registration.check(stack)
            stack.run_private.assert_called()
            for output in (b"", receipt[:-1], receipt[:-5], receipt + receipt, receipt + b"extra\n",
                           b"extra\n" + receipt, b'{"status":"local-verified"}\n'):
                with self.subTest(output=output):
                    stack.run_private.reset_mock()
                    stack.run_private.return_value = output
                    with self.assertRaises(SetupError):
                        registration.check(stack)
                    stack.run_private.assert_called()


if __name__ == "__main__":
    unittest.main()
