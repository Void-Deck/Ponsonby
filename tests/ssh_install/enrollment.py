"""Drive the real enrollment form through a loopback SSH forward."""

from contextlib import contextmanager
from html.parser import HTMLParser
from http.client import HTTPConnection, HTTPException
import json
from pathlib import Path
import secrets
import socket
import subprocess
from time import monotonic, sleep
from urllib.parse import urlencode

from ssh_session import RehearsalError, SETUP_URL, require, running

FORM_ORIGIN = SETUP_URL.rstrip("/")
OAUTH_CALLBACK = "https://chatgpt.com/connector_platform_oauth_redirect"
ELEMENT_KEY = "element-6066-11e4-a52e-4f735466cecf"


class Form(HTMLParser):
    def __init__(self, body):
        super().__init__()
        self.action = None
        self.fields = {}
        self.feed(body.decode("utf-8"))

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "form" and attributes.get("method", "").lower() == "post":
            self.action = attributes.get("action")
        if tag == "input" and attributes.get("name"):
            self.fields[attributes["name"]] = attributes.get("value", "")


class EnrollmentHTTP:
    def __init__(self):
        self.cookie = None

    def request(self, path, fields=None, *, origin=FORM_ORIGIN, host="127.0.0.1:8766",
                send_cookie=True):
        connection = HTTPConnection("127.0.0.1", 8766, timeout=150 if path == "/install" else 4)
        try:
            method = "GET" if fields is None else "POST"
            connection.putrequest(method, path, skip_host=True)
            connection.putheader("Host", host)
            if self.cookie and send_cookie:
                connection.putheader("Cookie", self.cookie)
            if fields is None:
                connection.endheaders()
            else:
                body = urlencode(fields).encode()
                connection.putheader("Origin", origin)
                connection.putheader("Content-Type", "application/x-www-form-urlencoded")
                connection.putheader("Content-Length", str(len(body)))
                connection.endheaders(body)
            response = connection.getresponse()
            cookie = response.getheader("Set-Cookie")
            if cookie:
                self.cookie = cookie.split(";", 1)[0]
            return response.status, response.getheader("Location"), response.read(256 * 1024)
        except (OSError, HTTPException):
            raise RehearsalError(f"exchange setup HTTP at {path}") from None
        finally:
            connection.close()

    def navigate(self, response, stage):
        status, location, body = response
        if status == 303:
            require(location == "/", stage)
            status, _, body = self.request("/")
        require(status == 200, stage)
        return Form(body)


def wait_for_setup(connection):
    deadline = monotonic() + 12
    while monotonic() < deadline:
        require(connection.poll() is None, "keep pinned SSH tunnel open")
        try:
            status, _, body = EnrollmentHTTP().request("/")
        except RehearsalError:
            sleep(0.2)
            continue
        page = Form(body)
        require(status == 200 and page.action == "/unlock" and "code" in page.fields,
                "read code-entry form through the SSH tunnel")
        require("client_secret" not in page.fields, "keep enrollment form private before unlock")
        return
    raise RehearsalError("reach code-entry form through the SSH tunnel")


def registration():
    return {
        "mailcow": "mail.example.org",
        "client_id": "fictional-mailcow-client",
        "client_secret": secrets.token_urlsafe(32),
        "redirect": OAUTH_CALLBACK,
    }


def enroll_http(code, before_install):
    browser = EnrollmentHTTP()
    unlock = {"code": code}
    status, _, body = browser.request("/unlock", unlock, origin="http://foreign.invalid")
    require(status < 500 and "token" not in Form(body).fields,
            "refuse unlock from a different origin")
    status, _, body = browser.request("/unlock", unlock, host="foreign.invalid")
    require(status < 500 and "token" not in Form(body).fields,
            "refuse unlock with a different host")
    form = browser.navigate(browser.request("/unlock", unlock), "unlock once with the correct code")
    fields = registration() | {"saved": "on"}
    token = form.fields.get("token")
    require(form.action == "/install" and token and fields.keys() <= form.fields.keys(),
            "read protected registration fields and CSRF token")
    status, _, body = browser.request("/unlock", unlock)
    require(status < 500 and "token" not in Form(body).fields, "refuse to reuse the one-time code")
    status, _, _ = browser.request("/install", fields | {"token": "wrong-token"})
    require(status < 500, "handle an invalid CSRF token")
    before_install()
    status, _, _ = browser.request("/install", fields | {"token": token},
                                   origin="http://foreign.invalid")
    require(status < 500, "handle install from a different origin")
    before_install()
    status, location, body = browser.request("/install", fields | {"token": token})
    require(code.encode() not in body and token.encode() not in body,
            "omit code and CSRF token after enrollment")
    require(status in (200, 303), "accept the valid enrollment form")
    if status == 303:
        require(location == "/", "keep enrollment redirect on the loopback origin")


class Chrome:
    def __init__(self, port):
        self.port = port
        self.session = None

    def call(self, method, path, data=None, *, timeout=12):
        connection = HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        path = f"/session/{self.session}{path}" if self.session else path
        try:
            body = json.dumps(data).encode() if data is not None else None
            connection.request(method, path, body, {"Content-Type": "application/json"})
            response = connection.getresponse()
            output = json.loads(response.read(256 * 1024))["value"]
            require(response.status == 200, "operate the headless browser")
            return output
        finally:
            connection.close()

    def element(self, selector):
        return self.call("POST", "/element", {"using": "css selector", "value": selector})[ELEMENT_KEY]

    def fill(self, name, value):
        element = self.element(f'input[name="{name}"]')
        self.call("POST", f"/element/{element}/clear", {})
        self.call("POST", f"/element/{element}/value", {"text": value})

    def click(self, selector, *, timeout=12):
        element = self.element(selector)
        self.call("POST", f"/element/{element}/click", {}, timeout=timeout)


@contextmanager
def chrome(profile):
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        port = reserved.getsockname()[1]
    command = ["chromedriver", f"--port={port}", "--allowed-ips=127.0.0.1"]
    with running(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                 stderr=subprocess.DEVNULL) as driver:
        browser = Chrome(port)
        deadline = monotonic() + 12
        while monotonic() < deadline:
            require(driver.poll() is None, "start local ChromeDriver")
            try:
                if browser.call("GET", "/status", timeout=1)["ready"]:
                    break
            except OSError:
                pass
            sleep(0.2)
        else:
            raise RehearsalError("start local ChromeDriver")
        options = ["--headless", "--disable-background-networking", "--no-first-run",
                   f"--user-data-dir={profile}", "--disable-dev-shm-usage"]
        browser.session = browser.call("POST", "/session", {"capabilities": {
            "alwaysMatch": {"browserName": "chrome", "goog:chromeOptions": {"args": options}},
        }}, timeout=30)["sessionId"]
        try:
            browser.call("POST", "/timeouts", {"pageLoad": 150000})
            yield browser
        finally:
            browser.call("DELETE", "", timeout=10)


def enroll_chrome(profile: Path, code, before_install):
    with chrome(profile) as browser:
        browser.call("POST", "/url", {"url": SETUP_URL})
        browser.fill("code", code)
        browser.click('form[action="/unlock"] button[type="submit"], '
                      'form[action="/unlock"] button:not([type]), '
                      'form[action="/unlock"] input[type="submit"]')
        require(browser.call("GET", "/url").startswith(SETUP_URL),
                "keep unlocked enrollment on the loopback origin")
        for name, value in registration().items():
            browser.fill(name, value)
        browser.click('input[name="saved"]')
        before_install()
        browser.click('form[action="/install"] button[type="submit"], '
                      'form[action="/install"] button:not([type]), '
                      'form[action="/install"] input[type="submit"]', timeout=155)
        require(browser.call("GET", "/url").startswith(SETUP_URL),
                "keep completed enrollment on the loopback origin")
        completed = browser.call("POST", "/execute/sync", {"script":
            "return document.querySelector('form[action=\"/install\"]') === null"
            " && document.body.innerText.trim().length > 0;", "args": []})
        require(completed, "replace the enrollment form with confirmation")
