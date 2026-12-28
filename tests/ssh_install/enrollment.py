"""Drive the real enrollment form through a loopback SSH forward."""

from contextlib import contextmanager
from html.parser import HTMLParser
from http.client import HTTPConnection, HTTPException
import json
from math import isfinite
import re
from pathlib import Path
import secrets
import signal
import socket
import subprocess
from time import monotonic, sleep
from urllib.parse import urlencode

from ssh_session import RehearsalError, SETUP_URL, require, running

FORM_ORIGIN = SETUP_URL.rstrip("/")
UNLOCK_URL = f"{FORM_ORIGIN}/unlock"
INSTALL_URL = f"{FORM_ORIGIN}/install"
INSTALL_TIMEOUT = 155
CONFIRMATION_POLL_INTERVAL = 0.2
OAUTH_CALLBACK = "https://chatgpt.com/connector_platform_oauth_redirect"
ELEMENT_KEY = "element-6066-11e4-a52e-4f735466cecf"
CONTROL_TYPES = {"text", "password", "url", "email", "checkbox", "radio", "hidden", "select-one"}


class Form(HTMLParser):
    def __init__(self, body):
        super().__init__()
        self.action = None
        self.fields = {}
        self.text = []
        self.hidden = []
        self.feed(body.decode("utf-8"))

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if self.hidden:
            if tag == self.hidden[-1]:
                self.hidden.append(tag)
            return
        if tag in {"script", "style", "template"} or "hidden" in attributes:
            if tag not in {"input", "img", "br", "hr", "link", "meta"}:
                self.hidden.append(tag)
            return
        if tag == "form" and attributes.get("method", "").lower() == "post":
            self.action = attributes.get("action")
        if tag == "input" and attributes.get("name"):
            self.fields[attributes["name"]] = attributes.get("value", "")


    def handle_endtag(self, tag):
        if self.hidden and self.hidden[-1] == tag:
            self.hidden.pop()

    def handle_data(self, text):
        if not self.hidden and text.strip():
            self.text.append(text.strip())


def confirm_healthy_services(text, *, with_events):
    count = r"(?:five|5)" if with_events else r"(?:four|4)"
    require(re.search(rf"\b{count}\s+services\s+are\s+healthy\b", text, re.I),
            "display the installed healthy service count in the browser")
    if with_events:
        approval = re.search(
            r"\b(?:to\s+receive\s+notifications[,\s]+approve\s+them|approve\s+notifications)"
            r"\s+on\s+allow\s+access\b", text, re.I,
        )
        require(approval, "explain notification approval on Allow access")
        subscription = re.search(
            r"\bsubscribe\s+(?:to\s+notifications\s+)?(?:separately\s+)?"
            r"(?:for\s+(?:each|every)\s+mailbox|per\s+mailbox)\b",
            text[approval.end():], re.I,
        )
        require(subscription, "advise a separate notification subscription for each mailbox")


def enrollment_failure(before, after, *, browser_status=None):
    feedback = " ".join(line for line in after if line.strip() not in before).casefold()
    for pattern, stage in (
        (r"\bmailcow server name\.\s+use a separate dns name\b",
         "validate the Mailcow server name in the enrollment form"),
        (r"\btemporary setup files\b", "stage temporary enrollment files"),
        (r"\binitial inbox permissions\b", "validate initial inbox permissions"),
        (r"\blocal settings\b", "verify local setup settings"),
        (r"\bprivate setup container\b", "start or check the private setup container"),
        (r"\btls certificates and private network\b", "check Mailcow provider connectivity or trust"),
        (r"\b(?:could not|failed to|unable to) (?:start|launch)\b|\b(?:startup|start-up) failed\b",
         "start services after enrollment"),
        (r"\b(?:provider|imaps|tls|certificate|handshake|resolve|dns)\b|mailcow.{0,30}connect",
         "check Mailcow provider connectivity or trust"),
        (r"\b(?:callback|redirect|client id|client secret|required field|validation|correct the)\b",
         "validate enrollment fields"),
        (r"\b(?:refus(?:ed|al)|forbidden|expired|denied|invalid token|invalid origin)\b",
         "authorize enrollment submission"),
    ):
        if re.search(pattern, feedback):
            break
    else:
        stage = "receive enrollment confirmation without a recognized failure stage"
    if type(browser_status) is int and 400 <= browser_status <= 599:
        return f"{stage} (HTTP {browser_status})"
    return stage


class EnrollmentHTTP:
    def request(self, path, fields=None, *, origin=FORM_ORIGIN, host="127.0.0.1:8766"):
        connection = HTTPConnection("127.0.0.1", 8766, timeout=150 if path == "/install" else 4)
        try:
            method = "GET" if fields is None else "POST"
            connection.putrequest(method, path, skip_host=True)
            connection.putheader("Host", host)
            if fields is None:
                connection.endheaders()
            else:
                body = urlencode(fields).encode()
                connection.putheader("Origin", origin)
                connection.putheader("Content-Type", "application/x-www-form-urlencoded")
                connection.putheader("Content-Length", str(len(body)))
                connection.endheaders(body)
            response = connection.getresponse()
            return response.status, response.read(256 * 1024)
        except (OSError, HTTPException):
            raise RehearsalError(f"exchange setup HTTP at {path}") from None
        finally:
            connection.close()

def wait_for_setup(connection):
    deadline = monotonic() + 12
    while monotonic() < deadline:
        require(connection.poll() is None, "keep pinned SSH tunnel open")
        try:
            status, body = EnrollmentHTTP().request("/")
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
    status, body = browser.request("/unlock", unlock, origin="http://foreign.invalid")
    require(status < 500 and "token" not in Form(body).fields,
            "refuse unlock from a different origin")
    status, body = browser.request("/unlock", unlock, host="foreign.invalid")
    require(status < 500 and "token" not in Form(body).fields,
            "refuse unlock with a different host")
    status, body = browser.request("/unlock", unlock)
    require(status == 200, "unlock once with the correct code")
    form = Form(body)
    fields = registration() | {"saved": "on"}
    token = form.fields.get("token")
    require(form.action == "/install" and token and fields.keys() <= form.fields.keys(),
            "read protected registration fields and CSRF token")
    status, body = browser.request("/unlock", unlock)
    require(status < 500 and "token" not in Form(body).fields, "refuse to reuse the one-time code")
    status, _ = browser.request("/install", fields | {"token": "wrong-token"})
    require(status < 500, "handle an invalid CSRF token")
    before_install()
    status, _ = browser.request("/install", fields | {"token": token},
                                   origin="http://foreign.invalid")
    require(status < 500, "handle install from a different origin")
    before_install()
    status, body = browser.request("/install", fields | {"token": token})
    require(code.encode() not in body and token.encode() not in body,
            "omit code and CSRF token after enrollment")
    confirmation = Form(body)
    if status != 200 or confirmation.action == "/install":
        raise RehearsalError(enrollment_failure(set(form.text), confirmation.text))
    confirm_healthy_services(" ".join(confirmation.text), with_events=True)


def _time_left(deadline):
    seconds = deadline - monotonic()
    if seconds <= 0:
        raise TimeoutError
    return seconds


@contextmanager
def _browser_timeout(stage):
    try:
        yield
    except TimeoutError:
        raise RehearsalError(f"{stage} timed out") from None


@contextmanager
def _browser_transport_failure(stage):
    try:
        yield
    except TimeoutError:
        raise
    except Exception as error:
        if type(error) is RehearsalError and error.args == ("rehearsal interrupted",):
            raise
        raise RehearsalError(stage) from None


@contextmanager
def _browser_operation(stage):
    with _browser_timeout(stage), _browser_transport_failure(stage):
        yield


@contextmanager
def _chrome_call_deadline(timeout):
    require(isfinite(timeout) and timeout > 0, "use a positive browser call deadline")
    require(signal.getitimer(signal.ITIMER_REAL) == (0, 0),
            "start the browser call with no active real-time timer")
    handler = signal.getsignal(signal.SIGALRM)
    require(handler is not None, "preserve the prior browser timer handler")
    deadline = monotonic() + timeout

    def expired(_signum, _frame):
        raise TimeoutError

    try:
        signal.signal(signal.SIGALRM, expired)
        signal.setitimer(signal.ITIMER_REAL, _time_left(deadline))
        yield
        _time_left(deadline)
    finally:
        try:
            signal.setitimer(signal.ITIMER_REAL, 0)
        finally:
            signal.signal(signal.SIGALRM, handler)


class Chrome:
    def __init__(self, port):
        self.port = port
        self.session = None

    def call(self, method, path, data=None, *, timeout=12):
        with _chrome_call_deadline(timeout):
            connection = HTTPConnection("127.0.0.1", self.port, timeout=timeout)
            path = f"/session/{self.session}{path}" if self.session else path
            try:
                body = json.dumps(data).encode() if data is not None else None
                connection.request(method, path, body, {"Content-Type": "application/json"})
                response = connection.getresponse()
                output = json.loads(response.read(256 * 1024))["value"]
                if (response.status != 200 and isinstance(output, dict)
                        and output.get("error") in ("timeout", "script timeout")):
                    raise TimeoutError
                require(response.status == 200, "operate the headless browser")
                return output
            finally:
                connection.close()

    def element(self, selector, using="css selector", *, timeout=12):
        return self.call("POST", "/element", {"using": using, "value": selector},
                         timeout=timeout)[ELEMENT_KEY]

    def fill(self, name, value):
        element = self.element(f'input[name="{name}"]')
        self.call("POST", f"/element/{element}/clear", {})
        self.call("POST", f"/element/{element}/value", {"text": value})

    def click(self, selector, *, using="css selector", timeout=12):
        deadline = monotonic() + timeout
        element = self.element(selector, using, timeout=min(12, _time_left(deadline)))
        self.call("POST", f"/element/{element}/click", {}, timeout=_time_left(deadline))

    def evaluate(self, script, *, timeout=12):
        return self.call("POST", "/execute/sync", {"script": script, "args": []}, timeout=timeout)


@contextmanager
def _chrome_driver(command):
    prior_failure = None
    started = False
    try:
        with running(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL) as driver:
            started = True
            try:
                yield driver
            except BaseException as error:
                prior_failure = error
                raise
    except Exception as error:
        if prior_failure is not None:
            raise prior_failure from None
        stage = "close the headless browser" if started else "start the headless browser"
        if isinstance(error, (TimeoutError, subprocess.TimeoutExpired)):
            raise RehearsalError(f"{stage} timed out") from None
        raise RehearsalError(stage) from None


@contextmanager
def chrome(profile):
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        port = reserved.getsockname()[1]
    command = ["chromedriver", f"--port={port}", "--allowed-ips=127.0.0.1"]
    with _chrome_driver(command) as driver:
        browser = Chrome(port)
        deadline = monotonic() + 12
        while monotonic() < deadline:
            require(driver.poll() is None, "start local ChromeDriver")
            stage = "read local ChromeDriver status"
            with _browser_operation(stage):
                try:
                    status = browser.call("GET", "/status", timeout=1)
                except OSError:
                    pass
                else:
                    require(isinstance(status, dict) and isinstance(status.get("ready"), bool), stage)
                    if status["ready"]:
                        break
            sleep(0.2)
        else:
            raise RehearsalError("start local ChromeDriver timed out")
        options = ["--headless", "--disable-background-networking", "--no-first-run",
                   f"--user-data-dir={profile}", "--disable-dev-shm-usage"]
        stage = "create the headless browser session"
        with _browser_operation(stage):
            session = browser.call("POST", "/session", {"capabilities": {
                "alwaysMatch": {"browserName": "chrome", "goog:chromeOptions": {"args": options}},
            }}, timeout=30)
            require(isinstance(session, dict) and isinstance(session.get("sessionId"), str)
                    and session["sessionId"], stage)
            browser.session = session["sessionId"]
        failed = True
        try:
            with _browser_operation("configure the headless browser session"):
                browser.call("POST", "/timeouts", {"pageLoad": 150000})
            yield browser
            failed = False
        finally:
            try:
                with _browser_operation("close the headless browser"):
                    deadline = monotonic() + 10
                    browser.call("DELETE", "", timeout=_time_left(deadline))
                    _time_left(deadline)
            except RehearsalError:
                # A session close error must not hide a prior enrollment diagnosis.
                if not failed:
                    raise


def enroll_chrome(profile: Path, code, before_install, *, allow_recovery_inbox=False):
    with chrome(profile) as browser:
        with _browser_operation("open the browser setup page"):
            browser.call("POST", "/url", {"url": SETUP_URL})
        with _browser_operation("unlock the browser setup form"):
            browser.fill("code", code)
            browser.click('form[action="/unlock"] button[type="submit"], '
                          'form[action="/unlock"] button:not([type]), '
                          'form[action="/unlock"] input[type="submit"]')
            url = browser.call("GET", "/url")
        require(isinstance(url, str) and url.startswith(SETUP_URL),
                "keep unlocked enrollment on the loopback origin")
        details = registration()
        stage = "fill the browser enrollment form"
        with _browser_operation(stage):
            for name, value in details.items():
                browser.fill(name, value)
            saved = 'input[name="saved"]'
            script = "return document.querySelector('input[name=saved]').checked;"
            checked = browser.evaluate(script)
            require(isinstance(checked, bool), stage)
            if not checked:
                browser.click(saved)
            checked = browser.evaluate(script)
        require(checked is True, "confirm the fictional assistant registration was saved")
        if allow_recovery_inbox:
            with _browser_operation("approve inbox listing and message text for the recovery fixture"):
                for option in ("listing", "body"):
                    selector = f'input[type="checkbox"][name="{option}"]'
                    read_checked = f"return document.querySelector({json.dumps(selector)})?.checked;"
                    require(browser.evaluate(read_checked) is False, "confirm the inbox options start unchecked")
                    browser.click(selector)
                    require(browser.evaluate(read_checked) is True, "confirm the fixture inbox option was selected")
        before_install()
        submit_install(browser)


def _read_confirmation(browser, *, timeout):
    return browser.evaluate("""
        const form = document.querySelector('form[action="/install"]');
        const submitted = location.pathname === '/install';
        const responseStatus = submitted ? performance.getEntriesByType('navigation')[0]?.responseStatus : null;
        const status = Number.isInteger(responseStatus) && responseStatus >= 400 && responseStatus <= 599
          ? responseStatus : null;
        const alerts = submitted ? Array.from(document.querySelectorAll(
            '[role="alert"], [aria-live="assertive"], .error, .alert-error'))
          .filter(node => node.getClientRects().length > 0)
          .map(node => node.innerText ?? '') : [];
        const ready = document.readyState === 'complete';
        const text = submitted && ready && !form ? (document.body?.innerText ?? '') : '';
        return {url: location.href, ready,
          form: Boolean(form), submitted, status, alerts,
          invalid: form && !submitted ? Array.from(form.elements).filter(
            field => field.willValidate && !field.validity.valid).map(field => field.type) : [],
          text};
    """, timeout=timeout)


def _validate_confirmation(confirmation):
    stage = "read a valid browser confirmation document"
    fields = {"url": str, "ready": bool, "form": bool, "alerts": list, "invalid": list, "text": str}
    require(isinstance(confirmation, dict) and all(
        isinstance(confirmation.get(name), kind) for name, kind in fields.items()
    ) and "status" in confirmation, stage)
    status = confirmation["status"]
    require(status is None or (type(status) is int and 400 <= status <= 599), stage)
    require(all(isinstance(item, str) for name in ("alerts", "invalid") for item in confirmation[name]), stage)


def submit_install(browser):
    """Submit the filled form once and verify confirmation before the shared deadline."""
    control = ('//form[@action="/install"]//*['
               '(self::button and contains(normalize-space(.), "Verify and start")) or '
               '(self::input and @type="submit" and contains(@value, "Verify and start"))]')
    started = monotonic()
    deadline = started + INSTALL_TIMEOUT
    with _browser_operation("submit the Verify and start browser form"):
        browser.click(control, using="xpath", timeout=_time_left(deadline))
        _time_left(deadline)
    submitted_at = monotonic()

    max_url_read = 0.0
    max_dom_read = 0.0
    with _browser_timeout("wait for browser installation confirmation"):
        while True:
            url_started = monotonic()
            with _browser_transport_failure("read the browser confirmation URL"):
                url = browser.call("GET", "/url", timeout=_time_left(deadline))
            max_url_read = max(max_url_read, monotonic() - url_started)
            _time_left(deadline)
            require(url in (UNLOCK_URL, INSTALL_URL), "keep enrollment on the expected loopback page")
            dom_started = monotonic()
            with _browser_transport_failure("read the browser confirmation document"):
                confirmation = _read_confirmation(browser, timeout=_time_left(deadline))
            max_dom_read = max(max_dom_read, monotonic() - dom_started)
            _time_left(deadline)
            _validate_confirmation(confirmation)
            document_url = confirmation["url"]
            require(document_url in (UNLOCK_URL, INSTALL_URL), "keep enrollment on the expected loopback page")

            if document_url == INSTALL_URL:
                if confirmation["status"] is not None or (confirmation["ready"] and confirmation["form"]):
                    raise RehearsalError(enrollment_failure(
                        set(), confirmation["alerts"], browser_status=confirmation["status"]))
                if confirmation["ready"]:
                    try:
                        confirm_healthy_services(confirmation["text"], with_events=False)
                    except RehearsalError:
                        if confirmation["alerts"]:
                            raise RehearsalError(enrollment_failure(set(), confirmation["alerts"])) from None
                        raise
                    _time_left(deadline)
                    print(
                        f"Browser enrollment seconds submit={submitted_at - started:.3f} "
                        f"confirmation={monotonic() - submitted_at:.3f} "
                        f"max_url_read={max_url_read:.3f} max_dom_read={max_dom_read:.3f}",
                        flush=True,
                    )
                    return
            else:
                require(confirmation["form"], "find the pending enrollment form")
                invalid = confirmation["invalid"]
                if invalid:
                    counts = {kind: invalid.count(kind) for kind in CONTROL_TYPES if kind in invalid}
                    summary = ", ".join(f"{kind}={min(99, counts[kind])}" for kind in sorted(counts))
                    raise RehearsalError(f"browser validity rejected controls ({summary or 'other'})")

            # An acknowledged click can leave a valid old form or a document still loading.
            sleep(min(CONFIRMATION_POLL_INTERVAL, _time_left(deadline)))
