"""Drive the real enrollment form through a loopback SSH forward."""

from contextlib import contextmanager, nullcontext, suppress
from html.parser import HTMLParser
from http.client import HTTPConnection, HTTPException, IncompleteRead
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
BROWSER_CALL_TIMEOUT = 12
INSTALL_TIMEOUT = 155
CONFIRMATION_POLL_INTERVAL = 0.2
OAUTH_CALLBACK = "https://chatgpt.com/connector_platform_oauth_redirect"
ELEMENT_KEY = "element-6066-11e4-a52e-4f735466cecf"
CONTROL_TYPES = {"text", "password", "url", "email", "checkbox", "radio", "hidden", "select-one"}
WEBDRIVER_RESPONSE_LIMIT = 256 * 1024
WEBDRIVER_TRANSPORT_FAILURE = "browser transport failure"
WEBDRIVER_ERRORS = {
    "no such element", "stale element reference", "element click intercepted",
    "element not interactable", "invalid element state", "no such window",
    "invalid session id", "javascript error",
}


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


class _WebDriverFailure(RehearsalError):
    """A WebDriver failure with a fixed public cause."""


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
    except _WebDriverFailure as error:
        raise RehearsalError(f"{stage} ({error})") from None
    except (OSError, HTTPException):
        raise RehearsalError(f"{stage} ({WEBDRIVER_TRANSPORT_FAILURE})") from None
    except Exception as error:
        if type(error) is RehearsalError and error.args == ("rehearsal interrupted",):
            raise
        raise RehearsalError(f"{stage} (unknown browser failure)") from None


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

    def call(self, method, path, data=None, *, timeout=BROWSER_CALL_TIMEOUT):
        try:
            with _chrome_call_deadline(timeout):
                connection = HTTPConnection("127.0.0.1", self.port, timeout=timeout)
                path = f"/session/{self.session}{path}" if self.session else path
                try:
                    body = json.dumps(data).encode() if data is not None else None
                    connection.request(method, path, body, {"Content-Type": "application/json"})
                    response = connection.getresponse()
                    output = _webdriver_value(response)
                except BaseException:
                    with suppress(Exception):
                        connection.close()
                    raise
                connection.close()
                return output
        except TimeoutError:
            raise TimeoutError from None
        except (OSError, HTTPException):
            raise _WebDriverFailure(WEBDRIVER_TRANSPORT_FAILURE) from None

    def element(self, selector, using="css selector", *, timeout=BROWSER_CALL_TIMEOUT):
        result = self.call("POST", "/element", {"using": using, "value": selector}, timeout=timeout)
        element = result.get(ELEMENT_KEY) if isinstance(result, dict) else None
        if not isinstance(element, str) or not element:
            raise _WebDriverFailure("invalid WebDriver element response")
        return element

    def _element_action(self, element, action, data, *, timeout=BROWSER_CALL_TIMEOUT):
        result = self.call("POST", f"/element/{element}/{action}", data, timeout=timeout)
        if result is not None:
            _raise_webdriver_failure(result, fallback="invalid WebDriver acknowledgement (expected null)")

    def fill(self, name, value):
        field = name if name in {"code", "mailcow", "client_id", "client_secret", "redirect"} else "registration"
        with _browser_operation(f"look up the browser {field} field"):
            element = self.element(f'input[name="{name}"]')
        with _browser_operation(f"clear the browser {field} field"):
            self._element_action(element, "clear", {})
        with _browser_operation(f"type in the browser {field} field"):
            self._element_action(element, "value", {"text": value})

    def click(self, selector, *, using="css selector", timeout=BROWSER_CALL_TIMEOUT, label=None):
        deadline = monotonic() + timeout
        with _browser_operation(f"look up the browser {label}") if label else nullcontext():
            element = self.element(selector, using, timeout=min(BROWSER_CALL_TIMEOUT, _time_left(deadline)))
        with _browser_operation(f"click the browser {label}") if label else nullcontext():
            self._element_action(element, "click", {}, timeout=_time_left(deadline))

    def evaluate(self, script, *, timeout=BROWSER_CALL_TIMEOUT):
        return self.call("POST", "/execute/sync", {"script": script, "args": []}, timeout=timeout)


def _webdriver_value(response):
    # A bounded HTTPResponse.read can return early EOF without raising IncompleteRead.
    declared_length = getattr(response, "length", None)
    if declared_length is not None and declared_length > WEBDRIVER_RESPONSE_LIMIT:
        raise _WebDriverFailure("oversized WebDriver response")
    try:
        body = response.read(WEBDRIVER_RESPONSE_LIMIT + 1)
    except IncompleteRead:
        raise _WebDriverFailure("incomplete WebDriver response") from None
    if declared_length is not None and len(body) != declared_length:
        raise _WebDriverFailure("incomplete WebDriver response")
    if not body:
        raise _WebDriverFailure("empty WebDriver response")
    if len(body) > WEBDRIVER_RESPONSE_LIMIT:
        raise _WebDriverFailure("oversized WebDriver response")
    try:
        envelope = json.loads(body)
    except (ValueError, RecursionError):
        raise _WebDriverFailure("malformed WebDriver response") from None
    if not isinstance(envelope, dict) or "value" not in envelope:
        raise _WebDriverFailure("malformed WebDriver response")
    value = envelope["value"]
    if response.status == 200:
        return value

    _raise_webdriver_failure(value, fallback="unknown WebDriver error")


def _raise_webdriver_failure(value, *, fallback):
    category = value.get("error") if isinstance(value, dict) else None
    if category in ("timeout", "script timeout"):
        raise TimeoutError
    if isinstance(category, str) and category in WEBDRIVER_ERRORS:
        raise _WebDriverFailure(category)
    raise _WebDriverFailure(fallback)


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
                except _WebDriverFailure as error:
                    if error.args != (WEBDRIVER_TRANSPORT_FAILURE,):
                        raise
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
        browser.fill("code", code)
        with _browser_operation("submit the browser unlock form"):
            browser.click('form[action="/unlock"] button[type="submit"], '
                          'form[action="/unlock"] button:not([type]), '
                          'form[action="/unlock"] input[type="submit"]')
        _wait_for_browser_unlock(browser)
        for name, value in registration().items():
            browser.fill(name, value)
        _select_enrollment_checkbox(browser, "saved")
        if allow_recovery_inbox:
            for option in ("listing", "body"):
                _select_enrollment_checkbox(browser, option, must_start_unchecked=True)
        before_install()
        submit_install(browser)


def _read_browser_unlock(browser, *, timeout):
    return browser.evaluate("""
        const form = document.querySelector('form[action="/install"]');
        const token = form?.querySelector('input[type="hidden"][name="token"]:enabled');
        const protectedForm = form?.method === 'post' && form.action === location.origin + '/install'
          && token?.form === form && Boolean(token.value.trim());
        const status = performance.getEntriesByType('navigation')[0]?.responseStatus;
        return {url: location.href, ready: document.readyState === 'complete',
          status: Number.isInteger(status) && status >= 100 && status <= 599 ? status : null,
          form: protectedForm};
    """, timeout=timeout)


def _wait_for_browser_unlock(browser):
    deadline = monotonic() + BROWSER_CALL_TIMEOUT
    with _browser_timeout("wait for the protected browser enrollment form after unlock"):
        while True:
            remaining = _time_left(deadline)
            with _browser_operation("read the browser unlock document"):
                observation = _read_browser_unlock(browser, timeout=remaining)
                _time_left(deadline)
            unexpected = "unexpected browser unlock document"
            fields = {"url": str, "ready": bool, "form": bool}
            require(isinstance(observation, dict) and all(
                isinstance(observation.get(name), kind) for name, kind in fields.items()
            ) and "status" in observation, f"{unexpected} (invalid observation)")
            status = observation["status"]
            require(status is None or (type(status) is int and 100 <= status <= 599),
                    f"{unexpected} (invalid HTTP response status)")
            url = observation["url"]
            require(url in (SETUP_URL, UNLOCK_URL), f"{unexpected} (unexpected location)")
            if status is not None and status != 200:
                raise RehearsalError(f"browser unlock refused (HTTP {status})")
            if url == UNLOCK_URL and observation["ready"]:
                require(status == 200, f"{unexpected} (HTTP response status unavailable)")
                require(observation["form"], f"{unexpected} (missing protected install form)")
                return
            # Chrome can acknowledge the click while the old document is still active.
            sleep(min(CONFIRMATION_POLL_INTERVAL, _time_left(deadline)))


def _select_enrollment_checkbox(browser, name, *, must_start_unchecked=False):
    label = f"{name} checkbox"
    selector = f'input[type="checkbox"][name="{name}"]'
    script = f"return document.querySelector({json.dumps(selector)})?.checked ?? null;"
    read_stage = f"read the browser {label}"
    with _browser_operation(read_stage):
        checked = browser.evaluate(script)
    require(isinstance(checked, bool), f"{read_stage} (unknown checkbox state)")
    if must_start_unchecked:
        require(not checked, f"{read_stage} (already checked)")
    if not checked:
        browser.click(selector, label=label)
    confirm_stage = f"confirm the browser {label}"
    with _browser_operation(confirm_stage):
        checked = browser.evaluate(script)
    require(isinstance(checked, bool), f"{confirm_stage} (unknown checkbox state)")
    require(checked, f"{confirm_stage} (still unchecked)")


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
