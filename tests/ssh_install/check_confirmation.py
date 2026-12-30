"""Offline checks for the guided installer confirmation contract."""

from concurrent.futures import ThreadPoolExecutor
import contextlib
from dataclasses import dataclass
from http import HTTPStatus
from http.client import HTTPResponse
import io
import json
import math
from pathlib import Path
import re
import socket
import sys
from threading import Event
from time import monotonic
import unittest
from unittest.mock import Mock, patch
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import enrollment
from ssh_session import RehearsalError, SETUP_URL


UNLOCK_URL = SETUP_URL + "unlock"
INSTALL_URL = SETUP_URL + "install"
CONFIRMATION_SECONDS = 155
PRIVATE_HTML = "<p>fixture-private-html</p>"
PRIVATE_INPUT = "fixture-private-input"
PRIVATE_URL = "http://127.0.0.1:9876/install?code=fixture-private-code"
PRIVATE_TIMEOUT = "/session/fixture-session/element/fixture-element"
PRIVATE_RESPONSE_HEADER = b"X-Fixture: fixture-private-header\r\n"
SUCCESSFUL_MUTATION = b'{"value":null}'


@dataclass(frozen=True)
class Page:
    url: str = INSTALL_URL
    ready: bool = True
    form: bool = False
    status: int | None = None
    alerts: tuple[str, ...] = ()
    invalid: tuple[str, ...] = ()
    text: str = "All four services are healthy"

    def snapshot(self):
        return {
            "url": self.url,
            "ready": self.ready,
            "form": self.form,
            "submitted": urlsplit(self.url).path == "/install",
            "status": self.status,
            "alerts": list(self.alerts),
            "invalid": list(self.invalid),
            "text": self.text,
        }


class Clock:
    def __init__(self):
        self.now = 1000.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        if not math.isfinite(seconds) or seconds < 0:
            raise AssertionError("invalid delay")
        self.now += seconds


class ScheduledBrowser:
    """Expose each document according to virtual navigation and command timing."""

    def __init__(
        self,
        *,
        click_seconds=0.25,
        click_error=None,
        ready_at=0,
        pending_page=Page(url=UNLOCK_URL, form=True, text=""),
        final_page=Page(),
        block_reads=False,
        ignore_read_timeout=False,
    ):
        self.clock = Clock()
        self.click_seconds = click_seconds
        self.click_error = click_error
        self.ready_at = ready_at
        self.pending_page = pending_page
        self.final_page = final_page
        self.block_reads = block_reads
        self.ignore_read_timeout = ignore_read_timeout
        self.submissions = 0
        self.submitted_at = None
        self.read_starts = []
        self.snapshots = []

    @property
    def elapsed(self):
        return self.clock.now - self.submitted_at

    def wait_for_reply(self, seconds, timeout):
        if not math.isfinite(timeout) or timeout <= 0:
            raise AssertionError("browser commands require a finite positive timeout")
        if seconds > timeout:
            self.clock.sleep(timeout)
            raise TimeoutError(PRIVATE_TIMEOUT)
        self.clock.sleep(seconds)

    def click(self, selector, *, using=None, timeout=12):
        self.submissions += 1
        if self.submissions != 1:
            raise AssertionError("the wizard submitted more than once")
        self.submitted_at = self.clock.now
        self.wait_for_reply(self.click_seconds, timeout)
        if self.click_error is not None:
            raise self.click_error

    def call(self, method, path, *, timeout=12):
        if (method, path) != ("GET", "/url"):
            raise AssertionError("unexpected confirmation request")
        return self.read_page(timeout).url

    def evaluate(self, script, *, timeout=12):
        page = self.read_page(timeout)
        self.snapshots.append(page)
        return page.snapshot()

    def read_page(self, timeout):
        if self.submitted_at is None:
            return self.pending_page

        self.read_starts.append(self.elapsed)
        if self.block_reads and self.elapsed < self.ready_at:
            seconds = self.ready_at - self.elapsed
        else:
            seconds = 0.25
        if self.ignore_read_timeout:
            self.clock.sleep(seconds)
        else:
            self.wait_for_reply(seconds, timeout)
        if self.elapsed < self.ready_at:
            return self.pending_page
        return self.final_page


class MissingLocationBrowser(ScheduledBrowser):
    def evaluate(self, script, *, timeout=12):
        snapshot = super().evaluate(script, timeout=timeout)
        del snapshot["url"]
        return snapshot


def assert_redacted(test, diagnostics):
    for private_fragment in (
        "fixture-session",
        "fixture-element",
        "fixture-private-html",
        "fixture-private-input",
        "fixture-private-code",
    ):
        test.assertNotIn(private_fragment, diagnostics)


class ConfirmationTests(unittest.TestCase):
    def submit(self, browser):
        with patch.multiple(
            enrollment,
            monotonic=browser.clock.monotonic,
            sleep=browser.clock.sleep,
        ):
            return enrollment.submit_install(browser)

    def assert_confirmation_fails(self, browser, *, timed_out_operation=None):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            with self.assertRaises(RehearsalError) as raised:
                self.submit(browser)
        message = str(raised.exception)
        if timed_out_operation == "submit":
            self.assertRegex(message.lower(), r"submi(?:t|ssion)")
        if timed_out_operation == "confirm":
            self.assertIn("confirm", message.lower())
        if timed_out_operation is not None:
            self.assertRegex(message.lower(), r"time|deadline")
        assert_redacted(self, message + output.getvalue())
        self.assertEqual(browser.submissions, 1)

    def assert_no_expired_reads(self, browser):
        self.assertTrue(
            all(start < CONFIRMATION_SECONDS for start in browser.read_starts),
            "started a browser read after the confirmation deadline",
        )

    def test_early_click_reply_allows_a_slow_confirmation_read(self):
        for click_seconds, ready_at in ((0.25, 28), (140, 154)):
            with self.subTest(click_seconds=click_seconds, ready_at=ready_at):
                browser = ScheduledBrowser(
                    click_seconds=click_seconds, ready_at=ready_at, block_reads=True
                )

                self.assertIsNone(self.submit(browser))
                self.assertEqual(browser.submissions, 1)
                self.assertGreaterEqual(browser.elapsed, ready_at)
                self.assertLess(browser.elapsed, CONFIRMATION_SECONDS)
                self.assertIn(browser.final_page, browser.snapshots)

    def test_valid_prior_form_settles_without_resubmission(self):
        browser = ScheduledBrowser(ready_at=4)

        self.assertIsNone(self.submit(browser))
        self.assertEqual(browser.submissions, 1)
        self.assertLess(browser.read_starts[0], browser.ready_at)
        self.assertIn(browser.final_page, browser.snapshots)

    def test_incomplete_install_document_can_settle(self):
        for form in (False, True):
            with self.subTest(form=form):
                browser = ScheduledBrowser(
                    ready_at=4, pending_page=Page(ready=False, form=form, text="")
                )

                self.assertIsNone(self.submit(browser))
                self.assertEqual(browser.submissions, 1)
                self.assertIn(browser.pending_page, browser.snapshots)
                self.assertIn(browser.final_page, browser.snapshots)

    def test_snapshot_without_document_location_fails_closed(self):
        self.assert_confirmation_fails(MissingLocationBrowser())

    def test_final_page_must_confirm_the_expected_install(self):
        rejected_pages = {
            "wrong origin": Page(url=PRIVATE_URL),
            "wrong path": Page(url=SETUP_URL),
            "error status": Page(status=503, text=Page().text + PRIVATE_HTML),
            "returned form": Page(form=True),
            "wrong service count": Page(text="All three services are healthy"),
            "error page": Page(alerts=(PRIVATE_INPUT,), text=PRIVATE_HTML),
        }
        for problem, page in rejected_pages.items():
            with self.subTest(problem=problem):
                self.assert_confirmation_fails(ScheduledBrowser(final_page=page))

    def test_invalid_prior_form_fails_without_waiting_for_success(self):
        browser = ScheduledBrowser(
            ready_at=40,
            pending_page=Page(url=UNLOCK_URL, form=True, invalid=("password",), text=PRIVATE_HTML),
        )

        self.assert_confirmation_fails(browser)
        self.assertLess(browser.elapsed, browser.ready_at)

    def test_click_failure_is_redacted_and_stops_confirmation(self):
        for error_type in (RehearsalError, RuntimeError):
            with self.subTest(error_type=error_type.__name__):
                browser = ScheduledBrowser(click_error=error_type(PRIVATE_INPUT))

                self.assert_confirmation_fails(browser)
                self.assertEqual(browser.read_starts, [])

    def test_submission_timeout_is_redacted_and_stops_confirmation(self):
        browser = ScheduledBrowser(click_seconds=160)

        self.assert_confirmation_fails(browser, timed_out_operation="submit")
        self.assertEqual(browser.read_starts, [])
        self.assertLessEqual(browser.elapsed, CONFIRMATION_SECONDS)

    def test_confirmation_uses_only_time_left_after_submission(self):
        browser = ScheduledBrowser(click_seconds=148, ready_at=160, block_reads=True)

        self.assert_confirmation_fails(browser, timed_out_operation="confirm")
        self.assertTrue(browser.read_starts)
        self.assertLessEqual(browser.elapsed, CONFIRMATION_SECONDS)
        self.assert_no_expired_reads(browser)

    def test_successful_reply_arriving_after_deadline_is_rejected(self):
        browser = ScheduledBrowser(
            click_seconds=148,
            ready_at=156,
            block_reads=True,
            ignore_read_timeout=True,
        )

        self.assert_confirmation_fails(browser, timed_out_operation="confirm")
        self.assertGreater(browser.elapsed, CONFIRMATION_SECONDS)
        self.assert_no_expired_reads(browser)


def send_webdriver_reply(listener, first_chunk, delayed_chunks, stop):
    connection, _ = listener.accept()
    with connection, connection.makefile("rb") as request:
        connection.settimeout(2)
        if not request.readline(2048).startswith(b"GET /status HTTP/"):
            raise AssertionError("unexpected WebDriver request")
        for line in request:
            if line == b"\r\n":
                break
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):
            connection.sendall(first_chunk)
            for chunk in delayed_chunks:
                if stop.wait(0.1):
                    return
                connection.sendall(chunk)


class BrowserCommandDeadlineTests(unittest.TestCase):
    def test_total_timeout_includes_streaming_headers_and_body(self):
        body = b'{"value":{"ready":true}}'
        first_chunk = (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            + f"Content-Length: {len(body)}\r\n".encode("ascii")
            + b"X-Fixture: "
        )
        body_chunks = tuple(body[index : index + 5] for index in range(0, len(body), 5))
        cases = {
            "slow headers": (b"x",) * 16 + (b"\r\n\r\n" + body,),
            "slow headers and body": (b"x",) * 3 + (b"\r\n\r\n",) + body_chunks,
        }
        timeout = 0.75
        for phase, chunks in cases.items():
            with (
                self.subTest(phase=phase),
                socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener,
                ThreadPoolExecutor(max_workers=1) as peer,
            ):
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
                listener.settimeout(2)
                stop = Event()
                serve = peer.submit(send_webdriver_reply, listener, first_chunk, chunks, stop)
                try:
                    started = monotonic()
                    with self.assertRaises(TimeoutError):
                        enrollment.Chrome(listener.getsockname()[1]).call(
                            "GET", "/status", timeout=timeout
                        )
                    elapsed = monotonic() - started
                    self.assertLess(elapsed, timeout + 0.75)
                finally:
                    stop.set()
                    serve.result()


class RunningDriver:
    def poll(self):
        return None


class SessionBrowser:
    def __init__(self, *, startup_error=None, close_error_type=TimeoutError):
        self.startup_error = startup_error
        self.close_error_type = close_error_type
        self.session_attempts = 0
        self.close_timeouts = []

    def call(self, method, path, data=None, *, timeout=12):
        if (method, path) == ("GET", "/status"):
            return {"ready": True}
        if (method, path) == ("POST", "/session"):
            self.session_attempts += 1
            if self.startup_error is not None:
                raise self.startup_error
            return {"sessionId": "fictional"}
        if method == "POST" and path.endswith("/timeouts"):
            return None
        if method == "DELETE":
            self.close_timeouts.append(timeout)
            raise self.close_error_type(PRIVATE_TIMEOUT)
        raise AssertionError("unexpected session request")


class BrowserLifecycleTests(unittest.TestCase):
    @contextlib.contextmanager
    def scripted_driver(self, browser):
        with (
            patch.object(enrollment, "Chrome", return_value=browser),
            patch.object(enrollment, "running", return_value=contextlib.nullcontext(RunningDriver())),
        ):
            yield

    def test_startup_runtime_error_has_a_safe_diagnostic(self):
        browser = SessionBrowser(startup_error=RuntimeError(PRIVATE_INPUT))
        output = io.StringIO()
        with (
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(output),
            self.scripted_driver(browser),
            self.assertRaises(RehearsalError) as raised,
        ):
            with enrollment.chrome(Path("fictional-profile")):
                self.fail("failed startup entered the browser session")

        self.assertGreater(browser.session_attempts, 0)
        message = str(raised.exception)
        self.assertRegex(message.lower(), r"start|launch|initiali[sz]|open|session")
        assert_redacted(self, message + output.getvalue())

    def test_close_failure_is_bounded_and_preserves_a_prior_failure(self):
        prior_failure = RehearsalError("Previous check failed")
        cases = (
            (TimeoutError, None),
            (TimeoutError, prior_failure),
            (RuntimeError, prior_failure),
        )
        for close_error_type, body_failure in cases:
            with self.subTest(
                close_error=close_error_type.__name__, has_prior_failure=body_failure is not None
            ):
                browser = SessionBrowser(close_error_type=close_error_type)
                output = io.StringIO()
                with (
                    contextlib.redirect_stdout(output),
                    contextlib.redirect_stderr(output),
                    self.scripted_driver(browser),
                    self.assertRaises(RehearsalError) as raised,
                ):
                    with enrollment.chrome(Path("fictional-profile")):
                        if body_failure is not None:
                            raise body_failure

                self.assertEqual(len(browser.close_timeouts), 1)
                timeout = browser.close_timeouts[0]
                self.assertTrue(math.isfinite(timeout) and 0 < timeout <= 12)
                message = str(raised.exception)
                assert_redacted(self, message + output.getvalue())
                if body_failure is None:
                    self.assertRegex(message.lower(), r"clos|shutdown")
                    self.assertRegex(message.lower(), r"time|deadline")
                else:
                    self.assertEqual(message, str(prior_failure))

    def test_unlock_navigation_runtime_error_stops_before_install(self):
        browser = Mock(spec_set=ScheduledBrowser)
        browser.call.side_effect = RuntimeError(PRIVATE_INPUT)
        before_install = Mock()
        output = io.StringIO()
        with (
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(output),
            patch.object(enrollment, "chrome", return_value=contextlib.nullcontext(browser)),
            self.assertRaises(RehearsalError) as raised,
        ):
            enrollment.enroll_chrome(Path("fictional-profile"), PRIVATE_INPUT, before_install)

        self.assertEqual(browser.call.call_args.args[:2], ("POST", "/url"))
        browser.click.assert_not_called()
        before_install.assert_not_called()
        message = str(raised.exception)
        self.assertRegex(message.lower(), r"unlock|navigat|load|open|setup")
        assert_redacted(self, message + output.getvalue())


REGISTRATION_FIELDS = ("mailcow", "client_id", "client_secret", "redirect")
REGISTRATION_CHECKBOXES = ("saved", "listing", "body")
REGISTRATION_VALUES = {
    name: f"fixture-private-input-{name}" for name in REGISTRATION_FIELDS
}
PRIVATE_DRIVER_DETAIL = f"{PRIVATE_URL}\n::error::{PRIVATE_HTML} {PRIVATE_TIMEOUT}"
WEBDRIVER_ELEMENT = "element-6066-11e4-a52e-4f735466cecf"
FIELD_SELECTOR = re.compile(
    r"""(?:(?:\bname\s*=|\bgetElementsByName\s*\()\s*(?:\\*['"])?|fixture-node-)"""
    r"(mailcow|client_id|client_secret|redirect|saved|listing|body)\b"
)


def unlock_page(**changes):
    return {"ready": True, "status": 200, "form": True, "url": UNLOCK_URL} | changes


def driver_error(category):
    return {"error": category, "message": PRIVATE_DRIVER_DETAIL, "stacktrace": PRIVATE_TIMEOUT}


@dataclass(frozen=True)
class ReplyFraming:
    headers_and_body: bytes

    @classmethod
    def fixed_length(cls, payload, *, declared_length=None):
        size = len(payload) if declared_length is None else declared_length
        content_length = f"Content-Length: {size}\r\n".encode("ascii")
        return cls(content_length + PRIVATE_RESPONSE_HEADER + b"\r\n" + payload)

    @classmethod
    def chunked(cls, chunks):
        encoded = b"".join(
            f"{len(chunk):X}\r\n".encode("ascii") + chunk + b"\r\n" for chunk in chunks
        )
        headers = b"Transfer-Encoding: chunked\r\n" + PRIVATE_RESPONSE_HEADER
        return cls(headers + b"\r\n" + encoded + b"0\r\n\r\n")


@dataclass(frozen=True)
class ReplySocket:
    wire: bytes

    def makefile(self, mode):
        return io.BytesIO(self.wire)


class EnrollmentDriver:
    """Answer WebDriver requests for the unlock and registration documents."""

    def __init__(
        self,
        *,
        page=None,
        pending_page=None,
        ready_after=0,
        failed_operation=None,
        failure=None,
        failure_status=400,
        stays_unchecked=None,
        framed_replies=None,
    ):
        self.clock = Clock()
        self.page = unlock_page() if page is None else page
        self.starting_page = unlock_page(url=SETUP_URL, form=False)
        self.pending_page = self.starting_page if pending_page is None else pending_page
        self.ready_after = ready_after
        self.failed_operation = failed_operation
        self.failure = failure
        self.failure_status = failure_status
        self.stays_unchecked = stays_unchecked
        self.framed_replies = {} if framed_replies is None else framed_replies
        self.continued_at = None
        self.continue_clicks = 0
        self.session_closes = 0
        self.read_starts = []
        self.reads = []
        self.unlock_operations = []
        self.operations = []
        self.interactions = []
        self.checked = set()
        self.install_steps = []

    @property
    def elapsed(self):
        return self.clock.now - self.continued_at

    def connect(self, host, port=None, timeout=12, source_address=None, blocksize=8192):
        connection = Mock()

        def request(method, url, body=None, headers=None, *, encode_chunked=False):
            data = json.loads(body) if body else {}
            status, value = self.reply(method, url, data, timeout)
            if isinstance(value, ReplyFraming):
                framing = value
            else:
                payload = value if isinstance(value, bytes) else json.dumps({"value": value}).encode()
                framing = ReplyFraming.fixed_length(payload)
            status_line = f"HTTP/1.1 {status} {HTTPStatus(status).phrase}\r\n".encode("ascii")
            response = HTTPResponse(ReplySocket(status_line + framing.headers_and_body), method=method)
            response.begin()
            connection.getresponse.return_value = response

        connection.request.side_effect = request
        return connection

    def reply(self, method, path, data, timeout):
        command = re.sub(r"^/session/[^/]+(?=/|$)", "", path)
        if (method, command) == ("GET", "/status"):
            return 200, {"ready": True}
        if (method, command) == ("POST", "/session"):
            return 200, {"sessionId": "fixture-session", "capabilities": {}}
        if method == "DELETE" and command == "":
            self.session_closes += 1
            return 200, None
        if (method, command) in {("POST", "/timeouts"), ("POST", "/url")}:
            return 200, None
        if (method, command) == ("GET", "/url"):
            return 200, self.document().get("url", UNLOCK_URL)
        if (method, command) == ("POST", "/execute/sync"):
            field = FIELD_SELECTOR.search(data["script"] + str(data.get("args", [])))
            if field and field[1] in REGISTRATION_CHECKBOXES:
                name = field[1]
                operation = "confirm" if ("click", name) in self.operations else "read"
                return self.interact((operation, name), name in self.checked)
            return self.observe_unlock(timeout)
        if (method, command) == ("POST", "/element"):
            field = FIELD_SELECTOR.search(data["value"])
            if field:
                name = field[1]
                return self.interact(("lookup", name), {WEBDRIVER_ELEMENT: f"fixture-node-{name}"})
            if self.continued_at is None:
                name = "code" if "code" in data["value"] else "continue"
                return 200, {WEBDRIVER_ELEMENT: f"fixture-node-{name}"}
        match = re.fullmatch(r"/element/fixture-node-([a-z_]+)/(clear|value|click)", command)
        if method == "POST" and match:
            name, operation = match.groups()
            if name == "continue" and operation == "click":
                self.continue_clicks += 1
                if self.continued_at is None:
                    self.continued_at = self.clock.now
            if name in ("continue", "code"):
                self.unlock_operations.append((operation, name))
                return self.interaction_reply((operation, name), None)
            if operation == "click" and name != self.stays_unchecked:
                self.checked.add(name)
            return self.interact((operation, name), None)
        raise AssertionError("unexpected WebDriver request in the enrollment fixture")

    def document(self):
        if self.continued_at is None:
            return self.starting_page
        return self.pending_page if self.elapsed < self.ready_after else self.page

    def observe_unlock(self, timeout):
        if self.continued_at is None:
            return 200, self.starting_page
        self.read_starts.append(self.elapsed)
        if self.failed_operation == ("observe", "unlock") and isinstance(self.failure, TimeoutError):
            self.clock.sleep(timeout)
            raise self.failure
        self.clock.sleep(min(0.125, timeout))
        document = self.document()
        self.reads.append(document)
        return self.interaction_reply(("observe", "unlock"), document)

    def interact(self, operation, result):
        self.operations.append(operation)
        self.interactions.append((operation, self.elapsed))
        return self.interaction_reply(operation, result)

    def interaction_reply(self, operation, result):
        if operation == self.failed_operation:
            return self.failure_status, self.failure
        return 200, self.framed_replies.get(operation, result)


class EnrollmentTests(unittest.TestCase):
    def enroll(self, driver, *, allow_recovery_inbox=False):
        with (
            patch.object(enrollment, "HTTPConnection", side_effect=driver.connect),
            patch.object(enrollment, "running", return_value=contextlib.nullcontext(RunningDriver())),
            patch.object(enrollment, "registration", return_value=REGISTRATION_VALUES.copy()),
            patch.object(enrollment, "submit_install", side_effect=lambda _: driver.install_steps.append("submit")),
            patch.multiple(enrollment, monotonic=driver.clock.monotonic, sleep=driver.clock.sleep),
        ):
            enrollment.enroll_chrome(
                Path("fictional-profile"),
                PRIVATE_INPUT,
                lambda: driver.install_steps.append("before install"),
                allow_recovery_inbox=allow_recovery_inbox,
            )

    def assert_enrollment_fails(
        self, driver, *, allow_recovery_inbox=False, expected_continue_clicks=1
    ):
        output = io.StringIO()
        with (
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(output),
            self.assertRaises(RehearsalError) as raised,
        ):
            self.enroll(driver, allow_recovery_inbox=allow_recovery_inbox)
        message = str(raised.exception)
        diagnostics = message + output.getvalue()
        assert_redacted(self, diagnostics)
        self.assertNotIn("http://", diagnostics)
        self.assertNotIn("::error::", diagnostics)
        self.assertNotIn("fixture-private-header", diagnostics)
        self.assertNotIn(SUCCESSFUL_MUTATION.decode("ascii"), diagnostics)
        self.assertLess(len(message), 512)
        self.assertEqual(driver.continue_clicks, expected_continue_clicks)
        self.assertEqual(driver.session_closes, 1)
        self.assertEqual(driver.install_steps, [])
        return message.lower()

    def test_complete_registration_submits_once(self):
        for recovery in (False, True):
            with self.subTest(recovery=recovery):
                driver = EnrollmentDriver()
                self.enroll(driver, allow_recovery_inbox=recovery)
                self.assertIn(driver.page, driver.reads)
                self.assertEqual(driver.continue_clicks, 1)
                self.assertEqual(driver.session_closes, 1)
                self.assertEqual(driver.install_steps, ["before install", "submit"])
                self.assertCountEqual(
                    [name for operation, name in driver.operations if operation == "value"],
                    REGISTRATION_FIELDS,
                )
                self.assertEqual(
                    driver.checked, set(REGISTRATION_CHECKBOXES if recovery else ("saved",))
                )

    def test_early_continue_allows_the_starting_page_and_loading_unlock_to_settle(self):
        for pending in (
            unlock_page(url=SETUP_URL, form=False),
            unlock_page(ready=False, form=False, status=None),
        ):
            with self.subTest(loading_target=pending["url"] == UNLOCK_URL):
                driver = EnrollmentDriver(pending_page=pending, ready_after=2)
                self.enroll(driver)
                self.assertIn(pending, driver.reads)
                self.assertIn(driver.page, driver.reads)
                self.assertTrue(driver.interactions)
                self.assertGreaterEqual(driver.interactions[0][1], driver.ready_after)
                self.assertEqual(driver.continue_clicks, 1)
                self.assertEqual(driver.install_steps, ["before install", "submit"])

    def test_unlock_distinguishes_a_browser_read_timeout_from_navigation_waiting(self):
        unreadable = EnrollmentDriver(
            failed_operation=("observe", "unlock"), failure=TimeoutError(PRIVATE_TIMEOUT)
        )
        read_message = self.assert_enrollment_fails(unreadable)
        self.assertIn("unlock", read_message)
        self.assertRegex(read_message, r"\b(?:observ\w*|read\w*|inspect\w*)\b")
        self.assertRegex(read_message, r"time(?:d )?out|deadline")
        self.assertTrue(unreadable.read_starts)
        self.assertEqual(unreadable.reads, [])
        self.assertLessEqual(unreadable.elapsed, 12)
        self.assertEqual(unreadable.operations, [])

        for pending in (
            unlock_page(url=SETUP_URL, form=False),
            unlock_page(ready=False, form=False, status=None),
        ):
            with self.subTest(loading_target=pending["url"] == UNLOCK_URL):
                driver = EnrollmentDriver(pending_page=pending, ready_after=30)
                wait_message = self.assert_enrollment_fails(driver)
                self.assertIn("unlock", wait_message)
                self.assertRegex(wait_message, r"wait|navigat|settle|load|transition")
                self.assertRegex(wait_message, r"time(?:d )?out|deadline")
                self.assertNotEqual(wait_message, read_message)
                self.assertTrue(driver.reads)
                self.assertTrue(all(page == pending for page in driver.reads))
                self.assertTrue(all(started_at < 12 for started_at in driver.read_starts))
                self.assertLessEqual(driver.elapsed, 12)
                self.assertEqual(driver.operations, [])

    def test_unlock_refuses_finished_errors_unexpected_pages_and_unusable_evidence(self):
        examples = (
            (unlock_page(status=403), r"403|refus|reject|deni|forbid"),
            (unlock_page(status=503), r"503|status|refus|reject|fail"),
            (unlock_page(status=201), r"201|status|refus|unexpected"),
            (unlock_page(status=None), r"status|evidence|unexpected|document"),
            (unlock_page(status="200"), r"status|evidence|unexpected|document"),
            (unlock_page(form=False), r"form|evidence|unexpected|document"),
            (unlock_page(url=INSTALL_URL), r"location|unexpected|document"),
            (unlock_page(url=UNLOCK_URL + "?code=fixture-private-code"), r"location|unexpected|document"),
            (unlock_page(url=PRIVATE_URL), r"location|origin|unexpected|document"),
            (unlock_page(url=PRIVATE_URL, ready=False, status=None), r"location|origin|unexpected|document"),
            ({"ready": True, "form": True, "status": 200}, r"location|evidence|unexpected|document"),
        )
        for index, (page, category) in enumerate(examples):
            with self.subTest(example=index):
                driver = EnrollmentDriver(page=page)
                message = self.assert_enrollment_fails(driver)
                self.assertIn("unlock", message)
                self.assertRegex(message, category)
                self.assertLess(driver.elapsed, 2)
                self.assertEqual(driver.operations, [])

    def test_unlock_observation_driver_failure_stops_before_registration(self):
        driver = EnrollmentDriver(
            failed_operation=("observe", "unlock"),
            failure=driver_error("timeout"),
            failure_status=500,
        )
        message = self.assert_enrollment_fails(driver)
        self.assertIn("unlock", message)
        self.assertRegex(message, r"observ|read|inspect")
        self.assertRegex(message, r"time(?:d )?out")
        self.assertEqual(driver.operations, [])

    def test_each_registration_field_reports_lookup_clear_and_type_failures(self):
        operations = (
            ("lookup", r"lookup|look up|find|locat", "no such element"),
            ("clear", r"clear", "stale element reference"),
            ("value", r"typ|enter|fill", "element not interactable"),
        )
        for field in REGISTRATION_FIELDS:
            for operation, phase, category in operations:
                with self.subTest(field=field, operation=operation):
                    driver = EnrollmentDriver(
                        failed_operation=(operation, field), failure=driver_error(category)
                    )
                    message = self.assert_enrollment_fails(driver)
                    self.assertRegex(message, field.replace("_", "[_ -]"))
                    self.assertRegex(message, phase)
                    self.assertIn(category, message)
                    self.assertEqual(driver.operations[-1], (operation, field))
                    self.assertEqual(driver.operations.count((operation, field)), 1)

    def test_mutating_browser_commands_refuse_contradictory_http_success(self):
        commands = (
            ("value", "code", r"typ|enter|fill", r"code|unlock"),
            ("click", "continue", r"click|submit", r"continue|unlock|setup|code"),
            ("clear", "mailcow", r"clear", r"mailcow"),
            ("value", "client_secret", r"typ|enter|fill", r"client[_ -]secret"),
            ("click", "saved", r"click|select", r"saved"),
        )
        responses = (
            ("driver error in success", driver_error("stale element reference")),
            ("non-null boolean value", False),
            ("missing value envelope", b'{"message":"fixture-private-input"}'),
        )
        for operation, field, phase, identity in commands:
            for problem, response in responses:
                with self.subTest(operation=operation, field=field, problem=problem):
                    failed_command = (operation, field)
                    driver = EnrollmentDriver(
                        failed_operation=failed_command, failure=response, failure_status=200
                    )
                    message = self.assert_enrollment_fails(
                        driver, expected_continue_clicks=0 if field == "code" else 1
                    )
                    self.assertRegex(message, phase)
                    self.assertRegex(message, identity)
                    self.assertRegex(
                        message,
                        r"malformed|unexpected|invalid|unknown|non-null|protocol|stale element reference",
                    )
                    if field in ("continue", "code"):
                        self.assertEqual(driver.unlock_operations[-1], failed_command)
                        self.assertEqual(driver.unlock_operations.count(failed_command), 1)
                        self.assertEqual(driver.operations, [])
                    else:
                        self.assertEqual(driver.operations[-1], failed_command)
                        self.assertEqual(driver.operations.count(failed_command), 1)

    def test_short_http_response_cannot_succeed_with_a_complete_json_prefix(self):
        operation = ("clear", "mailcow")
        reply = ReplyFraming.fixed_length(
            SUCCESSFUL_MUTATION, declared_length=len(SUCCESSFUL_MUTATION) + 16
        )
        driver = EnrollmentDriver(framed_replies={operation: reply})
        message = self.assert_enrollment_fails(driver)
        self.assertIn("clear", message)
        self.assertIn("mailcow", message)
        self.assertRegex(message, r"incomplete|truncat|short|premature|ended before|content.length")
        self.assertEqual(driver.operations[-1], operation)
        self.assertEqual(driver.operations.count(operation), 1)

    def test_complete_fixed_length_and_chunked_replies_preserve_install(self):
        operation = ("clear", "mailcow")
        replies = (
            ("fixed length", ReplyFraming.fixed_length(SUCCESSFUL_MUTATION)),
            ("chunked", ReplyFraming.chunked((b'{"val', b'ue":null}'))),
        )
        for framing, reply in replies:
            with self.subTest(framing=framing):
                driver = EnrollmentDriver(framed_replies={operation: reply})
                self.enroll(driver)
                self.assertEqual(driver.operations.count(operation), 1)
                self.assertEqual(driver.continue_clicks, 1)
                self.assertEqual(driver.session_closes, 1)
                self.assertEqual(driver.install_steps, ["before install", "submit"])

    def test_checkbox_driver_failures_identify_operation_and_choice(self):
        examples = (
            ("saved", "read", r"read|inspect|check", "stale element reference"),
            ("saved", "lookup", r"lookup|look up|find|locat", "no such element"),
            ("saved", "click", r"click|select", "element click intercepted"),
            ("saved", "confirm", r"confirm|verif|recheck", "timeout"),
            ("listing", "click", r"click|select", "element click intercepted"),
            ("body", "confirm", r"confirm|verif|recheck", "timeout"),
        )
        for field, operation, phase, category in examples:
            with self.subTest(field=field, operation=operation):
                driver = EnrollmentDriver(
                    failed_operation=(operation, field), failure=driver_error(category)
                )
                message = self.assert_enrollment_fails(driver, allow_recovery_inbox=True)
                self.assertIn(field, message)
                self.assertRegex(message, phase)
                if category == "timeout":
                    self.assertRegex(message, r"time(?:d )?out")
                else:
                    self.assertIn(category, message)
                self.assertEqual(driver.operations[-1], (operation, field))
                self.assertLessEqual(driver.operations.count(("click", field)), 1)

    def test_unconfirmed_saved_checkbox_prevents_install_without_a_second_click(self):
        driver = EnrollmentDriver(stays_unchecked="saved")
        message = self.assert_enrollment_fails(driver)
        self.assertIn("saved", message)
        self.assertRegex(message, r"confirm|verif|recheck|unset|unchecked")
        self.assertEqual(driver.operations.count(("click", "saved")), 1)

    def test_unknown_and_malformed_driver_errors_use_a_bounded_safe_diagnostic(self):
        oversized = driver_error("stale element reference")
        oversized["message"] += "x" * (300 * 1024)
        failures = (
            driver_error("::error::fixture-private-input"),
            b'{"value":"fixture-private-html"',
            oversized,
        )
        for index, failure in enumerate(failures):
            with self.subTest(example=index):
                driver = EnrollmentDriver(
                    failed_operation=("clear", "client_secret"), failure=failure
                )
                message = self.assert_enrollment_fails(driver)
                self.assertRegex(message, r"client[_ -]secret")
                self.assertIn("clear", message)
                self.assertRegex(
                    message,
                    r"unknown|unavailable|unrecognized|malformed|invalid|too (?:large|long)|size|limit",
                )
                self.assertEqual(driver.operations.count(("clear", "client_secret")), 1)

if __name__ == "__main__":
    unittest.main()
