"""Offline checks for the guided installer confirmation contract."""

from concurrent.futures import ThreadPoolExecutor
import contextlib
from dataclasses import dataclass
import io
import math
from pathlib import Path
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


if __name__ == "__main__":
    unittest.main()
