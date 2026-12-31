"""Exercise installed-upgrade diagnostics with a local pipe and fictional data."""

import errno
import io
import os
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

# Isolated Python mode leaves the script directory off the import path.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from protocol import (
    PeerFailure,
    PeerOutcome,
    ReaderLifecycleError,
    ReaderLifetime,
    ReaderOutcome,
)
from rehearsal_diagnostics import (
    Operation,
    Rehearsal,
    rehearsal_case,
    rehearsal_cleanup,
    rehearsal_operation,
    report_failure,
)


class RehearsalDiagnosticsTests(unittest.TestCase):
    def assert_report(self, rehearsal, failure, expected):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            report_failure(rehearsal, failure)
        self.assertFalse(stdout.getvalue(), "The report wrote to stdout")
        self.assertTrue(
            stderr.getvalue() == expected,
            f"Expected stderr to contain exactly this report\n{expected}",
        )

    def test_closed_pipe_reports_the_inner_reader_phase(self):
        receiver, sender = os.pipe()
        os.close(receiver)
        transport_failure = None
        try:
            with rehearsal_case("fresh"), rehearsal_operation(Operation.READER_STARTUP):
                with rehearsal_operation(Operation.READER_EXCHANGE):
                    try:
                        os.write(sender, b"fictional request")
                    except BrokenPipeError as failure:
                        transport_failure = failure
                        raise
        except BrokenPipeError as failure:
            self.assertIs(failure, transport_failure)
            self.assertEqual(failure.errno, errno.EPIPE)
            self.assert_report(
                Rehearsal.MAILBOX_CONSENT,
                failure,
                "FAIL rehearsal=mailbox-consent scenario=fresh "
                "operation=reader phase=exchange outcome=broken-pipe\n",
            )
        else:
            self.fail("The write with no receiver did not propagate a broken pipe")
        finally:
            os.close(sender)

        self.assert_report(
            Rehearsal.MAILBOX_CONSENT,
            BrokenPipeError("a separate failure"),
            "FAIL rehearsal=mailbox-consent scenario=preflight "
            "operation=fixture phase=preflight outcome=broken-pipe\n",
        )

    def test_successful_inner_operation_leaves_the_outer_phase(self):
        failure = BrokenPipeError("fictional startup failure")
        with self.assertRaises(BrokenPipeError) as raised:
            with rehearsal_case("fresh"), rehearsal_operation(Operation.READER_STARTUP):
                with rehearsal_operation(Operation.READER_EXCHANGE):
                    pass
                raise failure
        self.assertIs(raised.exception, failure)
        self.assert_report(
            Rehearsal.MAILBOX_CONSENT,
            raised.exception,
            "FAIL rehearsal=mailbox-consent scenario=fresh "
            "operation=reader phase=startup outcome=broken-pipe\n",
        )

    def test_unrecognized_case_and_exception_use_fixed_labels(self):
        fictional_details = "/fictional/mailbox/state reader@example.invalid"
        private_error_type = type(f"Private record {fictional_details}", (RuntimeError,), {})
        failure = private_error_type(f"fictional exception text\n{fictional_details}")
        failure.exit_status = 42
        try:
            with rehearsal_case(f"unrecognized case\n{fictional_details}"):
                raise failure
        except RuntimeError as raised:
            self.assertIs(raised, failure)
            self.assert_report(
                Rehearsal.ACCOUNT_CALENDAR,
                raised,
                "FAIL rehearsal=account-calendar scenario=unknown "
                "operation=fixture phase=scenario outcome=check-failed\n",
            )
        else:
            self.fail("The unrecognized case suppressed the original exception")

    def test_reader_lifecycle_reports_only_observed_exit_status(self):
        observations = (
            (
                Operation.READER_STARTUP,
                ReaderOutcome.EXITED,
                -15,
                "phase=startup outcome=reader-exited exit-status=-15",
            ),
            (
                Operation.READER_STARTUP,
                ReaderOutcome.LISTENER_TIMEOUT,
                None,
                "phase=startup outcome=listener-timeout",
            ),
            (
                Operation.READER_STARTUP,
                ReaderOutcome.EXITED,
                None,
                "phase=startup outcome=reader-exited",
            ),
            (
                Operation.READER_SHUTDOWN,
                ReaderOutcome.NOT_RUNNING,
                None,
                "phase=shutdown outcome=reader-not-running",
            ),
            (
                Operation.READER_SHUTDOWN,
                ReaderOutcome.ABNORMAL_SHUTDOWN,
                19,
                "phase=shutdown outcome=abnormal-shutdown exit-status=19",
            ),
        )
        for operation, outcome, exit_status, expected in observations:
            with self.subTest(outcome=outcome):
                failure = ReaderLifecycleError(
                    "fictional reader detail at /fictional/reader/state",
                    outcome,
                    exit_status=exit_status,
                )
                with self.assertRaises(ReaderLifecycleError) as raised:
                    with rehearsal_operation(operation):
                        raise failure
                self.assertIs(raised.exception, failure)
                self.assert_report(
                    Rehearsal.LIVE_EVENTS,
                    raised.exception,
                    f"FAIL rehearsal=live-events scenario=preflight operation=reader {expected}\n",
                )

    def test_cleanup_failure_keeps_the_primary_transport_error(self):
        primary_failure = BrokenPipeError("fictional shutdown failure")

        def cleanup():
            raise RuntimeError("fictional cleanup failed at /fictional/mailbox/state")

        with self.assertRaises(BrokenPipeError) as raised:
            with rehearsal_cleanup(cleanup, Operation.READER_CLEANUP):
                with rehearsal_operation(Operation.READER_SHUTDOWN):
                    raise primary_failure
        self.assertIs(raised.exception, primary_failure)
        self.assert_report(
            Rehearsal.FRESH_RC3_UPGRADE,
            raised.exception,
            "FAIL rehearsal=fresh-rc3-upgrade scenario=preflight "
            "operation=reader phase=shutdown outcome=broken-pipe\n"
            "Coincident operation=reader phase=cleanup outcome=check-failed\n",
        )

    def test_coincident_peer_failure_precedes_coincident_cleanup_failure(self):
        primary_failure = BrokenPipeError("fictional reader shutdown failure")
        primary_failure.coincident_peer_failure = PeerFailure(
            "imaps",
            "imap-reply",
            ReaderLifetime(1, "running"),
            ReaderLifetime(1, "stopping"),
            PeerOutcome.CONNECTION_RESET,
            "fictional peer failure at /fictional/mailbox/state",
        )

        def cleanup():
            raise RuntimeError("fictional cleanup failure for reader@example.invalid")

        with self.assertRaises(BrokenPipeError) as raised:
            with rehearsal_cleanup(cleanup, Operation.READER_CLEANUP):
                with rehearsal_operation(Operation.READER_SHUTDOWN):
                    raise primary_failure
        self.assertIs(raised.exception, primary_failure)
        self.assert_report(
            Rehearsal.MAILBOX_CONSENT,
            raised.exception,
            "FAIL rehearsal=mailbox-consent scenario=preflight "
            "operation=reader phase=shutdown outcome=broken-pipe\n"
            "Coincident operation=synthetic-imaps phase=imap-reply outcome=connection-reset "
            "reader-started=1-running reader-observed=1-stopping\n"
            "Coincident operation=reader phase=cleanup outcome=check-failed\n",
        )

    def test_cleanup_failure_propagates_without_a_primary_error(self):
        failure = BrokenPipeError("fictional cleanup failure")

        def cleanup():
            raise failure

        with self.assertRaises(BrokenPipeError) as raised:
            with rehearsal_cleanup(cleanup, Operation.READER_CLEANUP):
                pass
        self.assertIs(raised.exception, failure)
        self.assert_report(
            Rehearsal.LIVE_EVENTS,
            raised.exception,
            "FAIL rehearsal=live-events scenario=preflight "
            "operation=reader phase=cleanup outcome=broken-pipe\n",
        )


if __name__ == "__main__":
    unittest.main()
