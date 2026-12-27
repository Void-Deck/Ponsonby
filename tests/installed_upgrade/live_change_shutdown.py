#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise calendar fixture shutdown ordering with a controlled local TLS client."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, redirect_stderr
from http.client import HTTPResponse
from io import StringIO
from pathlib import Path
from queue import Queue
import socket
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import live_changes as changes
from account_calendar_peers import home
from live_change_peers import ChangePeers, HeldAppointmentReport, collection_for
from mailbox_peers import ALICE
from protocol import ReaderLifetime, RehearsalError, basic, require

HOST = "mailcow.example.test"
WAIT = 5
PROPERTIES = b'<d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/></d:prop></d:propfind>'
INVENTORY = b'<d:propfind xmlns:d="DAV:"><d:prop><d:getetag/></d:prop></d:propfind>'
APPOINTMENTS = (
    b'<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">'
    b'<d:prop><d:getetag/><c:calendar-data/></d:prop><c:filter><c:comp-filter name="VCALENDAR">'
    b'<c:comp-filter name="VEVENT"/></c:comp-filter></c:filter></c:calendar-query>'
)


def dav_request(method, depth, body, *, path=None):
    auth = basic(ALICE.address, ALICE.password)
    path = path or collection_for(ALICE.address)
    return (f"{method} {path} HTTP/1.1\r\nDepth: {depth}\r\nAuthorization: {auth}\r\n"
            f"Content-Length: {len(body)}\r\n\r\n").encode("ascii") + body


class PausedRequestPeers(ChangePeers):
    def __init__(self, context):
        super().__init__(context)
        self.awaiting_request_line = Event()
        self.read_request_line = Event()
        self.relay_closing = Event()
        self.failure_seen = Event()
        self.response_completed = Event()

    def exchange_phase(self, phase):
        super().exchange_phase(phase)
        if phase == "https-request-line":
            self.awaiting_request_line.set()
            require(self.read_request_line.wait(WAIT), "request-line control was not released")

    @contextmanager
    def serve(self, directory, *, stop=None):
        with super().serve(directory, stop=stop):
            try:
                yield self
            finally:
                self.relay_closing.set()

    def peer_failure(self, peer, started, outcome, detail):
        diagnostic = super().peer_failure(peer, started, outcome, detail)
        self.failure_seen.set()
        return diagnostic

    def respond(self, tls, method, path, headers, query, address):
        super().respond(tls, method, path, headers, query, address)
        self.response_completed.set()


class ControlledReader:
    def __init__(self, relay, *, clean=True):
        self.relay = relay
        self.clean = clean
        self.stop_requested = Event()
        self.client = None

    @contextmanager
    def listening(self, _stage):
        yield
        self.stop_requested.set()
        if self.client is not None:
            self.client.shutdown(socket.SHUT_WR)
        require(self.clean, "controlled reader did not stop cleanly")


class ObservedHeldReport(HeldAppointmentReport):
    def __init__(self):
        super().__init__(ALICE.address)
        self.armed = Event()

    def require_open(self, timeout):
        self.armed.set()
        super().require_open(timeout)


class CalendarShutdownTest(unittest.TestCase):
    scratch = Path("/tmp").resolve()

    @classmethod
    def setUpClass(cls):
        work = Path(cls.enterClassContext(TemporaryDirectory(prefix="pnchg-cert-", dir=cls.scratch)))
        certificate = work / "cert.pem"
        key = work / "key.pem"
        subprocess.run(("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", f"/CN={HOST}", "-addext", f"subjectAltName=DNS:{HOST}",
                        "-keyout", key, "-out", certificate),
                       check=True, timeout=15, capture_output=True)
        cls.server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.server_tls.load_cert_chain(certificate, key)
        cls.client_tls = ssl.create_default_context(cafile=str(certificate))

    def setUp(self):
        self.relay = Path(self.enterContext(TemporaryDirectory(prefix="pnchg-", dir=self.scratch)))
        self.peers = PausedRequestPeers(self.server_tls)

    @contextmanager
    def reader(self, runtime, *, failure=None, final_report=False, invoke=None):
        ready = Event()
        end_body = Event()

        def rehearse():
            with changes.calendar_reader(runtime, None, self.peers, ALICE if final_report else None):
                ready.set()
                require(end_body.wait(WAIT), "control did not finish the rehearsal body")
                if failure is not None:
                    raise failure

        with ThreadPoolExecutor(1) as worker:
            result = worker.submit(rehearse) if invoke is None else worker.submit(invoke, rehearse)
            try:
                self.assertTrue(ready.wait(WAIT), "reader did not start")
                yield result, end_body
            finally:
                end_body.set()
                self.peers.read_request_line.set()

    @contextmanager
    def client(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
            stream.settimeout(WAIT)
            stream.connect(str(self.relay / "https.sock"))
            with self.client_tls.wrap_socket(stream, server_hostname=HOST) as client:
                self.assertTrue(self.peers.awaiting_request_line.wait(WAIT), "TLS did not reach the request-line pause")
                yield client

    def test_second_reader_drains_pending_request_before_stop(self):
        first = ControlledReader(self.relay)
        with changes.calendar_reader(first, None, self.peers):
            self.assertEqual(self.peers.reader_lifetime, ReaderLifetime(1, "running"))
        self.assertTrue(first.stop_requested.is_set())
        self.peers.relay_closing.clear()

        second = ControlledReader(self.relay)
        with self.reader(second) as (result, end_body), self.client() as client:
            end_body.set()
            self.assertTrue(self.peers.relay_closing.wait(WAIT), "shutdown did not start draining the relay")
            self.assertEqual(self.peers.reader_lifetime, ReaderLifetime(2, "draining"))
            self.assertFalse(second.stop_requested.is_set())
            client.sendall(dav_request("PROPFIND", 0, PROPERTIES))
            self.peers.read_request_line.set()
            with client.makefile("rb") as response:
                self.assertEqual(response.readline(128), b"HTTP/1.1 207 Multi-Status\r\n")
            result.result(timeout=WAIT)
        self.assertTrue(second.stop_requested.is_set())
        self.assertEqual(self.peers.reader_lifetime, ReaderLifetime(2, "stopped"))
        self.assertEqual(self.peers.checked_events(0), [("dav-choice", ALICE.address)])

    def test_sender_interruption_waits_for_a_fresh_quiet_sequence(self):
        pause_next_response = Event()
        response_started = Event()
        send_response = Event()
        waiting_for_reads = Queue()
        next_read_check = Event()
        quiet_started = Event()
        check_quiet = Event()
        interrupted = Event()
        abandon_check = Event()
        multistatus = self.peers.multistatus
        expect_no_delivery = changes.live.expect_no_delivery
        select = changes.select

        def pause_response(tls, rows):
            if pause_next_response.is_set():
                pause_next_response.clear()
                response_started.set()
                require(send_response.wait(WAIT), "provider response was not released")
                send_response.clear()
            multistatus(tls, rows)

        def wait_for_more_reads(readers, writers, exceptional, _timeout):
            waiting_for_reads.put(self.peers.observed_reads.copy())
            require(next_read_check.wait(WAIT), "provider read check was not advanced")
            next_read_check.clear()
            require(not abandon_check.is_set(), "provider read control was abandoned")
            return select(readers, writers, exceptional, 0)

        def wait_for_quiet(*arguments):
            quiet_started.set()
            waiting_for_reads.put(None)
            require(check_quiet.wait(WAIT), "notification quiet check was not released")
            expect_no_delivery(*arguments)

        def require_response(client):
            with HTTPResponse(client) as response:
                response.begin()
                size = response.length
                self.assertEqual(response.status, 207)
                self.assertGreater(size, 0)
                self.assertEqual(len(response.read()), size)
            self.assertTrue(self.peers.response_completed.wait(WAIT), "provider response was not recorded")
            self.peers.response_completed.clear()

        account = ALICE.address
        discovery = dav_request("PROPFIND", 1, PROPERTIES, path=home(account))
        report = dav_request("REPORT", 1, APPOINTMENTS)
        inventory = dav_request("PROPFIND", 1, INVENTORY)
        poll = (("dav-home", account), ("changes-report-VEVENT", account),
                ("changes-inventory", account), ("dav-home", account))

        def expect_waiting(reads):
            observed = waiting_for_reads.get(timeout=WAIT)
            self.assertIsNotNone(observed, "quiet check started before a complete fresh sequence")
            self.assertEqual(observed, reads)
            self.assertFalse(quiet_started.is_set())
            self.assertFalse(interrupted.is_set())

        def send_requests(requests):
            for request in requests:
                with self.client() as client:
                    client.sendall(request)
                    require_response(client)

        listener, sender = socket.socketpair()
        with (listener, sender, ThreadPoolExecutor(1) as worker,
              self.reader(ControlledReader(self.relay)) as (result, end_body),
              patch.object(self.peers, "multistatus", side_effect=pause_response),
              patch.object(changes, "select", side_effect=wait_for_more_reads),
              patch.object(changes.live, "expect_no_delivery", side_effect=wait_for_quiet)):
            def interrupt_sender():
                changes.wait_for_fresh_reads(self.peers, listener, poll, "sender interruption control")
                sender.close()
                interrupted.set()

            try:
                pause_next_response.set()
                with self.client() as old:
                    old.sendall(discovery)
                    self.peers.read_request_line.set()
                    self.assertTrue(response_started.wait(WAIT))
                    outcome = worker.submit(interrupt_sender)
                    expect_waiting([])
                    send_response.set()
                    require_response(old)
                next_read_check.set()
                expect_waiting([])

                send_requests((discovery, inventory, report, discovery))
                out_of_order = [poll[0], poll[2], poll[1], poll[3]]
                next_read_check.set()
                expect_waiting(out_of_order)

                send_requests((discovery, report, inventory))
                response_started.clear()
                pause_next_response.set()
                with self.client() as final:
                    final.sendall(discovery)
                    self.assertTrue(response_started.wait(WAIT))
                    next_read_check.set()
                    expect_waiting([*out_of_order, *poll[:-1]])
                    send_response.set()
                    require_response(final)

                next_read_check.set()
                self.assertTrue(quiet_started.wait(WAIT))
                self.assertFalse(interrupted.is_set())
                check_quiet.set()
                outcome.result(timeout=WAIT)
                self.assertTrue(interrupted.is_set())
                self.assertEqual(listener.recv(1), b"")
                end_body.set()
                result.result(timeout=WAIT)
            finally:
                abandon_check.set()
                send_response.set()
                next_read_check.set()
                check_quiet.set()

    def test_running_reader_empty_request_fails(self):
        with self.reader(ControlledReader(self.relay)) as (result, end_body), self.client() as client:
            client.shutdown(socket.SHUT_WR)
            self.peers.read_request_line.set()
            self.assertTrue(self.peers.failure_seen.wait(WAIT), "empty request did not fail while running")
            end_body.set()
            with self.assertRaisesRegex(RehearsalError, "https-request-line, reader 1 running to 1 running:.*closed"):
                result.result(timeout=WAIT)

    def test_partial_request_during_drain_fails(self):
        runtime = ControlledReader(self.relay)
        with self.reader(runtime) as (result, end_body), self.client() as client:
            end_body.set()
            self.assertTrue(self.peers.relay_closing.wait(WAIT), "shutdown did not start draining the relay")
            client.sendall(b"REPORT /fictional-unfinished")
            client.shutdown(socket.SHUT_WR)
            self.peers.read_request_line.set()
            diagnostic = "dav-request-line, reader 1 running to 1 draining:.*malformed"
            with self.assertRaisesRegex(RehearsalError, diagnostic) as failure:
                result.result(timeout=WAIT)
        self.assertNotIn("fictional-unfinished", str(failure.exception))
        self.assertFalse(runtime.stop_requested.is_set())

    def test_unrelated_empty_request_does_not_mask_body_failure(self):
        def invoke_command(rehearse):
            arguments = ["live_changes.py", "--candidate", "fictional", "--case", "restart-overlap",
                         "--scratch-root", str(self.scratch)]
            with (patch.object(sys, "argv", arguments),
                  patch.object(changes.mail, "binary_path", return_value="fictional"),
                  patch.object(changes, "exercise", lambda _stage, _work: rehearse())):
                return changes.main()

        record_failure = self.peers.peer_failure

        def record_failure_with_unsafe_detail(peer, started, outcome, _detail):
            return record_failure(peer, started, outcome, "raw fixture detail /fictional/request?token=secret")

        primary = RehearsalError("controlled rehearsal body failed before shutdown")
        primary.add_note("unrelated fixture note /fictional/do-not-print")
        runtime = ControlledReader(self.relay)
        stderr = StringIO()
        with (redirect_stderr(stderr),
              patch.object(self.peers, "peer_failure", side_effect=record_failure_with_unsafe_detail),
              self.reader(runtime, failure=primary, final_report=True, invoke=invoke_command) as (result, end_body),
              self.client() as client):
            end_body.set()
            self.assertTrue(self.peers.relay_closing.wait(WAIT), "body failure did not start draining the relay")
            client.shutdown(socket.SHUT_WR)
            self.peers.read_request_line.set()
            self.assertEqual(result.result(timeout=WAIT), 1)
        self.assertFalse(runtime.stop_requested.is_set())
        self.assertEqual(self.peers.reader_lifetime, ReaderLifetime(1, "unverified-stop"))
        self.assertEqual(stderr.getvalue().splitlines(), [
            "Installed calendar changes failed: controlled rehearsal body failed before shutdown",
            "Coincident synthetic peer https, operation https-request-line, reader 1 running to 1 draining: "
            "connection closed before its request line",
        ])

    def test_only_clean_stop_allows_cancellation_of_validated_report(self):
        for clean in (True, False):
            with self.subTest(clean=clean):
                with TemporaryDirectory(prefix="pnchg-", dir=self.scratch) as directory:
                    self.relay = Path(directory)
                    self.peers = PausedRequestPeers(self.server_tls)
                    report = ObservedHeldReport()
                    runtime = ControlledReader(self.relay, clean=clean)
                    with (patch.object(changes, "HeldAppointmentReport", return_value=report),
                          self.reader(runtime, final_report=True) as (result, end_body), self.client() as client):
                        runtime.client = client
                        end_body.set()
                        self.assertTrue(report.armed.wait(WAIT), "fixture did not arm a held report")
                        client.sendall(dav_request("REPORT", 1, APPOINTMENTS))
                        self.peers.read_request_line.set()
                        if clean:
                            result.result(timeout=WAIT)
                        else:
                            expected = "^controlled reader did not stop cleanly$"
                            with self.assertRaisesRegex(RehearsalError, expected) as failure:
                                result.result(timeout=WAIT)
                            detail = "held appointment report did not span a verified shutdown"
                            self.assertIn(detail, failure.exception.coincident_peer_failure.diagnostic())
                    self.assertTrue(report.reached.is_set())
                    self.assertEqual(report.cancelled.is_set(), clean)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--scratch-root", type=Path, default=CalendarShutdownTest.scratch)
    parser.add_argument("-v", "--verbose", action="store_true")
    options = parser.parse_args()
    scratch = options.scratch_root
    if not scratch.is_absolute() or scratch.resolve() != scratch or not scratch.is_dir():
        parser.error("--scratch-root must be an existing canonical absolute directory")
    with patch.object(CalendarShutdownTest, "scratch", scratch):
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(CalendarShutdownTest)
        result = unittest.TextTestRunner(verbosity=2 if options.verbose else 1).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
