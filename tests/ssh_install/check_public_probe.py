"""Offline contract checks for the installed-service HTTPS probe."""
import http.client
import io
import json
import os
from pathlib import Path
import runpy
import signal
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import public_probe
import rehearse
from approved_sending import public_connections
from ssh_session import RehearsalError


STAGE = "public HTTPS"
DEADLINE = 10
PRIVATE_TEXT = "::warning::fictional-private-value"
SSH_NOISE = "Warning: fictional SSH stderr"
PROOF = (
    b'[["check_client_capabilities", "get_message", "list_messages"], '
    b'["check_client_capabilities", "get_message", "list_messages"]]\n'
)
READER = "https://mcp.example.org"
LOGIN = "https://login.example.org"
RESOURCE_METADATA = "/.well-known/oauth-protected-resource/mcp"
ISSUER_METADATA = "/.well-known/oauth-authorization-server"
PASSKEY_METADATA = "/.well-known/webauthn"
PASSKEY_REQUEST = ("login.example.org", "GET", PASSKEY_METADATA)
CHAT_ORIGIN = "https://mcp-endpoint-8d48b730d904d452b90e924b35cdfc29.web-sandbox.oaiusercontent.com"
ROUTE_REQUESTS = [
    ("mcp.example.org", "POST", "/mcp"),
    ("mcp.example.org", "GET", RESOURCE_METADATA),
    ("login.example.org", "GET", ISSUER_METADATA),
]
INCONSISTENT_FAILURES = [
    ("setup", "tls-context", 503, b""),
    ("mcp-challenge", "http-status", 401, b""),
    ("resource-metadata", "invalid-grant", 200, b""),
    ("issuer-metadata", "certificate", 200, b""),
    ("mailbox-2-tools", "setup-refused", 0, PROOF),
]


def python_command(source, *args):
    return [sys.executable, "-I", "-B", "-c", source, *args]


def pipe_reply(stdout, stderr=b"", exit_code=0):
    return python_command(
        "import sys\n"
        f"sys.stdout.buffer.write({stdout!r})\n"
        f"sys.stderr.buffer.write({stderr!r})\n"
        f"sys.exit({exit_code})\n"
    )


def worker_command(case, *details):
    return [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--worker", case, *details]


def offline_response(status, *, body=b"", content_type=None, challenge=None, locations=(), read_error=None):
    headers = f"HTTP/1.1 {status} Fixture\r\nContent-Length: {len(body)}\r\n"
    if content_type is not None:
        headers += f"Content-Type: {content_type}\r\n"
    if challenge is not None:
        headers += f"WWW-Authenticate: {challenge}\r\n"
    for location in locations:
        headers += f"Location: {location}\r\n"
    wire = (headers + "\r\n").encode("ascii") + body
    stream = io.BytesIO(wire)
    if read_error is not None:
        stream.read = Mock(side_effect=read_error)
    connection = Mock()
    connection.makefile.return_value = stream
    response = http.client.HTTPResponse(connection)
    response.begin()
    return response


def run_offline_route(case):
    challenge = f'Bearer resource_metadata="{READER}{RESOURCE_METADATA}"'
    responses = [
        offline_response(401, challenge=challenge),
        offline_response(200, body=json.dumps({
            "resource": READER + "/mcp",
            "authorization_servers": [LOGIN],
        }).encode(), content_type="application/json"),
        offline_response(200, body=json.dumps({
            "issuer": LOGIN,
            "authorization_endpoint": LOGIN + "/authorize",
            "token_endpoint": LOGIN + "/token",
            "code_challenge_methods_supported": ["S256"],
        }).encode(), content_type="application/json"),
    ]
    request_count = len(ROUTE_REQUESTS)
    if case == "challenge":
        responses[0] = offline_response(401, challenge=PRIVATE_TEXT)
        request_count = 1
    elif case == "resource":
        responses[1] = offline_response(503, body=PRIVATE_TEXT.encode())
        request_count = 2
    elif case == "resource-read-timeout":
        responses[1] = offline_response(
            200,
            body=b"{}",
            content_type="application/json",
            read_error=TimeoutError(PRIVATE_TEXT),
        )
        request_count = 2
    elif case == "issuer":
        responses[2] = offline_response(502, body=PRIVATE_TEXT.encode())
    elif case == "unexpected-issuer":
        responses[2] = RuntimeError(PRIVATE_TEXT)

    requests = []

    def open_connection(host, port=None, *, context, timeout):
        connection = Mock()

        def request(method, path, *args, **kwargs):
            requests.append((host, method, path))
            response = responses[len(requests) - 1]
            if isinstance(response, Exception):
                connection.getresponse.side_effect = response
            else:
                connection.getresponse.return_value = response

        connection.request.side_effect = request
        return connection

    with (
        patch.dict(os.environ, {"SSH_CONNECTION": "192.0.2.1 51000 192.0.2.2 22"}),
        patch.object(rehearse, "disposable_runner", return_value=None),
        patch.object(rehearse, "probe_context", return_value=object()),
        patch.object(public_probe, "HTTPSConnection", side_effect=open_connection),
    ):
        exit_code = public_probe.probe_worker(rehearse.verify_public)
    if requests != ROUTE_REQUESTS[:request_count]:
        raise AssertionError("offline route did not exercise the expected requests")
    return exit_code


def run_worker(case, *details):
    if case == "inconsistent":
        check, cause, status = details

        def inconsistent_failure():
            raise public_probe.ProbeFailure(check, cause, int(status))

        return public_probe.probe_worker(inconsistent_failure)

    if case.startswith("untrusted-"):
        private_detail = PRIVATE_TEXT + case

        def invalid_failure():
            raise public_probe.ProbeFailure(private_detail, private_detail)

        return public_probe.probe_worker(invalid_failure)

    # The local SSH substitute adds stderr before and after the actual worker.
    print(SSH_NOISE, file=sys.stderr)
    exit_code = run_offline_route(case)
    print(SSH_NOISE, file=sys.stderr)
    return exit_code


class WorkerChecks(unittest.TestCase):
    def worker_reply(self, command, expected_exit):
        worker = subprocess.run(command, capture_output=True, timeout=DEADLINE)
        self.assertEqual(worker.returncode, expected_exit)
        self.assertLessEqual(len(worker.stdout), 128)
        self.assertNotIn(PRIVATE_TEXT.encode(), worker.stderr)
        return worker.stdout

    def test_route_worker_checks_all_three_requests_before_success(self):
        self.assertEqual(self.worker_reply(worker_command("healthy"), 0), b"probe ok\n")

    def test_route_worker_reports_the_failed_request(self):
        cases = [
            ("challenge", b"probe mcp-challenge invalid-challenge 401\n"),
            ("resource", b"probe resource-metadata http-status 503\n"),
            ("issuer", b"probe issuer-metadata http-status 502\n"),
            ("resource-read-timeout", b"probe resource-metadata timeout 200\n"),
        ]
        for case, expected in cases:
            with self.subTest(case=case):
                self.assertEqual(self.worker_reply(worker_command(case), 1), expected)

    def test_unexpected_exception_keeps_the_active_request_without_its_text(self):
        stdout = self.worker_reply(worker_command("unexpected-issuer"), 1)
        self.assertIn(b"issuer-metadata", stdout)
        self.assertRegex(stdout, rb"(?i)unknown|unexpected")
        self.assertNotIn(PRIVATE_TEXT.encode(), stdout)

    def test_untrusted_probe_failure_uses_a_fixed_safe_diagnostic(self):
        first = self.worker_reply(worker_command("untrusted-first"), 1)
        second = self.worker_reply(worker_command("untrusted-second"), 1)
        self.assertEqual(first, second)
        self.assertRegex(first, rb"(?i)unknown|unexpected")
        self.assertNotIn(PRIVATE_TEXT.encode(), first)

    def test_inconsistent_failure_serializes_as_unknown_without_http_status(self):
        for check, cause, status, _ in INCONSISTENT_FAILURES:
            with self.subTest(check=check, cause=cause, status=status):
                command = worker_command("inconsistent", check, cause, str(status))
                self.assertRegex(self.worker_reply(command, 1), rb"\Aprobe [a-z0-9-]+ unknown 0\n\Z")


class ConnectionsProbeChecks(unittest.TestCase):
    def check_requests(self, *, sending, first, second, sign_in, passkeys, review, allow=False):
        connection = Mock()
        connection.getresponse.side_effect = [first, second, sign_in, passkeys, review]
        with (
            patch.dict(os.environ, {"SSH_CONNECTION": "192.0.2.1 51000 192.0.2.2 22"}),
            patch("approved_sending.probe_context", return_value=object()),
            patch.object(public_probe, "HTTPSConnection", return_value=connection),
        ):
            if allow:
                public_connections(sending=sending)
            else:
                with self.assertRaises(public_probe.ProbeFailure) as failure:
                    public_connections(sending=sending)
                error = failure.exception
                return error.check, error.outcome, error.status
        calls = [call.args for call in connection.request.call_args_list]
        self.assertEqual(calls[0], ("GET", "/"))
        self.assertEqual(calls[1][0], "GET")
        self.assertIn("return_to=", calls[1][1])
        self.assertEqual(calls[2], ("GET", "/authorize?view=connections"))
        self.assertEqual(calls[3], ("GET", "/passkeys"))
        self.assertEqual(calls[4], ("GET", "/send-review"))

    def test_connections_redirect_and_anonymous_passkeys_with_sending_off_and_on(self):
        for sending, passkeys, review in ((False, 404, 404), (True, 403, 200)):
            with self.subTest(sending=sending, passkeys=passkeys, review=review):
                self.check_requests(sending=sending, first=self.root_redirect(), second=self.root_redirect(),
                                    sign_in=self.mailcow_redirect(), passkeys=offline_response(passkeys),
                                    review=offline_response(review), allow=True)

    def test_reports_redirect_passkey_and_review_failures_without_raw_headers(self):
        cases = (
            (offline_response(302, locations=("/authorize?view=connections&return_to=fixture",)),
             self.mailcow_redirect(), 403, 200,
             ("connections-root", "invalid-redirect", 302)),
            (offline_response(302, locations=("/authorize?view=connections", "https://example.invalid")),
             self.mailcow_redirect(), 403, 200,
             ("connections-root", "invalid-redirect", 302)),
            (self.root_redirect(), self.mailcow_redirect(host="foreign.example.invalid"), 403, 200,
             ("connections-sign-in", "invalid-redirect", 302)),
            (self.root_redirect(), self.mailcow_redirect(), 200, 200, ("holder-passkeys", "http-status", 200)),
            (self.root_redirect(), self.mailcow_redirect(), 403, 404, ("send-review", "http-status", 404)),
        )
        for second, sign_in, passkeys, review, expected in cases:
            with self.subTest(expected=expected):
                failure = self.check_requests(sending=True, first=self.root_redirect(), second=second,
                                              sign_in=sign_in, passkeys=offline_response(passkeys),
                                              review=offline_response(review))
                self.assertEqual(failure, expected)
                check, outcome, http_status = failure
                reply = f"probe {check} {outcome} {http_status}\n".encode("ascii")
                with self.assertRaisesRegex(RehearsalError, f"{check}: {outcome}, HTTP {http_status}"):
                    public_probe.run_https_probe(pipe_reply(reply, exit_code=1), STAGE,
                                                 timeout=DEADLINE, connections=True)

    @staticmethod
    def root_redirect():
        return offline_response(302, locations=("/authorize?view=connections",))

    @staticmethod
    def mailcow_redirect(host="mail.example.org"):
        return offline_response(302, locations=(
            f"https://{host}/oauth/authorize?scope=profile&redirect_uri=https%3A%2F%2Flogin.example.org%2Fcallback"
            "&code_challenge_method=S256&state=fictional-fixture-state",
        ))


class DoctorPasskeyChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        deploy = Path(__file__).resolve().parents[2] / "deploy"
        with patch.object(sys, "path", [str(deploy), *sys.path]):
            route = runpy.run_path(str(deploy / "public_route.py"))
        cls.check_route = staticmethod(route["doctor_check_route"])

    def check_passkeys(self, origins, response, *, match):
        requests = []
        observed = {}
        destination = ((socket.AF_INET, ("192.0.2.1", 443)),)
        expected = {
            ROUTE_REQUESTS[0]: (401, [f'Bearer resource_metadata="{READER}{RESOURCE_METADATA}"'], b""),
            ROUTE_REQUESTS[1]: (200, [], json.dumps({
                "resource": READER + "/mcp", "authorization_servers": [LOGIN],
            }).encode()),
            ROUTE_REQUESTS[2]: (200, [], json.dumps({
                "issuer": LOGIN, "authorization_endpoint": LOGIN + "/authorize", "token_endpoint": LOGIN + "/token",
                "code_challenge_methods_supported": ["S256"],
            }).encode()),
        }
        if origins is not None:
            expected[PASSKEY_REQUEST] = response

        def request(address, targets, method, path):
            self.assertEqual(targets, destination)
            key = (address.hostname, method, path)
            requests.append(key)
            reply = expected[key]
            if isinstance(reply, BaseException):
                raise reply
            return reply

        with patch.dict(self.check_route.__globals__, {
            "doctor_resolve_public": Mock(return_value=destination), "doctor_public_request": request,
        }):
            options = {} if origins is None else {"passkey_origins": origins}
            self.check_route(observed.__setitem__, (READER + "/mcp", LOGIN, False), **options)

        self.assertCountEqual(requests, list(expected))
        if match:
            self.assertEqual(observed.get("chat_passkeys"), "chat_passkeys_match")
        else:
            self.assertNotEqual(observed.get("chat_passkeys"), "chat_passkeys_match")
            if origins is None:
                self.assertNotIn("chat_passkeys", observed)
        self.assertNotIn(PRIVATE_TEXT, repr(observed))

    def test_ordinary_route_check_keeps_its_existing_requests(self):
        self.check_passkeys(None, None, match=False)

    def test_opt_in_requires_exactly_one_expected_origin(self):
        good = json.dumps({"origins": [CHAT_ORIGIN]}).encode()
        self.check_passkeys([CHAT_ORIGIN], (200, [], good), match=True)
        cases = {
            "absent origins": (200, [], b"{}"),
            "duplicate key": (200, [], b'{"origins":[], ' + good[1:]),
            "wrong origin": (200, [], json.dumps({"origins": ["https://widget.example.org"]}).encode()),
            "extra origin": (200, [], json.dumps({"origins": [CHAT_ORIGIN, "https://widget.example.org"]}).encode()),
            "invalid JSON": (200, [], PRIVATE_TEXT.encode()),
            "absent association": (404, [], b""),
            "redirect with otherwise valid document": (302, [], good),
            "network failure": TimeoutError(PRIVATE_TEXT),
        }
        for case, response in cases.items():
            with self.subTest(case=case):
                self.check_passkeys([CHAT_ORIGIN], response, match=False)

    def test_opt_out_requires_404_from_the_public_sign_in(self):
        self.check_passkeys([], (404, [], b"not found"), match=True)
        for response in ((200, [], b'{"origins":[]}'), (302, [], b""), TimeoutError(PRIVATE_TEXT)):
            with self.subTest(response_type=type(response), status=response[0] if isinstance(response, tuple) else None):
                self.check_passkeys([], response, match=False)


class SSHReplyChecks(unittest.TestCase):
    def failure(self, command, *, timeout=DEADLINE, expected_proof=b""):
        proof_option = {"expected_proof": expected_proof} if expected_proof else {}
        with self.assertRaises(RehearsalError) as raised:
            public_probe.run_https_probe(command, STAGE, timeout=timeout, **proof_option)
        diagnostic = str(raised.exception)
        self.assertIn(STAGE, diagnostic)
        self.assertNotIn(PRIVATE_TEXT, diagnostic)
        self.assertNotIn(SSH_NOISE, diagnostic)
        self.assertLess(len(diagnostic.encode()), 256)
        return diagnostic

    def test_valid_worker_failure_survives_noisy_ssh_stderr(self):
        cases = [
            ("challenge", "mcp-challenge", r"invalid[- ]challenge", 401),
            ("resource", "resource-metadata", r"HTTP[- ]status", 503),
            ("issuer", "issuer-metadata", r"HTTP[- ]status", 502),
            ("resource-read-timeout", "resource-metadata", r"timeout|timed out", 200),
        ]
        for case, check, cause, status in cases:
            with self.subTest(case=case):
                diagnostic = self.failure(worker_command(case))
                self.assertIn(check, diagnostic)
                self.assertRegex(diagnostic, rf"(?i){cause}")
                self.assertRegex(diagnostic, rf"\b{status}\b")
                self.assertRegex(diagnostic, r"(?i)exit(?:ed)?(?: (?:code|status))?[: =]+1\b")

    def test_route_success_forwards_stdin_and_invokes_the_command_once(self):
        with tempfile.TemporaryDirectory() as directory:
            invocations = Path(directory) / "invocations"
            command = python_command(
                "from pathlib import Path\n"
                "import sys\n"
                "with Path(sys.argv[1]).open('ab') as log:\n"
                "    log.write(b'invocation\\n')\n"
                "if sys.stdin.buffer.read() != b'fictional invocation input':\n"
                "    sys.exit(9)\n"
                "sys.stderr.write('probe issuer-metadata http-status 502\\n')\n"
                "sys.stdout.buffer.write(b'probe ok\\n')\n",
                str(invocations),
            )
            self.assertEqual(public_probe.run_https_probe(
                command, STAGE, timeout=DEADLINE, data=b"fictional invocation input",
            ), b"")
            self.assertEqual(invocations.read_bytes(), b"invocation\n")

    def test_exact_mailbox_proof_passes_through_and_uses_its_own_reply_type(self):
        self.assertEqual(public_probe.run_https_probe(
            pipe_reply(PROOF, PRIVATE_TEXT.encode()),
            STAGE,
            timeout=DEADLINE,
            expected_proof=PROOF,
        ), PROOF)
        for stdout, exit_code, expected_proof in [
            (b"probe ok\n", 0, PROOF),
            (PROOF, 0, b""),
            (PROOF.replace(b", ", b","), 0, PROOF),
            (PROOF, 1, PROOF),
        ]:
            with self.subTest(stdout=stdout, exit_code=exit_code):
                self.failure(pipe_reply(stdout, exit_code=exit_code), expected_proof=expected_proof)

    def test_forged_stderr_alone_is_missing_feedback(self):
        forged = b"probe issuer-metadata http-status 418\n"
        diagnostic = self.failure(pipe_reply(b"", forged, exit_code=1))
        self.assertRegex(diagnostic, r"(?i)missing|no (?:stdout|reply|receipt|output|diagnostic)")
        self.assertNotIn("418", diagnostic)
        self.assertNotIn("issuer-metadata", diagnostic)

    def test_rejects_malformed_or_contaminated_failure_in_entire_stdout(self):
        receipt = b"probe issuer-metadata http-status 418\n"
        cases = [
            receipt[:-1],
            b"\xff" + receipt,
            receipt + PRIVATE_TEXT.encode() + b"\n",
            receipt + receipt,
            receipt.replace(b"418", b"099"),
            receipt.replace(b"418", b"600"),
            receipt.replace(b"418", b"0"),
            receipt.replace(b"http-status", PRIVATE_TEXT.encode()),
        ]
        for stdout in cases:
            with self.subTest(stdout=stdout):
                diagnostic = self.failure(pipe_reply(stdout, exit_code=1))
                self.assertRegex(diagnostic, r"(?i)malformed|invalid|unexpected|unrecognized")
                self.assertNotIn("issuer-metadata", diagnostic)
                self.assertNotIn("418", diagnostic)

    def test_failure_receipt_must_name_a_check_for_the_requested_probe(self):
        for wrong_check, expected_proof in [
            ("mailbox-1-tools", b""),
            ("issuer-metadata", PROOF),
        ]:
            with self.subTest(wrong_check=wrong_check):
                command = pipe_reply(f"probe {wrong_check} http-status 418\n".encode(), exit_code=1)
                diagnostic = self.failure(command, expected_proof=expected_proof)
                self.assertRegex(diagnostic, r"(?i)unexpected|wrong (?:probe|operation|check)")
                self.assertNotIn(wrong_check, diagnostic)
                self.assertNotIn("418", diagnostic)

    def test_inconsistent_failure_receipt_does_not_report_an_http_observation(self):
        for check, cause, status, expected_proof in INCONSISTENT_FAILURES:
            with self.subTest(check=check, cause=cause, status=status):
                command = pipe_reply(f"probe {check} {cause} {status}\n".encode(), exit_code=1)
                diagnostic = self.failure(command, expected_proof=expected_proof)
                self.assertRegex(diagnostic, r"(?i)invalid|malformed|inconsisten")
                self.assertNotIn(check, diagnostic)
                self.assertNotIn(cause, diagnostic)
                self.assertNotRegex(diagnostic, rf"\b{status}\b")

    def test_oversized_output_has_a_bounded_distinct_failure(self):
        command = python_command(
            "import sys\n"
            f"sys.stdout.buffer.write(b'probe ok\\n' + {PRIVATE_TEXT.encode()!r} * 8192)\n",
        )
        diagnostic = self.failure(command)
        self.assertRegex(diagnostic, r"(?i)oversized|too (?:large|long)|exceed")

    def test_valid_receipts_must_agree_with_the_process_exit(self):
        failure = b"probe issuer-metadata http-status 418\n"
        for stdout, exit_code in [(failure, 0), (failure, 7), (b"probe ok\n", 1)]:
            with self.subTest(stdout=stdout, exit_code=exit_code):
                diagnostic = self.failure(pipe_reply(stdout, exit_code=exit_code))
                self.assertRegex(diagnostic, r"(?i)conflict|inconsisten|contradict|unexpected|mismatch")
                if exit_code:
                    self.assertRegex(diagnostic, rf"(?i)exit\D*{exit_code}\b")
                self.assertNotIn("418", diagnostic)

    def test_process_signal_launch_and_deadline_are_distinct(self):
        signaled = self.failure(python_command(
            "import os, signal, sys\n"
            "sys.stdout.buffer.write(b'probe ok\\n')\n"
            "sys.stdout.buffer.flush()\n"
            "os.kill(os.getpid(), signal.SIGTERM)\n",
        ))
        self.assertRegex(signaled, rf"(?i)SIGTERM|signal\D*{signal.SIGTERM}\b")
        deadline = self.failure(python_command(
            "import signal\n"
            "signal.pause()\n",
        ), timeout=0.25)
        self.assertRegex(deadline, r"(?i)deadline|timed out|timeout")
        with tempfile.TemporaryDirectory() as directory:
            missing = [str(Path(directory) / PRIVATE_TEXT)]
            launch = self.failure(missing)
            self.assertNotIn(directory, launch)
        self.assertRegex(launch, r"(?i)launch|start|execute")
        self.assertEqual(len({signaled, deadline, launch}), 3)

    def test_no_raw_child_output_arguments_or_input_reach_terminal_streams(self):
        invocation = subprocess.run([
            sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--report-failure",
        ], capture_output=True, timeout=DEADLINE)
        self.assertEqual(invocation.returncode, 0)
        self.assertEqual(invocation.stderr, b"")
        self.assertEqual(len(invocation.stdout.splitlines()), 1)
        self.assertIn(STAGE.encode(), invocation.stdout)
        self.assertNotIn(PRIVATE_TEXT.encode(), invocation.stdout)
        self.assertNotIn(b"fictional-command-argument", invocation.stdout)
        self.assertNotIn(b"fictional-stdin-data", invocation.stdout)


def report_failure():
    command = python_command(
        "import sys\n"
        f"sys.stdout.buffer.write({PRIVATE_TEXT.encode()!r})\n"
        "sys.stdout.buffer.write(sys.stdin.buffer.read())\n"
        "sys.stderr.write(sys.argv[1])\n"
        "sys.exit(1)\n",
        "fictional-command-argument",
    )
    try:
        public_probe.run_https_probe(command, STAGE, timeout=DEADLINE, data=b"fictional-stdin-data")
    except RehearsalError as error:
        print(error)
        return 0
    return 1


if __name__ == "__main__":
    if sys.argv[1:2] == ["--worker"]:
        sys.exit(run_worker(*sys.argv[2:]))
    if sys.argv[1:] == ["--report-failure"]:
        sys.exit(report_failure())
    unittest.main()
