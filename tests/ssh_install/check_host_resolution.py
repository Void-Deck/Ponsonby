from contextlib import contextmanager
import ipaddress
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import rehearse
from ssh_session import OUTPUT_LIMIT, RehearsalError, fixture_hosts, stderr_summary


TLS_HOSTS = {"mcp.example.org", "login.example.org"}
PRIVATE_EDGE = "192.0.0.10"
HOSTNAME = "Synthetic-Runner-7.lab"
PRIVATE_HOSTNAME = b"private-fixture-name.example"
WARNING_PREFIX = b"sudo: unable to resolve host "
TEMPORARY_FAILURE = b"Temporary failure in name resolution"
UNKNOWN_NAME = b"Name or service not known"


def hosts_entries(contents):
    entries = []
    for line in contents.splitlines():
        fields = line.partition("#")[0].split()
        if fields:
            address, *names = fields
            entries.extend((ipaddress.ip_address(address), name.casefold()) for name in names)
    return entries


def sudo_warning(hostname, cause, ending=b"\n"):
    return WARNING_PREFIX + hostname + b": " + cause + ending


class FixtureHostTests(unittest.TestCase):
    def test_only_the_server_maps_both_tls_hosts_to_the_private_edge(self):
        client = hosts_entries(fixture_hosts(HOSTNAME))
        server = hosts_entries(fixture_hosts(HOSTNAME, edge=PRIVATE_EDGE))
        for entries in (client, server):
            for alias in ("localhost", HOSTNAME.casefold()):
                with self.subTest(alias=alias, entries=entries):
                    addresses = [address for address, name in entries if name == alias]
                    self.assertTrue(addresses, f"missing hosts entry for {alias}")
                    self.assertTrue(all(address.is_loopback for address in addresses))

        self.assertTrue(all(address.is_loopback for address, _ in client))
        self.assertTrue(TLS_HOSTS.isdisjoint(name for _, name in client))
        edge = ipaddress.ip_address(PRIVATE_EDGE)
        self.assertCountEqual(
            ((address, name) for address, name in server if not address.is_loopback),
            ((edge, name) for name in TLS_HOSTS),
        )
        self.assertCountEqual(
            ((address, name) for address, name in server if name in TLS_HOSTS),
            ((edge, name) for name in TLS_HOSTS),
        )

    def test_valid_dns_label_and_total_lengths(self):
        longest_hostname = ".".join(("a" * 63, "b" * 63, "c" * 63, "d" * 61))
        for hostname in ("a", "a" * 63, longest_hostname):
            with self.subTest(length=len(hostname)):
                entries = hosts_entries(fixture_hosts(hostname))
                self.assertTrue(
                    any(address.is_loopback and name == hostname for address, name in entries)
                )

    def test_invalid_or_reserved_aliases_are_rejected_without_echo(self):
        oversized_hostname = ".".join(("a" * 63, "b" * 63, "c" * 63, "d" * 62))
        invalid_names = (
            "",
            "a" * 64,
            oversized_hostname,
            ".fixture",
            "fixture.",
            "fixture..example",
            "-fixture",
            "fixture-.example",
            "fixture_private.example",
            "fïxture-private.example",
            "fixture.example\x00private-alias",
            "fixture.example\n127.0.0.1 private-alias",
            "fixture.example\tprivate-alias",
            "fixture.example #private-comment",
            "127.0.0.1",
            "127.1",
            "2130706433",
            "0177.0.0.1",
            "0x7f000001",
            *sorted(TLS_HOSTS),
            "MCP.EXAMPLE.ORG",
            "Login.Example.Org",
        )
        messages = set()
        for hostname in invalid_names:
            for edge in (None, PRIVATE_EDGE):
                with self.subTest(hostname=hostname, server=edge is not None):
                    with self.assertRaises(RehearsalError) as failure:
                        fixture_hosts(hostname, edge=edge)
                    message = str(failure.exception)
                    self.assertTrue(message)
                    if hostname:
                        self.assertNotIn(hostname, message)
                    messages.add(message)
        self.assertEqual(len(messages), 1)

    def test_malformed_edge_addresses_are_rejected_without_echo(self):
        invalid_edges = (
            "192.0.0.999",
            "192.0.10",
            "192.0.0.10/24",
            "fd00::10",
            "192.0.0.10\n127.0.0.1 private-alias",
        )
        for edge in invalid_edges:
            with self.subTest(edge=edge):
                with self.assertRaises(RehearsalError) as failure:
                    fixture_hosts(HOSTNAME, edge=edge)
                message = str(failure.exception)
                self.assertTrue(message)
                self.assertNotIn(edge, message)


class ReceiptStderrTests(unittest.TestCase):
    def test_only_the_two_exact_sudo_warnings_receive_the_safe_classification(self):
        summaries = set()
        for cause in (TEMPORARY_FAILURE, UNKNOWN_NAME):
            for ending in (b"\n", b"\r\n"):
                warning = sudo_warning(PRIVATE_HOSTNAME, cause, ending)
                with self.subTest(cause=cause, ending=ending):
                    summary = stderr_summary(warning)
                    self.assertIn("host resolution", summary.lower())
                    self.assertNotIn(PRIVATE_HOSTNAME.decode(), summary)
                    self.assertNotIn(cause.decode(), summary)
                    summaries.add(summary)
        self.assertEqual(len(summaries), 1)

    def test_equal_length_adversarial_and_malformed_stderr_remain_generic(self):
        valid = sudo_warning(PRIVATE_HOSTNAME, TEMPORARY_FAILURE)
        equal_length_injections = (
            b"::warning::private-fixture".ljust(len(valid) - 1, b"x") + b"\n",
            valid.replace(b"resolve host", b"Resolve host", 1),
            valid.replace(b"private-fixture", b"private_fixture", 1),
        )
        for stderr in equal_length_injections:
            self.assertEqual(len(stderr), len(valid))
        invalid_messages = (
            *equal_length_injections,
            valid[:-1],
            valid + b"\n",
            valid + b"::error::unexpected output\n",
            b"prefix " + valid,
            valid + valid,
            sudo_warning(b"private-fixture\xff.example", TEMPORARY_FAILURE),
            sudo_warning(PRIVATE_HOSTNAME, b"Permission denied"),
            b"::error::private diagnostic\x00" * 1024,
        )
        for index, stderr in enumerate(invalid_messages):
            with self.subTest(case=index):
                self.assertEqual(stderr_summary(stderr), f"unexpected stderr ({len(stderr)} bytes)")

    def check_receipt(self, stderr):
        binary = Path("/fixture/ponsonby")
        operator_command = "status"
        arguments = ()
        ssh_command = ["/fixture/ssh", "example.invalid"]
        login = Mock(spec=["command"])
        login.command.return_value = ssh_command
        result = subprocess.CompletedProcess(
            ssh_command, 0, b'{"schema":1,"status":"ok"}\n', stderr
        )
        with patch.object(rehearse.subprocess, "run", return_value=result) as run:
            try:
                rehearse.check_operator_receipt(
                    login,
                    binary,
                    operator_command,
                    arguments,
                    (),
                    phase="operator status",
                    expected={"schema": 1, "status": "ok"},
                )
            finally:
                login.command.assert_called_once_with(binary, operator_command, *arguments)
                run.assert_called_once()

    def test_a_healthy_receipt_with_empty_stderr_passes(self):
        self.check_receipt(b"")

    def test_a_valid_receipt_with_either_sudo_warning_still_fails(self):
        for cause in (TEMPORARY_FAILURE, UNKNOWN_NAME):
            with self.subTest(cause=cause):
                warning = sudo_warning(PRIVATE_HOSTNAME, cause)
                with self.assertRaises(RehearsalError) as failure:
                    self.check_receipt(warning)
                message = str(failure.exception)
                self.assertIn("host resolution", message.lower())
                self.assertNotIn(PRIVATE_HOSTNAME.decode(), message)
                self.assertNotIn(cause.decode(), message)

    def test_a_valid_receipt_with_unrecognized_stderr_still_fails_safely(self):
        stderr = b"::error::private-fixture-name\n"
        with self.assertRaises(RehearsalError) as failure:
            self.check_receipt(stderr)
        message = str(failure.exception)
        self.assertIn(f"unexpected stderr ({len(stderr)} bytes)", message)
        self.assertNotIn("::error::", message)
        self.assertNotIn("private-fixture-name", message)


class GuardedRestartReceiptTests(unittest.TestCase):
    binary = Path("/fixture/private-ponsonby")
    control = Path("/fixture/private-restart-control")
    directory = Path("/fixture/private-installation")
    approval = "a" * 64
    private = "private-restart-value"
    expected = {"status": "restarted", "currentImage": "fixture-image", "services": ["mcp"], "route": "verified"}
    error_receipt = b'{"status":"error","message":"Synthetic refusal.","check":"services"}'

    def apply(self, phase, *, expected=None, status=0, stdout=b"", stderr=b"", timeout=45,
              launch_error=None, communication_error=None, settlement_error=None):
        login = object()
        process = Mock(returncode=status)
        process.communicate.return_value = (stdout, stderr)
        process.communicate.side_effect = communication_error

        @contextmanager
        def guard(*_arguments, **_options):
            if launch_error is not None:
                raise launch_error
            try:
                yield process
            finally:
                if settlement_error is not None:
                    raise settlement_error

        with patch.object(rehearse, "guarded_apply", side_effect=guard) as guarded:
            try:
                rehearse.guarded_restart_apply(login, self.binary, self.control, self.directory, self.approval,
                                               (self.private,), phase=phase, expected=expected, timeout=timeout)
            finally:
                guarded.assert_called_once_with(login, self.control, self.binary, "restart", "apply", "--directory",
                                                self.directory, "--approve", self.approval, stderr=subprocess.PIPE,
                                                successful=expected is not None)
                if launch_error is None:
                    process.communicate.assert_called_once_with(timeout=timeout)
                else:
                    process.communicate.assert_not_called()

    def failure(self, phase, **options):
        with self.assertRaises(RehearsalError) as failure:
            self.apply(phase, **options)
        message = str(failure.exception)
        self.assertIn(f"guarded restart {phase} receipt", message)
        for private in (str(self.binary), str(self.control), str(self.directory), self.approval,
                        self.private, "--approve", "::error::", "unknownFixtureField"):
            self.assertNotIn(private, message)
        return message

    def test_valid_refusals_and_a_successful_approved_receipt(self):
        for phase in ("unrelated approval refusal", "stale approval replay"):
            self.apply(phase, status=1, stdout=self.error_receipt)
        self.apply("approved apply", expected=self.expected, stdout=json.dumps(self.expected).encode(), timeout=100)

    def test_phase_exit_stderr_and_allowlisted_check_are_reported_without_raw_output(self):
        stdout = json.dumps({"status": "error", "message": self.private, "check": "services",
                             "unknownFixtureField": "::error::"}).encode()
        warning = sudo_warning(PRIVATE_HOSTNAME, TEMPORARY_FAILURE)
        message = self.failure("approved apply", expected=self.expected, status=1, stdout=stdout, stderr=warning)
        for fragment in ("SSH exit 1", "unexpected command exit", "sudo host resolution warning",
                         "unexpected receipt fields", "check=services"):
            self.assertIn(fragment, message)
        self.assertNotIn(PRIVATE_HOSTNAME.decode(), message)

    def test_exact_public_restart_errors_identify_failed_approved_apply_without_echo(self):
        for category, public_message in (
            ("approval", "The restart plan no longer matches. No services stopped. Review a new plan."),
            ("route", "Public HTTPS checks failed before downtime. Check the routes with doctor."),
            ("installation", "Could not verify this installation. Check the folder and service health with status "
             "before planning a restart."),
            ("stop-or-start", "Some services may be stopped. Inspect the original containers before starting any "
             "services. Do not repeat the restart."),
            ("verification", "The original containers started, but verification failed. Check local status and "
             "public HTTPS with doctor."),
        ):
            with self.subTest(category=category):
                stdout = json.dumps({"status": "error", "message": public_message}).encode()
                message = self.failure("approved apply", expected=self.expected, status=1, stdout=stdout, timeout=100)
                self.assertIn(f"failurePhase={category}", message)
                self.assertNotIn(public_message, message)
                self.assertNotIn("check=", message)

    def test_nonstring_modified_and_unrecognized_messages_remain_unknown(self):
        public_message = "Public HTTPS checks failed before downtime. Check the routes with doctor."
        for fields in (
            {},
            {"message": None},
            {"message": 1},
            {"message": [public_message]},
            {"message": {"text": public_message}},
            {"message": self.private},
            {"message": public_message + "\n::error::" + self.private},
            {"message": " " + public_message},
            {"message": public_message, "check": ["route"]},
            {"message": public_message, "check": self.private},
        ):
            with self.subTest(fields=fields):
                stdout = json.dumps({"status": "error", **fields}).encode()
                message = self.failure("approved apply", expected=self.expected, status=1, stdout=stdout)
                self.assertIn("failurePhase=unknown", message)
                self.assertNotIn("failurePhase=route", message)
                self.assertNotIn(public_message, message)
                self.assertNotIn("check=", message)

    def test_exit_signal_transport_and_unknown_checks_are_classified(self):
        for status, reason in ((-15, "SSH signal 15"), (255, "SSH transport or remote command failure"),
                               (126, "unexpected command exit"), (0, "unexpected command exit")):
            with self.subTest(status=status):
                stdout = json.dumps({"status": "error", "message": "Synthetic failure.",
                                     "check": self.private}).encode()
                stderr = b"::error::private diagnostic\x00" * 100
                message = self.failure("stale approval replay", status=status, stdout=stdout, stderr=stderr)
                self.assertIn(reason, message)
                self.assertIn(f"unexpected stderr ({len(stderr)} bytes)", message)
                self.assertIn("failurePhase=unknown", message)
                self.assertNotIn("check=", message)

    def test_missing_oversized_invalid_and_wrong_shape_receipts_are_classified(self):
        for stdout, reason in (
            (b"", "missing stdout receipt"),
            (b"a" * (OUTPUT_LIMIT + 1), f"stdout receipt exceeded {OUTPUT_LIMIT} bytes"),
            (b"::error::private-restart-value", "invalid JSON receipt"),
            (b'{"status":"error","check":"services","check":"route"}', "invalid JSON receipt"),
            (b'["error"]', "stdout receipt is not a JSON object"),
            (b'{"status":"error","message":""}', "incorrect receipt fields: message"),
        ):
            with self.subTest(reason=reason):
                message = self.failure("unrelated approval refusal", status=1, stdout=stdout)
                self.assertIn("SSH exit 1", message)
                self.assertIn(reason, message)
                self.assertNotIn("check=", message)

    def test_launch_timeout_and_settlement_have_distinct_messages(self):
        launch = self.failure("unrelated approval refusal", launch_error=OSError(self.private))
        self.assertIn("could not start SSH command", launch)
        timeout = self.failure("approved apply", expected=self.expected, timeout=100,
                               communication_error=subprocess.TimeoutExpired(self.private, 100))
        self.assertIn("SSH command timed out after 100s", timeout)
        settlement = self.failure("stale approval replay", status=1, stdout=self.error_receipt,
                                  settlement_error=RehearsalError(self.private))
        self.assertIn("SSH exit 1, guard did not confirm settlement", settlement)

    def test_output_and_settlement_io_failures_are_distinct_from_launch(self):
        output = self.failure("approved apply", expected=self.expected, communication_error=OSError(self.private))
        self.assertIn("could not read SSH command output", output)
        self.assertNotIn("could not start SSH command", output)
        settled = self.failure("stale approval replay", status=1, stdout=self.error_receipt,
                               settlement_error=OSError(self.private))
        self.assertIn("SSH exit 1, I/O error during guard settlement", settled)
        self.assertNotIn("could not start SSH command", settled)

    def test_settlement_io_failure_does_not_replace_the_primary_error(self):
        for options, cause in (
            ({"communication_error": OSError(self.private)}, "could not read SSH command output"),
            ({"communication_error": subprocess.TimeoutExpired(self.private, 100), "timeout": 100},
             "SSH command timed out after 100s"),
            ({"status": 1, "stdout": self.error_receipt}, "SSH exit 1, unexpected command exit"),
        ):
            with self.subTest(cause=cause):
                message = self.failure("approved apply", expected=self.expected,
                                       settlement_error=OSError(self.private), **options)
                self.assertIn(cause, message)
                self.assertNotIn("I/O error during guard settlement", message)
                self.assertNotIn("could not start SSH command", message)


if __name__ == "__main__":
    unittest.main()
