import ipaddress
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import rehearse
from ssh_session import RehearsalError, fixture_hosts, stderr_summary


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


if __name__ == "__main__":
    unittest.main()
