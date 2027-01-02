#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only

import os
from pathlib import Path
import runpy
import signal
import socket
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

REPOSITORY = Path(__file__).resolve().parents[1]
SSH_FIXTURE = REPOSITORY / "tests" / "ssh_install"
sys.path[:0] = [str(REPOSITORY / "setup" / "bundle"), str(REPOSITORY / "deploy")]

import public_route
import upgrade
from first_install.stack import Sending, SetupError
from upgrade_route import verify_route


ROUTE_FAILURE = {
    "routeCheck": "mcp-challenge",
    "routeOutcome": "http-status",
    "routeHttpStatus": 502,
}
PRIVATE_DETAIL = "synthetic-private-route-detail"
PRIVATE_REPLY = f"::error::{PRIVATE_DETAIL}"


class UpgradeRouteReceiptTests(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)
        for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
            self.addCleanup(signal.signal, signum, signal.getsignal(signum))

        self.observed = {"engine": {}, "networks": {}, "volumes": {}}
        self.installed = self.project(directory, "original")
        self.target = self.project(directory, "replacement")
        compose = directory / "compose.yaml"
        compose.write_bytes(self.installed._compose_bytes)
        compose.chmod(0o600)

        self.notify = Mock()
        self.backup = self.enterContext(
            patch.object(upgrade, "save_backup", return_value=None),
        )
        self.activate = self.enterContext(
            patch.object(upgrade, "activate_stopped_project", return_value=None),
        )
        self.enterContext(patch.object(
            public_route,
            "doctor_resolve_public",
            return_value=[(socket.AF_INET, ("192.0.2.10", 443))],
        ))
        self.request = self.enterContext(patch.object(
            public_route,
            "doctor_public_request",
            return_value=(502, [], PRIVATE_REPLY.encode()),
        ))

    def project(self, directory, name):
        project = Mock(spec=[
            "_prepare_image", "check_image", "observe",
            "stop_reviewed", "check_stopped", "restart_reviewed", "owner_checks",
            "activate_mailbox_owners", "_installed_compose", "_stop_connections",
            "_compose_bytes", "host", "mailbox_owners_active",
        ])
        project._compose_bytes = b"services: {}\n"
        project.host = SimpleNamespace(
            directory=directory,
            mcp=f"{name}-mcp.example",
            issuer=f"{name}-issuer.example",
            chat_passkeys=False,
            connections=False,
            sending=Sending(),
            image=f"example.com/ponsonby:{name}",
            project="ponsonby",
        )
        project.observe.return_value = self.observed
        project.owner_checks.return_value = {"owners": 1}
        project.mailbox_owners_active.return_value = False
        return project

    def fail_upgrade(self, route):
        with self.assertRaises(SetupError) as raised:
            upgrade.perform(
                self.fd, self.installed, self.target, self.observed, self.notify, route,
                requires_activation=True,
            )
        fault = raised.exception
        self.assertEqual(
            {key: fault.outcome.get(key) for key in ROUTE_FAILURE},
            ROUTE_FAILURE,
        )
        self.request.assert_called_once()
        self.assertFalse(
            PRIVATE_DETAIL in str(fault) or PRIVATE_DETAIL in repr(fault.outcome),
            "upgrade error exposed the response body",
        )
        return fault.outcome

    def test_existing_route_failure_precedes_downtime(self):
        def route(host, *, check_passkeys=False, check_connections=False):
            return verify_route(host, check_passkeys=check_passkeys, check_connections=check_connections)

        outcome = self.fail_upgrade(route)

        self.assertEqual(outcome.get("preflight"), "existingRoute")
        self.installed.stop_reviewed.assert_not_called()
        self.activate.assert_not_called()

    def fail_replacement(self, expected_recovery):
        def route(host, *, check_passkeys=False, check_connections=True):
            if host is self.target.host:
                return verify_route(host, check_passkeys=check_passkeys, check_connections=check_connections)
            return True

        outcome = self.fail_upgrade(route)

        self.assertEqual(outcome.get("stage"), "discovery")
        self.assertEqual(outcome.get("recovery"), expected_recovery)
        self.backup.assert_called_once()
        self.installed.stop_reviewed.assert_called_once_with(self.observed)
        self.installed.restart_reviewed.assert_not_called()
        self.target._stop_connections.assert_called_once_with({
            "mcp", "sign-in", "event-delivery",
        })

    def test_replacement_route_failure_preserves_isolation_and_backup(self):
        self.fail_replacement("isolated")

    def test_replacement_route_receipt_survives_isolation_failure(self):
        self.target._stop_connections.side_effect = SetupError("synthetic stop failure")
        self.fail_replacement("isolateNow")

    def test_recovery_route_failure_preserves_the_original_stage(self):
        self.target.owner_checks.side_effect = SetupError("synthetic enrollment failure")

        def route(host, *, check_passkeys=False, check_connections=False):
            if host is self.installed.host and self.installed.restart_reviewed.called:
                return verify_route(host, check_passkeys=check_passkeys, check_connections=check_connections)
            return True

        outcome = self.fail_upgrade(route)

        self.assertEqual(outcome.get("stage"), "targetEnrollment")
        self.assertEqual(outcome.get("recovery"), "checkOriginal")
        self.assertEqual(outcome.get("recoveryCheck"), "discovery")
        self.backup.assert_called_once()
        self.installed.restart_reviewed.assert_called_once_with(self.observed)


class SshRouteReceiptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch.object(sys, "path", [str(SSH_FIXTURE), *sys.path]):
            fixture = runpy.run_path(str(SSH_FIXTURE / "upgrade.py"))
        cls.machine_summary = staticmethod(fixture["machine_summary"])

    def summary(self, **fields):
        error = {"status": "error", "stage": "discovery", "recovery": "isolated"}
        return self.machine_summary([{**error, **fields}])

    def test_error_summary_includes_valid_route_failure(self):
        for http_status in (100, 502, 599):
            with self.subTest(http_status=http_status):
                summary = self.summary(**{**ROUTE_FAILURE, "routeHttpStatus": http_status})
                self.assertIn("stage=discovery", summary)
                self.assertIn("recovery=isolated", summary)
                self.assertIn("routeCheck=mcp-challenge", summary)
                self.assertIn("routeOutcome=http-status", summary)
                self.assertIn(f"routeHttpStatus={http_status}", summary)

    def test_error_summary_preserves_timeout_after_metadata_headers(self):
        summary = self.summary(
            routeCheck="resource-metadata", routeOutcome="timeout", routeHttpStatus=200,
        )
        self.assertIn("routeCheck=resource-metadata", summary)
        self.assertIn("routeOutcome=timeout", summary)
        self.assertIn("routeHttpStatus=200", summary)

    def test_error_summary_preserves_managed_connections_and_holder_passkey_failures(self):
        for check, outcome, http_status in (
            ("connections", "http-status", 404),
            ("connections", "invalid-redirect", 302),
            ("holder-passkeys", "http-status", 403),
            ("holder-passkeys", "http-status", 404),
            ("send-review", "http-status", 200),
            ("send-review", "http-status", 404),
        ):
            with self.subTest(check=check, outcome=outcome, http_status=http_status):
                summary = self.summary(routeCheck=check, routeOutcome=outcome, routeHttpStatus=http_status,
                                       location=f"https://{PRIVATE_DETAIL}.example/", body=PRIVATE_REPLY)
                self.assertIn(f"routeCheck={check}", summary)
                self.assertIn(f"routeOutcome={outcome}", summary)
                self.assertIn(f"routeHttpStatus={http_status}", summary)
                self.assertNotIn(PRIVATE_DETAIL, summary)

    def test_error_summary_rejects_inconsistent_managed_route_receipts(self):
        for check, outcome, http_status in (
            ("connections", "http-status", 302),
            ("connections", "invalid-redirect", 404),
            ("holder-passkeys", "invalid-redirect", 302),
            ("send-review", "invalid-redirect", 302),
        ):
            with self.subTest(check=check, outcome=outcome, http_status=http_status):
                summary = self.summary(routeCheck=check, routeOutcome=outcome, routeHttpStatus=http_status)
                self.assertIn("routeCheck=unknown", summary)
                self.assertIn("routeOutcome=unknown", summary)
                self.assertNotIn("routeHttpStatus=", summary)

    def test_connection_failure_summary_has_no_invented_http_status(self):
        summary = self.summary(routeCheck="issuer-metadata", routeOutcome="connection")
        self.assertIn("routeCheck=issuer-metadata", summary)
        self.assertIn("routeOutcome=connection", summary)
        self.assertNotIn("routeHttpStatus=", summary)

    def test_explicit_unknown_cause_and_legacy_error_have_no_http_status(self):
        unknown = self.summary(routeCheck="unknown", routeOutcome="unknown")
        self.assertIn("routeCheck=unknown", unknown)
        self.assertIn("routeOutcome=unknown", unknown)
        self.assertNotIn("routeHttpStatus=", unknown)

        legacy = self.summary()
        self.assertIn("stage=discovery", legacy)
        self.assertIn("recovery=isolated", legacy)
        self.assertNotIn("routeCheck=", legacy)
        self.assertNotIn("routeOutcome=", legacy)
        self.assertNotIn("routeHttpStatus=", legacy)

    def test_route_diagnostics_are_omitted_without_error_status(self):
        for status in ("verified", "error-like"):
            with self.subTest(status=status):
                summary = self.summary(status=status, **ROUTE_FAILURE)
                self.assertNotIn("routeCheck=", summary)
                self.assertNotIn("routeOutcome=", summary)
                self.assertNotIn("routeHttpStatus=", summary)

    def test_error_summary_rejects_bogus_http_status(self):
        for status in (99, 600, True, "502", {"http": 502}):
            with self.subTest(status=type(status).__name__):
                summary = self.summary(**{**ROUTE_FAILURE, "routeHttpStatus": status})
                self.assertNotIn("routeHttpStatus=", summary)

        inconsistent = self.summary(
            routeCheck="mcp-challenge", routeOutcome="timeout", routeHttpStatus=502,
        )
        self.assertNotIn("routeHttpStatus=", inconsistent)

    def test_error_summary_does_not_echo_untrusted_diagnostic_data(self):
        hostile = f"mcp-challenge\n{PRIVATE_REPLY}"
        oversized = "invalid-metadata" * 8192 + PRIVATE_DETAIL
        for label, value in (
            ("workflow command", hostile),
            ("oversized text", oversized),
            ("nested value", {"raw": PRIVATE_REPLY}),
        ):
            with self.subTest(case=label):
                summary = self.summary(
                    routeCheck=value,
                    routeOutcome=value,
                    routeHttpStatus=value,
                    backup=f"/private/{PRIVATE_DETAIL}",
                    raw=value,
                )
                self.assertFalse(PRIVATE_DETAIL in summary, "summary exposed private data")
                self.assertFalse("\n" in summary, "summary emitted an extra line")
                self.assertLess(len(summary), 1024)
                self.assertNotIn("routeHttpStatus=", summary)
                for field in ("routeCheck", "routeOutcome"):
                    diagnostics = [
                        part for part in summary.split(", ") if part.startswith(f"{field}=")
                    ]
                    self.assertTrue(
                        not diagnostics or diagnostics == [f"{field}=unknown"],
                        f"summary emitted an unrecognized {field}",
                    )


if __name__ == "__main__":
    unittest.main()
