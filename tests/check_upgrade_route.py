# SPDX-License-Identifier: AGPL-3.0-only

from email.message import Message
from http.client import HTTPResponse, HTTPSConnection
from io import BytesIO
import json
from pathlib import Path
import socket
import ssl
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, call, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "setup" / "bundle"), str(ROOT / "deploy")]

import public_route
from first_install.stack import Sending, SetupError
from upgrade_route import verify_route

MCP_HOST = "mcp.example.org"
ISSUER_HOST = "issuer.example.org"
MCP_ORIGIN = f"https://{MCP_HOST}"
MCP_URL = MCP_ORIGIN + "/mcp"
ISSUER = f"https://{ISSUER_HOST}"
WIDGET_ORIGIN = "https://widget.example.org"
MCP_CHALLENGE = ("POST", "/mcp")
RESOURCE_METADATA = ("GET", "/.well-known/oauth-protected-resource/mcp")
ISSUER_METADATA = ("GET", "/.well-known/oauth-authorization-server")
PASSKEY_METADATA = ("GET", "/.well-known/webauthn")
CONNECTIONS_ROOT = ("GET", "/")
HOLDER_PASSKEYS = ("GET", "/passkeys")
SEND_REVIEW = ("GET", "/send-review")
CONNECTIONS = "/authorize?view=connections"
CORE_REQUESTS = (MCP_CHALLENGE, RESOURCE_METADATA, ISSUER_METADATA)
RESOURCE_URL = MCP_ORIGIN + RESOURCE_METADATA[1]
RESOURCE_DOCUMENT = {"resource": MCP_URL, "authorization_servers": [ISSUER]}
ISSUER_DOCUMENT = {
    "issuer": ISSUER,
    "authorization_endpoint": ISSUER + "/authorize",
    "token_endpoint": ISSUER + "/token",
    "code_challenge_methods_supported": ["S256"],
}
TARGETS_BY_HOST = {
    MCP_HOST: ((socket.AF_INET, ("192.0.2.12", 443)),),
    ISSUER_HOST: ((socket.AF_INET, ("192.0.2.13", 443)),),
}
HOST_BY_REQUEST = {
    MCP_CHALLENGE: MCP_HOST,
    RESOURCE_METADATA: MCP_HOST,
    ISSUER_METADATA: ISSUER_HOST,
    PASSKEY_METADATA: ISSUER_HOST,
    CONNECTIONS_ROOT: ISSUER_HOST,
    HOLDER_PASSKEYS: ISSUER_HOST,
    SEND_REVIEW: ISSUER_HOST,
}
UNTRUSTED_DETAIL = "::error::fictional route detail"
ACTIVE_SENDING = Sending(host="postfix-mailcow", store_id="a" * 64)


def json_response(document):
    return 200, [], json.dumps(document).encode()


def bearer_challenge(resource_url):
    return f'Bearer resource_metadata="{resource_url}"'


class UpgradeRouteTests(unittest.TestCase):
    def setUp(self):
        self.host = SimpleNamespace(
            mcp=MCP_HOST,
            issuer=ISSUER_HOST,
            chat_passkeys=True,
            chat_passkey_origin=WIDGET_ORIGIN,
            connections=False,
            sending=Sending(),
        )
        self.requests = []
        self.http_request = None
        self.public_request = public_route.doctor_public_request
        self.responses = {
            MCP_CHALLENGE: (401, [bearer_challenge(RESOURCE_URL)], b""),
            RESOURCE_METADATA: json_response(RESOURCE_DOCUMENT),
            ISSUER_METADATA: json_response(ISSUER_DOCUMENT),
            PASSKEY_METADATA: json_response({"origins": [WIDGET_ORIGIN]}),
            CONNECTIONS_ROOT: (302, [CONNECTIONS], b""),
            HOLDER_PASSKEYS: (404, [], b""),
            SEND_REVIEW: (404, [], b""),
        }
        self.resolve = self.enterContext(patch.object(
            public_route,
            "doctor_resolve_public",
            side_effect=lambda address: TARGETS_BY_HOST[address.hostname],
        ))
        self.enterContext(patch.object(public_route, "doctor_public_request", self.reply))
        for name in ("getaddrinfo", "create_connection"):
            self.enterContext(patch.object(socket, name, side_effect=AssertionError("test network access")))

    def reply(self, address, targets, method, path):
        request = (method, path)
        expected_host = HOST_BY_REQUEST[request]
        self.assertEqual(address.hostname, expected_host)
        self.assertEqual(targets, TARGETS_BY_HOST[expected_host])
        self.requests.append(request)
        if request == self.http_request:
            return self.public_request(address, targets, method, path)
        response = self.responses[request]
        if isinstance(response, Exception):
            raise response
        return response

    def use_http_response(self, request, content_type):
        self.http_request = request
        response = MagicMock(spec=HTTPResponse)
        response.status = 200
        response.headers = Message()
        response.headers["Content-Type"] = content_type
        response.getheader.side_effect = response.headers.get
        response.getheaders.side_effect = lambda: list(response.headers.items())
        response.__enter__.return_value = response
        connection = Mock(spec=HTTPSConnection)
        connection.getresponse.return_value = response
        self.enterContext(patch.object(public_route, "DoctorPublicConnection", return_value=connection))
        return connection, response

    def assert_route_failure(self, check, outcome, *, status=None, check_passkeys=False, check_connections=True):
        with self.assertRaises(SetupError) as error:
            verify_route(self.host, check_passkeys=check_passkeys, check_connections=check_connections)
        evidence = error.exception.outcome
        self.assertEqual(evidence["routeCheck"], check)
        self.assertEqual(evidence["routeOutcome"], outcome)
        if status is None:
            self.assertNotIn("routeHttpStatus", evidence)
        else:
            self.assertIs(type(evidence["routeHttpStatus"]), int)
            self.assertEqual(evidence["routeHttpStatus"], status)
        diagnostic = f"{error.exception} {evidence!r}"
        for private_detail in (
            UNTRUSTED_DETAIL,
            self.host.mcp,
            self.host.issuer,
            WIDGET_ORIGIN,
            MCP_CHALLENGE[1],
            RESOURCE_METADATA[1],
            ISSUER_METADATA[1],
            PASSKEY_METADATA[1],
        ):
            self.assertNotIn(private_detail, diagnostic)

    def test_default_verifies_core_route_only(self):
        self.assertIs(verify_route(self.host), True)
        self.assertEqual(self.requests, list(CORE_REQUESTS))

    def test_opted_in_passkeys_require_widget_origin(self):
        self.assertIs(verify_route(self.host, check_passkeys=True), True)
        self.assertEqual(self.requests, [*CORE_REQUESTS, PASSKEY_METADATA])

    def test_withdrawn_passkeys_require_http_404(self):
        self.host.chat_passkeys = False
        self.host.chat_passkey_origin = None
        self.responses[PASSKEY_METADATA] = (404, [], UNTRUSTED_DETAIL.encode())
        self.assertIs(verify_route(self.host, check_passkeys=True), True)
        self.assertEqual(self.requests, [*CORE_REQUESTS, PASSKEY_METADATA])

    def test_managed_issuer_verifies_sending_routes_on_same_public_target(self):
        self.host.connections = True
        for sending, passkeys, review in ((Sending(), 404, 404), (ACTIVE_SENDING, 403, 200)):
            with self.subTest(passkeys=passkeys, review=review):
                self.requests.clear()
                self.host.sending = sending
                self.responses[HOLDER_PASSKEYS] = (passkeys, [], b"")
                self.responses[SEND_REVIEW] = (review, [], b"")
                self.assertIs(verify_route(self.host), True)
                self.assertEqual(self.requests, [*CORE_REQUESTS, CONNECTIONS_ROOT, HOLDER_PASSKEYS, SEND_REVIEW])

    def test_source_with_broken_sending_routes_can_be_replaced_with_sending_disabled(self):
        self.host.connections = True
        self.host.sending = ACTIVE_SENDING
        self.responses[CONNECTIONS_ROOT] = (503, [], UNTRUSTED_DETAIL.encode())
        self.responses[HOLDER_PASSKEYS] = (502, [], UNTRUSTED_DETAIL.encode())
        self.responses[SEND_REVIEW] = (502, [], UNTRUSTED_DETAIL.encode())

        self.assertIs(verify_route(self.host, check_connections=False), True)
        self.assertEqual(self.requests, list(CORE_REQUESTS))
        self.requests.clear()
        self.assert_route_failure("connections", "http-status", status=503)
        self.assertEqual(self.requests, [*CORE_REQUESTS, CONNECTIONS_ROOT])

        self.requests.clear()
        with patch.dict(self.responses, {ISSUER_METADATA: (503, [], UNTRUSTED_DETAIL.encode())}):
            self.assert_route_failure("issuer-metadata", "http-status", status=503, check_connections=False)
        self.assertEqual(self.requests, list(CORE_REQUESTS))

        self.requests.clear()
        replacement = SimpleNamespace(**(vars(self.host) | {"sending": Sending()}))
        self.responses[CONNECTIONS_ROOT] = (302, [CONNECTIONS], b"")
        self.responses[HOLDER_PASSKEYS] = (404, [], b"")
        self.responses[SEND_REVIEW] = (404, [], b"")
        self.assertIs(verify_route(replacement, check_connections=True), True)
        self.assertEqual(self.requests, [*CORE_REQUESTS, CONNECTIONS_ROOT, HOLDER_PASSKEYS, SEND_REVIEW])

    def test_managed_root_refuses_missing_route_or_noncanonical_redirect(self):
        self.host.connections = True
        for status, locations, outcome in (
            (404, [], "http-status"),
            (301, [CONNECTIONS], "http-status"),
            (302, [], "invalid-redirect"),
            (302, [CONNECTIONS, CONNECTIONS], "invalid-redirect"),
            (302, [ISSUER + CONNECTIONS], "invalid-redirect"),
            (302, [CONNECTIONS + "&state=" + UNTRUSTED_DETAIL], "invalid-redirect"),
        ):
            with self.subTest(status=status, outcome=outcome, locations=len(locations)):
                self.requests.clear()
                self.responses[CONNECTIONS_ROOT] = (status, locations, UNTRUSTED_DETAIL.encode())
                self.assert_route_failure("connections", outcome, status=status)
                self.assertEqual(self.requests, [*CORE_REQUESTS, CONNECTIONS_ROOT])

    def test_real_http_response_keeps_duplicate_location_headers_for_route_rejection(self):
        self.host.connections = True
        _, response = self.use_http_response(CONNECTIONS_ROOT, "text/html")
        response.status = 302
        response.headers["Location"] = CONNECTIONS
        response.headers["Location"] = CONNECTIONS
        response.read.return_value = b""
        self.assert_route_failure("connections", "invalid-redirect", status=302)
        self.assertEqual(self.requests, [*CORE_REQUESTS, CONNECTIONS_ROOT])

    def test_managed_passkey_route_requires_exact_enabled_or_disabled_anonymous_status(self):
        self.host.connections = True
        for sending, status in ((Sending(), 403), (ACTIVE_SENDING, 404), (ACTIVE_SENDING, 200), (Sending(), 302)):
            with self.subTest(status=status):
                self.requests.clear()
                self.host.sending = sending
                self.responses[HOLDER_PASSKEYS] = (status, [], UNTRUSTED_DETAIL.encode())
                self.assert_route_failure("holder-passkeys", "http-status", status=status)
                self.assertEqual(self.requests, [*CORE_REQUESTS, CONNECTIONS_ROOT, HOLDER_PASSKEYS])

    def test_managed_send_review_requires_exact_inert_landing_status(self):
        self.host.connections = True
        for sending, passkeys, status in ((Sending(), 404, 200), (ACTIVE_SENDING, 403, 404),
                                         (ACTIVE_SENDING, 403, 403), (Sending(), 404, 302)):
            with self.subTest(status=status):
                self.requests.clear()
                self.host.sending = sending
                self.responses[HOLDER_PASSKEYS] = (passkeys, [], b"")
                self.responses[SEND_REVIEW] = (status, [], UNTRUSTED_DETAIL.encode())
                self.assert_route_failure("send-review", "http-status", status=status)
                self.assertEqual(self.requests, [*CORE_REQUESTS, CONNECTIONS_ROOT, HOLDER_PASSKEYS, SEND_REVIEW])

    def test_first_unexpected_http_status_stops_requests(self):
        cases = (
            (MCP_CHALLENGE, "mcp-challenge", 302, True),
            (RESOURCE_METADATA, "resource-metadata", 503, True),
            (ISSUER_METADATA, "issuer-metadata", 429, True),
            (PASSKEY_METADATA, "passkey-associated", 403, True),
            (PASSKEY_METADATA, "passkey-withdrawn", 200, False),
        )
        requests = (*CORE_REQUESTS, PASSKEY_METADATA)
        for request, check, status, passkeys_enabled in cases:
            with self.subTest(check=check):
                self.requests.clear()
                self.host.chat_passkeys = passkeys_enabled
                with patch.dict(self.responses, {request: (status, [], UNTRUSTED_DETAIL.encode())}):
                    self.assert_route_failure(check, "http-status", status=status, check_passkeys=True)
                self.assertEqual(self.requests, list(requests[:requests.index(request) + 1]))

    def test_unauthorized_requires_exact_bearer_resource_metadata_url(self):
        for challenge in (
            [],
            [f'Basic resource_metadata="{RESOURCE_URL}"'],
            [f'Bearer realm="{UNTRUSTED_DETAIL}"'],
            [bearer_challenge(RESOURCE_URL + "?fictional=other")],
        ):
            with self.subTest(challenge=challenge):
                self.requests.clear()
                self.responses[MCP_CHALLENGE] = (401, challenge, b"")
                self.assert_route_failure("mcp-challenge", "invalid-challenge", status=401)
                self.assertEqual(self.requests, [MCP_CHALLENGE])

    def test_resource_metadata_rejects_wrong_malformed_duplicate_and_oversized_json(self):
        resource_json = json.dumps(RESOURCE_DOCUMENT).encode()
        duplicate_resource = b'{"resource":' + json.dumps(MCP_URL).encode() + b"," + resource_json[1:]
        cases = {
            "wrong_resource": json_response({**RESOURCE_DOCUMENT, "resource": ISSUER}),
            "malformed": (200, [], b'{"fictional":' + UNTRUSTED_DETAIL.encode()),
            "nan": (200, [], resource_json[:-1] + b', "fictional": NaN}'),
            "infinity": (200, [], resource_json[:-1] + b', "fictional": Infinity}'),
            "duplicate": (200, [], duplicate_resource),
            "oversized": (200, [], resource_json + (b" " * (1024 * 1024))),
        }
        for case, response in cases.items():
            with self.subTest(case=case):
                self.requests.clear()
                self.responses[RESOURCE_METADATA] = response
                self.assert_route_failure(
                    "resource-metadata", "invalid-metadata", status=200, check_passkeys=True
                )
                self.assertEqual(self.requests, [MCP_CHALLENGE, RESOURCE_METADATA])

    def test_issuer_metadata_requires_exact_issuer_and_s256(self):
        for field, value in (
            ("issuer", "https://other.example.org"),
            ("authorization_endpoint", "https://other.example.org/authorize"),
            ("token_endpoint", "https://other.example.org/token"),
            ("code_challenge_methods_supported", ["plain"]),
        ):
            with self.subTest(field=field):
                self.requests.clear()
                self.responses[ISSUER_METADATA] = json_response({**ISSUER_DOCUMENT, field: value})
                self.assert_route_failure(
                    "issuer-metadata", "invalid-metadata", status=200, check_passkeys=True
                )
                self.assertEqual(self.requests, list(CORE_REQUESTS))

    def test_passkey_metadata_rejects_other_or_unstructured_origins(self):
        for origins in (["https://other.example.org"], WIDGET_ORIGIN):
            with self.subTest(origins=origins):
                self.requests.clear()
                self.responses[PASSKEY_METADATA] = json_response({"origins": origins})
                self.assert_route_failure(
                    "passkey-associated", "invalid-metadata", status=200, check_passkeys=True
                )
                self.assertEqual(self.requests, [*CORE_REQUESTS, PASSKEY_METADATA])

    def test_unobserved_http_status_is_never_reported(self):
        for status in (None, False, "503", 99, 600):
            with self.subTest(status=status):
                self.requests.clear()
                self.responses[RESOURCE_METADATA] = (status, [], UNTRUSTED_DETAIL.encode())
                self.assert_route_failure("resource-metadata", "unknown", check_passkeys=True)
                self.assertEqual(self.requests, [MCP_CHALLENGE, RESOURCE_METADATA])

    def test_request_exceptions_keep_first_failed_check_and_safe_outcome(self):
        for failure, outcome in (
            (ConnectionRefusedError, "connection"),
            (ssl.SSLCertVerificationError, "certificate"),
            (ssl.SSLError, "connection"),
            (public_route.DoctorRouteDeadline, "timeout"),
            (TimeoutError, "timeout"),
            (RuntimeError, "unknown"),
        ):
            with self.subTest(outcome=outcome, exception=failure.__name__):
                self.requests.clear()
                self.responses[ISSUER_METADATA] = failure(UNTRUSTED_DETAIL)
                self.assert_route_failure("issuer-metadata", outcome, check_passkeys=True)
                self.assertEqual(self.requests, list(CORE_REQUESTS))

    def test_ssl_io_failure_on_secure_channel_is_a_connection_failure(self):
        for operation in ("request", "getresponse"):
            with self.subTest(operation=operation):
                self.requests.clear()
                connection, response = self.use_http_response(RESOURCE_METADATA, "application/json")
                connection.sock = Mock(spec=ssl.SSLSocket)
                getattr(connection, operation).side_effect = ssl.SSLError(UNTRUSTED_DETAIL)

                self.assert_route_failure("resource-metadata", "connection", check_passkeys=True)

                self.assertEqual(self.requests, [MCP_CHALLENGE, RESOURCE_METADATA])
                connection.request.assert_called_once()
                if operation == "getresponse":
                    connection.getresponse.assert_called_once()
                else:
                    connection.getresponse.assert_not_called()
                response.read.assert_not_called()

    def test_ssl_handshake_failure_is_distinct_from_connection_failure(self):
        self.http_request = RESOURCE_METADATA
        raw_socket = Mock(spec=socket.socket)
        context = Mock(spec=ssl.SSLContext)
        context.wrap_socket.side_effect = ssl.SSLError(UNTRUSTED_DETAIL)
        with (
            patch.object(socket, "socket", return_value=raw_socket),
            patch.object(ssl, "SSLContext", return_value=context),
        ):
            self.assert_route_failure("resource-metadata", "tls-handshake", check_passkeys=True)

        self.assertEqual(self.requests, [MCP_CHALLENGE, RESOURCE_METADATA])
        raw_socket.connect.assert_called_once_with(TARGETS_BY_HOST[MCP_HOST][0][1])
        context.wrap_socket.assert_called_once_with(raw_socket, server_hostname=MCP_HOST)

    def test_body_read_timeout_retains_observed_http_status(self):
        connection, response = self.use_http_response(RESOURCE_METADATA, "application/json")
        response.read.side_effect = TimeoutError(UNTRUSTED_DETAIL)

        self.assert_route_failure("resource-metadata", "timeout", status=200, check_passkeys=True)

        self.assertEqual(self.requests, [MCP_CHALLENGE, RESOURCE_METADATA])
        connection.request.assert_called_once()
        response.read.assert_called_once()

    def test_passkey_listing_rejects_json_served_as_plain_text(self):
        connection, response = self.use_http_response(PASSKEY_METADATA, "text/plain")
        body = json.dumps({"origins": [WIDGET_ORIGIN]}).encode()
        response.read.side_effect = BytesIO(body).read

        self.assert_route_failure("passkey-associated", "invalid-metadata", status=200, check_passkeys=True)

        self.assertEqual(self.requests, [*CORE_REQUESTS, PASSKEY_METADATA])
        connection.request.assert_called_once()

    def test_invalid_resolved_target_stops_before_any_request(self):
        self.resolve.side_effect = public_route.DoctorRouteTargetError(UNTRUSTED_DETAIL)
        self.assert_route_failure("mcp-challenge", "invalid-target")
        self.assertEqual(self.requests, [])
        self.resolve.assert_called_once()

    def test_route_doctor_preserves_two_argument_statuses(self):
        for reply, issuer_status in (
            (json_response(ISSUER_DOCUMENT), "issuer_metadata_matches"),
            (json_response({}), "issuer_metadata_mismatch"),
        ):
            with self.subTest(issuer_status=issuer_status):
                self.requests.clear()
                record = Mock()
                self.responses[ISSUER_METADATA] = reply
                public_route.doctor_check_route(record, (MCP_URL, ISSUER, False))
                self.assertEqual(record.call_args_list, [
                    call("public_challenge", "expected_challenge"),
                    call("resource_metadata", "resource_metadata_matches"),
                    call("issuer_metadata", issuer_status),
                ])
                self.assertEqual(self.requests, list(CORE_REQUESTS))


if __name__ == "__main__":
    unittest.main()
