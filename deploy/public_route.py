# SPDX-License-Identifier: AGPL-3.0-only
"""Check the two enrolled public origins without following discovered URLs."""

from http.client import HTTPException, HTTPSConnection
import ipaddress
import json
import re
import signal
import socket
import ssl
import subprocess
import sys
from urllib.parse import urlsplit
from urllib.request import parse_http_list

from json_fields import unique_json_fields


MCP_METADATA_PATH = "/.well-known/oauth-protected-resource"
MCP_METADATA_LIMIT = 8192
AUTH_TOKEN = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
AUTH_TOKEN68 = re.compile(r"[A-Za-z0-9._~+/-]+=*")
# RFC 9110 quoted-string, including quoted pairs and HTTP field bytes above ASCII.
AUTH_QUOTED_STRING = r'"(?:[\t\x20-\x21\x23-\x5b\x5d-\x7e\x80-\xff]|\\[\t\x20-\x7e\x80-\xff])*"'
AUTH_LIST_MEMBER = re.compile(rf'([^",]*(?:{AUTH_QUOTED_STRING}[^",]*)*)(?:,|\Z)')
AUTH_CHALLENGE = re.compile(rf"({AUTH_TOKEN})(?:[ \t]+([^ \t].*))?")
AUTH_PARAMETER = re.compile(
    rf"({AUTH_TOKEN})[ \t]*=[ \t]*({AUTH_QUOTED_STRING}|{AUTH_TOKEN})"
)

DOCTOR_PASSKEY_PATH = "/.well-known/webauthn"
DOCTOR_ISSUER_PATH = "/.well-known/oauth-authorization-server"
DOCTOR_IPV6_UNICAST = ipaddress.IPv6Network("2000::/3")


def has_bearer_metadata_challenge(headers, metadata_url):
    bearer_parameters = None
    parameters = None
    for header in headers:
        offset = 0
        while offset < len(header):
            member = AUTH_LIST_MEMBER.match(header, offset)
            if member is None:
                return False
            offset = member.end()
            value = member[1].strip(" \t")
            if not value:
                continue

            # A comma can introduce another parameter or a new challenge.
            parameter = AUTH_PARAMETER.fullmatch(value)
            if parameter is None:
                challenge = AUTH_CHALLENGE.fullmatch(value)
                if challenge is None:
                    return False
                scheme, credentials = challenge.groups()
                if credentials is not None:
                    parameter = AUTH_PARAMETER.fullmatch(credentials)
                    if parameter is None and not AUTH_TOKEN68.fullmatch(credentials):
                        return False
                parameters = {} if parameter is not None else None
                if scheme.lower() == "bearer":
                    if bearer_parameters is not None or parameters is None:
                        return False
                    bearer_parameters = parameters

            if parameter is not None:
                name, value = parameter.groups()
                name = name.lower()
                if parameters is None or name in parameters:
                    return False
                parameters[name] = value

    if bearer_parameters is None:
        return False
    metadata = bearer_parameters.get("resource_metadata")
    if metadata is None:
        return False
    if metadata.startswith('"'):
        # Membership and quoting are already validated. Decode only this value.
        metadata = parse_http_list(metadata)[0][1:-1]
    return metadata == metadata_url


class DoctorRouteTargetError(ValueError):
    pass


class DoctorRouteDeadline(HTTPException):
    pass


def doctor_https_address(value, *, origin_only=False):
    if not isinstance(value, str) or not re.fullmatch(r"https://[!-~]{1,1016}", value):
        raise DoctorRouteTargetError
    address = urlsplit(value)
    host = address.hostname
    if not host or address.username or address.password or "?" in value or "#" in value or "\\" in value:
        raise DoctorRouteTargetError
    labels = host.split(".")
    if len(labels) < 2 or len(host) > 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels
    ) or not re.search(r"[a-z]", labels[-1]):
        raise DoctorRouteTargetError
    if address.port is not None and not 1 <= address.port <= 65535:
        raise DoctorRouteTargetError
    expected_authority = host if address.port is None else f"{host}:{address.port}"
    if address.netloc != expected_authority or (origin_only and address.path):
        raise DoctorRouteTargetError
    return address


DOCTOR_RESOLVE = """
import json, socket, sys
addresses = socket.getaddrinfo(sys.argv[1], int(sys.argv[2]), type=socket.SOCK_STREAM)
print(json.dumps([address[4] for address in addresses[:33]]))
"""


def doctor_resolve_public(address):
    # NSS and DNS lookup can block independently of the socket timeout.
    result = subprocess.run(
        [sys.executable, "-I", "-c", DOCTOR_RESOLVE, address.hostname, str(address.port or 443)],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=5,
    )
    candidates = json.loads(result.stdout)
    if not 0 < len(candidates) <= 32:
        raise DoctorRouteTargetError
    targets = []
    for candidate in candidates:
        ip = ipaddress.ip_address(candidate[0])
        if not ip.is_global or ip.is_multicast or ip.is_reserved:
            raise DoctorRouteTargetError
        if ip.version == 6:
            if ip not in DOCTOR_IPV6_UNICAST or ip.sixtofour or ip.teredo or "%" in candidate[0] or candidate[3]:
                raise DoctorRouteTargetError
            targets.append((socket.AF_INET6, tuple(candidate)))
        else:
            targets.append((socket.AF_INET, tuple(candidate)))
    return tuple(dict.fromkeys(targets))


class DoctorPublicConnection(HTTPSConnection):
    def __init__(self, address, targets):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_default_certs(ssl.Purpose.SERVER_AUTH)
        super().__init__(address.hostname, address.port, timeout=3, context=context)
        self.targets = targets

    def connect(self):
        for family, destination in self.targets:
            connection = socket.socket(family, socket.SOCK_STREAM)
            try:
                connection.settimeout(self.timeout)
                connection.connect(destination)
                self.sock = self._context.wrap_socket(connection, server_hostname=self.host)
                return
            except ssl.SSLError:
                raise
            except OSError:
                continue
            finally:
                if self.sock is None:
                    connection.close()
        raise OSError


def doctor_public_request(address, targets, method, path):
    def expire(_signal, _frame):
        raise DoctorRouteDeadline

    previous_handler = signal.signal(signal.SIGALRM, expire)
    signal.setitimer(signal.ITIMER_REAL, 8)
    try:
        connection = DoctorPublicConnection(address, targets)
        try:
            headers = {"Accept": "application/json", "Cache-Control": "no-cache"}
            body = None
            if method == "POST":
                headers.update({"Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
                body = b"{}"
            connection.request(method, path, body=body, headers=headers)
            with connection.getresponse() as response:
                if path == DOCTOR_PASSKEY_PATH and response.status == 200 and (
                    len(response.headers.get_all("Content-Type", [])) != 1
                    or response.headers.get_content_type() != "application/json"
                ):
                    raise ValueError
                challenges = response.headers.get_all("WWW-Authenticate", [])
                detail = response.read(MCP_METADATA_LIMIT + 1) if method == "GET" and response.status == 200 else b""
                return response.status, challenges, detail
        finally:
            connection.close()
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous_handler)


def doctor_metadata_document(status, content):
    if status == 200 and len(content) <= MCP_METADATA_LIMIT:
        try:
            document = json.loads(content.decode("utf-8"), object_pairs_hook=unique_json_fields)
        except (ValueError, RecursionError):
            return {}
        if isinstance(document, dict):
            return document
    return {}


def doctor_check_route(record, identity, *, passkey_origins=None):
    resource, issuer, identify_issuer = identity
    try:
        address = doctor_https_address(resource)
        authority = doctor_https_address(issuer, origin_only=True)
        if authority.netloc == address.netloc:
            raise DoctorRouteTargetError
    except ValueError:
        record("public_challenge", "route_target_invalid")
        return

    resource_path = address.path or "/"
    metadata_path = MCP_METADATA_PATH + (resource_path if resource_path != "/" else "")
    metadata_url = f"https://{address.netloc}{metadata_path}"
    try:
        targets = doctor_resolve_public(address)
        status, challenges, _ = doctor_public_request(address, targets, "POST", resource_path)
    except (OSError, HTTPException, subprocess.SubprocessError):
        # TLS certificate verification errors also inherit ValueError.
        record("public_challenge", "route_tls_unavailable")
        return
    except ValueError:
        record("public_challenge", "route_target_invalid")
        return
    if status != 401 or not has_bearer_metadata_challenge(challenges, metadata_url):
        record("public_challenge", "unexpected_challenge")
        return
    record("public_challenge", "expected_challenge")

    try:
        status, _, detail = doctor_public_request(address, targets, "GET", metadata_path)
    except (OSError, HTTPException, ValueError):
        record("resource_metadata", "route_tls_unavailable")
        return
    metadata = doctor_metadata_document(status, detail)
    if metadata.get("resource") != resource or metadata.get("authorization_servers") != [issuer]:
        record("resource_metadata", "resource_metadata_mismatch")
        return
    record("resource_metadata", "resource_metadata_matches")

    try:
        targets = doctor_resolve_public(authority)
        status, _, detail = doctor_public_request(authority, targets, "GET", DOCTOR_ISSUER_PATH)
    except (OSError, HTTPException, subprocess.SubprocessError):
        record("issuer_metadata", "route_tls_unavailable")
        return
    except ValueError:
        record("issuer_metadata", "route_target_invalid")
        return
    metadata = doctor_metadata_document(status, detail)
    matches = metadata.get("issuer") == issuer and metadata.get("authorization_endpoint") == issuer + "/authorize"
    matches = matches and metadata.get("token_endpoint") == issuer + "/token"
    methods = metadata.get("code_challenge_methods_supported")
    identify = not identify_issuer or metadata.get("authorization_response_iss_parameter_supported") is True
    if not matches or not isinstance(methods, list) or "S256" not in methods or not identify:
        record("issuer_metadata", "issuer_metadata_mismatch")
        return
    record("issuer_metadata", "issuer_metadata_matches")

    # Reuse the verified sign-in target. A missing route proves withdrawal
    # only when the operator actually requested removal.
    if passkey_origins is None:
        return
    try:
        status, _, detail = doctor_public_request(authority, targets, "GET", DOCTOR_PASSKEY_PATH)
    except (OSError, HTTPException, ValueError):
        record("chat_passkeys", "route_tls_unavailable")
        return
    if passkey_origins:
        matches = doctor_metadata_document(status, detail) == {"origins": passkey_origins}
    else:
        matches = status == 404
    record("chat_passkeys", "chat_passkeys_match" if matches else "chat_passkeys_mismatch")
