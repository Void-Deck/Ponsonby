# SPDX-License-Identifier: AGPL-3.0-only
"""Send fixed HTTPS probe diagnostics across the rehearsal's private SSH session."""

from contextlib import contextmanager
from http.client import HTTPException, HTTPSConnection
import json
import os
import re
import ssl
import subprocess
import sys
from tempfile import TemporaryFile
from time import monotonic, sleep

from ssh_session import RehearsalError, require


CHECKS = {"setup", "mcp-challenge", "resource-metadata", "issuer-metadata", "mailbox-1-tools", "mailbox-2-tools"}
OUTCOMES = {"setup-refused", "tls-context", "certificate", "tls-handshake", "timeout", "connection",
            "http-status", "oversized-body", "invalid-json", "invalid-challenge", "invalid-metadata", "invalid-grant"}
RECEIPT = re.compile(rb"probe ([a-z0-9-]{1,24}) ([a-z-]{1,24}) (0|[1-5][0-9]{2})\n")
RECEIPT_LIMIT = 128
RESPONSE_LIMIT = 64 * 1024
ROUTE_SETTLE = 10


class ProbeFailure(Exception):
    def __init__(self, check, outcome, status=None):
        super().__init__(check, outcome, status)
        self.check = check
        self.outcome = outcome
        self.status = status

    def can_settle(self):
        return self.outcome in {"timeout", "connection"} or self.status in {404, 502, 503, 504}


def probe_context():
    try:
        return ssl.create_default_context(cafile=os.environ["SSL_CERT_FILE"])
    except (KeyError, OSError):
        raise ProbeFailure("setup", "tls-context") from None


@contextmanager
def https_connection(check, host, context):
    connection = HTTPSConnection(host, 443, context=context, timeout=7)
    try:
        yield connection
    except ssl.SSLCertVerificationError:
        raise ProbeFailure(check, "certificate") from None
    except ssl.SSLError:
        raise ProbeFailure(check, "tls-handshake") from None
    except TimeoutError:
        raise ProbeFailure(check, "timeout") from None
    except (OSError, HTTPException):
        raise ProbeFailure(check, "connection") from None
    finally:
        connection.close()


def response_body(response, check, expected):
    if response.status != expected:
        raise ProbeFailure(check, "http-status", response.status)
    contents = response.read(RESPONSE_LIMIT + 1)
    if len(contents) > RESPONSE_LIMIT:
        raise ProbeFailure(check, "oversized-body", response.status)
    return contents


def json_body(contents, check, status):
    try:
        fields = json.loads(contents)
    except (ValueError, RecursionError):
        raise ProbeFailure(check, "invalid-json", status) from None
    if not isinstance(fields, dict):
        raise ProbeFailure(check, "invalid-json", status)
    return fields


def probe_worker(probe, *, settle=False):
    deadline = monotonic() + (ROUTE_SETTLE if settle else 0)
    while True:
        try:
            probe()
            return 0
        except RehearsalError:
            failure = ProbeFailure("setup", "setup-refused")
        except ProbeFailure as error:
            failure = error
        if settle and failure.can_settle() and monotonic() < deadline:
            sleep(0.25)
            continue
        print(f"probe {failure.check} {failure.outcome} {failure.status or 0}", file=sys.stderr)
        return 1


def run_https_probe(command, stage, *, timeout, data=b""):
    # The SSH stream can contain greeting or transport text. Accept only this worker's
    # short, closed-vocabulary receipt and never forward unrestricted output.
    with TemporaryFile() as output, TemporaryFile() as diagnostics:
        try:
            result = subprocess.run(command, input=data, stdout=output, stderr=diagnostics, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise RehearsalError(f"{stage} (SSH probe deadline)") from None
        except OSError:
            raise RehearsalError(f"{stage} (could not start SSH probe)") from None
        output.seek(0)
        diagnostics.seek(0)
        proof = output.read(RECEIPT_LIMIT + 1)
        report = diagnostics.read(RECEIPT_LIMIT + 1)
    if result.returncode == 0:
        require(len(proof) <= RECEIPT_LIMIT, f"{stage} (oversized HTTPS probe receipt)")
        return proof
    match = RECEIPT.fullmatch(report)
    if match:
        check, outcome, status = (part.decode("ascii") for part in match.groups())
        if check in CHECKS and outcome in OUTCOMES:
            detail = f", HTTP {status}" if status != "0" else ""
            raise RehearsalError(f"{stage} ({check}: {outcome}{detail})")
    raise RehearsalError(f"{stage} (SSH probe exit {result.returncode}; no recognized diagnostic)")
