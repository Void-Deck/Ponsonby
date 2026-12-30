# SPDX-License-Identifier: AGPL-3.0-only
"""Send fixed HTTPS probe diagnostics across the rehearsal's private SSH session."""

from contextlib import contextmanager
from http.client import HTTPException, HTTPSConnection
import json
import os
import re
from selectors import DefaultSelector, EVENT_READ, EVENT_WRITE
import ssl
import subprocess
import sys
from time import monotonic, sleep

from ssh_session import RehearsalError


ROUTE_CHECKS = {"mcp-challenge", "resource-metadata", "issuer-metadata"}
GRANT_CHECKS = {"mailbox-1-tools", "mailbox-2-tools"}
REQUEST_CHECKS = ROUTE_CHECKS | GRANT_CHECKS
OUTCOMES = {"setup-refused", "tls-context", "certificate", "tls-handshake", "timeout", "connection",
            "http-status", "oversized-body", "invalid-json", "invalid-challenge", "invalid-metadata", "invalid-grant",
            "unknown"}
MAILBOX_TOOLS = ["get_message", "list_messages"]
DIRECT_GRANT_PROOF = (json.dumps([MAILBOX_TOOLS, MAILBOX_TOOLS]) + "\n").encode("ascii")
ROUTE_RECEIPT = b"probe ok\n"
FAILURE_RECEIPT = re.compile(rb"probe ([a-z0-9-]{1,24}) ([a-z-]{1,24}) (0|[1-5][0-9]{2})\n")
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


def _is_failure(check, outcome, status, request_checks):
    if type(check) is not str or type(outcome) is not str or type(status) is not int:
        return False
    is_expected_check = check == "setup" or check in request_checks
    is_valid_status = 100 <= status <= 599 or (status == 0 and outcome != "http-status")
    return is_expected_check and outcome in OUTCOMES and is_valid_status


def _safe_failure(error, *, active_check=None, observed_status=None):
    check, outcome = error.check, error.outcome
    status = 0 if error.status is None else error.status
    if _is_failure(check, outcome, status, REQUEST_CHECKS):
        is_active_check = active_check is None or check == active_check
        is_consistent_status = observed_status is None or status in (0, observed_status)
        if is_active_check and is_consistent_status:
            return ProbeFailure(check, outcome, status or observed_status)

    if active_check is not None:
        return ProbeFailure(active_check, "unknown")
    if type(check) is str and check in REQUEST_CHECKS:
        return ProbeFailure(check, "unknown")
    return ProbeFailure("setup", "unknown")


@contextmanager
def https_response(check, host, context, method, path, *, headers, body=None):
    status = None
    try:
        connection = HTTPSConnection(host, 443, context=context, timeout=7)

        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            if type(response.status) is int and 100 <= response.status <= 599:
                status = response.status
            yield response
        except BaseException:
            try:
                connection.close()
            except Exception:
                # A close error must not replace the original request failure.
                pass
            raise
        else:
            connection.close()
    except ProbeFailure as error:
        raise _safe_failure(error, active_check=check, observed_status=status) from None
    except ssl.SSLCertVerificationError:
        raise ProbeFailure(check, "certificate", status) from None
    except ssl.SSLError:
        raise ProbeFailure(check, "tls-handshake", status) from None
    except TimeoutError:
        raise ProbeFailure(check, "timeout", status) from None
    except (OSError, HTTPException):
        raise ProbeFailure(check, "connection", status) from None
    except Exception:
        raise ProbeFailure(check, "unknown", status) from None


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
            proof = probe()
        except RehearsalError:
            failure = ProbeFailure("setup", "setup-refused")
        except ProbeFailure as error:
            failure = _safe_failure(error)
        except Exception:
            failure = ProbeFailure("setup", "unknown")
        else:
            if proof is None:
                sys.stdout.buffer.write(ROUTE_RECEIPT)
                return 0
            if type(proof) is bytes and proof == DIRECT_GRANT_PROOF:
                sys.stdout.buffer.write(proof)
                return 0
            failure = ProbeFailure("setup", "unknown")

        if settle and failure.outcome != "unknown" and failure.can_settle() and monotonic() < deadline:
            sleep(0.25)
            continue
        receipt = f"probe {failure.check} {failure.outcome} {failure.status or 0}\n"
        sys.stdout.buffer.write(receipt.encode("ascii"))
        return 1


def _read_probe_reply(process, data, deadline):
    reply = bytearray()
    pending = memoryview(data)
    with DefaultSelector() as ready:
        ready.register(process.stdout, EVENT_READ)
        if pending:
            os.set_blocking(process.stdin.fileno(), False)
            ready.register(process.stdin, EVENT_WRITE)
        else:
            process.stdin.close()

        while ready.get_map():
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise TimeoutError
            for key, event in ready.select(remaining):
                if event == EVENT_READ:
                    chunk = os.read(key.fd, 4096)
                    if chunk:
                        # Drain the pipe for the real exit status without retaining extra output.
                        reply.extend(chunk[:RECEIPT_LIMIT + 1 - len(reply)])
                    else:
                        ready.unregister(key.fileobj)
                else:
                    try:
                        pending = pending[os.write(key.fd, pending[:4096]):]
                    except BlockingIOError:
                        continue
                    except BrokenPipeError:
                        pending = memoryview(b"")
                    if not pending:
                        ready.unregister(key.fileobj)
                        process.stdin.close()
    process.wait(timeout=max(0, deadline - monotonic()))
    return bytes(reply)


def run_https_probe(command, stage, *, timeout, data=b"", expected_proof=b""):
    if expected_proof not in (b"", DIRECT_GRANT_PROOF):
        raise RehearsalError(f"{stage} (invalid expected HTTPS probe proof)")

    try:
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL)
    except OSError:
        raise RehearsalError(f"{stage} (could not start SSH probe)") from None

    with process:
        try:
            reply = _read_probe_reply(process, data, monotonic() + timeout)
        except (TimeoutError, subprocess.TimeoutExpired):
            raise RehearsalError(f"{stage} (SSH probe deadline)") from None
        except OSError:
            raise RehearsalError(f"{stage} (SSH probe I/O failure)") from None
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()

    if process.returncode < 0:
        completion = f"SSH probe signal {-process.returncode}"
    else:
        completion = f"SSH probe exit {process.returncode}"
    if not reply:
        raise RehearsalError(f"{stage} ({completion}; missing HTTPS probe receipt)")
    if len(reply) > RECEIPT_LIMIT:
        raise RehearsalError(f"{stage} ({completion}; oversized HTTPS probe receipt)")

    if reply in (ROUTE_RECEIPT, DIRECT_GRANT_PROOF):
        if process.returncode != 0:
            raise RehearsalError(f"{stage} ({completion}; contradictory HTTPS probe receipt)")
        if reply == (expected_proof or ROUTE_RECEIPT):
            return reply if expected_proof else b""
        raise RehearsalError(f"{stage} ({completion}; unexpected HTTPS probe receipt)")

    match = FAILURE_RECEIPT.fullmatch(reply)
    if match is None:
        raise RehearsalError(f"{stage} ({completion}; malformed HTTPS probe receipt)")
    check, outcome, status = (part.decode("ascii") for part in match.groups())
    request_checks = GRANT_CHECKS if expected_proof else ROUTE_CHECKS
    if not _is_failure(check, outcome, int(status), request_checks):
        raise RehearsalError(f"{stage} ({completion}; unexpected HTTPS probe receipt)")
    if process.returncode != 1:
        raise RehearsalError(f"{stage} ({completion}; contradictory HTTPS probe receipt)")
    detail = f", HTTP {status}" if status != "0" else ""
    raise RehearsalError(f"{stage} ({completion}; {check}: {outcome}{detail})")
