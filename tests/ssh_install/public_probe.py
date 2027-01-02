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


CHALLENGE_CHECK = "mcp-challenge"
METADATA_CHECKS = {"resource-metadata", "issuer-metadata"}
ROUTE_CHECKS = {CHALLENGE_CHECK} | METADATA_CHECKS
GRANT_CHECKS = {"mailbox-1-tools", "mailbox-2-tools"}
PASSKEY_ASSOCIATED = "passkey-associated"
PASSKEY_WITHDRAWN = "passkey-withdrawn"
PASSKEY_CHECKS = {PASSKEY_ASSOCIATED, PASSKEY_WITHDRAWN}
CONNECTIONS_ROOT = "connections-root"
CONNECTIONS_SIGN_IN = "connections-sign-in"
HOLDER_PASSKEYS = "holder-passkeys"
SEND_REVIEW_LANDING = "send-review"
CONNECTIONS_CHECKS = {CONNECTIONS_ROOT, CONNECTIONS_SIGN_IN, HOLDER_PASSKEYS, SEND_REVIEW_LANDING}
REQUEST_CHECKS = ROUTE_CHECKS | GRANT_CHECKS | PASSKEY_CHECKS | CONNECTIONS_CHECKS
MAILBOX_TOOLS = ["check_client_capabilities", "get_message", "list_messages"]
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


class _UnknownRequestFailure(ProbeFailure):
    def __init__(self, check, observed_status):
        super().__init__(check, "unknown", observed_status)


def probe_context():
    try:
        return ssl.create_default_context(cafile=os.environ["SSL_CERT_FILE"])
    except (KeyError, OSError):
        raise ProbeFailure("setup", "tls-context") from None


def _is_failure(check, outcome, status, request_checks):
    if type(check) is not str or type(outcome) is not str or type(status) is not int:
        return False
    if check == "setup":
        is_grant_input = outcome == "invalid-json" and GRANT_CHECKS <= request_checks
        return status == 0 and (outcome in {"setup-refused", "tls-context", "unknown"} or is_grant_input)
    if check not in request_checks:
        return False

    expected = {CHALLENGE_CHECK: 401, PASSKEY_WITHDRAWN: 404,
                CONNECTIONS_ROOT: 302, CONNECTIONS_SIGN_IN: 302}.get(check, 200)
    match outcome:
        case "http-status":
            if check in {HOLDER_PASSKEYS, SEND_REVIEW_LANDING}:
                return 100 <= status <= 599
            return 100 <= status <= 599 and status != expected
        case "invalid-redirect":
            return check in {CONNECTIONS_ROOT, CONNECTIONS_SIGN_IN} and status == expected
        case "oversized-body":
            return status == expected
        case "invalid-challenge":
            return check == CHALLENGE_CHECK and status == expected
        case "invalid-metadata":
            return check in METADATA_CHECKS | {PASSKEY_ASSOCIATED} and status == expected
        case "invalid-grant":
            return check in GRANT_CHECKS and status == expected
        case "invalid-json":
            return check != CHALLENGE_CHECK and status == expected
        case "certificate":
            return status == 0
        case "connection" | "tls-handshake" | "timeout":
            if check in {HOLDER_PASSKEYS, SEND_REVIEW_LANDING}:
                if check == SEND_REVIEW_LANDING and status == 200:
                    return True
                return status == 0 or 400 <= status <= 499
            return status in (0, expected)
        case "unknown":
            return status == 0 or 100 <= status <= 599
        case _:
            return False


def _safe_failure(error, *, active_check=None, observed_status=None):
    check, outcome = error.check, error.outcome
    status = 0 if error.status is None else error.status
    if _is_failure(check, outcome, status, REQUEST_CHECKS):
        fields_agree = active_check is None or (check == active_check and status == (observed_status or 0))
        if fields_agree:
            if outcome != "unknown" or status == 0:
                return ProbeFailure(check, outcome, status)
            if active_check is not None or type(error) is _UnknownRequestFailure:
                return _UnknownRequestFailure(check, status)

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
        raise _UnknownRequestFailure(check, status) from None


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


def run_https_probe(command, stage, *, timeout, data=b"", expected_proof=b"", passkey_check=None,
                    connections=False):
    if connections and passkey_check is None and not expected_proof:
        request_checks = CONNECTIONS_CHECKS
    elif passkey_check is None and not connections:
        request_checks = GRANT_CHECKS if expected_proof else ROUTE_CHECKS
    elif passkey_check in PASSKEY_CHECKS and not expected_proof and not connections:
        request_checks = {passkey_check}
    else:
        raise RehearsalError(f"{stage} (invalid expected HTTPS probe)")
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
        raise RehearsalError(f"{stage} ({completion}; unexpected HTTPS probe receipt for this operation)")

    match = FAILURE_RECEIPT.fullmatch(reply)
    if match is None:
        raise RehearsalError(f"{stage} ({completion}; malformed HTTPS probe receipt)")
    check, outcome, status = (part.decode("ascii") for part in match.groups())
    if check in REQUEST_CHECKS and check not in request_checks:
        raise RehearsalError(f"{stage} ({completion}; unexpected HTTPS probe receipt for this operation)")
    if not _is_failure(check, outcome, int(status), request_checks):
        raise RehearsalError(f"{stage} ({completion}; invalid HTTPS probe receipt)")
    if process.returncode != 1:
        raise RehearsalError(f"{stage} ({completion}; contradictory HTTPS probe receipt)")
    detail = f", HTTP {status}" if status != "0" else ""
    raise RehearsalError(f"{stage} ({completion}; {check}: {outcome}{detail})")
