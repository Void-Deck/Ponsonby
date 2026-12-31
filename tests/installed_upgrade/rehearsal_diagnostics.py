# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded failure diagnostics for the installed-image journeys."""

from contextlib import contextmanager
from contextvars import ContextVar
from enum import Enum
from http.client import HTTPException
from subprocess import SubprocessError, TimeoutExpired
import sys


class Rehearsal(Enum):
    MAILBOX_CONSENT = "mailbox-consent"
    ACCOUNT_CALENDAR = "account-calendar"
    FRESH_RC3_UPGRADE = "fresh-rc3-upgrade"
    LIVE_EVENTS = "live-events"


class Operation(Enum):
    PREFLIGHT = ("fixture", "preflight")
    SCENARIO = ("fixture", "scenario")
    OWNER_COMMAND = ("owner", "command")
    READER_STARTUP = ("reader", "startup")
    READER_EXCHANGE = ("reader", "exchange")
    READER_SHUTDOWN = ("reader", "shutdown")
    READER_CLEANUP = ("reader", "cleanup")
    HTTP_SEND = ("reader-http", "send")
    HTTP_READ = ("reader-http", "read")
    HTTP_CLOSE = ("reader-http", "close")
    MCP_SEND = ("mcp", "send")
    MCP_READ = ("mcp", "read")
    OAUTH_AUTHORIZE_SEND = ("oauth-authorize", "send")
    OAUTH_AUTHORIZE_READ = ("oauth-authorize", "read")
    OAUTH_CALLBACK_SEND = ("oauth-callback", "send")
    OAUTH_CALLBACK_READ = ("oauth-callback", "read")
    OAUTH_TOKEN_SEND = ("oauth-token", "send")
    OAUTH_TOKEN_READ = ("oauth-token", "read")
    OAUTH_REVOKE_SEND = ("oauth-revoke", "send")
    OAUTH_REVOKE_READ = ("oauth-revoke", "read")
    NOTIFICATION_ACCEPT = ("notification", "accept")
    NOTIFICATION_FRAME = ("notification", "read-frame")
    NOTIFICATION_CHALLENGE = ("notification", "challenge-response")
    NOTIFICATION_AUTHORIZE = ("notification", "delivery-authorization")
    NOTIFICATION_ACKNOWLEDGMENT = ("notification", "acknowledgment")
    NOTIFICATION_DROP = ("notification", "drop-unacknowledged-delivery")
    NOTIFICATION_WITHDRAWAL = ("notification", "withdrawal")


_SCENARIOS = frozenset({
    "fresh", "limits", "folders", "draft-denial", "upgrade", "upgrade-calendar", "draft-create",
    "draft-history-upgrade", "mailbox-owners", "owner-inbox-recovery", "owner-calendars-upgrade",
    "consent", "disabled", "storage", "tasks", "tasks-with-appointments", "partial-task-choice",
    "replaced-task-storage", "calendar-writes", "same-catalog-upgrade",
})
_PEERS = frozenset({"https", "imaps", "relay"})
_PEER_PHASES = frozenset({
    "accept", "drain", "connection-setup", "connection-close", "tls-handshake", "request",
    "https-request-line", "oauth", "oauth-token-response",
    "oauth-profile-response", "imap-greeting", "imap-command", "imap-reply", "imap-logout",
    "dav-request-line", "dav-request", "dav-response", "dav-report-request", "dav-report-response",
    "dav-properties-request", "dav-properties-response", "dav-member-read-request",
    "dav-member-read-response", "dav-member-write-request", "dav-member-write-response",
})
_READER_PHASES = frozenset({"untracked", "starting", "running", "draining", "stopping", "stopped", "unverified-stop"})
_in_rehearsal_case = ContextVar("in_rehearsal_case", default=False)


def has_rehearsal_case():
    return _in_rehearsal_case.get()


@contextmanager
def rehearsal_case(name):
    active_case = _in_rehearsal_case.set(True)
    try:
        with rehearsal_operation(Operation.SCENARIO):
            yield
    except Exception as failure:
        failure.rehearsal_case = name if type(name) is str and name in _SCENARIOS else "unknown"
        raise
    finally:
        _in_rehearsal_case.reset(active_case)


@contextmanager
def rehearsal_operation(operation):
    try:
        yield
    except Exception as failure:
        if not hasattr(failure, "rehearsal_operation"):
            failure.rehearsal_operation = operation
        raise


@contextmanager
def rehearsal_cleanup(cleanup, operation):
    try:
        yield
    except BaseException as failure:
        try:
            with rehearsal_operation(operation):
                cleanup()
        except Exception as cleanup_failure:
            if not hasattr(failure, "rehearsal_cleanup_failure"):
                failure.rehearsal_cleanup_failure = cleanup_failure
        raise
    else:
        with rehearsal_operation(operation):
            cleanup()


def failure_outcome(failure):
    from protocol import ReaderLifecycleError, ReaderOutcome, RehearsalTimeout

    if isinstance(failure, ReaderLifecycleError) and isinstance(failure.outcome, ReaderOutcome):
        return failure.outcome.value
    if isinstance(failure, BrokenPipeError):
        return "broken-pipe"
    if isinstance(failure, ConnectionResetError):
        return "connection-reset"
    if isinstance(failure, (TimeoutError, TimeoutExpired, RehearsalTimeout)):
        return "timeout"
    if isinstance(failure, (ConnectionError, HTTPException)):
        return "transport-failed"
    if isinstance(failure, OSError):
        return "os-error"
    if isinstance(failure, SubprocessError):
        return "command-failed"
    if isinstance(failure, (ValueError, TypeError, KeyError, AttributeError)):
        return "invalid-data"
    return "check-failed"


def report_failure(rehearsal, failure):
    from protocol import PeerFailure, PeerRehearsalError

    name = getattr(failure, "rehearsal_case", None)
    scenario = name if type(name) is str and (name in _SCENARIOS or name == "unknown") else "preflight"
    if isinstance(failure, PeerRehearsalError):
        detail = peer_diagnostic(failure.peer_failure)
    else:
        detail = operation_diagnostic(failure)
    print(f"FAIL rehearsal={rehearsal.value} scenario={scenario} {detail}", file=sys.stderr)

    peer = getattr(failure, "coincident_peer_failure", None)
    cleanup = getattr(failure, "rehearsal_cleanup_failure", None)
    if isinstance(peer, PeerFailure):
        print(f"Coincident {peer_diagnostic(peer)}", file=sys.stderr)
    if isinstance(cleanup, Exception):
        print(f"Coincident {operation_diagnostic(cleanup)}", file=sys.stderr)


def operation_diagnostic(failure):
    from protocol import ReaderLifecycleError, ReaderOutcome

    step = getattr(failure, "rehearsal_operation", None)
    operation, phase = step.value if isinstance(step, Operation) else Operation.PREFLIGHT.value
    diagnostic = f"operation={operation} phase={phase} outcome={failure_outcome(failure)}"
    exit_outcomes = (ReaderOutcome.EXITED, ReaderOutcome.ABNORMAL_SHUTDOWN)
    if isinstance(failure, ReaderLifecycleError) and failure.outcome in exit_outcomes:
        status = failure.exit_status
        if type(status) is int and -(2 ** 31) <= status < 2 ** 31:
            diagnostic += f" exit-status={status}"
    return diagnostic


def peer_diagnostic(failure):
    from protocol import PeerOutcome

    peer = failure.peer if failure.peer in _PEERS else "unknown"
    phase = failure.operation if failure.operation in _PEER_PHASES else "unknown"
    outcome = failure.outcome.name.lower().replace("_", "-") if isinstance(failure.outcome, PeerOutcome) else "unknown"
    started = reader_lifetime(failure.started)
    observed = reader_lifetime(failure.current)
    return (f"operation=synthetic-{peer} phase={phase} outcome={outcome} "
            f"reader-started={started} reader-observed={observed}")


def reader_lifetime(lifetime):
    phase = lifetime.phase if lifetime.phase in _READER_PHASES else "unknown"
    number = lifetime.number
    if type(number) is not int or not 0 <= number <= 9999:
        return f"unknown-{phase}"
    return f"{number}-{phase}"
