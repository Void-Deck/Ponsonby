#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the installed reader's private OAuth watch with fictional accounts."""

from argparse import ArgumentParser
from collections import Counter
from contextlib import ExitStack, contextmanager
import errno
import json
import os
from pathlib import Path
import signal
import socket
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time
from unittest.mock import patch
from urllib.parse import parse_qs

SOURCE = Path(__file__).resolve().parent
sys.path.insert(0, str(SOURCE.parent))
sys.path.insert(0, str(SOURCE))

import mailbox_consent as mc
from protocol import RehearsalError, require
import reconnect_forms as forms
import renewable_access as ra

WATCH_SOCKET = "oauth-watch.sock"
CANARY = "fictional-oauth-private-canary-4a38de537f"
RENEWABLE_SCOPE = f"{ra.INTERACTIVE} {ra.OFFLINE}"
OUTCOME_FIELDS = ("stage", "status", "role", "grant", "scope", "issued", "outcome")


def unique_fields(pairs):
    fields = {}
    for key, value in pairs:
        require(key not in fields, "duplicate field in OAuth watch JSON")
        fields[key] = value
    return fields


def parse_lines(output):
    require(output.endswith(b"\n"), "OAuth watch stdout must end with a newline")
    try:
        return [json.loads(line, object_pairs_hook=unique_fields) for line in output.splitlines()]
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise RehearsalError("OAuth watch stdout contains invalid JSON") from None


def wait_for_lines(output, count, *, deadline=None):
    line_deadline = monotonic() + 10
    if deadline is not None:
        line_deadline = min(line_deadline, deadline)
    while monotonic() < line_deadline:
        if output.read_bytes().count(b"\n") >= count:
            return
        sleep(0.02)
    raise RehearsalError(f"OAuth watch did not emit {count} lines within the wait limit")


def watch_command(stage, root, *seconds):
    return [stage, "watch-oauth", root, *seconds]


@contextmanager
def watch(stage, root, output, seconds):
    with output.open("xb") as stream:
        with subprocess.Popen(
            watch_command(stage, root, seconds), stdout=stream, stderr=subprocess.PIPE
        ) as process:
            try:
                wait_for_lines(output, 1)
                first_line = output.read_bytes().partition(b"\n")[0] + b"\n"
                require(parse_lines(first_line) == [{"watch": "ready"}], "wrong OAuth watch start")
                yield process
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate(timeout=10)


def finish_watch(process, output, ending):
    _, stderr = process.communicate(timeout=10)
    require(process.returncode == 0, "OAuth watch did not exit successfully")
    require(not stderr, "successful OAuth watch wrote to stderr")
    raw = output.read_bytes()
    require(CANARY.encode() not in raw, "OAuth watch disclosed a submitted input")
    records = parse_lines(raw)
    require(records[0] == {"watch": "ready"}, "wrong OAuth watch start")
    require(records[-1] == {"watch": ending}, "wrong OAuth watch ending")
    return records[1:-1]


def refused_watch(stage, root, reason, *seconds):
    result = subprocess.run(
        watch_command(stage, root, *seconds), capture_output=True, timeout=10, check=False
    )
    require(result.returncode != 0, f"OAuth watch accepted {reason}")
    for value in (CANARY, str(root)):
        require(value.encode() not in result.stdout + result.stderr,
                "failed OAuth watch disclosed a supplied argument")
    require(b'"ready"' not in result.stdout, "refused OAuth watch reported readiness")


def outcome(stage, status, name, *, role="unknown", grant="unknown", scope="unknown", issued="none"):
    return (stage, status, role, grant, scope, issued, name)


def assert_events(records, expected, began_at):
    finished_at = int(time())
    observed = Counter()
    for record in records:
        require(isinstance(record, dict), "OAuth watch event was not a JSON object")
        require(set(record) == {"utc", *OUTCOME_FIELDS}, "wrong OAuth watch event fields")
        require(type(record["utc"]) is int and began_at <= record["utc"] <= finished_at,
                "OAuth watch timestamp is outside the diagnostic window")
        require(type(record["status"]) is int, "OAuth watch HTTP status was not an integer")
        require(all(isinstance(record[key], str) for key in OUTCOME_FIELDS if key != "status"),
                "OAuth watch category was not a string")
        observed[tuple(record[key] for key in OUTCOME_FIELDS)] += 1
    expected_counts = Counter(expected)
    for event, count in expected_counts.items():
        stage, _, role, _, _, _, name = event
        require(observed[event] == count, f"wrong OAuth watch count or categories for {stage}/{name} ({role})")
    require(observed == expected_counts, "OAuth watch reported unexpected events")


def exchange_code(reader, review, choices, *, scope=None):
    status, headers, _ = reader.submit(review, choices)
    query = mc.redirect(status, headers, mc.REDIRECT)
    form = {
        "grant_type": "authorization_code",
        "code": mc.form_query(query, "code"),
        "redirect_uri": mc.REDIRECT,
        "code_verifier": review.verifier,
    }
    if scope is not None:
        form["scope"] = scope
    return ra.token_request(reader, form)


def interactive_renewal_review(reader, account):
    with patch.object(mc, "SCOPE", ra.INTERACTIVE):
        review = forms.open_review(reader, account)
    renewal = review.controls.form.control("renew", "checkbox")
    require(renewal.attrs.get("value") == "on", "consent renewal checkbox must submit on")
    require(renewal.default() is None, "consent renewal checkbox must start unchecked")
    return review


def exchange_rendered_approval(reader, review, edits):
    query = forms.review_result(reader, review, "allow", edits)
    status, tokens = ra.token_request(reader, {
        "grant_type": "authorization_code",
        "code": mc.form_query(query, "code"),
        "redirect_uri": mc.REDIRECT,
        "code_verifier": review.verifier,
    })
    require(status == 200, "could not exchange the interactive code without a scope parameter")
    return tokens


def expect_interactive_renewal(stage, work, root, reader):
    expected = []
    output = work / "watch-interactive-renewal.jsonl"
    began_at = int(time())
    with watch(stage, root, output, "120") as process:
        for role, account in (("original", mc.HOLDER), ("account", mc.BOB)):
            review = interactive_renewal_review(reader, account)
            tokens = exchange_rendered_approval(reader, review, {"listing": True, "renew": True})
            require(tokens.get("scope") == ra.INTERACTIVE, "renewable approval changed the interactive scope")
            session = ra.require_renewable(tokens, "interactive renewal approval")

            status, rotated = ra.request_refresh(reader, session.refresh)
            require(status == 200, "could not renew access after interactive approval")
            require(rotated.get("scope") == ra.INTERACTIVE, "rotation changed the interactive scope")
            successor = ra.require_renewable(rotated, "interactive renewal rotation")
            require(successor.refresh != session.refresh, "interactive refresh returned the spent token")

            review = interactive_renewal_review(reader, account)
            unchecked = exchange_rendered_approval(reader, review, {})
            ra.require_access(unchecked, "unchecked interactive approval")
            require("refresh_token" not in unchecked, "unchecked approval issued a refresh token")

            expected.extend((
                outcome("authorize", 302, "started", scope="interactive"),
                outcome("consent", 200, "shown", role=role, scope="interactive"),
                outcome("decision", 302, "approved", role=role),
                outcome("token", 200, "issued", role=role, grant="authorization_code",
                        scope="omitted", issued="interactive_renewable"),
                outcome("token", 200, "rotated", role=role, grant="refresh_token",
                        scope="omitted", issued="interactive_renewable"),
                outcome("authorize", 302, "started", scope="interactive"),
                outcome("consent", 200, "shown", role=role, scope="interactive"),
                outcome("decision", 302, "approved", role=role),
                outcome("token", 200, "issued", role=role, grant="authorization_code",
                        scope="omitted", issued="interactive"),
            ))

        wait_for_lines(output, len(expected) + 1)
        process.send_signal(signal.SIGTERM)
        assert_events(finish_watch(process, output, "stopped"), expected, began_at)
    require(not os.path.lexists(root / "sessions" / WATCH_SOCKET),
            "interactive renewal observation left the OAuth watch socket")


def sign_in_twice(reader):
    with patch.object(mc, "SCOPE", ra.INTERACTIVE):
        review = reader.review(mc.HOLDER, first=False)
    status, session = exchange_code(reader, review, mc.FIELD_SEARCH, scope=ra.INTERACTIVE)
    require(status == 200, "original mailbox could not exchange its authorization code")
    ra.require_access(session, "original mailbox interactive access")
    require("refresh_token" not in session, "interactive response contained a refresh token")

    with patch.object(mc, "SCOPE", RENEWABLE_SCOPE):
        review = reader.review(mc.BOB, first=True)
    choices = {**mc.LISTING, "password": mc.BOB.password}
    status, session = exchange_code(reader, review, choices)
    require(status == 200, "additional mailbox could not exchange its authorization code")
    ra.require_renewable(session, "additional mailbox renewable access")
    return session


def invalid_scope(reader, refresh_token):
    return ra.token_request(reader, {
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "scope": CANARY,
    })


def unsupported_grant(reader):
    return ra.token_request(reader, {"grant_type": CANARY})


def assert_oauth_error(status, body, expected_error):
    require(status == 400 and body.get("error") == expected_error,
            f"wrong OAuth response for {expected_error}")


def refresh_and_replay(reader, session):
    original = session["refresh_token"]
    assert_oauth_error(*invalid_scope(reader, original), "invalid_scope")

    status, rotated = ra.request_refresh(reader, original)
    require(status == 200, "additional mailbox could not rotate its refresh token")
    ra.require_renewable(rotated, "additional mailbox rotated access")
    successor = rotated["refresh_token"]
    require(successor != original, "refresh rotation returned the spent token")

    assert_oauth_error(*ra.request_refresh(reader, original), "invalid_grant")
    assert_oauth_error(*ra.request_refresh(reader, successor), "invalid_grant")


def deny_access(reader):
    with patch.object(mc, "SCOPE", RENEWABLE_SCOPE):
        review = reader.review(mc.BOB, first=False)
    status, headers, _ = reader.submit(review, {}, decision="deny")
    query = mc.redirect(status, headers, mc.REDIRECT)
    fields = parse_qs(query, keep_blank_values=True)
    require(fields.get("error") == ["access_denied"] and "code" not in fields,
            "denial did not return access_denied without a code")


def send_watch_datagrams(socket_path, payloads):
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sender:
        sender.settimeout(2)
        for payload in payloads:
            sent = sender.sendto(payload, os.fspath(socket_path))
            require(sent == len(payload), "could not send a complete diagnostic test datagram")


def send_untrusted_datagrams(socket_path):
    issued = {
        "utc": int(time()),
        "stage": "token",
        "status": 200,
        "role": "original",
        "grant": "authorization_code",
        "scope": "offline_access",
        "issued": "offline_access",
        "outcome": "issued",
    }
    untrusted = json.dumps({**issued, "untrusted": CANARY}).encode()
    impossible_events = (
        {**issued, "utc": 2**62},
        {**issued, "status": 999},
        {**issued, "stage": "consent", "grant": "unknown", "issued": "none"},
    )
    payloads = [untrusted, b"\x00\xff" + CANARY.encode(), untrusted[:-1]]
    payloads.extend(json.dumps(record).encode() for record in impossible_events)
    send_watch_datagrams(socket_path, payloads)


def expect_independent_scope_observation(stage, work, root):
    issued = {
        "stage": "token",
        "role": "account",
        "grant": "authorization_code",
        "scope": "interactive",
        "issued": "interactive",
        "outcome": "issued",
    }
    records = (
        {**issued, "stage": "consent", "grant": "unknown", "issued": "none"},
        {**issued, "role": "unknown"},
        {**issued, "scope": "offline_access"},
    )
    expected = [
        outcome("token", 200, "issued", role="account", grant="authorization_code",
                scope="offline_access", issued="interactive"),
    ]
    socket_path = root / "sessions" / WATCH_SOCKET
    output = work / "watch-local-observation.jsonl"
    began_at = int(time())
    with watch(stage, root, output, "120") as process:
        # The observer must preserve these two categories from the producer independently.
        send_watch_datagrams(socket_path, (json.dumps(record).encode() for record in records))
        wait_for_lines(output, len(expected) + 1)
        process.send_signal(signal.SIGTERM)
        assert_events(finish_watch(process, output, "stopped"), expected, began_at)
    require(not os.path.lexists(socket_path), "local observation left the OAuth watch socket")


def expect_oauth_journeys(stage, work, root, reader):
    socket_path = root / "sessions" / WATCH_SOCKET
    require(not os.path.lexists(socket_path), "OAuth watch was active before operator start")
    assert_oauth_error(*unsupported_grant(reader), "unsupported_grant_type")

    expected = [
        outcome("authorize", 302, "started", scope="interactive"),
        outcome("consent", 200, "shown", role="original", scope="interactive"),
        outcome("decision", 302, "approved", role="original"),
        outcome("token", 200, "issued", role="original", grant="authorization_code",
                scope="interactive", issued="interactive"),
        outcome("authorize", 302, "started", scope="offline_access"),
        outcome("consent", 200, "shown", role="account", scope="offline_access"),
        outcome("decision", 302, "approved", role="account"),
        outcome("token", 200, "issued", role="account", grant="authorization_code",
                scope="omitted", issued="offline_access"),
        outcome("token", 400, "invalid_scope", grant="refresh_token", scope="invalid"),
        outcome("token", 200, "rotated", role="account", grant="refresh_token",
                scope="omitted", issued="offline_access"),
        outcome("token", 400, "replay_rejected", role="account", grant="refresh_token",
                scope="omitted"),
        outcome("token", 400, "invalid_grant", grant="refresh_token", scope="omitted"),
        outcome("authorize", 302, "started", scope="offline_access"),
        outcome("consent", 200, "shown", role="account", scope="offline_access"),
        outcome("decision", 302, "denied", role="account"),
    ]
    output = work / "watch-signal.jsonl"
    began_at = int(time())
    with watch(stage, root, output, "120") as process:
        first_socket = socket_path.lstat()
        require(stat.S_ISSOCK(first_socket.st_mode), "OAuth watch did not create a Unix socket")
        refused_watch(stage, root, "a concurrent collector", "120")
        require(socket_path.lstat().st_ino == first_socket.st_ino,
                "refused collector displaced the original OAuth watch socket")

        send_untrusted_datagrams(socket_path)
        require(process.poll() is None, "untrusted datagrams stopped the OAuth watch")

        session = sign_in_twice(reader)
        ra.discover_scope(reader)
        refresh_and_replay(reader, session)
        deny_access(reader)

        wait_for_lines(output, len(expected) + 1)
        process.send_signal(signal.SIGTERM)
        assert_events(finish_watch(process, output, "stopped"), expected, began_at)
    require(not os.path.lexists(socket_path), "signal exit left the OAuth watch socket")


def expect_original_renewal_and_token_denials(stage, work, root, reader):
    expected = [
        outcome("token", 401, "invalid_client"),
        outcome("authorize", 302, "started", scope="offline_access"),
        outcome("consent", 200, "shown", role="original", scope="offline_access"),
        outcome("decision", 302, "approved", role="original"),
        outcome("token", 200, "issued", role="original", grant="authorization_code",
                scope="omitted", issued="offline_access"),
        outcome("token", 200, "rotated", role="original", grant="refresh_token",
                scope="omitted", issued="offline_access"),
        outcome("token", 400, "replay_rejected", role="original", grant="refresh_token",
                scope="omitted"),
        outcome("token", 400, "invalid_grant", grant="refresh_token", scope="omitted"),
        outcome("authorize", 302, "started", scope="interactive"),
        outcome("consent", 200, "shown", role="original", scope="interactive"),
        outcome("decision", 302, "approved", role="original"),
        outcome("token", 400, "invalid_grant", grant="authorization_code",
                scope="offline_access"),
    ]
    output = work / "watch-original-renewal.jsonl"
    began_at = int(time())
    with watch(stage, root, output, "120") as process:
        status, _, body = mc.request(
            reader.issuer, "POST", "/token",
            headers={"Authorization": mc.basic(reader.client_id, CANARY)},
            form={
                "grant_type": "refresh_token",
                "refresh_token": CANARY,
                "scope": RENEWABLE_SCOPE,
            },
        )
        error = ra.object_from_json(body, "bad OAuth client")
        require(status == 401 and error.get("error") == "invalid_client",
                "bad client did not receive 401 invalid_client")
        require(not ({"access_token", "refresh_token"} & error.keys()),
                "bad client received a token")

        with patch.object(mc, "SCOPE", RENEWABLE_SCOPE):
            review = reader.review(mc.HOLDER, first=False)
        status, session = exchange_code(reader, review, mc.FIELD_SEARCH)
        require(status == 200, "original mailbox could not exchange its renewable code")
        ra.require_renewable(session, "original mailbox renewable access")

        original = session["refresh_token"]
        status, rotated = ra.request_refresh(reader, original)
        require(status == 200, "original mailbox could not rotate its refresh token")
        ra.require_renewable(rotated, "original mailbox rotated access")
        successor = rotated["refresh_token"]
        require(successor != original, "original mailbox refresh returned the spent token")
        assert_oauth_error(*ra.request_refresh(reader, original), "invalid_grant")
        assert_oauth_error(*ra.request_refresh(reader, successor), "invalid_grant")

        with patch.object(mc, "SCOPE", ra.INTERACTIVE):
            review = reader.review(mc.HOLDER, first=False)
        status, tokens = exchange_code(reader, review, mc.FIELD_SEARCH, scope=RENEWABLE_SCOPE)
        assert_oauth_error(status, tokens, "invalid_grant")
        require(not ({"access_token", "refresh_token"} & tokens.keys()),
                "interactive code exchange returned tokens for a wider scope")

        wait_for_lines(output, len(expected) + 1)
        process.send_signal(signal.SIGINT)
        assert_events(finish_watch(process, output, "stopped"), expected, began_at)
    require(not os.path.lexists(root / "sessions" / WATCH_SOCKET),
            "SIGINT exit left the OAuth watch socket")


def expect_installation_verification_outage(stage, work, root, reader):
    config = root / "config"
    saved_config = work / "config-during-watch-outage"
    output = work / "watch-installation-outage.jsonl"
    expected = [outcome("token", 503, "temporarily_unavailable")]
    began_at = int(time())
    with watch(stage, root, output, "120") as process:
        config.rename(saved_config)
        try:
            mc.request(reader.issuer, "GET", "/authorize")
            mc.request(reader.issuer, "GET", "/token")
            status, error = ra.token_request(reader, {
                "grant_type": "refresh_token",
                "refresh_token": CANARY,
                "scope": RENEWABLE_SCOPE,
            })
            require(status == 503 and error.get("error") == "temporarily_unavailable",
                    "installation verification outage did not return 503 temporarily_unavailable")
            require(not ({"access_token", "refresh_token"} & error.keys()),
                    "installation verification outage returned a token")
        finally:
            saved_config.rename(config)

        wait_for_lines(output, len(expected) + 1)
        process.send_signal(signal.SIGTERM)
        assert_events(finish_watch(process, output, "stopped"), expected, began_at)
    assert_oauth_error(*unsupported_grant(reader), "unsupported_grant_type")


def expect_outcome_limit(stage, work, root, reader):
    output = work / "watch-limit.jsonl"
    expected = outcome("token", 400, "unsupported_grant_type", scope="omitted")
    began_at = int(time())
    with watch(stage, root, output, "120") as process:
        deadline = monotonic() + 60
        for count in range(1, 129):
            assert_oauth_error(*unsupported_grant(reader), "unsupported_grant_type")
            wait_for_lines(output, count + 1, deadline=deadline)
        assert_events(finish_watch(process, output, "limit"), [expected] * 128, began_at)
    require(not os.path.lexists(root / "sessions" / WATCH_SOCKET),
            "outcome limit left the OAuth watch socket")
    assert_oauth_error(*unsupported_grant(reader), "unsupported_grant_type")


def expect_timeout_and_refusals(stage, work, root):
    sessions = root / "sessions"
    socket_path = sessions / WATCH_SOCKET
    refused_watch(stage, root, "a missing duration")
    for seconds in ("0", "1201", CANARY):
        refused_watch(stage, root, "an invalid duration", seconds)
    require(not os.path.lexists(socket_path), "invalid duration created a watch socket")

    mode = stat.S_IMODE(sessions.stat().st_mode)
    sessions.chmod(0o755)
    try:
        refused_watch(stage, root, "a nonprivate sessions directory", "1")
        require(not os.path.lexists(socket_path), "nonprivate sessions directory gained a watch socket")
    finally:
        sessions.chmod(mode)

    socket_path.write_bytes(b"fictional regular file")
    try:
        refused_watch(stage, root, "a regular file at the socket path", "1")
        require(stat.S_ISREG(socket_path.lstat().st_mode), "refused watch replaced a regular file")
        require(socket_path.read_bytes() == b"fictional regular file", "refused watch modified a regular file")

        target = work / "watch-link-target"
        socket_path.rename(target)
        socket_path.symlink_to(target)
        refused_watch(stage, root, "a symlink at the socket path", "1")
        require(socket_path.is_symlink() and socket_path.readlink() == target,
                "refused watch replaced a symlink")
        require(target.read_bytes() == b"fictional regular file", "refused watch modified a symlink target")
    finally:
        socket_path.unlink(missing_ok=True)

    output = work / "watch-timeout.jsonl"
    began_at = monotonic()
    with watch(stage, root, output, "1") as process:
        require(finish_watch(process, output, "timeout") == [], "OAuth watch replayed prior events")
    require(monotonic() - began_at >= 0.9, "OAuth watch timed out before its one-second window")
    require(not os.path.lexists(socket_path), "timeout left the OAuth watch socket")


def try_send_test_datagram(sender, address):
    try:
        sent = sender.sendto(b"x", address)
    except OSError as error:
        if error.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS):
            return False
        raise
    require(sent == 1, "could not send a complete backpressure test datagram")
    return True


def fill_datagram_queue(address, fillers):
    datagram_limit = 8192
    sent = 0
    for _ in range(32):
        sender = fillers.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM))
        sender.setblocking(False)
        sent_before = sent
        while sent < datagram_limit and try_send_test_datagram(sender, address):
            sent += 1
        if sent == datagram_limit:
            break
        if sent == sent_before:
            require(sent > 0, "the diagnostic test socket accepted no datagrams")
            return
    raise RehearsalError("the diagnostic test receive queue did not fill within the test bounds")


def expect_token_refresh_with_full_watch_queue(root, reader):
    with patch.object(mc, "SCOPE", RENEWABLE_SCOPE):
        review = reader.review(mc.HOLDER, first=False)
    status, session = exchange_code(reader, review, mc.FIELD_SEARCH)
    require(status == 200, "could not establish renewable access for the backpressure test")
    ra.require_renewable(session, "original mailbox access before backpressure")

    socket_path = root / "sessions" / WATCH_SOCKET
    require(not os.path.lexists(socket_path), "the OAuth watch socket was already present")
    address = os.fspath(socket_path)
    with (
        socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sink,
        socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as probe,
        ExitStack() as fillers,
    ):
        sink.bind(address)
        try:
            socket_path.chmod(0o600)
            probe.setblocking(False)
            fill_datagram_queue(address, fillers)
            # A fresh sender distinguishes a full receive queue from the filler's own buffer.
            require(not try_send_test_datagram(probe, address),
                    "the diagnostic test socket queue still accepted a fresh sender")

            original = session["refresh_token"]
            began_at = monotonic()
            try:
                status, rotated = ra.request_refresh(reader, original)
            except TimeoutError:
                raise RehearsalError("OAuth refresh timed out with a full watch queue") from None
            require(monotonic() - began_at < 9, "OAuth refresh exceeded the nine-second HTTP bound")
            require(status == 200, "a full watch queue prevented ordinary OAuth refresh")
            ra.require_renewable(rotated, "original mailbox access under watch backpressure")
            require(rotated["refresh_token"] != original,
                    "refresh under watch backpressure returned the spent token")
            require(not try_send_test_datagram(probe, address),
                    "the diagnostic test socket queue did not stay full during OAuth refresh")
        finally:
            socket_path.unlink()


def exercise(stage, work):
    runtime, reader = mc.install_runtime(work, stage, legacy=True, search=True, read_state=True)
    result = runtime.installed(stage, "enable-multi-mailbox")
    require(result.get("status") == "multi-mailbox-enabled", "could not migrate the installed fixture")
    root = runtime.install.data
    with reader.peers.serve(runtime.relay), runtime.listening(stage):
        expect_oauth_journeys(stage, work, root, reader)
        expect_interactive_renewal(stage, work, root, reader)
        expect_independent_scope_observation(stage, work, root)
        expect_original_renewal_and_token_denials(stage, work, root, reader)
        expect_installation_verification_outage(stage, work, root, reader)
        expect_outcome_limit(stage, work, root, reader)
        expect_timeout_and_refusals(stage, work, root)
        expect_token_refresh_with_full_watch_queue(root, reader)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True, type=mc.binary_path)
    parser.add_argument("--scratch-root", default=Path("/tmp").resolve(), type=Path)
    options = parser.parse_args()
    scratch = options.scratch_root
    if not scratch.is_absolute() or scratch.resolve() != scratch or not scratch.is_dir():
        parser.error("--scratch-root must be an existing absolute directory without symlinks")
    if os.geteuid() == 0:
        parser.error("run as a nonroot user")
    try:
        with TemporaryDirectory(prefix="ow-", dir=scratch) as directory:
            exercise(options.candidate, Path(directory))
    except (RehearsalError, forms.JourneyFailure, ra.CheckFailed) as error:
        parser.exit(1, f"{error}\n")
    print("Installed OAuth diagnostic journeys passed")


if __name__ == "__main__":
    main()
