# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise OAuth discovery, mailbox consent and token renewal on the installed service."""

import argparse
from base64 import b64decode
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
from time import time_ns
from unittest.mock import patch
from urllib.parse import urlsplit
from urllib.request import parse_http_list, parse_keqv_list

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

import mailbox_consent as mc
import protocol


INTERACTIVE = "ponsonby.inbox.interactive"
OFFLINE = "offline_access"
ACCESS_SECONDS = 600
PROTECTED_RESOURCE_PATHS = (
    "/.well-known/oauth-protected-resource",
    "/.well-known/oauth-protected-resource/mcp",
)


class CheckFailed(Exception):
    """An assertion with a diagnostic that can be displayed safely."""


def require(condition, diagnostic):
    if not condition:
        raise CheckFailed(diagnostic)


def header(headers, name):
    for key, value in headers.items():
        if key.lower() == name:
            return value
    return ""


def object_from_json(body, operation):
    try:
        value = json.loads(body)
    except (ValueError, UnicodeError):
        raise CheckFailed(f"{operation}: invalid JSON") from None
    require(isinstance(value, dict), f"{operation}: expected a JSON object")
    return value


def required_metadata_values(metadata, field, expected):
    values = metadata.get(field)
    require(isinstance(values, list), f"Discovery {field} is missing or invalid")
    require(all(isinstance(value, str) for value in values), f"Discovery {field} is invalid")
    require(expected <= set(values), f"Discovery {field} does not advertise required values")


def mcp_challenge(headers):
    scheme, _, parameters = header(headers, "www-authenticate").partition(" ")
    require(scheme.lower() == "bearer", "MCP response omitted the Bearer challenge")
    challenge = parse_keqv_list(parse_http_list(parameters))
    origin = protocol.RESOURCE.removesuffix("/mcp")
    metadata_urls = {origin + path for path in PROTECTED_RESOURCE_PATHS}
    require(challenge.get("resource_metadata") in metadata_urls, "Challenge metadata URL changed")
    return challenge


def discover_scope(reader):
    for path in PROTECTED_RESOURCE_PATHS:
        status, _, body = mc.request(reader.mcp, "GET", path)
        require(status == 200, "Protected-resource metadata request failed")
        metadata = object_from_json(body, "Protected-resource metadata")
        require(metadata.get("resource") == protocol.RESOURCE, "Discovery resource changed")
        required_metadata_values(metadata, "authorization_servers", {protocol.ISSUER})
        required_metadata_values(metadata, "scopes_supported", {INTERACTIVE, OFFLINE})

    status, _, body = mc.request(reader.issuer, "GET", "/.well-known/oauth-authorization-server")
    require(status == 200, "Authorization-server metadata request failed")
    issuer = object_from_json(body, "Authorization-server metadata")
    require(issuer.get("issuer") == protocol.ISSUER, "Discovery issuer changed")
    required_metadata_values(issuer, "scopes_supported", {INTERACTIVE, OFFLINE})
    required_metadata_values(issuer, "grant_types_supported", {"authorization_code", "refresh_token"})
    required_metadata_values(issuer, "code_challenge_methods_supported", {"S256"})

    status, headers, _ = mc.request(
        reader.mcp,
        "POST",
        "/mcp",
        headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
        body=b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
    )
    require(status == 401, "Unauthenticated MCP POST did not return 401")
    challenge = mcp_challenge(headers)
    scope = challenge.get("scope", "")
    require(set(scope.split()) == {INTERACTIVE, OFFLINE}, "Challenge scope does not request renewable access")
    return scope


class ConsentText(HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.parts = []
        self.hidden_section = False
        self.label = None
        self.labels = []
        self.wrapping_renewal_label = None
        self.renewal_id = None
        self.feed(page.decode("utf-8"))
        self.close()

    def handle_starttag(self, tag, attributes):
        if tag in {"script", "style"}:
            self.hidden_section = True
        if tag == "label":
            self.label = []
            self.labels.append((dict(attributes).get("for"), self.label))
        if tag == "input":
            attrs = dict(attributes)
            if attrs.get("type") == "checkbox" and attrs.get("name") == "renew":
                self.renewal_id = attrs.get("id")
                self.wrapping_renewal_label = self.label

    def handle_endtag(self, tag):
        if tag in {"script", "style"}:
            self.hidden_section = False
        if tag == "label":
            self.label = None

    def handle_data(self, text):
        if not self.hidden_section:
            self.parts.append(text)
            if self.label is not None:
                self.label.append(text)

    def renewal_labels(self):
        for target, parts in self.labels:
            if ((target is None and parts is self.wrapping_renewal_label)
                    or (self.renewal_id and target == self.renewal_id)):
                yield " ".join("".join(parts).split()).casefold()


def require_renewal_disclosure(text):
    successful_call = r"successful (?:mcp )?tool calls?"
    idle_period = rf"30[ -]days? (?:of inactivity|without (?:a |any )?{successful_call})"
    require(
        re.search(rf"\b(?:ends?|expires?|stops?)\b[^.!?]*\b{idle_period}\b", text),
        "Consent must disclose that renewal ends after 30 days of inactivity",
    )
    require(
        re.search(
            rf"\b{successful_call} (?:will )?(?:resets?|restarts?|starts? a new)\b",
            text,
        ),
        "Consent must disclose that a successful tool call restarts the inactivity period",
    )
    require(
        re.search(
            r"\b(?:automatic (?:token )?renewals?|automatically renewing (?:tokens?|access)) "
            r"(?:alone )?(?:never|does not|do not|doesn['’]t|don['’]t) (?:counts?|resets?|restarts?)\b",
            text,
        ),
        "Consent must disclose that automatic token renewal does not count as activity",
    )


def review_scope(reader, scope, *, first):
    callback_page = None
    request = mc.request

    def capture_callback(address, method, path, **parameters):
        nonlocal callback_page
        response = request(address, method, path, **parameters)
        status, _, body = response
        if status == 200 and urlsplit(path).path == "/callback":
            callback_page = body
        return response

    with patch.object(mc, "SCOPE", scope), patch.object(mc, "request", new=capture_callback):
        review = reader.review(mc.BOB, first=first)

    require(callback_page is not None, "Browser consent page was not observed")
    consent = ConsentText(callback_page)
    text = " ".join(" ".join(consent.parts).split()).casefold()
    require_renewal_disclosure(text)
    if OFFLINE in scope.split():
        require(
            not any(field.get("name") == "renew" and field.get("type") == "checkbox"
                    for field in review.controls.fields),
            "Required offline access exposed an optional renewal checkbox",
        )
    else:
        require(
            "keep this mailbox connected" in consent.renewal_labels(),
            "Interactive consent omitted the Keep this mailbox connected checkbox label",
        )
        require(re.search(r"\b10[\s-]+minutes?\b", text), "Interactive consent omitted the 10-minute disclosure")
    return review


def token_request(reader, form):
    sent_at = time_ns() // 1_000_000_000
    status, _, body = mc.request(
        reader.issuer,
        "POST",
        "/token",
        headers={"Authorization": mc.basic(reader.client_id, reader.client_secret)},
        form=form,
    )
    received_at = time_ns() // 1_000_000_000
    tokens = object_from_json(body, "Token endpoint")
    if status == 200:
        reported_lifetime = tokens.get("expires_in")
        _, _, expires = access_claims(tokens, "Token endpoint")
        require(type(reported_lifetime) is int, "Token endpoint expires_in is missing or invalid")
        require(0 < reported_lifetime <= ACCESS_SECONDS, "Token endpoint expires_in is outside the access lifetime")
        require(
            expires - received_at <= reported_lifetime <= expires - sent_at,
            "Token endpoint expires_in is inconsistent with the request timing",
        )
    return status, tokens


def access_claims(tokens, operation):
    access = tokens.get("access_token")
    require(isinstance(access, str) and access, f"{operation} omitted the access token")
    segments = access.split(".")
    require(len(segments) == 3, f"{operation} access token omitted its timestamp claims")
    payload = segments[1]
    try:
        observation = b64decode(payload + "=" * (-len(payload) % 4), altchars=b"-_", validate=True)
    except ValueError:
        raise CheckFailed(f"{operation} access timestamp claims could not be decoded") from None
    # Inspect the synthetic payload only for timestamps.
    claims = object_from_json(observation, f"{operation} access claims")
    issued = claims.get("iat")
    expires = claims.get("exp")
    require(type(issued) is int and type(expires) is int, f"{operation} access timestamps are invalid")
    return access, issued, expires


def require_access(tokens, operation):
    access, issued, expires = access_claims(tokens, operation)
    require(expires - issued == ACCESS_SECONDS, f"{operation} did not issue 600-second access")
    return access


def require_renewable(tokens, operation):
    access = require_access(tokens, operation)
    refresh = tokens.get("refresh_token")
    require(isinstance(refresh, str) and refresh, f"{operation} omitted the refresh token")
    return protocol.Session(access, refresh)


def authorize(reader, scope, *, first=False):
    review = review_scope(reader, scope, first=first)
    choices = dict(mc.LISTING)
    if first:
        choices["password"] = mc.BOB.password
    status, headers, _ = reader.submit(review, choices)
    query = mc.redirect(status, headers, mc.REDIRECT)
    status, tokens = token_request(reader, {
        "grant_type": "authorization_code",
        "code": mc.form_query(query, "code"),
        "redirect_uri": mc.REDIRECT,
        "code_verifier": review.verifier,
    })
    require(status == 200, "Authorization code exchange failed")
    if "scope" in tokens:
        returned_scope = tokens["scope"]
        require(isinstance(returned_scope, str), "Token response scope is invalid")
        require(set(returned_scope.split()) == set(scope.split()), "Token response changed the approved scope")
    return tokens


def request_refresh(reader, refresh_token):
    return token_request(reader, {"grant_type": "refresh_token", "refresh_token": refresh_token})


def rotate(reader, session, *, client_card=True):
    status, tokens = request_refresh(reader, session.refresh)
    require(status == 200, "A current refresh token could not renew access")
    successor = require_renewable(tokens, "Refresh grant")
    require(successor.refresh != session.refresh, "Refresh did not rotate the credential")
    reader.check_tools(successor.access, mc.LIST, client_card=client_card)
    return successor


def refuse_refresh(reader, refresh_token, operation):
    status, tokens = request_refresh(reader, refresh_token)
    require(status == 400 and tokens.get("error") == "invalid_grant", f"{operation} did not refuse renewal")


def exercise(stage, work):
    runtime, reader = mc.install_runtime(work, stage, search=True, read_state=True)
    with reader.peers.serve(runtime.relay), runtime.listening(stage):
        scope = discover_scope(reader)
        interactive = authorize(reader, INTERACTIVE, first=True)
        interactive_access = require_access(interactive, "Interactive authorization")
        require("refresh_token" not in interactive, "Interactive authorization issued renewal credentials")
        reader.check_tools(interactive_access, mc.LIST)

        renewable = require_renewable(authorize(reader, scope), "Renewable authorization")
        reader.check_tools(renewable.access, mc.LIST)
        renewed = rotate(reader, renewable)

        review = review_scope(reader, INTERACTIVE, first=False)
        controls = [field for field in review.controls.fields if field.get("name") == "renew"]
        require(
            len(controls) == 1 and controls[0].get("type") == "checkbox"
            and "disabled" not in controls[0] and "checked" not in controls[0],
            "Required offline access preselected optional renewal on an interactive-only review",
        )

        replay_family = require_renewable(authorize(reader, scope), "Replay-control authorization")
        replay_successor = rotate(reader, replay_family)
        refuse_refresh(reader, replay_family.refresh, "Rotated credential replay")
        refuse_refresh(reader, replay_successor.refresh, "Refresh family after replay")
        reader.check_tools(renewed.access, mc.LIST)

        reader.revoke(renewed)
        reader.expect_revoked(renewed)
        refuse_refresh(reader, renewed.refresh, "Revoked refresh grant")
        reader.check_tools(interactive_access, mc.LIST)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True, type=Path, help="Absolute stage binary path")
    parser.add_argument("--scratch-root", required=True, type=Path, help="Directory for temporary sockets and state")
    options = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Run the installed rehearsal as an unprivileged account")
    if not options.candidate.is_absolute() or not options.candidate.is_file():
        parser.error("--candidate must name an existing binary by absolute path")
    os.umask(0o077)
    try:
        with TemporaryDirectory(prefix="prenew-", dir=options.scratch_root) as work:
            exercise(options.candidate, Path(work))
    except CheckFailed as failure:
        print(f"OAuth renewal rehearsal failed: {failure}", file=sys.stderr)
        return 1
    except Exception as failure:
        print(f"OAuth renewal fixture failed ({type(failure).__name__})", file=sys.stderr)
        return 1
    print("OAuth discovery, consent, rotation, replay rejection and revocation passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
