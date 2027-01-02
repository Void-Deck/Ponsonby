# SPDX-License-Identifier: AGPL-3.0-only
"""Report the sign-in check that stopped an upgrade, before any recovery action."""

from first_install.stack import SetupError
from public_route import RouteDiagnostic, doctor_check_route


_CHECKS = {
    "mcp-challenge": "the assistant sign-in challenge",
    "resource-metadata": "the assistant's sign-in settings",
    "connections": "the sign-in home page",
    "send-review": "the message review page",
    "holder-passkeys": "the mailbox passkey page",
    "issuer-metadata": "the sign-in server's settings",
    "passkey-associated": "the approved passkey site",
    "passkey-withdrawn": "removal of the passkey site",
    "unknown": "the public sign-in route",
}
_CAUSES = {
    "http-status": "The server returned an unexpected HTTP status.",
    "invalid-challenge": "The sign-in challenge did not match.",
    "invalid-metadata": "The response did not match the expected settings.",
    "invalid-redirect": "The home page did not lead to Your connections.",
    "invalid-target": "Check the public address and DNS.",
    "connection": "The connection failed.",
    "certificate": "The certificate could not be verified.",
    "tls-handshake": "The secure connection failed.",
    "timeout": "The check timed out.",
    "unknown": "The cause could not be determined.",
}


class RouteCheckFailed(SetupError):
    def __init__(self, diagnostic: RouteDiagnostic):
        check, outcome, status = diagnostic
        message = f"Could not verify {_CHECKS[check]}. {_CAUSES[outcome]}"
        self.outcome = {"routeCheck": check, "routeOutcome": outcome}
        if status is not None:
            self.outcome["routeHttpStatus"] = status
            message += f" HTTP {status}."
        super().__init__(message)


def verify_route(host, *, check_passkeys=False, check_connections=True):
    observed = {}
    origins = [host.chat_passkey_origin] if host.chat_passkeys else []
    failure = doctor_check_route(
        observed.__setitem__, (f"https://{host.mcp}/mcp", f"https://{host.issuer}", False),
        passkey_origins=origins if check_passkeys else None,
        sending=bool(host.sending.host) if check_connections and host.connections else None,
    )
    if failure is not None:
        raise RouteCheckFailed(failure)
    if (observed.get("issuer_metadata") != "issuer_metadata_matches"
            or (check_passkeys and observed.get("chat_passkeys") != "chat_passkeys_match")):
        raise RouteCheckFailed(RouteDiagnostic("unknown", "unknown"))
    return True
