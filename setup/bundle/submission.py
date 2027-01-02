# SPDX-License-Identifier: AGPL-3.0-only
"""Verify Mailcow submission through the planned route and the running relay."""

from ipaddress import IPv4Address, ip_network
import json
import secrets

from first_install.stack import (
    OwnerOperation, SetupError, _HELPER_LABEL, _ID, _container_ids, _docker, _is_dns_name, _json_object,
    _mount, _RELAY, private_ipv4,
)


_ALIAS = "postfix-mailcow"
_INVENTORY = "Could not identify a unique Mailcow submission service."
_IDENTITY = "Could not confirm the enrolled Mailcow certificate name. Check the installation."
_PROBE = ("Could not verify the Mailcow submission server. Check the private route, the "
          "certificate for the enrolled Mailcow name and the SMTP greeting over TLS on port 465.")


def private_gateway(imaps, https, network_id, network):
    """Corroborate an existing route. Do not infer a gateway from an address range."""
    if (imaps != https or not private_ipv4(imaps)
            or not isinstance(network_id, str) or not _ID.fullmatch(network_id)
            or not isinstance(network, dict) or network.get("Id") != network_id
            or network.get("Driver") != "bridge" or network.get("Scope") != "local"
            or network.get("ConfigOnly")):
        return ""
    try:
        entries = network["IPAM"]["Config"]
        if not isinstance(entries, list):
            return ""
        found = False
        for entry in entries:
            if not isinstance(entry["Subnet"], str):
                return ""
            subnet = ip_network(entry["Subnet"])
            if subnet.version == 6:
                continue
            if found or entry.get("Gateway") != imaps:
                return ""
            gateway = IPv4Address(imaps)
            if gateway not in subnet or gateway in (subnet.network_address, subnet.broadcast_address):
                return ""
            found = True
        return imaps if found else ""
    except (TypeError, KeyError, ValueError, AttributeError):
        return ""


def gateway_choice(project, observed):
    host = project.host
    if host.imaps != host.https or not private_ipv4(host.imaps):
        return ""
    bridge = project._inspect_bridge(host.mail_network, _INVENTORY)
    return private_gateway(host.imaps, host.https, observed["networks"].get(host.mail_network), bridge)


def require_gateway(destination, gateway):
    if private_ipv4(destination) and destination != gateway:
        error = SetupError("The submission address must match the private Docker gateway already used "
                           "for both IMAP and HTTPS. Choose a private server name or turn sending off.")
        error.outcome = {"reason": "submissionGateway"}
        raise error


def suggested_host(network_id, containers):
    """Accept one exact network alias. Never display an arbitrary Docker name."""
    if not isinstance(network_id, str) or not _ID.fullmatch(network_id):
        return ""
    matches = 0
    try:
        for container in containers:
            running = container["State"]["Running"]
            if not _ID.fullmatch(container["Id"]) or type(running) is not bool:
                return ""
            if not running:
                continue
            for endpoint in container["NetworkSettings"]["Networks"].values():
                if endpoint["NetworkID"] != network_id:
                    continue
                names = set()
                for key in ("Aliases", "DNSNames"):
                    entries = endpoint.get(key)
                    if entries is None:
                        continue
                    if not isinstance(entries, list) or not all(isinstance(item, str) for item in entries):
                        return ""
                    names.update(entries)
                if _ALIAS in names:
                    matches += 1
    except (TypeError, AttributeError, KeyError):
        return ""
    return _ALIAS if matches == 1 else ""


def discover_submission(network_id):
    if not isinstance(network_id, str) or not _ID.fullmatch(network_id):
        return ""
    try:
        ids = _docker("container", "ls", "--quiet", "--no-trunc", "--filter", f"network={network_id}",
                      error=_INVENTORY).decode("ascii").splitlines()
        if not 1 <= len(ids) <= 256 or any(not _ID.fullmatch(item) for item in ids):
            return ""
        view = ('{"Id":{{json .Id}},"State":{"Running":{{json .State.Running}}},'
                '"NetworkSettings":{"Networks":{{json .NetworkSettings.Networks}}}}')
        rows = _docker("container", "inspect", "--format", view, *ids, error=_INVENTORY)
        containers = [_json_object(row, _INVENTORY) for row in rows.splitlines()]
        if sorted(item.get("Id") for item in containers) != sorted(ids):
            return ""
        return suggested_host(network_id, containers)
    except (SetupError, TypeError, ValueError, RecursionError):
        # Missing inventory must never prevent the operator from keeping sending off.
        return ""


_FAILURES = {
    "dns": "The relay could not resolve the submission server name. Check the private DNS name.",
    "tcp": "The relay could not connect to the submission server. Check the route to port 465.",
    "tls": "The secure connection failed. Check the certificate for the enrolled Mailcow name.",
    "greeting": "Mailcow did not give the expected SMTP greeting. Check the submission listener on port 465.",
    "unknown": _PROBE,
}


class SubmissionFailure(SetupError):
    def __init__(self, stage):
        super().__init__(_FAILURES[stage])
        self.stage = stage
        self.outcome = {"submission": stage}


def _diagnose(target, namespace, request):
    """The checker receives a destination or a socket, never mailbox access."""
    label = f"{_HELPER_LABEL}={secrets.token_hex(16)}"
    try:
        reply = _docker(
            "run", "--rm", "--pull=never", "--platform=linux/amd64", *namespace,
            "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true", "--log-driver=none",
            "--user=62070:62070", "--label", label, "--interactive", target._image_id, "diagnose-submission",
            payload=json.dumps(request).encode("ascii"), error=_PROBE, timeout=25,
        )
    except (SetupError, KeyboardInterrupt):
        matches = _container_ids(label)
        if len(matches) > 1:
            raise SetupError("Check the disposable submission verifier containers.") from None
        if matches:
            _docker("container", "rm", "--force", matches[0], error="Could not remove the submission verifier.")
        raise
    if reply == b'{"status":"submission-verified"}\n':
        return None
    for stage in _FAILURES:
        if reply == ('{"status":"submission-failed","stage":"' + stage + '"}\n').encode("ascii"):
            return stage
    raise SubmissionFailure("unknown")


def verify_submission(target, observed, *, active=False):
    """Use the live socket after start. Only a direct probe can separate DNS and TCP."""
    destination = target.host.sending.host
    if not destination:
        return
    require_gateway(destination, gateway_choice(target, observed))
    identity = target._installed_owner(OwnerOperation.SUBMISSION_IDENTITY, error=_IDENTITY)
    if identity.keys() != {"serverName"} or not _is_dns_name(identity["serverName"]):
        raise SetupError(_IDENTITY)
    server = identity["serverName"]
    relay = observed["containers"]["mail-link"]
    if not _ID.fullmatch(relay):
        raise SetupError(_PROBE)
    if active:
        volume = target._volume("mail-link-sockets")
        if target._verify_volume(volume) != observed["volumes"][volume]:
            raise SetupError(_PROBE)
        socket = ("--network=none", "--mount", _mount(volume, _RELAY, read_only=True))
        stage = _diagnose(target, socket, [server])
        if stage is None:
            return
        if stage != "unknown":
            raise SubmissionFailure(stage)
    # The preflight shares only the current relay network namespace. If the
    # installed socket failed, a second observation can narrow the cause but
    # never turn that failure into a successful check.
    stage = _diagnose(target, ("--network", f"container:{relay}"), [destination, server])
    if stage or active:
        raise SubmissionFailure(stage or "unknown")
