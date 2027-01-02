# SPDX-License-Identifier: AGPL-3.0-only
"""Suggest a Mailcow service and check the approved route before downtime."""

import json
import secrets

from first_install.stack import (
    OwnerOperation, SetupError, _HELPER_LABEL, _ID, _container_ids, _docker, _is_dns_name, _json_object,
)


_ALIAS = "postfix-mailcow"
_INVENTORY = "Could not identify a unique Mailcow submission service."
_IDENTITY = "Could not confirm the enrolled Mailcow certificate name. Check the installation."
_PROBE = ("Could not verify the Mailcow submission server. Check the private server name, its "
          "certificate for the enrolled Mailcow name and the SMTP greeting over TLS on port 465. "
          "You can upgrade with sending off.")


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


def verify_submission(target, observed):
    """Use the checked image twice. Never give a networked helper access to the stores."""
    identity = target._installed_owner(OwnerOperation.SUBMISSION_IDENTITY, error=_IDENTITY)
    if identity.keys() != {"serverName"} or not _is_dns_name(identity["serverName"]):
        raise SetupError(_IDENTITY)
    relay = observed["containers"]["mail-link"]
    if not _ID.fullmatch(relay):
        raise SetupError(_PROBE)
    payload = json.dumps([target.host.sending.host, identity["serverName"]]).encode("ascii")
    # Share only the running relay's network namespace. This tests its Docker
    # DNS and route without exposing credentials or adding a service or volume.
    label = f"{_HELPER_LABEL}={secrets.token_hex(16)}"
    try:
        reply = _docker(
            "run", "--rm", "--pull=never", "--platform=linux/amd64", "--network", f"container:{relay}",
            "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true", "--log-driver=none",
            "--user=62070:62070", "--label", label, "--interactive", target._image_id, "verify-submission",
            payload=payload, error=_PROBE, timeout=25,
        )
    except (SetupError, KeyboardInterrupt):
        matches = _container_ids(label)
        if len(matches) > 1:
            raise SetupError("Check the disposable submission verifier containers.") from None
        if matches:
            _docker("container", "rm", "--force", matches[0], error="Could not remove the submission verifier.")
        raise
    if reply != b'{"status":"submission-verified"}\n':
        raise SetupError(_PROBE)
