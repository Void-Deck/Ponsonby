# SPDX-License-Identifier: AGPL-3.0-only
"""Bind the reviewed submission destination to the installed reader and its relay."""

from hashlib import sha256
import json

from first_install.stack import Sending, SetupError, configure_issuer_route


SETTING = "x-ponsonby-approved-sending"
STORES = ("approval-state", "approval-anchor")
_PATHS = (
    "((Path(`/passkeys`) && (Method(`GET`) || Method(`POST`) || Method(`DELETE`))) || "
    "(Path(`/send-review`) && (Method(`GET`) || Method(`POST`))))"
)
_SOCKET_CHECK = " && test -S /run/ponsonby-mail-link/submission.sock"


def store_name(project, role):
    return f"ponsonby-{role}-{project}"


def has_connections(model):
    return f"traefik.http.routers.{model['name']}-connections.rule" in model["services"]["sign-in"]["labels"]


def configured_sending(model):
    if SETTING not in model:
        return Sending()
    record = model[SETTING]
    if record == {"choice": "off"}:
        return Sending(declined=True)
    if (not isinstance(record, dict) or set(record) != {"store", "host", "providerDoesNotFileSent"}
            or not record["store"]):
        raise SetupError("Check the saved approved sending settings.")
    return Sending(record["store"], record["host"], record["providerDoesNotFileSent"])


def requested_sending(current, options, observed):
    destination = options.pop("--submission-host", None)
    filing = options.pop("--provider-does-not-file-sent", None)
    if filing is not None and (filing != "yes" or destination in (None, "off")):
        raise SetupError("Confirm Sent filing only with an explicit submission host.")
    if destination is None:
        return current
    if destination == "off":
        return Sending(current.store_id, declined=not current.store_id)
    if not destination:
        raise SetupError("Enter the Mailcow submission host or choose off.")
    # The same pre-upgrade observations must produce the same plan on apply.
    installation = [observed["engine"], observed["volumes"], observed["compose"]]
    store_id = current.store_id or sha256(json.dumps(installation, sort_keys=True).encode()).hexdigest()
    return Sending(store_id, destination, filing is not None)


def configure_sending(model, issuer, target):
    """Transform a previously verified model or a clean canonical recipe."""
    current = configured_sending(model)
    if current == target:
        return
    if not current.store_id and not target.store_id:
        # An explicit decline owns no volumes, routes or reader options.
        if target.declined:
            model[SETTING] = {"choice": "off"}
        else:
            model.pop(SETTING, None)
        return
    reader = model["services"]["ponsonby"]
    relay = model["services"]["mail-link"]
    if current.host:
        for role in STORES:
            del model["volumes"][role]
        reader["volumes"] = [item for item in reader["volumes"] if item["source"] not in STORES]
        del reader["command"][reader["command"].index("--approved-sending"):]
        del relay["command"][relay["command"].index("--submission"):]
        relay["healthcheck"]["test"][1] = relay["healthcheck"]["test"][1].removesuffix(_SOCKET_CHECK)
    if target.store_id:
        model[SETTING] = dict(store=target.store_id, host=target.host, providerDoesNotFileSent=target.file_sent)
    elif target.declined:
        model[SETTING] = {"choice": "off"}
    else:
        model.pop(SETTING, None)
    configure_issuer_route(model, "approved-sending", issuer, _PATHS if target.host else None)
    if not target.host:
        return
    reader["command"].append("--approved-sending")
    for role in STORES:
        path = f"/run/ponsonby-{role}"
        model["volumes"][role] = dict(external=True, name=store_name(model["name"], role))
        reader["volumes"].append(dict(type="volume", source=role, target=path, volume={"nocopy": True}))
        reader["command"].append(path)
    if target.file_sent:
        reader["command"].append("--provider-does-not-file-sent")
    relay["command"].extend(["--submission", target.host, "465"])
    relay["healthcheck"]["test"][1] += _SOCKET_CHECK
