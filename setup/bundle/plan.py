# SPDX-License-Identifier: AGPL-3.0-only
"""Validate the same machine settings for the interactive form and JSON input."""

from hashlib import sha256
import json
import os
from pathlib import Path
import sys

from discovery import defaults, docker_engine_id, prerequisites
from first_install.handoff import valid_ssh
from first_install.stack import Host, SetupError, Stack, _is_dns_name, _trusted_parent


def unique_settings(pairs):
    if len(pairs) != len(dict(pairs)):
        raise SetupError("Use each setting once.")
    return dict(pairs)


def read_settings(source):
    if source == "-":
        data = sys.stdin.buffer.read(16385)
    else:
        with open(source, "rb") as config:
            data = config.read(16385)
    if len(data) > 16384:
        raise SetupError("Use a settings file smaller than 16 KiB.")
    return data.decode("utf-8")


def settings(data):
    try:
        supplied = json.loads(data, object_pairs_hook=unique_settings)
    except (ValueError, RecursionError):
        raise SetupError("Use one JSON object with the settings from inspect.") from None
    config = defaults()
    if not isinstance(supplied, dict) or supplied.keys() - config.keys():
        raise SetupError("Use only the fields in the config object from inspect.")
    for name, value in supplied.items():
        if type(value) is not type(config[name]):
            raise SetupError(f"Check the value type for {name} against inspect.")
        if isinstance(value, str) and (not value.isprintable() or len(value) > 1024):
            raise SetupError(f"Use a short single-line value for {name}.")
    config.update(supplied)
    if config["location"] not in {"local", "remote"}:
        raise SetupError("Choose where Mailcow runs, local or remote.")
    if config["location"] == "local":
        config["imaps"] = config["imaps"] or "dovecot-mailcow"
        config["https"] = config["https"] or "nginx-mailcow"
    elif not all("." in config[key] and _is_dns_name(config[key]) for key in ("imaps", "https")):
        raise SetupError("Enter both full server names used to reach Mailcow on the other host.")
    public = (config["mcp"], config["issuer"])
    if public[0] == public[1] or not all(
        "." in name and _is_dns_name(name) and any(c.isalpha() for c in name.rsplit(".", 1)[1])
        for name in public
    ):
        raise SetupError("Use two different lower-case public names, without https:// or a path.")
    if config["ssh"] and not valid_ssh(config["ssh"]):
        raise SetupError("Use an SSH nickname or user@server without options.")
    if not config["relayChecked"]:
        raise SetupError("Confirm that the Mailcow network gives no permission to send mail without signing in.")
    if config["eventNetwork"] and not config["eventsChecked"]:
        raise SetupError("Check the separate notification network can reach public HTTPS only, then confirm.")
    return config


def new_host(config, image, enrollment=None):
    return Host(
        directory=Path(config["directory"]), project=config["project"], image=image,
        mcp=config["mcp"], issuer=config["issuer"], proxy_network=config["proxyNetwork"],
        mail_network=config["mailNetwork"], event_network=config["eventNetwork"],
        imaps=config["imaps"], https=config["https"], entrypoint=config["entrypoint"],
        resolver=config["resolver"], mailcow=enrollment.mailcow if enrollment else "",
        calendar_storage=enrollment.dav.history_unlimited if enrollment else False,
        chat_passkeys=config["chatPasskeys"],
    )


def preflight_new_host(host, *, system_only):
    host.validate(system_only=system_only)
    prerequisites()
    if os.path.lexists(host.directory):
        raise SetupError("This folder already exists. Keep existing installations for an upgrade. Choose a new folder to install.")
    with _trusted_parent(host.directory) as parent:
        if not os.access(".", os.W_OK | os.X_OK, dir_fd=parent):
            raise SetupError("Choose a parent folder you can write to.")
    client = Stack(host)
    return client, client.preflight()


def build_plan(config, image, enrollment=None):
    host = new_host(config, image, enrollment)
    _, networks = preflight_new_host(host, system_only=enrollment is None)
    engine_id = docker_engine_id()
    # Authorization comes from the operator. The digest binds that review to
    # the configuration and observations, including the server settings.
    reviewed_config = {name: value for name, value in config.items() if name != "chatPasskeys"}
    chat_passkeys = host.chat_passkey_review()
    evidence = [engine_id, networks, image, reviewed_config]
    if host.chat_passkeys:
        evidence.append(chat_passkeys)
    enrollment_review = enrollment.review(host.issuer) if enrollment else None
    if enrollment_review is not None:
        evidence.append(enrollment_review)
    reviewed = json.dumps(evidence, sort_keys=True, separators=(",", ":"))
    approval = sha256(reviewed.encode()).hexdigest()
    warnings = ["Check that both public names point to Traefik. Setup checks public sign-in after activation."]
    if enrollment is not None:
        warnings.append("All active Mailcow users can sign in. They approve access to their own mailboxes.")
    if config["eventNetwork"]:
        warnings.append("Each mailbox still needs to approve notifications and subscribe in its assistant.")
    services = ["ponsonby", "mail-link", "mcp", "sign-in"]
    if config["eventNetwork"]:
        services.append("event-delivery")
    storage = "Save compose.yaml in the new folder. Keep settings, keys and mailbox access in private Docker volumes."
    plan = dict(status="ready", config=config, approval=approval, image=image,
                services=services, storage=storage, warnings=warnings, chatPasskeys=chat_passkeys)
    if enrollment_review is not None:
        plan["enrollment"] = enrollment_review
        if host.calendar_storage:
            plan["storage"] += " Calendar and task state uses separate private Docker volumes."
    return host, plan, engine_id, networks
