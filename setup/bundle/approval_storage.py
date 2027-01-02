# SPDX-License-Identifier: AGPL-3.0-only
"""Provision approval history once, separate from all project archive and rollback writes."""

import re
import secrets

from first_install.stack import SetupError, _docker, _json_object, _mount
from sending import STORES, store_name


_STORE = "io.void-deck.ponsonby.approval-store"
_CLAIM = "io.void-deck.ponsonby.approval-claim"
_STORAGE = ("Could not verify the independent approval volumes. Keep both volumes and their history. "
            "Do not initialize replacements.")
_IN_USE = "Another container has access to approval storage. Check the original reader and its mounts."


def _names(host):
    return [store_name(host.project, role) for role in STORES]


def require_unused_names(host):
    names = set(_docker("volume", "ls", "--format", "{{.Name}}", error=_STORAGE).decode("ascii").splitlines())
    if names.intersection(_names(host)):
        raise SetupError("Approval storage already exists. Keep both original volumes. "
                         "Review the installation and its recovery history before enabling sending.")


def inspect_stores(host, reader=None, *, claim=None):
    """Only the one running reader may hold the pair. Stopped services keep their mounts."""
    if not host.sending.store_id:
        return {}
    observed = {}
    for name in _names(host):
        item = _json_object(_docker("volume", "inspect", "--format", "{{json .}}", name,
                                    error=_STORAGE), _STORAGE)
        labels = item.get("Labels")
        if (item.get("Name") != name or item.get("Driver") != "local" or item.get("Scope") != "local"
                or item.get("Options") not in (None, {}) or not item.get("CreatedAt")
                or not isinstance(labels, dict) or labels.get(_STORE) != host.sending.store_id
                or not re.fullmatch("[0-9a-f]{32}", labels.get(_CLAIM, ""))
                or (claim is not None and claim != labels[_CLAIM])):
            raise SetupError(_STORAGE)
        claim = labels[_CLAIM]
        users = _docker("container", "ls", "--no-trunc", "--quiet", "--filter", f"volume={name}",
                        error=_STORAGE).splitlines()
        expected = [reader.encode("ascii")] if reader and host.sending.host else []
        if users != expected:
            raise SetupError(_IN_USE)
        observed[name] = (claim, item["CreatedAt"])
    return observed


def provision(project):
    """Only run after a clean stop and an independently verified encrypted backup."""
    host = project.host
    require_unused_names(host)
    claim = secrets.token_hex(16)
    mounts = []
    paths = []
    for name, role in zip(_names(host), STORES):
        # Docker create can also return an existing volume. Check our unique
        # claim on both before either is mounted or its ownership is changed.
        _docker("volume", "create", "--driver", "local", "--label", f"{_STORE}={host.sending.store_id}",
                "--label", f"{_CLAIM}={claim}", name, error=_STORAGE)
        path = f"/run/ponsonby-{role}"
        mounts.extend(("--mount", _mount(name, path)))
        paths.append(path)
    created = inspect_stores(host, claim=claim)
    project._helper(
        ("--user", "0:0", "--cap-add", "CHOWN", "--cap-add", "FOWNER", *mounts),
        """for path in /run/ponsonby-approval-state /run/ponsonby-approval-anchor; do
               item=$(find "$path" -mindepth 1 -maxdepth 1 -print -quit)
               test -z "$item"
               chmod 0700 "$path"
               chown 62070:62070 "$path"
           done""", error=_STORAGE,
    )
    if inspect_stores(host, claim=claim) != created:
        raise SetupError(_STORAGE)
    project._helper(
        ("--user", "62070:62070", *mounts),
        "exec /opt/ponsonby/ponsonby-stage initialize-approved-sending " + " ".join(paths),
        error=_STORAGE,
    )
    return created
