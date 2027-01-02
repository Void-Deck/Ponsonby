# SPDX-License-Identifier: AGPL-3.0-only
"""Admit generated direct HTTPS projects without accepting arbitrary Compose input."""

from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy

from direct_files import (
    BASE, ENV, EVENTS, OVERRIDE, PREVIOUS, UnexpectedProjectFiles, compose_model, file_digest, read_project,
)
from first_install.stack import (
    Host, Sending, SetupError, _DIRECTORY_FLAGS, _DOCKER_NAME, _EVENT_RECIPE, _EVENT_SERVICE, _IMAGE_ID,
    _MAILBOX_ONLY_DIGEST, _PROJECT_LABEL, _PUBLIC_PACKAGE, _RECIPE, _RUN_LABEL, _VOLUME_LABEL,
    _docker, _is_dns_name, _json_object, configure_chat_passkeys,
    configure_connections, configured_chat_passkey_origin,
)
from installed import InstalledProject, wizard_project
from sending import SETTING, configure_sending, configured_sending, has_connections
from mcp_address_override import parse_mcp_address_override

_LAYOUT = "The direct Compose settings differ from the published recipe. Use the manual upgrade guide."
_ADDRESS = "Keep one fixed private IPv4 address for MCP. An override can only set that same address."
_EVENTS = "Keep the published event file and its three settings in .env. Check the file order, network and image."
_ROUTE = "Could not match the running assistant and sign-in addresses. Check the installed HTTPS routes."
_DRIFT = "The approved direct configuration or storage changed. Check the original network and volume identities."
_ADOPTION = "x-ponsonby-guided"
_RECEIPT = "x-ponsonby-upgrade"
_DIGEST = re.compile("[a-f0-9]{64}")
_CALENDAR = _RECIPE.with_name("compose.direct-calendar.yaml")
_LAYOUT_RULES = runpy.run_path(str(_RECIPE.with_name("direct_layout.py")))


def _encoded(model):
    return (json.dumps(model, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def _address(model, files):
    try:
        override = None
        if OVERRIDE in files:
            override = parse_mcp_address_override(files[OVERRIDE])
        endpoint = model["services"]["mcp"]["networks"]["mcp-clients"]
        address = endpoint.get("ipv4_address", override)
        if (not isinstance(address, str) or (override and override != address)
                or not any(ipaddress.IPv4Address(address) in pool for pool in _LAYOUT_RULES["PRIVATE"])):
            raise ValueError
        return address
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        raise SetupError(_ADDRESS) from None


def _event_settings(files, image):
    if EVENTS not in files:
        return {}
    if files[EVENTS] != _EVENT_RECIPE.read_bytes():
        raise SetupError(_EVENTS)
    # The Docker client never receives a user-supplied env file or a shell
    # expression. Reconstruct only these literal values under a clean environment.
    fields = {}
    for line in files[ENV].decode("ascii").replace("\r\n", "\n").split("\n"):
        if not line.isprintable():
            raise SetupError(_EVENTS)
        if not line.strip() or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep or key in fields:
            raise SetupError(_EVENTS)
        fields[key] = value
    order = ":".join(name for name in (BASE, OVERRIDE, EVENTS) if name in files)
    if (fields.keys() != {"COMPOSE_FILE", "PONSONBY_EVENT_IMAGE", "PONSONBY_EVENT_NETWORK"}
            or fields["COMPOSE_FILE"] != order or fields["PONSONBY_EVENT_IMAGE"] != image
            or not _DOCKER_NAME.fullmatch(fields["PONSONBY_EVENT_NETWORK"])):
        raise SetupError(_EVENTS)
    return {name: value for name, value in fields.items() if name != "COMPOSE_FILE"}


def _set_pin(files, model, image):
    output = files.copy()
    if ENV in files:
        output[ENV] = re.sub(rb"(?m)^PONSONBY_EVENT_IMAGE=[^\r\n]*",
                             b"PONSONBY_EVENT_IMAGE=" + image.encode(), files[ENV])
    for service in model["services"].values():
        service["image"] = image
    output[BASE] = _encoded(model)
    return output


def _settings_digest(files, model):
    normalized = _set_pin(files, deepcopy(model), "PIN")
    normalized.pop(PREVIOUS, None)
    return file_digest(normalized)


def _template(project, settings, tasks, image, events):
    args = ["compose", "--env-file", "/dev/null", "--project-name", project, "-f", str(_RECIPE)]
    if tasks:
        args.extend(("-f", str(_CALENDAR)))
    if events:
        args.extend(("-f", str(_EVENT_RECIPE)))
    env = dict(settings, COMPOSE_PROJECT_NAME=project, PONSONBY_IMAGE_DIGEST=image.removeprefix(_PUBLIC_PACKAGE))
    rendered = _docker(*args, "--profile", "owner", "config", "--format", "json",
                       settings={**env, **events}, error=_LAYOUT)
    template = _json_object(rendered, _LAYOUT)
    for service in template["services"].values():
        service["image"] = image
    return template


def _validate_extensions(model, recipe, address):
    # Compose emits the unused anchor with the original package or pin.
    # Validate its syntax but never select an executable image from it.
    if "x-application" in recipe:
        anchor = model["x-application"]["image"]
        if not re.fullmatch(r"ghcr\.io/void-deck/ponsonby(?:-server)?@sha256:[0-9a-f]{64}", anchor):
            raise SetupError(_LAYOUT)
        recipe["x-application"]["image"] = anchor
    if _RECEIPT in model:
        receipt = model.pop(_RECEIPT)
        if (receipt.keys() != {"resources", "previous", "route", "override"}
                or receipt["override"] not in (None, address)
                or not all(_DIGEST.fullmatch(receipt[k]) for k in ("resources", "previous", "route"))):
            raise SetupError(_LAYOUT)


def _require_recipe(model, recipe):
    if _encoded(model) == _encoded(recipe):
        return
    # Diagnose drift using only names from the trusted template. Never
    # interpolate a setting or an unexpected key from the operator's file.
    for section in ("services", "networks", "volumes"):
        if model[section].keys() != recipe[section].keys():
            raise SetupError(f"Check for missing or extra {section} in the direct Compose file.")
        for role, expected in recipe[section].items():
            if _encoded(model[section][role]) != _encoded(expected):
                raise SetupError(f"Compare {section}.{role} with the published direct Compose recipe. "
                                 "Use the manual upgrade guide for custom settings.")
    raise SetupError(_LAYOUT)


def installed_project(directory, files):
    model = compose_model(files[BASE])
    if not isinstance(model.get("networks"), dict) or "mcp-clients" not in model["networks"]:
        if files.keys() != {BASE}:
            raise UnexpectedProjectFiles(
                "Keep only compose.yaml for wizard upgrades. Review extra files before continuing.")
        return wizard_project(directory, files[BASE])
    try:
        return _direct_project(directory, files, model)
    except (KeyError, AttributeError, ValueError, TypeError, RecursionError):
        raise SetupError(_LAYOUT) from None


def _direct_project(directory, files, model):
    project = model["name"]
    services = model["services"]
    address = _address(model, files)
    image = services["ponsonby"]["image"]
    if (not re.fullmatch("[a-z0-9][a-z0-9_-]{0,62}", project)
            or not _IMAGE_ID.fullmatch(image.removeprefix(_PUBLIC_PACKAGE))
            or image == _PUBLIC_PACKAGE + _MAILBOX_ONLY_DIGEST
            or any(service["image"] != image for service in services.values())):
        raise SetupError("Use one verified Ponsonby digest on all direct services, including owner.")
    if (model.keys() - {"name", "services", "volumes", "networks", "x-application", "x-volume", _ADOPTION, _RECEIPT, SETTING}
            or any(mount.get("type") != "volume" for service in services.values() for mount in service["volumes"])):
        raise SetupError(_LAYOUT)
    settings = _LAYOUT_RULES["_settings"](model)
    events = _event_settings(files, image)
    inline = _EVENT_SERVICE in services
    if inline:
        if events:
            raise SetupError(_EVENTS)
        events = {"PONSONBY_EVENT_NETWORK": model["networks"]["event-egress"]["name"],
                  "PONSONBY_EVENT_IMAGE": image}
    tasks = "task-state" in model["volumes"]
    mcp_network = settings["PONSONBY_MCP_NETWORK"]
    ingress = settings["PONSONBY_TRAEFIK_NETWORK"]
    mail = settings["PONSONBY_MAILCOW_NETWORK"]
    event = events.get("PONSONBY_EVENT_NETWORK", "")
    if (not _is_dns_name(settings["PONSONBY_SIGN_IN_HOST"]) or mail in (ingress, mcp_network)
            or event in (mail, ingress, mcp_network)
            or any(name in ("host", "none", "bridge") for name in (mail, ingress, mcp_network, event))
            or (event and not _DOCKER_NAME.fullmatch(event))):
        raise SetupError("Check the sign-in address and separation of the proxy, mail and notification networks.")
    if _ADOPTION in model and (_RECEIPT in model or not _DIGEST.fullmatch(model[_ADOPTION])):
        raise SetupError(_DRIFT)
    adoption_fingerprint = model.pop(_ADOPTION, None)
    recipe = _template(project, settings, tasks, image, events if inline else {})
    origin = configured_chat_passkey_origin(model)
    # The file can establish the exact variant now. The MCP identity must
    # confirm the origin before a running project is accepted.
    issuer = settings["PONSONBY_SIGN_IN_HOST"]
    sending = configured_sending(model)
    configure_connections(recipe, issuer, has_connections(model))
    configure_chat_passkeys(recipe, origin)
    configure_sending(recipe, issuer, sending)
    _validate_extensions(model, recipe, address)
    if "ipv4_address" in services["mcp"]["networks"]["mcp-clients"]:
        recipe["services"]["mcp"]["networks"]["mcp-clients"]["ipv4_address"] = address
    _require_recipe(model, recipe)
    host = Host(directory=directory, project=project, image=image, mcp="", issuer=settings["PONSONBY_SIGN_IN_HOST"],
                mailcow="", proxy_network=ingress, mail_network=mail, event_network=event,
                imaps=settings["PONSONBY_MAILCOW_IMAPS_HOST"], https=settings["PONSONBY_MAILCOW_HTTPS_HOST"],
                entrypoint=settings["PONSONBY_TRAEFIK_ENTRYPOINT"], resolver=settings["PONSONBY_TRAEFIK_CERT_RESOLVER"],
                calendar_storage=tasks, chat_passkeys=origin is not None,
                connections=has_connections(model), sending=sending)
    return DirectProject(host, files, model, address, events, adoption_fingerprint)


class DirectProject(InstalledProject):
    def __init__(self, host, files, model, address, events, adoption_fingerprint):
        super().__init__(host, None)
        self.files = files
        self._compose_bytes = files[BASE]
        self.model = model
        self.address = address
        self.events = events
        self.adoption_fingerprint = adoption_fingerprint
        self.paths = [name for name in (BASE, OVERRIDE, EVENTS) if name in files]
        self.effective = self._effective_model()
        self.networks = {key: net["name"] for key, net in self.effective["networks"].items()}
        self.volumes = {key: volume["name"] for key, volume in self.effective["volumes"].items()}

    def _effective_model(self):
        # Only validated data reaches Compose. Replay the actual overlay order
        # from private copies so we can compare the live hashes and mounts.
        from tempfile import TemporaryDirectory
        with TemporaryDirectory(prefix="ponsonby-direct-") as temp:
            args = list(self._compose_args(Path(temp) / BASE))
            for name in self.paths:
                (Path(temp) / name).write_bytes(self.files[name])
                if name != BASE:
                    args.extend(("--file", str(Path(temp) / name)))
            raw = _docker(*args, "--profile", "owner", "config", "--format", "json",
                          settings=self.events, error=_LAYOUT)
        result = _json_object(raw, _LAYOUT)
        if result["services"]["mcp"]["networks"]["mcp-clients"]["ipv4_address"] != self.address:
            raise SetupError(_ADDRESS)
        return result

    def _service_model(self):
        return self.effective["services"]

    def _hash_input(self):
        return _encoded(self.effective)

    def _config_paths(self):
        return ",".join(str(self.host.directory / name) for name in self.paths)

    def _connection_candidates(self):
        return self._containers()

    def _matches_project(self, labels):
        return (labels.get(_PROJECT_LABEL) == self.host.project and _RUN_LABEL not in labels
                and labels.get("com.docker.compose.project.config_files") == self._config_paths()
                and labels.get("com.docker.compose.project.working_dir") == str(self.host.directory)
                and labels.get("com.docker.compose.oneoff", "").lower() == "false")

    def _volume_labels_match(self, name, labels):
        return (_RUN_LABEL not in labels and self.volumes.get(labels.get(_VOLUME_LABEL)) == name)

    def _service_bridges(self):
        return {**super()._service_bridges(), "mcp": self.networks["mcp-clients"]}

    def _check_endpoint(self, service, endpoint):
        super()._check_endpoint(service, endpoint)
        if service == "mcp" and endpoint.get("IPAddress") != self.address:
            raise SetupError(_ADDRESS)

    def _identity(self, container):
        raw = _docker("exec", container, "/opt/ponsonby/probe-http", "identity", "--proxy", error=_ROUTE)
        metadata = _json_object(raw, _ROUTE)
        resource = metadata.get("resource")
        if (not isinstance(resource, str) or not re.fullmatch(r"https://[a-z0-9.-]+/mcp", resource)
                or metadata != {"resource": resource, "authorization_servers": ["https://" + self.host.issuer]}):
            raise SetupError(_ROUTE)
        domain = resource[8:-4]
        if not _is_dns_name(domain) or domain == self.host.issuer or self.host.mcp not in ("", domain):
            raise SetupError(_ROUTE)
        self.check_chat_passkey_route(resource, metadata["authorization_servers"][0])
        self.host = replace(self.host, mcp=domain)

    def restore_settings_digest(self):
        # Restore may roll back an approved opt-in along with the image.
        # Each exact route and the recorded sandbox origin are checked separately.
        model = deepcopy(self.model)
        # Restore separately verifies the archived submission settings.
        configure_sending(model, self.host.issuer, Sending())
        configure_connections(model, self.host.issuer, False)
        configure_chat_passkeys(model, None)
        return _settings_digest(self.files, model)

    def observe(self):
        self._inspect_bridge(self.networks["mcp-clients"], _ADDRESS)
        observed = super().observe()
        self._identity(observed["containers"]["mcp"])
        self._adoption_facts = [str(self.host.directory), self.host.mcp,
                                observed["engine"], observed["networks"], observed["volumes"]]
        fingerprint = self._settings_fingerprint(self.model)
        if self.adoption_fingerprint is not None and self.adoption_fingerprint != fingerprint:
            raise SetupError(_DRIFT)
        return {**observed, "files": file_digest(self.files)}

    def _settings_fingerprint(self, model):
        return sha256(_encoded([_settings_digest(self.files, model), *self._adoption_facts])).hexdigest()

    def preview(self):
        return dict(adoptionRequired=self.adoption_fingerprint is None, address=self.address, files=self.paths,
                    networks=self.networks, volumes=self.volumes, mcp=f"https://{self.host.mcp}/mcp",
                    issuer=f"https://{self.host.issuer}")

    def candidate(self, image, chat_passkeys=None, *, sending=None):
        enabled = self.host.chat_passkeys if chat_passkeys is None else chat_passkeys
        origin = self.host.chat_passkey_origin if enabled else None
        model = deepcopy(self.model)
        configure_connections(model, self.host.issuer, True)
        configure_chat_passkeys(model, origin)
        configure_sending(model, self.host.issuer, sending or self.host.sending)
        model[_ADOPTION] = self._settings_fingerprint(model)
        files = _set_pin(self.files, model, image)
        target = installed_project(self.host.directory, files)
        target.host = replace(target.host, mcp=self.host.mcp)
        return target

    def _installed_compose(self, *arguments, error, timeout=15):
        folder = self.host.directory
        fd = os.open(folder, _DIRECTORY_FLAGS)
        try:
            if read_project(folder, fd) != self.files:
                raise SetupError(_DRIFT)
            args = list(self._compose_args(folder / BASE))
            for name in self.paths[1:]:
                args.extend(("--file", str(folder / name)))
            _docker(*args, *arguments, settings=self.events, error=error, timeout=timeout)
        finally:
            os.close(fd)
