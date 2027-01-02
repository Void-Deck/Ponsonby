# SPDX-License-Identifier: AGPL-3.0-only
"""Check the direct Compose approval opt-in with standalone Compose and no daemon."""

import json
from itertools import product
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from check_direct_image import CheckFailed, FIXTURE_IMAGE, FIXTURE_SETTINGS, MAIL_LINK, ROLES, STAGE, require, run


HOST = FIXTURE_SETTINGS["PONSONBY_SIGN_IN_HOST"]
SUBMISSION_HOST = "fixture-submission.example.invalid"
BASE_SETTINGS = {
    **FIXTURE_SETTINGS,
    "COMPOSE_PROJECT_NAME": "fixture-approval",
    "PONSONBY_MAILCOW_HTTPS_PORT": "443",
    "PONSONBY_MAILCOW_IMAPS_PORT": "993",
    "PONSONBY_TRAEFIK_CERT_RESOLVER": "fixture-issuer",
    "PONSONBY_TRAEFIK_ENTRYPOINT": "fixture-https",
}
APPROVAL_HOST = "PONSONBY_MAILCOW_SUBMISSION_HOST"
APPROVAL_PORT = "PONSONBY_MAILCOW_SUBMISSION_PORT"
APPROVAL_STATE = "PONSONBY_APPROVAL_STATE"
APPROVAL_ANCHOR = "PONSONBY_APPROVAL_ANCHOR"
ROUTER = "traefik.http.routers."
TRAEFIK_SERVICE = "traefik.http.services."


def render(compose, files, scratch, settings, *, missing=None):
    flags = [argument for path in files for argument in ("-f", path)]
    command = [compose, "--env-file", "/dev/null", "--profile", "owner", *flags, "config", "--format", "json"]
    environment = {**settings, "HOME": str(scratch), "DOCKER_HOST": f"unix://{scratch}/unused-docker.sock"}
    try:
        result = subprocess.run(command, cwd=scratch, env=environment, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=10, check=False)
    except subprocess.TimeoutExpired:
        raise CheckFailed("Rendering direct Compose timed out after 10 seconds.") from None
    except OSError:
        raise CheckFailed("Standalone Compose could not start.") from None
    if missing is not None:
        require(result.returncode > 0 and missing.encode("ascii") in result.stderr,
                f"Rendering did not fail explicitly for the missing {missing} setting.")
        return None
    require(result.returncode == 0, f"Rendering direct Compose failed (exit {result.returncode}).")
    require(0 < len(result.stdout) <= 256 * 1024, "Rendered direct Compose exceeded the JSON fixture bound.")
    services = json.loads(result.stdout)["services"]
    require(services.keys() == ROLES.keys(), "Direct Compose does not retain its five service roles.")
    require(all(service.get("image") == FIXTURE_IMAGE for service in services.values()),
            "Direct Compose did not retain the configured package image.")
    return services


def argv(service):
    entrypoint = service.get("entrypoint")
    # The packaged image uses STAGE when Compose does not override its entrypoint.
    return ([STAGE] if entrypoint is None else entrypoint) + (service.get("command") or [])


def mount_at(service, target):
    mounts = [mount for mount in service.get("volumes", []) if mount["target"] == target]
    require(len(mounts) == 1, "Expected one mount at a declared runtime path.")
    return mounts[0]


def check_relay(base, enabled, *, port):
    for services in (base, enabled):
        reader = services["ponsonby"]
        relay = services["mail-link"]
        require(reader.get("network_mode") == "none" and not reader.get("networks"),
                "The reader must remain disconnected from Docker networks.")
        require(all(not service.get("ports") for service in (reader, relay)),
                "The reader or mail link published a host port.")
        require(relay.get("networks", {}) == base["mail-link"].get("networks", {}),
                "The mail link's network attachments changed.")
        reader_mount = mount_at(reader, MAIL_LINK)
        relay_mount = mount_at(relay, MAIL_LINK)
        require(reader_mount["type"] == relay_mount["type"] and reader_mount["source"] == relay_mount["source"] and
                reader_mount.get("read_only") is True and relay_mount.get("read_only", False) is False,
                "The relay sockets did not use the same private mount with read-only reader access.")
        require(all(not any(mount["source"] == reader_mount["source"] for mount in service.get("volumes", []))
                    for role, service in services.items() if role not in {"ponsonby", "mail-link"}),
                "A service outside the reader and mail link can access the relay mount.")
    relay_args = ROLES["mail-link"][1]
    require(argv(base["mail-link"]) == relay_args, "Base Compose starts the submission relay without opt-in.")
    require(argv(enabled["mail-link"]) == [*relay_args, "--submission", SUBMISSION_HOST, port],
            "The opted-in mail link did not select the exact configured submission peer.")


def check_mounts(base, enabled, settings):
    base_reader = ROLES["ponsonby"][1]
    require(argv(base["ponsonby"]) == base_reader, "Base Compose launches the reader with approval options.")
    enabled_args = argv(enabled["ponsonby"])
    require(enabled_args[:-3] == base_reader and enabled_args[-3] == "--approved-sending",
            "The reader did not opt in explicitly with two paths and the default provider filing policy.")
    targets = enabled_args[-2:]
    require(all(PurePosixPath(target).is_absolute() for target in targets) and separate(*targets),
            "Approval state and anchor must use separate absolute reader paths.")
    sources = [settings[name] for name in (APPROVAL_STATE, APPROVAL_ANCHOR)]
    require(separate(*sources), "The fixture approval host paths must be separate.")
    for source, target in zip(sources, targets):
        mount = mount_at(enabled["ponsonby"], target)
        # Compose can omit false. Its normalized short-form bind sets this to true.
        create_host_path = mount.get("bind", {}).get("create_host_path", False)
        require(mount["type"] == "bind" and mount["source"] == source and
                create_host_path is False and not mount.get("read_only"),
                "The approval directory is not a writable reader bind with host path creation disabled.")
        for services in (base, enabled):
            require(all(all(other["target"] != target and
                            (other["type"] != "bind" or separate(other["source"], source))
                            for other in service.get("volumes", []))
                        for role, service in services.items() if services is base or role != "ponsonby"),
                    "An approval directory can be accessed outside the opted-in reader.")


def separate(first, second):
    left, right = PurePosixPath(first), PurePosixPath(second)
    return not left.is_relative_to(right) and not right.is_relative_to(left)


ISSUER_METHODS = {"/passkeys": {"GET", "POST", "DELETE"}, "/send-review": {"GET", "POST"}}


def check_rule(rule):
    hosts = (HOST, "foreign.example.invalid")
    paths = (*ISSUER_METHODS, "/passkeys/extra", "/send-review/extra", "/authorize")
    methods = ("GET", "POST", "DELETE", "OPTIONS", "HEAD", "PUT", "PATCH")
    cases = set(product(hosts, paths, methods))
    expected = {(HOST, path, method) for path, allowed in ISSUER_METHODS.items() for method in allowed}
    matchers = {
        "Host": (0, {HOST}),
        "Path": (1, set(ISSUER_METHODS)),
        "Method": (2, set(methods[:3])),
    }
    tokens = re.findall(r'Host|Path|Method|\(|\)|&&|\|\||`[^`]+`|\s+', rule)
    require("".join(tokens) == rule, "The approval router used an unsupported or non-exact matcher.")
    tokens = [token for token in tokens if not token.isspace()]
    tokens.reverse()

    def take():
        require(tokens, "The approval router rule ended before its next term.")
        return tokens.pop()

    def atom():
        matcher = take()
        if matcher == "(":
            result = union()
            require(take() == ")", "An approval router expression was not closed.")
            return result
        require(matcher in matchers and take() == "(", "Expected an exact host, path, or method matcher.")
        index, accepted = matchers[matcher]
        argument = take()
        require(argument.startswith("`") and argument[1:-1] in accepted and take() == ")",
                "The approval router does not match a single exact issuer value.")
        return {case for case in cases if case[index] == argument[1:-1]}

    def intersection():
        result = atom()
        while tokens and tokens[-1] == "&&":
            take()
            result &= atom()
        return result

    def union():
        result = intersection()
        while tokens and tokens[-1] == "||":
            take()
            result |= intersection()
        return result

    require(union() == expected and not tokens,
            "The approval router admits the wrong issuer host, path, or HTTP method.")


def check_routes(base, enabled):
    base_labels = base["sign-in"].get("labels", {})
    enabled_labels = enabled["sign-in"].get("labels", {})
    require(all(enabled_labels.get(name) == value for name, value in base_labels.items()),
            "The opt-in modified one of the existing issuer labels or routes.")
    require(all(base[name].get("labels") == enabled[name].get("labels") for name in base if name != "sign-in"),
            "The opt-in changed routing labels outside the issuer proxy.")
    require(all("/passkeys" not in rule and "/send-review" not in rule
                for key, rule in base_labels.items() if key.startswith(ROUTER) and key.endswith(".rule")),
            "Base Compose directly routes an approval endpoint.")
    added_rules = [name for name in enabled_labels.keys() - base_labels.keys()
                   if name.startswith(ROUTER) and name.endswith(".rule")]
    require(len(added_rules) == 1, "Expected one separate issuer router for approvals.")
    route = added_rules[0].removesuffix(".rule")
    check_rule(enabled_labels[added_rules[0]])
    require(enabled_labels.get(route + ".tls") == "true" and
            enabled_labels.get(route + ".entrypoints") == BASE_SETTINGS["PONSONBY_TRAEFIK_ENTRYPOINT"] and
            enabled_labels.get(route + ".tls.certresolver") == BASE_SETTINGS["PONSONBY_TRAEFIK_CERT_RESOLVER"],
            "The approval router did not use the configured issuer HTTPS entrypoint and certificate resolver.")
    require(enabled_labels.get(route + ".observability.accesslogs") == "false",
            "The approval router did not explicitly disable access logging.")
    targets = {name.removeprefix(TRAEFIK_SERVICE).removesuffix(".loadbalancer.server.port")
               for name in base_labels if name.startswith(TRAEFIK_SERVICE) and
               name.endswith(".loadbalancer.server.port")}
    target = enabled_labels.get(route + ".service")
    require(target in targets if target is not None else len(targets) == 1,
            "The approval router did not select the existing issuer proxy service.")


def main():
    compose = Path(os.environ.get("PONSONBY_COMPOSE", ""))
    require(compose.is_absolute() and compose.is_file() and os.access(compose, os.X_OK),
            "Set PONSONBY_COMPOSE to the absolute path of trusted standalone Compose 5.8.1.")
    packaging = Path(__file__).resolve().parents[2] / "rust" / "packaging"
    base = packaging / "compose.direct.yaml"
    overlay = packaging / "compose.direct-approved-sending.yaml"
    require(base.is_file() and overlay.is_file(), "Both checked-in direct Compose recipes are required.")
    with TemporaryDirectory(prefix="ponsonby-approval-compose-") as work:
        scratch = Path(work).resolve()
        version = run("Compose version check", [compose, "version", "--short"], cwd=scratch, env={"HOME": work})
        require(version.strip() in (b"5.8.1", b"v5.8.1"), "This check requires standalone Compose 5.8.1.")
        settings = {**BASE_SETTINGS, APPROVAL_HOST: SUBMISSION_HOST,
                    APPROVAL_STATE: str(scratch / "private-state"),
                    APPROVAL_ANCHOR: str(scratch / "private-anchor")}
        files = (base, overlay)
        ordinary = render(compose, (base,), scratch, BASE_SETTINGS)
        enabled = render(compose, files, scratch, settings)
        check_mounts(ordinary, enabled, settings)
        check_routes(ordinary, enabled)
        check_relay(ordinary, enabled, port="465")
        custom = render(compose, files, scratch, {**settings, APPROVAL_PORT: "2465"})
        check_relay(ordinary, custom, port="2465")
        for name in (APPROVAL_HOST, APPROVAL_STATE, APPROVAL_ANCHOR, "PONSONBY_SIGN_IN_HOST"):
            render(compose, files, scratch, {key: value for key, value in settings.items() if key != name}, missing=name)
    print("PASS direct Compose keeps approved sending off by default and routes the explicit opt-in privately")


if __name__ == "__main__":
    try:
        main()
    except CheckFailed as error:
        sys.exit(str(error))
    except (KeyError, TypeError, AttributeError, ValueError):
        sys.exit("Compose returned unexpected configuration metadata.")
