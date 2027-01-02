# SPDX-License-Identifier: AGPL-3.0-only
"""Rehearse direct Compose adoption, subsequent upgrade and offline restore over SSH."""

from copy import deepcopy
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
from time import monotonic, sleep, time_ns

sys.path.insert(0, str(Path(__file__).resolve().parent))
from approved_sending import exercise_sending_switch
from enrollment import registration
from fixtures import DIRECT_MCP_ADDRESS
from public_probe import (
    DIRECT_GRANT_PROOF, MAILBOX_TOOLS, PASSKEY_ASSOCIATED, PASSKEY_WITHDRAWN, ProbeFailure,
    https_response, json_body, probe_context, probe_worker,
    response_body, run_https_probe,
)
from restore import classified_restore_error, require_no_service_start
from ssh_session import OUTPUT_LIMIT, RehearsalError, require, run, terminal
from upgrade import (
    APPROVAL, APPLY_CHOICE, BACKUP_CHOICE, CHAT_PASSKEY_ISSUER, CHAT_PASSKEY_ORIGIN, SIGN_IN_QUESTION,
    check_active_sign_in_review, check_chat_passkey_plan, check_encrypted_backup,
    durable_roles, enrollment_hashes, error_outcome, keep_sending_off, managed_connections_recipe, new_encrypted_recovery,
    project_snapshot, review_same_image_chat_passkey_opt_in, reviewed_automatic_recovery, reviewed_plan,
    upgrade_command,
)

TEMPLATES = Path(__file__).resolve().parents[2] / "rust" / "packaging"
COMPOSE = "compose.yaml"
OVERRIDE = "compose.override.yaml"
EVENTS = "compose.direct-events.yaml"
ENV = ".env"
PREVIOUS = "compose.previous.yaml"
ACTIVE_FILES = (COMPOSE, OVERRIDE, EVENTS, ENV)
MCP_HOST = "mcp.example.org"
SIGN_IN_HOST = "login.example.org"
DATA = "/var/lib/ponsonby"
SERVICES = {"ponsonby", "mail-link", "mcp", "sign-in", "event-delivery"}
DURABLE = {"config", "key", "reader", "grants", "anchor", "sessions", "task-state", "task-anchor"}
SOCKETS = {
    "mcp-socket": ("62070:62071", "2750"),
    "sign-in-socket": ("62070:62072", "2750"),
    "mail-link-sockets": ("62073:62070", "2750"),
}


def direct_session_root(root):
    return root / "direct-session"


def direct_installation(root):
    project = f"ponsonby-direct-{root.name.rsplit('-', 1)[-1].lower()}"
    return project, direct_session_root(root) / "home" / "direct-install"


def compose_names(directory):
    return (COMPOSE, OVERRIDE, EVENTS) if (directory / OVERRIDE).is_file() else (COMPOSE, EVENTS)


def direct_compose(login, directory, project, *args):
    return login.command("docker", "compose", "--project-directory", directory, "--project-name", project,
                         "--env-file", directory / ENV,
                         *(item for name in compose_names(directory) for item in ("-f", directory / name)), *args)


def volume_mount(role, name, destination, *, read_only=False):
    spec = f"type=volume,src={name},dst={destination}/{role},volume-nocopy"
    return ("--mount", spec + (",readonly" if read_only else ""))


def create_storage(login, project, image, volumes):
    mounts = []
    permissions = []
    for role in sorted(DURABLE | SOCKETS.keys()):
        run(login.command("docker", "volume", "create", "--driver", "local",
                          "--label", f"com.docker.compose.project={project}",
                          "--label", f"com.docker.compose.volume={role}", volumes[role]),
            "create a direct volume with its standard Compose labels")
        mounts.extend(volume_mount(role, volumes[role], "/fixture"))
        owner, mode = SOCKETS.get(role, ("62070:62070", "700"))
        permissions.append((owner, mode, f"/fixture/{role}"))
    script = """
while [ "$#" -gt 0 ]; do
    chown "$1" "$3"
    chmod "$2" "$3"
    test "$(stat -c '%u:%g %a' "$3")" = "$1 $2"
    shift 3
done
"""
    run(login.command("docker", "run", "--rm", "--pull=never", "--network=none", "--read-only",
                      "--user", "0:0", "--cap-drop=ALL", "--cap-add=CHOWN", "--cap-add=FOWNER", "--cap-add=FSETID",
                      "--security-opt=no-new-privileges", "--log-driver=none",
                      "--label", f"com.docker.compose.project={project}", *mounts,
                      "--entrypoint", "/bin/sh", image, "-eu", "-c", script, "volume-permissions",
                      *(item for entry in permissions for item in entry)),
        "initialize ownership on the direct project's empty volumes")


def enroll_direct(login, fixture, directory, project, volumes):
    from check_enrollment import Host, MailcowRegistration, Registration
    from first_install.limits import DavSettings

    settings = registration()

    class EnrollmentContainer:
        def run_private(self, script, payload, *, temporary):
            require(settings["client_secret"] not in script, "pass the fictional enrollment secret only on stdin")
            tmpfs = ("--tmpfs", f"{DATA}:rw,nosuid,nodev,uid=62070,gid=62070,mode=0700")
            mounts = tuple(item for role in sorted(DURABLE)
                           for item in volume_mount(role, volumes[role], DATA))
            return run(login.command(
                "docker", "run", "--rm", "--interactive", "--pull=never", "--network=none", "--read-only",
                "--cap-drop=ALL", "--security-opt=no-new-privileges", "--log-driver=none", "--user", "62070:62070",
                "--label", f"com.docker.compose.project={project}",
                "--tmpfs", "/work:rw,nosuid,nodev,noexec,uid=62070,gid=62070,mode=0700", "--workdir", "/work",
                "--mount", f"type=volume,src={volumes['mail-link-sockets']},dst=/run/ponsonby-mail-link,"
                "volume-nocopy,readonly",
                *(tmpfs if temporary else mounts),
                "--entrypoint", "/bin/sh", fixture.image, "-eu", "-c", script,
            ), "initialize the direct volumes with the packaged enrollment commands", data=payload, timeout=45)

        def activate_mailbox_owners(self):
            mounts = tuple(item for role in sorted(DURABLE)
                           for item in volume_mount(role, volumes[role], DATA, read_only=role != "sessions"))
            receipt = run(login.command(
                "docker", "run", "--rm", "--pull=never", "--network=none", "--read-only",
                "--cap-drop=ALL", "--security-opt=no-new-privileges", "--log-driver=none", "--user", "62070:62070",
                "--label", f"com.docker.compose.project={project}", *mounts,
                "--entrypoint", "/opt/ponsonby/ponsonby-stage", fixture.image,
                "owner-installed", DATA, "activate-mailbox-owners",
            ), "activate mailbox-owner consent in the direct installation", timeout=45)
            require(json.loads(receipt) == {"status": "mailbox-owners-active"},
                    "verify the exact mailbox-owner activation receipt")

    host = Host(directory=directory, project=project, mcp=MCP_HOST, issuer=SIGN_IN_HOST,
                mailcow=settings["mailcow"], proxy_network=fixture.proxy_network, mail_network=fixture.mail_network,
                imaps="imap.example.org", https="webmail.example.org", resolver="", entrypoint="websecure",
                image=fixture.image)
    mailcow = MailcowRegistration(client_id=settings["client_id"], client_secret=settings["client_secret"],
                                  redirect=settings["redirect"], dav=DavSettings(history_unlimited=True))
    host.validate()
    Registration.generate(host, mailcow).install(EnrollmentContainer())
    return settings["client_secret"].encode("ascii")


def configure_direct(login, fixture, directory, project):
    directory.mkdir(mode=0o700)
    env = {
        "COMPOSE_PROJECT_NAME": project,
        "PONSONBY_IMAGE_DIGEST": fixture.image,
        "PONSONBY_MAILCOW_IMAPS_HOST": fixture.mail_gateway,
        "PONSONBY_MAILCOW_HTTPS_HOST": fixture.mail_gateway,
        "PONSONBY_TRAEFIK_NETWORK": fixture.proxy_network,
        "PONSONBY_MAILCOW_NETWORK": fixture.mail_network,
        "PONSONBY_MCP_NETWORK": fixture.direct_network,
        "PONSONBY_SIGN_IN_HOST": SIGN_IN_HOST,
    }
    rendered = json.loads(run(login.command(
        "env", *(f"{key}={value}" for key, value in env.items()),
        "docker", "compose", "--project-directory", directory, "--project-name", project,
        "-f", TEMPLATES / "compose.direct.yaml", "-f", TEMPLATES / "compose.direct-calendar.yaml",
        "--profile", "owner", "config", "--format", "json",
    ), "render the public direct Compose templates with the owner profile"))
    require(set(rendered["services"]) == (SERVICES - {"event-delivery"}) | {"owner"},
            "render the public base, calendar layout and owner")
    for service in rendered["services"].values():
        require(service["image"] in {fixture.image, f"ghcr.io/void-deck/ponsonby@{fixture.image}"},
                "render every direct service with the same rehearsal pin")
        service["image"] = fixture.image
    rendered["services"]["mcp"]["networks"]["mcp-clients"]["ipv4_address"] = DIRECT_MCP_ADDRESS
    return rendered


def save_direct_files(fixture, directory, rendered, *, override):
    recipe = deepcopy(rendered)
    recipe["x-ponsonby-upgrade"] = {
        "resources": sha256(b"historic fixture volume and network inventory").hexdigest(),
        "previous": sha256(b"historic fixture previous recipe").hexdigest(),
        "route": sha256(b"historic fixture route").hexdigest(),
        "override": DIRECT_MCP_ADDRESS if override else None,
    }
    body = (json.dumps(recipe, indent=2) + "\n").encode()
    layout = sha256(b"historic fixture layout").hexdigest()
    header = f"# Ponsonby layout {layout}\n# Ponsonby compose {sha256(body).hexdigest()}\n".encode()
    (directory / COMPOSE).write_bytes(header + body)
    if override:
        (directory / OVERRIDE).write_text(
            "services:\n  mcp:\n    networks:\n      mcp-clients:\n"
            f"        ipv4_address: {DIRECT_MCP_ADDRESS}\n"
        )
    else:
        (directory / EVENTS).write_bytes((TEMPLATES / EVENTS).read_bytes())
        (directory / PREVIOUS).write_bytes(header + body)
    (directory / ENV).write_text(f"COMPOSE_FILE={':'.join(compose_names(directory))}\n"
                                 f"PONSONBY_EVENT_NETWORK={fixture.event_network}\n"
                                 f"PONSONBY_EVENT_IMAGE={fixture.image}\n")
    for name in (ENV, PREVIOUS, *compose_names(directory)):
        (directory / name).chmod(0o600)


def effective_direct(login, directory, project):
    config = json.loads(run(direct_compose(login, directory, project, "--profile", "owner", "config", "--format", "json"),
                            "render the saved direct base, active overlays and event inputs"))
    config.pop("x-ponsonby-upgrade", None)
    config.pop("x-ponsonby-guided", None)
    return config


def direct_files(directory):
    names = (*ACTIVE_FILES, PREVIOUS)
    require({path.name for path in directory.iterdir()} == set(names)
            and all(stat.S_ISREG((directory / name).lstat().st_mode)
                    and stat.S_IMODE((directory / name).lstat().st_mode) == 0o600 for name in names),
            "keep only the owner-private active Compose inputs and inert previous copy")
    return {name: (directory / name).read_bytes() for name in names}


def add_fixture_route(path):
    config = {
        "http": {
            "routers": {"direct-mcp": {"rule": f"Host(`{MCP_HOST}`)",
                                       "entryPoints": ["websecure"], "service": "direct-mcp", "tls": {}}},
            "services": {"direct-mcp": {"loadBalancer": {"servers": [
                {"url": f"http://{DIRECT_MCP_ADDRESS}:8080"},
            ]}}},
        },
    }
    folder = path.parent.lstat()
    require(stat.S_ISDIR(folder.st_mode) and folder.st_uid == os.getuid()
            and stat.S_IMODE(folder.st_mode) == 0o700
            and os.access(path.parent, os.R_OK | os.W_OK | os.X_OK),
            "write the direct route inside the owner-accessible fixture Traefik directory")
    pending = path.with_suffix(".pending")
    descriptor = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "w") as stream:
            json.dump(config, stream)
        pending.replace(path)
    finally:
        pending.unlink(missing_ok=True)


def public_mailbox_tools():
    require(os.environ.get("SSH_CONNECTION"), "read direct grants through the fixture SSH connection")
    context = probe_context()
    payload = sys.stdin.buffer.read(OUTPUT_LIMIT + 1)
    require(len(payload) <= OUTPUT_LIMIT, "read only bounded private mailbox proofs")
    try:
        tokens = json.loads(payload)
    except (ValueError, RecursionError):
        raise ProbeFailure("setup", "invalid-json") from None
    require(isinstance(tokens, list) and len(tokens) == 2
            and all(isinstance(token, str) and token.isascii() for token in tokens)
            and len(set(tokens)) == 2, "check two distinct original mailbox clients")
    for number, token in enumerate(tokens, start=1):
        check = f"mailbox-{number}-tools"
        headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json",
                   "MCP-Protocol-Version": "2025-11-25", "Authorization": "Bearer " + token}
        request = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/list"})
        with https_response(check, MCP_HOST, context, "POST", "/mcp", body=request, headers=headers) as response:
            envelope = json_body(response_body(response, check, 200), check, 200)
            result = envelope.get("result")
            tools = result.get("tools") if isinstance(result, dict) else None
            if (envelope.get("id") != 7 or envelope.get("jsonrpc") != "2.0" or "error" in envelope
                    or not isinstance(tools, list)
                    or not all(isinstance(tool, dict) and isinstance(tool.get("name"), str) for tool in tools)
                    or sorted(tool["name"] for tool in tools) != MAILBOX_TOOLS):
                raise ProbeFailure(check, "invalid-grant", 200)
    return DIRECT_GRANT_PROOF


def public_chat_passkey_document(*, enabled):
    require(os.environ.get("SSH_CONNECTION"), "check public passkey association through fixture SSH")
    check = PASSKEY_ASSOCIATED if enabled else PASSKEY_WITHDRAWN
    context = probe_context()
    with https_response(check, SIGN_IN_HOST, context, "GET", "/.well-known/webauthn",
                        headers={"Accept": "application/json"}) as response:
        if not enabled:
            if response.status != 404:
                raise ProbeFailure(check, "http-status", response.status)
            return
        body = response_body(response, check, 200)
        content_type = response.getheader("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            raise ProbeFailure(check, "invalid-metadata", 200)
        try:
            # An exact tuple of pairs rejects duplicate JSON keys as well as extra fields.
            fields = json.loads(body, object_pairs_hook=tuple)
        except (ValueError, RecursionError):
            raise ProbeFailure(check, "invalid-json", 200) from None
        if fields != (("origins", [CHAT_PASSKEY_ORIGIN]),):
            raise ProbeFailure(check, "invalid-metadata", 200)


def verify_direct_chat_passkey_route(login, *, enabled):
    if enabled:
        option = PASSKEY_ASSOCIATED
        stage = "verify the exact passkey association on public sign-in HTTPS"
    else:
        option = PASSKEY_WITHDRAWN
        stage = "verify HTTP 404 on public sign-in HTTPS after withdrawing passkey tests"
    run_https_probe(login.command(sys.executable, "-I", "-B", Path(__file__), option), stage, timeout=20,
                    passkey_check=option)


def check_direct_runtime(login, directory, project, image, expected, volume_metadata, verify_public, clients, phase):
    actual = effective_direct(login, directory, project)
    require(actual == expected, f"{phase}: preserve direct settings apart from the reviewed image pins")
    current = project_snapshot(login, directory, project)
    require({row.service for row in current.containers.values()} == SERVICES
            and len(current.containers) == len(SERVICES)
            and all((row.image, row.state, row.health) == (image, "running", "healthy")
                    for row in current.containers.values()),
            f"{phase}: run the original direct services, including healthy event delivery, on the selected image")
    mcp = next(identity for identity, row in current.containers.items() if row.service == "mcp")
    networks = json.loads(run(login.command("docker", "inspect", "--format", "{{json .NetworkSettings.Networks}}", mcp),
                              "read the direct MCP container's actual network address"))
    network = expected["networks"]["mcp-clients"]["name"]
    require(set(networks) == {network} and networks[network]["IPAddress"] == DIRECT_MCP_ADDRESS,
            f"{phase}: keep the actual MCP container on its original bridge and fixed address")
    require(read_volumes(login, project, expected) == volume_metadata,
            f"{phase}: keep the original Docker volumes and durable root identities")
    verify_public(phase)
    return run_https_probe(login.command(sys.executable, "-I", "-B", Path(__file__)),
                           f"{phase}: check both original grants through the external HTTPS proxy",
                           data=json.dumps([client.session.access for client in clients]).encode(), timeout=20,
                           expected_proof=DIRECT_GRANT_PROOF)


def read_volumes(login, project, recipe):
    names = {role: fields["name"] for role, fields in recipe["volumes"].items()}
    output = run(login.command("docker", "volume", "inspect", *sorted(names.values())),
                 "record exact fixture volume metadata")
    volumes = {entry["Name"]: entry for entry in json.loads(output)}
    durable_roots = []
    for role in sorted(names):
        name = names[role]
        entry = volumes[name]
        root = Path(entry["Mountpoint"])
        require(entry["Driver"] == "local" and root.is_absolute() and root.name == "_data"
                and root.parent.name == name and entry["Labels"].get("com.docker.compose.project") == project
                and entry["Labels"].get("com.docker.compose.volume") == role,
                "read the exact normally labeled local Compose volumes")
        if role in DURABLE:
            durable_roots.append(root)
    identities = run(login.command("sudo", "-n", "/usr/bin/stat", "--format", "%d:%i", "--", *durable_roots),
                     "record device and inode for each original durable volume root").splitlines()
    require(len(identities) == len(durable_roots) == len(set(identities)),
            "verify distinct durable volume root identities")
    return volumes, tuple(identities)


def adoption_plan(login, binary, directory, project, current, target, recovery, description, private_values,
                  *, first=True):
    plan = reviewed_plan(login, binary, directory, project, current, target, SERVICES, *recovery.options(),
                         stage="review the direct upgrade on its exact installed project",
                         private_identities=(recovery.identity,), private_values=private_values)
    require(plan.get("direct") == dict(description, adoptionRequired=first)
            and plan.get("encryptedBackup") == recovery.plan_fields(),
            "review the exact direct layout, public names, fixed IP, permissions and encrypted recovery target")
    return plan["approval"]


def apply_upgrade(login, binary, directory, approval, recovery, private_values, *, adopt, expected, stage):
    return upgrade_command(login, binary, directory, "apply", "--approve", approval, *recovery.options(),
                           *(("--adopt",) if adopt else ()),
                           expected=expected, stage=stage, timeout=150,
                           private_identities=(recovery.identity,), private_values=private_values)


def apply_direct_chat_passkey_change(login, binary, directory, project, image, recovery, choice, approval,
                                     enrollment, private_values):
    before = project_snapshot(login, directory, project)
    records = upgrade_command(
        login, binary, directory, "apply", "--approve", approval, "--chat-passkeys", choice, *recovery.options(),
        expected="verified", stage=f"apply direct passkey tests {choice} without changing the image",
        timeout=150, private_identities=(recovery.identity,), private_values=private_values,
    )
    require([row.get("backup") for row in records if row["status"] == "backedUp"] == [str(recovery.backup)]
            and records[-1].get("image") == image,
            "back up the reviewed direct project and retain the tested image")
    check_encrypted_backup(recovery.backup, recovery.identity, before.files[COMPOSE][-1], DURABLE, enrollment,
                           compose_inputs={name: before.files[name][-1] for name in (OVERRIDE, EVENTS, ENV)})


def change_direct_chat_passkeys(login, binary, directory, project, image, opt_in_backup, opt_out_backup, original,
                                enrollment, private_values):
    approval = review_same_image_chat_passkey_opt_in(
        login, binary, directory, project, image, *opt_in_backup.options(),
        private_identities=(opt_in_backup.identity,), private_values=private_values,
    )
    apply_direct_chat_passkey_change(login, binary, directory, project, image, opt_in_backup, "on", approval,
                                     enrollment, private_values)
    verify_direct_chat_passkey_route(login, enabled=True)

    actual = effective_direct(login, directory, project)
    services = actual["services"]
    origin_var = "PONSONBY_CHAT_PASSKEY_ORIGIN"
    require(services["ponsonby"].get("environment", {}).pop(origin_var, None) == CHAT_PASSKEY_ORIGIN,
            "expose the exact derived widget origin on the direct reader")
    if not services["ponsonby"]["environment"] and "environment" not in original["services"]["ponsonby"]:
        del services["ponsonby"]["environment"]
    labels = services["sign-in"]["labels"]
    route_key = f"traefik.http.routers.{project}-sign-in.rule"
    route = labels[route_key]
    original_route = original["services"]["sign-in"]["labels"][route_key]
    webauthn = r"\(\s*(?:Method\(`GET`\)\s*&&\s*Path\(`/\.well-known/webauthn`\)|"
    webauthn += r"Path\(`/\.well-known/webauthn`\)\s*&&\s*Method\(`GET`\))\s*\)"
    require(route.count("/.well-known/webauthn") == 1
            and (re.sub(r"\s*\|\|\s*" + webauthn, "", route, count=1) == original_route
                 or re.sub(webauthn + r"\s*\|\|\s*", "", route, count=1) == original_route),
            "route only the exact WebAuthn GET in addition to the original direct sign-in paths")
    labels[route_key] = original_route
    require(actual == original, "preserve the remaining direct Compose settings")

    current, = upgrade_command(
        login, binary, directory, "plan", expected="current",
        stage="preserve opt-in when a later direct upgrade omits the setting", private_values=private_values,
    )
    check_chat_passkey_plan(current, enabled=True)
    off, = upgrade_command(
        login, binary, directory, "plan", "--chat-passkeys", "off", *opt_out_backup.options(), expected="ready",
        stage="review turning off direct passkey tests", private_identities=(opt_out_backup.identity,),
        private_values=private_values,
    )
    check_chat_passkey_plan(off, enabled=False)
    require(APPROVAL.fullmatch(off.get("approval", "")) and off["approval"] != approval,
            "require a fresh approval to disable direct passkey tests")
    require(off.get("requiresServerWideSignInConfirmation") is False,
            "keep sign-in active when disabling passkey tests without an image change")
    check_active_sign_in_review(" ".join(off.get("warnings", [])))
    enabled_files = direct_files(directory)
    apply_direct_chat_passkey_change(login, binary, directory, project, image, opt_out_backup, "off", off["approval"],
                                     enrollment, private_values)
    require(effective_direct(login, directory, project) == original,
            "remove exactly the passkey association from direct Compose")
    verify_direct_chat_passkey_route(login, enabled=False)
    return enabled_files


def await_original_services(login, directory, project, before):
    deadline = monotonic() + 40
    while True:
        current = project_snapshot(login, directory, project)
        require(current.files == before.files and current.volumes == before.volumes,
                "refuse the target before recording adoption or changing the active files and volumes")
        if (current.containers.keys() == before.containers.keys()
                and all((row.state, row.health) == ("running", "healthy")
                        and (row.image, row.mounts) == (before.containers[identity].image,
                                                       before.containers[identity].mounts)
                        for identity, row in current.containers.items())):
            return
        require(monotonic() < deadline, "restart the unchanged original direct services after offline refusal")
        sleep(0.5)


def restore_command(login, binary, directory, recovery, operation, private_values, *, approval=None, refusal=None):
    command = ["sudo", "-n", "timeout", "--kill-after=4s", "38s", binary, "restore", operation,
               "--directory", directory, *recovery.options()]
    if approval is not None:
        command.extend(("--approve", approval))
    try:
        result = subprocess.run(login.command(*command), stdin=subprocess.DEVNULL, capture_output=True, timeout=45)
    except subprocess.TimeoutExpired:
        raise RehearsalError(f"direct restore {operation} exceeded the SSH deadline") from None
    except OSError:
        raise RehearsalError(f"direct restore {operation} could not launch SSH") from None
    output = result.stdout + result.stderr
    require(len(output) <= OUTPUT_LIMIT and os.fsencode(recovery.identity) not in output
            and b"AGE-SECRET-KEY-" not in output and all(value not in output for value in private_values),
            f"keep the direct restore {operation} output bounded and private")
    if result.returncode != 0 or refusal is not None:
        receipt = classified_restore_error(result.stdout)
        if 0 < result.returncode < 124 and refusal is not None and receipt == refusal:
            return
        stage, reason = receipt or ("unknown", "unknown")
        if result.returncode < 0:
            completion = f"SSH signal {-result.returncode}"
        elif result.returncode == 124:
            completion = "remote restore deadline (exit 124)"
        else:
            completion = f"SSH exit {result.returncode}"
        raise RehearsalError(
            f"direct restore {operation} ({completion}, stage={stage}, reason={reason})"
        )
    try:
        receipt = json.loads(result.stdout)
    except (ValueError, RecursionError):
        raise RehearsalError(f"read the direct restore {operation} receipt as JSON") from None
    require(isinstance(receipt, dict), f"read a direct restore {operation} receipt object")
    return receipt


def archive_hash(recovery):
    with recovery.backup.open("rb") as source:
        return file_digest(source, "sha256").hexdigest()


def exercise_direct_adoption(login, fixture, binary, upgrade_binary, failure_binary, root, verify_public,
                             *, check_operator):
    from recovery_accounts import (
        ACCOUNTS, MailboxClient, account_stage, assert_mailbox_access, connect_recovery_accounts, offline_reader,
        volume_mounts,
    )

    project, directory = direct_installation(root)
    rendered = configure_direct(login, fixture, directory, project)
    save_direct_files(fixture, directory, rendered, override=False)
    original = effective_direct(login, directory, project)
    volumes = {role: fields["name"] for role, fields in original["volumes"].items()}
    networks = {role: fields["name"] for role, fields in original["networks"].items()}
    require(durable_roles(original) == DURABLE and set(volumes) == DURABLE | SOCKETS.keys() | {"event-socket"},
            "select all and only the public calendar and event layout's volumes")
    require(set(original["services"]) == SERVICES | {"owner"}
            and {service["image"] for service in original["services"].values()} == {fixture.image}
            and networks == {"mcp-clients": fixture.direct_network, "mailcow": fixture.mail_network,
                             "traefik": fixture.proxy_network, "event-egress": fixture.event_network},
            "bind the direct services and owner to the immutable original image and exact fixture networks")
    create_storage(login, project, fixture.image, volumes)
    with account_stage("enroll the direct installation and approve two distinct fictional mailboxes"):
        upstream_secret = enroll_direct(login, fixture, directory, project, volumes)
        durable_volumes = {role: volumes[role] for role in DURABLE}
        mounts = volume_mounts(durable_volumes)
        clients = connect_recovery_accounts(durable_volumes, mounts, project, fixture.image,
                                            expect_calendar_discovery=True)
    mailbox_values = [value for account in ACCOUNTS for value in account]
    client_proofs = [value for client in clients for value in (*client.session, client.reference)]
    private_values = (upstream_secret, *(value.encode("ascii") for value in mailbox_values + client_proofs))
    require(all(private_values), "seed nonempty private values for the direct CLI output checks")
    # The Traefik file provider accepts YAML and TOML suffixes. The route is JSON-shaped YAML.
    route = Path(fixture.edge_configuration) / "direct-mcp.yml"
    add_fixture_route(route)
    try:
        run(direct_compose(login, directory, project, "up", "--detach", "--wait"),
            "start the direct Compose layout with calendar and events", timeout=90)
        backup = new_encrypted_recovery(login, root, "direct-adoption")
        description = {"files": list(compose_names(directory)), "address": DIRECT_MCP_ADDRESS,
                       "mcp": f"https://{MCP_HOST}/mcp", "issuer": f"https://{SIGN_IN_HOST}",
                       "networks": networks, "volumes": volumes}
        before = project_snapshot(login, directory, project)
        adoption_plan(login, upgrade_binary, directory, project, fixture.image, fixture.upgrade_image,
                      backup, description, private_values)
        require(project_snapshot(login, directory, project) == before and not backup.backup.exists(),
                "plan the historical direct layout using its base address and external events overlay without changes")

        save_direct_files(fixture, directory, rendered, override=True)
        run(direct_compose(login, directory, project, "up", "--detach", "--wait", "--force-recreate"),
            "start the direct layout with the same fixed address in both active Compose files", timeout=90)
        description["files"] = list(compose_names(directory))
        require(effective_direct(login, directory, project) == original,
                "render the same services, networks and storage with a matching address-only override")
        original_files = direct_files(directory)
        compose_inputs = {name: original_files[name] for name in (OVERRIDE, EVENTS, ENV)}
        volume_metadata = read_volumes(login, project, original)
        grants = check_direct_runtime(login, directory, project, fixture.image, original, volume_metadata,
                                      verify_public, clients, "before direct adoption")
        check_operator((project, directory), private_values)
        enrollment = enrollment_hashes(login, project, fixture.image, volumes["config"])
        before = project_snapshot(login, directory, project)
        approval = adoption_plan(login, upgrade_binary, directory, project, fixture.image, fixture.upgrade_image,
                                 backup, description, private_values)
        require(project_snapshot(login, directory, project) == before and not backup.backup.exists(),
                "review the direct installation without downtime or disk changes")

        adoption_choice = (
            r"(?s)(.*?)Use the installer for future upgrades\?"
            r".*?1[.)][^\n]*\bNo\b.*?2[.)][^\n]*Adopt this installation"
            r".*?Choose a number[^\n]*:\s*$"
        )
        guided_private = ("Apply this upgrade?", SIGN_IN_QUESTION, *(value.decode("ascii") for value in private_values))
        with terminal(login, upgrade_binary, "upgrade", "--directory", directory,
                      forbidden_output=guided_private) as session:
            keep_sending_off(session)
            session.expect(BACKUP_CHOICE, "offer a backup before reviewing the direct installation")
            session.answer("4")
            preview = session.expect(adoption_choice, "show a separate, default-No adoption choice")[1]
            check_active_sign_in_review(preview)
            session.answer("")
            session.finish(successful=False)
        require(project_snapshot(login, directory, project) == before and not backup.backup.exists(),
                "leave the direct project intact when guided adoption is declined by default")

        preserved = login.home / "existing-recovery-fixture"
        with preserved.open("xb") as contents:
            contents.write(b"existing operator recovery fixture")
        preserved_before = preserved.stat()
        try:
            automatic_before = project_snapshot(login, directory, project)
            for approve_adoption in (False, True):
                forbidden = ("AGE-SECRET-KEY-", "Recovery identity file", SIGN_IN_QUESTION,
                             *(value.decode("ascii") for value in private_values))
                if not approve_adoption:
                    forbidden += ("Apply this upgrade?",)
                with terminal(login, upgrade_binary, "upgrade", "--directory", directory,
                              forbidden_output=forbidden) as session:
                    keep_sending_off(session)
                    session.expect(BACKUP_CHOICE, "offer automatic encryption for a direct installation")
                    session.answer("2")
                    preview = session.expect(adoption_choice, "offer adoption independently of sign-in")[1]
                    check_active_sign_in_review(preview)
                    reviewed_automatic_recovery(login, directory, preview, automatic_before)
                    if approve_adoption:
                        session.answer("2")
                        session.expect(r"(?s)" + APPLY_CHOICE, "require a second, default-No upgrade choice")
                    session.answer("")
                    session.finish(successful=False)
                require(project_snapshot(login, directory, project) == automatic_before,
                        "remove unused automatic recovery paths and leave the direct project intact")
                require(preserved.stat().st_ino == preserved_before.st_ino
                        and preserved.read_bytes() == b"existing operator recovery fixture",
                        "preserve unrelated files in the SSH operator home")
        finally:
            preserved.unlink()

        extra = directory / "compose.override.yml"
        extra.write_bytes(b"x-fixture-private: private-override-contents\n")
        try:
            changed = project_snapshot(login, directory, project)
            upgrade_command(login, upgrade_binary, directory, "plan", expected="error",
                            stage="refuse an additional Compose override", private_values=private_values)
            apply_upgrade(login, upgrade_binary, directory, approval, backup, private_values, adopt=True,
                          expected="error", stage="refuse to apply an earlier approval with an extra override")
            require(project_snapshot(login, directory, project) == changed and not backup.backup.exists(),
                    "leave all direct services and files untouched when an extra override is present")
        finally:
            extra.unlink()

        apply_upgrade(login, upgrade_binary, directory, approval, backup, private_values,
                      adopt=False, expected="error", stage="refuse adoption without the separate explicit switch")
        require(project_snapshot(login, directory, project) == before and not backup.backup.exists(),
                "leave the reviewed project untouched when adoption approval is absent")

        override = directory / OVERRIDE
        override.write_bytes(original_files[OVERRIDE] + b"# changed after review\n")
        try:
            changed = project_snapshot(login, directory, project)
            apply_upgrade(login, upgrade_binary, directory, approval, backup, private_values, adopt=True,
                          expected="error", stage="refuse a stale approval after an address override comment changes")
            require(project_snapshot(login, directory, project) == changed and not backup.backup.exists(),
                    "reject stale approval before stopping any service or writing a recovery file")
        finally:
            override.write_bytes(original_files[OVERRIDE])
        before = project_snapshot(login, directory, project)

        failed = new_encrypted_recovery(login, root, "direct-failed-adoption")
        failed_approval = adoption_plan(login, failure_binary, directory, project, fixture.image,
                                        fixture.failure_image, failed, description, private_values)
        records = apply_upgrade(login, failure_binary, directory, failed_approval, failed, private_values, adopt=True,
                                expected="error", stage="refuse the failing target after the direct backup")
        require(all(isinstance(item.get("status"), str) for item in records),
                "report a string status in each failed direct upgrade receipt")
        outcome = records[-1]
        backups = [item.get("backup") for item in records if item.get("status") == "backedUp"]
        expected_backup = backups == [str(failed.backup)]
        switched = any(item.get("status") in ("installed", "verified") for item in records)
        require(outcome.get("stage") == "targetEnrollment" and outcome.get("recovery") == "originalVerified"
                and expected_backup and not switched,
                "show the stopped backup and failed target check before the direct image switch "
                f"({error_outcome(records[-1])}, backupReceipts={len(backups)}, "
                f"expectedBackup={expected_backup}, switched={switched})")
        await_original_services(login, directory, project, before)
        check_encrypted_backup(failed.backup, failed.identity, original_files[COMPOSE], DURABLE, enrollment,
                               compose_inputs=compose_inputs)
        failed_hash = archive_hash(failed)

        print("Starting the approved direct adoption upgrade.", flush=True)
        approval = adoption_plan(login, upgrade_binary, directory, project, fixture.image, fixture.upgrade_image,
                                 backup, description, private_values)
        receipt = apply_upgrade(login, upgrade_binary, directory, approval, backup, private_values,
                                adopt=True, expected="verified",
                                stage="adopt the reviewed direct project without reconfirming active sign-in")[-1]
        require(receipt.get("image") == fixture.upgrade_image and receipt.get("backup") == str(backup.backup),
                "report the verified direct target image and recovery archive")
        check_encrypted_backup(backup.backup, backup.identity, original_files[COMPOSE], DURABLE, enrollment,
                               compose_inputs=compose_inputs)
        verified, = upgrade_command(login, upgrade_binary, None, "verify-backup", *backup.options(),
                                    expected="verified", stage="verify the adopted project's age archive with the CLI",
                                    private_identities=(backup.identity,), private_values=private_values)
        require(verified.get("backup") == str(backup.backup), "verify the exact encrypted direct recovery archive")
        adoption_hash = archive_hash(backup)
        adopted_files = direct_files(directory)
        adopted_base = json.loads(b"\n".join(
            line for line in adopted_files[COMPOSE].splitlines() if not line.startswith(b"#")
        ))
        require("x-ponsonby-guided" in adopted_base and "x-ponsonby-upgrade" not in adopted_base,
                "record guided adoption on the base and retire the historical upgrade receipt")
        require(all(adopted_files[name] == original_files[name] for name in (OVERRIDE, EVENTS, PREVIOUS))
                and adopted_files[COMPOSE] != original_files[COMPOSE]
                and adopted_files[ENV] == original_files[ENV].replace(fixture.image.encode(),
                                                                     fixture.upgrade_image.encode()),
                "record adoption and update the event pin without rewriting the other Compose files")
        managed = managed_connections_recipe(original, project, SIGN_IN_HOST)
        changed = deepcopy(managed)
        for service in changed["services"].values():
            service["image"] = fixture.upgrade_image
        require(check_direct_runtime(login, directory, project, fixture.upgrade_image, changed, volume_metadata,
                                     verify_public, clients, "after direct adoption") == grants,
                "preserve both original client grants across direct adoption")

        print("Direct adoption verified. Starting the ordinary direct upgrade.", flush=True)
        next_backup = new_encrypted_recovery(login, root, "direct-ordinary-upgrade")
        approval = adoption_plan(login, binary, directory, project, fixture.upgrade_image, fixture.image,
                                 next_backup, description, private_values, first=False)
        apply_upgrade(login, binary, directory, approval, next_backup, private_values, adopt=False, expected="verified",
                      stage="upgrade the adopted direct project without the adoption switch")
        require(check_direct_runtime(login, directory, project, fixture.image, managed, volume_metadata,
                                     verify_public, clients, "after ordinary direct upgrade") == grants,
                "keep the same direct configuration and grants through an ordinary upgrade")
        upgraded_files = direct_files(directory)
        require(archive_hash(failed) == failed_hash and archive_hash(backup) == adoption_hash
                and all(upgraded_files[name] == original_files[name] for name in (OVERRIDE, EVENTS, ENV, PREVIOUS)),
                "preserve the earlier recovery copies and restore the event pin on an ordinary upgrade")

        opt_in_backup = new_encrypted_recovery(login, root, "direct-chat-passkeys-opt-in")
        opt_out_backup = new_encrypted_recovery(login, root, "direct-chat-passkeys-opt-out")
        enabled_files = change_direct_chat_passkeys(
            login, binary, directory, project, fixture.image, opt_in_backup, opt_out_backup, managed,
            enrollment, private_values,
        )

        def check_sending_backup(recovery, snapshot):
            check_encrypted_backup(recovery.backup, recovery.identity, snapshot.files[COMPOSE][-1], DURABLE,
                                   enrollment, compose_inputs={name: snapshot.files[name][-1]
                                                               for name in (OVERRIDE, EVENTS, ENV)})

        print("Ordinary direct upgrade verified. Starting approved sending checks.", flush=True)
        sending_disabled = new_encrypted_recovery(login, root, "direct-sending-disable")
        check_retained_approvals = exercise_sending_switch(
            login, fixture, binary, upgrade_binary, directory, project, fixture.image, SERVICES,
            new_encrypted_recovery(login, root, "direct-sending-enable"),
            new_encrypted_recovery(login, root, "direct-sending-repair"),
            sending_disabled, private_values,
            compose=lambda: effective_direct(login, directory, project), check_backup=check_sending_backup,
        )

        print("Starting the offline restore checks for the direct project.", flush=True)
        run(direct_compose(login, directory, project, "down"),
            "stop direct services before restoring the original adoption archive", timeout=90)
        no_containers = login.command("docker", "ps", "--all", "--quiet",
                                      "--filter", f"label=com.docker.compose.project={project}")
        require(not run(no_containers, "verify the direct project is offline before restore").strip(),
                "start the direct restore after all project containers are gone")
        disabled_files = direct_files(directory)
        started = time_ns()
        restore_command(login, binary, directory, sending_disabled, "plan", private_values,
                        refusal=("archivedSettings", "layout"))
        require(direct_files(directory) == disabled_files,
                "refuse to restore the archive that would re-enable the previous sending choice")
        require_no_service_start(login, project, started, time_ns())
        require(not run(no_containers, "verify the direct project remains offline after the declined restore").strip(),
                "keep every direct container absent after refusal")
        check_retained_approvals()

        started = time_ns()
        enabled_plan = restore_command(login, binary, directory, opt_out_backup, "plan", private_values)
        warnings = enabled_plan.get("warnings", [])
        require(isinstance(warnings, list) and all(isinstance(warning, str) for warning in warnings),
                "report enabled trust in the offline restore warning list")
        warning = " ".join(warnings)
        require(enabled_plan.get("status") == "ready" and APPROVAL.fullmatch(enabled_plan.get("approval", ""))
                and "ChatGPT passkey tests" in warning and CHAT_PASSKEY_ISSUER in warning and CHAT_PASSKEY_ORIGIN in warning
                and re.search(r"\b(?:all|every)\s+(?:signed.in\s+)?mailbox(?:es)?\b", warning, re.I),
                "warn that offline restore re-enables the exact ChatGPT trust for every mailbox")
        restored_enabled = restore_command(login, binary, directory, opt_out_backup, "apply", private_values,
                                           approval=enabled_plan["approval"])
        require(restored_enabled.get("status") == "restored" and direct_files(directory) == enabled_files,
                "restore the exact opt-in files without starting the direct project")
        require_no_service_start(login, project, started, time_ns())
        require(not run(no_containers, "verify restored opt-in stays offline").strip(),
                "keep the project offline until the original disabled configuration has been restored")

        started = time_ns()
        plan = restore_command(login, binary, directory, backup, "plan", private_values)
        require(plan.get("status") == "ready" and plan.get("project") == project
                and plan.get("directory") == str(directory) and plan.get("image") == fixture.image
                and plan.get("backupDigest") == adoption_hash and APPROVAL.fullmatch(plan.get("approval", "")),
                "review the original direct archive and its exact offline restore target")
        restored = restore_command(login, binary, directory, backup, "apply", private_values,
                                   approval=plan["approval"])
        require(restored.get("status") == "restored" and restored.get("project") == project
                and direct_files(directory) == original_files,
                "restore the exact original direct Compose files to the same installation")
        require_no_service_start(login, project, started, time_ns())
        require(read_volumes(login, project, original) == volume_metadata, "restore into all original named Docker volumes")
        with account_stage("renew the two original fictional mailbox clients on the offline restored direct volumes"):
            with offline_reader(durable_volumes, mounts, project, fixture.image) as reader:
                renewed = [MailboxClient(reader.refresh(client.session), client.reference) for client in clients]
                assert_mailbox_access(reader, renewed)
        require(not run(no_containers, "verify all direct containers stay down after offline restore").strip(),
                "leave the direct Compose project offline after restore and mailbox checks")
        check_retained_approvals()
    finally:
        route.unlink(missing_ok=True)


if __name__ == "__main__":
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    if sys.argv[1:] == [PASSKEY_ASSOCIATED]:
        sys.exit(probe_worker(lambda: public_chat_passkey_document(enabled=True)))
    if sys.argv[1:] == [PASSKEY_WITHDRAWN]:
        sys.exit(probe_worker(lambda: public_chat_passkey_document(enabled=False)))
    sys.exit(probe_worker(public_mailbox_tools))
