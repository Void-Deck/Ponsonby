"""Rehearse packaged Linux installation and upgrade over SSH with private peers."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
from direct_adoption import direct_installation, exercise_direct_adoption
from enrollment import enroll_chrome, enroll_http, wait_for_setup
from host_loss import capture_backup, replacement_host, save_matching_images
from public_probe import (
    ProbeFailure, https_response, json_body, probe_context, probe_worker, response_body, run_https_probe,
)
from restore import exercise_restore, seed_restore_fixture
from ssh_session import (
    OUTPUT_LIMIT, SETUP_URL, SSH_ALIAS, RehearsalError, forward, idle_installation,
    operator, recorded_command, require, run, terminal,
)
from upgrade import (
    compose_command, exercise_automatic_encrypted_upgrade, exercise_guided_encrypted_upgrade, exercise_offline_failure,
    exercise_upgrade, project_snapshot,
)

SERVICES = {"ponsonby", "mail-link", "mcp", "sign-in"}
MCP = "mcp.example.org"
ISSUER = "login.example.org"
IMAGE_ID = re.compile(r"sha256:[a-f0-9]{64}")
PROJECT = re.compile(r"[a-z0-9][a-z0-9_-]*")
CODE = r"[A-Za-z0-9_-]{32}"
CLIENT_TIMEOUT = 900
CLEANUP_TIMEOUT = 150


def disposable_runner():
    require(os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("RUNNER_OS") == "Linux"
            and os.environ.get("RUNNER_ARCH") == "X64"
            and os.getuid() != 0,
            "use a disposable GitHub-hosted Linux x64 runner")
    require('VERSION_ID="24.04"' in Path("/etc/os-release").read_text(),
            "use the Ubuntu 24.04 rehearsal runner")


def project_objects(project, *, timeout=30):
    require(PROJECT.fullmatch(project), "select a valid fixture project name")
    scope = f"label=com.docker.compose.project={project}"
    found = {}
    for kind, args in (
        ("container", ["ls", "--all", "--quiet", "--no-trunc"]),
        ("volume", ["ls", "--quiet"]),
        ("network", ["ls", "--quiet", "--no-trunc"]),
    ):
        output = run(["docker", kind, *args, "--filter", scope],
                     "list project-owned Docker objects", timeout=timeout)
        found[kind] = output.decode().splitlines()
    return found


def require_uninstalled(project, directory):
    require(not directory.exists() and not any(project_objects(project).values()),
            "keep project and directory untouched before enrollment")


def rehearsal_projects(root):
    return (("ponsonby", root / "home" / "ponsonby"),
            (f"ponsonby-{root.name.rsplit('-', 1)[-1].lower()}", root / "home" / "remote-install"))


def remove_project(project):
    for kind, names in project_objects(project, timeout=12).items():
        if names:
            flags = ["--force"] if kind == "container" else []
            try:
                run(["docker", kind, "rm", *flags, *names],
                    "remove fixture project Docker objects", timeout=12)
            except RehearsalError:
                # Attempt remaining removals and verify what actually remains.
                continue
    require(not any(project_objects(project, timeout=12).values()), "confirm project cleanup")


@contextmanager
def admitted_projects(root):
    projects = (*rehearsal_projects(root), direct_installation(root))
    for project, directory in projects:
        require_uninstalled(project, directory)
    try:
        yield
    finally:
        cleaned = True
        for project, directory in projects:
            try:
                # The client supervisor has reaped its namespace. Refuse to remove
                # project objects while the corresponding installation is still locked.
                with idle_installation(directory):
                    remove_project(project)
            except RehearsalError:
                cleaned = False
        require(cleaned, "clear the rehearsal projects before releasing fixture networks")


def check_installation(login, directory, project, image, with_events):
    objects = project_objects(project)
    ids = objects["container"]
    expected = SERVICES | ({"event-delivery"} if with_events else set())
    require(len(ids) == len(expected), "check installed service count")
    fields = ('{{index .Config.Labels "com.docker.compose.service"}} '
              '{{.Image}} {{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}')
    rows = run(["docker", "inspect", "--format", fields, *ids],
               "read scoped running image and health").decode().splitlines()
    services = set()
    for row in rows:
        parts = row.split()
        require(len(parts) == 4, "read each service health check")
        service, actual_image, state, health = parts
        require(actual_image == image and state == "running" and health == "healthy",
                "check pinned candidate and live health for each service")
        services.add(service)
    require(services == expected, "check installed service names")
    compose = directory / "compose.yaml"
    require(compose.is_file(), "find Compose file in the reviewed install directory")
    doctor = run(login.command("docker", "compose", "--project-directory", directory, "-f", compose,
                              "--project-name", project, "run", "--rm", "--no-deps",
                              "owner", "doctor-local"), "run owner doctor-local over SSH", timeout=45)
    run_https_probe(login.command("python3", "-I", "-B", Path(__file__), "--verify-public"),
                    "verify live Traefik HTTPS challenge and OAuth discovery", timeout=30)
    return json.loads(doctor)


def operator_report(login, binary, command, arguments, private_values, *, healthy):
    stage = f"check the operator {command} receipt over SSH without a terminal"
    try:
        result = subprocess.run(
            login.command(binary, command, *arguments), stdin=subprocess.DEVNULL,
            capture_output=True, timeout=45,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise RehearsalError(stage) from None
    require((result.returncode == 0) == healthy and not result.stderr and len(result.stdout) <= OUTPUT_LIMIT, stage)
    require(not any(value.encode() in result.stdout for value in private_values),
            "omit private fixture values from the agent report")
    try:
        report = json.loads(result.stdout)
    except ValueError:
        raise RehearsalError(stage) from None
    require(isinstance(report, dict), stage)
    return report


def check_operator_reports(login, binary, installation, current_image, installer_image,
                           *, with_events, menu=False, private_values=()):
    project, directory = installation
    services = sorted(SERVICES | ({"event-delivery"} if with_events else set()))
    before = project_snapshot(login, directory, project)
    private_values = (str(directory), ISSUER, MCP, *(value.decode("ascii") for value in private_values))
    arguments = () if directory == login.home / "ponsonby" else ("--directory", directory)

    for command, route in (("status", "unchecked"), ("doctor", "verified")):
        stage = f"check the operator {command} receipt over SSH without a terminal"
        report = operator_report(login, binary, command, arguments, private_values, healthy=True)
        require(report == {
            "status": "healthy", "services": services, "currentImage": current_image,
            "installerImage": installer_image, "matchesInstaller": current_image == installer_image, "route": route,
        }, stage)
        require(project_snapshot(login, directory, project) == before,
                "keep the checked installation, running containers, volumes and operator home unchanged")

    if menu:
        options = ("Upgrade existing installation", "Start a new installation", "System status",
                   "Run diagnostics", "Cancel")
        with terminal(login, binary, "manage", "--directory", directory,
                      forbidden_output=private_values) as session:
            screen = session.screen(*options, stage="show the operator menu over SSH")
            for option in ("System status", "Run diagnostics"):
                row = re.search(rf"(?m)^\s*(\d+)[.)]\s+{re.escape(option)}(?=\s|$)", screen)
                require(row is not None, "offer the read-only action as a keyboard choice")
                session.answer(row[1])
                screen = session.screen(*options, stage="return to the menu after the read-only action")
                report = "\n".join(line for line in screen.splitlines() if not any(label in line for label in options))
                role_patterns = (r"\b" + r"[- ]".join(role.split("-")) + r"\b" for role in services)
                require(all(re.search(pattern, report, re.I) for pattern in role_patterns),
                        "report the same independently expected services through the operator menu")
                count = r"\b(?:4|four)\b" if len(services) == 4 else r"\b(?:5|five)\b"
                require(re.search(count, report, re.I), "report the verified service count through the operator menu")
                image_agreement = r"\b(?:match(?:es|ing)?|same|identical)\b"
                image_disagreement = (
                    r"\b(?:mismatch\w*|unmatched|different|differs?|false)\b"
                    r"|\b(?:no|not|never|doesn['’]t|isn['’]t)\b[^.!?\n]{0,30}" + image_agreement
                )
                require(re.search(r"\bimages?\b", report, re.I) and re.search(image_agreement, report, re.I)
                        and not re.search(image_disagreement, report, re.I),
                        "explain the matching installed and bundled images")
                if option == "Run diagnostics":
                    routes = [line for line in report.splitlines() if re.search(r"(?i)route|public|https", line)]
                    route_success = r"\b(?:verified|verification passed|pass(?:ed)?|working|reachable)\b"
                    route_failure = (
                        r"\b(?:unverified|unreachable|unavailable|failed|cannot)\b"
                        r"|\b(?:no|not|never)\b[^.!?\n]{0,30}" + route_success
                    )
                    require(any(re.search(route_success, line, re.I) for line in routes)
                            and not any(re.search(route_failure, line, re.I) for line in routes),
                            "report anonymous route verification in the diagnostics menu action")
            session.answer("")
            session.finish(successful=False)
        require(project_snapshot(login, directory, project) == before,
                "preserve the installed services and files after the menu checks")


def settle_public_route(login, stage):
    run_https_probe(login.command("python3", "-I", "-B", Path(__file__), "--settle-public"), stage, timeout=45)


def verify_public():
    disposable_runner()
    require(os.environ.get("SSH_CONNECTION"), "run the public check inside the isolated SSH session")
    context = probe_context()

    initialize = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-03-26", "capabilities": {},
        "clientInfo": {"name": "ssh-install-rehearsal", "version": "1"},
    }})
    headers = {"Accept": "application/json, text/event-stream"}
    metadata_path = "/.well-known/oauth-protected-resource/mcp"

    check = "mcp-challenge"
    with https_response(check, MCP, context, "POST", "/mcp", body=initialize,
                        headers={**headers, "Content-Type": "application/json"}) as response:
        response_body(response, check, 401)
        challenge = response.getheader("WWW-Authenticate", "")
        if not (challenge.startswith("Bearer ") and f"https://{MCP}{metadata_path}" in challenge):
            raise ProbeFailure(check, "invalid-challenge", 401)

    check = "resource-metadata"
    with https_response(check, MCP, context, "GET", metadata_path, headers=headers) as response:
        metadata = json_body(response_body(response, check, 200), check, 200)
        if (metadata.get("resource") != f"https://{MCP}/mcp"
                or metadata.get("authorization_servers") != [f"https://{ISSUER}"]):
            raise ProbeFailure(check, "invalid-metadata", 200)

    check = "issuer-metadata"
    with https_response(check, ISSUER, context, "GET", "/.well-known/oauth-authorization-server",
                        headers=headers) as response:
        issuer = json_body(response_body(response, check, 200), check, 200)
        pkce = issuer.get("code_challenge_methods_supported")
        if (issuer.get("issuer") != f"https://{ISSUER}"
                or issuer.get("authorization_endpoint") != f"https://{ISSUER}/authorize"
                or issuer.get("token_endpoint") != f"https://{ISSUER}/token"
                or not isinstance(pkce, list) or "S256" not in pkce):
            raise ProbeFailure(check, "invalid-metadata", 200)


def assert_private_listener(login, fixture):
    listeners = run(login.command("ss", "-H", "-ltn", "sport = :8766"),
                    "read setup listener addresses over SSH").decode().splitlines()
    require(len(listeners) == 1 and listeners[0].split()[3] == "127.0.0.1:8766",
            "restrict setup listener to the SSH server's IPv4 loopback")
    interfaces = json.loads(run(login.command("ip", "-j", "-4", "addr", "show", "scope", "global"),
                                "read SSH server interface addresses"))
    addresses = [info["local"] for interface in interfaces for info in interface["addr_info"]]
    require(len(addresses) == 1 and addresses[0] != fixture.edge, "identify isolated SSH server interface")
    probe = (
        "import errno, socket, sys\n"
        "with socket.socket() as stream:\n"
        "    stream.settimeout(2)\n"
        "    sys.exit(0 if stream.connect_ex((sys.argv[1], 8766)) == errno.ECONNREFUSED else 1)\n"
    )
    run(login.command("python3", "-I", "-c", probe, addresses[0]),
        "refuse wizard access on the SSH server's non-loopback interface")


def assert_closed_listener(login):
    probe = (
        "import socket, sys\n"
        "with socket.socket() as stream:\n"
        "    stream.settimeout(2)\n"
        "    sys.exit(1 if stream.connect_ex(('127.0.0.1', 8766)) == 0 else 0)\n"
    )
    run(login.command("python3", "-I", "-c", probe), "close wizard after successful enrollment")


def exercise_guided(login, fixture, binary, root, *, allow_recovery_inbox=False):
    (project, directory), _ = rehearsal_projects(root)

    def before_install():
        require_uninstalled(project, directory)

    before_install()
    with terminal(login, binary) as session:
        session.expect(r"(?s)Ponsonby name.*?>\s*$", "prompt for the Ponsonby name")
        session.answer(MCP)
        session.expect(r"(?s)Sign-in name.*?>\s*$", "prompt for the sign-in name")
        session.answer(ISSUER)
        session.expect(r"(?s)Mail safety.*?2[.)]\s*I verified that sending mail requires sign-in.*?Choose a number[^\n]*:\s*$",
                       "show local mail-safety choice")
        session.answer("2")
        session.expect(r"(?s)Notification network.*?1[.)]\s*Leave notifications off.*?Choose a number[^\n]*:\s*$",
                       "show optional notification choice")
        session.answer("1")
        session.expect(r"(?s)SSH destination.*?>\s*$", "prompt for the SSH destination")
        session.answer(SSH_ALIAS)
        review = session.expect(r"(?s)(Review setup.*?Continue to browser setup.*?Choose a number[^\n]*:\s*$)",
                                "review settings before browser setup").group()
        require(all(value in review for value in (MCP, ISSUER, fixture.proxy_network, fixture.mail_network)),
                "review exact local names and networks")
        before_install()
        session.answer("1")
        prompted, code = session.handoff(CODE)
        assert_private_listener(login, fixture)
        with forward(login, prompted) as connection:
            wait_for_setup(connection)
            enroll_chrome(root / "chrome-profile", code, before_install,
                          allow_recovery_inbox=allow_recovery_inbox)
            connect = (rf"Connect\s+to\s+https://{re.escape(MCP)}/mcp\s+with\s+OAuth"
                       r"\s+and\s+approve\s+access\s+in\s+your\s+browser\.")
            proof = session.expect(r"(?s)(.*?)Both public addresses passed the sign-in checks.*?" + connect,
                                   "offer assistant connection after public verification", 180)
            require("All four services are healthy" in proof[1], "report installation before public verification")
            require(not re.search(connect, proof[1], re.I), "do not offer assistant connection before verification")
            session.finish()
        assert_closed_listener(login)
        return check_installation(login, directory, project, fixture.image, with_events=False)


def read_waiting(process):
    stage = "receive machine waiting receipt"
    output = bytearray()
    deadline = monotonic() + 25
    while monotonic() < deadline and len(output) < OUTPUT_LIMIT:
        if not select.select([process.stdout], [], [], max(0, deadline - monotonic()))[0]:
            break
        part = os.read(process.stdout.fileno(), 8192)
        if not part:
            break
        output.extend(part)
        if b"\n" in output:
            line, rest = bytes(output).split(b"\n", 1)
            return json.loads(line), rest
    raise RehearsalError(stage)


def machine_apply(login, binary, settings, approved, code_path):
    return recorded_command(
        login, code_path.with_name("apply.pid"), binary, "apply",
        "--config", settings, "--approve", approved, "--code-file", code_path,
    )


def exercise_remote(login, fixture, binary, root):
    _, (project, directory) = rehearsal_projects(root)
    private = root / "private-code"
    private.mkdir(mode=0o700)
    code_path = private / "code"

    def before_install():
        require_uninstalled(project, directory)

    before_install()
    inspected = json.loads(run(login.command(binary, "inspect"), "inspect Docker host over SSH"))
    suggested = inspected["config"]
    require(suggested["location"] == "local" and suggested["proxyNetwork"] == fixture.proxy_network
            and suggested["mailNetwork"] == fixture.mail_network and not suggested.get("relayChecked"),
            "inspect detects only justified local defaults")
    require({fixture.proxy_network, fixture.mail_network, fixture.event_network}
            <= set(inspected["networks"]), "inspect lists the three real fixture bridges")
    config = {
        "location": "remote", "directory": str(directory), "project": project,
        "mcp": MCP, "issuer": ISSUER,
        "imaps": "imap.example.org", "https": "webmail.example.org",
        "proxyNetwork": fixture.proxy_network, "mailNetwork": fixture.mail_network,
        "eventNetwork": fixture.event_network, "relayChecked": True, "eventsChecked": True,
        "ssh": SSH_ALIAS,
    }
    settings = root / "remote-settings"
    settings.write_text(json.dumps(config))
    plan_command = login.command(binary, "plan", "--config", settings)
    plan = json.loads(run(plan_command, "review explicit remote plan over SSH"))
    approved = plan.get("approval", "")
    require(plan.get("status") == "ready" and re.fullmatch(r"[a-f0-9]{64}", approved)
            and all(plan["config"].get(key) == value for key, value in config.items()),
            "bind approval to reviewed remote settings")
    before_install()
    require(not code_path.exists(), "keep code absent during review")
    with machine_apply(login, binary, settings, approved, code_path) as process:
        waiting, pending = read_waiting(process)
        require(waiting["status"] == "waiting" and waiting["url"] == SETUP_URL,
                "await remote operator on the private setup URL")
        attributes = code_path.lstat()
        require(stat.S_ISREG(attributes.st_mode) and stat.S_IMODE(attributes.st_mode) == 0o600
                and attributes.st_uid == os.getuid(), "require an operator-only code file")
        code = run(login.command("cat", code_path), "read code in separate operator session").decode().strip()
        require(re.fullmatch(CODE, code) and code not in json.dumps(waiting),
                "keep one-time code out of the waiting receipt")
        assert_private_listener(login, fixture)
        with forward(login, waiting["forward"]) as connection:
            wait_for_setup(connection)
            enroll_http(code, before_install)
        remaining, _ = process.communicate(timeout=45)
        output = pending + remaining
        require(process.returncode == 0 and len(output) <= OUTPUT_LIMIT and code.encode() not in output,
                "finish apply successfully without disclosing the code")
        outcomes = [json.loads(line)["status"] for line in output.splitlines()]
        require(outcomes == ["installed", "verified"], "report installation then public verification")
    require(not code_path.exists(), "remove the operator code on exit")
    assert_closed_listener(login)
    return check_installation(login, directory, project, fixture.image, with_events=True)


def upgrade_installed(login, fixture, binary, installation, original_doctor, *, with_events, failure_binary=None):
    project, directory = installation
    services = SERVICES | ({"event-delivery"} if with_events else set())
    if failure_binary is not None:
        exercise_offline_failure(login, fixture, failure_binary, directory, project, services)
        recovered_doctor = check_installation(login, directory, project, fixture.image, with_events=with_events)
        require(recovered_doctor == original_doctor, "retain the owner findings and grants after offline refusal")
    if with_events:
        seed_restore_fixture(login, directory, project)
    recovery = exercise_upgrade(login, fixture, binary, directory, project, services, check_refusals=not with_events,
                                settle_route=settle_public_route)
    doctor = check_installation(login, directory, project, fixture.upgrade_image, with_events=with_events)
    require(doctor == original_doctor, "retain the owner doctor findings and installed grant settings")
    return recovery


def edge_networks(login, container):
    require(re.fullmatch(r"[a-f0-9]{64}", container), "select the exact fixture Traefik container")
    output = run(login.command("docker", "inspect", "--format", "{{json .NetworkSettings.Networks}}", container),
                 "inspect only the fixture edge's attached networks")
    return set(json.loads(output))


def stop_guided_fixture(login, directory, project, binary):
    containers = project_objects(project)["container"]
    require(containers, "select the original guided services for shutdown")
    run(compose_command(login, directory, project, "stop"), "stop the guided wizard services cleanly", timeout=90)
    states = run(login.command("docker", "inspect", "--format", "{{.State.Status}} {{.State.ExitCode}}", *containers),
                 "verify clean exits for the exact guided containers").decode().splitlines()
    require(states == ["exited 0"] * len(containers), "confirm each guided service exited successfully")
    before = project_snapshot(login, directory, project)
    for command in ("status", "doctor"):
        report = operator_report(login, binary, command, ("--directory", directory),
                                 (str(directory), MCP, ISSUER), healthy=False)
        require(report.get("status") == "error" and isinstance(report.get("message"), str)
                and report["message"].strip() and "route" not in report,
                "refuse a previously healthy installation after its services stop")
    require(project_snapshot(login, directory, project) == before,
            "leave stopped services and private files untouched after both refused checks")
    run(compose_command(login, directory, project, "down"),
        "remove the guided services and their public routes before the next fixture", timeout=90)
    require(not project_objects(project)["container"], "confirm the guided containers are gone")


def isolated():
    disposable_runner()
    require({name for _, name in socket.if_nameindex()} == {"lo"},
            "isolate the SSH client and browser from external interfaces")
    from fixtures import require_mail_handshakes

    inputs = json.load(sys.stdin)
    root = Path(inputs.pop("root"))
    binary = Path(inputs.pop("binary"))
    upgrade_binary = Path(inputs.pop("upgrade_binary"))
    failure_binary = Path(inputs.pop("failure_binary"))
    recovery_root = inputs.pop("recovery_root")
    fixture = SimpleNamespace(**inputs)
    images = {fixture.image, fixture.upgrade_image, fixture.failure_image}
    require(root.parent == Path("/tmp") and root.is_dir()
            and binary.parent == upgrade_binary.parent == failure_binary.parent == root
            and stat.S_IMODE(root.stat().st_mode) == 0o700
            and len(images) == 3 and all(IMAGE_ID.fullmatch(image) for image in images),
            "use a private fixture directory and distinct immutable images")
    guided, remote = rehearsal_projects(root)
    with operator(root, root / "ssh-holder-net", fixture.edge, Path(fixture.ca)) as login:
        require(edge_networks(login, fixture.edge_container) == {fixture.proxy_network},
                "offer the wizard a Traefik proxy attached to exactly its original network")
        doctor = exercise_guided(login, fixture, binary, root, allow_recovery_inbox=recovery_root is not None)
        require_mail_handshakes(Path(fixture.observations), expected=3)
        check_operator_reports(login, binary, guided, fixture.image, fixture.image,
                               with_events=False, menu=True)
        require_mail_handshakes(Path(fixture.observations), expected=3)
        upgrade_installed(login, fixture, upgrade_binary, guided, doctor, with_events=False,
                          failure_binary=failure_binary)
        guided_project, guided_directory = guided
        if recovery_root is not None:
            from recovery_accounts import seed_recovery_accounts
            seed_recovery_accounts(login, guided_directory, guided_project, fixture.upgrade_image,
                                   Path(recovery_root) / "mailbox-clients.json")
        guided_backup = exercise_guided_encrypted_upgrade(login, fixture, binary, guided_directory, guided_project)
        if recovery_root is not None:
            capture_backup(Path(recovery_root), "clean", guided_backup, upgrade_binary,
                           fixture.upgrade_image, guided_directory, guided_project)
        assert_closed_listener(login)
        require(check_installation(login, guided_directory, guided_project, fixture.image, with_events=False) == doctor,
                "retain the installed grant settings after the guided encrypted upgrade")
        exercise_automatic_encrypted_upgrade(login, fixture, upgrade_binary, guided_directory, guided_project)
        require(check_installation(login, guided_directory, guided_project, fixture.upgrade_image, with_events=False)
                == doctor, "retain healthy services, HTTPS discovery and grants after the automatic encrypted upgrade")
        # The wizard and direct projects share the fixture's public HTTPS names.
        stop_guided_fixture(login, guided_directory, guided_project, upgrade_binary)
        remove_project(guided_project)
        print("Guided local installation and upgrades passed over SSH with headless Chrome.", flush=True)
        doctor = exercise_remote(login, fixture, binary, root)
        check_operator_reports(login, upgrade_binary, remote, fixture.image, fixture.upgrade_image,
                               with_events=True)
        remote_backup = upgrade_installed(login, fixture, upgrade_binary, remote, doctor, with_events=True,
                                          failure_binary=failure_binary)
        print("Remote installation, encrypted backup and upgrade passed over SSH with event delivery enabled.",
              flush=True)
        exercise_restore(login, fixture, upgrade_binary, remote[1], remote[0])
        if recovery_root is not None:
            capture_backup(Path(recovery_root), "drafts", remote_backup, binary, fixture.image, remote[1], remote[0])
        assert_closed_listener(login)
        print("Offline restore kept both fictional mailbox draft ledgers and left all services down.", flush=True)
        require(not any(project_objects(project)["container"] for project, _ in (guided, remote)),
                "leave both wizard projects offline before activating the direct proxy route")
        require(edge_networks(login, fixture.edge_container) == {fixture.proxy_network},
                "keep a single attached proxy network through the end of wizard verification")
        run(login.command("docker", "network", "connect", fixture.direct_network, fixture.edge_container),
            "attach only the fixture edge to the direct project's private MCP bridge")
        require(edge_networks(login, fixture.edge_container) == {fixture.proxy_network, fixture.direct_network},
                "route the direct project's private MCP address through the fixture edge")
        def verify_direct_route(phase):
            settle_public_route(login, f"{phase}: verify direct HTTPS challenge and OAuth discovery")

        def verify_direct_operator(installation, private_values):
            check_operator_reports(login, binary, installation, fixture.image, fixture.image,
                                   with_events=True, private_values=private_values)

        exercise_direct_adoption(login, fixture, binary, upgrade_binary, failure_binary, root, verify_direct_route,
                                check_operator=verify_direct_operator)
        print("Direct adoption, ordinary upgrade and offline restore preserved both fictional mailbox grants.",
              flush=True)


def supervise_client():
    disposable_runner()
    require(os.getpid() == 1, "run the client supervisor as init of its private PID namespace")
    payload = sys.stdin.buffer.readline(OUTPUT_LIMIT + 1)
    require(payload.endswith(b"\n") and len(payload) <= OUTPUT_LIMIT, "read private client configuration")
    command = [sys.executable, "-I", "-B", str(Path(__file__)), "--isolated"]
    with subprocess.Popen(command, stdin=subprocess.PIPE) as client:
        try:
            client.stdin.write(payload)
            client.stdin.close()
            handle = os.pidfd_open(client.pid)
            try:
                ready, _, _ = select.select([sys.stdin, handle], [], [], CLIENT_TIMEOUT)
            finally:
                os.close(handle)
            if handle in ready:
                return client.wait()
            require(not ready, "isolated client cancelled by its parent")
            raise RehearsalError("isolated client reached its rehearsal deadline")
        finally:
            if client.poll() is None:
                client.terminate()
                try:
                    client.wait(timeout=CLEANUP_TIMEOUT)
                except subprocess.TimeoutExpired:
                    client.kill()
                    client.wait(timeout=10)
                    raise RehearsalError("isolated client exceeded its cleanup deadline") from None


def run_isolated_client(command, inputs):
    # Keep the pipe open during the test. Parent cancellation or death closes it.
    supervisor = subprocess.Popen(command, stdin=subprocess.PIPE, start_new_session=True)
    try:
        supervisor.stdin.write(json.dumps(inputs).encode() + b"\n")
        supervisor.stdin.flush()
        return supervisor.wait(timeout=CLIENT_TIMEOUT + CLEANUP_TIMEOUT + 25)
    except subprocess.TimeoutExpired:
        raise RehearsalError("wait for isolated client supervisor") from None
    finally:
        supervisor.stdin.close()
        if supervisor.poll() is None:
            try:
                supervisor.wait(timeout=CLEANUP_TIMEOUT + 20)
            except subprocess.TimeoutExpired:
                supervisor.terminate()
                try:
                    supervisor.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    supervisor.kill()
                    supervisor.wait(timeout=10)
                    raise RehearsalError("isolated client supervisor did not stop") from None


def rehearse_source_host(args, recovery_root):
    from fixtures import environment

    require(IMAGE_ID.fullmatch(args.image), "require an immutable local candidate image ID")
    with TemporaryDirectory(prefix="ponsonby-ssh-", dir="/tmp") as folder:
        root = Path(folder)
        with environment(root, args.image, args.traefik, args.peer_image) as fixture:
            input_values = {name: getattr(fixture, name) for name in (
                "image", "upgrade_image", "failure_image", "edge", "proxy_network", "mail_network", "event_network",
                "direct_network", "edge_container",
            )}
            for field, filename, image, stage in (
                ("binary", "ponsonby-setup", fixture.image, "package the installer from the candidate image"),
                ("upgrade_binary", "ponsonby-setup-upgrade", fixture.upgrade_image, "package the verified target image"),
                ("failure_binary", "ponsonby-setup-failure", fixture.failure_image, "package the offline refusal image"),
            ):
                binary = root / filename
                run([sys.executable, "-I", "-B", "Scripts/build-setup", "--image", image,
                     "--output", str(binary)], stage, timeout=300)
                input_values[field] = str(binary)
            input_values.update(root=str(root), ca=str(fixture.ca), observations=str(fixture.observations),
                                edge_configuration=str(fixture.edge_configuration))
            input_values["recovery_root"] = str(recovery_root) if recovery_root is not None else None
            clean_env = [
                f"PATH={os.environ['PATH']}", f"HOME={root}", "TERM=xterm",
                *[f"{key}={os.environ[key]}" for key in
                  ("GITHUB_ACTIONS", "RUNNER_ENVIRONMENT", "RUNNER_OS", "RUNNER_ARCH")],
            ]
            # Preserve only the fixture network handle while replacing /proc with a private PID view.
            isolate = (
                'holder="$1"; network="$2"; shift 2; '
                ': > "$network"; mount --bind "/proc/$holder/ns/net" "$network"; '
                'exec unshare --net --pid --mount-proc --kill-child=SIGKILL "$@"'
            )
            command = [
                "sudo", "-n", "unshare", "--mount", "--propagation", "private",
                "/bin/sh", "-eu", "-c", isolate, "rehearsal-namespaces",
                str(fixture.pid), str(root / "ssh-holder-net"),
                "/bin/sh", "-eu", "-c", 'ip link set lo up && exec "$@"', "rehearsal-client",
                "setpriv", "--reuid", str(os.getuid()), "--regid", str(os.getgid()), "--init-groups",
                "env", "-i", *clean_env, sys.executable, "-I", "-B", str(Path(__file__)), "--supervise-client",
            ]
            with admitted_projects(root):
                require(run_isolated_client(command, input_values) == 0, "complete the isolated SSH installation, upgrade and adoption rehearsals")
            if recovery_root is not None:
                save_matching_images(recovery_root, fixture.image, fixture.upgrade_image)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--traefik", required=True)
    parser.add_argument("--peer-image", required=True)
    parser.add_argument("--recover-after-host-loss", action="store_true")
    args = parser.parse_args()
    disposable_runner()
    if not args.recover_after_host_loss:
        rehearse_source_host(args, None)
        return
    with TemporaryDirectory(prefix="ponsonby-replacement-", dir="/tmp") as folder:
        recovery_root = Path(folder)
        rehearse_source_host(args, recovery_root)
        replacement_host(recovery_root)


def interrupted(_signal, _frame):
    # A repeated cancellation must not interrupt the first one's cleanup.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    raise RehearsalError("rehearsal interrupted")


if __name__ == "__main__":
    if sys.argv[1:] in (["--verify-public"], ["--settle-public"]):
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        sys.exit(probe_worker(verify_public, settle=sys.argv[1:] == ["--settle-public"]))

    signal.signal(signal.SIGINT, interrupted)
    signal.signal(signal.SIGTERM, interrupted)
    try:
        if sys.argv[1:] == ["--supervise-client"]:
            sys.exit(supervise_client())
        elif sys.argv[1:] == ["--isolated"]:
            isolated()
        else:
            main()
    except (RehearsalError, RuntimeError) as error:
        print(f"SSH installation rehearsal failed at {error}.", file=sys.stderr)
        sys.exit(1)
    except Exception as error:
        print(f"SSH installation rehearsal stopped ({type(error).__name__}).", file=sys.stderr)
        sys.exit(1)
