"""Rehearse packaged Linux installation and upgrade over SSH with private peers."""

import argparse
from contextlib import contextmanager
from dataclasses import replace
from hashlib import file_digest
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory, mkdtemp
from time import monotonic, time_ns
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
from approved_sending import existing_approval_volumes, verify_connections
from direct_adoption import direct_installation, direct_session_root, exercise_direct_adoption
from enrollment import OAUTH_CALLBACK, enroll_http, registration, wait_for_setup
from host_loss import capture_backup, replacement_host, save_matching_images
from public_probe import (
    ProbeFailure, https_response, json_body, probe_context, probe_worker, response_body, run_https_probe,
)
from restore import exercise_restore, role_mounts, seed_restore_fixture
from ssh_session import (
    OUTPUT_LIMIT, SETUP_URL, SSH_ALIAS, RehearsalError, forward, guarded_apply, idle_installation,
    operator, private_hosts_file, require, run, stderr_summary, terminal,
)
from upgrade import (
    check_encrypted_backup, compose_command, compose_config, durable_roles, enrollment_hashes,
    exercise_automatic_encrypted_upgrade, exercise_guided_encrypted_upgrade, exercise_offline_failure, exercise_upgrade,
    new_encrypted_recovery, project_snapshot, started_later, upgrade_command,
)

SERVICES = {"ponsonby", "mail-link", "mcp", "sign-in"}
MCP = "mcp.example.org"
ISSUER = "login.example.org"
IMAGE_ID = re.compile(r"sha256:[a-f0-9]{64}")
PROJECT = re.compile(r"[a-z0-9][a-z0-9_-]*")
CODE = r"[A-Za-z0-9_-]{32}"
MCP_URL = f"https://{MCP}/mcp"
ISSUER_URL = f"https://{ISSUER}"
NO_BROWSER_SETUP = ("127.0.0.1:8766", "ssh -N", "SSH destination")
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
    require(not directory.exists() and not any(project_objects(project).values())
            and not existing_approval_volumes(project, docker_command),
            "keep project and directory untouched before enrollment")


def rehearsal_projects(root):
    return (("ponsonby", root / "home" / "ponsonby"),
            (f"ponsonby-{root.name.rsplit('-', 1)[-1].lower()}", root / "home" / "remote-install"))


def docker_command(*arguments):
    return ["docker", *arguments]


def remove_project(project):
    objects = project_objects(project, timeout=12)
    objects["volume"] = sorted(set(objects["volume"]) | existing_approval_volumes(project, docker_command))
    for kind, names in objects.items():
        if names:
            flags = ["--force"] if kind == "container" else []
            try:
                run(["docker", kind, "rm", *flags, *names],
                    "remove fixture project Docker objects", timeout=12)
            except RehearsalError:
                # Attempt remaining removals and verify what actually remains.
                continue
    require(not any(project_objects(project, timeout=12).values())
            and not existing_approval_volumes(project, docker_command), "confirm project cleanup")


def legacy_installation(root):
    _, (remote_project, _) = rehearsal_projects(root)
    return f"{remote_project}-browser", root / "home" / "browser-install"


def apply_controls(root):
    (_, guided_directory), (_, remote_directory) = rehearsal_projects(root)
    _, legacy_directory = legacy_installation(root)
    return {
        guided_directory: root / "guided-enrollment" / "apply-session",
        remote_directory: root / "remote-enrollment" / "apply-session",
        legacy_directory: root / "legacy-enrollment" / "apply-session",
    }


def guided_restart_controls(root):
    return {operation: root / "guided-enrollment" / f"restart-{operation}"
            for operation in ("unrelated", "approved", "stale")}


def guided_backup_controls(root):
    return {operation: root / "guided-enrollment" / f"backup-{operation}"
            for operation in ("menu", "occupied", "approved", "replay", "stale")}


def project_cleanup_controls(root):
    controls = {directory: (control,) for directory, control in apply_controls(root).items()}
    (_, guided_directory), _ = rehearsal_projects(root)
    controls[guided_directory] += tuple(guided_restart_controls(root).values())
    controls[guided_directory] += tuple(guided_backup_controls(root).values())
    return controls


def preserve_apply_fixture(control):
    if not control.exists():
        return False
    # The SSH guard settles processes even when the installer outcome is unknown.
    if not (control / "settled").is_file():
        return True
    never_launched = (control / "cancel").is_file() and not (control / "started").exists()
    verified_receipt = (control / "verified").is_file()
    return not (never_launched or verified_receipt)


def retain_unverified_fixture(root):
    retain = root / "retain-install-rehearsal"
    if any(preserve_apply_fixture(control)
           for controls in project_cleanup_controls(root).values() for control in controls):
        retain.touch(mode=0o600)
    return retain.exists()


@contextmanager
def retained_rehearsal_directory():
    root = Path(mkdtemp(prefix="ponsonby-ssh-", dir="/tmp"))
    try:
        yield root
    finally:
        if retain_unverified_fixture(root):
            print(f"Retained private SSH fixture for installer cleanup at {root}.", file=sys.stderr, flush=True)
        else:
            earlier_failure = sys.exc_info()[0] is not None
            try:
                shutil.rmtree(root)
            except OSError:
                if not earlier_failure:
                    raise
                print("SSH fixture file cleanup failed.", file=sys.stderr, flush=True)


@contextmanager
def admitted_projects(root):
    projects = (*rehearsal_projects(root), legacy_installation(root), direct_installation(root))
    for project, directory in projects:
        require_uninstalled(project, directory)
    try:
        yield
    finally:
        earlier_failure = sys.exc_info()[0] is not None
        controls = project_cleanup_controls(root)
        retain = root / "retain-install-rehearsal"
        cleaned = True
        for project, directory in projects:
            if any(preserve_apply_fixture(control) for control in controls.get(directory, ())):
                retain.touch(mode=0o600)
                cleaned = False
                continue
            idle = False
            try:
                with idle_installation(directory):
                    idle = True
                    remove_project(project)
            except (OSError, RehearsalError):
                if not idle:
                    retain.touch(mode=0o600)
                cleaned = False
        if not cleaned:
            if earlier_failure:
                print("SSH project cleanup could not be confirmed.", file=sys.stderr, flush=True)
            else:
                raise RehearsalError("clear the rehearsal projects before releasing fixture networks")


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


def operator_receipt_object(pairs):
    receipt = dict(pairs)
    if len(receipt) != len(pairs):
        raise ValueError
    return receipt


def reject_operator_constant(_constant):
    raise ValueError


def read_operator_receipt(stdout, private_values, failures):
    if not stdout:
        failures.append("missing stdout receipt")
    elif len(stdout) > OUTPUT_LIMIT:
        failures.append(f"stdout receipt exceeded {OUTPUT_LIMIT} bytes")
    else:
        if any(value.encode() in stdout for value in private_values):
            failures.append("stdout receipt contains a private fixture value")
        try:
            receipt = json.loads(stdout, object_pairs_hook=operator_receipt_object,
                                 parse_constant=reject_operator_constant)
        except (ValueError, RecursionError):
            failures.append("invalid JSON receipt")
        else:
            if isinstance(receipt, dict):
                return receipt
            failures.append("stdout receipt is not a JSON object")
    return None


def operator_field_failures(receipt, expected):
    if expected is None:
        message = receipt.get("message")
        incorrect = [field for field, correct in (
            ("status", receipt.get("status") == "error"),
            ("message", isinstance(message, str) and bool(message.strip())),
            ("route", "route" not in receipt),
        ) if not correct]
        unexpected_fields = False
    else:
        incorrect = [field for field, value in expected.items()
                     if type(receipt.get(field)) is not type(value) or receipt[field] != value]
        unexpected_fields = bool(receipt.keys() - expected.keys())

    failures = []
    if incorrect:
        failures.append(f"incorrect receipt fields: {', '.join(incorrect)}")
    if unexpected_fields:
        failures.append("unexpected receipt fields")
    return failures


def check_operator_receipt(login, binary, command, arguments, private_values, *, phase, expected=None):
    stage = f"check the {phase} operator {command} receipt over SSH without a terminal"
    timeout = 45
    try:
        result = subprocess.run(
            login.command(binary, command, *arguments), stdin=subprocess.DEVNULL,
            capture_output=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        raise RehearsalError(f"{stage} (SSH command timed out after {timeout}s)") from None
    except (OSError, ValueError):
        raise RehearsalError(f"{stage} (could not start SSH command)") from None

    status = result.returncode
    completion = f"SSH exit {status}"
    failures = []
    if status < 0:
        completion = f"SSH signal {-status}"
        failures.append("SSH command terminated by signal")
    elif status == 255:
        failures.append("SSH transport or remote command failure")
    elif (status == 0) != (expected is not None):
        failures.append("unexpected command exit")
    if result.stderr:
        failures.append(stderr_summary(result.stderr))

    receipt = read_operator_receipt(result.stdout, private_values, failures)
    if receipt is not None:
        failures.extend(operator_field_failures(receipt, expected))
        if failures and receipt.get("status") == "error":
            # Copy only fixed vocabulary, even when the receipt also contains private values.
            failures.extend(f"{field}={label}" for field, labels in (
                ("check", ("installation", "docker", "services", "route")),
                ("role", ("ponsonby", "mail-link", "mcp", "sign-in", "event-delivery")),
            ) for label in labels if receipt.get(field) == label)
    if failures:
        raise RehearsalError(f"{stage} ({completion}, {', '.join(failures)})")


def operator_report(login, binary, command, arguments, private_values, *, healthy, timeout=45):
    stage = f"check the operator {command} receipt over SSH without a terminal"
    try:
        result = subprocess.run(
            login.command(binary, command, *arguments), stdin=subprocess.DEVNULL,
            capture_output=True, timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise RehearsalError(stage) from None
    return parse_operator_report(result.returncode, result.stdout, result.stderr, private_values, stage, healthy=healthy)


def parse_operator_report(status, stdout, stderr, private_values, stage, *, healthy):
    require((status == 0) == healthy and not stderr and len(stdout) <= OUTPUT_LIMIT, stage)
    require(not any(value.encode() in stdout for value in private_values),
            "omit private fixture values from the agent report")
    try:
        report = json.loads(stdout)
    except ValueError:
        raise RehearsalError(stage) from None
    require(isinstance(report, dict), stage)
    return report


def guarded_operator_apply(login, binary, control, command, directory, approval, private_values, *options,
                           healthy, timeout=45):
    stage = f"check the guarded {command} receipt over SSH without a terminal"
    try:
        with guarded_apply(login, control, binary, command, "apply", "--directory", directory, *options,
                           "--approve", approval,
                           stderr=subprocess.PIPE, successful=healthy) as process:
            stdout, stderr = process.communicate(timeout=timeout)
            report = parse_operator_report(process.returncode, stdout, stderr, (*private_values, approval), stage,
                                           healthy=healthy)
    except (OSError, subprocess.TimeoutExpired):
        raise RehearsalError(stage) from None
    return report


RESTART_FAILURE_PHASES = {
    "The restart plan no longer matches. No services stopped. Review a new plan.": "approval",
    "Public HTTPS checks failed before downtime. Check the routes with doctor.": "route",
    ("Could not verify this installation. Check the folder and service health with status "
     "before planning a restart."): "installation",
    ("Some services may be stopped. Inspect the original containers before starting any services. "
     "Do not repeat the restart."): "stop-or-start",
    ("The original containers started, but verification failed. Check local status and public HTTPS "
     "with doctor."): "verification",
}


def guarded_restart_apply(login, binary, control, directory, approval, private_values, *, phase,
                          expected=None, timeout=45):
    stage = f"check the guarded restart {phase} receipt over SSH without a terminal"
    healthy = expected is not None
    primary_failure = None
    receipt_checked = False
    try:
        with guarded_apply(login, control, binary, "restart", "apply", "--directory", directory,
                           "--approve", approval, stderr=subprocess.PIPE, successful=healthy) as process:
            try:
                stdout, stderr = process.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                primary_failure = RehearsalError(f"{stage} (SSH command timed out after {timeout}s)")
                raise primary_failure from None
            except (OSError, ValueError):
                primary_failure = RehearsalError(f"{stage} (could not read SSH command output)")
                raise primary_failure from None
            status = process.returncode
            completion = f"SSH exit {status}" if status >= 0 else f"SSH signal {-status}"
            failures = []
            if status < 0:
                failures.append("SSH command terminated by signal")
            elif status == 255:
                failures.append("SSH transport or remote command failure")
            elif status >= 126 or (status == 0) != healthy:
                failures.append("unexpected command exit")
            if stderr:
                failures.append(stderr_summary(stderr))
            report = read_operator_receipt(stdout, (*private_values, approval), failures)
            if report is not None:
                failures.extend(operator_field_failures(report, expected))
                if not healthy and report.keys() - {"status", "message", "check"}:
                    failures.append("unexpected receipt fields")
                if failures and report.get("status") == "error":
                    check = report.get("check")
                    if check in ("installation", "docker", "services", "route"):
                        failures.append(f"check={check}")
                    else:
                        message = report.get("message")
                        failure_phase = "unknown"
                        if "check" not in report and isinstance(message, str):
                            failure_phase = RESTART_FAILURE_PHASES.get(message, "unknown")
                        failures.append(f"failurePhase={failure_phase}")
            if failures:
                primary_failure = RehearsalError(f"{stage} ({completion}, {', '.join(failures)})")
                raise primary_failure
            receipt_checked = True
    except (OSError, ValueError, subprocess.TimeoutExpired, RehearsalError) as error:
        # A settlement exception can replace the error raised inside the guard.
        if primary_failure is not None and error is not primary_failure:
            raise primary_failure from None
        if receipt_checked:
            detail = ("I/O error during guard settlement" if isinstance(error, OSError)
                      else "guard did not confirm settlement")
            raise RehearsalError(f"{stage} ({completion}, {detail})") from None
        if isinstance(error, subprocess.TimeoutExpired):
            raise RehearsalError(f"{stage} (SSH command timed out after {timeout}s)") from None
        if isinstance(error, (OSError, ValueError)):
            raise RehearsalError(f"{stage} (could not start SSH command)") from None
        raise


def check_operator_reports(login, binary, installation, current_image, installer_image,
                           *, phase, layout, with_events, menu=False, private_values=()):
    project, directory = installation
    services = sorted(SERVICES | ({"event-delivery"} if with_events else set()))
    before = project_snapshot(login, directory, project)
    private_values = (str(directory), ISSUER, MCP, *(value.decode("ascii") for value in private_values))
    arguments = () if directory == login.home / "ponsonby" else ("--directory", directory)

    for command, route in (("status", "unchecked"), ("doctor", "verified")):
        expected = {
            "status": "healthy", "services": services, "currentImage": current_image,
            "installerImage": installer_image, "matchesInstaller": current_image == installer_image, "route": route,
        }
        check_operator_receipt(login, binary, command, arguments, private_values, phase=phase, expected=expected)
        require(project_snapshot(login, directory, project) == before,
                "keep the checked installation, running containers, volumes and operator home unchanged")

    calendar_storage = layout == "direct"
    if layout == "wizard":
        roles = durable_roles(compose_config(login, directory, project))
        calendar_storage = {"task-state", "task-anchor"} <= roles
    settings = operator_report(login, binary, "settings", ("show", *arguments),
                               (*private_values, project, current_image), healthy=True)
    require(settings == {"status": "verified", "layout": layout,
                         "eventDelivery": with_events, "calendarStorage": calendar_storage}
            and isinstance(settings["eventDelivery"], bool) and isinstance(settings["calendarStorage"], bool),
            "report only the verified server settings over SSH without a terminal")
    require(project_snapshot(login, directory, project) == before,
            "keep the installation unchanged after reading server settings")

    if menu:
        # The SSH server shares the internal fixture bridge, where GitHub is unavailable.
        updates = operator_report(login, binary, "check-updates", arguments, private_values, healthy=False)
        require(set(updates) == {"status", "check", "message"} and updates["status"] == "error"
                and updates["check"] == "release" and isinstance(updates["message"], str)
                and updates["message"].strip(), "report when a healthy installation cannot check GitHub")
        require(project_snapshot(login, directory, project) == before,
                "preserve installed services and files after the unavailable release check")
        options = (
            "System status", "Run diagnostics", "Check for updates", "Backup verification and recovery",
            "Restart services", "Upgrade existing installation", "Start a new installation",
            "Create an encrypted backup", "Server settings", "Done", "Cancel",
        )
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
            settings_choice = re.search(r"(?m)^\s*(9)[.)]\s+Server settings(?=\s|$)", screen)
            require(settings_choice, "offer Server settings after the encrypted backup choice")
            session.answer(settings_choice[1])
            screen = session.screen(*options, stage="return to Manage after showing server settings")
            report = "\n".join(line for line in screen.splitlines() if not re.match(r"^\s*\d+[.)]\s+", line))
            event_state = "enabled" if with_events else "disabled"
            calendar_state = "present" if calendar_storage else "absent"
            require(re.search(rf"\b{layout}\b", report, re.I)
                    and re.search(rf"event delivery[^\n]*\b{event_state}\b", report, re.I)
                    and re.search(rf"calendar storage[^\n]*\b{calendar_state}\b", report, re.I)
                    and re.search(r"mailbox permissions", report, re.I)
                    and re.search(r"notification subscriptions", report, re.I),
                    "show the verified local settings and explain their mailbox scope")
            session.answer("")
            session.finish(successful=False)
        require(project_snapshot(login, directory, project) == before,
                "preserve the installed services and files after the menu checks")


def restart_networks(login, containers):
    records = run(login.command(
        "docker", "inspect", "--format", "{{.Id}} {{json .NetworkSettings.Networks}}", *containers,
    ), "read the reviewed containers' network identities").decode().splitlines()
    networks = {}
    for row in records:
        identity, value = row.split(" ", 1)
        networks[identity] = {name: details["NetworkID"] for name, details in (json.loads(value) or {}).items()}
    require(networks.keys() == containers.keys() and any(networks.values()),
            "record network IDs for the exact reviewed containers")
    return networks


def check_clean_restart_events(login, project, identities, start_ns, end_ns):
    since, until = (f"{value // 1_000_000_000}.{value % 1_000_000_000:09}" for value in (start_ns, end_ns))
    events = run(login.command(
        "docker", "events", "--since", since, "--until", until, "--filter", "type=container",
        "--filter", f"label=com.docker.compose.project={project}", "--filter", "event=die",
        "--filter", "event=start", "--filter", "event=create", "--filter", "event=destroy",
        "--format", "{{json .}}",
    ), "read the project-scoped restart events", timeout=15)
    transitions = []
    for line in events.splitlines():
        event = json.loads(line)
        actor = event["Actor"]
        require(actor["ID"] in identities and event["Action"] in {"die", "start"},
                "restart only the original project containers without recreation")
        if event["Action"] == "die":
            require(actor["Attributes"].get("exitCode") == "0", "observe every reviewed container exit cleanly")
        transitions.append((event["Action"], actor["ID"]))
    count = len(identities)
    require(len(transitions) == 2 * count
            and set(transitions[:count]) == {("die", identity) for identity in identities}
            and set(transitions[count:]) == {("start", identity) for identity in identities},
            "observe one clean shutdown of each original container before starting any of them")


def check_restarted_installation(login, directory, project, before, networks, start, end):
    after = project_snapshot(login, directory, project)
    require(after.containers.keys() == before.containers.keys()
            and after.files == before.files and after.volumes == before.volumes
            and after.home_paths == before.home_paths and restart_networks(login, after.containers) == networks,
            "preserve the exact reviewed containers, networks, volumes and files")
    for identity, current in after.containers.items():
        previous = before.containers[identity]
        require(current.service == previous.service and current.image == previous.image
                and current.mounts == previous.mounts and current.restart_policy == previous.restart_policy
                and current.state == "running" and current.health == "healthy" and started_later(previous, current),
                "observe fresh, healthy starts of the same services with unchanged pins and mounts")
    check_clean_restart_events(login, project, before.containers.keys(), start, end)
    run_https_probe(login.command("python3", "-I", "-B", Path(__file__), "--verify-public"),
                    "independently check the public HTTPS routes after restart", timeout=30)
    return after


def check_guided_restart(login, binary, installation, image):
    project, directory = installation
    directory_option = ("--directory", directory)
    before = project_snapshot(login, directory, project)
    networks = restart_networks(login, before.containers)
    private = (str(directory), MCP, ISSUER, *before.containers.keys())
    controls = guided_restart_controls(binary.parent)
    services = sorted(SERVICES)
    ready = operator_report(login, binary, "restart", ("plan", *directory_option), private, healthy=True)
    approval = ready.get("approval")
    require(isinstance(approval, str) and re.fullmatch(r"[a-f0-9]{64}", approval),
            "bind restart approval to the reviewed installation")
    require(ready == {"status": "ready", "services": services, "currentImage": image,
                      "approval": approval, "downtime": True} and ready["downtime"] is True,
            "return the exact ready receipt with reviewed roles, image and downtime")
    require(project_snapshot(login, directory, project) == before, "plan without changing the guided installation")

    action = "Restart services"
    with terminal(login, binary, "manage", *directory_option, forbidden_output=private) as session:
        menu = session.screen("Backup verification and recovery", action, "Cancel",
                              stage="show the restart action over SSH")
        choice = re.search(r"(?m)^\s*(5)[.)]\s+Restart services\s*$", menu)
        require(choice, "offer restart as the fifth choice after recovery")
        session.answer(choice[1])
        confirm = "Restart this installation?"
        review = session.screen(confirm, "Restart these services", "Cancel", image,
                                stage="review the pinned image and scope before restarting")
        require(re.search(r"\b(?:offline|unavailable|downtime|interrupt\w*)\b", review, re.I)
                and all(re.search(r"\b" + r"[- ]".join(role.split("-")) + r"\b", review, re.I)
                        for role in services), "describe downtime and identify every reviewed role")
        require(project_snapshot(login, directory, project) == before, "perform no changes before confirmation")
        session.answer("")
        session.screen("Run diagnostics", action, "Cancel", stage="return to Manage after declining restart")
        require(project_snapshot(login, directory, project) == before, "perform no changes after default cancellation")
        session.answer(choice[1])
        session.screen(confirm, "Restart these services", "Cancel", image,
                       stage="return to the confirmation after choosing restart again")
        require(project_snapshot(login, directory, project) == before,
                "keep the installation unchanged before interrupting the restart review")
        session.send_keys(b"\x03")
        interrupted = session.finish(successful=False, capture=True)
        require(re.search(r"\bcancel(?:l)?ed\b", interrupted, re.I)
                and re.search(r"\b(?:before (?:making |any )?changes|no changes)\b", interrupted, re.I),
                "report that interrupting the restart review canceled it before changes")
    require(project_snapshot(login, directory, project) == before
            and restart_networks(login, before.containers) == networks,
            "keep services, files, volumes and networks unchanged after Ctrl+C")

    unrelated = ("0" if approval[0] != "0" else "1") + approval[1:]
    guarded_restart_apply(login, binary, controls["unrelated"], directory, unrelated, private,
                          phase="unrelated approval refusal")
    require(project_snapshot(login, directory, project) == before, "keep every service untouched after refusal")
    (controls["unrelated"] / "verified").touch(mode=0o600, exist_ok=False)

    start = time_ns()
    guarded_restart_apply(login, binary, controls["approved"], directory, approval, private,
                          phase="approved apply", timeout=100,
                          expected={"status": "restarted", "services": services,
                                    "currentImage": image, "route": "verified"})
    end = time_ns()
    after = check_restarted_installation(login, directory, project, before, networks, start, end)
    (controls["approved"] / "verified").touch(mode=0o600, exist_ok=False)

    guarded_restart_apply(login, binary, controls["stale"], directory, approval, private,
                          phase="stale approval replay")
    require(project_snapshot(login, directory, project) == after, "never apply the stale plan a second time")
    (controls["stale"] / "verified").touch(mode=0o600, exist_ok=False)


def cancel_guided_backup(login, binary, directory, recovery, image, services, control, private):
    action = "Create an encrypted backup"
    control.mkdir(mode=0o700)
    # The PTY journey never grants approval. Retain it if its exit cannot be observed.
    (control / "started").touch(mode=0o600, exist_ok=False)
    with terminal(login, binary, "manage", "--directory", directory, forbidden_output=private) as session:
        menu = session.screen("Start a new installation", action, "Done", "Cancel", stage="offer a standalone backup")
        choice = re.search(rf"(?m)^\s*(8)[.)]\s+{re.escape(action)}\s*$", menu)
        require(choice, "offer encrypted backup as the eighth Manage choice")
        session.answer(choice[1])
        session.expect(r"(?s)Encrypted backup file.*?[>:]\s*$", "prompt for the encrypted backup destination")
        session.answer(str(recovery.backup))
        session.expect(r"(?s)Recovery identity file.*?[>:]\s*$", "prompt privately for the recovery identity")
        session.answer(str(recovery.identity))
        review = session.screen("Create this backup?", "Create backup", "Cancel", image, str(recovery.backup),
                                recovery.recipient, stage="review the approved backup destination, recipient and image")
        require(re.search(r"(?m)^\s*1[.)]\s+Cancel\s*$", review)
                and re.search(r"(?m)^\s*2[.)]\s+Create backup\s*$", review)
                and re.search(r"\b(?:offline|unavailable|downtime|interrupt\w*)\b", review, re.I)
                and all(re.search(r"\b" + r"[- ]".join(role.split("-")) + r"\b", review, re.I)
                        for role in services), "show only explicit approval after the default Cancel choice")
        require(not list(recovery.backup.parent.iterdir()), "write no archive before backup confirmation")
        session.answer("")
        result = session.finish(successful=False, capture=True)
        require(re.search(r"\bcancel(?:l)?ed\b", result, re.I)
                and re.search(r"\b(?:before (?:making |any )?changes|no changes)\b", result, re.I),
                "report default backup cancellation before changes")
    (control / "settled").touch(mode=0o600, exist_ok=False)


def review_backup_plan(login, binary, directory, recovery, services, image, private):
    plan = operator_report(login, binary, "backup", ("plan", "--directory", directory, *recovery.options()),
                           private, healthy=True)
    approval = plan.get("approval")
    require(isinstance(approval, str) and re.fullmatch(r"[a-f0-9]{64}", approval), "bind backup to an exact approval")
    require(plan == {"status": "ready", "services": services, "currentImage": image, "downtime": True,
                     "encryptedBackup": recovery.plan_fields(), "approval": approval} and plan["downtime"] is True,
            "report only the reviewed roles, image, downtime, encrypted destination and approval")
    return approval


def require_backup_refusal(report, stage):
    require(report.get("status") == "error" and isinstance(report.get("message"), str)
            and report["message"].strip() and "approval" not in report, stage)


def check_guided_standalone_backup(login, binary, installation, image):
    project, directory = installation
    root = binary.parent
    controls = guided_backup_controls(root)
    recovery = new_encrypted_recovery(login, root, "standalone-encrypted-backup")
    alternate_parent = root / "standalone-replay-destination"
    alternate_parent.mkdir(mode=0o700)
    stale_recovery = replace(recovery, backup=alternate_parent / recovery.backup.name)
    root_entries = set(root.iterdir())
    identity_bytes = recovery.identity.read_bytes()
    recipe = compose_config(login, directory, project)
    enrollment = enrollment_hashes(login, project, image, recipe["volumes"]["config"]["name"])
    before = project_snapshot(login, directory, project)
    networks = restart_networks(login, before.containers)
    private = (str(directory), MCP, ISSUER, *before.containers.keys(), *recovery.private_output())
    services = sorted(SERVICES)

    cancel_guided_backup(login, binary, directory, recovery, image, services, controls["menu"], private)
    require(project_snapshot(login, directory, project) == before and not list(recovery.backup.parent.iterdir())
            and recovery.identity.read_bytes() == identity_bytes and set(root.iterdir()) == root_entries,
            "leave the running installation, encrypted destination and identity untouched on default cancellation")
    (controls["menu"] / "verified").touch(mode=0o600, exist_ok=False)

    approval = review_backup_plan(login, binary, directory, recovery, services, image, private)
    require(project_snapshot(login, directory, project) == before and not list(recovery.backup.parent.iterdir()),
            "plan without changing the running installation or writing a backup")
    with os.fdopen(os.open(recovery.backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        witness = b"synthetic pre-existing backup destination\n"
        stream.write(witness)
    occupied = recovery.backup.stat()
    refused = guarded_operator_apply(login, binary, controls["occupied"], "backup", directory, approval,
                                    (*private, recovery.backup.name, witness.decode().strip()),
                                    *recovery.options(), healthy=False)
    require_backup_refusal(refused, "safely refuse an approved destination occupied after planning")
    retained = recovery.backup.stat()
    require(project_snapshot(login, directory, project) == before and recovery.backup.read_bytes() == witness
            and (retained.st_ino, retained.st_mode, retained.st_mtime_ns)
            == (occupied.st_ino, occupied.st_mode, occupied.st_mtime_ns),
            "leave the existing destination and running services unchanged")
    (controls["occupied"] / "verified").touch(mode=0o600, exist_ok=False)
    recovery.backup.unlink()

    approval = review_backup_plan(login, binary, directory, recovery, services, image, private)
    stale_approval = review_backup_plan(login, binary, directory, stale_recovery, services, image, private)
    require(approval != stale_approval and project_snapshot(login, directory, project) == before
            and not list(recovery.backup.parent.iterdir()) and not list(alternate_parent.iterdir()),
            "bind approval to each separate unused destination without stopping the installation")
    start = time_ns()
    created = guarded_operator_apply(login, binary, controls["approved"], "backup", directory, approval,
                                    (*private, recovery.backup.name), *recovery.options(), healthy=True, timeout=100)
    end = time_ns()
    digest = created.get("backupDigest")
    require(isinstance(digest, str) and re.fullmatch(r"[a-f0-9]{64}", digest), "return the verified backup checksum")
    require(created == {"status": "backedUp", "services": services, "currentImage": image,
                        "route": "verified", "backupDigest": digest},
            "verify the approved backup and public routes without changing the installed image")
    after = check_restarted_installation(login, directory, project, before, networks, start, end)
    check_encrypted_backup(recovery.backup, recovery.identity, before.files["compose.yaml"][3],
                           durable_roles(recipe), enrollment)
    verified = upgrade_command(
        login, binary, None, "verify-backup", *recovery.options(), expected="verified",
        stage="verify the standalone backup through the installed CLI", private_identities=(recovery.identity,),
        private_values=tuple(os.fsencode(value) for value in private),
    )
    require(len(verified) == 1 and verified[0].get("backup") == str(recovery.backup),
            "use the existing verify-backup command to read the produced archive")
    with recovery.backup.open("rb") as contents:
        require(file_digest(contents, "sha256").hexdigest() == digest, "match the retained ciphertext to its receipt")
    stored = recovery.backup.stat()
    (controls["approved"] / "verified").touch(mode=0o600, exist_ok=False)

    for operation, reviewed, reviewed_approval, stage in (
        ("replay", recovery, approval, "refuse replay of the completed backup"),
        ("stale", stale_recovery, stale_approval, "refuse the old approval for a still-unused destination"),
    ):
        rejected = guarded_operator_apply(login, binary, controls[operation], "backup", directory, reviewed_approval,
                                         (*private, reviewed.backup.name, reviewed.backup.parent.name),
                                         *reviewed.options(), healthy=False)
        require_backup_refusal(rejected, stage)
        with recovery.backup.open("rb") as contents:
            retained = os.fstat(contents.fileno())
            require((retained.st_ino, retained.st_mode, retained.st_mtime_ns)
                    == (stored.st_ino, stored.st_mode, stored.st_mtime_ns)
                    and file_digest(contents, "sha256").hexdigest() == digest,
                    "preserve the accepted backup's identity and ciphertext after refusal")
        require(project_snapshot(login, directory, project) == after and not list(alternate_parent.iterdir())
                and recovery.identity.read_bytes() == identity_bytes and set(root.iterdir()) == root_entries
                and list(recovery.backup.parent.iterdir()) == [recovery.backup],
                "leave only the verified encrypted archive and preserve the existing installation and identity")
        (controls[operation] / "verified").touch(mode=0o600, exist_ok=False)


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
    run(login.command("python3", "-I", "-c", probe), "keep the setup listener closed")


def read_assistant_credentials(path):
    attributes = path.lstat()
    require(stat.S_ISREG(attributes.st_mode) and stat.S_IMODE(attributes.st_mode) == 0o600
            and attributes.st_uid == os.getuid() and attributes.st_size <= 4096,
            "store the generated credentials in the requested owner-only file")
    credentials = json.loads(path.read_bytes())
    require(isinstance(credentials, dict) and set(credentials) == {"client_id", "client_secret"}
            and all(isinstance(value, str) and value.strip() for value in credentials.values()),
            "store exactly the generated assistant client ID and secret")
    return credentials


def check_issued_credentials(login, directory, project, delivered):
    from recovery_accounts import reader_registration

    _, mounts = role_mounts(login, directory, project)
    installed, secret = reader_registration({role: Path(path) for role, path in mounts.items()})
    require(delivered["client_id"] == installed["clientId"] and delivered["client_secret"] == secret,
            "match the delivered credentials to the OAuth client issued for the same installation")


def private_json(path, payload):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        json.dump(payload, output)


def exercise_guided(login, fixture, binary, root):
    (project, directory), _ = rehearsal_projects(root)
    private = root / "guided-enrollment"
    private.mkdir(mode=0o700)
    credentials = private / "assistant.json"
    provider = registration()
    sensitive = (provider["client_id"], provider["client_secret"])

    require_uninstalled(project, directory)
    with terminal(login, binary, forbidden_output=(*sensitive, *NO_BROWSER_SETUP)) as session:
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
        session.expect(r"(?s)Mailcow certificate name.*?[>:]\s*$", "prompt for the Mailcow certificate name")
        callback = provider["redirect"]
        session.answer(provider["mailcow"])
        offered_callback = session.expect(r"(?s)Assistant callback.*?[>:]\s*$", "offer the standard assistant callback")
        require(callback in offered_callback[0], "show the exact default assistant callback")
        session.answer("")
        session.expect(
            r"(?s)Calendar history.*?1[.)]\s*Leave tasks and appointments off"
            r".*?2[.)]\s*I verified that CalDAV history has no cutoff.*?Choose a number[^\n]*:\s*$",
            "offer the two server calendar history settings",
        )
        session.answer("")
        credentials_prompt = session.expect(
            r"(?s)Private assistant credentials file.*?[>:]\s*$", "prompt for a private credential path",
        )[0]
        require("Calendar and task time zone" not in credentials_prompt,
                "skip the zone question when calendar history defaults off")
        session.answer(str(credentials))
        review = session.expect(
            r"(?s)Review setup.*?1[.)]\s*Approve and install.*?Choose a number[^\n]*:\s*$",
            "review exact settings and require terminal approval",
        )[0]
        require(all(value in review for value in (
            MCP_URL, ISSUER_URL, f"{ISSUER_URL}/callback", callback,
            fixture.proxy_network, fixture.mail_network, provider["mailcow"], "UTC",
        )), "review both registrations, public addresses, networks and the default zone")
        require_uninstalled(project, directory)
        require(not credentials.exists(), "leave credentials absent during review")
        assert_closed_listener(login)
        session.answer("1")
        session.expect(r"(?s)Mailcow OAuth client ID[^\n]*[>:]\s*$", "request client ID only after approval")
        session.answer(provider["client_id"])
        session.expect(r"(?s)Mailcow OAuth client secret[^\n]*[>:]\s*$", "request the secret without terminal echo")
        require_uninstalled(project, directory)
        assert_closed_listener(login)
        # After this input, SSH transport failure cannot establish that setup stopped.
        control = apply_controls(root)[directory]
        control.mkdir(mode=0o700)
        (control / "started").touch(mode=0o600, exist_ok=False)
        session.answer(provider["client_secret"])
        outcome = session.finish(timeout=180, capture=True)
        (control / "settled").touch(mode=0o600, exist_ok=False)
        require(str(credentials) in outcome and MCP_URL in outcome,
                "identify the private credential file and public MCP address on successful exit")
        generated = read_assistant_credentials(credentials)
        require(not any(value in outcome or value in sensitive for value in generated.values()),
                "keep generated credentials distinct from Mailcow registration and out of terminal output")
        (control / "verified").touch(mode=0o600, exist_ok=False)
    assert_closed_listener(login)
    doctor = check_installation(login, directory, project, fixture.image, with_events=False)
    check_issued_credentials(login, directory, project, generated)
    return doctor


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


def enroll_legacy_browser(login, fixture, binary, root, *, calendar_storage=False):
    project, directory = legacy_installation(root)
    private = root / "legacy-enrollment"
    private.mkdir(mode=0o700)
    settings = private / "settings.json"
    private_json(settings, remote_settings(fixture, project, directory) | {"ssh": SSH_ALIAS})

    def before_install():
        require_uninstalled(project, directory)

    before_install()
    plan = json.loads(run(login.command(binary, "plan", "--config", settings), "review explicit legacy plan"))
    require(plan.get("status") == "ready", "keep plan without a limits file available")
    code_path = private / "code"
    command = (binary, "apply", "--config", settings, "--approve", plan["approval"], "--code-file", code_path)
    control = apply_controls(root)[directory]
    with guarded_apply(login, control, *command) as process:
        waiting, pending = read_waiting(process)
        require(waiting["status"] == "waiting" and waiting["url"] == SETUP_URL,
                "require explicit code-file to open the legacy browser")
        attributes = code_path.lstat()
        require(stat.S_ISREG(attributes.st_mode) and stat.S_IMODE(attributes.st_mode) == 0o600
                and attributes.st_uid == os.getuid(), "require an operator-only code file")
        code = run(login.command("cat", code_path), "read code in separate operator session").decode().strip()
        require(re.fullmatch(CODE, code) and code not in json.dumps(waiting),
                "keep one-time code out of the waiting receipt")
        assert_private_listener(login, fixture)
        with forward(login, waiting["forward"]) as connection:
            wait_for_setup(connection)
            enroll_http(code, before_install, calendar_storage=calendar_storage)
        stdout, _ = process.communicate(timeout=45)
        output = pending + stdout
        require(process.returncode == 0 and len(output) <= OUTPUT_LIMIT and code.encode() not in output,
                "finish legacy apply without disclosing the setup code")
        outcomes = [json.loads(line) for line in output.splitlines()]
        require([outcome["status"] for outcome in outcomes] == ["installed", "verified"],
                "report legacy installation and public verification in order")
    require(not code_path.exists(), "remove the code after successful legacy enrollment")
    (control / "verified").touch(mode=0o600, exist_ok=False)
    assert_closed_listener(login)
    return check_installation(login, directory, project, fixture.image, with_events=True)


def exercise_legacy_browser(login, fixture, binary, root):
    enroll_legacy_browser(login, fixture, binary, root)
    project, directory = legacy_installation(root)
    stop_fixture_services(login, directory, project)
    remove_project(project)


def remote_settings(fixture, project, directory):
    return {
        "location": "remote", "directory": str(directory), "project": project,
        "mcp": MCP, "issuer": ISSUER,
        "imaps": "imap.example.org", "https": "webmail.example.org",
        "proxyNetwork": fixture.proxy_network, "mailNetwork": fixture.mail_network,
        "eventNetwork": fixture.event_network, "relayChecked": True, "eventsChecked": True,
    }


def exercise_remote(login, fixture, binary, root):
    _, (project, directory) = rehearsal_projects(root)
    private = root / "remote-enrollment"
    private.mkdir(mode=0o700)
    credentials = private / "assistant.json"
    limits_file = private / "limits.json"
    registration_file = private / "registration.json"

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
    config = remote_settings(fixture, project, directory)
    provider = registration()
    provider_credentials = {field: provider[field] for field in ("client_id", "client_secret")}
    requested_zone = "Pacific/Auckland"
    private_json(limits_file, {"mailcow": provider["mailcow"], "history_unlimited": True, "zone": requested_zone})
    private_json(registration_file, provider_credentials)
    settings = root / "remote-settings"
    settings.write_text(json.dumps(config))
    plan_command = login.command(binary, "plan", "--config", settings, "--limits-file", limits_file)
    plan_output = run(plan_command, "review explicit remote plan over SSH")
    plan = json.loads(plan_output)
    approved = plan.get("approval", "")
    require(plan.get("status") == "ready" and re.fullmatch(r"[a-f0-9]{64}", approved)
            and all(plan["config"].get(key) == value for key, value in config.items()),
            "bind approval to reviewed remote settings")
    enrollment = plan["enrollment"]
    require(enrollment["mailcow"] == provider["mailcow"]
            and enrollment["mailcowCallback"] == f"{ISSUER_URL}/callback"
            and enrollment["assistantCallback"] == OAUTH_CALLBACK,
            "bind exact upstream and downstream callbacks into approval")
    require(set(enrollment["limits"]) == {"history_unlimited", "zone"}
            and enrollment["limits"]["history_unlimited"] is True
            and enrollment["limits"]["zone"] == requested_zone,
            "bind the selected server DAV settings into the machine approval")
    require(not any(value.encode() in plan_output for value in provider_credentials.values()),
            "keep provider credentials out of the machine plan")
    before_install()
    require(not credentials.exists(), "leave the assistant credentials absent during review")
    assert_closed_listener(login)

    control = apply_controls(root)[directory]
    with guarded_apply(
        login, control, binary, "apply", "--config", settings,
        "--limits-file", limits_file, "--registration-file", registration_file,
        "--approve", approved, "--credentials-file", credentials,
        stderr=subprocess.PIPE,
    ) as process:
        stdout, stderr = process.communicate(timeout=180)
        require(process.returncode == 0 and len(stdout) + len(stderr) <= OUTPUT_LIMIT,
                "complete terminal machine install and public checks over SSH")
        generated = read_assistant_credentials(credentials)
        sensitive = (*provider_credentials.values(), *generated.values())
        require(not any(value.encode() in stdout + stderr + plan_output for value in sensitive)
                and not any(text.encode() in stdout + stderr for text in NO_BROWSER_SETUP),
                "keep credentials and legacy setup instructions out of the machine transcript")
        outcomes = [json.loads(line) for line in stdout.splitlines()]
        require([outcome["status"] for outcome in outcomes] == ["installed", "verified"],
                "report successful activation followed by public verification")
        require(all(outcome["mcp"] == MCP_URL and outcome["issuer"] == ISSUER_URL for outcome in outcomes),
                "bind both installation receipts to the reviewed public addresses")
    (control / "verified").touch(mode=0o600, exist_ok=False)
    assert_closed_listener(login)
    doctor = check_installation(login, directory, project, fixture.image, with_events=True)
    check_issued_credentials(login, directory, project, generated)
    return doctor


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


def stop_fixture_services(login, directory, project, *, operator_binary=None):
    containers = project_objects(project)["container"]
    require(containers, "select the original fixture services for shutdown")
    run(compose_command(login, directory, project, "stop"), "stop the fixture services cleanly", timeout=90)
    states = run(login.command("docker", "inspect", "--format", "{{.State.Status}} {{.State.ExitCode}}", *containers),
                 "verify clean exits for the exact fixture containers").decode().splitlines()
    require(states == ["exited 0"] * len(containers), "confirm each fixture service exited successfully")
    if operator_binary is not None:
        before = project_snapshot(login, directory, project)
        for command in ("status", "doctor"):
            check_operator_receipt(login, operator_binary, command, ("--directory", directory),
                                   (str(directory), MCP, ISSUER), phase="stopped guided")
        settings = operator_report(login, operator_binary, "settings", ("show", "--directory", directory),
                                   (str(directory), MCP, ISSUER), healthy=False)
        require(settings.get("status") == "error"
                and {"layout", "eventDelivery", "calendarStorage"}.isdisjoint(settings),
                "omit partial server settings when the verified services are stopped")
        require(project_snapshot(login, directory, project) == before,
                "leave stopped services and private files untouched after the refused checks")
    run(compose_command(login, directory, project, "down"),
        "remove the fixture services and public routes before the next project", timeout=90)
    require(not project_objects(project)["container"], "confirm the fixture containers are gone")


def release_runtime_boundaries(login, directory, project, recipe):
    snapshot = project_snapshot(login, directory, project)
    fields = ('{{.Id}}\t{{json .Config.User}}\t{{json .NetworkSettings.Networks}}\t'
              '{{.HostConfig.NetworkMode}}\t{{json .HostConfig.PortBindings}}\t{{.HostConfig.Privileged}}')
    rows = run(login.command("docker", "inspect", "--format", fields, *snapshot.containers),
               "inspect the installed services' user and network settings").decode().splitlines()
    services = {}
    for row in rows:
        identity, user, networks, mode, ports, privileged = row.split("\t")
        container = snapshot.containers[identity]
        service = recipe["services"][container.service]
        user = json.loads(user)
        networks = set(json.loads(networks) or {})
        if mode == "none":
            networks.discard("none")
        expected = {recipe["networks"][role]["name"] for role in service.get("networks", {})}
        require(networks == expected and mode not in {"host", "bridge"}
                and not json.loads(ports) and privileged == "false",
                f"preserve the {container.service} network boundary with no published ports or privilege")
        require(user and user.split(":", 1)[0] not in {"0", "root"}
                and user == service.get("user", user), f"run {container.service} with its non-root service identity")
        services[container.service] = (user, container.mounts, mode)
    require(len(services) == len(rows) == len(snapshot.containers), "inspect each installed service exactly once")
    return services


def release_storage_identity(login, directory, project):
    volumes, mounts = role_mounts(login, directory, project)
    rows = run(login.command("sudo", "-n", "/usr/bin/stat", "--format", "%d:%i %u:%g %a", "--", *mounts.values()),
               "inspect the durable volume roots' identity and permissions").decode().splitlines()
    require(len(rows) == len(mounts) == len(set(rows)) and all(row.endswith(" 62070:62070 700") for row in rows),
            "keep durable volume roots distinct and private to the installed owner")
    owner = os.getuid()
    require(all(path.lstat().st_uid == owner and path.lstat().st_mode == mode for path, mode in (
        (directory, stat.S_IFDIR | 0o700), (directory / "compose.yaml", stat.S_IFREG | 0o600),
    )), "keep the installation directory and Compose file private to the operator")
    return volumes, rows, sorted(project_objects(project)["volume"])


def rehearse_release_upgrade(login, fixture, release_setup, candidate_setup, root):
    from fixtures import require_mail_handshakes
    from recovery_accounts import seed_recovery_accounts

    project, directory = legacy_installation(root)
    require(edge_networks(login, fixture.edge_container) == {fixture.proxy_network},
            "keep the fixture HTTPS ingress confined to its private proxy network")
    original_doctor = enroll_legacy_browser(login, fixture, release_setup, root, calendar_storage=True)
    require_mail_handshakes(Path(fixture.observations), expected=3)
    original = compose_config(login, directory, project)
    require({"task-state", "task-anchor"} <= durable_roles(original),
            "provision both durable calendar storage volumes during release enrollment")
    seed_recovery_accounts(login, directory, project, fixture.image, expect_calendar_discovery=True, client_card=False)
    runtime = release_runtime_boundaries(login, directory, project, original)
    storage = release_storage_identity(login, directory, project)

    upgrade_installed(login, fixture, candidate_setup, (project, directory), original_doctor, with_events=True)
    verify_connections(login, sending=False, phase="after upgrading the released wizard installation")
    require(release_runtime_boundaries(login, directory, project, original) == runtime
            and release_storage_identity(login, directory, project) == storage,
            "retain the original service identities, network boundaries, volume identities and permissions after upgrade")

    exercise_restore(login, fixture, candidate_setup, directory, project)
    require(compose_config(login, directory, project) == original
            and release_storage_identity(login, directory, project) == storage,
            "restore the release pin and durable data into the original private volumes while offline")
    run(compose_command(login, directory, project, "up", "--pull", "never", "--wait", "--wait-timeout", "65"),
        "start the restored release from the original Compose pin", timeout=90)
    settle_public_route(login, "verify HTTPS challenge and OAuth discovery on the restored release")
    doctor = check_installation(login, directory, project, fixture.image, with_events=True)
    require(doctor == original_doctor and release_runtime_boundaries(login, directory, project, original) == runtime
            and release_storage_identity(login, directory, project) == storage,
            "run the restored release on the original boundaries and keep owner diagnostics")
    assert_closed_listener(login)
    stop_fixture_services(login, directory, project)
    remove_project(project)
    print("Released v0.3.2 installed, upgraded with encrypted backup, and restored healthy on its original pin.",
          flush=True)


def require_wizard_offline(login, fixture, root):
    wizard_projects = (*rehearsal_projects(root), legacy_installation(root))
    require(not any(project_objects(project)["container"] for project, _ in wizard_projects),
            "leave the three enrollment projects offline before activating the direct proxy route")
    require(edge_networks(login, fixture.edge_container) == {fixture.proxy_network},
            "keep a single attached proxy network until direct verification starts")


def rehearse_wizard(login, fixture, binary, upgrade_binary, failure_binary, root, recovery_root):
    from fixtures import require_mail_handshakes
    from recovery_accounts import seed_recovery_accounts

    guided, remote = rehearsal_projects(root)
    require(edge_networks(login, fixture.edge_container) == {fixture.proxy_network},
            "offer the wizard a Traefik proxy attached to exactly its original network")
    doctor = exercise_guided(login, fixture, binary, root)
    verify_connections(login, sending=False, phase="after the guided wizard installation")
    require_mail_handshakes(Path(fixture.observations), expected=3)
    check_operator_reports(login, binary, guided, fixture.image, fixture.image,
                           phase="guided", layout="wizard", with_events=False, menu=True)
    check_guided_restart(login, binary, guided, fixture.image)
    check_guided_standalone_backup(login, binary, guided, fixture.image)
    require_mail_handshakes(Path(fixture.observations), expected=3)
    upgrade_installed(login, fixture, upgrade_binary, guided, doctor, with_events=False,
                      failure_binary=failure_binary)
    guided_project, guided_directory = guided
    account_proof = None if recovery_root is None else Path(recovery_root) / "mailbox-clients.json"
    seed_recovery_accounts(login, guided_directory, guided_project, fixture.upgrade_image, account_proof,
                           expect_calendar_discovery=False)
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
    stop_fixture_services(login, guided_directory, guided_project, operator_binary=upgrade_binary)
    remove_project(guided_project)
    print("Guided terminal installation and upgrades passed over SSH.", flush=True)
    exercise_legacy_browser(login, fixture, binary, root)
    print("Explicit legacy browser install and both public checks passed over SSH.", flush=True)
    doctor = exercise_remote(login, fixture, binary, root)
    check_operator_reports(login, upgrade_binary, remote, fixture.image, fixture.upgrade_image,
                           phase="remote", layout="wizard", with_events=True)
    seed_recovery_accounts(login, remote[1], remote[0], fixture.image, expect_calendar_discovery=True)
    remote_backup = upgrade_installed(login, fixture, upgrade_binary, remote, doctor, with_events=True,
                                      failure_binary=failure_binary)
    print("Machine terminal installation, encrypted backup and upgrade passed over SSH with event delivery enabled.",
          flush=True)
    exercise_restore(login, fixture, upgrade_binary, remote[1], remote[0])
    if recovery_root is not None:
        capture_backup(Path(recovery_root), "drafts", remote_backup, binary, fixture.image, remote[1], remote[0])
    assert_closed_listener(login)
    print("Offline restore kept both fictional mailbox draft ledgers and left all services down.", flush=True)
    require_wizard_offline(login, fixture, root)


def rehearse_direct(login, fixture, binary, upgrade_binary, failure_binary, root):
    require_wizard_offline(login, fixture, root)
    print("Verified the offline wizard boundary before starting the direct rehearsal.", flush=True)
    run(login.command("docker", "network", "connect", fixture.direct_network, fixture.edge_container),
        "attach only the fixture edge to the direct project's private MCP bridge")
    require(edge_networks(login, fixture.edge_container) == {fixture.proxy_network, fixture.direct_network},
            "route the direct project's private MCP address through the fixture edge")

    def verify_direct_route(phase):
        settle_public_route(login, f"{phase}: verify direct HTTPS challenge and OAuth discovery")

    def verify_direct_operator(installation, private_values):
        check_operator_reports(login, binary, installation, fixture.image, fixture.image,
                               phase="direct", layout="direct", with_events=True, private_values=private_values)

    exercise_direct_adoption(login, fixture, binary, upgrade_binary, failure_binary, root, verify_direct_route,
                            check_operator=verify_direct_operator)
    print("Direct adoption, ordinary upgrade and offline restore preserved both fictional mailbox grants. "
          "Same-image approved-sending changes verified the DNS and gateway routes and protected approval stores.",
          flush=True)


def isolated():
    disposable_runner()
    require({name for _, name in socket.if_nameindex()} == {"lo"},
            "isolate the SSH client and browser from external interfaces")

    inputs = json.load(sys.stdin)
    phase = inputs.pop("phase")
    root = Path(inputs.pop("root"))
    binary = Path(inputs.pop("binary"))
    upgrade_binary = Path(inputs.pop("upgrade_binary"))
    failure_binary = inputs.pop("failure_binary", None)
    recovery_root = inputs.pop("recovery_root")
    fixture = SimpleNamespace(**inputs)
    images = (fixture.image, fixture.upgrade_image)
    package_paths = (binary, upgrade_binary)
    if failure_binary is not None:
        failure_binary = Path(failure_binary)
        package_paths += (failure_binary,)
        images += (fixture.failure_image,)
    require(root.parent == Path("/tmp") and root.is_dir()
            and all(path.parent == root for path in package_paths)
            and stat.S_IMODE(root.stat().st_mode) == 0o700
            and len(set(images)) == len(images) and all(IMAGE_ID.fullmatch(image) for image in images),
            "use a private fixture directory and distinct immutable images")
    require(phase in {"release", "wizard", "direct"} and (phase == "release") == (failure_binary is None),
            "keep the released and candidate rehearsal phases separate")
    require((phase == "direct") == bool(getattr(fixture, "mail_gateway", None)),
            "limit the gateway listener to the direct candidate phase")
    session_root = direct_session_root(root) if phase == "direct" else root
    with operator(session_root, session_root / "ssh-holder-net", fixture.edge, Path(fixture.ca)) as login:
        if phase == "release":
            require(recovery_root is None, "use the release upgrade only on the original fixture host")
            rehearse_release_upgrade(login, fixture, binary, upgrade_binary, root)
        elif phase == "wizard":
            rehearse_wizard(login, fixture, binary, upgrade_binary, failure_binary, root, recovery_root)
        else:
            rehearse_direct(login, fixture, binary, upgrade_binary, failure_binary, root)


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


def isolated_client_command(fixture, hosts, session_root):
    clean_env = [
        f"PATH={os.environ['PATH']}", f"HOME={session_root}", "TERM=xterm",
        *[f"{key}={os.environ[key]}" for key in
          ("GITHUB_ACTIONS", "RUNNER_ENVIRONMENT", "RUNNER_OS", "RUNNER_ARCH")],
    ]
    # Preserve only the fixture network handle while replacing /proc with a private PID view.
    isolate = (
        'holder="$1"; network="$2"; hosts="$3"; shift 3; '
        ': > "$network"; mount --bind "/proc/$holder/ns/net" "$network"; '
        'mount --bind "$hosts" /etc/hosts; '
        'exec unshare --net --pid --mount-proc --kill-child=SIGKILL "$@"'
    )
    return [
        "sudo", "-n", "unshare", "--mount", "--propagation", "private",
        "/bin/sh", "-eu", "-c", isolate, "rehearsal-namespaces",
        str(fixture.pid), str(session_root / "ssh-holder-net"), str(hosts),
        "/bin/sh", "-eu", "-c", 'ip link set lo up && exec "$@"', "rehearsal-client",
        "setpriv", "--reuid", str(os.getuid()), "--regid", str(os.getgid()), "--init-groups",
        "env", "-i", *clean_env, sys.executable, "-I", "-B", str(Path(__file__)), "--supervise-client",
    ]


def rehearse_source_host(args, recovery_root):
    from fixtures import environment, mail_gateway_forwarding

    require(IMAGE_ID.fullmatch(args.image), "require an immutable local candidate image ID")
    if args.previous_source is not None:
        require(args.previous_source.is_absolute() and (args.previous_source / "Scripts/build-setup").is_file(),
                "use the absolute source directory for the released installer's packaging script")
    with retained_rehearsal_directory() as root:
        with environment(root, args.image, args.traefik, args.peer_image,
                         retain=lambda: retain_unverified_fixture(root), previous_image=args.previous_image) as fixture:
            input_values = {name: getattr(fixture, name) for name in (
                "image", "upgrade_image", "failure_image", "edge", "proxy_network", "mail_network", "event_network",
                "direct_network", "edge_container", "peer_image", "cleanup_label",
            )}
            install_stage = ("package the installer from the candidate image" if args.previous_source is None
                             else "package the released installer from the release image")
            packages = [
                ("binary", "ponsonby-setup", fixture.image, args.previous_source, install_stage),
                ("upgrade_binary", "ponsonby-setup-upgrade", fixture.upgrade_image, None,
                 "package the verified target image"),
            ]
            if fixture.failure_image is not None:
                packages.append(("failure_binary", "ponsonby-setup-failure", fixture.failure_image, None,
                                 "package the offline refusal image"))
            for field, filename, image, source, stage in packages:
                binary = root / filename
                build_setup = Path("Scripts/build-setup")
                if source is not None:
                    build_setup = source / build_setup
                run([sys.executable, "-I", "-B", build_setup, "--image", image,
                     "--output", str(binary)], stage, timeout=300, cwd=source)
                input_values[field] = str(binary)
            input_values.update(root=str(root), ca=str(fixture.ca), observations=str(fixture.observations),
                                edge_configuration=str(fixture.edge_configuration))
            input_values["recovery_root"] = str(recovery_root) if recovery_root is not None else None
            with private_hosts_file(root) as hosts, admitted_projects(root):
                command = isolated_client_command(fixture, hosts, root)
                if fixture.failure_image is None:
                    require(run_isolated_client(command, input_values | {"phase": "release"}) == 0,
                            "complete the isolated released-image SSH rehearsal")
                else:
                    require(run_isolated_client(command, input_values | {"phase": "wizard"}) == 0,
                            "complete the isolated wizard SSH installation, upgrade and restore rehearsal")
                    session_root = direct_session_root(root)
                    session_root.mkdir(mode=0o700)
                    command = isolated_client_command(fixture, hosts, session_root)
                    with mail_gateway_forwarding(fixture, duration=CLIENT_TIMEOUT + CLEANUP_TIMEOUT + 30) as gateway:
                        direct_inputs = input_values | {"phase": "direct", "mail_gateway": gateway}
                        require(run_isolated_client(command, direct_inputs) == 0,
                                "complete the isolated direct SSH adoption, sending and restore rehearsal")
            if recovery_root is not None:
                save_matching_images(recovery_root, fixture.image, fixture.upgrade_image)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--previous-image", help="local immutable v0.3.2 image ID for an installed upgrade")
    parser.add_argument("--previous-source", type=Path, help="absolute path of the matching v0.3.2 source checkout")
    parser.add_argument("--traefik", required=True)
    parser.add_argument("--peer-image", required=True)
    parser.add_argument("--recover-after-host-loss", action="store_true")
    args = parser.parse_args()
    if (args.previous_image is None) != (args.previous_source is None):
        parser.error("use --previous-image and --previous-source together")
    if args.previous_image is not None and args.recover_after_host_loss:
        parser.error("run the release upgrade without --recover-after-host-loss")
    disposable_runner()
    run([sys.executable, "-I", "-B", Path(__file__).with_name("check_apply_session.py")],
        "verify the local SSH apply process guard", timeout=30)
    print("SSH apply process guard checks passed.", flush=True)
    run([sys.executable, "-I", "-B", Path(__file__).with_name("check_host_resolution.py")],
        "verify private SSH host resolution and receipt diagnostics", timeout=30)
    print("SSH host resolution and receipt diagnostic checks passed.", flush=True)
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
