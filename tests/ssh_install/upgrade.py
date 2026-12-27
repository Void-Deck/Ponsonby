"""Check upgrade and recovery artifacts against a real wizard installation."""

from copy import deepcopy
from dataclasses import dataclass, replace
from datetime import datetime
from hashlib import file_digest
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tarfile
from time import monotonic, sleep

from ssh_session import OUTPUT_LIMIT, RehearsalError, recorded_command, require, run, terminal


APPROVAL = re.compile(r"[0-9a-f]{64}")
CORE_VOLUMES = {"config", "key", "reader", "grants", "anchor", "sessions"}
TASK_VOLUMES = {"task-state", "task-anchor"}
BACKUP_FILES = ("compose.yaml", "state.tar")
PRIVATE_OVERRIDE = b"x-fixture-private: private-override-contents\n"
MACHINE_STATUSES = ("ready", "current", "preparing", "stopping", "backedUp", "installed", "verified", "error")
PREFLIGHT_CHECKS = ("image", "existingRoute", "installation", "backupDirectory")
ERROR_STAGES = ("stop", "backup", "originalEnrollment", "targetEnrollment", "compose", "start", "health", "discovery")
RECOVERY_OUTCOMES = ("originalVerified", "checkOriginal", "isolated", "isolateNow")
ADMISSION_CHECKS = (
    "recipe", "configuration", "runtime", "restart", "limits", "mounts", "identity", "labels",
    "health", "entrypoint", "command", "user", "security",
)
KNOWN_SERVICES = ("ponsonby", "mail-link", "mcp", "sign-in", "event-delivery")
CONTAINER_STATES = ("created", "running", "paused", "restarting", "removing", "exited", "dead")
CONTAINER_HEALTH = ("none", "starting", "healthy", "unhealthy")


@dataclass(frozen=True)
class RestartPolicy:
    name: str
    maximum_retry_count: int

    def option(self):
        if self.name == "on-failure" and self.maximum_retry_count:
            return f"{self.name}:{self.maximum_retry_count}"
        return self.name


@dataclass(frozen=True)
class ContainerSnapshot:
    service: str
    image: str
    started_at: str
    restart_count: str
    state: str
    health: str
    mounts: tuple[str, ...]
    restart_policy: RestartPolicy


@dataclass(frozen=True)
class InstallationSnapshot:
    containers: dict[str, ContainerSnapshot]
    volumes: tuple[bytes, ...]
    files: dict[str, tuple[int, int, int, bytes]]
    home_paths: set[Path]


def known_value(value, allowed):
    return value if value in allowed else "unknown"


def error_outcome(receipt):
    fields = (
        ("preflight", PREFLIGHT_CHECKS), ("check", ADMISSION_CHECKS),
        ("stage", ERROR_STAGES), ("recovery", RECOVERY_OUTCOMES),
        ("service", KNOWN_SERVICES),
    )
    return ", ".join(
        f"{field}={known_value(receipt[field], allowed)}" for field, allowed in fields if field in receipt
    ) or "no structured error fields"


def machine_summary(records):
    observed = ", ".join(known_value(record.get("status"), MACHINE_STATUSES) for record in records[:8])
    details = f"records={len(records)}, statuses=[{observed}]"
    if records and records[-1].get("status") == "error":
        details += f", {error_outcome(records[-1])}"
    return details


def upgrade_command(login, binary, directory, operation, *options, expected, stage, timeout=30):
    pid_path = binary.with_suffix(".pid")
    try:
        with recorded_command(
            login, pid_path, binary, "upgrade", operation, "--directory", directory, *options,
            stderr=subprocess.PIPE, transaction_directory=directory if operation == "apply" else None,
        ) as process:
            stdout, stderr = process.communicate(timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        raise RehearsalError(f"{stage} (SSH command did not complete)") from None
    require(len(stdout) + len(stderr) <= OUTPUT_LIMIT and stdout.strip(),
            f"{stage} (missing or oversized machine output)")
    require(b"private-override-contents" not in stdout + stderr,
            f"{stage} (configuration content appeared in output)")
    try:
        records = [json.loads(line) for line in stdout.splitlines()]
    except (UnicodeError, json.JSONDecodeError):
        raise RehearsalError(f"{stage} (invalid machine JSON)") from None
    require(all(isinstance(record, dict) for record in records), f"{stage} (invalid machine record)")
    statuses = [record.get("status") for record in records]
    details = f"expected {expected}, {machine_summary(records)}, exit {process.returncode}"
    require(statuses[-1] == expected and (process.returncode == 0) == (expected != "error"),
            f"{stage} ({details})")
    if operation == "plan" and expected != "error":
        require(len(records) == 1, f"{stage} (expected one plan object)")
    return records


def compose_command(login, directory, project, *arguments):
    return login.command(
        "docker", "compose", "--project-directory", directory, "-f", directory / "compose.yaml",
        "--project-name", project, *arguments,
    )


def compose_config(login, directory, project):
    output = run(compose_command(login, directory, project, "--profile", "*", "config", "--format", "json"),
                 "render the on-disk Compose service settings over SSH")
    return json.loads(output)


def project_snapshot(login, directory, project):
    scope = f"label=com.docker.compose.project={project}"
    container_ids = run(login.command(
        "docker", "container", "ls", "--all", "--no-trunc", "--quiet", "--filter", scope,
    ), "list containers owned by this installation").decode().splitlines()
    require(container_ids, "find the installed containers")
    template = "\t".join((
        "{{.Id}}", '{{index .Config.Labels "com.docker.compose.service"}}', "{{.Image}}",
        "{{.State.StartedAt}}", "{{.RestartCount}}", "{{.State.Status}}",
        "{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
        "{{json .Mounts}}", "{{json .HostConfig.RestartPolicy}}",
    ))
    rows = run(login.command("docker", "inspect", "--format", template, *container_ids),
               "read installed container state, mounts and restart policies").decode().splitlines()
    containers = {}
    for row in rows:
        fields = row.split("\t")
        require(len(fields) == 9, "read installed container snapshot")
        identity, service, image, started_at, restart_count, state, health, mounts, restart = fields
        mount_records = tuple(sorted(json.dumps(mount, sort_keys=True) for mount in json.loads(mounts)))
        policy = json.loads(restart)
        restart_policy = RestartPolicy(policy["Name"] or "no", policy["MaximumRetryCount"])
        containers[identity] = ContainerSnapshot(
            service, image, started_at, restart_count, state, health, mount_records, restart_policy,
        )
    volumes = run(login.command("docker", "volume", "ls", "--quiet", "--filter", scope),
                  "read installed volume identities")
    files = {}
    for file in directory.iterdir():
        metadata = file.lstat()
        require(stat.S_ISREG(metadata.st_mode), "inspect only regular installation files")
        files[file.name] = (metadata.st_mode, metadata.st_ino, metadata.st_mtime_ns, file.read_bytes())
    home_paths = {path.relative_to(login.home) for path in login.home.rglob("*")}
    return InstallationSnapshot(containers, tuple(sorted(volumes.splitlines())), files, home_paths)


def enrollment_hashes(login, project, image, volume):
    output = run(login.command(
        "docker", "run", "--rm", "--pull=never", "--network=none", "--read-only",
        "--user", "62070:62070", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--log-driver=none", "--label", f"com.docker.compose.project={project}",
        "--mount", f"type=volume,src={volume},dst=/state/config,readonly,volume-nocopy",
        "--workdir", "/state", "--entrypoint", "/bin/sh", image, "-ec",
        'exec find config -type f -exec sha256sum "{}" +',
    ), "read only hashes of the fixture's existing enrollment files")
    hashes = {}
    for line in output.decode().splitlines():
        digest, separator, path = line.partition("  ")
        require(separator and APPROVAL.fullmatch(digest) and path.startswith("config/") and path not in hashes,
                "read one digest per enrollment file")
        hashes[path] = digest
    require(hashes, "find persisted enrollment files before upgrade")
    return hashes


def backup_checksums(backup):
    sums = {}
    for line in (backup / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        entry = re.fullmatch(r"([0-9a-f]{64}) [ *](\S+)", line)
        require(entry, "read the checksum and relative filename")
        digest, name = entry.groups()
        name = name.removeprefix("./")
        require(name not in sums, "record one checksum per backup file")
        sums[name] = digest
    return sums


def check_backup(root, receipt, original_compose, roles, enrollment):
    backup = Path(receipt.get("backup", ""))
    require(backup.is_absolute() and backup.resolve().is_relative_to(root)
            and backup.is_dir() and not backup.is_symlink(), "keep the backup in the private SSH fixture")
    attributes = backup.stat()
    require(stat.S_IMODE(attributes.st_mode) == 0o700 and attributes.st_uid == os.getuid(),
            "restrict backup directory access to the operator")
    require(all((backup / filename).is_file() and not (backup / filename).is_symlink()
                for filename in (*BACKUP_FILES, "SHA256SUMS")), "produce original Compose, state and checksums")
    require((backup / "compose.yaml").read_bytes() == original_compose, "back up the exact original Compose file")
    stored = {}
    for name in BACKUP_FILES:
        with (backup / name).open("rb") as contents:
            stored[name] = file_digest(contents, "sha256").hexdigest()
    require(backup_checksums(backup) == stored, "match both backup checksums to the stored bytes")

    archived_roles = set()
    archived_enrollment = {}
    names = set()
    with tarfile.open(backup / "state.tar", mode="r:*") as archive:
        for member in archive:
            path = PurePosixPath(member.name)
            if path == PurePosixPath(".") and member.isdir():
                continue
            require(not path.is_absolute() and ".." not in path.parts and path.parts
                    and path.parts[0] in roles and path not in names
                    and (member.isdir() or member.isfile()),
                    "archive each durable path once and omit ephemeral sockets")
            names.add(path)
            archived_roles.add(path.parts[0])
            if path.parts[0] == "config" and member.isfile():
                with archive.extractfile(member) as contents:
                    archived_enrollment[str(path)] = file_digest(contents, "sha256").hexdigest()
    require(archived_roles == roles, "include every durable volume in the backup")
    require(archived_enrollment == enrollment, "back up the original enrollment file contents")


def refuse_changed_installation(login, binary, directory, project, approval, original_compose,
                                current_image, target_image):
    compose = directory / "compose.yaml"
    override = directory / "compose.override.yaml"
    unrelated = directory / "notes.txt"
    wrong = ("0" if approval[0] != "0" else "1") + approval[1:]
    ready = project_snapshot(login, directory, project)
    upgrade_command(login, binary, directory, "apply", "--approve", wrong, expected="error",
                    stage="reject wrong approval")
    require(project_snapshot(login, directory, project) == ready, "reject wrong approval without downtime")

    for extra in (override, unrelated):
        extra.write_bytes(PRIVATE_OVERRIDE)
        try:
            changed = project_snapshot(login, directory, project)
            upgrade_command(login, binary, directory, "plan", expected="error", stage="reject extra install file")
            upgrade_command(login, binary, directory, "apply", "--approve", approval, expected="error",
                            stage="reject approval made stale by an extra install file")
            require(project_snapshot(login, directory, project) == changed,
                    "reject a stale approval with extra files without downtime")
        finally:
            extra.unlink()

    for change, content in (
        ("changed public settings", original_compose.replace(b"mcp.example.org", b"other-mcp.example.org")),
        ("mixed image pins", original_compose.replace(current_image.encode(), target_image.encode(), 1)),
    ):
        require(content != original_compose, "change an actual wizard setting or image pin for refusal")
        compose.write_bytes(content)
        try:
            changed = project_snapshot(login, directory, project)
            upgrade_command(login, binary, directory, "plan", expected="error", stage=f"reject {change}")
            require(project_snapshot(login, directory, project) == changed,
                    "reject modified settings or mixed pins without downtime")
        finally:
            compose.write_bytes(original_compose)


def review_upgrade(login, binary, directory, project, current_image, target_image, services, *, stage):
    plan, = upgrade_command(login, binary, directory, "plan", expected="ready", stage=stage)
    require(APPROVAL.fullmatch(plan.get("approval", "")) and plan.get("project") == project
            and plan.get("directory") == str(directory) and plan.get("currentImage") == current_image
            and plan.get("image") == target_image and plan.get("services") == sorted(services),
            f"{stage} (plan did not match the existing and target installations)")
    return plan["approval"]


def refuse_runtime_drift(login, binary, directory, project, approval):
    before = project_snapshot(login, directory, project)
    targets = [identity for identity, container in before.containers.items() if container.service == "mcp"]
    require(len(targets) == 1, "select the installed MCP service for runtime policy change")
    identity = targets[0]
    container = before.containers[identity]
    original_policy = container.restart_policy
    updated_policy = RestartPolicy("unless-stopped" if original_policy.name == "no" else "no", 0)

    def update(policy, stage):
        run(login.command("docker", "container", "update", "--restart", policy.option(), identity), stage)

    changed = replace(before, containers={
        **before.containers, identity: replace(container, restart_policy=updated_policy),
    })
    try:
        update(updated_policy, "change only the installed MCP service restart policy")
        require(project_snapshot(login, directory, project) == changed,
                "observe the live policy change with the same running service and Compose file")
        upgrade_command(login, binary, directory, "plan", expected="error",
                        stage="refuse changed restart policy during fresh planning")
        require(project_snapshot(login, directory, project) == changed,
                "keep the live restart policy and running services after plan refusal")
        upgrade_command(login, binary, directory, "apply", "--approve", approval, expected="error",
                        stage="refuse changed restart policy with prior approval")
        require(project_snapshot(login, directory, project) == changed,
                "keep the live restart policy and running services after apply refusal")
    finally:
        update(original_policy, "restore the original MCP service restart policy")
    require(project_snapshot(login, directory, project) == before,
            "recover the original running installation after restoring its policy")


def refuse_recreated_mcp(login, binary, directory, project):
    before = project_snapshot(login, directory, project)
    compose = directory / "compose.yaml"
    attributes = compose.stat()
    original = compose.read_bytes()
    recipe = compose_config(login, directory, project)
    label = "example.org.ponsonby.rehearsal-label"
    labels = recipe["services"]["mcp"].setdefault("labels", {})
    require(label not in labels, "choose a new fictional label for the MCP service")
    labels[label] = "fixture-drift"

    def recreate_mcp():
        run(compose_command(login, directory, project, "up", "--no-deps", "--force-recreate",
                            "--wait", "--wait-timeout", "45", "mcp"),
            "recreate and wait for only the MCP service", timeout=60)

    recreate_attempted = False
    try:
        try:
            compose.write_text(json.dumps(recipe), encoding="utf-8")
            require(compose_config(login, directory, project) == recipe,
                    "round-trip the recipe with only the extra MCP label")
            recreate_attempted = True
            recreate_mcp()
        finally:
            compose.write_bytes(original)
            os.utime(compose, ns=(attributes.st_atime_ns, attributes.st_mtime_ns))

        changed = project_snapshot(login, directory, project)
        untouched = {identity: container for identity, container in before.containers.items()
                     if container.service != "mcp"}
        replaced = set(changed.containers) - untouched.keys()
        require(len(replaced) == 1 and all(changed.containers.get(identity) == container
                                          for identity, container in untouched.items())
                and changed.files == before.files and changed.volumes == before.volumes,
                "restore the exact Compose file while only MCP has been recreated")
        identity, = replaced
        mcp = changed.containers[identity]
        require(identity not in before.containers and mcp.service == "mcp"
                and mcp.state == "running" and mcp.health == "healthy",
                "find the healthy replacement MCP container")
        label_value = run(login.command("docker", "inspect", "--format", '{{index .Config.Labels "' + label + '"}}',
                                        identity), "read the replacement MCP fixture label")
        require(label_value.strip() == b"fixture-drift", "observe the extra MCP label from the temporary recipe")

        upgrade_command(login, binary, directory, "plan", expected="error",
                        stage="refuse a healthy MCP container recreated from changed Compose settings")
        require(project_snapshot(login, directory, project) == changed,
                "keep the replacement MCP and original Compose file untouched after refusal")
    finally:
        if recreate_attempted:
            recreate_mcp()


def durable_roles(compose):
    return CORE_VOLUMES | (TASK_VOLUMES & compose["volumes"].keys())


def started_later(previous, current):
    try:
        return datetime.fromisoformat(current.started_at) > datetime.fromisoformat(previous.started_at)
    except (TypeError, ValueError):
        return False


def describe_restarts(before, restored, services):
    results = []
    for service in KNOWN_SERVICES:
        if service not in services:
            continue
        original = [(identity, container) for identity, container in before.containers.items()
                    if container.service == service]
        state, health, advanced = "unknown", "unknown", False
        if len(original) == 1:
            identity, previous = original[0]
            current = restored.containers.get(identity)
            if current is None:
                state = "missing"
            else:
                state = known_value(current.state, CONTAINER_STATES)
                health = known_value(current.health, CONTAINER_HEALTH)
                advanced = started_later(previous, current)
        results.append(f"{service}[state={state}, health={health}, startedLater={str(advanced).lower()}]")
    return ", ".join(results)


def exercise_offline_failure(login, fixture, binary, directory, project, services):
    compose = compose_config(login, directory, project)
    original = (directory / "compose.yaml").read_bytes()
    config_volume = compose["volumes"]["config"]["name"]
    enrollment = enrollment_hashes(login, project, fixture.image, config_volume)
    before = project_snapshot(login, directory, project)
    approval = review_upgrade(login, binary, directory, project, fixture.image, fixture.failure_image, services,
                              stage="review the guided upgrade with the offline refusal target")
    require(project_snapshot(login, directory, project) == before, "plan the failing target without downtime")
    records = upgrade_command(login, binary, directory, "apply", "--approve", approval,
                              expected="error", stage="reject the target after offline verification", timeout=150)
    outcome = error_outcome(records[-1])
    receipts = [record for record in records[:-1] if record.get("status") == "backedUp"]
    require(len(receipts) == 1
            and not any(record.get("status") in ("installed", "verified") for record in records[:-1]),
            f"report a completed backup before the offline refusal "
            f"({machine_summary(records)}, backupReceipts={len(receipts)})")
    check_backup(binary.parent, receipts[0], original, durable_roles(compose), enrollment)

    deadline = monotonic() + 40
    while True:
        restored = project_snapshot(login, directory, project)
        require(restored.files == before.files and restored.volumes == before.volumes,
                f"keep the original Compose file and volume identities after failed verification ({outcome})")
        if restored.containers.keys() != before.containers.keys():
            status = describe_restarts(before, restored, services)
            raise RehearsalError(f"restart the existing containers after failed verification ({outcome}, {status})")
        for identity, previous in before.containers.items():
            current = restored.containers[identity]
            require(current.image == previous.image and current.mounts == previous.mounts,
                    "restart each original image with the same mounts")
        if all(
            current.state == "running" and current.health == "healthy"
            and started_later(before.containers[identity], current)
            for identity, current in restored.containers.items()
        ):
            break
        if monotonic() >= deadline:
            status = describe_restarts(before, restored, services)
            raise RehearsalError(f"observe restarted healthy containers after offline refusal ({outcome}, {status})")
        sleep(0.5)
    require(records[-1].get("stage") == "targetEnrollment" and records[-1].get("recovery") == "originalVerified",
            f"report failed target enrollment and verified recovery ({outcome})")
    require(enrollment_hashes(login, project, fixture.image, config_volume) == enrollment,
            "keep the original enrollment files after failed verification")


def exercise_upgrade(login, fixture, binary, directory, project, services, *, check_refusals):
    layout = "remote event-enabled" if "event-delivery" in services else "guided local"
    root = binary.parent
    compose = directory / "compose.yaml"
    original_compose = compose.read_bytes()
    original = compose_config(login, directory, project)
    require(set(original["services"]) == services | {"owner"}
            and {service["image"] for service in original["services"].values()} == {fixture.image},
            "begin with the wizard's original pinned services and owner profile")
    roles = durable_roles(original)
    enrollment = enrollment_hashes(login, project, fixture.image, original["volumes"]["config"]["name"])
    before = project_snapshot(login, directory, project)
    require(set(before.files) == {"compose.yaml"}, "begin with only the wizard's Compose file")

    approval = review_upgrade(login, binary, directory, project, fixture.image, fixture.upgrade_image, services,
                              stage=f"review the initial {layout} upgrade")
    require(project_snapshot(login, directory, project) == before, "plan without changes or downtime")
    if check_refusals:
        with terminal(login, binary, "upgrade", "--directory", directory) as session:
            session.expect(r"\bNo\b[^\n]*\n\s*[^\n]*\bUpgrade now\b",
                           "show the default No choice at the SSH upgrade preview")
            session.answer("")
            session.finish(successful=False)
        require(project_snapshot(login, directory, project) == before,
                "leave the installed services untouched when accepting the No default")
        refuse_runtime_drift(login, binary, directory, project, approval)
        approval = review_upgrade(login, binary, directory, project, fixture.image, fixture.upgrade_image, services,
                                  stage="review the guided upgrade after restoring the MCP restart policy")
        refuse_changed_installation(login, binary, directory, project, approval, original_compose,
                                    fixture.image, fixture.upgrade_image)
        refuse_recreated_mcp(login, binary, directory, project)
        approval = review_upgrade(login, binary, directory, project, fixture.image, fixture.upgrade_image, services,
                                  stage="review the guided upgrade after recreating MCP from the original recipe")

    receipts = upgrade_command(login, binary, directory, "apply", "--approve", approval,
                               expected="verified", stage=f"apply the reviewed {layout} upgrade", timeout=150)
    receipt = receipts[-1]
    require(receipt.get("image") == fixture.upgrade_image, "report the verified target image")
    check_backup(root, receipt, original_compose, roles, enrollment)
    expected = deepcopy(original)
    for service in expected["services"].values():
        service["image"] = fixture.upgrade_image
    require(compose_config(login, directory, project) == expected,
            "change only the Compose image pins, including the owner and any event service")
    require(enrollment_hashes(login, project, fixture.upgrade_image, original["volumes"]["config"]["name"])
            == enrollment, "retain the original enrollment files on the upgraded installation")
    after = project_snapshot(login, directory, project)
    require(after.volumes == before.volumes and set(after.files) == {"compose.yaml"},
            "keep volume identities and leave only Compose in the install directory")
    upgrade_command(login, binary, directory, "plan", expected="current",
                    stage=f"plan with the {layout} target already installed")
    require(project_snapshot(login, directory, project) == after, "read the current plan without downtime or changes")
