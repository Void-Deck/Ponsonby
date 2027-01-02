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

from ssh_session import OUTPUT_LIMIT, TERMINAL_CSI, RehearsalError, recorded_command, require, run, running, terminal


APPROVAL = re.compile(r"[0-9a-f]{64}")
DURABLE_OWNER = 62070
CORE_VOLUMES = {"config", "key", "reader", "grants", "anchor", "sessions"}
TASK_VOLUMES = {"task-state", "task-anchor"}
BACKUP_FILES = ("compose.yaml", "state.tar")
PRIVATE_OVERRIDE = b"x-fixture-private: private-override-contents\n"
MACHINE_STATUSES = ("ready", "current", "preparing", "stopping", "backedUp", "installed", "verified", "error")
PREFLIGHT_CHECKS = ("image", "existingRoute", "installation", "backupDirectory", "submission")
ERROR_STAGES = (
    "stop", "backup", "originalEnrollment", "targetEnrollment", "mailboxOwners", "compose", "start", "health", "discovery",
)
RECOVERY_OUTCOMES = ("originalVerified", "checkOriginal", "stopped", "isolated", "isolateNow")
RECOVERY_CHECKS = ("configuration", "stopped", "restart", "installation", "discovery")
ROUTE_EXPECTED_STATUSES = {
    "mcp-challenge": {401},
    "resource-metadata": {200},
    "issuer-metadata": {200},
    "passkey-associated": {200},
    "passkey-withdrawn": {404},
    "connections": {302},
    "holder-passkeys": {403, 404},
    "send-review": {200, 404},
}
CONFIRM_SERVER_WIDE_SIGN_IN = "--confirm-server-wide-sign-in"
CHAT_PASSKEY_ORIGIN = "https://mcp-endpoint-8d48b730d904d452b90e924b35cdfc29.web-sandbox.oaiusercontent.com"
CHAT_PASSKEY_ISSUER = "https://login.example.org"
ADMISSION_CHECKS = (
    "recipe", "configuration", "runtime", "restart", "limits", "mounts", "identity", "labels",
    "health", "entrypoint", "command", "user", "security",
)
KNOWN_SERVICES = ("ponsonby", "mail-link", "mcp", "sign-in", "event-delivery")
CONTAINER_STATES = ("created", "running", "paused", "restarting", "removing", "exited", "dead")
CONTAINER_HEALTH = ("none", "starting", "healthy", "unhealthy")


BACKUP_CHOICE = (
    r"(?s)Choose a backup for this upgrade.*?"
    r"1[.)][^\n]*\bCancel\b.*?2[.)][^\n]*Encrypted backup \(recommended\).*?"
    r"3[.)][^\n]*\bEncrypted age archive\b.*?4[.)][^\n]*\bUnencrypted backup folder\b"
    r".*?Choose a number[^\n]*:\s*$"
)
SENDING_QUESTION = "Enable sending emails with passkey approval?"
SENDING_OFF = "Keep sending off"
SENDING_ON = "Enable approved sending"
SIGN_IN_QUESTION = "Confirm server-wide sign-in?"
SIGN_IN_STAYS_ACTIVE = "Server-wide sign-in stays active."
APPLY_CHOICE = (
    r"Apply this upgrade\?.*?1[.)][^\n]*\bNo\b.*?"
    r"2[.)][^\n]*\bUpgrade now\b.*?Choose a number[^\n]*:\s*$"
)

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


@dataclass(frozen=True)
class EncryptedRecovery:
    backup: Path
    identity: Path
    recipient: str

    def options(self):
        return ("--backup-file", self.backup, "--recovery-identity", self.identity)

    def private_output(self):
        return (str(self.identity), self.identity.name, "AGE-SECRET-KEY-")

    def plan_fields(self):
        return {"format": "age-tar-v1", "destination": str(self.backup), "recipient": self.recipient}


def known_value(value, allowed):
    return value if value in allowed else "unknown"


def _route_error_fields(receipt):
    keys = ("routeCheck", "routeOutcome", "routeHttpStatus")
    if not any(key in receipt for key in keys):
        return ()

    unknown = ("routeCheck=unknown", "routeOutcome=unknown")
    check = receipt.get("routeCheck")
    outcome = receipt.get("routeOutcome")
    status = receipt.get("routeHttpStatus")
    if type(check) is not str or type(outcome) is not str:
        return unknown
    expected = ROUTE_EXPECTED_STATUSES.get(check)
    if expected is None:
        return unknown
    if "routeHttpStatus" in receipt and (type(status) is not int or not 100 <= status <= 599):
        return unknown

    match outcome:
        case "http-status":
            # The summary has no sending setting to tell which status the verifier expected on either route.
            valid = status is not None and (check in {"holder-passkeys", "send-review"} or status not in expected)
        case "invalid-challenge":
            valid = check == "mcp-challenge" and status in expected
        case "invalid-metadata":
            valid = expected == {200} and status in expected
        case "invalid-redirect":
            valid = check == "connections" and status in expected
        case "invalid-target" | "certificate" | "tls-handshake":
            valid = status is None
        case "connection" | "timeout" | "unknown":
            # Only a successful header for a metadata check leads to a body read.
            valid = status is None or (expected == {200} and status in expected)
        case _:
            valid = False

    if not valid:
        return unknown
    fields = (f"routeCheck={check}", f"routeOutcome={outcome}")
    if status is not None:
        return (*fields, f"routeHttpStatus={status}")
    return fields


def error_outcome(receipt):
    fields = (
        ("preflight", PREFLIGHT_CHECKS), ("check", ADMISSION_CHECKS),
        ("stage", ERROR_STAGES), ("recovery", RECOVERY_OUTCOMES),
        ("recoveryCheck", RECOVERY_CHECKS), ("service", KNOWN_SERVICES),
    )
    details = [
        f"{field}={known_value(receipt[field], allowed)}" for field, allowed in fields if field in receipt
    ]
    details.extend(_route_error_fields(receipt))
    return ", ".join(details) or "no structured error fields"


def machine_summary(records):
    observed = ", ".join(known_value(record.get("status"), MACHINE_STATUSES) for record in records[:8])
    details = f"records={len(records)}, statuses=[{observed}]"
    if records and records[-1].get("status") == "error":
        details += f", {error_outcome(records[-1])}"
    return details


def upgrade_command(login, binary, directory, operation, *options, expected, stage, timeout=30,
                    private_identities=(), private_values=()):
    pid_path = binary.with_suffix(".pid")
    directory_options = ("--directory", directory) if directory is not None else ()
    try:
        with recorded_command(
            login, pid_path, binary, "upgrade", operation, *directory_options, *options,
            stderr=subprocess.PIPE, transaction_directory=directory if operation == "apply" else None,
        ) as process:
            stdout, stderr = process.communicate(timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        raise RehearsalError(f"{stage} (SSH command did not complete)") from None
    require(len(stdout) + len(stderr) <= OUTPUT_LIMIT and stdout.strip(),
            f"{stage} (missing or oversized machine output)")
    output = stdout + stderr
    require(b"private-override-contents" not in output
            and all(value not in output for value in private_values),
            f"{stage} (private fixture content appeared in output)")
    require(b"AGE-SECRET-KEY-" not in output and all(os.fsencode(path) not in output for path in private_identities),
            f"{stage} (recovery identity appeared in output)")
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
    upgrade_command(login, binary, directory, "apply", "--approve", wrong, CONFIRM_SERVER_WIDE_SIGN_IN, expected="error",
                    stage="reject wrong approval")
    require(project_snapshot(login, directory, project) == ready, "reject wrong approval without downtime")

    for extra in (override, unrelated):
        extra.write_bytes(PRIVATE_OVERRIDE)
        try:
            changed = project_snapshot(login, directory, project)
            upgrade_command(login, binary, directory, "plan", expected="error", stage="reject extra install file")
            upgrade_command(login, binary, directory, "apply", "--approve", approval, CONFIRM_SERVER_WIDE_SIGN_IN, expected="error",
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


def reviewed_plan(login, binary, directory, project, current_image, target_image, services, *options, stage,
                  private_identities=(), private_values=()):
    plan, = upgrade_command(login, binary, directory, "plan", *options, expected="ready", stage=stage,
                            private_identities=private_identities, private_values=private_values)
    require(APPROVAL.fullmatch(plan.get("approval", "")) and plan.get("project") == project
            and plan.get("directory") == str(directory) and plan.get("currentImage") == current_image
            and plan.get("image") == target_image and plan.get("services") == sorted(services),
            f"{stage} (plan did not match the existing and target installations)")
    require(plan.get("requiresServerWideSignInConfirmation") is False,
            f"{stage} (already-active sign-in must not require confirmation)")
    check_active_sign_in_review(" ".join(plan.get("warnings", [])))
    return plan


def check_chat_passkey_plan(plan, *, enabled):
    require(plan.get("chatPasskeys") == {
        "origin": CHAT_PASSKEY_ORIGIN, "issuer": CHAT_PASSKEY_ISSUER, "enabled": enabled,
    } and type(plan["chatPasskeys"]["enabled"]) is bool,
            "review the exact derived widget and sign-in addresses with the selected passkey state")


def review_same_image_chat_passkey_opt_in(login, binary, directory, project, image, *options,
                                         private_identities=(), private_values=()):
    before = project_snapshot(login, directory, project)
    current, = upgrade_command(
        login, binary, directory, "plan", *options, expected="current",
        stage="preserve the existing disabled passkey state when no option is supplied",
        private_identities=private_identities, private_values=private_values,
    )
    check_chat_passkey_plan(current, enabled=False)
    change, = upgrade_command(
        login, binary, directory, "plan", *options, "--chat-passkeys", "on", expected="ready",
        stage="review an opt-in with no image change",
        private_identities=private_identities, private_values=private_values,
    )
    check_chat_passkey_plan(change, enabled=True)
    approval = change.get("approval", "")
    require(APPROVAL.fullmatch(approval) and change.get("currentImage") == change.get("image") == image
            and change.get("downtime") is True,
            "require normal approval and downtime review for a passkey-only change")
    require(change.get("requiresServerWideSignInConfirmation") is False,
            "keep server-wide sign-in active without new approval for a passkey-only change")
    check_active_sign_in_review(" ".join(change.get("warnings", [])))
    refused = upgrade_command(
        login, binary, directory, "apply", *options, "--approve", approval, "--chat-passkeys", "off",
        expected="error", stage="refuse to repurpose the opt-in approval for a different passkey state",
        private_identities=private_identities, private_values=private_values,
    )
    require(len(refused) == 1 and project_snapshot(login, directory, project) == before,
            "reject a mismatched approval before writing or stopping any service")
    return approval


def review_upgrade(login, binary, directory, project, current_image, target_image, services, *, stage):
    return reviewed_plan(login, binary, directory, project, current_image, target_image, services,
                         stage=stage)["approval"]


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
        upgrade_command(login, binary, directory, "apply", "--approve", approval, CONFIRM_SERVER_WIDE_SIGN_IN, expected="error",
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
    recovery = None
    options = ()
    private_identities = ()
    if "event-delivery" in services:
        recovery = new_encrypted_recovery(login, binary.parent, "failed-encrypted-recovery")
        options = recovery.options()
        private_identities = (recovery.identity,)
    plan = reviewed_plan(login, binary, directory, project, fixture.image, fixture.failure_image, services,
                         *options, stage="review the upgrade with the offline refusal target",
                         private_identities=private_identities)
    if recovery is not None:
        require(plan.get("encryptedBackup") == recovery.plan_fields(),
                "plan encryption when the target will fail after shutdown")
    require(project_snapshot(login, directory, project) == before, "plan the failing target without downtime")
    root_entries = set(binary.parent.iterdir())
    records = upgrade_command(login, binary, directory, "apply", "--approve", plan["approval"], CONFIRM_SERVER_WIDE_SIGN_IN, *options,
                              expected="error", stage="reject the target after offline verification", timeout=150,
                              private_identities=private_identities)
    outcome = error_outcome(records[-1])
    receipts = [record for record in records[:-1] if record.get("status") == "backedUp"]
    require(len(receipts) == 1
            and not any(record.get("status") in ("installed", "verified") for record in records[:-1]),
            f"report a completed backup before the offline refusal "
            f"({machine_summary(records)}, backupReceipts={len(receipts)})")
    if recovery is None:
        check_backup(binary.parent, receipts[0], original, durable_roles(compose), enrollment)
    else:
        require(receipts[0].get("backup") == str(recovery.backup),
                "retain the completed encrypted archive after the target fails")
        check_encrypted_backup(recovery.backup, recovery.identity, original, durable_roles(compose), enrollment)
        require(set(binary.parent.iterdir()) == root_entries
                and list(recovery.backup.parent.iterdir()) == [recovery.backup],
                "leave only the requested ciphertext after the target fails")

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


def check_encrypted_backup(backup, identity, original_compose, roles, enrollment, *, compose_inputs=None):
    metadata = backup.lstat()
    require(stat.S_ISREG(metadata.st_mode) and stat.S_IMODE(metadata.st_mode) == 0o600
            and metadata.st_uid == os.getuid(), "store the age recovery archive as an owner-private file")
    with backup.open("rb") as encrypted:
        require(encrypted.readline(32) == b"age-encryption.org/v1\n", "store a binary age archive")

    compose_inputs = {PurePosixPath(name): contents for name, contents in (compose_inputs or {}).items()}
    names = set()
    archived_roles = set()
    archived_enrollment = {}
    with running(["age", "-d", "-i", identity, backup], stdin=subprocess.DEVNULL,
                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as decryption:
        with tarfile.open(mode="r|", fileobj=decryption.stdout) as archive:
            compose = archive.next()
            require(compose is not None and compose.name == "compose.yaml" and compose.isfile()
                    and compose.mode == 0o600 and compose.size == len(original_compose)
                    and compose.uid == compose.gid == compose.mtime == 0
                    and compose.uname == compose.gname == "",
                    "archive the original owner-private Compose file first")
            require(archive.extractfile(compose).read() == original_compose, "match the original Compose bytes")
            for member_path, expected in compose_inputs.items():
                member = archive.next()
                require(member is not None and member.name == str(member_path) and member.isfile()
                        and member.mode == 0o600 and member.size == len(expected)
                        and member.uid == member.gid == member.mtime == 0,
                        "store each original direct Compose input before the durable trees in its defined order")
                require(archive.extractfile(member).read() == expected, "match the original direct Compose input")
                names.add(member_path)
            for member in iter(archive.next, None):
                member_path = PurePosixPath(member.name)
                require(member_path.parts and not member_path.is_absolute() and ".." not in member_path.parts
                        and member_path.parts[0] in roles and member_path not in names
                        and (member.isdir() or member.isfile()),
                        "archive only distinct regular entries within the durable role trees")
                role = member_path.parts[0]
                if len(member_path.parts) == 1:
                    require(member.isdir() and member.mode == 0o700 and member.uid == member.gid == DURABLE_OWNER,
                            "preserve the private durable role directory and its owner")
                    archived_roles.add(role)
                else:
                    require(role in archived_roles and member_path.parent in names,
                            "place each durable entry after its parent directory")
                names.add(member_path)
                if role == "config" and member.isfile():
                    with archive.extractfile(member) as contents:
                        archived_enrollment[str(member_path)] = file_digest(contents, "sha256").hexdigest()
        # Read to EOF so the independent age process authenticates the entire stream.
        while decryption.stdout.read(64 * 1024):
            pass
        require(decryption.wait(timeout=20) == 0, "decrypt and authenticate the recovery archive with real age")

    require(archived_roles == roles, "include every installed durable role in the recovery archive")
    require(archived_enrollment == enrollment, "preserve the installed enrollment in the recovery archive")


def new_encrypted_recovery(login, root, name):
    backup_directory = root / name
    backup_directory.mkdir(mode=0o700)
    identity = root / f"{name}-identity"
    run(login.command("age-keygen", "-pq=false", "-o", identity), "generate a disposable recovery identity")
    recipient = run(login.command("age-keygen", "-y", identity), "derive the fixture recovery recipient").decode().strip()
    require(re.fullmatch(r"age1[0-9a-z]+", recipient), "derive a native age recovery recipient")
    return EncryptedRecovery(backup_directory / "original.age", identity, recipient)


def refuse_read_only_backup_destination(login, binary, directory, project, before, recovery, approval):
    destination = recovery.backup.parent
    mount_namespace = run(login.command("readlink", "/proc/self/ns/mnt"), "read the SSH mount namespace").strip()
    require(mount_namespace != os.fsencode(os.readlink("/proc/self/ns/mnt")),
            "run the mount fixture in the separate SSH namespace")
    propagation = run(login.command("findmnt", "--noheadings", "--output", "PROPAGATION", "--target", destination),
                      "check recovery mount propagation").strip()
    require(propagation == b"private", "keep the read-only mount private to the SSH fixture")
    run(login.command("sudo", "-n", "mount", "--bind", "--", destination, destination),
        "bind the recovery directory inside the SSH mount namespace")
    try:
        run(login.command("sudo", "-n", "mount", "-o", "remount,bind,ro", "--", destination),
            "make the approved private recovery directory read-only")
        write_probe = '''
import errno
from pathlib import Path
import sys

path = Path(sys.argv[1])
try:
    path.touch(exist_ok=False)
except OSError as error:
    sys.exit(0 if error.errno == errno.EROFS else 1)
path.unlink()
sys.exit(1)
'''
        run(login.command("python3", "-I", "-B", "-c", write_probe, destination / "write-probe"),
            "observe EROFS when the SSH operator tries to create a new file")
        records = upgrade_command(
            login, binary, directory, "apply", "--approve", approval, CONFIRM_SERVER_WIDE_SIGN_IN, *recovery.options(),
            expected="error", stage="refuse the read-only recovery destination",
            private_identities=(recovery.identity,),
        )
        require(not any(record.get("status") in ("stopping", "backedUp", "installed", "verified") for record in records),
                "refuse a read-only recovery destination before stopping services or reporting a backup")
        require(project_snapshot(login, directory, project) == before and not list(destination.iterdir()),
                "preserve the original running services and empty recovery directory after preflight refusal")
    finally:
        run(login.command("sudo", "-n", "umount", "--", destination),
            "remove the private read-only mount from the recovery directory")


def prepare_encrypted_upgrade(login, fixture, binary, directory, project, services, before, recovery):
    backup, identity = recovery.backup, recovery.identity
    backup_directory = backup.parent
    alternate = binary.parent / "alternate-offline-identity"
    run(login.command("age-keygen", "-pq=false", "-o", alternate), "generate a different recovery identity")
    options = recovery.options()
    plan = reviewed_plan(login, binary, directory, project, fixture.image, fixture.upgrade_image, services, *options,
                         stage="review an encrypted recovery archive", private_identities=(identity,))
    require(plan.get("encryptedBackup") == recovery.plan_fields(),
            "bind the archive destination, format, and public recipient to the plan")
    require(not list(backup_directory.iterdir()), "leave the archive destination empty during planning")
    require(project_snapshot(login, directory, project) == before, "plan the encrypted upgrade without downtime")
    refuse_read_only_backup_destination(login, binary, directory, project, before, recovery, plan["approval"])

    shared = binary.parent / "shared-recovery-directory"
    shared.mkdir()
    shared.chmod(0o755)
    linked = binary.parent / "linked-recovery-directory"
    linked.symlink_to(backup_directory, target_is_directory=True)
    refused_options = (
        ("missing backup option", options[2:]),
        ("missing identity option", options[:2]),
        ("duplicate backup option", (*options, *options[:2])),
        ("duplicate identity option", (*options, *options[2:])),
        ("relative backup", ("--backup-file", "original.age", *options[2:])),
        ("relative identity", (*options[:2], "--recovery-identity", "offline-identity")),
        ("destination within the installation", ("--backup-file", directory / "original.age", *options[2:])),
        ("destination in a shared directory", ("--backup-file", shared / "original.age", *options[2:])),
        ("destination through a symlink", ("--backup-file", linked / "original.age", *options[2:])),
    )
    for label, refused in refused_options:
        for operation, approval in (("plan", ()), ("apply", ("--approve", plan["approval"], CONFIRM_SERVER_WIDE_SIGN_IN))):
            upgrade_command(login, binary, directory, operation, *approval, *refused, expected="error",
                            stage=f"refuse {label} during upgrade {operation}", private_identities=(identity,))

    records = upgrade_command(
        login, binary, directory, "apply", "--approve", plan["approval"], CONFIRM_SERVER_WIDE_SIGN_IN,
        *options[:2], "--recovery-identity", alternate,
        expected="error", stage="refuse the reviewed approval after changing recovery keys",
        private_identities=(identity, alternate),
    )
    require(not any(record.get("status") in ("stopping", "backedUp", "installed", "verified") for record in records),
            "refuse a changed recovery identity before stopping the installation")

    alternate_recovery = EncryptedRecovery(backup.with_name("alternate.age"), identity, recovery.recipient)
    alternate_plan = reviewed_plan(
        login, binary, directory, project, fixture.image, fixture.upgrade_image, services,
        *alternate_recovery.options(), stage="review another unused recovery destination for the same key",
        private_identities=(identity,),
    )
    require(alternate_plan.get("encryptedBackup") == alternate_recovery.plan_fields()
            and alternate_plan["approval"] != plan["approval"],
            "bind approval to the exact destination even when the recipient stays the same")
    records = upgrade_command(
        login, binary, directory, "apply", "--approve", plan["approval"], CONFIRM_SERVER_WIDE_SIGN_IN, *alternate_recovery.options(),
        expected="error", stage="refuse the reviewed approval at another valid destination",
        private_identities=(identity,),
    )
    require(not any(record.get("status") in ("stopping", "backedUp", "installed", "verified") for record in records),
            "refuse a changed destination before stopping the installation")
    require(project_snapshot(login, directory, project) == before
            and not list(backup_directory.iterdir()) and not list(shared.iterdir()),
            "leave the installation and destinations unchanged after rejecting invalid archive options")

    with backup.open("xb") as occupied:
        occupied.write(b"existing fixture archive")
    backup.chmod(0o600)
    old_inode = backup.stat().st_ino
    upgrade_command(login, binary, directory, "apply", "--approve", plan["approval"], CONFIRM_SERVER_WIDE_SIGN_IN, *options, expected="error",
                    stage="refuse to replace a destination occupied after review", private_identities=(identity,))
    require(backup.stat().st_ino == old_inode and backup.read_bytes() == b"existing fixture archive"
            and project_snapshot(login, directory, project) == before,
            "preserve the existing recovery file and running installation")
    backup.unlink()
    return plan["approval"]


def rendered_value_pattern(value):
    # Preserve spaces on the same line and allow a wrap at a space or inside a word.
    line_wrap = r"[ \t]*\n[ \t]*"
    characters = (rf"(?: |{line_wrap})" if char == " " else re.escape(char) for char in str(value))
    return rf"(?:{line_wrap})?".join(characters)


def require_hidden_values(display, values, stage):
    visible = TERMINAL_CSI.sub("", display)
    require(not any(re.search(rendered_value_pattern(value), visible) for value in values), stage)


def require_visible_value(display, value, description):
    visible = TERMINAL_CSI.sub("", display)
    value_pattern = rendered_value_pattern(value)
    token = r"[\w./:@+-]"
    require(re.search(rf"(?<!{token}){value_pattern}(?!{token})", visible) is not None,
            f"review the exact {description}")


def encrypted_review_rows(display):
    visible = TERMINAL_CSI.sub("", display)
    labels = (
        "Compose project", "Install directory", "Services", "Current image", "Upgrade image",
        "Approved sending", "Encrypted backup file", "Public age recipient",
    )
    row_labels = "|".join(map(re.escape, labels))
    row_start = rf"(?P<label>{row_labels})(?:[ \t]*:[ \t]*|[ \t]+)"
    warning = rendered_value_pattern("Setup will write and verify an age-encrypted archive")
    boundaries = list(re.finditer(rf"(?m)^[ \t]*(?:{row_start}|{warning}\b)", visible))
    require(tuple(boundary["label"] for boundary in boundaries) == (*labels, None),
            "show one of each encrypted review row followed by the archive verification notice")
    return {
        row["label"]: visible[row.end():next_row.start()].strip(" \t\n")
        for row, next_row in zip(boundaries[:-1], boundaries[1:], strict=True)
    }


def require_encrypted_review(display, recovery, directory, current, target):
    rows = encrypted_review_rows(display)
    for label, value, description in (
        ("Install directory", directory, "installation directory"),
        ("Current image", current, "installed image"),
        ("Upgrade image", target, "target image"),
        ("Approved sending", "Off. Setup will remember this choice.", "sending choice"),
        ("Encrypted backup file", recovery.backup, "encrypted archive destination"),
        ("Public age recipient", recovery.recipient, "public age recipient"),
    ):
        require(re.fullmatch(rendered_value_pattern(value), rows[label]) is not None,
                f"review the exact {description}")
    require("Backup parent" not in display, "review only the selected encrypted backup")


def check_submission_discovery(plan, *, choice_required, suggested_host):
    discovery = plan.get("submissionDiscovery")
    require(isinstance(discovery, dict) and discovery.get("choiceRequired") is choice_required
            and discovery.get("suggestedHost") == suggested_host,
            "report the sending decision and private route for the reviewed upgrade")


def keep_sending_off(session, *, plain=True):
    if plain:
        session.expect(
            rf"(?s){re.escape(SENDING_QUESTION)}.*?1[.)][^\n]*{SENDING_OFF}"
            rf".*?2[.)][^\n]*{SENDING_ON}.*?Choose a number[^\n]*:\s*$",
            "offer Keep sending off first before asking for a backup",
        )
    else:
        session.screen(SENDING_QUESTION, SENDING_OFF, SENDING_ON,
                       stage="show the sending choice before the Charm backup menu")
    session.answer("")


def enter_encrypted_backup(session, recovery):
    session.expect(BACKUP_CHOICE, "offer the numbered upgrade backup choices")
    session.answer("3")
    session.expect(r"(?s)Encrypted backup file.*?[>:]\s*$",
                   "prompt for the absolute encrypted archive path")
    session.answer(str(recovery.backup))
    before_identity = session.expect(r"(?s).*?Recovery identity file.*?[>:]\s*$",
                                     "prompt for the absolute recovery identity path")
    require_hidden_values(before_identity[0], (recovery.backup.name, recovery.backup.parent.name),
                          "hide the archive input until review")
    session.answer(str(recovery.identity))


def check_active_sign_in_review(display):
    visible = " ".join(TERMINAL_CSI.sub("", display).split())
    require(SIGN_IN_STAYS_ACTIVE in visible,
            "explain that server-wide sign-in stays active")


def review_active_upgrade(session, *, plain=True, stage):
    if plain:
        preview = session.expect(r"(?s)(.*?)" + APPLY_CHOICE, stage)[1]
    else:
        preview = session.screen("Apply this upgrade?", "Upgrade now", stage=stage)
    check_active_sign_in_review(preview)
    return preview


def review_encrypted_backup(session, recovery, directory, current, target):
    preview = review_active_upgrade(session, stage="confirm the exact installation upgrade")
    before_review, _, review = preview.partition("Review upgrade")
    require_hidden_values(before_review, (recovery.backup.name, recovery.backup.parent.name),
                          "hide the archive input until review")
    require_hidden_values(preview, recovery.private_output(), "keep the recovery identity out of the review")
    require_encrypted_review(review, recovery, directory, current, target)



def decline_encrypted_backup_in_charm(login, binary, directory, project, before, recovery, current, target):
    root_entries = set(binary.parent.iterdir())
    with terminal(login, binary, "upgrade", "--directory", directory, plain=False,
                  forbidden_output=recovery.private_output() + (SIGN_IN_QUESTION,)) as session:
        keep_sending_off(session, plain=False)
        session.screen(
            "Choose a backup for this upgrade", "Cancel", "Encrypted backup (recommended)",
            "Encrypted age archive", "Unencrypted backup folder", stage="show the four Charm backup choices",
        )
        session.send_keys(b"\x1b[B\x1b[B")
        session.screen(stage="settle the Charm backup selection")
        session.answer("")
        session.screen("Encrypted backup file", stage="open the Charm encrypted archive field")

        session.send_keys(os.fsencode(recovery.backup))
        archive_edit = session.screen(stage="observe the encrypted archive field while editing")
        session.answer("")
        identity_prompt = session.screen("Recovery identity file", stage="open the Charm recovery identity field")
        session.send_keys(os.fsencode(recovery.identity))
        identity_edit = session.screen(stage="observe the recovery identity field while editing")
        session.answer("")

        preview = review_active_upgrade(session, plain=False, stage="show the upgrade confirmation in Charm")
        before_review, _, review = preview.partition("Review upgrade")
        inputs = archive_edit + identity_prompt + identity_edit + before_review
        require_hidden_values(inputs, (recovery.backup.name, recovery.backup.parent.name),
                              "hide the encrypted archive path while editing in Charm")
        require_hidden_values(inputs + review, recovery.private_output(),
                              "hide the recovery identity path and contents in Charm")
        require_encrypted_review(review, recovery, directory, current, target)
        require(re.search(r"\bNo\b", preview.partition("Apply this upgrade?")[2]) is not None,
                "offer No at the Charm upgrade confirmation")
        session.answer("")
        session.finish(successful=False)

    require(project_snapshot(login, directory, project) == before
            and set(binary.parent.iterdir()) == root_entries
            and not list(recovery.backup.parent.iterdir()),
            "leave the installation and archive destination unchanged after the Charm No default")


def exercise_guided_refusals(login, binary, directory, project, before, current, target):
    no_apply = ("Apply this upgrade?", SIGN_IN_QUESTION)
    with terminal(login, binary, forbidden_output=no_apply + ("Encrypted backup file",)) as session:
        choice = session.expect(
            r"(?s)^[ \t]*([0-9]+)[.)][ \t]*Upgrade existing installation\b.*?Choose a number[^\n]*:\s*$",
            "offer an upgrade from the default wizard",
        )
        session.answer(choice[1])
        keep_sending_off(session)
        session.expect(BACKUP_CHOICE, "offer Cancel first at the backup menu in the default wizard")
        session.answer("")
        session.finish(successful=False)
    require(project_snapshot(login, directory, project) == before,
            "keep the installation and services intact after the backup default in the wizard")

    with terminal(login, binary, "upgrade", "--directory", directory, plain=False,
                  forbidden_output=no_apply + ("Encrypted backup file",)) as session:
        keep_sending_off(session, plain=False)
        session.expect(
            r"(?s)\x1b\[.*?Choose a backup for this upgrade"
            r"(?=.*?\bCancel\b)(?=.*?Encrypted backup \(recommended\))"
            r"(?=.*?\bEncrypted age archive\b)(?=.*?\bUnencrypted backup folder\b)",
            "draw all four backup choices in the SSH terminal UI",
        )
        session.answer("")
        session.finish(successful=False)
    require(project_snapshot(login, directory, project) == before,
            "keep the installation and services intact after the terminal UI backup default")

    with terminal(login, binary, "upgrade", "--directory", directory,
                  forbidden_output=("AGE-SECRET-KEY-", "Recovery identity file", SIGN_IN_QUESTION)) as session:
        keep_sending_off(session)
        session.expect(BACKUP_CHOICE, "offer automatic recovery before interrupting the plain upgrade")
        session.answer("2")
        preview = review_active_upgrade(session, stage="reach the plain upgrade confirmation before sending Ctrl+C")
        reviewed_automatic_recovery(login, directory, preview, before)
        session.send_keys(b"\x03")
        session.finish(successful=False)
    require(project_snapshot(login, directory, project) == before,
            "remove unused automatic recovery paths and leave the current project running after Ctrl+C")

    recovery = new_encrypted_recovery(login, binary.parent, "guided-refusals")
    root_entries = set(binary.parent.iterdir())
    private_output = recovery.private_output()
    recovery.identity.chmod(0o644)
    with terminal(login, binary, "upgrade", "--directory", directory,
                  forbidden_output=private_output + no_apply + (str(recovery.backup),)) as session:
        keep_sending_off(session)
        enter_encrypted_backup(session, recovery)
        session.finish(successful=False)
    require(project_snapshot(login, directory, project) == before
            and set(binary.parent.iterdir()) == root_entries
            and not list(recovery.backup.parent.iterdir()),
            "refuse an unsafe recovery identity before confirmation without creating a fallback backup")
    recovery.identity.chmod(0o600)
    decline_encrypted_backup_in_charm(login, binary, directory, project, before, recovery, current, target)

    with terminal(login, binary, "upgrade", "--directory", directory,
                  forbidden_output=private_output + (SIGN_IN_QUESTION,)) as session:
        keep_sending_off(session)
        enter_encrypted_backup(session, recovery)
        review_encrypted_backup(session, recovery, directory, current, target)
        session.answer("")
        session.finish(successful=False)
    require(project_snapshot(login, directory, project) == before
            and set(binary.parent.iterdir()) == root_entries
            and not list(recovery.backup.parent.iterdir()),
            "leave both the project and encrypted destination intact when declining the reviewed upgrade")

    occupying_bytes = b"existing guided backup fixture"
    with terminal(login, binary, "upgrade", "--directory", directory,
                  forbidden_output=private_output + (SIGN_IN_QUESTION,)) as session:
        keep_sending_off(session)
        enter_encrypted_backup(session, recovery)
        review_encrypted_backup(session, recovery, directory, current, target)
        with recovery.backup.open("xb") as stream:
            stream.write(occupying_bytes)
        recovery.backup.chmod(0o600)
        occupied_inode = recovery.backup.stat().st_ino
        session.answer("2")
        session.finish(successful=False, timeout=150)
    require(project_snapshot(login, directory, project) == before
            and set(binary.parent.iterdir()) == root_entries
            and list(recovery.backup.parent.iterdir()) == [recovery.backup]
            and recovery.backup.stat().st_ino == occupied_inode
            and recovery.backup.read_bytes() == occupying_bytes,
            "preserve both the running project and an occupied destination after encrypted approval")


def reviewed_automatic_recovery(login, directory, display, before):
    visible = TERMINAL_CSI.sub("", display)

    def shows_row(label, value):
        separator = r"(?:[ \t]*:[ \t\n]*|[ \t]+|[ \t]*\n[ \t]*)"
        return re.search(rf"(?m)^[ \t]*{re.escape(label)}{separator}{rendered_value_pattern(value)}"
                         r"(?![\w./:@+-])", visible) is not None

    new_paths = [path for path in login.home.rglob("*") if path.relative_to(login.home) not in before.home_paths]
    destinations = [path / "before.age" for path in new_paths
                    if shows_row("Encrypted backup file", path / "before.age")]
    keys = [path for path in new_paths if shows_row("Recovery key file", path)]
    require(len(destinations) == len(keys) == 1, "review the new archive and separate recovery key paths")
    backup, identity = destinations[0], keys[0]
    home = login.home.resolve()
    install = directory.resolve()
    require(all(path.resolve().is_relative_to(home) and not path.resolve().is_relative_to(install)
                for path in (backup.parent, identity)) and not identity.resolve().is_relative_to(backup.parent.resolve()),
            "keep the new backup and separate recovery key in the operator home outside the installation")
    for path, kind, mode in ((backup.parent, stat.S_ISDIR, 0o700), (identity, stat.S_ISREG, 0o600)):
        metadata = path.lstat()
        require(kind(metadata.st_mode) and stat.S_IMODE(metadata.st_mode) == mode and metadata.st_uid == os.getuid(),
                "restrict each generated recovery path to the SSH operator")
    require(not list(backup.parent.iterdir()), "leave the new backup folder empty until the upgrade is approved")
    recipient = run(login.command("age-keygen", "-y", identity), "derive the recipient from the generated key").decode().strip()
    require(re.fullmatch(r"age1[0-9a-z]+", recipient) and shows_row("Public age recipient", recipient),
            "review the public recipient derived from the new native age key")
    require_hidden_values(visible, ("AGE-SECRET-KEY-",), "keep native age key contents out of the review")
    return EncryptedRecovery(backup, identity, recipient)


def managed_connections_recipe(original, project, issuer):
    recipe = deepcopy(original)
    labels = recipe["services"]["sign-in"]["labels"]
    sign_in = f"traefik.http.routers.{project}-sign-in."
    connections = f"traefik.http.routers.{project}-connections."
    routing = {connections + key.removeprefix(sign_in): value for key, value in labels.items()
               if key.startswith(sign_in)}
    routing[connections + "rule"] = f"Host(`{issuer}`) && Method(`GET`) && Path(`/`)"
    labels.update(routing)
    return recipe


def check_upgraded_installation(login, directory, project, original, before, enrollment, target,
                                *, saved_sending_off=False):
    sending_extension = "x-ponsonby-approved-sending"
    off_choice = {"choice": "off"}
    expected = managed_connections_recipe(original, project, "login.example.org")
    for service in expected["services"].values():
        service["image"] = target
    rendered = compose_config(login, directory, project)
    if saved_sending_off and sending_extension in rendered:
        expected[sending_extension] = off_choice
    require(rendered == expected,
            "update all image pins and route the issuer root while preserving the other reviewed Compose settings")
    require(enrollment_hashes(login, project, target, original["volumes"]["config"]["name"]) == enrollment,
            "retain the original enrollment files on the upgraded installation")
    after = project_snapshot(login, directory, project)
    require(after.volumes == before.volumes and set(after.files) == {"compose.yaml"},
            "keep volume identities and leave only Compose in the install directory")
    if saved_sending_off:
        # Compose can omit extension fields from its rendered configuration.
        stored = json.loads(after.files["compose.yaml"][-1])
        require(stored.get(sending_extension) == off_choice,
                "persist exactly the off choice in the installed Compose file")
    return after


def exercise_guided_encrypted_upgrade(login, fixture, binary, directory, project):
    # The two local fixture images run identical candidate code and differ by a fixture label.
    original = compose_config(login, directory, project)
    require({service["image"] for service in original["services"].values()} == {fixture.upgrade_image},
            "start guided encryption from the distinct, already-tested fixture image")
    original_compose = (directory / "compose.yaml").read_bytes()
    roles = durable_roles(original)
    enrollment = enrollment_hashes(login, project, fixture.upgrade_image, original["volumes"]["config"]["name"])
    before = project_snapshot(login, directory, project)
    initial_plan = reviewed_plan(login, binary, directory, project, fixture.upgrade_image, fixture.image,
                                 set(original["services"]) - {"owner"},
                                 stage="review sending discovery after a prior machine upgrade without sending options")
    check_submission_discovery(initial_plan, choice_required=True, suggested_host="postfix-mailcow")
    require(initial_plan.get("requiresEncryptedBackup") is not True,
            "leave encryption optional when no operator has enabled sending")
    recovery = new_encrypted_recovery(login, binary.parent, "guided-encrypted-recovery")
    root_entries = set(binary.parent.iterdir())

    with terminal(login, binary, "upgrade", "--directory", directory,
                  forbidden_output=recovery.private_output() + (SIGN_IN_QUESTION,)) as session:
        keep_sending_off(session)
        enter_encrypted_backup(session, recovery)
        review_encrypted_backup(session, recovery, directory, fixture.upgrade_image, fixture.image)
        require(project_snapshot(login, directory, project) == before and not list(recovery.backup.parent.iterdir()),
                "keep the project running and the destination unused before guided approval")
        session.answer("2")
        session.finish(timeout=150)

    require(set(binary.parent.iterdir()) == root_entries
            and list(recovery.backup.parent.iterdir()) == [recovery.backup],
            "leave only the reviewed age archive without any plaintext backup fallback")
    check_encrypted_backup(recovery.backup, recovery.identity, original_compose, roles, enrollment)
    verification = upgrade_command(
        login, binary, None, "verify-backup", *recovery.options(), expected="verified",
        stage="verify the guided recovery archive through the installed CLI", private_identities=(recovery.identity,),
    )
    require(len(verification) == 1 and verification[0].get("backup") == str(recovery.backup),
            "report the verified archive from the guided destination")
    after = check_upgraded_installation(login, directory, project, original, before, enrollment, fixture.image,
                                       saved_sending_off=True)
    require(after.home_paths == before.home_paths, "create no extra backup files in the SSH operator's home")
    with terminal(login, binary, "upgrade", "--directory", directory,
                  forbidden_output=("Choose a backup for this upgrade", "Apply this upgrade?", SIGN_IN_QUESTION,
                                    SENDING_QUESTION)) as session:
        session.finish(timeout=30)
    require(project_snapshot(login, directory, project) == after,
            "keep the current installation running and leave its files intact")
    return recovery


def exercise_automatic_encrypted_upgrade(login, fixture, binary, directory, project):
    original = compose_config(login, directory, project)
    require({service["image"] for service in original["services"].values()} == {fixture.image},
            "start automatic recovery from the reviewed original fixture image")
    original_compose = (directory / "compose.yaml").read_bytes()
    enrollment = enrollment_hashes(login, project, fixture.image, original["volumes"]["config"]["name"])
    before = project_snapshot(login, directory, project)
    off_plan = reviewed_plan(login, binary, directory, project, fixture.image, fixture.upgrade_image,
                             set(original["services"]) - {"owner"},
                             stage="review another image upgrade without specifying a sending option")
    check_submission_discovery(off_plan, choice_required=False, suggested_host="")
    require(off_plan.get("approvedSending", {}).get("enabled") is False
            and off_plan.get("requiresEncryptedBackup") is not True,
            "remember the prior explicit off choice without configuring sending or requiring encryption")

    with terminal(login, binary, "upgrade", "--directory", directory, plain=False,
                  forbidden_output=("AGE-SECRET-KEY-", "Recovery identity file", SIGN_IN_QUESTION,
                                    SENDING_QUESTION)) as session:
        session.screen("Choose a backup for this upgrade", "Cancel", "Encrypted backup (recommended)",
                       stage="offer automatic encrypted backup in Charm")
        session.send_keys(b"\x1b[B")
        session.screen(stage="settle the Charm backup selection")
        session.answer("")
        preview = review_active_upgrade(session, plain=False,
                                        stage="review automatic recovery paths without typing paths")
        require_visible_value(preview, fixture.upgrade_image, "automatic upgrade image")
        recovery = reviewed_automatic_recovery(login, directory, preview, before)
        key_at_review = recovery.identity.lstat()
        during = project_snapshot(login, directory, project)
        require(replace(during, home_paths=before.home_paths) == before,
                "leave the running installation untouched until the automatic backup is approved")
        session.send_keys(b"\x1b[B")
        session.screen(stage="settle the Charm upgrade selection")
        session.answer("")
        receipt = session.finish(timeout=150, capture=True)

    require(list(recovery.backup.parent.iterdir()) == [recovery.backup],
            "keep only the encrypted archive in the automatic backup folder")
    key_after = recovery.identity.lstat()
    require((key_after.st_dev, key_after.st_ino, key_after.st_mode, key_after.st_uid)
            == (key_at_review.st_dev, key_at_review.st_ino, key_at_review.st_mode, key_at_review.st_uid),
            "keep the original private recovery key after the automatic upgrade")
    check_encrypted_backup(recovery.backup, recovery.identity, original_compose, durable_roles(original), enrollment)
    with recovery.backup.open("rb") as archive:
        digest = file_digest(archive, "sha256").hexdigest()
    require(re.search(r"Backup SHA-256(?:[ \t]*:)?[ \t\n]+" + rendered_value_pattern(digest) + r"\b",
                      TERMINAL_CSI.sub("", receipt)) is not None,
            "report the exact lowercase SHA-256 of the stored automatic archive")
    check_upgraded_installation(login, directory, project, original, before, enrollment, fixture.upgrade_image,
                                saved_sending_off=True)


def exercise_upgrade(login, fixture, binary, directory, project, services, *, check_refusals, settle_route):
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
        exercise_guided_refusals(login, binary, directory, project, before, fixture.image, fixture.upgrade_image)
        with terminal(login, binary, "upgrade", "--directory", directory,
                      forbidden_output=(SIGN_IN_QUESTION,)) as session:
            keep_sending_off(session)
            session.expect(BACKUP_CHOICE, "offer an explicit unencrypted backup choice")
            session.answer("4")
            preview = review_active_upgrade(session,
                                            stage="show the default No choice after the unencrypted SSH preview")
            require("Backup parent" in preview
                    and re.search(r"\b(?:sensitive|private|secrets?|credentials)\b", preview, re.I),
                    "disclose the unencrypted backup parent and the sensitive-data warning")
            require_visible_value(preview, directory.parent, "unencrypted backup parent")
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
        settle_route(login, "verify the restored MCP HTTPS challenge and OAuth discovery after recreating MCP")
        # This fixture rewrote Compose and recreated MCP, even after restoring the recipe.
        before = project_snapshot(login, directory, project)
        approval = review_upgrade(login, binary, directory, project, fixture.image, fixture.upgrade_image, services,
                                  stage="review the guided upgrade after recreating MCP from the original recipe")
        require(project_snapshot(login, directory, project) == before,
                "review the restored installation without changing its files or running services")

    recovery = None
    encrypted_options = ()
    private_identities = ()
    if "event-delivery" in services:
        recovery = new_encrypted_recovery(login, root, "encrypted-recovery")
        unencrypted_approval = approval
        approval = prepare_encrypted_upgrade(login, fixture, binary, directory, project, services, before, recovery)
        encrypted_options = recovery.options()
        private_identities = (recovery.identity,)
        require(approval != unencrypted_approval, "bind encryption to a new upgrade approval")
    root_entries = set(root.iterdir())
    receipts = upgrade_command(
        login, binary, directory, "apply", "--approve", approval, *encrypted_options,
        expected="verified", stage=f"apply the reviewed {layout} upgrade without reconfirming sign-in", timeout=150,
        private_identities=private_identities,
    )
    receipt = receipts[-1]
    require(receipt.get("image") == fixture.upgrade_image, "report the verified target image")
    if recovery is not None:
        encrypted_backup = recovery.backup
        backup_receipts = [record for record in receipts if record.get("status") == "backedUp"]
        require(len(backup_receipts) == 1
                and backup_receipts[0].get("backup") == receipt.get("backup") == str(encrypted_backup),
                "report the encrypted backup path at creation and after verification")
        require(set(root.iterdir()) == root_entries and list(encrypted_backup.parent.iterdir()) == [encrypted_backup],
                "leave only the requested ciphertext and no plaintext staging artifacts")
        check_encrypted_backup(encrypted_backup, recovery.identity, original_compose, roles, enrollment)
        verification = upgrade_command(
            login, binary, None, "verify-backup", *encrypted_options, expected="verified",
            stage="verify the recovery archive through the installed CLI", private_identities=private_identities,
        )
        require(len(verification) == 1 and verification[0].get("backup") == str(encrypted_backup),
                "report the checked archive without a supplied installation directory")
    else:
        check_backup(root, receipt, original_compose, roles, enrollment)
    after = check_upgraded_installation(login, directory, project, original, before, enrollment, fixture.upgrade_image)
    current_plan, = upgrade_command(login, binary, directory, "plan", expected="current",
                                    stage=f"plan with the {layout} target already installed")
    require("requiresServerWideSignInConfirmation" not in current_plan,
            "omit the sign-in confirmation requirement for a current installation")
    require(project_snapshot(login, directory, project) == after, "read the current plan without downtime or changes")
    if check_refusals:
        review_same_image_chat_passkey_opt_in(login, binary, directory, project, fixture.upgrade_image)
    return recovery
