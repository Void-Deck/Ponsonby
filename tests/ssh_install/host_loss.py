# SPDX-License-Identifier: AGPL-3.0-only
"""Rehearse offline recovery after losing the original Docker engine and directory."""

from contextlib import contextmanager, nullcontext
import hashlib
import json
import os
from pathlib import Path
import re
from select import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
from time import monotonic, sleep, time_ns

sys.path.insert(0, str(Path(__file__).resolve().parent))
from restore import archive_snapshot
from recovery_interruption import PLUGIN, volume_creation_gate
from ssh_session import OUTPUT_LIMIT, RehearsalError, require, run, running

DOCKER = ["docker", "--host", "unix:///var/run/docker.sock"]
SHA256 = re.compile(r"[a-f0-9]{64}")
ATTEMPT = re.compile(r"[a-f0-9]{32}")
ENGINE_ID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")
VOLUME_OWNER_LABEL = "io.void-deck.ponsonby.replacement"
NAMESPACE_EXIT_TIMEOUT = 5
RECOVERY_STAGES = frozenset({
    "installation", "settings", "tools", "identity", "prerequisites", "images", "storage", "volumes",
    "inventory", "enrollment", "ciphertext", "archive", "archivedSettings", "archivedImage", "members",
    "approval", "progress", "applying", "completion", "engine", "target", "reservation", "files", "compose",
})
RECOVERY_REASONS = frozenset({
    "access", "missing", "invalid", "unavailable", "changed", "layout", "ledger", "key", "interrupted",
    "private", "directory", "quarantined", "checksum", "refused", "unknown",
})
SOCKET_VOLUME_OWNERS = {
    "mcp-socket": (62070, 62071),
    "sign-in-socket": (62070, 62072),
    "mail-link-sockets": (62073, 62070),
}

READ_VOLUME_FILES = """
import hashlib
import json
from pathlib import Path
import stat
import sys

entries = {}
for role, mount in json.loads(sys.argv[1]).items():
    root = Path(mount)
    for path in (root, *root.rglob("*")):
        info = path.lstat()
        digest = None
        if stat.S_ISREG(info.st_mode):
            with path.open("rb") as source:
                digest = hashlib.file_digest(source, "sha256").hexdigest()
        elif not stat.S_ISDIR(info.st_mode):
            raise ValueError("unexpected restored member type")
        key = str(Path(role) / path.relative_to(root))
        entries[key] = [info.st_mode, info.st_uid, info.st_gid, digest]
print(json.dumps(entries))
"""


def checksum(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def capture_backup(root, case, recovery, binary, image, directory, project):
    saved = root / case
    saved.mkdir(mode=0o700)
    offline_key = saved / "offline-key"
    offline_key.mkdir(mode=0o700)
    shutil.copy2(recovery.identity, offline_key / "identity")
    shutil.copy2(recovery.backup, saved / "backup.age")
    shutil.copy2(binary, saved / "ponsonby-setup")
    (saved / "expected.json").write_text(json.dumps({
        "digest": checksum(recovery.backup), "directory": str(directory),
        "image": image, "project": project,
    }))


def daemon_identity(stage, *, timeout=30):
    info = recovery_receipt(docker(["info", "--format", "json"], stage, timeout=timeout))
    # A successful formatted CLI exit can contain only client data or a suppressed server error.
    require(isinstance(info, dict) and not info.get("ServerErrors"), f"{stage} (no successful Docker server reply)")
    identity, data_root = info.get("ID"), info.get("DockerRootDir")
    require(isinstance(identity, str) and ENGINE_ID.fullmatch(identity) and identity != "00000000-0000-0000-0000-000000000000"
            and isinstance(data_root, str) and Path(data_root).is_absolute(),
            f"{stage} (missing complete Docker engine identity)")
    return identity, data_root


def save_matching_images(root, *images):
    identity, _ = daemon_identity("record the original Docker engine identity")
    (root / "source-engine").write_text(identity, encoding="ascii")
    archive = root / "images.tar"
    with archive.open("xb") as output:
        os.fchmod(output.fileno(), 0o600)
        result = subprocess.run([*DOCKER, "image", "save", *images], stdout=output,
                                stderr=subprocess.DEVNULL, timeout=150)
    require(result.returncode == 0 and archive.stat().st_size > 0, "retain both exact trusted fixture images")


def docker(args, stage, *, data=None, timeout=30):
    return run([*DOCKER, *args], stage, data=data, timeout=timeout)


def objects(kind):
    options = ["--all"] if kind in {"container", "image"} else []
    return set(docker([kind, "ls", "--quiet", *options],
                      "read the replacement engine inventory").splitlines())


def recovery_arguments(operator, saved, target, operation, *, digest=None, identity=None, approval=None, backup=None):
    expected = json.loads((saved / "expected.json").read_bytes())
    identity = identity or saved / "offline-key" / "identity"
    argv = [*operator, "sudo", "-n", saved / "ponsonby-setup", "recover", operation, "--directory", target,
            "--backup-file", backup or saved / "backup.age", "--recovery-identity", identity,
            "--backup-sha256", digest or expected["digest"]]
    if approval is not None:
        argv.extend(["--approve", approval])
    return argv, expected, identity


def require_private_output(saved, identity, output):
    from recovery_accounts import recovery_account_canaries

    require(len(output) <= OUTPUT_LIMIT, "bound the recovery command output")
    secrets = (b"AGE-SECRET-KEY-", os.fsencode(identity),
               *recovery_account_canaries(saved.parent / "mailbox-clients.json"))
    require(all(secret not in output for secret in secrets), "keep recovery keys and private data out of output")


def recovery_failure(record):
    if not isinstance(record, dict) or record.get("status") != "error":
        return "unclassified receipt"
    stage, reason = record.get("stage"), record.get("reason")
    safe_stage = stage if isinstance(stage, str) and stage in RECOVERY_STAGES else "unknown"
    safe_reason = reason if isinstance(reason, str) and reason in RECOVERY_REASONS else "unknown"
    return f"{safe_stage}/{safe_reason}"


def recovery_receipt(stdout):
    try:
        return json.loads(stdout)
    except (UnicodeError, ValueError, RecursionError):
        return None


def recovery_command(operator, saved, target, operation, stage, *, status, digest=None, identity=None, approval=None,
                     backup=None):
    argv, expected, identity = recovery_arguments(operator, saved, target, operation, digest=digest, identity=identity,
                                                 approval=approval, backup=backup)
    try:
        result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=150)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RehearsalError(f"{stage} ({type(error).__name__})") from None
    require_private_output(saved, identity, result.stdout + result.stderr)
    record = recovery_receipt(result.stdout)
    outcome = f"{stage} (exit {result.returncode}, {recovery_failure(record)})"
    if status == "error":
        require(result.returncode > 0 and isinstance(record, dict) and record.get("status") == "error", outcome)
        return record
    require(result.returncode == 0 and isinstance(record, dict) and record.get("status") == status
            and record.get("directory") == str(target) and record.get("project") == expected["project"]
            and record.get("image") == expected["image"] and record.get("backupDigest") == expected["digest"], outcome)
    return record


def prepare_case(root, case, *, destination="installation"):
    saved = root / case
    expected = json.loads((saved / "expected.json").read_bytes())
    require(not Path(expected["directory"]).exists(), "remove the original installation directory before recovery")
    require(checksum(saved / "backup.age") == expected["digest"], "match the separately recorded archive checksum")
    target = saved / destination
    compose, archived = archive_snapshot(saved / "backup.age", saved / "offline-key" / "identity")
    recipe = json.loads(docker(
        ["compose", "--project-directory", target.parent, "--project-name", expected["project"],
         "-f", "-", "--profile", "*", "config", "--format", "json"],
        "read the archived Compose settings", data=compose))
    require({service["image"] for service in recipe["services"].values()} == {expected["image"]},
            "find only the trusted image in the original Compose recipe")
    prepare_networks(recipe)
    roles = {path for path in archived if "/" not in path}
    require(roles and roles <= recipe["volumes"].keys(), "identify all archived durable roles in the original recipe")
    volumes = {role: settings["name"] for role, settings in recipe["volumes"].items()}
    require(len(set(volumes.values())) == len(volumes), "find distinct named volumes for the archived wizard project")
    target.mkdir(mode=0o700)
    os.chown(target, root.stat().st_uid, root.stat().st_gid)
    return saved, target, compose, archived, volumes


def prepare_networks(recipe):
    event_networks = set(recipe["services"].get("event-delivery", {}).get("networks", {}))
    present = docker(["network", "ls", "--format", "{{.Name}}"], "list replacement networks").decode().splitlines()
    for role, network in sorted(recipe["networks"].items()):
        if not network.get("external"):
            continue
        name = network["name"]
        internal = role not in event_networks
        if name not in present:
            options = ["--internal"] if internal else ["--opt", "com.docker.network.bridge.enable_ip_masquerade=false"]
            docker(["network", "create", "--driver", "bridge", *options, name], "prepare a replacement bridge")
        [record] = json.loads(docker(["network", "inspect", name], "inspect the replacement bridge"))
        require(record["Name"] == name and record["Driver"] == "bridge" and record["Scope"] == "local"
                and record["Internal"] is internal and not record["Containers"],
                "match the required local bridge type and keep it empty before recovery")
    for family in ("-4", "-6"):
        routes = run(["ip", family, "route", "show", "default"], "check routes in the isolated replacement host")
        require(not routes.strip(), "keep the replacement host isolated from external networks")


def require_empty_target(target, expected_volumes=()):
    require(not list(target.iterdir()) and not objects("container")
            and objects("volume") == set(expected_volumes),
            "preserve the replacement directory and Docker inventory before approval")


def verify_restored_volumes(engine, volumes, archived):
    roles = {path for path in archived if "/" not in path}
    require(set(volumes) == roles | SOCKET_VOLUME_OWNERS.keys() and not roles & SOCKET_VOLUME_OWNERS.keys(),
            "identify the durable and three private socket volumes in the clean wizard recipe")
    require(objects("volume") == {name.encode() for name in volumes.values()},
            "restore exactly the wizard's durable and socket volumes")
    inspections = json.loads(docker(["volume", "inspect", *volumes.values()], "inspect recovered named volumes"))
    mounts = {}
    by_name = {item["Name"]: item for item in inspections}
    for role, name in volumes.items():
        item = by_name[name]
        mount = engine / "volumes" / name / "_data"
        require(item["Driver"] == "local" and Path(item["Mountpoint"]).resolve() == mount,
                "locate each recovered volume in the separate Docker root")
        mounts[role] = str(mount)
    observed = json.loads(run([sys.executable, "-I", "-B", "-c", READ_VOLUME_FILES, json.dumps(mounts)],
                              "read metadata and hashes from all recovered wizard volumes"))
    sockets = {path: observed.pop(path) for path in tuple(observed)
               if path.partition("/")[0] in SOCKET_VOLUME_OWNERS}
    expected_sockets = {role: [stat.S_IFDIR | 0o2750, uid, gid, None]
                        for role, (uid, gid) in SOCKET_VOLUME_OWNERS.items()}
    require(sockets == expected_sockets, "restore three empty socket volumes with their private owners and mode")
    require(observed == archived, "match all archived durable paths, permissions, ownership and file bytes")


def verify_rejected_inputs(operator, saved, target, trusted_digest):
    recovery_command(operator, saved, target, "plan", "refuse recovery without the identity file", status="error",
                     identity=saved / "offline-key" / "missing-identity")
    require_empty_target(target)
    target.chmod(0o755)
    try:
        failure = recovery_command(operator, saved, target, "plan", "refuse a target with public access", status="error")
        require(failure.get("stage") == "installation" and failure.get("reason") == "directory",
                "classify the refusal of a nonprivate target directory")
        require_empty_target(target)
        require(stat.S_IMODE(target.stat().st_mode) == 0o755, "leave the rejected directory mode unchanged")
    finally:
        target.chmod(0o700)
    archive = saved / "backup.age"
    protected_ciphertext = archive.read_bytes()
    require(len(protected_ciphertext) > 1, "use a real nonempty encrypted upgrade backup")
    damaged = protected_ciphertext[:-1] + bytes([protected_ciphertext[-1] ^ 1])
    for name, contents in (("damaged.age", damaged), ("truncated.age", protected_ciphertext[:-1])):
        candidate = saved / name
        with candidate.open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            os.fchown(stream.fileno(), target.stat().st_uid, target.stat().st_gid)
            stream.write(contents)
        try:
            failure = recovery_command(operator, saved, target, "plan", "check changed ciphertext against its saved checksum",
                                       status="error", backup=candidate, digest=trusted_digest)
            require(failure.get("stage") == "ciphertext" and failure.get("reason") == "checksum",
                    "classify actual changed ciphertext as a checksum mismatch")
            require_empty_target(target)
            damaged_digest = hashlib.sha256(contents).hexdigest()
            recovery_command(operator, saved, target, "plan", "reject malformed ciphertext even with its own exact checksum",
                             status="error", backup=candidate, digest=damaged_digest)
            require_empty_target(target)
            require(checksum(candidate) == damaged_digest and checksum(archive) == trusted_digest,
                    "preserve the original and changed ciphertext inputs")
        finally:
            candidate.unlink()


def verify_recovery(root, engine, operator):
    from recovery_accounts import verify_recovered_accounts

    saved, target, compose, archived, volumes = prepare_case(root, "clean")
    drafts, draft_target, _, draft_entries, _ = prepare_case(root, "drafts")
    require(sum(path.endswith("/outbox-ledger.sqlite") for path in draft_entries) == 2,
            "exercise a genuine upgrade archive with two unproven draft ledgers")

    require_empty_target(target)
    recovery_command(operator, saved, target, "plan", "refuse recovery without the matching image", status="error")
    require_empty_target(target)
    docker(["image", "load", "--input", root / "images.tar"], "preload the two matching trusted images", timeout=150)
    for candidate in (saved, drafts):
        image = json.loads((candidate / "expected.json").read_bytes())["image"]
        observed = docker(["image", "inspect", "--format", "{{.Id}}", image], "verify the preloaded image by exact ID")
        require(observed.strip() == image.encode(), "preload each independently matching installer image")

    failure = recovery_command(operator, drafts, draft_target, "plan", "refuse recovery of unproven draft ledgers",
                               status="error")
    require(failure.get("stage") == "archive" and failure.get("reason") == "ledger",
            "classify the refusal as unproven archived draft history")
    require_empty_target(draft_target)
    wrong_key = saved / "offline-key" / "other-identity"
    run([*operator, "age-keygen", "-pq=false", "-o", wrong_key], "create a separate wrong recovery identity")
    recovery_command(operator, saved, target, "plan", "refuse to plan with the wrong recovery key",
                     status="error", identity=wrong_key)
    trusted_digest = json.loads((saved / "expected.json").read_bytes())["digest"]
    verify_rejected_inputs(operator, saved, target, trusted_digest)
    wrong_digest = ("0" if trusted_digest[0] != "0" else "1") + trusted_digest[1:]
    recovery_command(operator, saved, target, "plan", "refuse to plan with the wrong trusted digest",
                     status="error", digest=wrong_digest)
    require_empty_target(target)

    plan = recovery_command(operator, saved, target, "plan", "plan an offline recovery for operator review", status="ready")
    approval = plan.get("approval")
    require(isinstance(approval, str) and SHA256.fullmatch(approval), "bind recovery to a reviewable approval")
    require_empty_target(target)
    print("Reviewed recovery from the intact backup on the second fresh engine.", flush=True)
    wrong_approval = ("0" if approval[0] != "0" else "1") + approval[1:]
    recovery_command(operator, saved, target, "apply", "refuse to apply with an unrelated approval",
                     status="error", approval=wrong_approval)
    require_empty_target(target)
    recovery_command(operator, saved, target, "apply", "refuse to apply with the wrong recovery key",
                     status="error", approval=approval, identity=wrong_key)
    require_empty_target(target)
    recovery_command(operator, saved, target, "apply", "refuse to apply with the wrong trusted digest",
                     status="error", approval=approval, digest=wrong_digest)
    require_empty_target(target)
    existing_file = target / "existing"
    contents = b"keep replacement host data\n"
    existing_file.write_bytes(contents)
    os.chown(existing_file, root.stat().st_uid, root.stat().st_gid)
    recovery_command(operator, saved, target, "apply", "refuse to replace an existing installation file",
                     status="error", approval=approval)
    require(set(target.iterdir()) == {existing_file} and existing_file.read_bytes() == contents
            and not objects("container") and not objects("volume"), "preserve pre-existing installation data")
    existing_file.unlink()

    existing_volume = volumes["sessions"]
    docker(["volume", "create", existing_volume], "create an occupied target volume as a refusal control")
    try:
        existing_mount = engine / "volumes" / existing_volume / "_data"
        volume_witness = existing_mount / "existing"
        volume_witness.write_bytes(contents)
        existing_inode = volume_witness.stat().st_ino
        recovery_command(operator, saved, target, "apply", "refuse to replace an existing named volume",
                         status="error", approval=approval)
        require_empty_target(target, [existing_volume.encode()])
        require(volume_witness.read_bytes() == contents and volume_witness.stat().st_ino == existing_inode,
                "preserve existing volume contents and identity")
    finally:
        docker(["volume", "rm", existing_volume], "remove only the pre-existing volume fixture")
    plan = recovery_command(operator, saved, target, "plan", "review the empty target again", status="ready")
    require_empty_target(target)
    private_paths = {path.relative_to(saved) for path in saved.rglob("*")}
    start = time_ns()
    recovery_command(operator, saved, target, "apply", "restore the reviewed backup to the fresh host",
                     status="recovered", approval=plan["approval"])
    require(not objects("container"), "leave every recovered service stopped without creating containers")
    checked = time_ns()
    since, until = (f"{value // 1_000_000_000}.{value % 1_000_000_000:09}" for value in (start, checked))
    events = docker(["events", "--since", since, "--until", until, "--filter", "type=container",
                     "--filter", "event=start", "--filter", "label=com.docker.compose.service"],
                    "read service start events during recovery", timeout=15)
    require(not events.strip(), "leave the services stopped throughout recovery")
    installation = target / "compose.yaml"
    info = installation.lstat()
    require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
            and info.st_uid == root.stat().st_uid and installation.read_bytes() == compose,
            "restore the exact private original Compose configuration for its operator")
    verify_restored_volumes(engine, volumes, archived)
    current_paths = {path.relative_to(saved) for path in saved.rglob("*")}
    require(current_paths == private_paths | {Path("installation/compose.yaml")}
            and checksum(saved / "backup.age") == trusted_digest,
            "leave the encrypted input intact and no other recovery files in the operator directory")
    expected = json.loads((saved / "expected.json").read_bytes())
    durable_volumes = {role: name for role, name in volumes.items() if role not in SOCKET_VOLUME_OWNERS}
    verify_recovered_accounts(target, expected["project"], expected["image"], durable_volumes,
                              root / "mailbox-clients.json")
    require(not objects("container") and objects("volume") == {name.encode() for name in volumes.values()},
            "leave the recovered services stopped and remove the isolated mailbox probe")


def file_identity(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "inspect a private regular recovery receipt or input")
    return info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, checksum(path)


def interrupted_installation(target, engine, volume):
    require(not objects("container") and objects("volume") == {volume.encode()},
            "observe exactly the first written volume and no service containers after interruption")
    entries = set(target.iterdir())
    marker = target / ".ponsonby-recovering"
    require(marker in entries and target / "compose.yaml" not in entries, "retain quarantine without publishing Compose")
    marker_identity = file_identity(marker)
    require(stat.S_IMODE(marker_identity[2]) == 0o600 and marker_identity[3] in {0, target.stat().st_uid},
            "retain a private recovery marker under its expected owner")
    record = json.loads(marker.read_bytes())
    attempt = record.get("attempt") if isinstance(record, dict) else None
    require(isinstance(attempt, str) and ATTEMPT.fullmatch(attempt), "identify the interrupted recovery attempt")
    [inspected] = json.loads(docker(["volume", "inspect", volume], "inspect the interrupted recovery volume"))
    mount = engine / "volumes" / volume / "_data"
    require(inspected.get("Name") == volume and inspected.get("Driver") == "local"
            and inspected.get("Mountpoint") == str(mount) and inspected.get("Labels", {}).get(VOLUME_OWNER_LABEL) == attempt,
            "bind the witnessed volume to the exact interrupted attempt")
    locations = [(info.st_dev, info.st_ino) for info in (mount.parent.lstat(), mount.lstat())]
    volume_contents = run([sys.executable, "-I", "-B", "-c", READ_VOLUME_FILES, json.dumps({"volume": str(mount)})],
                          "read only hashes and metadata from the interrupted volume")
    return entries, marker_identity, inspected, locations, volume_contents


def wait_for_owned_volume(process, gate, saved, identity):
    deadline = monotonic() + 60
    while process.poll() is None:
        remaining = deadline - monotonic()
        require(remaining > 0, "hold the recovery process after the daemon committed its first owned volume (deadline)")
        if gate.reached.wait(timeout=min(0.1, remaining)) and process.poll() is None:
            return
    report_early_apply_exit(process, saved, identity)


def report_early_apply_exit(process, saved, identity):
    stdout, stderr = process.communicate(timeout=5)
    require_private_output(saved, identity, stdout + stderr)
    outcome = recovery_failure(recovery_receipt(stdout))
    raise RehearsalError(f"interrupted apply exited before the volume gate (exit {process.returncode}, {outcome})")


@contextmanager
def interruption_process(argv, saved, identity):
    # Keeping /proc mounted by this namespace preserves the reviewed mount identity and our view of the child PID.
    command = ["/usr/bin/unshare", "--pid", "--fork", *argv]
    with running(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
        wrapper = Path("/proc") / str(process.pid)
        children = wrapper / "task" / str(process.pid) / "children"
        deadline = monotonic() + NAMESPACE_EXIT_TIMEOUT
        while process.poll() is None:
            try:
                reported = children.read_text().split()
            except FileNotFoundError:
                if process.poll() is not None:
                    report_early_apply_exit(process, saved, identity)
                raise RehearsalError("read the interruption supervisor's children from procfs") from None
            if reported:
                break
            require(monotonic() < deadline, "find the interruption supervisor's child")
            sleep(0.01)
        else:
            report_early_apply_exit(process, saved, identity)
        require(len(reported) == 1 and re.fullmatch(r"[1-9][0-9]{0,9}", reported[0]),
                "identify the interruption supervisor's sole child")
        init_pid = int(reported[0])
        init = os.pidfd_open(init_pid)
        try:
            proc = Path("/proc") / str(init_pid)
            status = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines() if ":" in line)
            require(status["PPid"].strip() == str(process.pid) and status["NSpid"].split() == [str(init_pid), "1"],
                    "bind the exit descriptor to the supervisor's exact namespace init")
            require(os.readlink(proc / "ns/pid") == os.readlink(wrapper / "ns/pid_for_children"),
                    "use the exact PID namespace created by the interruption supervisor")
            require(os.readlink(proc / "ns/mnt") == os.readlink("/proc/self/ns/mnt"),
                    "retain the reviewed mount namespace in the interruption process")
            try:
                yield process, init
            finally:
                if not select([init], [], [], 0)[0]:
                    try:
                        signal.pidfd_send_signal(init, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    require(select([init], [], [], NAMESPACE_EXIT_TIMEOUT)[0], "stop the recovery namespace before cleanup")
        finally:
            os.close(init)


def verify_interruption(root, engine, operator, gate):
    saved, target, _, _, volumes = prepare_case(root, "clean", destination="installation-interrupted")
    docker(["image", "load", "--input", root / "images.tar"], "preload the matching trusted image", timeout=150)
    plan = recovery_command(operator, saved, target, "plan", "review recovery before the interruption", status="ready")
    approval = plan.get("approval")
    require(isinstance(approval, str) and SHA256.fullmatch(approval), "obtain an approval for the interruption fixture")
    require_empty_target(target)
    argv, _, identity = recovery_arguments(operator, saved, target, "apply", approval=approval)
    inputs = (identity, saved / "backup.age", saved / "expected.json", saved / "ponsonby-setup")
    input_identities = [file_identity(path) for path in inputs]
    gate.names = frozenset(volumes.values())
    print("Reviewed the interruption plan. Applying with the same mount namespace.", flush=True)
    with interruption_process(argv, saved, identity) as (process, init):
        wait_for_owned_volume(process, gate, saved, identity)
        deadline = monotonic() + NAMESPACE_EXIT_TIMEOUT
        before = interrupted_installation(target, engine, gate.name)
        require(process.poll() is None and not select([init], [], [], 0)[0] and monotonic() < deadline,
                "interrupt a live recovery while the committed volume response is held")
        print("Observed the committed recovery volume and matching private marker. Interrupting apply.", flush=True)
        signal.pidfd_send_signal(init, signal.SIGKILL)
        remaining = deadline - monotonic()
        require(remaining > 0 and select([init], [], [], remaining)[0],
                "confirm kernel termination of the recovery namespace before releasing Docker")
        stdout, stderr = process.communicate(timeout=max(0, deadline - monotonic()))
        require_private_output(saved, identity, stdout + stderr)
        require(process.returncode != 0 and not stdout.strip(),
                "observe a forced interruption without a completed recovery receipt")
    gate.release.set()
    require(interrupted_installation(target, engine, gate.name) == before,
            "retain the exact volume identity, data and marker after the interruption")
    for operation in ("plan", "apply"):
        failure = recovery_command(operator, saved, target, operation, "refuse to reopen interrupted recovery",
                                   status="error", approval=approval if operation == "apply" else None)
        require(failure.get("stage") == "installation" and failure.get("reason") == "quarantined",
                "report quarantine when recovery is repeated against partial state")
        require(interrupted_installation(target, engine, gate.name) == before,
                "leave quarantined volume identity, data and marker unchanged after refusing another command")
    require([file_identity(path) for path in inputs] == input_identities, "preserve all original recovery inputs")


def read_engine_directory(engine):
    require(engine.parent == Path("/var/lib") and re.fullmatch(r"ponsonby-host-loss\.[A-Za-z0-9]{8}", engine.name),
            "scope the replacement daemon to the assigned data directory")
    for directory in (engine, *engine.parents):
        info = directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                "require an entirely root-owned path to the replacement Docker data root")


def engine_startup_failure(log, status):
    start = max(0, os.fstat(log.fileno()).st_size - OUTPUT_LIMIT)
    tail = os.pread(log.fileno(), OUTPUT_LIMIT, start).lower()
    for marker, issue in ((b"failed to mount overlay", "overlay storage"), (b"failed to setup cgroup", "cgroup setup"),
                          (b"failed to start containerd", "containerd startup"),
                          (b"authorization plugin", "authorization plugin startup"),
                          (b"error initializing network", "network setup")):
        if marker in tail:
            return RehearsalError(f"start the replacement Docker daemon ({status}, {issue})")
    return RehearsalError(f"start the replacement Docker daemon ({status})")


def wait_for_replacement_engine(daemon, log, engine, source_identity):
    deadline = monotonic() + 45
    waiting = "no Docker server reply"
    while (remaining := deadline - monotonic()) > 0:
        status = daemon.poll()
        if status is not None:
            raise engine_startup_failure(log, f"exit {status}")
        try:
            identity, data_root = daemon_identity("query the replacement engine", timeout=min(3, remaining))
        except RehearsalError as error:
            waiting = str(error)
            sleep(0.25)
            continue
        require(identity != source_identity, "refuse the original Docker engine identity on the replacement socket")
        require(data_root == str(engine), "refuse a Docker data root other than the assigned fresh directory")
        return
    raise engine_startup_failure(log, f"deadline, {waiting}")


def run_replacement_daemon(root, engine, case):
    require(os.getpid() == 1 and os.geteuid() == 0 and {name for _, name in socket.if_nameindex()} == {"lo"},
            "run the replacement engine only in private PID and network namespaces")
    require(root.parent == Path("/tmp") and root.name.startswith("ponsonby-replacement-")
            and stat.S_IMODE(root.stat().st_mode) == 0o700 and root.stat().st_uid != 0,
            "use a private operator-owned directory for recovery inputs")
    read_engine_directory(engine)
    require(not list(engine.iterdir()), "use a new private directory for Docker data")
    # Mask the original socket and containerd control socket before starting the second daemon.
    run(["mount", "-t", "tmpfs", "-o", "mode=0755,nosuid,nodev", "tmpfs", "/run"], "isolate Docker runtime sockets")
    run(["ip", "link", "set", "lo", "up"], "enable only loopback before starting the replacement engine")
    home = Path("/run/ponsonby-home")
    home.mkdir(mode=0o700)
    os.environ["HOME"] = str(home)
    config = Path("/run/ponsonby-engine.json")
    config.write_text("{}")
    command = [
        "dockerd", "--config-file", config, "--data-root", engine, "--exec-root", "/run/ponsonby-engine",
        "--pidfile", "/run/ponsonby-engine.pid", "--host", DOCKER[-1], "--storage-driver", "overlay2",
        "--bridge", "none", "--iptables=false", "--ip6tables=false", "--ip-masq=false",
        "--exec-opt", "native.cgroupdriver=cgroupfs",
    ]
    require(case in {"interruption", "success"}, "select a named recovery rehearsal case")
    plugin = nullcontext()
    if case == "interruption":
        plugin = volume_creation_gate()
        command.extend(["--authorization-plugin", PLUGIN])
    owner = root.stat()
    operator = ["setpriv", "--reuid", str(owner.st_uid), "--regid", str(owner.st_gid), "--init-groups",
                "env", f"HOME={root}"]
    with plugin as gate, Path("/run/ponsonby-engine.log").open("x+b") as log:
        os.fchmod(log.fileno(), 0o600)
        with running(command, stdin=subprocess.DEVNULL, stdout=log, stderr=log) as daemon:
            wait_for_replacement_engine(daemon, log, engine, (root / "source-engine").read_text(encoding="ascii"))
            require(not objects("image") and not objects("volume") and not objects("container"),
                    "start with an empty independent Docker data root")
            docker(["compose", "version"], "resolve the system Compose plugin inside the replacement host")
            elevated = run([*operator, "sudo", "-n", "/usr/bin/id", "-u"],
                           "verify sudo for the fixture operator inside the replacement host")
            require(elevated.strip() == b"0", "run installer recovery with the operator's sudo identity")
            if gate is None:
                verify_recovery(root, engine, operator)
            else:
                verify_interruption(root, engine, operator, gate)


def run_replacement_case(root, case):
    engine = Path(os.fsdecode(run(["/usr/bin/sudo", "-n", "/usr/bin/mktemp", "-d", "/var/lib/ponsonby-host-loss.XXXXXXXX"],
                                  "allocate a root-owned replacement Docker data directory").strip()))
    read_engine_directory(engine)
    command = [
        "/usr/bin/sudo", "-n", "/usr/bin/unshare", "--mount", "--propagation", "private", "--net", "--pid", "--fork",
        "--kill-child=SIGKILL", "--mount-proc", "/usr/bin/env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
        "/usr/bin/python3", "-I", "-B", str(Path(__file__).resolve()), str(root), str(engine), case,
    ]
    passed = False
    try:
        with running(command, stdin=subprocess.DEVNULL, start_new_session=True) as process:
            try:
                passed = process.wait(timeout=420) == 0
            except subprocess.TimeoutExpired:
                print(f"Replacement-host {case} case exceeded its deadline.", file=sys.stderr, flush=True)
    finally:
        run(["/usr/bin/sudo", "-n", "/usr/bin/rm", "--recursive", "--force", "--one-file-system", "--", engine],
            "remove only the assigned disposable Docker data root", timeout=60)
        require(not engine.exists(), "confirm cleanup of the isolated Docker engine files")
    return passed


def replacement_host(root):
    cases = (
        ("interruption", "Interrupted recovery retained quarantine and refused both follow-up commands."),
        ("success", "Recovered both fictional mailboxes on a fresh Docker engine and left services stopped."),
    )
    failures = []
    for case, completed in cases:
        if run_replacement_case(root, case):
            print(completed, flush=True)
        else:
            failures.append(case)
    require(not failures, f"complete both replacement-host cases ({', '.join(failures)} failed)")


def interrupted(_signal, _frame):
    raise RehearsalError("replacement-host recovery interrupted")


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        run_replacement_daemon(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3])
    except RehearsalError as error:
        print(f"Replacement-host rehearsal failed at {error}.", file=sys.stderr)
        sys.exit(1)
    except Exception as error:
        print(f"Replacement-host rehearsal stopped ({type(error).__name__}).", file=sys.stderr)
        sys.exit(1)
