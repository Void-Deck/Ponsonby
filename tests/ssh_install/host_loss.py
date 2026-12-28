# SPDX-License-Identifier: AGPL-3.0-only
"""Rehearse offline recovery after losing the original Docker engine and directory."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
from time import monotonic, sleep, time_ns

sys.path.insert(0, str(Path(__file__).resolve().parent))
from restore import archive_snapshot
from ssh_session import OUTPUT_LIMIT, RehearsalError, require, run, running

DOCKER = ["docker", "--host", "unix:///var/run/docker.sock"]
SHA256 = re.compile(r"[a-f0-9]{64}")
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


def daemon_id():
    return run([*DOCKER, "info", "--format", "{{.ID}}"], "identify the selected Docker engine").strip()


def save_matching_images(root, *images):
    identity = daemon_id()
    require(identity, "record the original Docker engine identity")
    (root / "source-engine").write_bytes(identity)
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


def recovery_command(operator, saved, target, operation, stage, *, status, digest=None, identity=None, approval=None):
    from recovery_accounts import recovery_account_canaries

    expected = json.loads((saved / "expected.json").read_bytes())
    identity = identity or saved / "offline-key" / "identity"
    argv = [*operator, "sudo", "-n", saved / "ponsonby-setup", "recover", operation, "--directory", target,
            "--backup-file", saved / "backup.age", "--recovery-identity", identity,
            "--backup-sha256", digest or expected["digest"]]
    if approval is not None:
        argv.extend(["--approve", approval])
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=150)
    output = result.stdout + result.stderr
    require(len(output) <= OUTPUT_LIMIT, "bound the recovery command output")
    secrets = (b"AGE-SECRET-KEY-", os.fsencode(identity),
               *recovery_account_canaries(saved.parent / "mailbox-clients.json"))
    require(all(secret not in output for secret in secrets), "keep recovery keys and private data out of output")
    require(result.returncode > 0 if status == "error" else result.returncode == 0,
            f"{stage} (exit {result.returncode})")
    try:
        record = json.loads(result.stdout)
    except (UnicodeError, ValueError):
        raise RehearsalError(f"{stage} (invalid recovery machine receipt)") from None
    if status == "error":
        require(isinstance(record, dict) and record.get("status") == "error", stage)
        return record
    require(isinstance(record, dict) and record.get("status") == status
            and record.get("directory") == str(target) and record.get("project") == expected["project"]
            and record.get("image") == expected["image"] and record.get("backupDigest") == expected["digest"], stage)
    return record


def prepare_case(root, case):
    saved = root / case
    expected = json.loads((saved / "expected.json").read_bytes())
    require(not Path(expected["directory"]).exists(), "remove the original installation directory before recovery")
    require(checksum(saved / "backup.age") == expected["digest"], "match the separately recorded archive checksum")
    target = saved / "installation"
    compose, archived = archive_snapshot(saved / "backup.age", saved / "offline-key" / "identity")
    recipe = json.loads(docker(
        ["compose", "--project-directory", target.parent, "--project-name", expected["project"],
         "-f", "-", "--profile", "*", "config", "--format", "json"],
        "read the archived Compose settings", data=compose))
    require({service["image"] for service in recipe["services"].values()} == {expected["image"]},
            "find only the trusted image in the original Compose recipe")
    external_names = {network["name"] for network in recipe["networks"].values() if network.get("external")}
    present = docker(["network", "ls", "--format", "{{.Name}}"], "list replacement networks").decode().splitlines()
    for name in sorted(external_names - set(present)):
        docker(["network", "create", "--internal", name], "prepare a required isolated external network")
    roles = {path for path in archived if "/" not in path}
    require(roles and roles <= recipe["volumes"].keys(), "identify all archived durable roles in the original recipe")
    volumes = {role: settings["name"] for role, settings in recipe["volumes"].items()}
    require(len(set(volumes.values())) == len(volumes), "find distinct named volumes for the archived wizard project")
    target.mkdir(mode=0o700)
    os.chown(target, root.stat().st_uid, root.stat().st_gid)
    return saved, target, compose, archived, volumes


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
    wrong_digest = ("0" if trusted_digest[0] != "0" else "1") + trusted_digest[1:]
    recovery_command(operator, saved, target, "plan", "refuse to plan with the wrong trusted digest",
                     status="error", digest=wrong_digest)
    require_empty_target(target)

    plan = recovery_command(operator, saved, target, "plan", "plan an offline recovery for operator review", status="ready")
    approval = plan.get("approval")
    require(isinstance(approval, str) and SHA256.fullmatch(approval), "bind recovery to a reviewable approval")
    require_empty_target(target)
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
                          (b"error initializing network", "network setup")):
        if marker in tail:
            return RehearsalError(f"start the replacement Docker daemon ({status}, {issue})")
    return RehearsalError(f"start the replacement Docker daemon ({status})")


def run_replacement_daemon(root, engine):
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
    config = Path("/run/ponsonby-engine.json")
    config.write_text("{}")
    command = [
        "dockerd", "--config-file", config, "--data-root", engine, "--exec-root", "/run/ponsonby-engine",
        "--pidfile", "/run/ponsonby-engine.pid", "--host", DOCKER[-1], "--storage-driver", "overlay2",
        "--bridge", "none", "--iptables=false", "--ip6tables=false", "--ip-masq=false",
        "--exec-opt", "native.cgroupdriver=cgroupfs",
    ]
    owner = root.stat()
    operator = ["setpriv", "--reuid", str(owner.st_uid), "--regid", str(owner.st_gid), "--init-groups",
                "env", f"HOME={root}"]
    with Path("/run/ponsonby-engine.log").open("x+b") as log:
        os.fchmod(log.fileno(), 0o600)
        with running(command, stdin=subprocess.DEVNULL, stdout=log, stderr=log) as daemon:
            deadline = monotonic() + 45
            while monotonic() < deadline:
                status = daemon.poll()
                if status is not None:
                    raise engine_startup_failure(log, f"exit {status}")
                try:
                    identity = run([*DOCKER, "info", "--format", "{{.ID}}"], "query the replacement engine", timeout=3).strip()
                except RehearsalError:
                    sleep(0.25)
                    continue
                break
            else:
                raise engine_startup_failure(log, "deadline")
            require(identity and identity != (root / "source-engine").read_bytes(),
                    "use a genuinely different Docker engine")
            docker_root = docker(["info", "--format", "{{.DockerRootDir}}"], "read back the replacement Docker data root")
            require(docker_root.strip() == os.fsencode(engine) and not objects("image")
                    and not objects("volume") and not objects("container"),
                    "start with an empty independent Docker data root")
            verify_recovery(root, engine, operator)


def replacement_host(root):
    engine = Path(os.fsdecode(run(["/usr/bin/sudo", "-n", "/usr/bin/mktemp", "-d", "/var/lib/ponsonby-host-loss.XXXXXXXX"],
                                  "allocate a root-owned replacement Docker data directory").strip()))
    read_engine_directory(engine)
    command = [
        "/usr/bin/sudo", "-n", "/usr/bin/unshare", "--mount", "--propagation", "private", "--net", "--pid", "--fork",
        "--kill-child=SIGKILL", "--mount-proc", "/usr/bin/env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
        "/usr/bin/python3", "-I", "-B", str(Path(__file__).resolve()), str(root), str(engine),
    ]
    try:
        with running(command, stdin=subprocess.DEVNULL, start_new_session=True) as process:
            require(process.wait(timeout=420) == 0, "complete the separate replacement-host recovery")
    finally:
        run(["/usr/bin/sudo", "-n", "/usr/bin/rm", "--recursive", "--force", "--one-file-system", "--", engine],
            "remove only the assigned disposable Docker data root", timeout=60)
        require(not engine.exists(), "confirm cleanup of the isolated Docker engine files")
    print("Recovered both fictional mailboxes on a fresh Docker engine and left services stopped.", flush=True)


def interrupted(_signal, _frame):
    raise RehearsalError("replacement-host recovery interrupted")


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        run_replacement_daemon(Path(sys.argv[1]), Path(sys.argv[2]))
    except RehearsalError as error:
        print(f"Replacement-host rehearsal failed at {error}.", file=sys.stderr)
        sys.exit(1)
    except Exception as error:
        print(f"Replacement-host rehearsal stopped ({type(error).__name__}).", file=sys.stderr)
        sys.exit(1)
