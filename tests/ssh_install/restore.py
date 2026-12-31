# SPDX-License-Identifier: AGPL-3.0-only
"""Restore the original encrypted backup of the disposable event-enabled installation."""

import io
from hashlib import file_digest
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
from tempfile import TemporaryDirectory
from time import time_ns

from ssh_session import OUTPUT_LIMIT, RehearsalError, idle_installation, require, run, running, terminal
from upgrade import (
    APPROVAL, compose_command, compose_config, durable_roles, new_encrypted_recovery, project_snapshot,
)


MAILBOXES = ("restore-first-example", "restore-second-example")
LEDGER = "outbox-ledger.sqlite"
SAVED_STATE = "restore-fixture.txt"
ORIGINAL_STATE = b"fictional offline restore state\n"
CHANGED_STATE = b"fictional post-upgrade state\n"
EARLY_PATH = "reader/client-secret"
RESTORE_MARKER = "installation/.ponsonby-restoring"
PREPARING_PREFIX = "installation/.ponsonby-restore-preparing-"
ERROR_STAGES = frozenset({
    "installation", "settings", "tools", "identity", "prerequisites", "images", "storage", "volumes",
    "inventory", "enrollment", "ciphertext", "archive", "archivedSettings", "archivedImage", "members",
    "approval", "progress", "applying", "completion",
})
ERROR_REASONS = frozenset({
    "access", "missing", "invalid", "unavailable", "changed", "layout", "ledger", "key", "interrupted",
    "private", "unknown",
})
READ_ONLY_READY = b"restore-fixture-read-only-mount"
READ_ONLY_VOLUME = r'''
mount --bind -- "$1" "$1"
mount -o remount,bind,ro -- "$1" "$1"
case ",$(findmnt -n -T "$1/_data" -o OPTIONS)," in
    *,ro,*) ;;
    *) exit 124 ;;
esac
printf "%s\n" restore-fixture-read-only-mount >&2
shift
exec "$@"
'''

# Named volumes are private to the durable service UID on the disposable host.
# Read only metadata and file digests back over SSH.
VOLUME_PROBE = r"""
from hashlib import file_digest
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys

command, installation, mounts, mailboxes, ledger, marker, original_state, changed_state, argument = sys.argv[1:]
roots = {role: Path(path) for role, path in json.loads(mounts).items()}
first, second = (
    roots["sessions"] / "account-outboxes" / mailbox / "draft-folder"
    for mailbox in json.loads(mailboxes)
)
ledgers = (first / ledger, second / ledger)
markers = (first / marker, second / marker)
sidecar = (second / ledger).with_suffix(".sqlite-wal")
newer = second / "restore-post-upgrade.txt"
unexpected_link = second / "restore-link.txt"
key = roots["key"] / "grant.key"
reader_secret = roots["reader"] / "client-secret"
owner = 62070

def snapshot(paths):
    entries = {}
    for role, root in paths.items():
        for path in (root, *root.rglob("*")):
            info = path.lstat()
            mode = info.st_mode
            name = str(Path(role) / path.relative_to(root))
            digest = None
            restore_record = (name == "installation/.ponsonby-restoring"
                              or name.startswith("installation/.ponsonby-restore-preparing-"))
            if stat.S_ISREG(mode) and not restore_record:
                with path.open("rb") as contents:
                    digest = file_digest(contents, "sha256").hexdigest()
            elif stat.S_ISLNK(mode):
                digest = os.readlink(path)
            entries[name] = (mode, info.st_uid, info.st_gid, digest,
                             info.st_dev, info.st_ino, info.st_mtime_ns)
    return entries

def create_file(path, contents):
    with path.open("xb") as stream:
        stream.write(contents)
        os.fchmod(stream.fileno(), 0o600)
        os.fchown(stream.fileno(), owner, owner)

def toggle_bytes(path):
    with path.open("r+b") as stream:
        original = stream.read(1)
        if not original:
            raise ValueError("expected a nonempty fixture file")
        stream.seek(0)
        stream.write(bytes([original[0] ^ 1]))

if command == "seed":
    for scope in (first, second):
        history = scope.parent.parent
        if not history.exists():
            history.mkdir(mode=0o700)
            os.chown(history, owner, owner)
        scope.parent.mkdir(mode=0o700)
        scope.mkdir(mode=0o700)
        for directory in (scope.parent, scope):
            os.chown(directory, owner, owner)
        create_file(scope / ledger, b"")
        database = sqlite3.connect(scope / ledger)
        try:
            database.execute("CREATE TABLE rehearsal (mailbox TEXT NOT NULL)")
            database.execute("INSERT INTO rehearsal VALUES (?)", (scope.parent.name,))
            database.commit()
        finally:
            database.close()
        create_file(scope / marker, original_state.encode())
elif command == "snapshot":
    print(json.dumps(snapshot({"installation": Path(installation), **roots})))
elif command == "post-upgrade":
    for path in markers:
        path.write_bytes(changed_state.encode())
    toggle_bytes(reader_secret)
elif command == "remove-marker":
    markers[1].unlink()
elif command == "replace-marker":
    create_file(markers[1], changed_state.encode())
elif command == "add-extra-file":
    create_file(newer, changed_state.encode())
elif command == "remove-extra-file":
    newer.unlink()
elif command == "stale":
    markers[0].write_bytes(b"fictional post-upgrade state with a later change\n")
elif command == "toggle-ledger":
    toggle_bytes(ledgers[1])
elif command == "toggle-key":
    toggle_bytes(key)
elif command == "add-sidecar":
    create_file(sidecar, b"fictional SQLite sidecar\n")
elif command == "remove-sidecar":
    sidecar.unlink()
elif command == "add-link":
    unexpected_link.symlink_to(markers[0])
elif command == "remove-link":
    unexpected_link.unlink()
elif command == "public-mode":
    markers[0].chmod(0o644)
elif command == "private-mode":
    markers[0].chmod(0o600)
elif command == "foreign-owner":
    os.chown(markers[0], 0, 0)
elif command == "original-owner":
    os.chown(markers[0], owner, owner)
elif command == "interrupt-preparation":
    if len(argument) != 64 or any(digit not in "0123456789abcdef" for digit in argument):
        raise ValueError("expected a reviewed approval")
    preparing = Path(installation) / (".ponsonby-restore-preparing-" + argument)
    with preparing.open("xb") as record:
        os.fchmod(record.fileno(), 0o600)
        os.fchown(record.fileno(), 0, 0)
        os.fsync(record.fileno())
elif command == "tear-progress":
    progress = Path(installation) / ".ponsonby-restoring"
    # Truncate the final append without inspecting or exporting the record.
    descriptor = os.open(progress, os.O_WRONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if not (stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
                and info.st_uid == info.st_gid == 0 and info.st_nlink == 1 and info.st_size >= 65):
            raise ValueError("expected a private restore progress record")
        os.ftruncate(descriptor, info.st_size - 8)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
else:
    raise ValueError("unknown volume probe command")
"""


def role_mounts(login, directory, project):
    recipe = compose_config(login, directory, project)
    volumes = {role: recipe["volumes"][role]["name"] for role in sorted(durable_roles(recipe))}
    run_label = "io.void-deck.ponsonby.first-install"
    installation_run = recipe["services"]["ponsonby"]["labels"].get(run_label)
    require(installation_run, "read the run label from the disposable wizard installation")
    inspected = json.loads(run(login.command("docker", "volume", "inspect", *volumes.values()),
                               "inspect the disposable installation's durable volumes"))
    require(len(inspected) == len(volumes), "read one durable Docker volume per role")
    records = {volume["Name"]: volume for volume in inspected}
    mounts = {}
    for role, name in volumes.items():
        metadata = records[name]
        mount = Path(metadata["Mountpoint"])
        labels = metadata["Labels"]
        require(metadata["Driver"] == "local" and mount.is_absolute() and
                mount.name == "_data" and mount.parent.name == name and
                labels["com.docker.compose.project"] == project and
                labels[run_label] == installation_run,
                "scope host access to the exact durable rehearsal volumes")
        mounts[role] = str(mount)
    require(len(set(mounts.values())) == len(mounts), "use distinct durable volume trees")
    return volumes, mounts


def volume_probe(login, directory, mounts, operation, argument=""):
    return run(login.command(
        "sudo", "-n", "python3", "-I", "-B", "-c", VOLUME_PROBE, operation,
        directory, json.dumps(mounts), json.dumps(MAILBOXES), LEDGER, SAVED_STATE,
        ORIGINAL_STATE.decode(), CHANGED_STATE.decode(), argument,
    ), f"inspect or modify the disposable restore fixture ({operation})")


def seed_restore_fixture(login, directory, project):
    _, mounts = role_mounts(login, directory, project)
    volume_probe(login, directory, mounts, "seed")


def archive_snapshot(backup, identity):
    with running(["age", "-d", "-i", identity, backup], stdin=subprocess.DEVNULL,
                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as decryption:
        with tarfile.open(mode="r|", fileobj=decryption.stdout) as archive:
            compose = archive.next()
            require(compose is not None and compose.name == "compose.yaml",
                    "find the original Compose file in the encrypted upgrade backup")
            compose_bytes = archive.extractfile(compose).read()
            entries = {}
            for entry in iter(archive.next, None):
                mode = stat.S_IFDIR if entry.isdir() else stat.S_IFREG
                digest = None
                if entry.isfile():
                    with archive.extractfile(entry) as contents:
                        digest = file_digest(contents, "sha256").hexdigest()
                require(entry.isdir() or entry.isfile(), "compare regular archived files and directories")
                entries[entry.name] = [mode | entry.mode, entry.uid, entry.gid, digest]
        while decryption.stdout.read(64 * 1024):
            pass
        require(decryption.wait(timeout=20) == 0, "independently authenticate the complete original archive")
    return compose_bytes, entries


def durable_contents(snapshot):
    return {path: info[:4] for path, info in snapshot.items() if not path.startswith("installation")}


def require_no_service_start(login, project, start_ns, end_ns):
    def timestamp(value):
        seconds, nanoseconds = divmod(value, 1_000_000_000)
        return f"{seconds}.{nanoseconds:09}"

    events = run(login.command(
        "docker", "events", "--since", timestamp(start_ns), "--until", timestamp(end_ns),
        "--filter", "type=container", "--filter", "event=start",
        "--filter", f"label=com.docker.compose.project={project}",
        "--filter", "label=com.docker.compose.service",
    ), "read fixture service start events during restore", timeout=15)
    require(not events.strip(), "keep all installation services down throughout restore")


def classified_restore_error(stdout):
    if len(stdout) > OUTPUT_LIMIT:
        return None
    try:
        receipt = json.loads(stdout)
    except (ValueError, RecursionError):
        return None
    if not isinstance(receipt, dict) or receipt.get("status") != "error":
        return None
    stage, reason = receipt.get("stage"), receipt.get("reason")
    return (
        stage if isinstance(stage, str) and stage in ERROR_STAGES else "unknown",
        reason if isinstance(reason, str) and reason in ERROR_REASONS else "unknown",
    )


class RestoreRehearsal:
    def __init__(self, login, fixture, binary, directory, project):
        self.login = login
        self.fixture = fixture
        self.binary = binary
        self.directory = directory
        self.project = project
        self.root = binary.parent
        self.backup = self.root / "encrypted-recovery" / "original.age"
        self.identity = self.root / "encrypted-recovery-identity"
        self.volumes, self.mounts = role_mounts(login, directory, project)

    def containers(self):
        return run(self.login.command(
            "docker", "container", "ls", "--all", "--quiet", "--no-trunc",
            "--filter", f"label=com.docker.compose.project={self.project}",
        ), "verify which containers still belong to the disposable restore fixture")

    def volume_probe(self, operation, argument=""):
        return volume_probe(self.login, self.directory, self.mounts, operation, argument)

    def snapshot(self):
        entries = json.loads(self.volume_probe("snapshot"))
        return entries, self.containers(), set(self.root.rglob("*"))

    def restore(self, operation, stage, *, approval=None, identity=None, backup=None, expected=None,
                readonly_sessions=False, expected_failures=()):
        identity = identity or self.identity
        options = [
            "--directory", self.directory, "--backup-file", backup or self.backup,
            "--recovery-identity", identity,
        ]
        if approval is not None:
            options.extend(("--approve", approval))
        command = ("timeout", "--kill-after=4s", "38s", self.binary, "restore", operation, *options)
        if readonly_sessions:
            command = (
                "unshare", "--mount", "--propagation", "private", "/bin/sh", "-eu", "-c", READ_ONLY_VOLUME,
                "restore-fixture", Path(self.mounts["sessions"]).parent, *command,
            )
        command = self.login.command("sudo", "-n", *command)
        try:
            result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=45)
        except (OSError, subprocess.TimeoutExpired):
            raise RehearsalError(f"{stage} (SSH command did not complete)") from None
        output = result.stdout + result.stderr
        require(len(output) <= OUTPUT_LIMIT,
                f"{stage} (exit {result.returncode}, stage=unknown, reason=unknown, oversized CLI output)")
        if readonly_sessions:
            require(result.stderr.splitlines().count(READ_ONLY_READY) == 1,
                    f"{stage} (did not set up the private read-only mount)")
        require(all(marker not in output for marker in (
            b"AGE-SECRET-KEY-", os.fsencode(identity), os.fsencode(self.identity),
            ORIGINAL_STATE.strip(), CHANGED_STATE.strip(), *(name.encode() for name in MAILBOXES),
        )), f"{stage} (private fixture contents appeared in CLI output)")
        if expected is None or result.returncode != 0:
            failure = classified_restore_error(result.stdout)
            failed_stage, reason = failure or ("unknown", "unknown")
            details = f"exit {result.returncode}, stage={failed_stage}, reason={reason}"
            require(expected is None, f"{stage} ({details})")
            require(0 < result.returncode < 124 and failure is not None,
                    f"{stage} (expected a structured CLI refusal, {details})")
            require(failure in expected_failures, f"{stage} (unexpected refusal, {details})")
            return None
        try:
            receipt = json.loads(result.stdout)
        except (UnicodeError, json.JSONDecodeError):
            raise RehearsalError(f"{stage} (invalid machine JSON)") from None
        require(isinstance(receipt, dict) and receipt.get("status") == expected,
                f"{stage} (unexpected machine status)")
        return receipt

    def refuse(self, operation, stage, *, expected_failures, **options):
        before = self.snapshot()
        self.restore(operation, stage, expected_failures=expected_failures, **options)
        require(self.snapshot() == before, f"{stage} (modified installation state)")

    def plan(self, stage, backup_digest, *, expect_fixture_changes=True):
        before = self.snapshot()
        plan = self.restore("plan", stage, expected="ready")
        require(plan.get("directory") == str(self.directory) and plan.get("project") == self.project
                and plan.get("currentImage") == self.fixture.upgrade_image
                and plan.get("image") == self.fixture.image and plan.get("backupDigest") == backup_digest
                and APPROVAL.fullmatch(plan.get("approval", "")),
                f"{stage} (wrong target, current image, archive digest or approval)")
        changes = plan.get("changes")
        require(isinstance(changes, dict) and changes.keys() == self.volumes.keys()
                and all(type(count) is int and count >= 0 for count in changes.values())
                and isinstance(plan.get("warnings"), list),
                f"{stage} (missing durable change counts or warnings)")
        if expect_fixture_changes:
            require(changes.get("reader", 0) >= 1 and changes.get("sessions", 0) >= 2,
                    f"{stage} (missing the reviewed fixture changes)")
        require(self.snapshot() == before, f"{stage} (modified installation state)")
        return plan["approval"]

    def cancel_guided_restore(self, backup_digest):
        before = self.snapshot()
        forbidden = (self.backup.name, self.identity.name, "AGE-SECRET-KEY-", *MAILBOXES)
        with terminal(self.login, "sudo", "-n", self.binary, "manage", "--directory", self.directory,
                      forbidden_output=forbidden) as session:
            recovery = "Backup verification and recovery"
            manage = session.screen("Check for updates", recovery, stage="show recovery on the managed installation")
            row = re.search(rf"(?m)^\s*(4)[.)]\s+{re.escape(recovery)}\s*$", manage)
            require(row, "offer recovery as the fourth choice after updates")
            session.answer(row[1])
            restore = "Restore on the original host"
            menu = session.screen(restore, "Recover on a replacement host", "Cancel",
                                  stage="offer original and replacement recovery as distinct actions")
            row = re.search(rf"(?m)^\s*(\d+)[.)]\s+{re.escape(restore)}\s*$", menu)
            require(row, "offer original-host restore as a keyboard choice")
            session.answer(row[1])
            session.expect(r"(?s)Encrypted backup file.*?[>:]\s*$", "prompt privately for the backup path")
            session.answer(str(self.backup))
            session.expect(r"(?s)Recovery identity file.*?[>:]\s*$", "prompt privately for the recovery identity")
            session.answer(str(self.identity))
            review = session.screen(
                "Apply this offline restore?", "Restore now", "Cancel", str(self.directory), self.project,
                self.fixture.upgrade_image, self.fixture.image, backup_digest,
                stage="review the selected directory, images and backup before acknowledging downtime",
            )
            require("Original installation directory" not in review,
                    "reuse the selected managed directory without prompting for another")
            cancel = re.search(r"(?m)^\s*1[.)]\s+Cancel\s*$", review)
            apply = re.search(r"(?m)^\s*2[.)]\s+Restore now\s*$", review)
            require(cancel and apply, "put the safe choice before applying the approved restore")
            require(self.snapshot() == before, "leave the original installation untouched before confirmation")
            session.answer("")
            session.expect(r"Recovery canceled before changes\.", "report default cancellation before changes")
            session.finish(successful=False)
        require(self.snapshot() == before, "leave the stopped installation and archive untouched after cancellation")

    def refuse_attached_container(self):
        name = run(self.login.command(
            "docker", "container", "create", "--pull=never", "--network=none", "--entrypoint", "/bin/true",
            "--mount", f"type=volume,src={self.volumes['sessions']},dst=/state,volume-nocopy",
            self.fixture.upgrade_image,
        ), "attach an independent stopped fixture container to the sessions volume").decode().strip()
        require(APPROVAL.fullmatch(name), "identify the exact attached fixture container")
        try:
            self.refuse("plan", "reject a stopped foreign container attached to a durable volume",
                        expected_failures={("storage", "unavailable")})
        finally:
            run(self.login.command("docker", "container", "rm", name),
                "remove the exact independently attached fixture container")

    def refuse_bad_archives(self, compose_bytes):
        wrong = new_encrypted_recovery(self.login, self.root, "restore-wrong-identity")
        self.refuse("plan", "reject the encrypted backup without a recovery identity",
                    identity=wrong.identity.with_suffix(".absent"),
                    expected_failures={("identity", "unavailable")})
        self.refuse("plan", "reject a separate, incorrect recovery identity", identity=wrong.identity,
                    expected_failures={("archive", "unavailable")})
        ciphertext = self.backup.read_bytes()
        require(len(ciphertext) > 64, "prepare damaged copies of a nonempty encrypted backup")
        from_compose = io.BytesIO()
        with tarfile.open(mode="w", format=tarfile.GNU_FORMAT, fileobj=from_compose) as archive:
            entry = tarfile.TarInfo("compose.yaml")
            entry.mode = 0o600
            entry.size = len(compose_bytes)
            archive.addfile(entry, io.BytesIO(compose_bytes))
        recipient = run(["age-keygen", "-y", self.identity], "read the public test recovery recipient").strip()
        incomplete = run(["age", "-r", recipient.decode("ascii")], "encrypt a tar missing all durable roles",
                         data=from_compose.getvalue())
        with TemporaryDirectory(prefix="restore-refusals-", dir=self.root) as folder:
            backup = Path(folder) / "rejected.age"
            damaged = ciphertext[:-13] + bytes([ciphertext[-13] ^ 1]) + ciphertext[-12:]
            damaged_archive = {("archive", "unavailable"), ("members", "unavailable")}
            incomplete_members = {("members", "unavailable"), ("members", "layout")}
            for description, payload, expected_failures in (
                ("truncated ciphertext", ciphertext[:-17], damaged_archive),
                ("corrupted ciphertext tail", damaged, damaged_archive),
                ("authenticated but incomplete tar", incomplete, incomplete_members),
            ):
                with os.fdopen(os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
                    out.write(payload)
                self.refuse("plan", f"reject {description}", backup=backup, expected_failures=expected_failures)
                backup.unlink()

    def refuse_changed_storage(self, approval):
        ledger_change = {("members", "ledger")}
        layout_change = {("inventory", "layout"), ("members", "layout")}
        for introduce, revert, stage, expected_failures in (
            ("toggle-key", "toggle-key", "reject a changed installation key", {("members", "key")}),
            ("toggle-ledger", "toggle-ledger", "reject a changed second mailbox draft ledger", ledger_change),
            ("add-sidecar", "remove-sidecar", "reject a new nested SQLite sidecar", ledger_change),
            ("remove-marker", "replace-marker", "reject a missing durable file", layout_change),
            ("add-extra-file", "remove-extra-file", "reject an extra durable file", layout_change),
            ("add-link", "remove-link", "reject a symbolic link inside durable state", layout_change),
            ("public-mode", "private-mode", "reject changed file permissions", layout_change),
            ("foreign-owner", "original-owner", "reject changed file ownership", layout_change),
        ):
            self.volume_probe(introduce)
            try:
                self.refuse("plan", stage, expected_failures=expected_failures)
                self.refuse("apply", stage + " with an earlier approval", approval=approval,
                            expected_failures=expected_failures)
            finally:
                self.volume_probe(revert)
        override = self.directory / "compose.override.yaml"
        with override.open("xb") as contents:
            contents.write(b"x-restore-rehearsal: true\n")
        override.chmod(0o600)
        try:
            unexpected_file = {("installation", "layout")}
            self.refuse("plan", "reject an unexpected installation file", expected_failures=unexpected_file)
            self.refuse("apply", "reject an unexpected installation file with an earlier approval",
                        approval=approval, expected_failures=unexpected_file)
        finally:
            override.unlink()


def exercise_restore(login, fixture, binary, directory, project):
    rehearsal = RestoreRehearsal(login, fixture, binary, directory, project)
    compose, archive_files = archive_snapshot(rehearsal.backup, rehearsal.identity)
    backup_stat = rehearsal.backup.stat()
    with rehearsal.backup.open("rb") as stream:
        backup_digest = file_digest(stream, "sha256").hexdigest()
    mailbox_folders = [f"sessions/account-outboxes/{mailbox}/draft-folder" for mailbox in MAILBOXES]
    ledger_paths = [f"{folder}/{LEDGER}" for folder in mailbox_folders]
    blocked_paths = [f"{folder}/{SAVED_STATE}" for folder in mailbox_folders]
    archive_order = tuple(archive_files)
    require(all(path in archive_files for path in ledger_paths), "back up distinct draft ledgers for both fixtures")
    require(EARLY_PATH in archive_files and all(path in archive_files for path in blocked_paths)
            and all(archive_order.index(EARLY_PATH) < archive_order.index(path) for path in blocked_paths),
            "place the changed reader file before both blocked session files in the original archive")
    active = project_snapshot(login, directory, project)
    require(active.containers and all(container.state == "running" for container in active.containers.values()),
            "test refusal while the upgraded services are running")
    rehearsal.restore("plan", "refuse a running installation with a valid archive",
                      expected_failures={("storage", "unavailable")})
    require(project_snapshot(login, directory, project) == active,
            "leave the upgraded services running and the original storage in place after refusal")
    run(compose_command(login, directory, project, "down"), "take down the upgraded fixture without deleting volumes",
        timeout=90)
    require(not rehearsal.containers(), "start the offline restore checks without installation containers")

    rehearsal.plan("review the stopped installation before editing fixture data",
                   backup_digest, expect_fixture_changes=False)
    original, _, _ = rehearsal.snapshot()
    require(original[EARLY_PATH][:4] == archive_files[EARLY_PATH],
            "start with the archived contents of the disposable reader file")
    rehearsal.volume_probe("post-upgrade")
    approval = rehearsal.plan("review the original backup against the changed fixture data", backup_digest)
    rehearsal.cancel_guided_restore(backup_digest)
    rehearsal.refuse_attached_container()
    rehearsal.refuse_bad_archives(compose)
    rehearsal.refuse_changed_storage(approval)
    rehearsal.volume_probe("stale")
    rehearsal.refuse("apply", "reject the reviewed approval after ordinary durable state changes",
                     approval=approval, expected_failures={("approval", "unavailable")})
    revised_approval = rehearsal.plan("review the stopped installation again after its state changed", backup_digest)
    require(revised_approval != approval, "bind a restore approval to the reviewed durable state")

    before, _, paths = rehearsal.snapshot()
    installed_compose = directory / "compose.yaml"
    compose_before = installed_compose.read_bytes()
    require(compose_before != compose, "use distinct upgraded and archived Compose bytes")
    require(all(before[path][3] != archive_files[path][3] for path in (EARLY_PATH, *blocked_paths)),
            "verify all three fixture files need content writes")
    rehearsal.volume_probe("interrupt-preparation", revised_approval)
    preparing = PREPARING_PREFIX + revised_approval
    prepared, _, _ = rehearsal.snapshot()
    require(prepared[preparing][:3] == [stat.S_IFREG | 0o600, 0, 0]
            and durable_contents(prepared) == durable_contents(before),
            "simulate a private interrupted preparation before any durable writes")
    started = time_ns()
    rehearsal.restore("apply", "refuse successful restore while session writes are blocked",
                      approval=revised_approval, readonly_sessions=True,
                      expected_failures={("applying", "interrupted")})
    interrupted, containers, _ = rehearsal.snapshot()
    require(not containers and installed_compose.read_bytes() == compose_before
            and all(interrupted[path][:6] == before[path][:6] for path in ledger_paths),
            "preserve offline isolation, the upgraded Compose file and both ledger identities on write failure")
    require(interrupted[EARLY_PATH][:4] == archive_files[EARLY_PATH]
            and all(interrupted[path][:6] == before[path][:6] for path in blocked_paths),
            "observe a restored reader file and both blocked session files still at their reviewed contents")
    require(preparing not in interrupted and RESTORE_MARKER in interrupted
            and interrupted[RESTORE_MARKER][:3] == [stat.S_IFREG | 0o600, 0, 0],
            "recover the interrupted preparation and keep a private record of partial progress")
    pending_resume = {("installation", "interrupted"), ("approval", "interrupted")}
    rehearsal.refuse("plan", "reject a new plan while an interrupted apply awaits the original approval",
                     expected_failures=pending_resume)
    different_approval = ("0" if revised_approval[0] != "0" else "1") + revised_approval[1:]
    rehearsal.refuse("apply", "refuse an unrelated approval after a blocked restore",
                     approval=different_approval, expected_failures=pending_resume)
    with installed_compose.open("r+b") as contents:
        original_stat = os.fstat(contents.fileno())
        try:
            contents.write(compose)
            contents.truncate()
            contents.flush()
            rehearsal.refuse("apply", "reject archived Compose bytes before the data phase finishes",
                             approval=revised_approval, expected_failures={("approval", "interrupted")})
        finally:
            contents.seek(0)
            contents.write(compose_before)
            contents.truncate()
            contents.flush()
            os.utime(contents.fileno(), ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns))
    rehearsal.volume_probe("tear-progress")
    torn, _, _ = rehearsal.snapshot()
    require(durable_contents(torn) == durable_contents(interrupted),
            "simulate a torn append without changing the restored or blocked file contents")
    rehearsal.refuse("apply", "refuse an unrelated approval after a torn progress append",
                     approval=different_approval, expected_failures=pending_resume)
    receipt = rehearsal.restore("apply", "resume with the original approval after a torn progress append",
                                approval=revised_approval, expected="restored")
    finished = time_ns()
    with idle_installation(directory):
        after, containers, after_paths = rehearsal.snapshot()
    require(receipt == {
        "status": "restored", "project": project, "image": fixture.image, "backupDigest": backup_digest,
    }, "identify the applied archive and original image using the exact restored receipt fields")
    require(not containers, "restore without creating or starting the installation services")
    require_no_service_start(login, project, started, finished)
    require(installed_compose.read_bytes() == compose
            and set(directory.iterdir()) == {directory / "compose.yaml"},
            "restore the original Compose bytes and leave only the installation's ordinary file")
    require(durable_contents(after) == archive_files,
            "restore exact durable paths, modes, owners and contents for both fixtures")
    require(all(after[path][:6] == before[path][:6] for path in ledger_paths),
            "retain each original draft ledger's bytes, device and inode")
    require(RESTORE_MARKER not in after and preparing not in after,
            "remove the preparation and interrupted restore records after successful apply")
    require(after_paths == paths, "leave no new recovery or plaintext staging files in the fixture")
    with rehearsal.backup.open("rb") as stream:
        retained_digest = file_digest(stream, "sha256").hexdigest()
    retained_stat = rehearsal.backup.stat()
    require(retained_digest == backup_digest and retained_stat.st_ino == backup_stat.st_ino
            and stat.S_IMODE(retained_stat.st_mode) == 0o600, "retain the original private recovery archive")
