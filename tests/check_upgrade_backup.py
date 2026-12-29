# SPDX-License-Identifier: AGPL-3.0-only
"""Verify age recovery archives through the packaged setup CLI on a simulated host."""

import argparse
from contextlib import ExitStack
import ctypes
import fcntl
from importlib import import_module
import io
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_setup_cli as fixture


CORE_ROLES = ("config", "key", "reader", "grants", "anchor", "sessions")
STATE = b"synthetic durable state\n"
OWNER = 62070


def archive_bytes(*, compose_mode=0o600, compose_mtime=0, compose_first=True, role_owner=OWNER, tasks=False):
    roles = (*CORE_ROLES, "task-state", "task-anchor") if tasks else CORE_ROLES
    compose = json.dumps({
        "name": "recovery-fixture",
        "services": {},
        "volumes": {role: {"name": f"recovery-fixture_{role}"} for role in roles},
    }).encode("ascii")
    member = tarfile.TarInfo("compose.yaml")
    member.mode = compose_mode
    member.mtime = compose_mtime
    member.size = len(compose)
    compose_tar = member.tobuf(format=tarfile.GNU_FORMAT) + compose + bytes(-len(compose) % tarfile.BLOCKSIZE)

    output = io.BytesIO()
    with tarfile.open(mode="w", format=tarfile.GNU_FORMAT, fileobj=output) as archive:
        for role in roles:
            directory = tarfile.TarInfo(role)
            directory.type = tarfile.DIRTYPE
            directory.mode = 0o700
            directory.uid = directory.gid = role_owner
            archive.addfile(directory)

            state = tarfile.TarInfo(f"{role}/fixture")
            state.mode = 0o600
            state.uid = state.gid = OWNER
            state.size = len(STATE)
            archive.addfile(state, io.BytesIO(STATE))
    state_tar = output.getvalue()
    if compose_first:
        return compose_tar + state_tar
    return state_tar[:tarfile.BLOCKSIZE] + compose_tar + state_tar[tarfile.BLOCKSIZE:]


def bundle_modules(*names):
    checkout = Path(__file__).resolve().parents[1]
    module_paths = [str(checkout / "setup" / "bundle"), str(checkout / "deploy")]
    with patch.object(sys, "path", module_paths + sys.path):
        return tuple(import_module(name) for name in names)


RESTORE_JOURNAL = ".ponsonby-restoring"
JOURNAL_BYTES = b'{"status":"completed-volume-writes"}\n'
BACKUP_BYTES = b"synthetic matching stopped backup\n"
RENAME_EXCHANGE = 2


def direct_project_generations():
    retained = {
        "compose.direct-events.yaml": b"services:\n  event-delivery:\n    image: ${PONSONBY_EVENT_IMAGE}\n",
        "compose.override.yaml": b"services:\n  mcp:\n    networks:\n      mcp-clients:\n        ipv4_address: 10.77.0.40\n",
        "compose.previous.yaml": b"# Inert recovery copy retained from an earlier upgrade.\n",
    }

    def generation(digit):
        pin = "ghcr.io/void-deck/ponsonby-server@sha256:" + digit * 64
        compose = {"name": "direct-fixture", "services": {"ponsonby": {"image": pin}}}
        return retained | {
            "compose.yaml": (json.dumps(compose) + "\n").encode("ascii"),
            ".env": f"PONSONBY_EVENT_IMAGE={pin}\n".encode("ascii"),
        }

    return generation("a"), generation("b")


def simulate_directory_exchange(source_fd, source, target_fd, target, _flags):
    # Darwin covers interruption at the API boundary, without testing Linux atomicity.
    scratch = b".test-exchange-scratch"
    if os.path.isabs(source):
        scratch = os.path.join(os.path.dirname(source), scratch)
        source_fd = None
    if os.path.isabs(target):
        target_fd = None
    os.rename(source, scratch, src_dir_fd=source_fd, dst_dir_fd=source_fd)
    os.rename(target, source, src_dir_fd=target_fd, dst_dir_fd=source_fd)
    os.rename(scratch, target, src_dir_fd=source_fd, dst_dir_fd=target_fd)
    return 0


def direct_exchange_worker(directory, timing, journal):
    platform_exchange = "native-linux" if sys.platform == "linux" else "simulated-darwin"
    if sys.platform == "linux":
        exchange = ctypes.CDLL(None, use_errno=True).renameat2
        exchange.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        exchange.restype = ctypes.c_int
    else:
        exchange = simulate_directory_exchange

    def interrupt():
        os.write(1, f"{platform_exchange} {timing}\n".encode("ascii"))
        os.kill(os.getpid(), signal.SIGKILL)

    def observed_exchange(source_fd, source, target_fd, target, flags):
        if flags != RENAME_EXCHANGE:
            raise AssertionError("The directory operation must use RENAME_EXCHANGE")
        if timing == "before":
            interrupt()
        result = exchange(source_fd, source, target_fd, target, flags)
        if result == 0 and timing == "after":
            interrupt()
        return result

    lookup = ctypes.CDLL.__getitem__

    def observed_lookup(library, name):
        if name == "renameat2":
            return observed_exchange
        return lookup(library, name)

    directory = Path(directory)
    original, replacement = direct_project_generations()
    with ExitStack() as cleanup:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        cleanup.callback(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        cleanup.enter_context(patch.object(ctypes.CDLL, "__getitem__", observed_lookup))
        (direct_files,) = bundle_modules("direct_files")
        direct_files.exchange_project(directory, fd, original, replacement, completed_journal=journal or None)
    raise AssertionError("The worker returned without reaching the requested exchange boundary")


class DirectSwitchInterruption(unittest.TestCase):
    def assert_interruption(self, timing):
        if sys.platform not in ("linux", "darwin"):
            self.skipTest("The directory exchange fixture supports Linux and Darwin")
        platform_exchange = "native-linux" if sys.platform == "linux" else "simulated-darwin"
        worker = (
            "import runpy, sys\n"
            "suite = runpy.run_path(sys.argv[1])\n"
            "suite['direct_exchange_worker'](*sys.argv[2:])\n"
        )
        for journal in ("", RESTORE_JOURNAL):
            with self.subTest(exchange=platform_exchange, completed_journal=bool(journal)):
                with tempfile.TemporaryDirectory(prefix="ponsonby-direct-switch-") as folder:
                    root = Path(folder).resolve()
                    directory = root / "direct-fixture"
                    directory.mkdir(mode=0o700)
                    original, replacement = direct_project_generations()
                    original_on_disk = original | ({journal: JOURNAL_BYTES} if journal else {})
                    for name, contents in original_on_disk.items():
                        self.write_private(directory / name, contents)
                    backup = root / "stopped-backup.age"
                    self.write_private(backup, BACKUP_BYTES)
                    backup_before = backup.stat()

                    result = subprocess.run(
                        [sys.executable, "-I", "-B", "-c", worker, str(Path(__file__).resolve()),
                         str(directory), timing, journal],
                        capture_output=True, cwd=root, timeout=10,
                    )
                    self.assertEqual(result.returncode, -signal.SIGKILL, result.stderr.decode(errors="replace"))
                    self.assertEqual(result.stdout, f"{platform_exchange} {timing}\n".encode("ascii"))

                    expected = original_on_disk if timing == "before" else replacement
                    self.assert_project_generation(directory, expected)
                    for sibling in root.iterdir():
                        if sibling not in (directory, backup):
                            sibling_mode = sibling.lstat().st_mode
                            self.assertTrue(stat.S_ISDIR(sibling_mode))
                            self.assertEqual(stat.S_IMODE(sibling_mode), 0o700)
                    backup_after = backup.stat()
                    self.assertEqual(
                        (backup_after.st_ino, backup_after.st_mode, backup_after.st_mtime_ns),
                        (backup_before.st_ino, backup_before.st_mode, backup_before.st_mtime_ns),
                    )
                    self.assertEqual(backup.read_bytes(), BACKUP_BYTES)

    def assert_project_generation(self, directory, expected):
        self.assertTrue(stat.S_ISDIR(directory.lstat().st_mode))
        self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
        self.assertEqual({path.name for path in directory.iterdir()}, set(expected))
        for name, contents in expected.items():
            path = directory / name
            status = path.lstat()
            self.assertTrue(stat.S_ISREG(status.st_mode), name)
            self.assertEqual(stat.S_IMODE(status.st_mode), 0o600, name)
            self.assertEqual(path.read_bytes(), contents, name)

    def write_private(self, path, contents):
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
            stream.write(contents)

    def test_worker_death_before_exchange_keeps_the_original_generation(self):
        self.assert_interruption("before")

    def test_worker_death_after_exchange_keeps_the_replacement_generation(self):
        self.assert_interruption("after")


class UpgradeBackupCLI(unittest.TestCase):
    def setUp(self):
        self.host = fixture.SetupCLI()
        self.addCleanup(self.host.doCleanups)
        self.host.setUp()
        tools = self.host.root / "bin"
        for name in ("age", "age-keygen"):
            executable = shutil.which(name)
            if executable is None:
                self.fail(f"Install {name} before running the recovery archive suite")
            (tools / name).symlink_to(Path(executable).resolve(strict=True))
        self.identity, self.recipient = self.new_identity("offline-recovery-key")
        self.backup = self.host.private / "upgrade-backup.age"

    def age(self, program, *args, input=b""):
        completed = subprocess.run(
            [program, *args], env=self.host.env, cwd=self.host.root,
            input=input, capture_output=True, timeout=10,
        )
        self.assertEqual(completed.returncode, 0, f"Run the fixture {program} command")
        return completed.stdout

    def new_identity(self, name):
        identity = self.host.private / name
        self.age("age-keygen", "-pq=false", "-o", identity)
        self.assertEqual(stat.S_IMODE(identity.stat().st_mode), 0o600)
        recipient = self.age("age-keygen", "-y", identity).decode("ascii").strip()
        self.assertRegex(recipient, r"^age1[0-9a-z]+$")
        return identity, recipient

    def encrypt(self, payload):
        return self.age("age", "-r", self.recipient, input=payload)

    def write_private(self, path, data):
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
            stream.write(data)

    def verify_options(self, identity=None):
        return ("--backup-file", str(self.backup), "--recovery-identity", str(identity or self.identity))

    def invoke(self, args, *, error=False, identity_paths=()):
        result = self.host.command("upgrade", *args)
        output = result.stdout + result.stderr
        paths = (self.identity, *identity_paths)
        for path in paths:
            self.assertFalse(os.fsencode(path) in output, "Recovery identity path appeared in CLI output")
        self.assertFalse(b"AGE-SECRET-KEY-" in output, "Recovery identity bytes appeared in CLI output")
        self.assertFalse(STATE in output, "Decrypted archive data appeared in CLI output")
        response = self.host.machine_response(result, error=error)
        self.assertFalse(self.host.installation.exists(), "Verification opened an installation")
        self.assertFalse((self.host.root / "docker.calls").exists(), "Verification invoked Docker")
        return response

    def assert_verification(self, *, error=False, identity=None, options=None):
        args = options if options is not None else self.verify_options(identity)
        snapshot = self.backup.stat()
        contents = self.backup.read_bytes()
        entries = set(self.host.root.rglob("*"))
        response = self.invoke(
            ("verify-backup", *args), error=error, identity_paths=(identity,) if identity else (),
        )
        if not error:
            self.assertEqual(response.get("status"), "verified")
            self.assertEqual(response.get("backup"), str(self.backup))
        after = self.backup.stat()
        self.assertEqual((after.st_ino, after.st_mode, after.st_mtime_ns),
                         (snapshot.st_ino, snapshot.st_mode, snapshot.st_mtime_ns))
        self.assertTrue(self.backup.read_bytes() == contents, "Verification modified the source backup")
        self.assertEqual(set(self.host.root.rglob("*")), entries, "Verification left extra files")

    def upgrade_modules(self):
        encrypted, upgrade, stack = bundle_modules("encrypted_backup", "upgrade", "first_install.stack")
        return encrypted, upgrade, stack.SetupError

    def reviewed_destination(self, encrypted, directory, directory_fd):
        return encrypted.review_encrypted_backup(
            {"--backup-file": str(self.backup), "--recovery-identity": str(self.identity)},
            directory,
            directory_fd,
        )

    def test_refuses_distinct_destination_path_with_installation_directory_identity(self):
        encrypted, _, setup_error = self.upgrade_modules()
        directory = self.host.installation
        directory.mkdir(mode=0o700)
        before = set(self.host.root.rglob("*"))
        with ExitStack() as cleanup:
            installation_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            cleanup.callback(os.close, installation_fd)
            destination_fd = os.open(self.backup.parent, os.O_RDONLY | os.O_DIRECTORY)
            cleanup.callback(os.close, destination_fd)
            self.reviewed_destination(encrypted, directory, installation_fd)
            # A bind alias keeps the installation inode even when the reviewed paths differ.
            with self.assertRaises(setup_error):
                self.reviewed_destination(encrypted, directory, destination_fd)
        self.assertEqual(set(self.host.root.rglob("*")), before)

    def test_backup_failure_after_clean_stop_preserves_original_installation(self):
        encrypted, upgrade, setup_error = self.upgrade_modules()
        directory = self.host.installation
        directory.mkdir(mode=0o700)
        compose = directory / "compose.yaml"
        original = b"name: recovery-fixture\nservices: {mcp: {image: original}}\n"
        compose.write_bytes(original)
        compose.chmod(0o600)
        before = set(self.host.root.rglob("*"))
        compose_inode = compose.stat().st_ino
        host = {
            "directory": directory, "project": "recovery-fixture",
            "mcp": "mcp.example.invalid", "issuer": "login.example.invalid",
        }
        observed = {
            "engine": "fixture-engine", "networks": {}, "volumes": {},
            "containers": {"mcp": "c" * 64},
        }
        running = True

        def stop(reviewed):
            nonlocal running
            self.assertEqual(reviewed, observed)
            self.assertTrue(running)
            running = False

        def verify_shutdown(reviewed):
            self.assertEqual(reviewed, observed)
            self.assertFalse(running)

        def restart(reviewed):
            nonlocal running
            self.assertEqual(reviewed, observed)
            self.assertFalse(running)
            running = True

        current = SimpleNamespace(
            host=SimpleNamespace(**host, image="fixture@sha256:" + "a" * 64),
            _compose_bytes=original, observe=Mock(return_value=observed),
            owner_checks=Mock(return_value={"owner": "fixture"}), check_image=Mock(),
            stop_reviewed=Mock(side_effect=stop), check_stopped=Mock(side_effect=verify_shutdown),
            restart_reviewed=Mock(side_effect=restart),
        )
        target = SimpleNamespace(
            host=SimpleNamespace(**host, image="fixture@sha256:" + "b" * 64),
            _compose_bytes=b"name: recovery-fixture\nservices: {mcp: {image: target}}\n",
            _prepare_image=Mock(), _installed_compose=Mock(), check_image=Mock(), _stop_connections=Mock(),
        )

        def fail_backup(stack, staged):
            self.assertIs(stack, current)
            self.assertIsNotNone(staged)
            current.check_stopped.assert_called_with(observed)
            self.assertFalse(running)
            raise setup_error("fixture backup write failure")

        route = Mock(return_value=True)
        notify = Mock()
        for kind in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
            self.addCleanup(signal.signal, kind, signal.getsignal(kind))
        with ExitStack() as cleanup:
            directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            cleanup.callback(os.close, directory_fd)
            recovery = self.reviewed_destination(encrypted, directory, directory_fd)
            save = cleanup.enter_context(patch.object(upgrade, "save_encrypted_backup", side_effect=fail_backup))
            with self.assertRaises(upgrade.UpgradeFailure) as failure:
                upgrade.perform(directory_fd, current, target, observed, notify, route, encrypted=recovery)

        self.assertEqual(failure.exception.outcome["stage"], "backup")
        self.assertEqual(failure.exception.outcome["recovery"], "originalVerified")
        save.assert_called_once()
        current.stop_reviewed.assert_called_once_with(observed)
        current.restart_reviewed.assert_called_once_with(observed)
        self.assertTrue(running)
        route.assert_called_with(current.host)
        self.assertIn("stopping", [report.args[0] for report in notify.call_args_list])
        self.assertNotIn("backedUp", [report.args[0] for report in notify.call_args_list])
        target._installed_compose.assert_not_called()
        self.assertEqual(compose.read_bytes(), original)
        self.assertEqual(compose.stat().st_ino, compose_inode)
        self.assertEqual(set(self.host.root.rglob("*")), before)

    def test_verifies_real_age_archive_without_docker_or_installation(self):
        for tasks in (False, True):
            with self.subTest(tasks=tasks):
                self.write_private(self.backup, self.encrypt(archive_bytes(tasks=tasks)))
                self.assert_verification()
                self.backup.unlink()

    def test_refuses_truncated_or_corrupted_encrypted_bytes(self):
        encrypted = self.encrypt(archive_bytes())
        damaged = encrypted[:-1] + bytes([encrypted[-1] ^ 1])
        for label, contents in (("truncated", encrypted[:-1]), ("damaged", damaged)):
            with self.subTest(label=label):
                self.write_private(self.backup, contents)
                self.assert_verification(error=True)
                self.backup.unlink()

    def test_refuses_valid_ciphertext_with_invalid_archive_contents(self):
        for label, contents in (
            ("not a tar archive", STATE),
            ("wrong permission on compose", archive_bytes(compose_mode=0o644)),
            ("noncanonical compose mtime", archive_bytes(compose_mtime=1)),
            ("compose is not first", archive_bytes(compose_first=False)),
            ("incorrect durable root owner", archive_bytes(role_owner=0)),
        ):
            with self.subTest(label=label):
                self.write_private(self.backup, self.encrypt(contents))
                self.assert_verification(error=True)
                self.backup.unlink()

    def test_refuses_valid_archive_for_another_identity(self):
        wrong, _ = self.new_identity("different-recovery-key")
        self.write_private(self.backup, self.encrypt(archive_bytes()))
        self.assert_verification(error=True, identity=wrong)
        self.assert_verification()

    def test_refuses_symlink_public_and_multiple_identity_files(self):
        other, _ = self.new_identity("second-recovery-key")
        linked = self.host.private / "linked-recovery-key"
        linked.symlink_to(self.identity)
        public = self.host.private / "shared-recovery-key"
        self.write_private(public, self.identity.read_bytes())
        public.chmod(0o644)
        multiple = self.host.private / "multi-recovery-key"
        self.write_private(multiple, self.identity.read_bytes() + other.read_bytes())
        self.write_private(self.backup, self.encrypt(archive_bytes()))
        for label, identity in (("symlink", linked), ("public", public), ("multiple", multiple)):
            with self.subTest(label=label):
                self.assert_verification(error=True, identity=identity)

    def test_rejects_missing_duplicate_and_relative_options(self):
        self.write_private(self.backup, self.encrypt(archive_bytes()))
        backup, backup_path, key, key_path = self.verify_options()
        for label, options in (
            ("missing backup", (key, key_path)),
            ("missing identity", (backup, backup_path)),
            ("duplicate backup", (backup, backup_path, key, key_path, backup, backup_path)),
            ("duplicate identity", (backup, backup_path, key, key_path, key, key_path)),
            ("relative backup", (backup, "private/upgrade-backup.age", key, key_path)),
            ("relative identity", (backup, backup_path, key, "private/offline-recovery-key")),
        ):
            with self.subTest(label=label):
                self.assert_verification(error=True, options=options)

    def test_packaged_restore_refuses_malformed_arguments_without_opening_an_installation(self):
        help_result = self.host.command("--help")
        self.assertEqual(help_result.returncode, 0)
        self.assertIn(b"restore", help_result.stdout, "Find restore in the packaged CLI help")
        self.write_private(self.backup, self.encrypt(archive_bytes()))
        directory = ("--directory", str(self.host.installation))
        paths = self.verify_options()
        before = set(self.host.root.rglob("*"))
        original = self.backup.read_bytes()
        identity = self.identity.read_bytes()
        for label, args in (
            ("missing directory", ("plan", *paths)),
            ("missing identity", ("plan", *directory, *paths[:2])),
            ("relative backup", ("plan", *directory, paths[0], "private/upgrade-backup.age", *paths[2:])),
            ("duplicate directory", ("plan", *directory, *directory, *paths)),
            ("missing approval", ("apply", *directory, *paths)),
            ("malformed approval", ("apply", *directory, *paths, "--approve", "bad-approval-fixture")),
        ):
            with self.subTest(label=label):
                result = self.host.command("restore", *args)
                output = result.stdout + result.stderr
                self.assertGreater(result.returncode, 0, "Expected the packaged CLI to refuse")
                self.assertFalse(b"AGE-SECRET-KEY-" in output, "Recovery identity bytes appeared in CLI output")
                self.assertFalse(os.fsencode(self.identity) in output, "Recovery identity path appeared in CLI output")
                self.assertFalse(STATE in output, "Decrypted archive data appeared in CLI output")
                self.assertFalse(self.host.installation.exists(), "Refusal created an installation")
                self.assertFalse((self.host.root / "docker.calls").exists(), "Refusal contacted Docker")
                self.assertEqual(before, set(self.host.root.rglob("*")), "Refusal left extra files")
                self.assertTrue(self.backup.read_bytes() == original, "Refusal modified the backup")
                self.assertTrue(self.identity.read_bytes() == identity, "Refusal modified the recovery identity")


class WizardRestoreLayout(unittest.TestCase):
    def setUp(self):
        self.host = fixture.SetupCLI()
        self.addCleanup(self.host.doCleanups)
        self.host.setUp()
        self.directory = self.host.installation
        self.directory.mkdir(mode=0o700)
        self.compose = self.directory / "compose.yaml"

        with tarfile.open(fileobj=io.BytesIO(archive_bytes())) as archive:
            with archive.extractfile("compose.yaml") as member:
                self.compose_bytes = member.read()

        self.backup = self.host.private / "wizard-backup.age"
        self.identity = self.host.private / "offline-recovery-identity"
        self.write_file(self.backup, BACKUP_BYTES)
        self.write_file(self.identity, b"fixture identity bytes\n")

    def write_file(self, path, contents, *, mode=0o600):
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
            stream.write(contents)
        path.chmod(mode)

    def assert_layout_refusal(self, reason, *, extra_files=()):
        restore, stack = bundle_modules("restore", "first_install.stack")
        files = (self.backup, self.identity, *self.directory.iterdir(), *extra_files)

        def file_snapshot():
            metadata = {path: path.stat() for path in files}
            return {
                path: (status.st_ino, status.st_mode, status.st_mtime_ns, status.st_nlink, path.read_bytes())
                for path, status in metadata.items()
            }

        before = file_snapshot()
        paths_before = set(self.host.root.rglob("*"))
        options = {
            "--directory": str(self.directory),
            "--backup-file": str(self.backup),
            "--recovery-identity": str(self.identity),
        }
        previous_approval = "d" * 64
        for command, approval in (("restore-plan", {}), ("restore-apply", {"--approve": previous_approval})):
            with self.subTest(command=command), ExitStack() as cleanup:
                for kind in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
                    cleanup.callback(signal.signal, kind, signal.getsignal(kind))
                cleanup.enter_context(patch.dict(os.environ, self.host.env, clear=True))
                cleanup.enter_context(patch.object(restore, "_operator", return_value=os.geteuid()))

                with self.assertRaises(stack.SetupError) as refusal:
                    restore.run_restore(command, options | approval)

                self.assertEqual(refusal.exception.outcome["stage"], "installation")
                self.assertEqual(refusal.exception.outcome["reason"], reason)
                self.assertFalse((self.host.root / "docker.calls").exists(), "Refusal touched Docker")
                self.assertEqual(set(self.host.root.rglob("*")), paths_before)
                for path, after in file_snapshot().items():
                    self.assertTrue(after == before[path], f"Restore refusal changed {path.name}")

    def test_existing_wizard_override_refuses_plan_and_apply_before_host_access(self):
        self.write_file(self.compose, self.compose_bytes)
        self.write_file(self.directory / "compose.override.yaml", b"services: {}\n")
        self.assert_layout_refusal("layout")

    def test_missing_compose_refuses_plan_and_apply(self):
        self.assert_layout_refusal("layout")

    def test_compose_readable_by_other_users_refuses_plan_and_apply(self):
        self.write_file(self.compose, self.compose_bytes, mode=0o644)
        self.assert_layout_refusal("private")

    def test_hardlinked_compose_refuses_plan_and_apply(self):
        self.write_file(self.compose, self.compose_bytes)
        alias = self.host.private / "compose-alias.yaml"
        os.link(self.compose, alias)
        self.assert_layout_refusal("private", extra_files=(alias,))

    def test_empty_compose_refuses_plan_and_apply(self):
        self.write_file(self.compose, b"")
        self.assert_layout_refusal("changed")

    def test_compose_over_one_mib_refuses_plan_and_apply(self):
        self.write_file(self.compose, self.compose_bytes.ljust((1 << 20) + 1, b" "))
        self.assert_layout_refusal("changed")


class RecoverCLI(unittest.TestCase):
    def test_recovery_admits_only_compatible_wizard_images(self):
        archive, stack = bundle_modules("replacement_archive", "first_install.stack")
        local = "sha256:" + "0123456789abcdef" * 4
        other_local = "sha256:" + "fedcba9876543210" * 4
        package = "ghcr.io/void-deck/ponsonby-server"
        published = f"{package}@{local}"
        other_published = f"{package}@{other_local}"
        wrong_package = f"ghcr.io/void-deck/unrelated-server@{local}"

        for label, archived, installer in (
            ("same local image ID", local, local),
            ("same published digest", published, published),
            ("different digests of the public package", published, other_published),
        ):
            with self.subTest(label=label):
                self.assertIsNone(archive.require_compatible_image(archived, installer))

        for label, archived, installer in (
            ("different local image IDs", local, other_local),
            ("local archive with a public installer", local, published),
            ("public archive with a local installer", published, local),
            ("unrelated archived package", wrong_package, published),
            ("unrelated installer package", published, wrong_package),
            ("identical unrelated packages", wrong_package, wrong_package),
            ("identical tags", f"{package}:latest", f"{package}:latest"),
            ("identical invalid strings", "invalid-image", "invalid-image"),
            ("truncated archived digest", published[:-1], published),
            ("nonhex installer digest", published, other_published[:-1] + "g"),
            ("uppercase local digest", "sha256:" + "AB" * 32, local),
            ("published digest with trailing newline", published + "\n", published),
        ):
            with self.subTest(label=label):
                with self.assertRaises(stack.SetupError):
                    archive.require_compatible_image(archived, installer)

    def test_refuses_invalid_recovery_options_before_host_access(self):
        host = fixture.SetupCLI()
        self.addCleanup(host.doCleanups)
        host.setUp()
        help_result = host.command("--help")
        self.assertEqual(help_result.returncode, 0)
        self.assertIn(b"recover", help_result.stdout, "Find recover in the packaged CLI help")
        backup = host.private / "restore-source.age"
        identity = host.private / "offline-recovery-identity"
        for path, contents in ((backup, STATE), (identity, b"AGE-SECRET-KEY-FICTIONAL-RECOVERY\n")):
            path.write_bytes(contents)
            path.chmod(0o600)
        directory = ("--directory", str(host.installation))
        ciphertext = ("--backup-file", str(backup))
        secret = ("--recovery-identity", str(identity))
        digest = ("--backup-sha256", "ab" * 32)
        approval = ("--approve", "cd" * 32)
        paths = (*directory, *ciphertext, *secret)
        before = set(host.root.rglob("*"))
        for label, args in (
            ("missing directory", ("plan", *ciphertext, *secret, *digest)),
            ("missing backup", ("plan", *directory, *secret, *digest)),
            ("missing identity", ("plan", *directory, *ciphertext, *digest)),
            ("relative directory", ("plan", "--directory", "install", *ciphertext, *secret, *digest)),
            ("missing plan digest", ("plan", *paths)),
            ("uppercase digest", ("plan", *paths, digest[0], digest[1].upper())),
            ("short digest", ("plan", *paths, digest[0], digest[1][:-1])),
            ("non-hex digest", ("plan", *paths, digest[0], "z" + digest[1][1:])),
            ("duplicate digest", ("plan", *paths, *digest, *digest)),
            ("approval during planning", ("plan", *paths, *digest, *approval)),
            ("missing apply digest", ("apply", *paths, *approval)),
            ("missing apply approval", ("apply", *paths, *digest)),
            ("malformed approval", ("apply", *paths, *digest, approval[0], "not-a-hash")),
        ):
            with self.subTest(label=label):
                result = host.command("recover", *args)
                self.assertGreater(result.returncode, 0, "Expected a recovery option refusal")
                output = result.stdout + result.stderr
                for private in (os.fsencode(identity), b"AGE-SECRET-KEY-", STATE):
                    self.assertFalse(private in output, "Recovery refused with private data in its output")
                self.assertFalse((host.root / "docker.calls").exists(), "Invalid options reached Docker")
                self.assertEqual(before, set(host.root.rglob("*")), "Refusal left additional files")
                self.assertTrue(backup.read_bytes() == STATE, "Refusal modified the backup")
                self.assertTrue(identity.read_bytes() == b"AGE-SECRET-KEY-FICTIONAL-RECOVERY\n",
                                "Refusal modified the recovery identity")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    fixture.BINARY = str(parser.parse_args().binary.resolve(strict=True))
    unittest.main(argv=[sys.argv[0]], verbosity=2)
