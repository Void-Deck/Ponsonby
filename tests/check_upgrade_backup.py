# SPDX-License-Identifier: AGPL-3.0-only
"""Verify age recovery archives through the packaged setup CLI on a simulated host."""

import argparse
from contextlib import ExitStack, contextmanager
import ctypes
import fcntl
import hashlib
from importlib import import_module
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import termios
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
        return bundle_modules("encrypted_backup", "upgrade", "first_install.stack")

    def reviewed_destination(self, encrypted, directory, directory_fd):
        return encrypted.review_encrypted_backup(
            {"--backup-file": str(self.backup), "--recovery-identity": str(self.identity)},
            directory,
            directory_fd,
        )

    def test_refuses_distinct_destination_path_with_installation_directory_identity(self):
        encrypted, _, stack = self.upgrade_modules()
        setup_error = stack.SetupError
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
        self.assert_original_recovery_after_backup_failure("verified", None)

    def test_backup_failure_reports_the_first_unsuccessful_original_recovery_check(self):
        for scenario, check in (
            ("configuration changed", "configuration"),
            ("stopped check refused", "stopped"),
            ("restart failed", "restart"),
            ("observe failed", "installation"),
            ("observed engine changed", "installation"),
            ("discovery returned false", "discovery"),
            ("discovery raised", "discovery"),
        ):
            with self.subTest(scenario=scenario):
                self.assert_original_recovery_after_backup_failure(scenario, check)

    def assert_original_recovery_after_backup_failure(self, scenario, check):
        encrypted, upgrade, stack = self.upgrade_modules()
        setup_error = stack.SetupError
        directory = self.host.root / scenario.replace(" ", "-")
        directory.mkdir(mode=0o700)
        compose = directory / "compose.yaml"
        original = b"name: recovery-fixture\nservices: {mcp: {image: original}}\n"
        changed = b"name: operator-change\nservices: {}\n"
        private_detail = "fixture-recovery.example.invalid\n::error::FICTIONAL DOCKER OUTPUT"
        compose.write_bytes(original)
        compose.chmod(0o600)
        before = set(self.host.root.rglob("*"))
        compose_inode = compose.stat().st_ino
        host = {
            "directory": directory, "project": "recovery-fixture",
            "mcp": "mcp.example.invalid", "issuer": "login.example.invalid",
            "sending": stack.Sending(),
        }
        observed = {
            "engine": "fixture-engine", "networks": {}, "volumes": {},
            "containers": {"mcp": "c" * 64},
        }
        running = True
        events = []

        def observe():
            if "backup" in events:
                events.append("installation")
                self.assertTrue(running)
                if scenario == "observe failed":
                    raise KeyError(private_detail)
                if scenario == "observed engine changed":
                    return observed | {"engine": private_detail}
            return observed

        def stop(reviewed):
            nonlocal running
            self.assertEqual(reviewed, observed)
            self.assertTrue(running)
            events.append("stop")
            running = False

        def verify_shutdown(reviewed):
            self.assertEqual(reviewed, observed)
            self.assertFalse(running)
            if "backup" in events:
                events.append("stopped")
                if scenario == "stopped check refused":
                    raise setup_error(private_detail)
            else:
                events.append("initial stopped check")

        def restart(reviewed):
            nonlocal running
            self.assertEqual(reviewed, observed)
            self.assertFalse(running)
            events.append("restart")
            if scenario == "restart failed":
                raise OSError(private_detail)
            running = True

        current = SimpleNamespace(
            host=SimpleNamespace(**host, image="fixture@sha256:" + "a" * 64),
            _compose_bytes=original, observe=Mock(side_effect=observe),
            owner_checks=Mock(return_value={"owner": "fixture"}), check_image=Mock(),
            stop_reviewed=Mock(side_effect=stop), check_stopped=Mock(side_effect=verify_shutdown),
            restart_reviewed=Mock(side_effect=restart), mailbox_owners_active=Mock(return_value=True),
        )
        target = SimpleNamespace(
            host=SimpleNamespace(**host, image="fixture@sha256:" + "b" * 64),
            _compose_bytes=b"name: recovery-fixture\nservices: {mcp: {image: target}}\n",
            _prepare_image=Mock(), _installed_compose=Mock(), check_image=Mock(), _stop_connections=Mock(),
            mailbox_owners_active=Mock(return_value=True),
        )

        def fail_backup(stack, staged):
            self.assertIs(stack, current)
            self.assertIsNotNone(staged)
            current.check_stopped.assert_called_with(observed)
            self.assertFalse(running)
            events.append("backup")
            if scenario == "configuration changed":
                compose.write_bytes(changed)
            raise setup_error("fixture backup write failure")

        def check_routes(host):
            self.assertIs(host, current.host)
            self.assertTrue(running)
            if "backup" in events:
                events.append("discovery")
                if scenario == "discovery raised":
                    raise ValueError(private_detail)
                return scenario != "discovery returned false"
            return True

        route = Mock(side_effect=check_routes)
        notify = Mock()
        with ExitStack() as cleanup:
            for kind in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
                cleanup.callback(signal.signal, kind, signal.getsignal(kind))
            directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            cleanup.callback(os.close, directory_fd)
            recovery = self.reviewed_destination(encrypted, directory, directory_fd)
            save = cleanup.enter_context(patch.object(upgrade, "save_encrypted_backup", side_effect=fail_backup))
            with self.assertRaises(upgrade.UpgradeFailure) as failure:
                upgrade.perform(
                    directory_fd, current, target, observed, notify, route,
                    encrypted=recovery, requires_activation=False,
                )

        outcome = failure.exception.outcome
        self.assertEqual(outcome["stage"], "backup")
        self.assertEqual(outcome["backup"], str(self.backup))
        if check is None:
            self.assertEqual(outcome["recovery"], "originalVerified")
            self.assertNotIn("recoveryCheck", outcome)
        else:
            self.assertEqual(outcome["recovery"], "checkOriginal")
            self.assertEqual(outcome.get("recoveryCheck"), check)
        for fragment in ("fixture-recovery.example.invalid", "::error::", "FICTIONAL DOCKER OUTPUT"):
            self.assertNotIn(fragment, json.dumps(outcome))
            self.assertNotIn(fragment, str(failure.exception))
        save.assert_called_once()
        current.stop_reviewed.assert_called_once_with(observed)
        expected_recovery = ("stopped", "restart", "installation", "discovery")
        attempted_count = 0 if check == "configuration" else len(expected_recovery)
        if check in expected_recovery:
            attempted_count = expected_recovery.index(check) + 1
        self.assertEqual(events, ["stop", "initial stopped check", "backup", *expected_recovery[:attempted_count]])
        self.assertEqual(running, check in (None, "installation", "discovery"))
        self.assertEqual(route.call_count, 2 if check in (None, "discovery") else 1)
        self.assertIn("stopping", [report.args[0] for report in notify.call_args_list])
        self.assertNotIn("backedUp", [report.args[0] for report in notify.call_args_list])
        target._installed_compose.assert_not_called()
        self.assertEqual(compose.read_bytes(), changed if check == "configuration" else original)
        self.assertEqual(compose.stat().st_ino, compose_inode)
        self.assertEqual(set(self.host.root.rglob("*")), before)

    def test_verifies_real_age_archive_without_docker_or_installation(self):
        for tasks in (False, True):
            with self.subTest(tasks=tasks):
                self.write_private(self.backup, self.encrypt(archive_bytes(tasks=tasks)))
                self.assert_verification()
                self.backup.unlink()

    def test_recovery_menu_requires_a_private_terminal(self):
        before = set(self.host.root.rglob("*"))
        result = self.host.command("recovery", "--plain", input="PRIVATE-NONTERMINAL-INPUT\n")
        self.assertNotEqual(result.returncode, 0)
        output = result.stdout + result.stderr
        self.assertRegex(output, rb"(?i)terminal|interactive")
        for value in (b"PRIVATE-NONTERMINAL-INPUT", b"Encrypted backup file", b"Recovery identity file"):
            self.assertFalse(value in output, "Nonterminal invocation exposed input or prompted")
        self.assertEqual(set(self.host.root.rglob("*")), before)

    def test_recovery_menu_cancel_is_the_default_in_the_documented_order(self):
        before = set(self.host.root.rglob("*"))
        options = (
            "Verify an encrypted backup", "Restore on the original host",
            "Recover on a replacement host", "Cancel",
        )
        with self.host.start_interactive("recovery", "--plain") as (terminal, process):
            screen = fixture.plain_setup_prompt(terminal, options[0], option="Cancel")
            rows = [screen.index(option) for option in options]
            self.assertEqual(rows, sorted(rows))
            os.write(terminal, b"\r")
            outcome = fixture.terminal_text(fixture.read_terminal(terminal))
            self.assertNotEqual(process.wait(timeout=5), 0)
            self.assertIn("Recovery canceled before changes.", outcome)
            self.assertNotIn("Encrypted backup file", outcome)
        self.assertEqual(set(self.host.root.rglob("*")), before)

    def test_recovery_menu_ctrl_c_before_input_keeps_files_and_docker_untouched(self):
        before = set(self.host.root.rglob("*"))
        with self.host.start_interactive("recovery", "--plain", columns=36, rows=14) as (terminal, process):
            verify = "Verify an encrypted backup"
            screen = fixture.plain_setup_prompt(terminal, verify, option="Cancel")
            fixture.choose_setup_option(terminal, screen, verify)
            fixture.plain_setup_prompt(terminal, "Encrypted backup file")
            os.write(terminal, b"\x03")
            outcome = fixture.terminal_text(fixture.read_terminal(terminal))
            self.assertNotEqual(process.wait(timeout=5), 0)
            self.assertIn("Recovery canceled before changes.", outcome)
            self.assertNotIn("Recovery identity file", outcome)
        self.assertEqual(set(self.host.root.rglob("*")), before)

    def enter_guided_backup_verification(self, terminal, identity, *, plain):
        verify = "Verify an encrypted backup"
        if plain:
            screen = fixture.plain_setup_prompt(terminal, verify, option="Cancel")
            fixture.choose_setup_option(terminal, screen, verify)
        else:
            previous_choices = ("Recover on a replacement host", "Restore on the original host", verify)
            initial_screen = fixture.read_terminal(
                terminal,
                ready=lambda data: all(fixture.rendered_menu_choice(data, option)
                                       for option in (*previous_choices, "Cancel")),
                expected="the styled recovery choices",
            )
            # Later redraws may only paint the rows whose selection changed.
            for option in previous_choices:
                previous = fixture.rendered_menu_choice(initial_screen, option)
                self.assertIsNotNone(previous)
                os.write(terminal, b"\x1b[A")

                def selection_changed(data):
                    current = fixture.rendered_menu_choice(data, option)
                    return current is not None and current != previous

                fixture.read_terminal(terminal, ready=selection_changed, expected=f"selected {option}")
            os.write(terminal, b"\r")
        backup_prompt = self.recovery_input_prompt(terminal, "Encrypted backup file", plain=plain)
        os.write(terminal, os.fsencode(self.backup) + b"\r")
        identity_prompt = self.recovery_input_prompt(terminal, "Recovery identity file", plain=plain)
        os.write(terminal, os.fsencode(identity) + b"\r")
        return backup_prompt + identity_prompt

    def recovery_input_prompt(self, terminal, label, *, plain):
        if plain:
            return fixture.plain_setup_prompt(terminal, label)
        prompt = fixture.read_terminal(
            terminal, ready=lambda data: label in fixture.terminal_text(data), expected=label,
        )
        return fixture.terminal_text(prompt)

    def test_recovery_menu_verifies_ciphertext_privately_with_no_installation_or_docker(self):
        ciphertext = self.encrypt(archive_bytes())
        self.write_private(self.backup, ciphertext)
        identity_bytes = self.identity.read_bytes()
        (self.host.root / "bin" / "docker").unlink()
        self.assert_verification()
        before = set(self.host.root.rglob("*"))
        for plain in (True, False):
            arguments = ("--plain",) if plain else ()
            with self.subTest(plain=plain), self.host.start_interactive(
                "recovery", *arguments, columns=72,
            ) as (terminal, process):
                prompts = self.enter_guided_backup_verification(terminal, self.identity, plain=plain)
                outcome = fixture.terminal_text(fixture.read_terminal(terminal, timeout=15))
                self.assertEqual(process.wait(timeout=5), 0)
                self.assertIn("Encrypted backup verified.", outcome)
                self.assert_private_recovery_transcript(prompts + outcome, self.identity)
            self.assertEqual(set(self.host.root.rglob("*")), before)
            self.assertTrue(self.identity.read_bytes() == identity_bytes, "Verification changed the identity")
            self.assertTrue(self.backup.read_bytes() == ciphertext, "Verification changed the backup")

    def test_recovery_menu_refuses_a_valid_backup_with_the_wrong_identity(self):
        wrong, _ = self.new_identity("unrelated-recovery-identity")
        ciphertext = self.encrypt(archive_bytes())
        self.write_private(self.backup, ciphertext)
        identity_bytes = wrong.read_bytes()
        before = set(self.host.root.rglob("*"))
        with self.host.start_interactive("recovery", "--plain") as (terminal, process):
            prompts = self.enter_guided_backup_verification(terminal, wrong, plain=True)
            outcome = fixture.terminal_text(fixture.read_terminal(terminal, timeout=15))
            self.assertNotEqual(process.wait(timeout=5), 0)
            self.assertNotIn("Encrypted backup verified.", outcome)
            self.assertRegex(outcome, r"(?i)refus|could not|cannot|unable|failed|invalid")
            self.assert_private_recovery_transcript(prompts + outcome, wrong)
        self.assertEqual(set(self.host.root.rglob("*")), before)
        self.assertTrue(wrong.read_bytes() == identity_bytes, "Refusal changed the identity")
        self.assertTrue(self.backup.read_bytes() == ciphertext, "Refusal changed the backup")

    def assert_private_recovery_transcript(self, transcript, identity):
        for value in (self.backup.name, identity.name, "AGE-SECRET-KEY-", STATE.decode().strip()):
            self.assertFalse(value in transcript, "Guided verification exposed private inputs or archive contents")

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


class StandaloneBackupCLI(unittest.TestCase):
    def setUp(self):
        self.host = fixture.SetupCLI()
        self.addCleanup(self.host.doCleanups)
        self.host.setUp()
        self.host.direct_files(fixture.direct_compose_fixture(), fixture.direct_address_override())
        self.backup = self.host.private / "PRIVATE-BACKUP-DESTINATION.age"
        self.identity = self.host.private / "PRIVATE-RECOVERY-IDENTITY"

    def options(self, *, directory=None, backup=None, identity=None):
        return (
            "--directory", str(self.host.installation if directory is None else directory),
            "--backup-file", str(self.backup if backup is None else backup),
            "--recovery-identity", str(self.identity if identity is None else identity),
        )

    def create_identity(self):
        for name in ("age", "age-keygen"):
            program = shutil.which(name)
            self.assertIsNotNone(program, f"Install {name} before running the recovery archive suite")
            (self.host.root / "bin" / name).symlink_to(Path(program).resolve(strict=True))
        generated = subprocess.run(
            ["age-keygen", "-pq=false", "-o", self.identity], env=self.host.env,
            cwd=self.host.root, stdin=subprocess.DEVNULL, capture_output=True, timeout=10,
        )
        self.assertEqual(generated.returncode, 0, "Generate the disposable age identity")
        self.assertEqual(stat.S_IMODE(self.identity.stat().st_mode), 0o600)

    def snapshot(self):
        entries = {}
        for directory in (self.host.installation, self.host.private, self.host.root / "home"):
            for path in (directory, *sorted(directory.rglob("*"))):
                info = path.lstat()
                contents = None
                if stat.S_ISLNK(info.st_mode):
                    contents = os.readlink(path)
                elif stat.S_ISREG(info.st_mode):
                    contents = path.read_bytes()
                entries[path] = (info.st_mode, info.st_ino, info.st_mtime_ns, contents)
        return entries

    def assert_preserved(self, before):
        self.assertTrue(self.snapshot() == before, "Backup refusal or cancellation changed a fixture file")
        self.host.assert_docker_calls_read_only()

    def assert_refused(self, operation, args, *, reason):
        before = self.snapshot()
        result = self.host.command("backup", operation, *args)
        output = result.stdout + result.stderr
        for private in (
            os.fsencode(self.host.root), b"PRIVATE-RECOVERY-IDENTITY", b"PRIVATE-BACKUP-DESTINATION",
            b"AGE-SECRET-KEY-", b"mcp.example.invalid", b"login.example.invalid",
            b"PRIVATE-DOCKER-METADATA", b"PRIVATE-INVALID-IDENTITY-CONTENT",
        ):
            self.assertFalse(private in output, "The refusal exposed private input or host data")
        report = self.host.machine_response(result, error=True)
        self.assertIsInstance(report.get("message"), str)
        self.assertRegex(report["message"], reason)
        self.assertNotIn("approval", report, "A refused command returned an approval")
        self.assertNotIn("backupDigest", report, "A refused command reported a completed archive")
        self.assert_preserved(before)

    def test_refuses_invalid_options_with_closed_stdin(self):
        self.create_identity()
        options = self.options()
        option_reason = r"(?i)option|argument|usage|required|empty|duplicate|directory|backup|identity"
        approval_reason = r"(?i)approv|hash|option|usage"
        for label, operation, args, reason in (
            ("missing identity", "plan", options[:-2], option_reason),
            ("unknown option", "plan", (*options, "--unexpected"), option_reason),
            ("duplicate destination", "plan", (*options, *options[2:4]), option_reason),
            ("empty identity", "plan", self.options(identity=""), option_reason),
            ("relative installation", "plan", self.options(directory="install"), option_reason),
            ("relative destination", "plan", self.options(backup="backup.age"), option_reason),
            ("relative identity", "plan", self.options(identity="identity"), option_reason),
            ("approval supplied to plan", "plan", (*options, "--approve", "a" * 64), approval_reason),
            ("missing approval", "apply", options, approval_reason),
            ("uppercase approval", "apply", (*options, "--approve", "A" * 64), approval_reason),
            ("short approval", "apply", (*options, "--approve", "a" * 63), approval_reason),
            ("duplicate approval", "apply", (*options, "--approve", "a" * 64, "--approve", "a" * 64),
             approval_reason),
        ):
            with self.subTest(case=label):
                self.assert_refused(operation, args, reason=reason)

    def test_refuses_unsafe_backup_paths_without_changing_inputs(self):
        self.create_identity()
        malformed = self.host.private / "malformed-key"
        malformed.write_bytes(b"PRIVATE-INVALID-IDENTITY-CONTENT\n")
        malformed.chmod(0o600)
        weak = self.host.private / "weak-key"
        weak.write_bytes(self.identity.read_bytes())
        weak.chmod(0o644)
        link = self.host.private / "identity-link"
        link.symlink_to(self.identity)
        inside = self.host.installation / "inside-key"
        inside.write_bytes(self.identity.read_bytes())
        inside.chmod(0o600)
        self.backup.write_bytes(BACKUP_BYTES)
        self.backup.chmod(0o600)
        absent = self.host.private / "unused-backup.age"
        for label, options, reason in (
            ("existing archive", self.options(), r"(?i)destination|exist|overwrite|backup file"),
            ("directory used as destination", self.options(backup=self.host.private),
             r"(?i)destination|exist|directory|backup file"),
            ("destination inside installation", self.options(backup=self.host.installation / "inside.age"),
             r"(?i)destination|outside|separate|backup file"),
            ("directory used as identity", self.options(backup=absent, identity=self.host.private),
             r"(?i)identity|regular file"),
            ("symlink identity", self.options(backup=absent, identity=link), r"(?i)identity|symbolic|symlink"),
            ("weak identity permissions", self.options(backup=absent, identity=weak), r"(?i)identity|permission"),
            ("identity inside installation", self.options(backup=absent, identity=inside),
             r"(?i)identity|outside|separate"),
            ("malformed identity", self.options(backup=absent, identity=malformed), r"(?i)identity|\bage\b"),
        ):
            with self.subTest(case=label):
                self.assert_refused("plan", options, reason=reason)

    def test_manage_offers_backup_and_ctrl_c_keeps_the_identity_private(self):
        self.create_identity()
        before = self.snapshot()
        labels = (
            "System status", "Run diagnostics", "Check for updates", "Backup verification and recovery",
            "Restart services", "Upgrade existing installation", "Start a new installation",
            "Create an encrypted backup", "Done", "Cancel",
        )
        with self.host.start_interactive("manage", "--plain", "--directory", str(self.host.installation)) as (
            terminal, process,
        ):
            menu = fixture.plain_setup_prompt(terminal, "System status", option="Cancel")
            positions = []
            for label in labels:
                row = re.search(rf"(?m)^[ \t]*\d+[.)][ \t]+{re.escape(label)}(?=\s|$)", menu)
                self.assertIsNotNone(row, f"The Manage menu did not offer {label}")
                positions.append(row.start())
            self.assertEqual(positions, sorted(positions), "Backup must appear after new installation and before Done")
            fixture.choose_setup_option(terminal, menu, "Create an encrypted backup")
            destination = fixture.plain_setup_prompt(terminal, "Encrypted backup file")
            os.write(terminal, os.fsencode(self.backup) + b"\r")
            identity = fixture.plain_setup_prompt(terminal, "Recovery identity file")
            self.assertFalse(termios.tcgetattr(terminal)[3] & termios.ECHO, "The identity path prompt echoes")
            os.write(terminal, os.fsencode(self.identity) + b"\x03")

            def menu_returned(content):
                screen = fixture.terminal_text(content).rstrip()
                return "System status" in screen and "Done" in screen and screen.endswith((":", ">"))

            cancelled = fixture.read_terminal(
                terminal, ready=menu_returned,
            )
            outcome = fixture.terminal_text(cancelled)
            if menu_returned(cancelled):
                fixture.choose_setup_option(terminal, outcome, "Done")
                outcome += fixture.terminal_text(fixture.read_terminal(terminal))
            process.wait(timeout=5)
            self.assertTrue(termios.tcgetattr(terminal)[3] & termios.ECHO, "The terminal echo was not restored")
        transcript = menu + destination + identity + outcome
        self.assertFalse(str(self.identity) in transcript, "The terminal exposed the recovery identity path")
        self.assertFalse("AGE-SECRET-KEY-" in transcript, "The terminal exposed the recovery identity")
        self.assertNotIn("Encrypted backup verified", transcript)
        self.assert_preserved(before)


class StandaloneBackupSafetyTests(fixture.RestartSimulation, unittest.TestCase):
    def prepare_backup(self, *, after_first_start=None):
        self.reset_deployment()
        self.after_stop = None
        self.after_first_start = after_first_start
        self.project.owner_checks = Mock()
        backup_area = tempfile.TemporaryDirectory(prefix="ponsonby-backup-safety-")
        self.addCleanup(backup_area.cleanup)
        root = Path(backup_area.name).resolve()
        self.backup_parent = root / "archives"
        self.backup_parent.mkdir(mode=0o700)
        self.backup_path = self.backup_parent / "fictional-backup.age"
        self.identity_path = root / "fictional-recovery-identity"
        self.ciphertext = None
        self.backup_writes = Mock(side_effect=self.publish_fixture_backup)
        self.backup_request, = bundle_modules("backup_request")
        age_keygen = self.backup_tool("age-keygen")
        self.run_backup_tool(age_keygen, "-pq=false", "-o", self.identity_path)
        self.identity_bytes = self.identity_path.read_bytes()
        self.recipient = self.run_backup_tool(age_keygen, "-y", self.identity_path).decode("ascii").strip()
        return {
            "--directory": str(self.directory),
            "--backup-file": str(self.backup_path),
            "--recovery-identity": str(self.identity_path),
        }

    def backup_tool(self, name):
        executable = shutil.which(name)
        self.assertIsNotNone(executable, f"Install {name} before running the backup safety tests")
        return Path(executable).resolve(strict=True)

    def run_backup_tool(self, program, *arguments, input=b""):
        result = subprocess.run([program, *arguments], input=input, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, f"The fixture {program.name} operation failed")
        return result.stdout

    def publish_fixture_backup(self, _, archive):
        self.assertFalse(self.running, "Backup packaging started while a reviewed service was running")
        self.assertEqual(archive.backup.path, self.backup_path)
        self.assertIsNotNone(self.ciphertext, "Unexpected archive publication")
        archive.output.write(self.ciphertext)
        archive.output.flush()
        os.fsync(archive.output.fileno())
        os.link(
            archive.name, archive.backup.path.name,
            src_dir_fd=archive.parent, dst_dir_fd=archive.parent, follow_symlinks=False,
        )
        return hashlib.sha256(self.ciphertext).hexdigest()

    @contextmanager
    def backup_operations(self):
        with (
            patch.object(self.restart, "installed_project", return_value=self.project),
            patch.object(self.restart, "docker_engine_id", return_value=self.ENGINE),
            patch.object(self.restart, "_docker", side_effect=self.docker),
            patch.object(self.installed, "_docker", side_effect=self.docker),
            patch.object(self.status, "installed_project", return_value=self.project),
            patch.object(self.status, "docker_engine_id", return_value=self.ENGINE),
            patch.object(self.status, "_docker", side_effect=self.docker),
            patch.object(self.stack, "_docker", side_effect=self.docker),
            patch.object(self.backup_request, "save_encrypted_backup", self.backup_writes),
        ):
            yield

    def assert_backup_ready(self, arguments):
        plan = self.restart.restart("backup-plan", arguments, self.probe_route)
        self.assertEqual(plan.get("status"), "ready")
        self.assertEqual(plan.get("services"), sorted(self.containers))
        self.assertEqual(plan.get("currentImage"), fixture.DIRECT_IMAGE)
        self.assertIs(plan.get("downtime"), True)
        self.assertRegex(plan["approval"], r"\A[0-9a-f]{64}\Z")
        self.assertIn(self.recipient, json.dumps(plan["encryptedBackup"]))
        self.assertIn(str(self.backup_path), json.dumps(plan["encryptedBackup"]))
        self.assertEqual(plan["encryptedBackup"].get("format"), "age-tar-v1")
        self.assert_no_backup_downtime()
        self.assertFalse(self.backup_path.exists())
        return plan["approval"]

    def assert_no_backup_downtime(self):
        self.assertEqual(self.stop_calls, 0)
        self.assertEqual(self.start_calls, [])
        self.assertEqual(self.running, set(self.containers))
        self.assertEqual(self.compose.read_bytes(), self.compose_bytes)
        self.backup_writes.assert_not_called()

    def assert_backup_refusal(self, outcome, *expected_checks):
        self.assertEqual(outcome.get("status"), "error")
        self.assertIn(outcome.get("check"), expected_checks)
        rendered = json.dumps(outcome)
        for private in (
            str(self.directory), str(self.identity_path), str(self.backup_path),
            "AGE-SECRET-KEY-", "mcp.example.invalid", "login.example.invalid", "fixture-age-diagnostic",
        ):
            self.assertFalse(private in rendered, "The refusal disclosed private backup evidence")

    def test_backup_plan_and_apply_refuse_unusable_age_operations(self):
        for failure in ("encrypt", "decrypt"):
            with self.subTest(failure=failure):
                arguments = self.prepare_backup()
                real_age = shlex.quote(str(self.backup_tool("age")))
                tools = self.identity_path.parent / "broken-tools"
                tools.mkdir(mode=0o700)
                age = tools / "age"
                refuse = 'echo fixture-age-diagnostic >&2\nexit 7\n'
                if failure == "encrypt":
                    body = 'if [ "$1" = "--version" ]; then echo v1.3.1; exit 0; fi\n' + refuse
                else:
                    body = (
                        'for argument in "$@"; do\n'
                        '  case "$argument" in -d|--decrypt)\n' + refuse + ';; esac\n'
                        f'done\nexec {real_age} "$@"\n'
                    )
                age.write_text("#!/bin/sh\n" + body, encoding="ascii")
                age.chmod(0o700)
                fixture_path = str(tools) + os.pathsep + os.environ["PATH"]
                with self.backup_operations():
                    approval = self.assert_backup_ready(arguments)
                    with patch.dict(os.environ, {"PATH": fixture_path}):
                        for command, options in (
                            ("backup-plan", arguments),
                            ("backup-apply", arguments | {"--approve": approval}),
                        ):
                            with self.subTest(command=command):
                                outcome = self.restart.restart(command, options, self.probe_route)
                                self.assert_backup_refusal(outcome, "destination", "approval")
                                self.assert_no_backup_downtime()
                                self.assertFalse(self.backup_path.exists())

    def test_backup_plan_refuses_an_unusable_recovery_identity(self):
        arguments = self.prepare_backup()
        self.identity_path.write_text(
            f"# public key: {self.recipient}\nAGE-SECRET-KEY-INVALID\n",
            encoding="ascii",
        )
        with self.backup_operations():
            outcome = self.restart.restart("backup-plan", arguments, self.probe_route)
        self.assert_backup_refusal(outcome, "destination")
        self.assert_no_backup_downtime()
        self.assertFalse(self.backup_path.exists())

    def test_backup_apply_refuses_recipient_parent_or_destination_changes_during_preflight(self):
        for change in ("recipient", "parent", "destination"):
            with self.subTest(change=change):
                arguments = self.prepare_backup()
                claimed_bytes = b"operator-owned destination\n"
                replace_input = Mock()

                def change_during_route_probe(host):
                    if not replace_input.called:
                        if change == "recipient":
                            replacement = self.identity_path.with_name("replacement-recovery-identity")
                            self.run_backup_tool(self.backup_tool("age-keygen"), "-pq=false", "-o", replacement)
                            replacement.replace(self.identity_path)
                        elif change == "parent":
                            self.backup_parent.rename(self.backup_parent.with_name("moved-archives"))
                            self.backup_parent.mkdir(mode=0o700)
                        else:
                            with self.backup_path.open("xb") as stream:
                                stream.write(claimed_bytes)
                        replace_input()
                    return self.probe_route(host)

                with self.backup_operations():
                    approval = self.assert_backup_ready(arguments)
                    outcome = self.restart.restart(
                        "backup-apply", arguments | {"--approve": approval}, change_during_route_probe,
                    )
                replace_input.assert_called_once()
                self.assert_backup_refusal(outcome, "destination", "approval")
                self.assert_no_backup_downtime()
                if change == "destination":
                    self.assertEqual(self.backup_path.read_bytes(), claimed_bytes)
                else:
                    self.assertFalse(self.backup_path.exists())
                if change == "parent":
                    self.assertFalse((self.backup_parent.with_name("moved-archives") / self.backup_path.name).exists())

    def test_backup_apply_refuses_service_restart_during_age_preflight(self):
        arguments = self.prepare_backup()
        real_age = shlex.quote(str(self.backup_tool("age")))
        tools = self.identity_path.parent / "age-roundtrip-tools"
        tools.mkdir(mode=0o700)
        age = tools / "age"
        arm_restart = tools / "restart-on-decrypt"
        observed_start = tools / "mcp-started-at"
        replacement_start = "2026-06-02T03:04:07.000000000Z"
        age.write_text(
            '#!/bin/sh\n'
            f'if [ -f {shlex.quote(str(arm_restart))} ]; then\n'
            '  for argument in "$@"; do\n'
            '    case "$argument" in -d|--decrypt)\n'
            f'      {real_age} "$@" || exit "$?"\n'
            f'      printf "%s\\n" {shlex.quote(replacement_start)} > {shlex.quote(str(observed_start))}\n'
            '      exit "$?"\n'
            '      ;;\n'
            '    esac\n'
            '  done\n'
            'fi\n'
            f'exec {real_age} "$@"\n',
            encoding="ascii",
        )
        age.chmod(0o700)
        original_inspect = self.inspect_container

        def inspect_current_start(role, template):
            if role == "mcp" and observed_start.is_file():
                self.starts[role] = observed_start.read_text(encoding="ascii").strip()
            return original_inspect(role, template)

        fixture_path = str(tools) + os.pathsep + os.environ["PATH"]
        with (
            self.backup_operations(),
            patch.object(self, "inspect_container", side_effect=inspect_current_start),
            patch.dict(os.environ, {"PATH": fixture_path}),
        ):
            approval = self.assert_backup_ready(arguments)
            self.assertFalse(observed_start.exists())
            arm_restart.touch()
            outcome = self.restart.restart(
                "backup-apply", arguments | {"--approve": approval}, self.probe_route,
            )

        self.assertEqual(observed_start.read_text(encoding="ascii").strip(), replacement_start)
        self.assertEqual(self.starts["mcp"], replacement_start)
        self.assert_backup_refusal(outcome, "approval", "services", "installation")
        self.assert_no_backup_downtime()
        self.assertFalse(self.backup_path.exists())

    def test_backup_apply_checks_the_published_archive_after_service_start(self):
        for change in ("none", "deleted", "replaced", "same bytes at another inode"):
            with self.subTest(change=change):
                foreign_bytes = b"operator-owned replacement\n"
                changed_archive = Mock()

                def during_start():
                    self.assertEqual(self.backup_path.read_bytes(), self.ciphertext)
                    if change == "deleted":
                        self.backup_path.unlink()
                    elif change != "none":
                        original = self.backup_path.stat()
                        replacement = self.backup_path.with_name("operator-replacement.age")
                        replacement.write_bytes(foreign_bytes if change == "replaced" else self.ciphertext)
                        replacement.chmod(stat.S_IMODE(original.st_mode))
                        os.utime(replacement, ns=(original.st_atime_ns, original.st_mtime_ns))
                        replacement_inode = replacement.stat().st_ino
                        self.assertNotEqual(replacement_inode, original.st_ino)
                        replacement.replace(self.backup_path)
                        changed_archive(replacement_inode)
                        return
                    changed_archive()

                arguments = self.prepare_backup(after_first_start=during_start)
                age = self.backup_tool("age")
                payload = b"synthetic stopped project data\n"
                self.ciphertext = self.run_backup_tool(age, "-r", self.recipient, input=payload)
                with self.backup_operations():
                    approval = self.assert_backup_ready(arguments)
                    outcome = self.restart.restart(
                        "backup-apply", arguments | {"--approve": approval}, self.probe_route,
                    )
                changed_archive.assert_called_once()
                self.backup_writes.assert_called_once()
                self.assertEqual(self.stop_calls, 1)
                self.assertEqual(self.compose.read_bytes(), self.compose_bytes)
                self.assertTrue(self.identity_path.read_bytes() == self.identity_bytes)
                if change == "none":
                    self.assertEqual(outcome, {
                        "status": "backedUp", "services": sorted(self.containers),
                        "currentImage": fixture.DIRECT_IMAGE, "route": "verified",
                        "backupDigest": hashlib.sha256(self.ciphertext).hexdigest(),
                    })
                    self.assertEqual(self.start_calls, self.START_GROUPS)
                    self.assertEqual(self.running, set(self.containers))
                    self.assertEqual(self.probe_states[-1], set(self.containers))
                    self.assertEqual(self.backup_path.read_bytes(), self.ciphertext)
                    self.assertEqual(
                        self.run_backup_tool(age, "-d", "-i", self.identity_path, input=self.ciphertext),
                        payload,
                    )
                else:
                    self.assert_backup_refusal(outcome, "verification", "finalization")
                    if change == "deleted":
                        self.assertFalse(self.backup_path.exists())
                    else:
                        self.assertEqual(self.backup_path.stat().st_ino, changed_archive.call_args.args[0])
                        self.assertEqual(
                            self.backup_path.read_bytes(), foreign_bytes if change == "replaced" else self.ciphertext,
                        )


class SSHUpgradeSummary(unittest.TestCase):
    def test_reports_only_fixed_original_recovery_checks_and_preserves_legacy_summary(self):
        receipt = {
            "status": "error", "stage": "targetEnrollment", "recovery": "checkOriginal",
            "backup": "/fictional/private-installation/backup.age",
        }
        names = ("configuration", "stopped", "restart", "installation", "discovery")
        invalid = (
            "discovery\n::error::FICTIONAL HOST OUTPUT", "other", "", None, ["restart"], {"restart": True},
        )
        records = [receipt] + [receipt | {"recoveryCheck": value} for value in (*names, *invalid)]
        worker = (
            "import json, sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "from upgrade import machine_summary\n"
            "print(json.dumps([machine_summary([record]) for record in json.load(sys.stdin)]))\n"
        )
        fixture_path = Path(__file__).resolve().parent / "ssh_install"
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-c", worker, str(fixture_path)],
            input=json.dumps(records), capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        legacy = "records=1, statuses=[error], stage=targetEnrollment, recovery=checkOriginal"
        checks = names + ("unknown",) * len(invalid)
        self.assertEqual(json.loads(result.stdout), [legacy] + [f"{legacy}, recoveryCheck={name}" for name in checks])
        self.assertEqual(result.stderr, "")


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
