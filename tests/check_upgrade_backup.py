# SPDX-License-Identifier: AGPL-3.0-only
"""Verify age recovery archives through the packaged setup CLI on a simulated host."""

import argparse
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import unittest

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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    fixture.BINARY = str(parser.parse_args().binary.resolve(strict=True))
    unittest.main(argv=[sys.argv[0]], verbosity=2)
