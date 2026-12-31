"""Exercise the installed release's offline upgrade and rollback with real CLIs."""

from argparse import ArgumentParser
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy"))

from first_install.enrollment import MailcowRegistration, Registration
from first_install.stack import Host


PREVIOUS_IMAGE = (
    "ghcr.io/void-deck/ponsonby-server@"
    "sha256:86c0bdd2af11a3755fb1672fb881948e34bb328a21124f23250e92e41b1cd949"
)
CONTAINER_DATA = "/var/lib/ponsonby"
CONTAINER_STAGE = "/opt/ponsonby/ponsonby-stage"
DIRECTORIES = ("config", "key", "reader", "grants", "anchor", "sessions")
ENROLLMENT_FILES = {
    "grant.key": "key",
    "issuer.pem": "reader",
    "issuer-private.pem": "reader",
    "client-secret": "reader",
    "mailcow-client-secret": "reader",
}
MAILBOX = "reader@example.test"
OTHER_MAILBOX = "other@example.test"
PASSWORD = "fictional-legacy-imap-password"
LIST_FIELDS = ["from", "subject", "receivedAt", "read"]
ENABLED = {"status": "multi-mailbox-enabled"}
VERIFIED = {"status": "verified", "consent": "unchanged"}
PERMISSIONS = {"plainTextBody": True, "listEnabled": True}


class EnrollmentPayload:
    """Capture the public first-install fixture before invoking either release."""

    def run_private(self, _script, payload, *, temporary):
        if temporary:
            raise AssertionError("expected the durable enrollment payload")
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
            self.settings = {
                name: json.load(archive.extractfile(name))
                for name in ("owner.json", "config.json")
            }
            self.files = {}
            for name in ENROLLMENT_FILES:
                member = archive.getmember(name)
                if not member.isfile():
                    raise AssertionError("enrollment fixture member is not a regular file")
                with archive.extractfile(member) as source:
                    self.files[name] = (source.read(), member.mode)
        return b'{"status":"verified","consent":"unchanged"}\n'

    def activate_mailbox_owners(self):
        # A historical fixture needs the state before activation.
        pass


def write_settings(path, settings, mode=0o600):
    with path.open("w", encoding="utf-8") as file:
        json.dump(settings, file)
    path.chmod(mode)


def snapshot(directory):
    """Capture offline contents and permissions without exposing fixture bytes."""
    entries = {}
    for path in (directory, *directory.rglob("*")):
        metadata = path.lstat()
        if stat.S_ISDIR(metadata.st_mode):
            contents = None
        elif stat.S_ISREG(metadata.st_mode):
            contents = path.read_bytes()
        else:
            raise AssertionError("installation contains an unexpected file type")
        entries[path.relative_to(directory)] = (
            stat.S_IMODE(metadata.st_mode), metadata.st_uid, metadata.st_gid, contents,
        )
    return entries


class Installation:
    def __init__(self, work, docker):
        self.work = work
        self.docker = docker
        self.data = work / "data"
        self.inputs = work / "input"
        self.data.mkdir(mode=0o700)
        self.inputs.mkdir(mode=0o700)
        for directory in DIRECTORIES:
            (self.data / directory).mkdir(mode=0o700)
        self.stage_root = CONTAINER_DATA if docker else str(self.data)
        self.owner_file = self.inputs / "owner.json"
        self.stage_owner_file = "/fixture/owner.json" if docker else str(self.owner_file)
        self.config_file = self.data / "config" / "config.json"

    def prepare_enrollment(self, *, legacy):
        host = Host(
            directory=self.work / "install", project="migration-test", mcp="mcp.example.test",
            issuer="sign-in.example.test", mailcow="mailcow.example.test",
            proxy_network="migration-test-proxy", mail_network="migration-test-mail",
            imaps="fictional-imaps", https="fictional-https", resolver="", entrypoint="websecure",
            image="sha256:" + "a" * 64,
        )
        mailcow = MailcowRegistration(
            client_id="fictional-client", client_secret="fictional-secret",
        )
        payload = EnrollmentPayload()
        Registration.generate(host, mailcow).install(payload)
        owner, settings = (
            json.loads(json.dumps(payload.settings[name]).replace(CONTAINER_DATA, self.stage_root))
            for name in ("owner.json", "config.json")
        )
        owner["uid"] = os.getuid()
        for name, directory in ENROLLMENT_FILES.items():
            contents, mode = payload.files[name]
            path = self.data / directory / name
            path.write_bytes(contents)
            path.chmod(mode)
        if legacy:
            del settings["schema"]
            settings["imap"]["user"] = MAILBOX
            settings["imap"]["passwordFile"] = f"{self.stage_root}/reader/imap-password"
            settings["oauth"]["mailcowOwner"] = MAILBOX
            del owner["enrollment"]["schema"]
            owner["enrollment"]["mailbox"] = MAILBOX
            owner["enrollment"]["mailcowOwner"] = MAILBOX
            password = self.data / "reader" / "imap-password"
            password.write_text(PASSWORD, encoding="ascii")
            password.chmod(0o400)
        write_settings(self.config_file, settings, mode=0o400)
        write_settings(self.owner_file, owner, mode=0o400)
        return {**PERMISSIONS, "listFields": list(LIST_FIELDS)}

    def run(self, stage, *arguments, writable=(), stdin=None):
        if not self.docker:
            return subprocess.run(
                (stage, *arguments), cwd=self.work, input=stdin, capture_output=True,
                timeout=30, check=False, umask=0o077,
            )

        name = f"ponsonby-migration-{uuid4().hex}"
        command = [
            "docker", "run", "--rm", "--name", name, "--pull=never", "--platform=linux/amd64",
            "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--user", f"{os.getuid()}:{os.getgid()}", "--interactive",
            "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,mode=1777",
            "--mount", f"type=bind,source={self.inputs},target=/fixture,readonly",
            "--mount", f"type=bind,source={self.data},target={CONTAINER_DATA},readonly",
        ]
        for directory in writable:
            command.extend((
                "--mount", f"type=bind,source={self.data / directory},target={CONTAINER_DATA}/{directory}",
            ))
        command.extend(("--entrypoint", CONTAINER_STAGE, stage, *arguments))
        try:
            result = subprocess.run(command, input=stdin, capture_output=True, timeout=60, check=False)
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            subprocess.run(
                ("docker", "rm", "--force", name), capture_output=True, timeout=20, check=False,
            )
            raise
        if result.returncode in (125, 126, 127):
            raise RuntimeError(f"Docker could not invoke the installed CLI (exit {result.returncode})")
        return result

    def installed(self, stage, *arguments, writable=()):
        return self.run(stage, "owner-installed", self.stage_root, *arguments, writable=writable)


class MigrationTests(unittest.TestCase):
    def installation(self):
        temporary = tempfile.TemporaryDirectory(prefix="ponsonby-migration-", dir="/tmp")
        self.addCleanup(temporary.cleanup)
        return Installation(Path(temporary.name).resolve(), OPTIONS.docker)

    def read_json(self, result, operation):
        self.assertEqual(result.returncode, 0, f"{operation} failed")
        try:
            return json.loads(result.stdout)
        except (UnicodeError, ValueError):
            self.fail(f"{operation} returned invalid JSON")

    def initialize(self, install, *, legacy):
        stage = OPTIONS.previous if legacy else OPTIONS.candidate
        access = install.prepare_enrollment(legacy=legacy)
        initialized = install.run(
            stage, "owner", install.stage_owner_file, "initialize", writable=DIRECTORIES,
        )
        self.assertEqual(initialized.returncode, 0, "release refused the enrollment fixture")
        return access

    def status(self, install, stage):
        return self.read_json(install.installed(stage, "inbox-access", "--status"), "inbox-access")

    def seed_grants(self, install, stage, access):
        before = self.status(install, stage)
        self.assertRegex(before["revision"], r"^[0-9a-f]{32}$")
        access["expectedRevision"] = before["revision"]
        updated = install.run(
            stage, "owner", install.stage_owner_file, "inbox-access", "--stdin-json",
            stdin=json.dumps(access).encode("ascii"), writable=("grants", "anchor"),
        )
        self.assertEqual(updated.returncode, 0, "release refused the grant update")
        after = self.status(install, stage)
        self.assertRegex(after["revision"], r"^[0-9a-f]{32}$")
        self.assertNotEqual(after["revision"], before["revision"])
        self.assertIs(after["listEnabled"], True)
        self.assertEqual(after["listFields"], LIST_FIELDS)
        self.assertIs(after["plainTextBody"], True)
        return after

    def assert_installed_access(self, install, stage, expected):
        self.assertEqual(self.status(install, stage), expected)
        self.assertEqual(self.read_json(install.installed(stage, "doctor-local"), "doctor-local"), PERMISSIONS)
        upgrade = install.installed(stage, "verify-upgrade")
        self.assertEqual(self.read_json(upgrade, "verify-upgrade"), VERIFIED)

    def enable(self, install, *extra):
        return install.installed(OPTIONS.candidate, "enable-multi-mailbox", *extra, writable=("sessions",))

    def assert_refused(self, result):
        self.assertGreater(result.returncode, 0, "activation did not refuse")
        try:
            output = json.loads(result.stdout)
        except (ValueError, UnicodeError):
            output = None
        self.assertNotEqual(output, ENABLED, "refused activation reported success")
        self.assertFalse(PASSWORD.encode("ascii") in result.stdout + result.stderr, "activation exposed a secret")

    def assert_snapshot(self, directory, expected, message):
        # assertEqual on snapshots would disclose enrollment secrets on failure.
        self.assertTrue(snapshot(directory) == expected, message)

    def test_upgrade_repeats_and_rolls_back_to_the_previous_release(self):
        install = self.installation()
        access = self.initialize(install, legacy=True)
        previous = self.seed_grants(install, OPTIONS.previous, access)
        self.assert_installed_access(install, OPTIONS.previous, previous)
        self.assert_installed_access(install, OPTIONS.candidate, previous)

        before = snapshot(install.data)
        backup = install.work / "offline-backup"
        shutil.copytree(install.data, backup)
        self.assert_snapshot(backup, before, "offline backup differs from the original installation")
        self.assert_refused(self.enable(install, "extra-argument"))
        self.assert_snapshot(install.data, before, "invalid arguments changed installed state")

        enabled = self.enable(install)
        self.assertEqual(self.read_json(enabled, "enable-multi-mailbox"), ENABLED)
        after = snapshot(install.data)
        protected_before = {path: value for path, value in before.items() if path.parts[:1] != ("sessions",)}
        protected_after = {path: value for path, value in after.items() if path.parts[:1] != ("sessions",)}
        self.assertTrue(protected_after == protected_before, "activation changed protected enrollment or grants")
        self.assertTrue(before != after, "activation did not persist a change to sessions")
        self.assert_installed_access(install, OPTIONS.candidate, previous)

        repeated = self.enable(install)
        self.assertEqual(self.read_json(repeated, "repeat enable-multi-mailbox"), ENABLED)
        self.assert_snapshot(install.data, after, "repeat activation changed persisted state")
        self.assert_installed_access(install, OPTIONS.candidate, previous)

        # The grant anchor's existing filesystem identity must survive rollback.
        self.assert_snapshot(backup, before, "offline backup changed before restore")
        shutil.rmtree(install.data / "sessions")
        shutil.copytree(backup / "sessions", install.data / "sessions")
        self.assert_snapshot(install.data, before, "offline rollback did not reproduce the original state")
        self.assert_installed_access(install, OPTIONS.previous, previous)

    def test_inconsistent_or_unknown_legacy_settings_refuse_without_writes(self):
        for issue in ("inconsistent-identity", "unknown-schema"):
            with self.subTest(issue=issue):
                install = self.installation()
                access = self.initialize(install, legacy=True)
                self.seed_grants(install, OPTIONS.previous, access)
                settings = json.loads(install.config_file.read_bytes())
                if issue == "inconsistent-identity":
                    settings["oauth"]["mailcowOwner"] = OTHER_MAILBOX
                else:
                    settings["schema"] = 99
                install.config_file.chmod(0o600)
                write_settings(install.config_file, settings, mode=0o400)
                before = snapshot(install.data)

                self.assert_refused(self.enable(install))
                self.assert_snapshot(install.data, before, "refused activation changed installed state")

    def test_mailbox_owner_activation_preserves_enrollment_and_prior_grants(self):
        for legacy in (False, True):
            with self.subTest(legacy=legacy):
                install = self.installation()
                stage = OPTIONS.previous if legacy else OPTIONS.candidate
                access = self.initialize(install, legacy=legacy)
                grants = self.seed_grants(install, stage, access)
                self.assert_installed_access(install, OPTIONS.candidate, grants)
                before = snapshot(install.data)

                waiting = install.installed(OPTIONS.candidate, "mailbox-owners-status")
                self.assertEqual(self.read_json(waiting, "mailbox-owners-status"), {"status": "activation-required"})
                self.assert_snapshot(install.data, before, "status check changed inactive installed state")

                refused = install.installed(OPTIONS.candidate, "activate-mailbox-owners", "extra-argument",
                                            writable=("sessions",))
                self.assertGreater(refused.returncode, 0, "activation accepted an extra argument")
                self.assert_snapshot(install.data, before, "invalid arguments changed installed state")

                active = {"status": "mailbox-owners-active"}
                result = install.installed(OPTIONS.candidate, "activate-mailbox-owners", writable=("sessions",))
                self.assertEqual(self.read_json(result, "activate-mailbox-owners"), active)
                after = snapshot(install.data)
                protected_after = {path: value for path, value in after.items() if path.parts[:1] != ("sessions",)}
                protected_before = {path: value for path, value in before.items() if path.parts[:1] != ("sessions",)}
                self.assertTrue(protected_after == protected_before,
                                "mailbox-owner activation changed protected enrollment or grants")
                self.assertTrue(after != before, "activation did not persist a change to sessions")
                self.assert_installed_access(install, OPTIONS.candidate, grants)

                ready = install.installed(OPTIONS.candidate, "mailbox-owners-status")
                self.assertEqual(self.read_json(ready, "mailbox-owners-status"), active)
                self.assert_snapshot(install.data, after, "status check changed active installed state")

                repeated = install.installed(OPTIONS.candidate, "activate-mailbox-owners", writable=("sessions",))
                self.assertEqual(self.read_json(repeated, "repeat activate-mailbox-owners"), active)
                self.assert_snapshot(install.data, after, "repeat activation changed persisted state")

    def test_native_server_enrollment_cannot_be_activated(self):
        install = self.installation()
        access = self.initialize(install, legacy=False)
        status = self.seed_grants(install, OPTIONS.candidate, access)
        self.assert_installed_access(install, OPTIONS.candidate, status)
        before = snapshot(install.data)

        self.assert_refused(self.enable(install))
        self.assert_snapshot(install.data, before, "refused activation changed native server enrollment")


def parse_options():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--docker", action="store_true", help="run pre-pulled Linux AMD64 images without networking")
    parser.add_argument("--previous", required=True, help="rc.1 image reference or absolute executable path")
    parser.add_argument("--candidate", required=True, help="candidate local image ID or absolute executable path")
    options = parser.parse_args()
    if os.getuid() == 0:
        parser.error("run the migration tests as a non-root user")
    if options.docker:
        if options.previous != PREVIOUS_IMAGE or not re.fullmatch(r"sha256:[0-9a-f]{64}", options.candidate):
            parser.error("--docker requires the pinned rc.1 reference and a candidate local image ID")
    else:
        for binary in (options.previous, options.candidate):
            if not Path(binary).is_absolute() or not Path(binary).is_file() or not os.access(binary, os.X_OK):
                parser.error("pass two absolute executable paths")
    return options


if __name__ == "__main__":
    os.umask(0o077)
    OPTIONS = parse_options()
    unittest.main(argv=[sys.argv[0]])
