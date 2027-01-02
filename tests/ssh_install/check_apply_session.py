"""Exercise the SSH apply process guard with disposable local processes."""

from contextlib import contextmanager, redirect_stderr
import io
from pathlib import Path
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import rehearse
from approved_sending import approval_volumes
from ssh_session import RehearsalError


GUARD = Path(__file__).with_name("apply_session.py").resolve()
PYTHON = (sys.executable, "-I", "-B")
WORKER = """
from pathlib import Path
import signal
import sys
import time

def stop(signum, _frame):
    Path(sys.argv[2]).touch()
    sys.exit(128 + signum)

signal.signal(signal.SIGTERM, stop)
Path(sys.argv[1]).touch()
time.sleep(10)
sys.exit(1)
"""
INSTALLER = """
from pathlib import Path
import signal
import subprocess
import sys
import time

def stop(signum, _frame):
    Path(sys.argv[1]).touch()
    sys.exit(128 + signum)

signal.signal(signal.SIGTERM, stop)
subprocess.Popen(sys.argv[2:], start_new_session=True)
time.sleep(10)
sys.exit(1)
"""


class ApplySessionTests(unittest.TestCase):
    def setUp(self):
        private = TemporaryDirectory(prefix="ponsonby-apply-session-")
        self.addCleanup(private.cleanup)
        self.root = Path(private.name)
        self.control = self.root / "control"
        self.control.mkdir(mode=0o700)
        (self.control / "lease").touch(mode=0o600)
        self.existing_volume_names = ()
        self.enterContext(patch("approved_sending.run", side_effect=self.list_approval_volumes))

    def list_approval_volumes(self, command, _stage):
        self.assertEqual(command[:-1], ["docker", "volume", "ls", "--format", "{{.Name}}", "--filter"])
        self.assertTrue(command[-1].startswith("name=^("))
        # Return even similarly named volumes to exercise exact matching after Docker name filtering.
        return "".join(name + "\n" for name in self.existing_volume_names).encode("ascii")

    def guard(self, verb, *arguments):
        return (*PYTHON, GUARD, verb, self.control, *arguments)

    def assert_ready(self, path, process):
        deadline = time.monotonic() + 4
        while not path.exists() and process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(path.exists(), "The fixture did not reach its controlled pause")

    def test_cancel_before_launch_disallows_late_start(self):
        self.assertEqual(subprocess.run(self.guard("settle"), timeout=4).returncode, 0)
        self.assertTrue((self.control / "cancel").is_file())
        self.assertTrue((self.control / "settled").is_file())
        self.assertFalse((self.control / "started").exists())
        if sys.platform.startswith("linux"):
            late = self.root / "late"
            launch = self.guard("run", *PYTHON, "-c", "from pathlib import Path; import sys; "
                                "Path(sys.argv[1]).touch()", late)
            self.assertNotEqual(subprocess.run(launch, timeout=4).returncode, 0)
            self.assertFalse(late.exists(), "A delayed command started after settlement")

    def test_unconfirmed_start_remains_unsettled(self):
        (self.control / "started").touch(mode=0o600)
        self.assertNotEqual(subprocess.run(self.guard("settle"), timeout=4).returncode, 0)
        self.assertFalse((self.control / "settled").exists())

    def test_admission_refuses_an_existing_external_approval_volume_without_cleanup(self):
        project, directory = rehearse.direct_installation(self.root)
        names = approval_volumes(project)
        self.existing_volume_names = (names["approval-state"] + "-unrelated", names["approval-anchor"])
        with (
            patch.object(rehearse, "project_objects", return_value={}),
            patch.object(rehearse, "remove_project") as remove,
            self.assertRaisesRegex(RehearsalError, "keep project and directory untouched"),
        ):
            with rehearse.admitted_projects(self.root):
                self.fail("admitted a project with an occupied approval volume name")
        remove.assert_not_called()
        self.assertFalse(directory.exists())

    def test_cleanup_keeps_started_projects_without_a_validated_receipt(self):
        for journey in ("guided", "agent", "legacy"):
            with self.subTest(journey=journey), TemporaryDirectory(dir=self.root) as folder:
                root = Path(folder)
                guided, agent = rehearse.rehearsal_projects(root)
                legacy = rehearse.legacy_installation(root)
                project, directory = {"guided": guided, "agent": agent, "legacy": legacy}[journey]
                control = rehearse.apply_controls(root)[directory]
                original = RehearsalError("The installer receipt was lost")
                diagnostic = io.StringIO()
                compose = directory / "compose.yaml"
                content = b"name: fictional-installation\n"
                with (
                    patch.object(rehearse, "project_objects", return_value={}),
                    patch.object(rehearse, "remove_project") as remove,
                    redirect_stderr(diagnostic),
                    self.assertRaises(RehearsalError) as caught,
                ):
                    with rehearse.admitted_projects(root):
                        directory.mkdir(parents=True)
                        compose.write_bytes(content)
                        control.mkdir(mode=0o700, parents=True)
                        for marker in ("lease", "started", "settled"):
                            (control / marker).touch(mode=0o600)
                        self.assertEqual(subprocess.run(
                            (*PYTHON, GUARD, "settle", control), timeout=4,
                        ).returncode, 0)
                        raise original
                self.assertIs(caught.exception, original)
                self.assertNotIn(project, [call.args[0] for call in remove.call_args_list])
                self.assertTrue(rehearse.retain_unverified_fixture(root))
                self.assertEqual(compose.read_bytes(), content)
                self.assertIn("SSH project cleanup could not be confirmed", diagnostic.getvalue())

    def test_cleanup_releases_a_canceled_launch_and_a_verified_install(self):
        guided, agent = rehearse.rehearsal_projects(self.root)
        legacy = rehearse.legacy_installation(self.root)
        self.existing_volume_names = (approval_volumes(guided[0])["approval-state"] + "-unrelated",)
        with (
            patch.object(rehearse, "project_objects", return_value={}),
            patch.object(rehearse, "remove_project") as remove,
        ):
            with rehearse.admitted_projects(self.root):
                controls = rehearse.apply_controls(self.root)
                canceled = controls[legacy[1]]
                canceled.mkdir(mode=0o700, parents=True)
                (canceled / "lease").touch(mode=0o600)
                self.assertEqual(subprocess.run(
                    (*PYTHON, GUARD, "settle", canceled), timeout=4,
                ).returncode, 0)
                verified = controls[agent[1]]
                verified.mkdir(mode=0o700, parents=True)
                agent[1].mkdir(parents=True)
                (agent[1] / "compose.yaml").write_text("name: fictional-installation\n", encoding="utf-8")
                for marker in ("started", "settled", "verified"):
                    (verified / marker).touch(mode=0o600)
        self.assertFalse(rehearse.retain_unverified_fixture(self.root))
        for project, _ in (guided, agent, legacy):
            remove.assert_any_call(project)

    def test_guided_restart_cleanup_requires_settlement_readback_and_an_idle_lock(self):
        for stage, settled, verified, locked in (
            ("transport lost", False, False, False),
            ("outcome unknown after settlement", True, False, False),
            ("installation still locked", True, True, True),
            ("settled and verified", True, True, False),
        ):
            with self.subTest(stage=stage), TemporaryDirectory(dir=self.root) as folder:
                root = Path(folder)
                (project, directory), _ = rehearse.rehearsal_projects(root)
                setup = rehearse.apply_controls(root)[directory]
                restart = rehearse.guided_restart_controls(root)["approved"]

                @contextmanager
                def installation_lock(candidate):
                    if candidate == directory and locked:
                        raise RehearsalError("The fixture installation lock is still busy")
                    yield

                diagnostic = io.StringIO()
                original = RehearsalError("The restart rehearsal did not complete")
                with (
                    patch.object(rehearse, "project_objects", return_value={}),
                    patch.object(rehearse, "idle_installation", installation_lock),
                    patch.object(rehearse, "remove_project") as remove,
                    redirect_stderr(diagnostic),
                    self.assertRaises(RehearsalError) as failure,
                ):
                    with rehearse.admitted_projects(root):
                        directory.mkdir(parents=True, mode=0o700)
                        setup.mkdir(parents=True, mode=0o700)
                        for marker in ("started", "settled", "verified"):
                            (setup / marker).touch(mode=0o600)
                        restart.mkdir(mode=0o700)
                        (restart / "lease").touch(mode=0o600)
                        (restart / "started").touch(mode=0o600)
                        if settled:
                            (restart / "settled").touch(mode=0o600)
                        if verified:
                            (restart / "verified").touch(mode=0o600)
                        raise original
                self.assertIs(failure.exception, original)
                cleaned = {call.args[0] for call in remove.call_args_list}
                want_retained = not settled or not verified or locked
                self.assertEqual(project in cleaned, not want_retained)
                for unrelated, _ in (*rehearse.rehearsal_projects(root)[1:], rehearse.legacy_installation(root),
                                     rehearse.direct_installation(root)):
                    self.assertIn(unrelated, cleaned)
                self.assertEqual(rehearse.retain_unverified_fixture(root), want_retained)

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux child subreaper")
    def test_cancellation_settles_installer_and_detached_helper_only(self):
        helper_ready = self.root / "helper-ready"
        helper_stop = self.root / "helper-stopped"
        installer_stop = self.root / "installer-stopped"
        sibling_ready = self.root / "peer-ready"
        sibling_stop = self.root / "peer-stopped"
        helper = (*PYTHON, "-c", WORKER, helper_ready, helper_stop)
        installer = (*PYTHON, "-c", INSTALLER, installer_stop, *helper)
        with subprocess.Popen([*PYTHON, "-c", WORKER, sibling_ready, sibling_stop]) as sibling:
            try:
                self.assert_ready(sibling_ready, sibling)
                with subprocess.Popen(self.guard("run", *installer)) as guard:
                    self.assert_ready(helper_ready, guard)
                    self.assertFalse((self.control / "settled").exists())
                    self.assertEqual(subprocess.run(self.guard("settle"), timeout=6).returncode, 0)
                    self.assertEqual(guard.wait(timeout=4), 128 + signal.SIGTERM)
                    self.assertTrue((self.control / "settled").is_file())
                    self.assertTrue(installer_stop.exists(), "The installer did not receive TERM")
                    self.assertTrue(helper_stop.exists(), "The detached helper did not receive TERM")
                    self.assertIsNone(sibling.poll(), "Cleanup signalled an unrelated process")
                    self.assertFalse(sibling_stop.exists())
            finally:
                if sibling.poll() is None:
                    sibling.terminate()


if __name__ == "__main__":
    unittest.main()
