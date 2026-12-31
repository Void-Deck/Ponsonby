"""Exercise the SSH apply process guard with disposable local processes."""

from contextlib import redirect_stderr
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
