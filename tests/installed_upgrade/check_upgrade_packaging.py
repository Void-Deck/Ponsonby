"""Exercise image-upgrade packaging diagnostics with a local Docker stand-in."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class UpgradePackagingTests(unittest.TestCase):
    def test_copy_and_cleanup_fail_without_exposing_docker_output(self):
        root = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as temporary_directory:
            fixture = Path(temporary_directory)
            docker = fixture / "docker"
            docker.write_text(
                r"""#!/bin/sh
case "$1" in
    pull) exit 0 ;;
    create) printf '%s\n' 'fictional-container' ;;
    cp)
        printf '%s\n' 'fictional copy stdout'
        printf '%s\n' 'fictional copy error at /fictional/docker/source' >&2
        exit 42 ;;
    rm)
        printf '%s\n' 'fictional removal error at /fictional/docker/container' >&2
        exit 7 ;;
    *) exit 98 ;;
esac
"""
            )
            docker.chmod(0o700)
            (fixture / "python3").symlink_to(sys.executable)
            completed = subprocess.run(
                ["/bin/bash", "Scripts/check-image-upgrade", "sha256:" + "0" * 64],
                cwd=root,
                env={
                    "PATH": os.pathsep.join((str(fixture), os.defpath)),
                    "TMPDIR": str(fixture),
                },
                capture_output=True,
                text=True,
                timeout=15,
            )

        self.assertEqual(completed.returncode, 42)
        failures = [line for line in completed.stderr.splitlines() if line.startswith("FAIL ")]
        self.assertTrue(
            failures == [
                "FAIL rehearsal=packaging operation=copy-stage exit=42",
                "FAIL rehearsal=packaging operation=remove-container exit=7",
            ],
            "Expected the two fixed Docker failure records in order",
        )
        output = completed.stdout + completed.stderr
        for fragment in ("fictional copy", "fictional removal", "/fictional/docker/"):
            self.assertTrue(fragment not in output, "Packaging disclosed Docker output")


if __name__ == "__main__":
    unittest.main()
