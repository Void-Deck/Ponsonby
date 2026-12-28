#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Controls for the installed reader file inspection."""

from base64 import b64encode
from contextlib import closing
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

from local_privacy import LocalPrivacy
from protocol import RehearsalError, require

MARKER = "Fictional scanner marker for the jade astrolabe"


class LocalPrivacyTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(TemporaryDirectory()))
        self.data = self.work / "data"
        self.data.mkdir()
        (self.data / "ledger").write_bytes(b"\x00opaque reference and metadata\xff")
        self.privacy = LocalPrivacy(SimpleNamespace(work=self.work, install=SimpleNamespace(data=self.data)))
        for output in ("stdout", "stderr"):
            (self.privacy.observations / output).touch()

    def inspect(self):
        self.privacy.require_absent((MARKER,), "scanner control")

    def require_private_failure(self, category):
        with self.assertRaises(RehearsalError) as failure:
            self.inspect()
        diagnostic = str(failure.exception)
        self.assertTrue(category in diagnostic)
        self.assertFalse(MARKER in diagnostic or str(self.work) in diagnostic)

    def test_provider_and_input_files_are_outside_the_scan(self):
        (self.work / "provider-copy").write_text(MARKER, encoding="utf-8")
        (self.work / "supplied-input").write_text(MARKER, encoding="utf-8")
        self.inspect()

    def test_binary_backup_and_encoded_reader_outputs_are_scanned(self):
        backup = self.data / "retained-backup"
        backup.mkdir()
        copied = backup / "ledger-copy"
        copied.write_bytes(b"\x00" + MARKER.encode() + b"\xff")
        self.require_private_failure("private fixture data reached installed data")
        copied.unlink()

        output = self.privacy.observations / "stderr"
        output.write_bytes(b64encode(MARKER.encode()))
        self.require_private_failure("private fixture data reached reader logs or temporary files")
        output.write_bytes(b"")

        retained = self.privacy.scratch / "retained-file"
        retained.write_bytes(MARKER.encode("utf-16-le"))
        self.require_private_failure("private fixture data reached reader logs or temporary files")

    def test_active_sqlite_wal_is_scanned_without_opening_the_database(self):
        database = self.data / "history.db"
        with closing(sqlite3.connect(database)) as connection:
            connection.execute("CREATE TABLE entries (value TEXT)")
            connection.commit()
            self.assertEqual(connection.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",))
            connection.execute("INSERT INTO entries VALUES (?)", (MARKER,))
            connection.commit()
            self.assertFalse(MARKER.encode() in database.read_bytes())
            self.assertTrue(MARKER.encode() in database.with_suffix(".db-wal").read_bytes())
            self.require_private_failure("private fixture data reached installed data")

    def test_symlink_and_oversized_file_fail_without_paths(self):
        provider = self.work / "provider-output"
        provider.write_text(MARKER, encoding="utf-8")
        link = self.data / "unexpected-link"
        link.symlink_to(provider)
        self.require_private_failure("unsupported entry in installed data")
        link.unlink()
        with patch("local_privacy.MAX_FILE_BYTES", 16):
            self.require_private_failure("exceeded its byte limit in installed data")


def require_scanner_controls():
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(LocalPrivacyTests)
    result = suite.run(unittest.TestResult())
    require(result.testsRun > 0 and result.wasSuccessful() and not result.skipped,
            "local privacy scanner controls failed")


if __name__ == "__main__":
    unittest.main()
