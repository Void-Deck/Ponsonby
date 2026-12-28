# SPDX-License-Identifier: AGPL-3.0-only
"""Inspect only the disposable reader's local files for fictional private values."""

from base64 import b64encode, urlsafe_b64encode
from contextlib import contextmanager
import os
import stat

from protocol import RehearsalError, require

MAX_ENTRIES = 1024
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_TREE_BYTES = 64 * 1024 * 1024


def marker_bytes(markers):
    candidates = set()
    for marker in markers:
        raw = marker.encode("utf-8") if isinstance(marker, str) else marker
        require(len(raw) >= 12, "local privacy fixture needs distinctive markers")
        candidates.update((raw, b64encode(raw).rstrip(b"="), urlsafe_b64encode(raw).rstrip(b"=")))
        if isinstance(marker, str):
            candidates.update((marker.encode("utf-16-le"), marker.encode("utf-16-be")))
    require(candidates, "local privacy fixture has no markers")
    return candidates


def scan_tree(root, markers, surface, phase, *, running):
    entries = files = bytes_read = 0
    boundary = f"{surface} during {phase}"

    def inspect(path, depth):
        nonlocal entries, files, bytes_read
        entries += 1
        require(entries <= MAX_ENTRIES and depth <= 16, f"local privacy inspection exceeded its tree limit in {boundary}")
        try:
            mode = path.lstat().st_mode
            name = os.fsencode(path.name)
            require(not any(marker in name for marker in markers), f"private fixture data reached a filename in {boundary}")
            if stat.S_ISDIR(mode):
                with os.scandir(path) as children:
                    for child in children:
                        inspect(path / child.name, depth + 1)
                return
            if stat.S_ISSOCK(mode):
                return
            require(stat.S_ISREG(mode), f"local privacy inspection found an unsupported entry in {boundary}")
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            limit = min(MAX_FILE_BYTES, MAX_TREE_BYTES - bytes_read)
            with os.fdopen(os.open(path, flags), "rb") as stream:
                require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), f"local privacy entry changed type in {boundary}")
                data = stream.read(limit + 1)
            require(len(data) <= limit, f"local privacy inspection exceeded its byte limit in {boundary}")
            files += 1
            bytes_read += len(data)
            require(not any(marker in data for marker in markers), f"private fixture data reached {boundary}")
        except FileNotFoundError:
            # A running reader can atomically replace or remove a transient file.
            require(running and depth > 0, f"local privacy inspection lost an entry in {boundary}")
        except OSError:
            raise RehearsalError(f"local privacy inspection could not read {boundary}") from None

    inspect(root, 0)
    return files


class LocalPrivacy:
    def __init__(self, runtime):
        self.runtime = runtime
        self.observations = runtime.work / "reader-observations"
        self.scratch = self.observations / "tmp"
        self.observations.mkdir(mode=0o700)
        self.scratch.mkdir(mode=0o700)

    @contextmanager
    def listening(self, stage):
        # Only the reader writes here. Provider peers and harness inputs stay outside these roots.
        scratch = str(self.scratch)
        environment = {**os.environ, "TMPDIR": scratch, "SQLITE_TMPDIR": scratch}
        with ((self.observations / "stdout").open("ab") as stdout,
              (self.observations / "stderr").open("ab") as stderr,
              self.runtime.listening(stage, environment=environment, stdout=stdout, stderr=stderr)):
            yield

    def require_absent(self, markers, phase, *, running=False):
        patterns = marker_bytes(markers)
        require(scan_tree(self.runtime.install.data, patterns, "installed data", phase, running=running) > 0,
                "local privacy inspection found no installed data")
        require(all((self.observations / name).is_file() for name in ("stdout", "stderr")),
                "local privacy inspection did not capture both reader output streams")
        scan_tree(self.observations, patterns, "reader logs or temporary files", phase, running=running)
