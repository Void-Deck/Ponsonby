"""Exercise the release publisher against local Git and registry command doubles."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SOURCE = "1" * 40
OTHER_SOURCE = "2" * 40
CONFIG = "sha256:" + "3" * 64
OTHER_CONFIG = "sha256:" + "4" * 64
MAIN_REF = "refs/heads/main"
RELEASE_REF = "refs/tags/v1.2.3"
ORIGIN = "https://github.com/Void-Deck/Ponsonby.git"
REGISTRY = "ghcr.io"
PACKAGE = f"docker://{REGISTRY}/void-deck/ponsonby-server"
TAG = f"{PACKAGE}:v1.2.3"
ACTOR = "fixture-actor"
TOKEN = "fixture-token-publisher-614961"

MANIFEST = (
    json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": CONFIG,
                "size": 512,
            },
            "layers": [],
        },
        indent=2,
    ).encode("ascii")
    + b"\n"
)
MANIFEST_DIGEST = "sha256:" + hashlib.sha256(MANIFEST).hexdigest()
DIGEST_REF = f"{PACKAGE}@{MANIFEST_DIGEST}"


def record(operation):
    with Path(os.environ["PUBLISHER_TEST_TRACE"]).open("a", encoding="utf-8") as trace:
        print(operation, file=trace)


def tool_failure(message, status=1):
    print(message, file=sys.stderr)
    return status


def git_double(args, scenario):
    if not args or args[0] != "ls-remote" or ORIGIN not in args:
        record("unexpected")
        return tool_failure("Unexpected Git command")
    requested = {arg for arg in args if arg.startswith("refs/")}
    source_on_main = OTHER_SOURCE if scenario == "stale-main" else SOURCE
    source_at_tag = OTHER_SOURCE if scenario in {"wrong-tag-ref", "annotated"} else SOURCE
    refs = {MAIN_REF: source_on_main, RELEASE_REF: source_at_tag}
    if scenario == "annotated" and "--refs" not in args:
        refs[f"{RELEASE_REF}^{{}}"] = SOURCE
    for ref, source in refs.items():
        if not requested or ref in requested:
            print(f"{source}\t{ref}")
    record("git")
    return 0


def skopeo_double(args, scenario):
    command = args[0] if args else ""
    auth_flag = "--dest-authfile" if command == "copy" else "--authfile"
    if not any(arg == auth_flag or arg.startswith(auth_flag + "=") for arg in args[1:]):
        record("unexpected")
        return tool_failure("Missing scoped authfile")
    if command == "login":
        record("login")
        username = (
            f"--username={ACTOR}" in args
            or f"-u={ACTOR}" in args
            or any(
                flag in {"--username", "-u"} and value == ACTOR
                for flag, value in zip(args, args[1:])
            )
        )
        if REGISTRY not in args or not username or "--password-stdin" not in args:
            record("unexpected")
            return tool_failure("Unexpected registry login command")
        if sys.stdin.buffer.read() not in {TOKEN.encode(), (TOKEN + "\n").encode()}:
            record("unexpected")
            return tool_failure("Registry login stdin did not contain the fixture token")
        if scenario == "login-denied":
            return tool_failure("unauthorized: authentication required")
        return 0

    prior_operations = Path(os.environ["PUBLISHER_TEST_TRACE"]).read_text().splitlines()
    if command == "inspect" and "--raw" in args:
        registry_refs = [arg for arg in args if arg.startswith("docker://")]
        if registry_refs == [TAG]:
            record("inspect-tag")
            if "copy" not in prior_operations:
                if scenario == "inspect-denied":
                    return tool_failure("request denied: access forbidden")
                if scenario == "conflict":
                    sys.stdout.buffer.write(MANIFEST + b" ")
                    return 0
                if scenario != "existing":
                    return tool_failure("reading manifest v1.2.3: manifest unknown: manifest unknown")
            elif scenario == "partial-copy":
                return tool_failure("connection reset by peer")
            sys.stdout.buffer.write(MANIFEST + (b" " if scenario == "wrong-tag-bytes" else b""))
            return 0
        if registry_refs == [DIGEST_REF]:
            record("inspect-digest")
            if scenario == "partial-copy":
                return tool_failure("connection reset by peer")
            sys.stdout.buffer.write(MANIFEST + (b" " if scenario == "wrong-digest-bytes" else b""))
            return 0

    if command == "copy":
        record("copy")
        transports = [arg for arg in args if arg.startswith(("dir:", "docker://"))]
        if transports == [f'dir:{os.environ["PUBLISHER_TEST_STAGE"]}', TAG] and "--preserve-digests" in args:
            if scenario == "partial-copy":
                return tool_failure("connection lost after the registry may have accepted the manifest")
            return 0

    record("unexpected")
    return tool_failure("Unexpected registry command")


def command_double(tool, args):
    if any(TOKEN in arg for arg in args) or "GH_TOKEN" in os.environ:
        record("credential-exposure")
        return tool_failure("Fixture credentials reached a child outside login stdin")
    scenario = os.environ["PUBLISHER_TEST_SCENARIO"]
    if tool == "git":
        return git_double(args, scenario)
    return skopeo_double(args, scenario)


class PublishImageContract(unittest.TestCase):
    def run_publisher(self, scenario, *, tested_config=CONFIG, **overrides):
        with tempfile.TemporaryDirectory(prefix="ponsonby-publish-test-") as temporary:
            root = Path(temporary)
            stage = root / "stage"
            tools = root / "tools"
            stage.mkdir()
            tools.mkdir()
            (stage / "manifest.json").write_bytes(MANIFEST)
            (root / "image-id").write_text(tested_config + "\n", encoding="ascii")
            trace = root / "trace"
            trace.touch()

            for tool in ("git", "skopeo"):
                double = tools / tool
                double.write_text(
                    f"#!{sys.executable}\n"
                    "import runpy\n"
                    "import sys\n"
                    f"test = runpy.run_path({str(Path(__file__).resolve())!r})\n"
                    f"raise SystemExit(test['command_double']({tool!r}, sys.argv[1:]))\n",
                    encoding="utf-8",
                )
                double.chmod(0o700)

            env = {
                "PATH": str(tools),
                "HOME": str(root),
                "TMPDIR": str(root),
                "GITHUB_REPOSITORY": "Void-Deck/Ponsonby",
                "GITHUB_REPOSITORY_ID": "1507871327",
                "GITHUB_EVENT_NAME": "release",
                "GITHUB_SHA": SOURCE,
                "GITHUB_REF": RELEASE_REF,
                "GITHUB_ACTOR": ACTOR,
                "GH_TOKEN": TOKEN,
                "PUBLISHER_TEST_SCENARIO": scenario,
                "PUBLISHER_TEST_STAGE": str(stage),
                "PUBLISHER_TEST_TRACE": str(trace),
                **overrides,
            }
            result = subprocess.run(
                [sys.executable, "-I", "-B", "Scripts/publish-image", str(stage)],
                env=env,
                capture_output=True,
                check=False,
                timeout=15,
            )
            operations = trace.read_text(encoding="utf-8").splitlines()
        self.assertNotIn(TOKEN.encode(), result.stdout + result.stderr, "Credential in publisher output")
        self.assertNotIn("credential-exposure", operations)
        self.assertNotIn("unexpected", operations)
        return result, operations

    def assert_published(self, result, operations):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(MANIFEST_DIGEST.encode(), result.stdout)
        self.assertCountEqual(
            [operation for operation in operations if operation != "git"],
            ["login", "inspect-tag", "copy", "inspect-tag", "inspect-digest"],
        )
        copy_index = operations.index("copy")
        self.assertIn("git", operations[:copy_index])
        self.assertIn("inspect-tag", operations[:copy_index])
        self.assertIn("inspect-tag", operations[copy_index + 1 :])
        self.assertIn("inspect-digest", operations[copy_index + 1 :])

    def test_publishes_exact_tested_manifest(self):
        self.assert_published(*self.run_publisher("new"))

    def test_accepts_annotated_tag_peeled_to_same_source(self):
        self.assert_published(*self.run_publisher("annotated"))

    def test_reuses_identical_existing_manifest_without_copy(self):
        result, operations = self.run_publisher("existing")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(MANIFEST_DIGEST.encode(), result.stdout)
        self.assertIn("inspect-tag", operations)
        self.assertNotIn("copy", operations)

    def test_rejects_invalid_release_identity_before_copy(self):
        invalid_identities = (
            {"GITHUB_SHA": "invalid-source"},
            {"GITHUB_REF": "refs/heads/main"},
            {"GITHUB_REF": "refs/tags/v1.2.3/other"},
            {"GITHUB_EVENT_NAME": "pull_request"},
            {"GITHUB_REPOSITORY": "Fictional/Ponsonby"},
            {"GITHUB_REPOSITORY_ID": "1507871328"},
        )
        for identity in invalid_identities:
            with self.subTest(identity=identity):
                result, operations = self.run_publisher("new", **identity)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("copy", operations)

    def test_rejects_unmatched_source_refs_before_copy(self):
        for scenario in ("stale-main", "wrong-tag-ref"):
            with self.subTest(scenario=scenario):
                result, operations = self.run_publisher(scenario)
                self.assertIn("git", operations)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("copy", operations)

    def test_rejects_unmatched_tested_config_before_copy(self):
        result, operations = self.run_publisher("new", tested_config=OTHER_CONFIG)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("copy", operations)

    def test_refuses_denied_or_conflicting_registry_state(self):
        for scenario, operation in (
            ("login-denied", "login"),
            ("inspect-denied", "inspect-tag"),
            ("conflict", "inspect-tag"),
        ):
            with self.subTest(scenario=scenario):
                result, operations = self.run_publisher(scenario)
                self.assertIn(operation, operations)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("copy", operations)

    def test_does_not_retry_ambiguous_copy(self):
        result, operations = self.run_publisher("partial-copy")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(operations.count("copy"), 1)

    def test_rejects_mismatched_manifest_bytes_from_either_readback(self):
        for scenario, readback in (
            ("wrong-tag-bytes", "inspect-tag"),
            ("wrong-digest-bytes", "inspect-digest"),
        ):
            with self.subTest(scenario=scenario):
                result, operations = self.run_publisher(scenario)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(operations.count("copy"), 1)
                self.assertIn(readback, operations[operations.index("copy") + 1 :])


if __name__ == "__main__":
    unittest.main()
