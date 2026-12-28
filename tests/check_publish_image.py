"""Exercise image publication against local Git, GitHub and registry doubles."""

import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest


SOURCE = "1" * 40
OTHER_SOURCE = "2" * 40
CONFIG = "sha256:" + "3" * 64
OTHER_CONFIG = "sha256:" + "4" * 64
MAIN_REF = "refs/heads/main"
VERSION = "v1.2.3"
RELEASE_REF = f"refs/tags/{VERSION}"
REPOSITORY = "Void-Deck/Ponsonby"
REPOSITORY_ID = 1507871327
RELEASE_API = f"repos/{REPOSITORY}/releases/tags/{VERSION}"
ORIGIN = "https://github.com/Void-Deck/Ponsonby.git"
REGISTRY = "ghcr.io"
PACKAGE = f"docker://{REGISTRY}/void-deck/ponsonby-server"
TAG = f"{PACKAGE}:{VERSION}"
DEVELOPMENT_TAG = f"dev-{SOURCE}"
DEVELOPMENT_REF = f"{PACKAGE}:{DEVELOPMENT_TAG}"
ACTOR = "fixture-actor"
TOKEN = "fixture-token-publisher-614961"
HOSTILE_STDOUT = b"fixture-private-stdout\xff\n::notice::untrusted-output\n"
HOSTILE_STDERR = (
    TOKEN.encode() + b"\x1b[31m\x00\n::error::/fictional/private/registry-auth.json\n"
)

AUTH_CLEANUP_LAUNCHER = r"""
import os
from pathlib import Path
import runpy
import signal
import sys
import tempfile
from unittest.mock import patch

trace = Path(os.environ["PUBLISHER_TEST_TRACE"])
auth_path_record = trace.with_name("registry-authfile")
real_cleanup = tempfile.TemporaryDirectory.cleanup
fault = os.environ["PUBLISHER_TEST_AUTH_CLEANUP_FAULT"]
sent_term = False


def cleanup(directory):
    global sent_term
    if not auth_path_record.is_file():
        return real_cleanup(directory)
    authfile = Path(auth_path_record.read_text(encoding="utf-8"))
    auth_directory = Path(directory.name)
    if auth_directory.resolve() != authfile.parent.resolve():
        return real_cleanup(directory)
    if fault == "sigterm" and not sent_term:
        sent_term = True
        os.kill(os.getpid(), signal.SIGTERM)
    real_cleanup(directory)
    if auth_directory.exists():
        raise AssertionError("auth directory still exists after real cleanup")
    with trace.open("a", encoding="utf-8") as operations:
        print("auth-directory-removed", file=operations)
    if fault == "error":
        raise OSError("fixture-private-cleanup /fictional/private/registry-auth.json\n::error::untrusted-cleanup")


sys.argv = sys.argv[1:]
with patch.object(tempfile.TemporaryDirectory, "cleanup", cleanup):
    runpy.run_path(sys.argv[0], run_name="__main__")
"""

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


def hostile_tool_failure(status):
    sys.stdout.buffer.write(HOSTILE_STDOUT)
    sys.stderr.buffer.write(HOSTILE_STDERR)
    return status


def git_double(args, scenario, development):
    if not args or args[0] != "ls-remote" or ORIGIN not in args:
        record("unexpected")
        return tool_failure("Unexpected Git command")
    requested = {arg for arg in args if arg.startswith("refs/")}
    prior_operations = Path(os.environ["PUBLISHER_TEST_TRACE"]).read_text().splitlines()
    if scenario in {"git-signal", "git-timeout", "git-malformed", "git-oversized"} or (
        scenario == "git-recheck-error" and "inspect-tag" in prior_operations
    ):
        record("git-main" if development else "git")
        if scenario == "git-oversized":
            valid_ref = f"{SOURCE}\t{MAIN_REF}\n".encode()
            sys.stdout.buffer.write(valid_ref + b" " * (64 * 1024) + HOSTILE_STDOUT)
            return 0
        if scenario == "git-signal":
            hostile_tool_failure(0)
            sys.stdout.flush()
            sys.stderr.flush()
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            os.kill(os.getpid(), signal.SIGTERM)
        if scenario == "git-timeout":
            hostile_tool_failure(0)
            sys.stdout.flush()
            sys.stderr.flush()
            time.sleep(40)
            return 71
        if scenario == "git-malformed":
            return hostile_tool_failure(0)
        return hostile_tool_failure(67)
    source_on_main = OTHER_SOURCE if scenario == "stale-main" else SOURCE
    if development:
        if scenario == "main-moved-before-copy" and "inspect-tag" in prior_operations:
            source_on_main = OTHER_SOURCE
        if not requested or MAIN_REF in requested:
            if scenario != "missing-main":
                print(f"{source_on_main}\t{MAIN_REF}")
        record("git" if requested and MAIN_REF not in requested else "git-main")
        return 0

    source_at_tag = OTHER_SOURCE if scenario in {"wrong-tag-ref", "annotated"} else SOURCE
    refs = {MAIN_REF: source_on_main, RELEASE_REF: source_at_tag}
    if scenario == "annotated" and "--refs" not in args:
        refs[f"{RELEASE_REF}^{{}}"] = SOURCE
    for ref, source in refs.items():
        if not requested or ref in requested:
            print(f"{source}\t{ref}")
    record("git")
    return 0


def github_double(args, scenario):
    permitted_calls = (
        ["api", RELEASE_API],
        ["api", "--method", "GET", RELEASE_API],
        ["api", RELEASE_API, "--method", "GET"],
        ["api", "-X", "GET", RELEASE_API],
        ["api", RELEASE_API, "-X", "GET"],
    )
    if args not in permitted_calls or os.environ.get("GH_TOKEN") != TOKEN:
        record("unexpected")
        return tool_failure("Unexpected GitHub release read")
    prior_operations = Path(os.environ["PUBLISHER_TEST_TRACE"]).read_text().splitlines()
    record("github-release")
    release_withdrawn = scenario == "withdrawn-release" and "github-release" in prior_operations
    if scenario == "missing-release" or release_withdrawn:
        return tool_failure("gh: Not Found (HTTP 404)")
    if scenario == "release-read-error":
        return hostile_tool_failure(69)
    if scenario == "release-malformed":
        sys.stdout.buffer.write(b'{"tag_name":')
        sys.stderr.buffer.write(HOSTILE_STDERR)
        return 0
    release = {
        "tag_name": "v1.2.4" if scenario == "wrong-release-tag" else VERSION,
        "draft": scenario == "draft-release",
        "published_at": None if scenario == "unpublished-release" else "2026-11-21T12:00:00Z",
    }
    if scenario == "release-oversized":
        sys.stdout.buffer.write(json.dumps(release).encode("ascii") + b" " * (8 * 1024 * 1024) + HOSTILE_STDOUT)
        return 0
    print(json.dumps(release))
    return 0


def missing_manifest_log(reference):
    package, tag = reference.removeprefix("docker://").rsplit(":", 1)
    message = f'Error parsing image name "{reference}": reading manifest {tag} in {package}: manifest unknown'
    return f'time="2026-10-12T04:00:00Z" level=fatal msg={json.dumps(message)}'


def registry_authfile(args):
    for index, arg in enumerate(args):
        if arg == "--authfile" and index + 1 < len(args):
            return args[index + 1]
        if arg.startswith("--authfile="):
            return arg.removeprefix("--authfile=")
    return ""


def skopeo_double(args, scenario, target):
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
        if os.environ.get("PUBLISHER_TEST_AUTH_CLEANUP_FAULT"):
            authfile = registry_authfile(args)
            if not authfile:
                record("unexpected")
                return tool_failure("Missing authfile path for cleanup fixture")
            trace = Path(os.environ["PUBLISHER_TEST_TRACE"])
            trace.with_name("registry-authfile").write_text(authfile, encoding="utf-8")
        if scenario == "login-denied":
            return tool_failure("unauthorized: authentication required")
        if scenario == "login-error-containing-credential":
            return tool_failure(f"unauthorized: refused synthetic credential {TOKEN}")
        return 0

    prior_operations = Path(os.environ["PUBLISHER_TEST_TRACE"]).read_text().splitlines()
    registry_state = Path(os.environ["PUBLISHER_TEST_TRACE"]).with_name("registry-state")
    reconcile = os.environ.get("PUBLISHER_TEST_RECONCILE") == "1"
    if command == "inspect" and "--raw" in args:
        registry_refs = [arg for arg in args if arg.startswith("docker://")]
        if registry_refs == [target]:
            record("inspect-tag")
            if "copy" not in prior_operations:
                if scenario == "inspect-denied":
                    return tool_failure("request denied: access forbidden")
                if scenario == "tag-error":
                    return hostile_tool_failure(72)
                if scenario == "tag-missing-log":
                    return tool_failure(missing_manifest_log(target))
                if scenario == "tag-missing-after-denial":
                    return tool_failure(f"access denied\n{missing_manifest_log(target)}")
                if scenario == "tag-missing-after-workflow-command":
                    return tool_failure(f"::error::untrusted-output\n{missing_manifest_log(target)}")
                if scenario == "tag-missing-wrong-reference":
                    return tool_failure(missing_manifest_log(target + "0"))
                if scenario == "tag-malformed":
                    return hostile_tool_failure(0)
                if scenario == "tag-oversized":
                    sys.stdout.buffer.write(MANIFEST + b" " * (4 * 1024 * 1024) + HOSTILE_STDOUT)
                    return 0
                if scenario == "conflict":
                    sys.stdout.buffer.write(MANIFEST + b" ")
                    return 0
                if reconcile and registry_state.is_file():
                    sys.stdout.buffer.write(registry_state.read_bytes())
                    return 0
                if scenario != "existing":
                    absence = f"reading manifest {target.rsplit(':', 1)[1]}: manifest unknown: manifest unknown"
                    if scenario == "tag-oversized-stderr":
                        sys.stderr.buffer.write(HOSTILE_STDERR + b"x" * (64 * 1024) + b"\n")
                    return tool_failure(absence)
            elif scenario == "partial-copy":
                return tool_failure("connection reset by peer")
            elif scenario == "tag-readback-error":
                return hostile_tool_failure(73)
            sys.stdout.buffer.write(MANIFEST + (b" " if scenario == "wrong-tag-bytes" else b""))
            return 0
        if registry_refs == [DIGEST_REF]:
            record("inspect-digest")
            if scenario == "partial-copy":
                if reconcile and registry_state.is_file():
                    sys.stdout.buffer.write(registry_state.read_bytes())
                    return 0
                return tool_failure("connection reset by peer")
            if scenario == "digest-readback-error":
                return hostile_tool_failure(74)
            sys.stdout.buffer.write(MANIFEST + (b" " if scenario == "wrong-digest-bytes" else b""))
            return 0

    if command == "copy":
        record("copy")
        transports = [arg for arg in args if arg.startswith(("dir:", "docker://"))]
        if transports == [f'dir:{os.environ["PUBLISHER_TEST_STAGE"]}', target] and "--preserve-digests" in args:
            if scenario == "partial-copy":
                registry_state.write_bytes(MANIFEST)
                return hostile_tool_failure(75)
            return 0

    record("unexpected")
    return tool_failure("Unexpected registry command")


def command_double(tool, args):
    token_in_argv = any(TOKEN in arg for arg in args)
    token_in_wrong_environment = tool != "gh" and "GH_TOKEN" in os.environ
    if token_in_argv or token_in_wrong_environment:
        record("credential-exposure")
        return tool_failure("Fixture credentials reached a child outside login stdin")
    scenario = os.environ["PUBLISHER_TEST_SCENARIO"]
    development = os.environ["PUBLISHER_TEST_TARGET"] == DEVELOPMENT_REF
    if tool == "git":
        return git_double(args, scenario, development)
    if tool == "gh":
        if development:
            record("unexpected")
            return tool_failure("Development publication must not call GitHub Releases")
        return github_double(args, scenario)
    return skopeo_double(args, scenario, os.environ["PUBLISHER_TEST_TARGET"])


class PublishImageContract(unittest.TestCase):
    def run_publisher(
        self,
        scenario,
        *,
        development=False,
        tested_config=CONFIG,
        event_action="completed",
        run_overrides=None,
        reconcile=False,
        timeout=15,
        close_stdout=False,
        auth_cleanup_fault=None,
        **overrides,
    ):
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

            event = root / "event.json"
            completion = {
                "event": "release",
                "conclusion": "success",
                "path": ".github/workflows/image.yml",
                "head_repository": {"id": REPOSITORY_ID},
                "head_sha": SOURCE,
                "display_title": VERSION,
            }
            if development:
                completion.update(
                    event="push",
                    status="completed",
                    path=".github/workflows/verify.yml",
                    head_branch="main",
                )
            completion.update(run_overrides or {})
            event.write_text(
                json.dumps({"action": event_action, "workflow_run": completion}), encoding="utf-8"
            )

            for tool in ("git", "gh", "skopeo"):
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
            if scenario == "skopeo-launch-failure":
                (tools / "skopeo").write_text(f"#!{tools / 'missing-interpreter'}\n", encoding="utf-8")

            env = {
                "PATH": str(tools),
                "HOME": str(root),
                "TMPDIR": str(root),
                "GITHUB_REPOSITORY": REPOSITORY,
                "GITHUB_REPOSITORY_ID": str(REPOSITORY_ID),
                "GITHUB_EVENT_NAME": "workflow_run",
                "GITHUB_EVENT_PATH": str(event),
                "GITHUB_SHA": SOURCE,
                "GITHUB_REF": MAIN_REF,
                "GITHUB_ACTOR": ACTOR,
                "GH_TOKEN": TOKEN,
                "PUBLISHER_TEST_SCENARIO": scenario,
                "PUBLISHER_TEST_STAGE": str(stage),
                "PUBLISHER_TEST_TARGET": DEVELOPMENT_REF if development else TAG,
                "PUBLISHER_TEST_TRACE": str(trace),
                "PUBLISHER_TEST_AUTH_CLEANUP_FAULT": auth_cleanup_fault or "",
                **overrides,
            }
            command = [sys.executable, "-I", "-B"]
            if close_stdout:
                command.append("-u")
            if auth_cleanup_fault:
                command.extend(("-c", AUTH_CLEANUP_LAUNCHER))
            command.extend(("Scripts/publish-image", str(stage)))
            if close_stdout:
                read_fd, write_fd = os.pipe()
                os.close(read_fd)
                try:
                    result = subprocess.run(
                        command, env=env, stdout=write_fd, stderr=subprocess.PIPE, check=False, timeout=timeout
                    )
                finally:
                    os.close(write_fd)
            else:
                result = subprocess.run(command, env=env, capture_output=True, check=False, timeout=timeout)
            operations = trace.read_text(encoding="utf-8").splitlines()
            if reconcile:
                trace.write_text("", encoding="utf-8")
                followup = subprocess.run(
                    command,
                    env={**env, "PUBLISHER_TEST_RECONCILE": "1"},
                    capture_output=True,
                    check=False,
                    timeout=timeout,
                )
                followup_operations = trace.read_text(encoding="utf-8").splitlines()
                self.assertEqual(followup.returncode, 0, "Explicit reconciliation did not succeed")
                self.assertEqual(followup.stderr, b"")
                self.assertIn(MANIFEST_DIGEST.encode(), followup.stdout)
                self.assertTrue(TOKEN.encode() not in followup.stdout, "Credential in reconciliation output")
                self.assertNotIn("copy", followup_operations)
                self.assertIn("inspect-tag", followup_operations)
                self.assertNotIn("unexpected", followup_operations)
                self.assertNotIn("credential-exposure", followup_operations)
        self.assertNotIn(TOKEN.encode(), (result.stdout or b"") + result.stderr, "Credential in publisher output")
        self.assertNotIn("credential-exposure", operations)
        self.assertNotIn("unexpected", operations)
        return result, operations

    def assert_operation_failure(
        self, result, phase, operation, *, status=None, cause=None, specific_cause=False, unresolved=False
    ):
        self.assertNotEqual(result.returncode, 0)
        self.assertLessEqual(len(result.stderr), 512, "Failure diagnostic exceeds its byte limit")
        self.assertEqual(len(result.stderr.splitlines()), 1, "Expected one failure diagnostic")
        diagnostic = result.stderr.removesuffix(b"\n")
        self.assertTrue(all(32 <= byte <= 126 for byte in diagnostic), "Failure diagnostic contains control bytes")
        temporary_root = os.fsencode(Path(result.args[-1]).parent)
        for marker in (
            TOKEN.encode(), b"fixture-private-stdout", b"::notice::", b"::error::",
            b"/fictional/private/", temporary_root, b"Traceback", b"manifest unknown",
        ):
            self.assertTrue(
                marker not in result.stderr + (result.stdout or b""), "Unsafe bytes escaped into publisher output"
            )
        fields = diagnostic.decode("ascii").split()
        self.assertIn(f"phase={phase}", fields)
        self.assertIn(f"operation={operation}", fields)
        if status is not None:
            self.assertIn(status, fields)
        self.assertRegex(diagnostic, rb"(?:^| )cause=[a-z][a-z0-9-]*(?: |$)")
        if cause is not None:
            self.assertIn(f"cause={cause}", fields)
        if specific_cause:
            self.assertNotIn("cause=unknown", fields)
        if unresolved:
            self.assertIn("outcome=unresolved", fields)

    def assert_published(self, result, operations):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(MANIFEST_DIGEST.encode(), result.stdout)
        self.assertCountEqual(
            [operation for operation in operations if operation != "git"],
            ["github-release", "login", "inspect-tag", "github-release", "copy", "inspect-tag", "inspect-digest"],
        )
        login_index = operations.index("login")
        self.assertIn("git", operations[:login_index])
        self.assertIn("github-release", operations[:login_index])
        copy_index = operations.index("copy")
        preflight_index = operations.index("inspect-tag")
        self.assertLess(preflight_index, copy_index)
        self.assertIn("github-release", operations[preflight_index + 1 : copy_index])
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
        self.assertIn("github-release", operations[: operations.index("login")])
        self.assertEqual(operations.count("github-release"), 1)
        self.assertIn("inspect-tag", operations)
        self.assertNotIn("copy", operations)

    def assert_refused_before_registry_login(self, result, operations):
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("login", operations)
        self.assertNotIn("copy", operations)

    def test_rejects_invalid_workflow_identity_before_login(self):
        invalid_identities = (
            {"GITHUB_SHA": "invalid-source"},
            {"GITHUB_REF": RELEASE_REF},
            {"GITHUB_REF": "refs/heads/other"},
            {"GITHUB_EVENT_NAME": "release"},
            {"GITHUB_EVENT_NAME": "pull_request"},
            {"GITHUB_REPOSITORY": "Fictional/Ponsonby"},
            {"GITHUB_REPOSITORY_ID": "1507871328"},
        )
        for identity in invalid_identities:
            with self.subTest(identity=identity):
                self.assert_refused_before_registry_login(*self.run_publisher("new", **identity))

    def test_rejects_ineligible_run_completion_before_login(self):
        ineligible_runs = (
            {"event": "pull_request"},
            {"conclusion": "failure"},
            {"head_repository": {"id": REPOSITORY_ID + 1}},
            {"head_sha": OTHER_SOURCE},
            {"path": ".github/workflows/other.yml"},
            {"display_title": "Build v1.2.3"},
            {"display_title": "v1.2.3/other"},
        )
        for run_overrides in ineligible_runs:
            with self.subTest(run_overrides=run_overrides):
                self.assert_refused_before_registry_login(*self.run_publisher("new", run_overrides=run_overrides))
        self.assert_refused_before_registry_login(*self.run_publisher("new", event_action="requested"))

    def test_requires_matching_published_release_before_login(self):
        for scenario in ("missing-release", "draft-release", "wrong-release-tag", "unpublished-release"):
            with self.subTest(scenario=scenario):
                result, operations = self.run_publisher(scenario)
                self.assertIn("github-release", operations)
                self.assert_refused_before_registry_login(result, operations)

    def test_refuses_upload_if_release_is_withdrawn_after_tag_preflight(self):
        result, operations = self.run_publisher("withdrawn-release")
        self.assert_operation_failure(result, "before-write", "release-api", status="exit=1")
        self.assertEqual(
            [operation for operation in operations if operation != "git"],
            ["github-release", "login", "inspect-tag", "github-release"],
        )

    def test_rejects_unmatched_source_refs_before_login(self):
        for scenario in ("stale-main", "wrong-tag-ref"):
            with self.subTest(scenario=scenario):
                result, operations = self.run_publisher(scenario)
                self.assertIn("git", operations)
                self.assert_refused_before_registry_login(result, operations)

    def test_rejects_unmatched_tested_config_before_login(self):
        self.assert_refused_before_registry_login(*self.run_publisher("new", tested_config=OTHER_CONFIG))

    def test_git_signal_is_reported_without_forwarding_child_output(self):
        result, operations = self.run_publisher("git-signal", development=True)
        self.assert_operation_failure(
            result, "preflight", "git-refs", status=f"signal={int(signal.SIGTERM)}"
        )
        self.assertEqual(operations, ["git-main"])

    def test_git_deadline_stops_preflight_and_suppresses_child_output(self):
        result, operations = self.run_publisher("git-timeout", development=True, timeout=45)
        self.assert_operation_failure(result, "preflight", "git-refs", status="timeout=30s")
        self.assertEqual(operations, ["git-main"])

    def test_malformed_git_evidence_from_successful_command_is_refused(self):
        result, operations = self.run_publisher("git-malformed", development=True)
        self.assert_operation_failure(
            result, "preflight", "git-refs", status="exit=0", specific_cause=True
        )
        self.assertEqual(operations, ["git-main"])

    def test_oversized_git_evidence_is_refused(self):
        result, operations = self.run_publisher("git-oversized", development=True)
        self.assert_operation_failure(result, "preflight", "git-refs", cause="output-limit")
        self.assertEqual(operations, ["git-main"])

    def test_release_api_failure_reports_exit_and_hides_child_output(self):
        result, operations = self.run_publisher("release-read-error")
        self.assert_operation_failure(result, "preflight", "release-api", status="exit=69")
        self.assertIn("github-release", operations)
        self.assertNotIn("login", operations)
        self.assertNotIn("copy", operations)

    def test_malformed_release_evidence_from_successful_command_is_refused(self):
        result, operations = self.run_publisher("release-malformed")
        self.assert_operation_failure(
            result, "preflight", "release-api", status="exit=0", specific_cause=True
        )
        self.assertIn("github-release", operations)
        self.assertNotIn("login", operations)
        self.assertNotIn("copy", operations)

    def test_oversized_release_evidence_is_refused(self):
        result, operations = self.run_publisher("release-oversized")
        self.assert_operation_failure(result, "preflight", "release-api", cause="output-limit")
        self.assertIn("github-release", operations)
        self.assertNotIn("login", operations)
        self.assertNotIn("copy", operations)

    def test_missing_registry_tool_interpreter_reports_launch_failure(self):
        result, operations = self.run_publisher("skopeo-launch-failure")
        self.assert_operation_failure(result, "preflight", "registry-login", status="launch=failed")
        self.assertIn("github-release", operations)
        self.assertNotIn("login", operations)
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

    def test_tag_lookup_failure_reports_exit_without_guessing_absence(self):
        result, operations = self.run_publisher("tag-error")
        self.assert_operation_failure(result, "preflight", "tag-lookup", status="exit=72")
        self.assertIn("inspect-tag", operations)
        self.assertNotIn("copy", operations)

    def test_skopeo_missing_manifest_for_exact_target_allows_publication(self):
        result, operations = self.run_publisher("tag-missing-log")
        self.assert_published(result, operations)
        self.assertEqual(result.stderr, b"")
        self.assertNotIn(b"manifest unknown", result.stdout)

    def test_contradictory_missing_manifest_evidence_refuses_publication(self):
        for scenario in (
            "tag-missing-after-denial",
            "tag-missing-after-workflow-command",
            "tag-missing-wrong-reference",
        ):
            with self.subTest(scenario=scenario):
                result, operations = self.run_publisher(scenario)
                self.assert_operation_failure(result, "preflight", "tag-lookup", status="exit=1")
                self.assertIn("inspect-tag", operations)
                self.assertNotIn("copy", operations)

    def test_malformed_tag_response_from_successful_lookup_is_refused(self):
        result, operations = self.run_publisher("tag-malformed", development=True)
        self.assert_operation_failure(
            result, "preflight", "tag-lookup", status="exit=0", specific_cause=True
        )
        self.assertIn("inspect-tag", operations)
        self.assertNotIn("copy", operations)

    def test_oversized_registry_output_cannot_admit_copy(self):
        for scenario in ("tag-oversized", "tag-oversized-stderr"):
            with self.subTest(scenario=scenario):
                result, operations = self.run_publisher(scenario, development=True)
                self.assert_operation_failure(result, "preflight", "tag-lookup", cause="output-limit")
                self.assertIn("inspect-tag", operations)
                self.assertNotIn("copy", operations)

    def test_does_not_retry_ambiguous_copy(self):
        result, operations = self.run_publisher("partial-copy", reconcile=True)
        self.assert_operation_failure(
            result, "write", "image-upload", status="exit=75", unresolved=True
        )
        self.assertEqual(operations.count("copy"), 1)

    def test_rejects_mismatched_manifest_bytes_from_either_readback(self):
        for scenario, readback, operation in (
            ("wrong-tag-bytes", "inspect-tag", "tag-readback"),
            ("wrong-digest-bytes", "inspect-digest", "digest-readback"),
        ):
            with self.subTest(scenario=scenario):
                result, operations = self.run_publisher(scenario)
                self.assert_operation_failure(
                    result, "verification", operation, status="exit=0", specific_cause=True, unresolved=True
                )
                self.assertEqual(operations.count("copy"), 1)
                self.assertIn(readback, operations[operations.index("copy") + 1 :])

    def test_failed_post_copy_readback_reports_unresolved_delivery(self):
        for development, scenario, readback, operation, status in (
            (True, "tag-readback-error", "inspect-tag", "tag-readback", "exit=73"),
            (False, "digest-readback-error", "inspect-digest", "digest-readback", "exit=74"),
        ):
            with self.subTest(scenario=scenario):
                result, operations = self.run_publisher(scenario, development=development)
                self.assert_operation_failure(result, "verification", operation, status=status, unresolved=True)
                self.assertEqual(operations.count("copy"), 1)
                self.assertIn(readback, operations[operations.index("copy") + 1 :])

    def test_report_failure_after_verified_upload_does_not_mark_delivery_unresolved(self):
        result, operations = self.run_publisher("new", close_stdout=True)
        self.assert_operation_failure(result, "summary", "report", cause="local-io")
        self.assertNotIn(b"outcome=unresolved", result.stderr)
        self.assertEqual(operations.count("copy"), 1)
        readback_operations = operations[operations.index("copy") + 1 :]
        self.assertIn("inspect-tag", readback_operations)
        self.assertIn("inspect-digest", readback_operations)

    def test_cleanup_failure_after_verified_upload_does_not_mark_delivery_unresolved(self):
        result, operations = self.run_publisher("new", auth_cleanup_fault="error")
        self.assert_operation_failure(result, "cleanup", "private-directory", cause="local-io")
        self.assertNotIn(b"outcome=unresolved", result.stderr)
        self.assertEqual(operations.count("copy"), 1)
        readback_operations = operations[operations.index("copy") + 1 : operations.index("auth-directory-removed")]
        self.assertIn("inspect-tag", readback_operations)
        self.assertIn("inspect-digest", readback_operations)

    def test_auth_cleanup_failure_keeps_the_primary_unresolved_upload_error(self):
        result, operations = self.run_publisher("partial-copy", auth_cleanup_fault="error")
        self.assert_operation_failure(result, "write", "image-upload", status="exit=75", unresolved=True)
        self.assertEqual(operations.count("copy"), 1)
        self.assertLess(operations.index("copy"), operations.index("auth-directory-removed"))

    def test_term_before_auth_cleanup_preserves_the_primary_upload_failure(self):
        result, operations = self.run_publisher("partial-copy", auth_cleanup_fault="sigterm")
        self.assert_operation_failure(result, "write", "image-upload", status="exit=75", unresolved=True)
        self.assertGreater(result.returncode, 0)
        self.assertEqual(operations.count("copy"), 1)
        self.assertLess(operations.index("copy"), operations.index("auth-directory-removed"))

    def test_term_before_auth_cleanup_preserves_cancellation_after_verified_upload(self):
        result, operations = self.run_publisher("new", auth_cleanup_fault="sigterm")
        termination = int(signal.SIGTERM)
        self.assertEqual(result.returncode, -termination)
        self.assert_operation_failure(
            result, "cleanup", "private-directory", status=f"signal={termination}", cause="cancelled"
        )
        self.assertNotIn(b"outcome=unresolved", result.stderr)
        self.assertEqual(operations.count("copy"), 1)
        readback_operations = operations[operations.index("copy") + 1 : operations.index("auth-directory-removed")]
        self.assertIn("inspect-tag", readback_operations)
        self.assertIn("inspect-digest", readback_operations)

    def assert_development_image_output(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(DEVELOPMENT_TAG.encode(), result.stdout)
        self.assertIn(DIGEST_REF.removeprefix("docker://").encode(), result.stdout)

    def test_publishes_development_image_for_current_main_regardless_of_display_title(self):
        result, operations = self.run_publisher(
            "new", development=True, run_overrides={"display_title": f"{VERSION} untrusted title"}
        )
        self.assert_development_image_output(result)
        self.assertEqual(operations.count("copy"), 1)
        login = operations.index("login")
        preflight = operations.index("inspect-tag")
        copy = operations.index("copy")
        self.assertLess(login, preflight)
        self.assertLess(preflight, copy)
        self.assertIn("git-main", operations[:login])
        self.assertIn("git-main", operations[preflight + 1 : copy])
        self.assertIn("inspect-tag", operations[copy + 1 :])
        self.assertIn("inspect-digest", operations[copy + 1 :])

    def test_reuses_matching_development_image_without_copy(self):
        result, operations = self.run_publisher("existing", development=True)
        self.assert_development_image_output(result)
        self.assertIn("git-main", operations[: operations.index("login")])
        self.assertIn("inspect-tag", operations)
        self.assertIn("inspect-digest", operations)
        self.assertNotIn("copy", operations)

    def test_rejects_ineligible_development_runs_before_registry_login(self):
        ineligible_runs = (
            {"event": "pull_request"},
            {"event": "release"},
            {"status": "in_progress"},
            {"conclusion": "failure"},
            {"path": ".github/workflows/image.yml"},
            {"head_branch": "other"},
            {"head_branch": "refs/heads/main"},
            {"head_repository": {"id": REPOSITORY_ID + 1}},
            {"head_repository": [REPOSITORY_ID]},
            {"head_sha": OTHER_SOURCE},
        )
        for run_overrides in ineligible_runs:
            with self.subTest(run_overrides=run_overrides):
                self.assert_refused_before_registry_login(
                    *self.run_publisher("new", development=True, run_overrides=run_overrides)
                )
        self.assert_refused_before_registry_login(
            *self.run_publisher("new", development=True, event_action="requested")
        )

    def test_rejects_invalid_development_job_identity_before_registry_login(self):
        invalid_identities = (
            {"GITHUB_EVENT_NAME": "push"},
            {"GITHUB_REF": RELEASE_REF},
            {"GITHUB_REF": "refs/heads/other"},
            {"GITHUB_REPOSITORY": "Fictional/Ponsonby"},
            {"GITHUB_REPOSITORY_ID": str(REPOSITORY_ID + 1)},
        )
        for identity in invalid_identities:
            with self.subTest(identity=identity):
                self.assert_refused_before_registry_login(*self.run_publisher("new", development=True, **identity))
        self.assert_refused_before_registry_login(
            *self.run_publisher(
                "new", development=True, GITHUB_SHA="A" * 40, run_overrides={"head_sha": "A" * 40}
            )
        )

    def test_requires_current_main_to_resolve_to_development_source_before_registry_login(self):
        for scenario in ("stale-main", "missing-main"):
            with self.subTest(scenario=scenario):
                result, operations = self.run_publisher(scenario, development=True)
                self.assertIn("git-main", operations)
                self.assert_refused_before_registry_login(result, operations)

    def test_refuses_development_copy_if_main_moves_after_tag_preflight(self):
        result, operations = self.run_publisher("main-moved-before-copy", development=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("git-main", operations[operations.index("inspect-tag") + 1 :])
        self.assertNotIn("copy", operations)

    def test_refuses_development_copy_if_the_final_git_read_fails(self):
        result, operations = self.run_publisher("git-recheck-error", development=True)
        self.assert_operation_failure(result, "before-write", "git-refs", status="exit=67")
        self.assertIn("git-main", operations[operations.index("inspect-tag") + 1 :])
        self.assertNotIn("copy", operations)

    def test_refuses_development_publication_if_staged_config_was_not_tested(self):
        self.assert_refused_before_registry_login(
            *self.run_publisher("new", development=True, tested_config=OTHER_CONFIG)
        )

    def test_refuses_uncertain_or_conflicting_development_tags(self):
        for scenario in ("inspect-denied", "conflict"):
            with self.subTest(scenario=scenario):
                result, operations = self.run_publisher(scenario, development=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("inspect-tag", operations)
                self.assertNotIn("copy", operations)

    def test_development_login_error_does_not_disclose_credential_or_attempt_copy(self):
        result, operations = self.run_publisher("login-error-containing-credential", development=True)
        self.assert_operation_failure(result, "preflight", "registry-login", status="exit=1")
        self.assertIn("login", operations)
        self.assertNotIn("copy", operations)

    def test_does_not_retry_ambiguous_development_copy(self):
        result, operations = self.run_publisher("partial-copy", development=True, reconcile=True)
        self.assert_operation_failure(
            result, "write", "image-upload", status="exit=75", unresolved=True
        )
        self.assertEqual(operations.count("copy"), 1)

    def test_refuses_mismatched_development_readbacks(self):
        for scenario, readback in (
            ("wrong-tag-bytes", "inspect-tag"),
            ("wrong-digest-bytes", "inspect-digest"),
        ):
            with self.subTest(scenario=scenario):
                result, operations = self.run_publisher(scenario, development=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(operations.count("copy"), 1)
                self.assertIn(readback, operations[operations.index("copy") + 1 :])


if __name__ == "__main__":
    unittest.main()
