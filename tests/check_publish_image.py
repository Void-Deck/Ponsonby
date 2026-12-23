"""Exercise image publication against local Git, GitHub and registry doubles."""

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


def git_double(args, scenario, development):
    if not args or args[0] != "ls-remote" or ORIGIN not in args:
        record("unexpected")
        return tool_failure("Unexpected Git command")
    requested = {arg for arg in args if arg.startswith("refs/")}
    source_on_main = OTHER_SOURCE if scenario == "stale-main" else SOURCE
    if development:
        prior_operations = Path(os.environ["PUBLISHER_TEST_TRACE"]).read_text().splitlines()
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
    release = {
        "tag_name": "v1.2.4" if scenario == "wrong-release-tag" else VERSION,
        "draft": scenario == "draft-release",
        "published_at": None if scenario == "unpublished-release" else "2026-11-21T12:00:00Z",
    }
    print(json.dumps(release))
    return 0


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
        if scenario == "login-denied":
            return tool_failure("unauthorized: authentication required")
        if scenario == "login-error-containing-credential":
            return tool_failure(f"unauthorized: refused synthetic credential {TOKEN}")
        return 0

    prior_operations = Path(os.environ["PUBLISHER_TEST_TRACE"]).read_text().splitlines()
    if command == "inspect" and "--raw" in args:
        registry_refs = [arg for arg in args if arg.startswith("docker://")]
        if registry_refs == [target]:
            record("inspect-tag")
            if "copy" not in prior_operations:
                if scenario == "inspect-denied":
                    return tool_failure("request denied: access forbidden")
                if scenario == "conflict":
                    sys.stdout.buffer.write(MANIFEST + b" ")
                    return 0
                if scenario != "existing":
                    tag = target.rsplit(":", 1)[1]
                    return tool_failure(f"reading manifest {tag}: manifest unknown: manifest unknown")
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
        if transports == [f'dir:{os.environ["PUBLISHER_TEST_STAGE"]}', target] and "--preserve-digests" in args:
            if scenario == "partial-copy":
                return tool_failure("connection lost after the registry may have accepted the manifest")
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
        self.assertNotEqual(result.returncode, 0)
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
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("login", operations)
        self.assertNotIn("copy", operations)

    def test_does_not_retry_ambiguous_development_copy(self):
        result, operations = self.run_publisher("partial-copy", development=True)
        self.assertNotEqual(result.returncode, 0)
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
