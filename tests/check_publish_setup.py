"""Exercise installer publication through the CLI using local provider doubles."""

import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.parse import parse_qs, urlsplit


REPOSITORY = "Void-Deck/Ponsonby"
REPOSITORY_ID = 1507871327
RELEASE_ID = 18427
ORIGIN = f"https://github.com/{REPOSITORY}.git"
SOURCE = "1" * 40
OTHER_SOURCE = "2" * 40
TAG_OBJECT = "3" * 40
MAIN_REF = "refs/heads/main"
PACKAGE = "ghcr.io/void-deck/ponsonby-server"
MANIFEST = (
    b'{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",'
    b'"config":{"mediaType":"application/vnd.oci.image.config.v1+json",'
    b'"digest":"sha256:' + b"4" * 64 + b'","size":512},"layers":[]}\n'
)
IMAGE = f"{PACKAGE}@sha256:{hashlib.sha256(MANIFEST).hexdigest()}"
INSTALLER = "ponsonby-setup"
CHECKSUM = "SHA256SUMS"
ASSET_NAMES = (INSTALLER, CHECKSUM)
TOKEN = "synthetic-setup-publisher-token"
RAW_ERROR = "synthetic provider diagnostic after a possible write"
UNSAFE_OUTPUT = (
    f"{RAW_ERROR}: {TOKEN}\r\n::error::synthetic workflow command\n"
    "https://fixture.invalid/private-diagnostic /fixture/private-diagnostic\n"
).encode("ascii")
INSTALLER_BYTES = b"\x7fELF fixture only\x00" + IMAGE.encode("ascii") + b"\x00"


def checksum_for(installer_bytes):
    return f"{hashlib.sha256(installer_bytes).hexdigest()}  {INSTALLER}\n".encode("ascii")


ASSETS = {
    INSTALLER: INSTALLER_BYTES,
    CHECKSUM: checksum_for(INSTALLER_BYTES),
}


def record(operation):
    with (Path(os.environ["SETUP_TEST_ROOT"]) / "trace").open("a", encoding="utf-8") as trace:
        print(operation, file=trace)


def unexpected(reason):
    record(f"unexpected: {reason}")
    return 1


def provider_error(exit_code=56, *, stdout=UNSAFE_OUTPUT):
    sys.stderr.buffer.write(UNSAFE_OUTPUT)
    sys.stdout.buffer.write(stdout)
    return exit_code


def oversized_response(valid_prefix, padding_bytes):
    sys.stderr.buffer.write(UNSAFE_OUTPUT)
    sys.stdout.buffer.write(valid_prefix + b" " * padding_bytes)
    return 0


def git_double(args, version, scenario, delivered):
    if not args or args[0] != "ls-remote" or ORIGIN not in args:
        return unexpected("Git read")
    if scenario == "git-read-error":
        record("git-refs")
        return provider_error(128)
    tag = f"refs/tags/{version}"
    refs = {
        MAIN_REF: OTHER_SOURCE if scenario == "stale-main" else SOURCE,
        tag: TAG_OBJECT if scenario == "annotated-tag" else SOURCE,
    }
    if scenario == "wrong-tag" or (scenario == "tag-moved-after-delivery" and delivered):
        refs[tag] = OTHER_SOURCE
    if scenario == "annotated-tag" and "--refs" not in args:
        refs[f"{tag}^{{}}"] = SOURCE
    requested = [arg for arg in args if arg.startswith("refs/")]
    for ref, commit in refs.items():
        if not requested or ref in requested:
            record("git-main" if ref == MAIN_REF else "git-tag")
            print(f"{commit}\t{ref}")
    return 0


def asset_metadata(path, version):
    return {
        "id": RELEASE_ID * 10 + ASSET_NAMES.index(path.name) + 1,
        "name": path.name,
        "state": "uploaded",
        "size": path.stat().st_size,
        "browser_download_url": f"https://github.com/{REPOSITORY}/releases/download/{version}/{path.name}",
    }


def release_id(scenario, stored):
    if scenario == "release-replaced-after-first" and (stored / INSTALLER).exists():
        return RELEASE_ID + 1
    if scenario == "release-replaced-after-delivery" and (stored / CHECKSUM).exists():
        return RELEASE_ID + 1
    return RELEASE_ID


def github_double(args, version, scenario, stored):
    read_api = f"repos/{REPOSITORY}/releases/tags/{version}"
    permitted_calls = (
        ["api", read_api],
        ["api", "-X", "GET", read_api],
        ["api", read_api, "-X", "GET"],
        ["api", "--method", "GET", read_api],
        ["api", read_api, "--method", "GET"],
    )
    if args not in permitted_calls or os.environ.get("GH_TOKEN") != TOKEN:
        return unexpected("GitHub release read")
    record("github-release")
    if scenario == "release-read-error":
        return provider_error()
    if scenario == "release-read-after-first-upload" and (stored / INSTALLER).exists():
        return provider_error()
    if scenario == "malformed-release-response":
        sys.stdout.buffer.write(b"{\xff" + UNSAFE_OUTPUT)
        return 0
    assets = [asset_metadata(path, version) for path in sorted(stored.iterdir())]
    if scenario == "duplicate-asset":
        assets.append(dict(assets[0], id=assets[0]["id"] + 10))
    if scenario == "shared-asset-id":
        assets[1]["id"] = assets[0]["id"]
    release = {
        "id": 0 if scenario == "invalid-release-id" else release_id(scenario, stored),
        "tag_name": "v9.9.9" if scenario == "wrong-release-tag" else version,
        "draft": scenario == "draft-release",
        "published_at": None if scenario == "unpublished-release" else "2026-11-21T12:00:00Z",
        "prerelease": "-rc." in version,
        "immutable": False,
        "assets": assets,
        "upload_url": "https://fixture.invalid/upload{?name,label}",
    }
    if scenario == "oversized-release-response":
        return oversized_response(json.dumps(release).encode("ascii"), 8 * 1024 * 1024)
    if scenario == "oversized-release-stderr":
        sys.stderr.buffer.write(UNSAFE_OUTPUT + b"x" * (64 * 1024))
    print(json.dumps(release))
    return 0


def skopeo_double(args, version, scenario, delivered):
    refs = [arg for arg in args if arg.startswith("docker://")]
    if (
        not args or args[0] != "inspect" or "--raw" not in args or "--no-creds" not in args
        or refs != [f"docker://{PACKAGE}:{version}"]
    ):
        return unexpected("anonymous GHCR tag read")
    record("inspect-tag")
    if scenario == "registry-error":
        return provider_error()
    if scenario == "registry-signal":
        sys.stderr.buffer.write(UNSAFE_OUTPUT)
        sys.stderr.buffer.flush()
        signal.raise_signal(signal.SIGTERM)
    if scenario == "inputs-changed-during-preflight":
        stage = Path(os.environ["SETUP_TEST_ROOT"]) / "stage"
        different_image = f"{PACKAGE}@sha256:" + "9" * 64
        changed_binary = INSTALLER_BYTES.replace(IMAGE.encode("ascii"), different_image.encode("ascii"))
        (stage / INSTALLER).write_bytes(changed_binary)
        (stage / CHECKSUM).write_bytes(checksum_for(changed_binary))
        record("changed-local-inputs")
    changed = scenario == "registry-mismatch" or (scenario == "registry-moved-after-delivery" and delivered)
    sys.stdout.buffer.write(MANIFEST + (b" " if changed else b""))
    return 0


def curl_double(args, version, scenario, stored):
    urls = [arg for arg in args if arg.startswith(("http://", "https://"))]
    if len(urls) != 1:
        return unexpected("curl URL")
    url = urlsplit(urls[0])
    options = list(zip(args, args[1:]))
    headers = [value for flag, value in options if flag in {"--header", "-H"}]
    methods = [value for flag, value in options if flag in {"--request", "-X"}]
    if any("authorization:" in header.lower() or "cookie:" in header.lower() for header in headers):
        return unexpected("credential header in curl argv")
    download_prefix = f"/{REPOSITORY}/releases/download/{version}/"
    download_name = url.path.removeprefix(download_prefix)
    if url.netloc == "github.com" and url.scheme == "https" and download_name in ASSET_NAMES:
        credential_flags = {"--user", "-u", "--oauth2-bearer", "--netrc", "-n", "--location-trusted"}
        if set(args) & credential_flags or any(header.startswith("@") for header in headers):
            return unexpected("credentials on public download")
        if methods not in ([], ["GET"]) or "--data-binary" in args or "--upload-file" in args:
            return unexpected("write to a public download URL")
        record(f"download:{download_name}")
        asset = stored / download_name
        if not asset.exists():
            return provider_error()
        content = asset.read_bytes()
        if scenario == "download-timeout" and download_name == CHECKSUM:
            return provider_error(28, stdout=b"::error::synthetic workflow command\n")
        if scenario == "oversized-download" and download_name == CHECKSUM:
            return oversized_response(content, 64 * 1024)
        if scenario == "download-mismatch" and download_name == CHECKSUM:
            first_byte = b"1" if content.startswith(b"0") else b"0"
            content = first_byte + content[1:]
        sys.stdout.buffer.write(content)
        return 0

    # The fixture release deliberately advertises another upload URL.
    # Only an upload addressed to the checked numeric release can change its assets.
    upload_path = f"/repos/{REPOSITORY}/releases/{RELEASE_ID}/assets"
    name = parse_qs(url.query).get("name", [""])[0]
    if (
        url.scheme != "https" or url.netloc != "uploads.github.com" or url.path != upload_path
        or name not in ASSET_NAMES or headers.count("@-") != 1 or "--data-binary" not in args
    ):
        return unexpected("asset upload destination or arguments")
    if methods not in ([], ["POST"]) or any(flag == "--retry" and value != "0" for flag, value in options):
        return unexpected("invalid upload method or automatic retry")
    record(f"upload:{name}")
    stdin = sys.stdin.buffer.read().splitlines()
    if f"Authorization: Bearer {TOKEN}".encode() not in stdin:
        return unexpected("missing upload authorization on stdin")
    input_arg = args[args.index("--data-binary") + 1]
    asset = stored / name
    if asset.exists() or not input_arg.startswith("@"):
        return unexpected("overwrite attempt or missing upload file")
    content = Path(input_arg[1:]).read_bytes()
    if content != ASSETS[name]:
        return unexpected("unexpected upload bytes")
    asset.write_bytes(content)
    if scenario == "lost-first-upload-response" and name == INSTALLER:
        return provider_error()
    if scenario == "second-upload-timeout" and name == CHECKSUM:
        return provider_error(28)
    if name == INSTALLER:
        if scenario == "malformed-upload-response":
            sys.stdout.buffer.write(b"{\xff" + UNSAFE_OUTPUT)
            return 0
        if scenario == "oversized-upload-response":
            metadata = json.dumps(asset_metadata(asset, version)).encode("ascii")
            return oversized_response(metadata, 1024 * 1024)
        if scenario == "cancel-after-upload":
            sys.stderr.buffer.write(UNSAFE_OUTPUT)
            sys.stderr.buffer.flush()
            root = Path(os.environ["SETUP_TEST_ROOT"])
            marker = root / "upload-pid"
            pending = marker.with_suffix(".pending")
            pending.write_text(str(os.getpid()), encoding="ascii")
            pending.replace(marker)
            # Bound the double even if the test or publisher exits before cancelling it.
            signal.alarm(15)
            signal.pause()
    print(json.dumps(asset_metadata(asset, version)))
    return 0


def provider_double(tool, args):
    if any(TOKEN in arg for arg in args):
        return unexpected("credential in argv")
    root = Path(os.environ["SETUP_TEST_ROOT"])
    scenario = os.environ["SETUP_TEST_SCENARIO"]
    version = os.environ["SETUP_TEST_VERSION"]
    stored = root / "public-assets"
    delivered = all((stored / name).exists() for name in ASSET_NAMES)
    if tool == "git":
        return git_double(args, version, scenario, delivered)
    if tool == "gh":
        return github_double(args, version, scenario, stored)
    if tool == "skopeo":
        return skopeo_double(args, version, scenario, delivered)
    return curl_double(args, version, scenario, stored)


def publish_with_repeated_cancellation():
    root = Path(os.environ["SETUP_TEST_ROOT"])
    repeated_signal = root / "repeated-signal"
    terminate_group = os.killpg

    def interrupt_group_termination(group, signum):
        upload_pid = int((root / "upload-pid").read_text(encoding="ascii"))
        if group != upload_pid or group != os.getpgid(upload_pid):
            raise ProcessLookupError("Fixture upload process group unavailable")
        try:
            if not repeated_signal.exists():
                repeated_signal.touch()
                signal.raise_signal(signal.SIGINT)
        finally:
            terminate_group(group, signum)

    os.killpg = interrupt_group_termination
    runpy.run_path(sys.argv[0], run_name="__main__")


class PublicationFixture:
    def __init__(self, root):
        self.root = root
        self.stage = root / "stage"
        self.stage.mkdir()
        self.stored = root / "public-assets"
        self.stored.mkdir()
        self.trace = root / "trace"
        self.tools = root / "tools"
        self.tools.mkdir()
        for name, content in ASSETS.items():
            (self.stage / name).write_bytes(content)
        (self.stage / INSTALLER).chmod(0o700)
        for tool in ("git", "gh", "skopeo", "curl"):
            executable = self.tools / tool
            executable.write_text(
                f"#!{sys.executable}\n"
                "import runpy\n"
                "import sys\n"
                f"test = runpy.run_path({str(Path(__file__).resolve())!r})\n"
                f"raise SystemExit(test['provider_double']({tool!r}, sys.argv[1:]))\n",
                encoding="utf-8",
            )
            executable.chmod(0o700)

    def command(self, scenario, version, completion_overrides, event_action, env_overrides):
        self.trace.write_text("", encoding="utf-8")
        event = self.root / "event.json"
        completion = {
            "event": "release",
            "status": "completed",
            "conclusion": "success",
            "path": ".github/workflows/image.yml",
            "head_repository": {"id": REPOSITORY_ID, "full_name": REPOSITORY},
            "head_sha": SOURCE,
            "display_title": version,
            **(completion_overrides or {}),
        }
        event.write_text(
            json.dumps({
                "action": event_action,
                "repository": {"id": REPOSITORY_ID, "full_name": REPOSITORY},
                "workflow_run": completion,
            }),
            encoding="utf-8",
        )
        env = {
            "PATH": str(self.tools),
            "HOME": str(self.root),
            "TMPDIR": str(self.root),
            "GITHUB_REPOSITORY": REPOSITORY,
            "GITHUB_REPOSITORY_ID": str(REPOSITORY_ID),
            "GITHUB_EVENT_NAME": "workflow_run",
            "GITHUB_EVENT_PATH": str(event),
            "GITHUB_SHA": SOURCE,
            "GITHUB_REF": MAIN_REF,
            "GITHUB_ACTOR": "fixture-actor",
            "GH_TOKEN": TOKEN,
            "IMAGE": IMAGE,
            "SETUP_TEST_ROOT": str(self.root),
            "SETUP_TEST_SCENARIO": scenario,
            "SETUP_TEST_VERSION": version,
            **env_overrides,
        }
        command = [sys.executable, "-I", "-B", "Scripts/publish-setup", str(self.stage)]
        return command, env

    def publish(self, scenario, version, completion_overrides, event_action, env_overrides):
        command, env = self.command(scenario, version, completion_overrides, event_action, env_overrides)
        result = subprocess.run(
            command,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=15,
        )
        return result, self.trace.read_text(encoding="utf-8").splitlines()


class PublishSetupContract(unittest.TestCase):
    def fixture(self):
        temporary = self.enterContext(tempfile.TemporaryDirectory(prefix="ponsonby-setup-publish-"))
        return PublicationFixture(Path(temporary))

    def publish(
        self, fixture, scenario="new", *, version="v1.2.3", completion=None, action="completed", **env
    ):
        result, trace = fixture.publish(scenario, version, completion, action, env)
        self.assert_safe_output(result.stdout, result.stderr)
        self.assertEqual([step for step in trace if step.startswith("unexpected:")], [], result.stderr)
        return result, trace

    def assert_safe_output(self, stdout, stderr):
        output = stdout + stderr
        for private_value in (
            TOKEN.encode(), RAW_ERROR.encode(), b"::error::", b"/fixture/private-diagnostic", b"Traceback",
        ):
            self.assertFalse(private_value in output, "Publisher disclosed unsafe diagnostic data")

    def assert_diagnostic(self, result, phase, operation, *, asset=None, cause=None, unresolved=False, **status):
        self.assertNotEqual(result.returncode, 0)
        self.assertLessEqual(len(result.stderr), 512)
        self.assertRegex(result.stderr, rb"\A[ -~]+\n?\Z")
        self.assertNotIn(b"/", result.stderr)
        self.assertNotIn(b"::", result.stderr)
        entries = re.findall(rb"\b([a-z][a-z-]*)=([a-zA-Z0-9._-]+)", result.stderr)
        fields = dict(entries)
        self.assertEqual(len(entries), len(fields), result.stderr)
        self.assertEqual(fields.get(b"phase"), phase.encode(), result.stderr)
        self.assertEqual(fields.get(b"operation"), operation.encode(), result.stderr)
        self.assertEqual(fields.get(b"outcome") == b"unresolved", unresolved, result.stderr)
        if asset is not None:
            self.assertEqual(fields.get(b"asset"), asset.encode(), result.stderr)
        self.assertIn(b"cause", fields, result.stderr)
        if cause is not None:
            self.assertEqual(fields[b"cause"], cause.encode(), result.stderr)
        if status:
            observed = {key: fields[key] for key in (b"exit", b"signal", b"launch", b"timeout") if key in fields}
            expected = {key.encode(): str(value).encode() for key, value in status.items()}
            self.assertEqual(observed, expected, result.stderr)
        if status.get("exit") == 0:
            self.assertNotEqual(fields[b"cause"], b"unknown", result.stderr)

    def assert_refused(self, result, trace, reached=None):
        self.assertNotEqual(result.returncode, 0)
        if reached:
            self.assertIn(reached, trace)
        self.assertFalse(any(step.startswith("upload:") for step in trace), trace)

    def assert_published(self, fixture, result, trace, expected_uploads):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([step for step in trace if step.startswith("upload:")], expected_uploads)
        for name, content in ASSETS.items():
            self.assertIn(f"download:{name}", trace)
            self.assertEqual((fixture.stored / name).read_bytes(), content)

    def test_uploads_exact_assets_then_checks_public_delivery(self):
        fixture = self.fixture()
        result, trace = self.publish(fixture)
        self.assert_published(fixture, result, trace, [f"upload:{name}" for name in ASSET_NAMES])
        before_upload = trace[:trace.index(f"upload:{INSTALLER}")]
        self.assertTrue({"git-main", "git-tag", "github-release", "inspect-tag"} <= set(before_upload))
        for name in ASSET_NAMES:
            self.assertIn(f"download:{name}", trace[trace.index(f"upload:{name}") + 1:])

    def test_read_failures_identify_operation_and_phase_without_provider_output(self):
        for scenario, reached, phase, operation, exit_code in (
            ("git-read-error", "git-refs", "preflight", "git-refs", 128),
            ("release-read-error", "github-release", "preflight", "release-api", 56),
            ("registry-error", "inspect-tag", "before-write", "image-readback", 56),
            ("malformed-release-response", "github-release", "preflight", "release-api", 0),
        ):
            with self.subTest(scenario=scenario):
                result, trace = self.publish(self.fixture(), scenario)
                self.assert_refused(result, trace, reached=reached)
                self.assert_diagnostic(result, phase, operation, exit=exit_code)

    def test_failed_launch_and_child_signal_are_distinguishable(self):
        fixture = self.fixture()
        (fixture.tools / "git").unlink()
        result, trace = self.publish(fixture)
        self.assert_refused(result, trace)
        self.assert_diagnostic(result, "preflight", "git-refs", launch="failed")

        result, trace = self.publish(self.fixture(), "registry-signal")
        self.assert_refused(result, trace, reached="inspect-tag")
        self.assert_diagnostic(result, "before-write", "image-readback", signal=int(signal.SIGTERM))

    def test_release_api_output_limits_apply_independently_to_both_streams(self):
        for scenario in ("oversized-release-response", "oversized-release-stderr"):
            with self.subTest(scenario=scenario):
                result, trace = self.publish(self.fixture(), scenario)
                self.assert_refused(result, trace, reached="github-release")
                self.assert_diagnostic(result, "preflight", "release-api", cause="output-limit")

    def test_unusable_first_upload_response_stops_before_the_checksum_write(self):
        for scenario, diagnostic in (
            ("malformed-upload-response", {"exit": 0}),
            ("oversized-upload-response", {"cause": "output-limit"}),
            ("lost-first-upload-response", {"exit": 56}),
        ):
            with self.subTest(scenario=scenario):
                fixture = self.fixture()
                result, trace = self.publish(fixture, scenario)
                self.assert_diagnostic(
                    result, "write", "asset-upload", asset=INSTALLER, unresolved=True, **diagnostic
                )
                self.assertEqual([step for step in trace if step.startswith("upload:")], [f"upload:{INSTALLER}"])
                self.assertEqual((fixture.stored / INSTALLER).read_bytes(), INSTALLER_BYTES)
                self.assertFalse((fixture.stored / CHECKSUM).exists())

    def test_failure_rechecking_release_before_second_write_keeps_first_write_unresolved(self):
        fixture = self.fixture()
        result, trace = self.publish(fixture, "release-read-after-first-upload")
        self.assert_diagnostic(result, "before-write", "release-api", unresolved=True, exit=56)
        self.assertEqual([step for step in trace if step.startswith("upload:")], [f"upload:{INSTALLER}"])
        self.assertIn("github-release", trace[trace.index(f"upload:{INSTALLER}") + 1:])
        self.assertEqual(list(fixture.stored.iterdir()), [fixture.stored / INSTALLER])

    def test_second_upload_timeout_is_unresolved_and_is_not_retried(self):
        fixture = self.fixture()
        result, trace = self.publish(fixture, "second-upload-timeout")
        self.assert_diagnostic(
            result, "write", "asset-upload", asset=CHECKSUM, cause="timeout", unresolved=True, exit=28
        )
        self.assertEqual([step for step in trace if step.startswith("upload:")], [f"upload:{name}" for name in ASSET_NAMES])
        for name, content in ASSETS.items():
            self.assertEqual((fixture.stored / name).read_bytes(), content)

    def test_failed_anonymous_checksum_readback_leaves_delivery_unresolved(self):
        for scenario, diagnostic in (
            ("download-timeout", {"exit": 28, "cause": "timeout"}),
            ("oversized-download", {"cause": "output-limit"}),
            ("download-mismatch", {"exit": 0, "cause": "content-mismatch"}),
        ):
            with self.subTest(scenario=scenario):
                fixture = self.fixture()
                result, trace = self.publish(fixture, scenario)
                self.assert_diagnostic(
                    result, "verification", "anonymous-download", asset=CHECKSUM, unresolved=True, **diagnostic
                )
                uploads = [step for step in trace if step.startswith("upload:")]
                self.assertEqual(uploads, [f"upload:{name}" for name in ASSET_NAMES])
                self.assertIn(f"download:{CHECKSUM}", trace[trace.index(f"upload:{CHECKSUM}") + 1:])
                for name, content in ASSETS.items():
                    self.assertEqual((fixture.stored / name).read_bytes(), content)

    def test_cancel_running_upload_without_a_second_write_or_snapshot_leak(self):
        self.assert_cancelled_upload()

    def test_repeated_cancellation_preserves_the_original_upload_signal(self):
        self.assert_cancelled_upload(repeat_during_cleanup=True)

    def assert_cancelled_upload(self, *, repeat_during_cleanup=False):
        fixture = self.fixture()
        command, env = fixture.command("cancel-after-upload", "v1.2.3", None, "completed", {})
        original_paths = set(fixture.root.iterdir())
        marker = fixture.root / "upload-pid"
        repeated_signal = fixture.root / "repeated-signal"
        if repeat_during_cleanup:
            launcher = (
                "import runpy\n"
                "import sys\n"
                f"fixture = runpy.run_path({str(Path(__file__).resolve())!r})\n"
                "sys.argv.pop(0)\n"
                "fixture['publish_with_repeated_cancellation']()\n"
            )
            command[3:3] = ["-c", launcher]
        with subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as publisher:
            try:
                deadline = time.monotonic() + 10
                while not marker.exists() and publisher.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(marker.exists(), "Upload never signalled readiness for cancellation")
                upload_pid = int(marker.read_text(encoding="ascii"))
                publisher.send_signal(signal.SIGTERM)
                stdout, stderr = publisher.communicate(timeout=5)
                self.assert_safe_output(stdout, stderr)
                self.assertEqual(publisher.returncode, -signal.SIGTERM, stderr)
                self.assert_diagnostic(
                    subprocess.CompletedProcess(command, publisher.returncode, stdout, stderr),
                    "write", "asset-upload", asset=INSTALLER, signal=int(signal.SIGTERM),
                    cause="cancelled", unresolved=True,
                )
                with self.assertRaises(ProcessLookupError):
                    os.kill(upload_pid, 0)
            finally:
                if publisher.poll() is None:
                    publisher.kill()
        marker.unlink()
        if repeat_during_cleanup:
            self.assertTrue(repeated_signal.is_file(), "Second signal did not reach upload group cleanup")
            repeated_signal.unlink()
        self.assertEqual(set(fixture.root.iterdir()), original_paths)
        trace = fixture.trace.read_text(encoding="utf-8").splitlines()
        self.assertEqual([step for step in trace if step.startswith("upload:")], [f"upload:{INSTALLER}"])
        self.assertEqual((fixture.stored / INSTALLER).read_bytes(), INSTALLER_BYTES)
        self.assertFalse((fixture.stored / CHECKSUM).exists())

    def test_accepts_release_candidate_with_peeled_tag(self):
        fixture = self.fixture()
        result, trace = self.publish(fixture, "annotated-tag", version="v1.2.3-rc.1")
        self.assert_published(fixture, result, trace, [f"upload:{name}" for name in ASSET_NAMES])

    def test_refuses_other_events_and_identity(self):
        for override in (
            {"GITHUB_EVENT_NAME": "push"},
            {"GITHUB_EVENT_NAME": "pull_request"},
            {"GITHUB_REPOSITORY": "Fictional/Ponsonby"},
            {"GITHUB_REPOSITORY_ID": str(REPOSITORY_ID + 1)},
            {"GITHUB_REF": "refs/heads/other"},
            {"GITHUB_SHA": OTHER_SOURCE},
        ):
            with self.subTest(override=override):
                self.assert_refused(*self.publish(self.fixture(), **override))

    def test_refuses_unsuccessful_or_unrelated_parent(self):
        for completion in (
            {"event": "push"},
            {"status": "in_progress"},
            {"conclusion": "failure"},
            {"path": ".github/workflows/verify.yml"},
            {"head_repository": {"id": REPOSITORY_ID + 1}},
            {"display_title": "v1.2.3/suffix"},
        ):
            with self.subTest(completion=completion):
                self.assert_refused(*self.publish(self.fixture(), completion=completion))
        self.assert_refused(*self.publish(self.fixture(), action="requested"))

    def test_requires_an_exact_package_digest_embedded_in_installer(self):
        for image in (
            "",
            f"{PACKAGE}:v1.2.3",
            IMAGE.replace("ponsonby-server", "another-package"),
            f"{PACKAGE}@sha256:" + "7" * 64,
        ):
            with self.subTest(image=image):
                self.assert_refused(*self.publish(self.fixture(), IMAGE=image))

    def test_rejects_nonexecutable_installer_and_noncanonical_checksum(self):
        fixture = self.fixture()
        (fixture.stage / INSTALLER).chmod(0o600)
        self.assert_refused(*self.publish(fixture))
        for checksum in (ASSETS[CHECKSUM].rstrip(b"\n"), ASSETS[CHECKSUM].replace(b"  ", b" ")):
            with self.subTest(checksum=checksum):
                fixture = self.fixture()
                (fixture.stage / CHECKSUM).write_bytes(checksum)
                self.assert_refused(*self.publish(fixture))

    def test_refuses_ineligible_or_unverifiable_release(self):
        for scenario in (
            "draft-release", "unpublished-release", "wrong-release-tag", "invalid-release-id", "release-read-error"
        ):
            with self.subTest(scenario=scenario):
                self.assert_refused(*self.publish(self.fixture(), scenario), reached="github-release")

    def test_refuses_upstream_ref_and_registry_conflicts(self):
        for scenario, reached in (
            ("stale-main", "git-main"),
            ("wrong-tag", "git-tag"),
            ("registry-mismatch", "inspect-tag"),
            ("registry-error", "inspect-tag"),
        ):
            with self.subTest(scenario=scenario):
                self.assert_refused(*self.publish(self.fixture(), scenario), reached=reached)

    def test_reuses_verified_existing_pair_without_writes(self):
        fixture = self.fixture()
        for name, content in ASSETS.items():
            (fixture.stored / name).write_bytes(content)
        self.assert_published(fixture, *self.publish(fixture), [])

    def test_checks_any_existing_asset_for_conflicts_before_uploading_missing_asset(self):
        for name, content in ASSETS.items():
            with self.subTest(name=name):
                fixture = self.fixture()
                conflicting_bytes = bytes([content[0] ^ 1]) + content[1:]
                stored = fixture.stored / name
                stored.write_bytes(conflicting_bytes)
                self.assert_refused(*self.publish(fixture), reached=f"download:{name}")
                self.assertEqual([asset.name for asset in fixture.stored.iterdir()], [name])
                self.assertEqual(stored.read_bytes(), conflicting_bytes)

    def test_refuses_ambiguous_asset_names_and_ids(self):
        for name, content in ASSETS.items():
            with self.subTest(duplicate_name=name):
                fixture = self.fixture()
                (fixture.stored / name).write_bytes(content)
                self.assert_refused(*self.publish(fixture, "duplicate-asset"), reached="github-release")

        fixture = self.fixture()
        for name, content in ASSETS.items():
            (fixture.stored / name).write_bytes(content)
        self.assert_refused(*self.publish(fixture, "shared-asset-id"), reached="github-release")
        for name, content in ASSETS.items():
            self.assertEqual((fixture.stored / name).read_bytes(), content)

    def test_uses_checked_input_bytes_despite_change_during_preflight(self):
        fixture = self.fixture()
        result, trace = self.publish(fixture, "inputs-changed-during-preflight")
        self.assertIn("changed-local-inputs", trace)
        for name, content in ASSETS.items():
            self.assertNotEqual((fixture.stage / name).read_bytes(), content)
        if result.returncode == 0:
            self.assert_published(fixture, result, trace, [f"upload:{name}" for name in ASSET_NAMES])
            self.assertLess(trace.index("changed-local-inputs"), trace.index(f"upload:{INSTALLER}"))
        else:
            self.assert_refused(result, trace)
            self.assertEqual(list(fixture.stored.iterdir()), [])

    def test_lost_upload_response_stops_and_fresh_run_verifies_partial_progress(self):
        fixture = self.fixture()
        result, trace = self.publish(fixture, "lost-first-upload-response")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual([step for step in trace if step.startswith("upload:")], [f"upload:{INSTALLER}"])
        self.assertEqual((fixture.stored / INSTALLER).read_bytes(), INSTALLER_BYTES)
        self.assertFalse((fixture.stored / CHECKSUM).exists())

        recovered, retry_trace = self.publish(fixture)
        self.assert_published(fixture, recovered, retry_trace, [f"upload:{CHECKSUM}"])
        self.assertLess(retry_trace.index(f"download:{INSTALLER}"), retry_trace.index(f"upload:{CHECKSUM}"))

    def test_refuses_second_write_if_release_identity_changes(self):
        fixture = self.fixture()
        result, trace = self.publish(fixture, "release-replaced-after-first")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual([step for step in trace if step.startswith("upload:")], [f"upload:{INSTALLER}"])
        self.assertFalse((fixture.stored / CHECKSUM).exists())

    def test_refuses_success_when_delivery_readback_or_final_pins_disagree(self):
        for scenario, operation in (
            ("download-mismatch", f"download:{CHECKSUM}"),
            ("release-replaced-after-delivery", "github-release"),
            ("tag-moved-after-delivery", "git-tag"),
            ("registry-moved-after-delivery", "inspect-tag"),
        ):
            with self.subTest(scenario=scenario):
                fixture = self.fixture()
                result, trace = self.publish(fixture, scenario)
                self.assertNotEqual(result.returncode, 0)
                uploads = [step for step in trace if step.startswith("upload:")]
                self.assertEqual(uploads, [f"upload:{name}" for name in ASSET_NAMES])
                self.assertIn(operation, trace[trace.index(f"upload:{CHECKSUM}") + 1:])


if __name__ == "__main__":
    unittest.main()
