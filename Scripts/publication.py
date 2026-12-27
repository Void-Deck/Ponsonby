# SPDX-License-Identifier: AGPL-3.0-only
"""Validate the upstream workflow and live source refs for Ponsonby publishers."""

import json
import os
from pathlib import Path
import re
import subprocess


REPOSITORY = "Void-Deck/Ponsonby"
PACKAGE = "ghcr.io/void-deck/ponsonby-server"
VERSION = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[0-9]+)?")


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def upstream_refs(*names):
    result = subprocess.run(
        ["git", "ls-remote", f"https://github.com/{REPOSITORY}.git", *names],
        capture_output=True, timeout=30, check=True,
    )
    refs = {}
    for row in result.stdout.decode("ascii").splitlines():
        sha, name = row.split("\t")
        require(name in names and name not in refs, "Unexpected upstream refs.")
        refs[name] = sha
    return refs


def publication_tag(source, *, release_only=False):
    require(os.environ["GITHUB_REPOSITORY"] == REPOSITORY
            and os.environ["GITHUB_REPOSITORY_ID"] == "1507871327"
            and os.environ["GITHUB_EVENT_NAME"] == "workflow_run"
            and os.environ["GITHUB_REF"] == "refs/heads/main"
            and re.fullmatch("[0-9a-f]{40}", source), "Invalid publisher identity.")
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
    run = event["workflow_run"]
    require(event["action"] == "completed" and run["conclusion"] == "success"
            and run["head_repository"]["id"] == 1507871327 and run["head_sha"] == source,
            "Invalid upstream run.")
    if release_only:
        require(run["event"] == "release" and run["status"] == "completed",
                "Expected a completed versioned release.")
    if run["event"] == "push":
        require(run["path"] == ".github/workflows/verify.yml" and run["status"] == "completed"
                and run["head_branch"] == "main", "Invalid development run.")
        return f"dev-{source}"
    version = run["display_title"]
    require(run["event"] == "release" and run["path"] == ".github/workflows/image.yml"
            and len(version) <= 128 and VERSION.fullmatch(version), "Invalid release run.")
    return version


def check_publication(source, tag_name, token):
    main = "refs/heads/main"
    if tag_name == f"dev-{source}":
        require(upstream_refs(main).get(main) == source, "Development commit is no longer current main.")
        return
    ref = f"refs/tags/{tag_name}"
    peeled = ref + "^{}"
    refs = upstream_refs(main, ref, peeled)
    require(ref in refs and refs.get(peeled, refs[ref]) == source and refs.get(main) == source,
            "The release tag and current main must both match the tested commit.")
    result = subprocess.run(
        ["gh", "api", f"repos/{REPOSITORY}/releases/tags/{tag_name}"],
        env={**os.environ, "GH_TOKEN": token},
        capture_output=True, timeout=30, check=True,
    )
    release = json.loads(result.stdout)
    require(release["tag_name"] == tag_name and release["draft"] is False
            and release["published_at"], "The GitHub release is no longer published.")
    return release
