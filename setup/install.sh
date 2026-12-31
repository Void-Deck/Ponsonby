#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Keep the entry point last so a partial download cannot start setup.

fail() {
    printf 'Ponsonby: %s\n' "$1" >&2
    exit 1
}

download_setup() {
    python3 -I -B - "$@" <<'PY'
import hashlib
import io
import json
from pathlib import Path
import re
import resource
import stat
import subprocess
import sys
import zipfile
import zlib


def stop(message):
    sys.exit("Ponsonby: " + message)


def download(url, filename, limit):
    destination = directory / filename
    destination.unlink(missing_ok=True)
    result = subprocess.run([
        "curl", "-q", "--fail", "--silent", "--location",
        "--proto", "=https", "--proto-redir", "=https",
        "--connect-timeout", "15", "--max-time", "180",
        "--max-filesize", str(limit), "--output", str(destination), url,
    ], stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if result.returncode:
        stop(f"Could not download {filename} (curl {result.returncode}). "
             "Check the download service or use the manual download guide.")
    if not 0 < destination.stat().st_size <= limit:
        stop(f"Unexpected size for {filename}. Setup did not start.")
    return destination.read_bytes()


def check_download(name, size, digest, limit):
    if type(size) is not int or not 0 < size <= limit:
        stop(f"Invalid download size for {name}.")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        stop(f"Missing or invalid download digest for {name}.")


def verified_download(url, name, size, digest):
    content = download(url, name, size)
    if len(content) != size or "sha256:" + hashlib.sha256(content).hexdigest() != digest:
        stop(f"{name} does not match GitHub's record. Setup did not start.")
    return content


def release_files():
    selector = "tags/" + requested if requested else "latest"
    release = json.loads(download(f"{api}/releases/{selector}", "release.json", 1024 * 1024))
    tag = release["tag_name"]
    if (not stable.fullmatch(tag) or (requested and requested != tag)
            or release["draft"] is not False or release["prerelease"] is not False):
        stop("GitHub did not return the requested stable release.")
    print(f"Checking Ponsonby {tag} for Linux AMD64…", file=sys.stderr)

    def asset(name, limit):
        matches = [item for item in release["assets"] if item["name"] == name]
        if len(matches) != 1 or matches[0]["state"] != "uploaded":
            stop(f"Expected one published {name}. Check that both release files are ready.")
        item = matches[0]
        check_download(name, item["size"], item["digest"], limit)
        return item

    sums = asset("SHA256SUMS", 1024)
    installer = asset("ponsonby-setup", installer_limit)
    base = f"https://github.com/{repository}/releases/download/{tag}/"
    checksums = verified_download(base + "SHA256SUMS", "SHA256SUMS", sums["size"], sums["digest"])
    binary = verified_download(base + "ponsonby-setup", "ponsonby-setup", installer["size"],
                               installer["digest"])
    return checksums, binary


def action_records(endpoint, field, page_size=None):
    response = json.loads(download(f"{api}/actions/{endpoint}", "actions.json", 1024 * 1024))
    records = response[field]
    count = response["total_count"]
    if type(count) is not int or count < 0 or not isinstance(records, list):
        stop("Invalid GitHub Actions listing.")
    if len(records) != (min(count, page_size) if page_size else count):
        stop("Incomplete GitHub Actions listing. Check the publication run.")
    return records


def positive_number(value):
    if type(value) is not int or value <= 0:
        stop("Invalid GitHub Actions identifier.")
    return value


def development_run():
    runs = action_records("workflows/publish-image.yml/runs?branch=main&event=workflow_run"
                          "&status=success&per_page=10", "workflow_runs", 10)
    numbers = {positive_number(run["run_number"]) for run in runs}
    if len(numbers) != len(runs):
        stop("Ambiguous publication order. Check the GitHub Actions runs.")
    for run in sorted(runs, key=lambda record: record["run_number"], reverse=True):
        run_id = positive_number(run["id"])
        attempt = positive_number(run["run_attempt"])
        trusted_source = (positive_number(run["repository"]["id"]) == repository_id
                          and positive_number(run["head_repository"]["id"]) == repository_id
                          and run["head_branch"] == "main" and re.fullmatch("[0-9a-f]{40}", run["head_sha"]))
        publisher = (positive_number(run["workflow_id"]) == 464723409
                     and run["path"] == ".github/workflows/publish-image.yml"
                     and run["event"] == "workflow_run")
        succeeded = run["status"] == "completed" and run["conclusion"] == "success"
        if not (trusted_source and publisher and succeeded):
            stop("Could not verify the main publication run on GitHub.")

        # The same workflow also publishes stable releases, which have no development ZIP.
        jobs = action_records(f"runs/{run_id}/attempts/{attempt}/jobs", "jobs")
        outcomes = {}
        for job in jobs:
            same_attempt = (positive_number(job["run_id"]) == run_id
                            and positive_number(job["run_attempt"]) == attempt)
            same_source = job["head_sha"] == run["head_sha"] and job["head_branch"] == "main"
            if not same_attempt or not same_source or job["status"] != "completed" or job["name"] in outcomes:
                stop("Could not verify the installer job for this build.")
            outcomes[job["name"]] = job["conclusion"]
        development = outcomes.get("Package the development installer")
        versioned = outcomes.get("Publish the versioned installer")
        if development == "success" and versioned in (None, "skipped"):
            return run
        if development != "skipped" or versioned != "success":
            stop("Could not identify a completed installer job. Check the publication run.")
    stop("No development installer found in the last ten successful publications.")


def development_archive(run):
    run_id, attempt, source = run["id"], run["run_attempt"], run["head_sha"]
    suite = positive_number(run["check_suite_id"])
    records = action_records(f"runs/{run_id}/artifacts", "artifacts")
    name = f"ponsonby-setup-linux-amd64-{source}-{attempt}"
    matches = [item for item in records if item["name"] == name]
    if len(matches) != 1 or matches[0]["expired"] is not False:
        stop("The development installer is missing, expired or ambiguous. Check the publication run.")
    artifact = matches[0]
    owner = artifact["workflow_run"]
    same_repository = (positive_number(owner["repository_id"]) == repository_id
                       and positive_number(owner["head_repository_id"]) == repository_id)
    same_source = owner["head_branch"] == "main" and owner["head_sha"] == source
    if positive_number(owner["id"]) != run_id or not same_repository or not same_source:
        stop("The development installer belongs to a different build.")
    artifact_id = positive_number(artifact["id"])
    check_download("installer.zip", artifact["size_in_bytes"], artifact["digest"], installer_limit + 1024 * 1024)
    print(f"Checking development build {source} (run {run_id}, attempt {attempt}) via nightly.link…",
          file=sys.stderr)
    # GitHub authenticates the bytes. The public download relay supplies no trusted metadata.
    url = f"https://nightly.link/{repository}/suites/{suite}/artifacts/{artifact_id}"
    # Older curl versions only enforce --max-filesize when the server supplies a length.
    # Limit this download process and its children, leaving the wizard unaffected.
    soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    limit = max(artifact["size_in_bytes"], installer_limit)
    if soft == resource.RLIM_INFINITY or soft > limit:
        resource.setrlimit(resource.RLIMIT_FSIZE, (limit, hard))
    return verified_download(url, "installer.zip", artifact["size_in_bytes"], artifact["digest"])


def development_files():
    archive = development_archive(development_run())
    with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
        limits = {"SHA256SUMS": 1024, "ponsonby-setup": installer_limit}
        entries = bundle.infolist()
        if sorted(item.orig_filename for item in entries) != sorted(limits):
            stop("Expected only the installer and its checksum in the development download.")
        for item in entries:
            regular = stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG)
            supported = item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
            if not regular or not supported or not 0 < item.file_size <= limits[item.filename]:
                stop("Invalid file in the development download.")
        return bundle.read("SHA256SUMS"), bundle.read("ponsonby-setup")


if sys.version_info < (3, 11):
    stop("Install Python 3.11 or newer as python3.")
directory = Path(sys.argv[1])
requested, expected, channel = sys.argv[2:]
repository = "Void-Deck/Ponsonby"
repository_id = 1507871327
api = f"https://api.github.com/repos/{repository}"
installer_limit = 64 * 1024 * 1024
stable = re.compile(r"v(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}")
if requested and not stable.fullmatch(requested):
    stop("Choose a stable release tag such as v0.3.1.")
if expected and not re.fullmatch(r"[0-9a-f]{64}", expected):
    stop("Use the 64 lowercase hexadecimal digits of the installer SHA-256.")

try:
    checksums, binary = development_files() if channel == "development" else release_files()
    digest = hashlib.sha256(binary).hexdigest()
    if checksums != f"{digest}  ponsonby-setup\n".encode() or (expected and expected != digest):
        stop("Installer checksum mismatch. Setup did not start.")
    if channel == "development":
        (directory / "ponsonby-setup").write_bytes(binary)
        print(f"Verified installer SHA-256 {digest}", file=sys.stderr)
    (directory / "ponsonby-setup").chmod(0o700)
except (KeyError, TypeError, ValueError, RuntimeError, zipfile.BadZipFile, zlib.error, EOFError):
    stop("Invalid GitHub metadata or installer archive. Check the selected build.")
except OSError:
    stop("Could not prepare the installer. Check curl, free space and temporary file access.")
PY
}

upgrade_over_ssh() {
    [ -t 0 ] && [ -t 1 ] && [ -t 2 ] ||
        fail 'Use a private terminal for an SSH upgrade.'
    command -v python3 >/dev/null || fail 'Install Python 3.9 or newer as python3 for the SSH launcher.'
    python3 -I -B - "$@" 3<&0 <<'PY'
import hashlib
import os
import re
import secrets
import shlex
import stat
import subprocess
import sys
import tempfile


def stop(message):
    sys.exit("Ponsonby: " + message)


def run_ssh(host, mode, script, arguments, stdin):
    command = shlex.join(["sh", "-c", script, "sh", *arguments])
    try:
        status = subprocess.run([
            "ssh", mode, "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes",
            "--", host, command,
        ], stdin=stdin).returncode
    except OSError:
        stop("Could not start OpenSSH. Install ssh and check your PATH.")
    if status:
        sys.exit(status if status > 0 else 128 - status)


if sys.version_info < (3, 9):
    stop("Install Python 3.9 or newer as python3 for the SSH launcher.")

arguments = sys.argv[1:]
usage = "Use --ssh HOST --installer FILE --sha256 HASH -- upgrade --directory /ABSOLUTE/PATH [--plain]."
if len(arguments) not in (9, 10):
    stop(usage)
host, installer_option, filename, checksum_option, expected, separator, *upgrade = arguments
if (installer_option != "--installer" or checksum_option != "--sha256" or separator != "--"
        or upgrade[:2] != ["upgrade", "--directory"] or not upgrade[2].startswith("/")
        or upgrade[3:] not in ([], ["--plain"])):
    stop(usage)

name = r"[A-Za-z0-9_][A-Za-z0-9_.-]*"
if not re.fullmatch(rf"(?:{name}@)?{name}", host):
    stop("Use a simple SSH alias or user@host.")
if not re.fullmatch(r"[0-9a-f]{64}", expected):
    stop("Use the 64 lowercase hexadecimal digits of the installer SHA-256.")
if re.search(r"[\x00-\x1f\x7f-\x9f]", filename + upgrade[2]):
    stop("Remove control characters from the installer and installation paths.")

stage_name = ".ponsonby-ssh." + secrets.token_hex(16)
remote_paths = r'''
case "$HOME" in
    /*) ;;
    *) printf '%s\n' 'Ponsonby: The SSH account needs an absolute home directory.' >&2
       exit 1 ;;
esac
cd -P "$HOME" || exit
stage=$1
installer=$stage/ponsonby-setup
shift
'''
remote_cleanup = r'''
trap 'if [ ! -L "$stage" ]; then rm -f -- "$installer"; rmdir -- "$stage"; fi' 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
'''
receive = remote_paths + r'''
umask 077
mkdir -- "$stage" || exit
''' + remote_cleanup + r'''
cat >"$installer" || exit
trap - 0
'''
launch = remote_paths + remote_cleanup + r'''
[ -t 0 ] && [ -t 1 ] && [ -t 2 ] || {
    printf '%s\n' 'Ponsonby: The remote upgrade needs an SSH terminal.' >&2
    exit 1
}
python3 -I -B - "$stage" "$@" 3<&0 <<'REMOTE_PYTHON'
import hashlib
import os
import stat
import sys


def stop(message):
    sys.exit("Ponsonby: " + message)


stage, expected, *arguments = sys.argv[1:]
try:
    directory = os.open(stage, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    details = os.fstat(directory)
    if details.st_uid != os.geteuid() or stat.S_IMODE(details.st_mode) != 0o700:
        stop("The remote staging directory must be private and owned by the SSH account.")
    descriptor = os.open("ponsonby-setup", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(descriptor, "rb") as installer:
        details = os.fstat(descriptor)
        if (not stat.S_ISREG(details.st_mode) or details.st_uid != os.geteuid()
                or details.st_nlink != 1 or details.st_mode & 0o022):
            stop("The remote installer must be a regular file owned by the SSH account.")
        remaining = details.st_size
        if not 0 < remaining <= 64 * 1024 * 1024:
            stop("The remote installer must be nonempty and no larger than 64 MiB.")
        digest = hashlib.sha256()
        while remaining:
            chunk = installer.read(min(1024 * 1024, remaining))
            if not chunk:
                stop("The received installer ended early. Upgrade did not start.")
            digest.update(chunk)
            remaining -= len(chunk)
        if installer.read(1) or digest.hexdigest() != expected:
            stop("The received installer SHA-256 does not match. Upgrade did not start.")
        os.fchmod(descriptor, 0o700)
        executable = "./ponsonby-setup"
        if os.execve in os.supports_fd:
            # On Linux, execute the checked open file even if its path changes.
            os.set_inheritable(descriptor, True)
            executable = descriptor
        else:
            os.fchdir(directory)
        os.close(directory)
        os.dup2(3, 0)
        os.close(3)
        os.execve(executable, ["./ponsonby-setup", *arguments], os.environ)
except OSError:
    stop("Could not verify or start the remote installer. Check the SSH account and its staging directory.")
REMOTE_PYTHON
'''

try:
    # Keep the bytes checked locally stable until OpenSSH has consumed them.
    with tempfile.TemporaryFile() as snapshot:
        if not stat.S_ISREG(os.lstat(filename).st_mode):
            stop("Choose a regular installer file.")
        descriptor = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as installer:
            info = os.fstat(installer.fileno())
            if not stat.S_ISREG(info.st_mode):
                stop("Choose a regular installer file.")
            limit = 64 * 1024 * 1024
            if not 0 < info.st_size <= limit:
                stop("Use a nonempty installer no larger than 64 MiB.")
            remaining = limit
            digest = hashlib.sha256()
            while chunk := installer.read(min(1024 * 1024, remaining + 1)):
                remaining -= len(chunk)
                if remaining < 0:
                    stop("Use a nonempty installer no larger than 64 MiB.")
                digest.update(chunk)
                snapshot.write(chunk)
            if remaining == limit:
                stop("Use a nonempty installer no larger than 64 MiB.")
        if digest.hexdigest() != expected:
            stop("Local installer SHA-256 does not match. Upgrade did not start.")
        snapshot.seek(0)
        # The upload may complete even if its SSH acknowledgement never arrives.
        print(f"Ponsonby: Temporary installer on the SSH host: $HOME/{stage_name}/ponsonby-setup",
              file=sys.stderr, flush=True)
        run_ssh(host, "-T", receive, [stage_name], snapshot)
except OSError:
    stop("Could not read a regular installer or prepare its private copy. Check the file and temporary space.")

run_ssh(host, "-t", launch, [stage_name, expected, *upgrade], 3)
PY
}

launch_setup() {
    set -eu
    if [ "${1-}" = --ssh ]; then
        shift
        upgrade_over_ssh "$@"
        return
    fi
    channel=stable release='' checksum=''
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --release)
                [ "$channel" = stable ] && [ -z "$release" ] || fail 'Choose only one release or --development.'
                release=${2:?Supply a release tag}
                shift 2 ;;
            --development)
                [ "$channel" = stable ] && [ -z "$release" ] || fail 'Choose only one release or --development.'
                channel=development
                shift ;;
            --sha256)
                [ -z "$checksum" ] || fail 'Supply only one installer SHA-256.'
                checksum=${2:?Supply an installer SHA-256}
                shift 2 ;;
            --) shift; break ;;
            *) fail 'Use [--development | --release vX.Y.Z] [--sha256 HASH] [-- INSTALLER_ARGUMENTS].' ;;
        esac
    done

    [ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ] ||
        fail 'Run this installer on a Linux AMD64 host.'
    for tool in python3 curl mktemp rm rmdir; do
        command -v "$tool" >/dev/null || fail "Install $tool before starting setup."
    done

    # Only the wizard reads the SSH terminal, even if the script arrived by pipe.
    guided=yes
    if [ "$#" -gt 0 ]; then
        case "$1" in
            --plain|manage) ;;
            upgrade)
                case "${2-}" in
                    plan|apply|verify-backup) guided=no ;;
                esac ;;
            *) guided=no ;;
        esac
    fi
    if [ "$guided" = yes ]; then
        [ -t 1 ] && [ -t 2 ] && (test -t 0 </dev/tty) 2>/dev/null ||
            fail 'Use a private SSH terminal for guided setup, or pass -- inspect.'
    fi

    umask 077
    directory=$(mktemp -d "${TMPDIR:-/tmp}/ponsonby.XXXXXXXX") ||
        fail 'Could not create a private download folder. Check TMPDIR.'
    trap 'rm -f -- "$directory/release.json" "$directory/actions.json" "$directory/installer.zip" "$directory/SHA256SUMS" "$directory/ponsonby-setup" && rmdir -- "$directory"' EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    download_setup "$directory" "$release" "$checksum" "$channel"
    if [ "$guided" = yes ]; then
        "$directory/ponsonby-setup" "$@" </dev/tty
    else
        "$directory/ponsonby-setup" "$@" </dev/null
    fi
}

{ launch_setup "$@"; }
