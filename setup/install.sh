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
import json
from pathlib import Path
import re
import subprocess
import sys


def stop(message):
    sys.exit("Ponsonby: " + message)


def download(url, filename, limit):
    destination = directory / filename
    result = subprocess.run([
        "curl", "-q", "--fail", "--silent", "--location",
        "--proto", "=https", "--proto-redir", "=https",
        "--connect-timeout", "15", "--max-time", "180",
        "--max-filesize", str(limit), "--output", str(destination), url,
    ], stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if result.returncode:
        stop(f"Could not download {filename} (curl {result.returncode}). "
             "Check GitHub Releases or use the manual download guide.")
    if not 0 < destination.stat().st_size <= limit:
        stop(f"Unexpected size for {filename}. Check the release files.")
    return destination.read_bytes()


def required_asset(name, limit):
    matches = [item for item in release["assets"] if item["name"] == name]
    if len(matches) != 1 or matches[0]["state"] != "uploaded":
        stop(f"Expected one published {name}. Check that both release files are ready.")
    asset = matches[0]
    size = asset["size"]
    if type(size) is not int or not 0 < size <= limit:
        stop(f"Invalid release size for {name}.")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", asset["digest"]):
        stop(f"Missing or invalid release digest for {name}.")
    return asset


def verified_asset(asset):
    name = asset["name"]
    content = download(f"https://github.com/{repository}/releases/download/{tag}/{name}",
                       name, asset["size"])
    digest = hashlib.sha256(content).hexdigest()
    if asset["size"] != len(content) or asset["digest"] != "sha256:" + digest:
        stop(f"{name} does not match the release. Setup did not start.")
    return content


if sys.version_info < (3, 11):
    stop("Install Python 3.11 or newer as python3.")
directory = Path(sys.argv[1])
requested, expected = sys.argv[2:]
repository = "Void-Deck/Ponsonby"
stable = re.compile(r"v(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}")
if requested and not stable.fullmatch(requested):
    stop("Choose a stable release tag such as v0.3.0.")
if expected and not re.fullmatch(r"[0-9a-f]{64}", expected):
    stop("Use the 64 lowercase hexadecimal digits of the installer SHA-256.")

try:
    selector = "tags/" + requested if requested else "latest"
    metadata = download(f"https://api.github.com/repos/{repository}/releases/{selector}",
                        "release.json", 1024 * 1024)
    release = json.loads(metadata)
    tag = release["tag_name"]
    if (not stable.fullmatch(tag) or (requested and requested != tag)
            or release["draft"] is not False or release["prerelease"] is not False):
        stop("GitHub did not return the requested stable release.")
    print(f"Checking Ponsonby {tag} for Linux AMD64…", file=sys.stderr)
    sums = required_asset("SHA256SUMS", 1024)
    installer = required_asset("ponsonby-setup", 64 * 1024 * 1024)
    checksums = verified_asset(sums)
    verified_asset(installer)
    digest = installer["digest"].removeprefix("sha256:")
    if checksums != f"{digest}  ponsonby-setup\n".encode() or (expected and expected != digest):
        stop("Installer checksum mismatch. Setup did not start.")
    (directory / "ponsonby-setup").chmod(0o700)
except (KeyError, TypeError, ValueError, RecursionError):
    stop("Incomplete GitHub release details. Check both files on GitHub Releases.")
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
    release='' checksum=''
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --release)
                [ -z "$release" ] || fail 'Choose only one release.'
                release=${2:?Supply a release tag}
                shift 2 ;;
            --sha256)
                [ -z "$checksum" ] || fail 'Supply only one installer SHA-256.'
                checksum=${2:?Supply an installer SHA-256}
                shift 2 ;;
            --) shift; break ;;
            *) fail 'Use [--release vX.Y.Z] [--sha256 HASH] [-- INSTALLER_ARGUMENTS].' ;;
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
            --plain) ;;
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
    trap 'rm -f -- "$directory/release.json" "$directory/SHA256SUMS" "$directory/ponsonby-setup" && rmdir -- "$directory"' EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    download_setup "$directory" "$release" "$checksum"
    if [ "$guided" = yes ]; then
        "$directory/ponsonby-setup" "$@" </dev/tty
    else
        "$directory/ponsonby-setup" "$@" </dev/null
    fi
}

{ launch_setup "$@"; }
