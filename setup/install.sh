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

launch_setup() {
    set -eu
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
