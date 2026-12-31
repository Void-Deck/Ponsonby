#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only

set -euo pipefail
export LC_ALL=C

if [[ $# != 2 || ! $1 =~ ^sha256:[0-9a-f]{64}$ || ! $2 =~ ^sha256:[0-9a-f]{64}$ ]]; then
    printf 'Usage: bash tests/compare_runtimes.sh BOOKWORM_IMAGE_ID TRIXIE_IMAGE_ID\n' >&2
    exit 2
fi

fail() {
    printf '%s\n' "$1" >&2
    exit 1
}

command -v docker >/dev/null || fail 'Docker is required'
command -v timeout >/dev/null || fail 'GNU timeout is required'

# The empty client configuration prevents proxy environment injection.
docker_config=$(mktemp -d)
trap 'rmdir "$docker_config"' EXIT

run_runtime() {
    local image_id=$1 codename=$2 version=$3

    timeout --kill-after=5s 30s docker --config "$docker_config" run \
        --pull=never --platform=linux/amd64 --rm --interactive --network=none \
        --read-only --cap-drop=ALL --security-opt=no-new-privileges --no-healthcheck \
        --log-driver=none --env LC_ALL=C --entrypoint /usr/bin/timeout "$image_id" \
        --foreground --signal=KILL 20s /bin/sh -s -- "$codename" "$version" 2>/dev/null <<'CONTAINER'
set -eu

codename=$1
version=$2

fail() {
    printf '%s: %s\n' "$codename" "$1"
    exit 1
}

for utility in sh awk cat chmod chown cp cut env find grep gzip head id install \
    ln ls mkdir mv rm sed sha256sum sleep stat tar test touch tr wc; do
    command -v "$utility" >/dev/null || fail "missing lifecycle command $utility"
done

. /etc/os-release
[ "${ID:-}" = debian ] &&
    [ "${VERSION_ID:-}" = "$version" ] &&
    [ "${VERSION_CODENAME:-}" = "$codename" ] ||
    fail "expected Debian $version $codename"
[ "$(dpkg --print-architecture)" = amd64 ] || fail 'expected AMD64'
[ "$(id -u)" = 62070 ] && [ "$(id -g)" = 62070 ] || fail 'expected default UID and GID 62070'
printf 'runtime %s debian %s linux/amd64 62070:62070\n' "$codename" "$version"

for binary in ponsonby-stage socket-proxy probe-http; do
    binary_path=/opt/ponsonby/$binary
    [ -f "$binary_path" ] && [ -x "$binary_path" ] || fail "$binary is not executable"

    linkage=$(ldd "$binary_path" 2>/dev/null) || fail "ldd failed for $binary"
    case "$linkage" in
        *'not found'*) fail "unresolved native linkage for $binary" ;;
    esac
    libraries=$(printf '%s\n' "$linkage" | awk '
        $1 != "" {
            name = $1
            sub(/^.*\//, "", name)
            if (name !~ /^[A-Za-z0-9_.+-]+$/) exit 1
            printf "%s%s", separator, name
            separator = " "
        }
    ') || fail "unexpected ldd output for $binary"
    [ -n "$libraries" ] || fail "no native library names for $binary"

    digest=$(sha256sum "$binary_path") || fail "could not hash $binary"
    printf 'binary %s %s\n' "$binary" "${digest%% *}"
    printf 'libraries %s %s\n' "$binary" "$libraries"
done

ca_bundle=/etc/ssl/certs/ca-certificates.crt
[ -f "$ca_bundle" ] && [ -r "$ca_bundle" ] && [ -s "$ca_bundle" ] &&
    [ "$(stat -c %a "$ca_bundle")" = 444 ] ||
    fail 'expected a readable nonempty CA bundle with mode 0444'
digest=$(sha256sum "$ca_bundle") || fail 'could not hash the CA bundle'
printf 'ca-certificates %s\n' "${digest%% *}"

package_status=$(dpkg-query -W -f='${Status}\t${Package}\t${Version}\n') ||
    fail 'could not query installed packages'
packages=$(printf '%s\n' "$package_status" | awk -F '\t' '
    $1 ~ / ok installed$/ { print $2 "\t" $3 }
') || fail 'could not select installed packages'
[ -n "$packages" ] || fail 'installed package inventory is empty'
packages=$(printf '%s\n' "$packages" | sort) || fail 'could not sort installed packages'
package_count=$(printf '%s\n' "$packages" | awk 'END { print NR }')
digest=$(printf '%s\n' "$packages" | sha256sum) || fail 'could not hash installed packages'
printf 'packages %s %s\n' "$package_count" "${digest%% *}"
CONTAINER
}

inspect_runtime() {
    local image_id=$1 codename=$2 version=$3 metadata report
    metadata=$(timeout --kill-after=5s 15s docker --config "$docker_config" image inspect \
        --format '{{.Id}} {{.Os}}/{{.Architecture}} {{if .Config.Volumes}}volumes{{else}}none{{end}}' \
        "$image_id" 2>/dev/null) || fail "$codename image must be loaded locally"
    [[ $metadata == "$image_id linux/amd64 none" ]] ||
        fail "$codename image must be Linux AMD64 and declare no volumes"

    if ! report=$(run_runtime "$image_id" "$codename" "$version"); then
        if [[ -n $report ]]; then
            printf '%s\n' "$report" >&2
        fi
        fail "$codename runtime inspection failed"
    fi
    printf '%s\n' "$report"
}

bookworm=$(inspect_runtime "$1" bookworm 12)
trixie=$(inspect_runtime "$2" trixie 13)
printf '%s\n%s\n' "$bookworm" "$trixie"

binary_hashes() {
    awk '
        $1 == "binary" { print $2, $3; count++ }
        END { if (count != 3) exit 1 }
    '
}

bookworm_binaries=$(binary_hashes <<<"$bookworm") || fail 'incomplete Bookworm binary report'
trixie_binaries=$(binary_hashes <<<"$trixie") || fail 'incomplete Trixie binary report'
[[ $bookworm_binaries == "$trixie_binaries" ]] || fail 'runtime binary SHA256 hashes differ'
bookworm_ca=$(awk '$1 == "ca-certificates" { print $2 }' <<<"$bookworm")
trixie_ca=$(awk '$1 == "ca-certificates" { print $2 }' <<<"$trixie")
[[ -n $bookworm_ca && $bookworm_ca == "$trixie_ca" ]] || fail 'runtime CA bundle SHA256 hashes differ'
printf 'Runtime binary and CA bundle SHA256 hashes match\n'
