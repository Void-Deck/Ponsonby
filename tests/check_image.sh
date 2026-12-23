#!/usr/bin/env bash
set -euo pipefail

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

[[ $# == 2 ]] || fail 'Usage: bash tests/check_image.sh IMAGE_ID FULL_GIT_SHA'
image_id=$1
git_sha=$2
[[ $image_id =~ ^sha256:[0-9a-f]{64}$ ]] || fail 'Expected a full immutable Docker image ID.'
[[ $git_sha =~ ^[0-9a-f]{40}$ ]] || fail 'Expected a full lowercase Git SHA.'

timeout --kill-after=2s 10s docker image inspect "$image_id" |
    jq -e --arg image_id "$image_id" --arg git_sha "$git_sha" '
        length == 1 and (.[0] |
            .Id == $image_id and .Os == "linux" and .Architecture == "amd64"
            and .Config.User == "62070:62070"
            and (.Config.Volumes | length) == 0
            and .Config.Labels["org.opencontainers.image.source"] == "https://github.com/Void-Deck/Ponsonby"
            and .Config.Labels["org.opencontainers.image.revision"] == $git_sha
            and .Config.Labels["org.opencontainers.image.licenses"] == "AGPL-3.0-only"
            and .Config.Entrypoint == ["/opt/ponsonby/ponsonby-stage"]
            and .Config.Cmd == [
                "serve-installed", "/var/lib/ponsonby", "/etc/ssl/certs/ca-certificates.crt",
                "/run/ponsonby-ingress/mcp.sock", "/run/ponsonby-sign-in/oauth.sock", "/run/ponsonby-mail-link"
            ])
    ' >/dev/null || fail 'Installed image metadata does not match the contract.'

scratch=$(mktemp -d "${TMPDIR:-/tmp}/ponsonby-image.XXXXXXXX")
container_prefix=${scratch##*/}
cleanup() {
    timeout --kill-after=2s 5s docker rm --force --volumes \
        "$container_prefix-files" "$container_prefix-default" "$container_prefix-proxy" >/dev/null 2>&1 || :
    rm -rf -- "$scratch"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

run_container() {
    timeout --kill-after=2s 25s docker run --rm --pull=never --platform=linux/amd64 \
        --network=none --read-only --security-opt=no-new-privileges --cap-drop=ALL "$@"
}

# Expand the file paths in the container shell.
# shellcheck disable=SC2016
run_container --name "$container_prefix-files" --entrypoint /bin/sh "$image_id" -eu -c '
    for binary in ponsonby-stage socket-proxy probe-http; do
        file=/opt/ponsonby/$binary
        test -f "$file" && test -x "$file" || exit 1
    done
    for file in /etc/ssl/certs/ca-certificates.crt /usr/share/licenses/ponsonby/LICENSE /usr/share/licenses/ponsonby/MIT.txt; do
        test -f "$file" && test -s "$file" && test -r "$file" || exit 1
    done
' || fail 'Installed runtime files are missing or inaccessible.'

startup_status=0
run_container --name "$container_prefix-default" "$image_id" || startup_status=$?
[[ $startup_status == 1 ]] || fail "Unenrolled startup must exit 1, got $startup_status."

# The fresh network namespace gives this proxy exclusive use of the listener.
# Expand the socket path and child PID in the container shell.
# shellcheck disable=SC2016
run_container --name "$container_prefix-proxy" --user 62074:62071 --entrypoint /bin/sh "$image_id" -eu -c '
    socket=/run/ponsonby-ingress/mcp.sock
    test ! -e "$socket" && test ! -L "$socket" || exit 1
    /opt/ponsonby/socket-proxy "$socket" >&2 &
    proxy_pid=$!
    # 1F90 is TCP port 8080 and 0A is the LISTEN state.
    for attempt in 1 2 3 4 5 6 7 8 9 10; do
        kill -0 "$proxy_pid"
        if grep -Eq "^[[:space:]]*[0-9]+:[[:space:]]+00000000:1F90[[:space:]]+00000000:0000[[:space:]]+0A[[:space:]]" /proc/net/tcp; then
            kill -TERM "$proxy_pid"
            wait "$proxy_pid"
            printf "%s\n" ponsonby-socket-proxy-listened-and-stopped
            exit 0
        fi
        sleep 1
    done
    printf "%s\n" "Timed out waiting for the socket proxy listener." >&2
    exit 1
' >"$scratch/proxy.stdout" || fail 'Socket proxy smoke command failed.'

# Compare exact bytes so early stream closure cannot stand in for success.
printf '%s\n' ponsonby-socket-proxy-listened-and-stopped |
    cmp -s - "$scratch/proxy.stdout" || fail 'Missing or invalid socket proxy smoke receipt.'
