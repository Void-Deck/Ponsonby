"""Disposable networks and TLS peers for the real SSH installation rehearsal."""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from pathlib import Path
import json
import os
import platform
import re
import select
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid

from gateway_forwarder import PRIVATE_RANGES, READY
from mail_peer import PEER_COUNTS, PEER_EVENTS


EDGE_IP = "192.0.0.10"
DIRECT_MCP_ADDRESS = "10.87.67.3"
DOCKER = ("docker", "--host", "unix:///var/run/docker.sock")
TRUST_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
TRUST_BUNDLE_LIMIT = 1024 * 1024
STAGE_BINARY = "/opt/ponsonby/ponsonby-stage"
TRUST_PROBE = rf"""
[ "$(id -u)" = 62070 ] && [ "$(id -g)" = 62070 ] || exit 10
[ "$(readlink -f -- "$1")" = "$1" ] && [ -f "$1" ] || exit 11
[ -r "$1" ] || exit 12
size=$(stat -c %s -- "$1")
[ "$size" -gt 0 ] && [ "$size" -le {TRUST_BUNDLE_LIMIT} ] && [ "$size" = "$2" ] || exit 13
[ "$(stat -c %u -- "$1")" = 0 ] || exit 14
[ "$(stat -c %a -- "$1")" = 444 ] || exit 18
[ "$(stat -c %g -- "$1")" = 0 ] || exit 19
[ "$(sha256sum < "$1")" = "$3  -" ] || exit 15
set -- /sys/class/net/*
[ "$#" = 1 ] && [ "$1" = /sys/class/net/lo ] || exit 16
capability_fields=0
while read -r field bits remainder; do
    case "$field" in
        CapInh:|CapPrm:|CapEff:|CapBnd:|CapAmb:)
            [ "$bits" = 0000000000000000 ] || exit 17
            capability_fields=$((capability_fields + 1))
            ;;
    esac
done < /proc/self/status
[ "$capability_fields" = 5 ] || exit 17
printf '%s\n' trust-file-verified
"""
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
CONTAINER_RESTRICTIONS = (
    "--pull=never", "--read-only", "--cap-drop=ALL", "--log-driver=none",
    "--security-opt=no-new-privileges",
)
MAIL_PEERS = (
    ("dovecot-mailcow", "imap.example.org", 993),
    ("nginx-mailcow", "webmail.example.org", 443),
    ("postfix-mailcow", "submission.example.org", 465),
)


@dataclass(frozen=True)
class Fixture:
    image: str
    upgrade_image: str
    failure_image: str | None
    pid: int
    edge: str
    ca: Path
    proxy_network: str
    mail_network: str
    event_network: str
    observations: Path
    direct_network: str
    edge_container: str
    edge_configuration: Path
    peer_image: str
    cleanup_label: str


def _run(stage, *argv, timeout=20, input_bytes=None):
    try:
        result = subprocess.run(
            argv, input=input_bytes, stdin=subprocess.DEVNULL if input_bytes is None else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=timeout, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise RuntimeError(f"{stage} could not complete") from None
    if result.returncode != 0:
        raise RuntimeError(f"{stage} failed (exit {result.returncode})")
    return result.stdout.decode("utf-8").strip()


def _docker(stage, *argv, input_bytes=None):
    return _run(stage, *DOCKER, *argv, input_bytes=input_bytes)


def _make_certificates(directory):
    ca = directory / "ca.pem"
    ca_key = directory / "ca.key"
    _run(
        "fixture CA generation", "openssl", "req", "-x509", "-newkey", "rsa:2048",
        "-nodes", "-sha256", "-days", "1", "-subj", "/CN=Ponsonby SSH rehearsal CA",
        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-out", ca, "-keyout", ca_key,
    )
    ca_key.chmod(0o600)
    for name, hosts in (
        ("edge", ("mcp.example.org", "login.example.org")),
        ("mail", ("mail.example.org",)),
    ):
        peer = directory / name
        peer.mkdir(mode=0o700)
        request = directory / f"{name}.csr"
        extensions = directory / f"{name}.ext"
        extensions.write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            f"subjectAltName={','.join(f'DNS:{host}' for host in hosts)}\n",
            encoding="ascii",
        )
        _run(
            f"fixture {name} key generation", "openssl", "req", "-new",
            "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={hosts[0]}",
            "-keyout", peer / "server.key", "-out", request,
        )
        (peer / "server.key").chmod(0o600)
        _run(
            f"fixture {name} certificate signing", "openssl", "x509", "-req",
            "-in", request, "-CA", ca, "-CAkey", ca_key,
            "-set_serial", f"0x{uuid.uuid4().hex}", "-days", "1", "-sha256",
            "-extfile", extensions, "-out", peer / "server.pem",
        )
    ca_key.unlink()
    return ca


def _trust_archive(contents: bytes) -> bytes:
    member = tarfile.TarInfo(Path(TRUST_BUNDLE).name)
    member.uid = 0
    member.gid = 0
    member.mode = 0o444
    member.size = len(contents)
    with BytesIO() as buffer:
        with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            archive.addfile(member, BytesIO(contents))
        return buffer.getvalue()


def _install_fixture_ca(directory, ca, image, name, label, tag):
    _docker(
        "fixture image container creation", "create", "--pull=never",
        "--network=none", "--name", name, "--label", label, image,
    )
    trust = directory / "trust.crt"
    _docker("fixture trust bundle read", "cp", "-L", f"{name}:{TRUST_BUNDLE}", trust)
    extra = b"\n" + ca.read_bytes()
    if not 0 < trust.stat().st_size <= TRUST_BUNDLE_LIMIT - len(extra):
        raise RuntimeError("candidate trust bundle is empty or too large")
    expected = trust.read_bytes() + extra
    # Default archive extraction preserves the numeric IDs in the tar headers.
    _docker(
        "fixture trust bundle installation", "cp", "-", f"{name}:{Path(TRUST_BUNDLE).parent}/",
        input_bytes=_trust_archive(expected),
    )
    derived = _docker(
        "fixture image creation", "commit", "--pause=false", name, tag,
    )
    if not IMAGE_ID.fullmatch(derived):
        raise RuntimeError("fixture image ID is invalid")
    config_format = "{{json .Config}}"
    source_config = json.loads(_docker(
        "candidate image configuration", "image", "inspect", "--format", config_format, image,
    ))
    fixture_config = json.loads(_docker(
        "fixture image configuration", "image", "inspect", "--format", config_format, derived,
    ))
    for key in ("Entrypoint", "Cmd", "User", "Env", "WorkingDir", "Healthcheck", "Volumes"):
        if source_config.get(key) != fixture_config.get(key):
            raise RuntimeError(f"fixture image changed candidate {key}")
    readback = directory / "committed-trust.crt"
    _docker(
        "fixture trust readback container creation", "create", "--pull=never",
        "--network=none", "--name", f"{name}-readback", "--label", label, derived,
    )
    _docker("fixture committed trust read", "cp", "-L", f"{name}-readback:{TRUST_BUNDLE}", readback)
    if readback.read_bytes() != expected or stat.S_IMODE(readback.stat().st_mode) != 0o444:
        raise RuntimeError("fixture committed trust bundle did not match")
    verified = _docker(
        "fixture in-image trust verification", "run", "--rm", "--name", f"{name}-probe",
        "--label", label, *CONTAINER_RESTRICTIONS, "--network=none", "--user", "62070:62070",
        "--entrypoint", "/bin/sh", derived, "-ec", TRUST_PROBE, "trust-probe",
        TRUST_BUNDLE, str(len(expected)), sha256(expected).hexdigest(),
    )
    if verified != "trust-file-verified":
        raise RuntimeError("fixture in-image trust verification receipt missing")
    return derived


def _upgrade_image(image, name, label, tag):
    _docker(
        "upgrade fixture container creation", "create", "--pull=never",
        "--network=none", "--name", name, "--label", label, image,
    )
    target = _docker(
        "upgrade fixture image creation", "commit", "--pause=false",
        "--change", "LABEL io.void-deck.ponsonby.ssh-upgrade-fixture=true", name, tag,
    )
    if not IMAGE_ID.fullmatch(target) or target == image:
        raise RuntimeError("upgrade fixture requires a distinct local image ID")
    return target


def _failure_image(directory, image, name, label, tag):
    _docker(
        "failing upgrade fixture container creation", "create", "--pull=never",
        "--network=none", "--name", name, "--label", label, image,
    )
    preserved = directory / "ponsonby-stage-preserved"
    wrapper = directory / "ponsonby-stage-wrapper"
    _docker("read exact fixture stage binary", "cp", "-L", f"{name}:{STAGE_BINARY}", preserved)
    preserved.chmod(0o555)
    _docker("retain normal fixture stage behavior", "cp", preserved, f"{name}:{STAGE_BINARY}-preserved")
    wrapper.write_text(
        "#!/bin/sh\n"
        'if [ "$#" -eq 3 ] && [ "$1" = owner-installed ] && [ "$2" = /var/lib/ponsonby ] '
        '&& [ "$3" = verify-upgrade ]; then\n'
        "    exit 72\n"
        "fi\n"
        f'exec {STAGE_BINARY}-preserved "$@"\n',
        encoding="ascii",
    )
    wrapper.chmod(0o555)
    _docker("install the controlled offline verification refusal", "cp", wrapper, f"{name}:{STAGE_BINARY}")
    target = _docker("failing upgrade fixture image creation", "commit", "--pause=false", name, tag)
    if not IMAGE_ID.fullmatch(target) or target == image:
        raise RuntimeError("failing upgrade fixture requires a distinct local image ID")
    return target


def _remove_containers(label):
    containers = _docker(
        "fixture container inventory", "container", "ls", "--all", "--quiet", "--no-trunc",
        "--filter", f"label={label}",
    ).splitlines()
    if containers:
        _docker("fixture container cleanup", "container", "rm", "--force", "--volumes", *containers)


def _remove_image(label, tag):
    image = _docker(
        "fixture image inventory", "image", "ls", "--quiet",
        "--filter", f"label={label}", "--filter", f"reference={tag}",
    )
    if image:
        _docker("fixture image cleanup", "image", "rm", tag)


def _remove_networks(label):
    networks = _docker(
        "fixture network inventory", "network", "ls", "--quiet", "--no-trunc",
        "--filter", f"label={label}",
    ).splitlines()
    if networks:
        _docker("fixture network cleanup", "network", "rm", *networks)


def _remove_event_rule(program, chain, rule, bridge):
    if (Path("/sys/class/net") / bridge).exists():
        raise RuntimeError("fixture event bridge remains isolated after failed cleanup")
    _run("fixture event firewall cleanup", "sudo", "-n", program, "-w", "5", "-D", chain, *rule)


def _isolate_event_bridge(cleanup, bridge, label):
    # IPv6 is disabled on the network. Drop link-local traffic as well.
    for program, forward in (("iptables", "DOCKER-USER"), ("ip6tables", "FORWARD")):
        for chain, direction in (("INPUT", "-i"), (forward, "-i"), (forward, "-o")):
            rule = (direction, bridge, "-m", "comment", "--comment", label, "-j", "DROP")
            _run(
                "fixture event firewall installation", "sudo", "-n", program, "-w",
                "5", "-I", chain, "1", *rule,
            )
            cleanup.callback(_remove_event_rule, program, chain, rule, bridge)


def _container_pid(name):
    pid = _docker("fixture container state", "inspect", "--format", "{{.State.Pid}}", name)
    if not pid.isascii() or not pid.isdecimal() or int(pid) < 2:
        raise RuntimeError("fixture container is not running")
    return int(pid)


def _wait_for_tls(stage, pid, address, hostname, ca):
    deadline = time.monotonic() + 20
    while True:
        try:
            _run(
                stage, "sudo", "-n", "nsenter", "--target", str(pid), "--net",
                "openssl", "s_client", "-brief", "-no_ign_eof", "-connect", address,
                "-CAfile", ca, "-servername", hostname, "-verify_hostname", hostname,
                "-verify_return_error", timeout=3,
            )
            return
        except RuntimeError:
            if time.monotonic() >= deadline:
                raise RuntimeError(f"{stage} did not become ready") from None
            time.sleep(0.25)


def _start_traefik(directory, image, name, label, proxy_network, user):
    dynamic = directory / "dynamic"
    dynamic.mkdir(mode=0o700)
    (dynamic / "tls.yml").write_text(
        "tls:\n  certificates:\n    - certFile: /fixture/server.pem\n"
        "      keyFile: /fixture/server.key\n",
        encoding="ascii",
    )
    socket = Path("/var/run/docker.sock")
    return _docker(
        "fixture Traefik startup", "run", "--detach", "--name", name, "--label", label,
        *CONTAINER_RESTRICTIONS, "--cap-add=NET_BIND_SERVICE", "--user", user,
        "--group-add", str(socket.stat().st_gid), "--network", proxy_network, "--ip", EDGE_IP,
        "--mount", f"type=bind,source={socket},target=/var/run/docker.sock,readonly",
        "--mount", f"type=bind,source={directory},target=/fixture,readonly",
        image, "--entrypoints.websecure.address=:443", "--providers.docker=true",
        "--providers.docker.exposedbydefault=false",
        f"--providers.docker.network={proxy_network}",
        "--providers.providersthrottleduration=0s",
        "--providers.file.directory=/fixture/dynamic", "--log.level=ERROR",
    )


def _start_mail_peers(directory, observations, image, prefix, label, network, user, *, with_gateway):
    script = Path(__file__).resolve().with_name("mail_peer.py")
    for service, alias, port in MAIL_PEERS:
        name = f"{prefix}-{service}-1"
        service_observations = observations / service
        service_observations.mkdir(mode=0o700)
        gateway_listener = with_gateway and service == "nginx-mailcow"
        if gateway_listener:
            (service_observations / "gateway-submission").mkdir(mode=0o700)
        _docker(
            f"fixture {service} startup", "run", "--detach", "--name", name, "--label", label,
            *CONTAINER_RESTRICTIONS, "--cap-add=NET_BIND_SERVICE", "--user", user,
            "--network", network, "--network-alias", service, "--network-alias", alias,
            "--mount", f"type=bind,source={directory},target=/fixture,readonly",
            "--mount", f"type=bind,source={service_observations},target=/observations",
            "--mount", f"type=bind,source={script},target=/mail_peer.py,readonly",
            "--entrypoint", "python3", image, "-I", "-B", "/mail_peer.py", str(port),
            *(("gateway-submission",) if gateway_listener else ()),
        )


def _gateway_endpoints(fixture):
    bridge = json.loads(_docker(
        "read the exact fixture mail bridge", "network", "inspect", "--format", "{{json .}}", fixture.mail_network,
    ))
    label, value = fixture.cleanup_label.split("=", maxsplit=1)
    if (bridge.get("Name") != fixture.mail_network or bridge.get("Driver") != "bridge"
            or bridge.get("Scope") != "local" or bridge.get("Internal") is not True
            or bridge.get("EnableIPv6") is not False or bridge.get("Labels", {}).get(label) != value
            or not re.fullmatch(r"[a-f0-9]{64}", bridge.get("Id", ""))):
        raise RuntimeError("mail bridge does not match the isolated runner fixture")
    try:
        entry, = bridge["IPAM"]["Config"]
        subnet = IPv4Network(entry["Subnet"])
        gateway = IPv4Address(entry["Gateway"])
        peers = {row["Name"]: IPv4Interface(row["IPv4Address"]) for row in bridge["Containers"].values()}
        prefix = fixture.mail_network.removesuffix("-mail")
        https = peers[f"{prefix}-nginx-mailcow-1"]
        imaps = peers[f"{prefix}-dovecot-mailcow-1"]
    except (KeyError, TypeError, ValueError):
        raise RuntimeError("mail bridge gateway or fixed peer inventory is invalid") from None
    if (not any(subnet.subnet_of(private) for private in PRIVATE_RANGES)
            or gateway not in subnet or https.network != subnet or imaps.network != subnet
            or len({gateway, https.ip, imaps.ip}) != 3):
        raise RuntimeError("mail bridge gateway and peer identities must be distinct private addresses")
    device = "br-" + bridge["Id"][:12]
    addresses = json.loads(_run("read the fixture bridge interface", "ip", "-j", "-4", "address", "show", "dev", device))
    if len(addresses) != 1 or addresses[0].get("ifname") != device or not any(
        row.get("family") == "inet" and row.get("local") == str(gateway) and row.get("prefixlen") == subnet.prefixlen
        for row in addresses[0].get("addr_info", [])
    ):
        raise RuntimeError("mail bridge does not own the observed gateway address")
    return device, str(gateway), str(subnet), str(https.ip), str(imaps.ip)


def _stop_gateway_forwarder(process):
    # EOF settles the exact process even when the isolated SSH rehearsal fails.
    process.stdin.close()
    try:
        status = process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
        raise RuntimeError("private fixture gateway did not stop") from None
    if status:
        raise RuntimeError("private fixture gateway exited unsuccessfully")


@contextmanager
def mail_gateway_forwarding(fixture, *, duration):
    if not (platform.system() == "Linux" and platform.machine() == "x86_64"
            and os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.getuid() != 0 and fixture.failure_image):
        raise RuntimeError("mail gateway forwarding requires the hosted candidate rehearsal")
    device, gateway, subnet, https, imaps = _gateway_endpoints(fixture)
    peer = _read_mail_counts(fixture.observations, "nginx-mailcow/gateway-submission")
    if peer is None or peer["ready"] != 1 or peer["peer-unavailable"]:
        raise RuntimeError("gateway-only submission peer did not become ready")
    forwarder = Path(__file__).resolve().with_name("gateway_forwarder.py")
    command = ["sudo", "-n", "--", sys.executable, "-I", "-B", str(forwarder),
               device, gateway, subnet, https, https, imaps, str(duration)]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        failed = False
        try:
            readable, _, _ = select.select([process.stdout], [], [], 8)
            if not readable or os.read(process.stdout.fileno(), len(READY) + 1) != READY:
                raise RuntimeError("private fixture gateway did not start")
            yield gateway
        except BaseException:
            failed = True
            raise
        finally:
            try:
                _stop_gateway_forwarder(process)
            except (OSError, RuntimeError, subprocess.TimeoutExpired):
                if not failed:
                    raise
                print("Additional fixture gateway cleanup failure.", file=sys.stderr, flush=True)


def _verify_mail_bridge(image, prefix, label, network, user, ca):
    script = Path(__file__).resolve().with_name("mail_peer.py")
    endpoints = []
    address_format = f"{{{{(index .NetworkSettings.Networks {json.dumps(network)}).IPAddress}}}}"
    for service, alias, port in MAIL_PEERS:
        assigned = _docker(
            "fixture mail peer address", "inspect", "--format", address_format, f"{prefix}-{service}-1",
        )
        try:
            address = IPv4Address(assigned)
        except ValueError:
            raise RuntimeError("fixture mail peer has no IPv4 address") from None
        endpoints.extend(f"{hostname}:{port}:{address}" for hostname in (service, alias))
    _docker(
        "fixture mail alias TLS preflight", "run", "--rm", "--name", f"{prefix}-mail-probe",
        "--label", label, *CONTAINER_RESTRICTIONS, "--user", user, "--network", network,
        "--mount", f"type=bind,source={ca},target=/fixture-ca.pem,readonly",
        "--mount", f"type=bind,source={script},target=/mail_peer.py,readonly",
        "--entrypoint", "python3", image, "-I", "-B", "/mail_peer.py", "probe",
        "/fixture-ca.pem", *endpoints,
    )


def _read_mail_counts(observations, service):
    try:
        encoded = (observations / service / "counts").read_bytes()
    except OSError:
        return None
    if len(encoded) != PEER_COUNTS.size:
        return None
    return dict(zip(PEER_EVENTS, PEER_COUNTS.unpack(encoded)))


def require_submission_handshakes(observations: Path, expected: int, *, gateway=False) -> None:
    peer = "nginx-mailcow/gateway-submission" if gateway else "postfix-mailcow"
    counts = _read_mail_counts(observations, peer)
    if counts is None or counts["tls-handshake-ok"] != expected:
        raise RuntimeError(f"fixture submission peer expected {expected} successful TLS handshakes")
    if counts["tls-close-unexpected-data"]:
        raise RuntimeError("fixture submission peer received SMTP data during a greeting-only check")


def require_mail_handshakes(observations: Path, expected: int, *, submission: int = 2) -> None:
    for service, _, _ in MAIL_PEERS:
        if service == "postfix-mailcow":
            require_submission_handshakes(observations, submission)
        else:
            counts = _read_mail_counts(observations, service)
            if counts is None or counts["tls-handshake-ok"] != expected:
                raise RuntimeError(f"fixture {service} expected {expected} successful TLS handshakes")


def _report_mail_peers(observations, bridge_preflight_passed):
    print(
        f"fixture mail alias TLS preflight passed: {str(bridge_preflight_passed).lower()}",
        file=sys.stderr,
    )
    peers = [service for service, _, _ in MAIL_PEERS]
    gateway = "nginx-mailcow/gateway-submission"
    if (observations / gateway).is_dir():
        peers.append(gateway)
    for service in peers:
        counts = _read_mail_counts(observations, service)
        if counts is None:
            print(f"fixture {service} TLS events unavailable", file=sys.stderr)
            continue
        statuses = " ".join(f"{event}={count}" for event, count in counts.items())
        print(
            f"fixture {service} TLS events: {statuses}",
            file=sys.stderr,
        )


@contextmanager
def environment(root: Path, image: str, traefik: str, peer_image: str, *, retain, previous_image=None):
    if (
        platform.system() != "Linux" or platform.machine() != "x86_64"
        or os.environ.get("GITHUB_ACTIONS") != "true"
        or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
        or os.getuid() == 0
    ):
        raise RuntimeError("SSH installation fixture requires a GitHub-hosted Linux AMD64 runner")
    if not IMAGE_ID.fullmatch(image):
        raise RuntimeError("SSH installation fixture requires a local immutable candidate image ID")
    if previous_image is not None and (previous_image == image or not IMAGE_ID.fullmatch(previous_image)):
        raise RuntimeError("SSH installation fixture requires a distinct immutable release image ID")
    for reference in (traefik, peer_image):
        if not re.fullmatch(r"[^@]+@sha256:[0-9a-f]{64}", reference):
            raise RuntimeError("SSH installation fixture requires digest-pinned peer images")

    identifier = uuid.uuid4().hex
    prefix = f"ponsonby-ssh-{identifier}"
    label = f"io.void-deck.ponsonby.ssh-fixture={identifier}"
    tag = f"ponsonby-ssh-fixture:{identifier}"
    upgrade_tag = f"ponsonby-ssh-fixture:{identifier}-upgrade"
    failure_tag = f"ponsonby-ssh-fixture:{identifier}-failure"
    proxy_network = f"{prefix}-proxy"
    mail_network = f"{prefix}-mail"
    direct_network = f"{prefix}-direct-client"
    event_network = f"{prefix}-event"
    event_bridge = f"ps-{identifier[:12]}"
    user = f"{os.getuid()}:{os.getgid()}"

    with ExitStack() as files:
        directory = Path(tempfile.mkdtemp(prefix="fixture-", dir=root.resolve()))
        files.callback(shutil.rmtree, directory)
        ca = _make_certificates(directory)
        with ExitStack() as firewall, ExitStack() as docker:
            docker.callback(_remove_networks, label)
            docker.callback(_remove_image, label, tag)
            docker.callback(_remove_image, label, upgrade_tag)
            docker.callback(_remove_image, label, failure_tag)
            docker.callback(_remove_containers, label)
            _docker(
                "fixture ingress bridge creation", "network", "create", "--driver", "bridge",
                "--internal", "--ipv6=false", "--label", label,
                "--subnet", "192.0.0.8/29", proxy_network,
            )
            _docker(
                "fixture mail bridge creation", "network", "create", "--driver", "bridge",
                "--internal", "--ipv6=false", "--label", label, mail_network,
            )
            _docker(
                "fixture event bridge creation", "network", "create", "--driver", "bridge",
                "--ipv6=false", "--label", label,
                "--opt", f"com.docker.network.bridge.name={event_bridge}",
                "--opt", "com.docker.network.bridge.enable_ip_masquerade=false", event_network,
            )
            _docker(
                "fixture direct MCP bridge creation", "network", "create", "--driver", "bridge",
                "--internal", "--ipv6=false", "--label", label, "--subnet", "10.87.67.0/29",
                direct_network,
            )
            _isolate_event_bridge(firewall, event_bridge, label)
            if previous_image is None:
                fixture_image = _install_fixture_ca(directory, ca, image, f"{prefix}-trust", label, tag)
                target_image = _upgrade_image(fixture_image, f"{prefix}-upgrade", label, upgrade_tag)
                failure_image = _failure_image(directory, fixture_image, f"{prefix}-failure", label, failure_tag)
            else:
                fixture_image = _install_fixture_ca(directory, ca, previous_image, f"{prefix}-trust", label, tag)
                candidate_trust = directory / "candidate-trust"
                candidate_trust.mkdir(mode=0o700)
                target_image = _install_fixture_ca(candidate_trust, ca, image, f"{prefix}-upgrade", label, upgrade_tag)
                failure_image = None
            edge = directory / "edge"
            edge_container = _start_traefik(edge, traefik, f"{prefix}-traefik", label, proxy_network, user)
            if not re.fullmatch(r"[a-f0-9]{64}", edge_container):
                raise RuntimeError("fixture Traefik did not report its full container ID")
            # Keep the network namespace alive without mounting any files or sockets.
            holder = f"{prefix}-holder"
            _docker(
                "fixture namespace holder startup", "run", "--detach", "--name", holder,
                "--label", label, *CONTAINER_RESTRICTIONS, "--user", "65534:65534",
                "--network", proxy_network, "--entrypoint", "/bin/sleep", peer_image, "infinity",
            )
            pid = _container_pid(holder)
            for hostname in ("mcp.example.org", "login.example.org"):
                _wait_for_tls("fixture ingress TLS", pid, f"{EDGE_IP}:443", hostname, ca)
            bridge_preflight_passed = False
            observations = directory / "observations"
            observations.mkdir(mode=0o700)
            try:
                _start_mail_peers(directory / "mail", observations, peer_image, prefix, label, mail_network, user,
                                  with_gateway=previous_image is None)
                _verify_mail_bridge(peer_image, prefix, label, mail_network, user, ca)
                bridge_preflight_passed = True
                require_mail_handshakes(observations, expected=2)
                yield Fixture(
                    fixture_image, target_image, failure_image, pid, EDGE_IP, ca,
                    proxy_network, mail_network, event_network, observations, direct_network, edge_container,
                    edge / "dynamic", peer_image, label,
                )
                # Keep the DNS and gateway SMTP peers' checks separate.
                if previous_image is None:
                    require_mail_handshakes(observations, expected=5, submission=9)
                    require_submission_handshakes(observations, 4, gateway=True)
                else:
                    require_mail_handshakes(observations, expected=3)
            except BaseException:
                _report_mail_peers(observations, bridge_preflight_passed)
                if retain():
                    # The invocation could still need its peers and private installation files.
                    for cleanup in (docker, firewall, files):
                        cleanup.pop_all()
                else:
                    for cleanup in (docker, firewall, files):
                        try:
                            cleanup.close()
                        except (OSError, RuntimeError):
                            print("SSH peer fixture cleanup failed.", file=sys.stderr, flush=True)
                raise
