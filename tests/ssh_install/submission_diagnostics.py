# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the packaged greeting-only diagnosis using isolated mail peers."""

from contextlib import contextmanager
from ipaddress import IPv4Address, IPv4Network
import json
from pathlib import Path
import subprocess

from fixtures import CONTAINER_RESTRICTIONS, STAGE_BINARY
from ssh_session import RehearsalError, require, run


SUBMISSION_HOST = "postfix-mailcow"
MAILCOW_TLS_NAME = "mail.example.org"
PRIVATE_FAILURES = ("dns", "tcp", "tls", "greeting", "unknown")
PROBE_TIMEOUT = 16
RFC1918_NETWORKS = tuple(IPv4Network(network) for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def submission_peer_name(fixture):
    return f"{fixture.mail_network.removesuffix('-mail')}-{SUBMISSION_HOST}-1"


def submission_peer_address(login, fixture):
    template = f"{{{{(index .NetworkSettings.Networks {json.dumps(fixture.mail_network)}).IPAddress}}}}"
    output = run(login.command("docker", "inspect", "--format", template, submission_peer_name(fixture)),
                 "read the disposable SMTP peer address from its exact internal network")
    try:
        address = IPv4Address(output.decode("ascii").strip())
    except ValueError:
        raise RehearsalError("the disposable SMTP peer has no canonical IPv4 address") from None
    require(any(address in network for network in RFC1918_NETWORKS),
            "keep the numeric TLS diagnosis on the fixture's private IPv4 network")
    return str(address)


def diagnose(login, fixture, image, payload, *, network, stage, user="62070:62070", mounts=()):
    command = login.command(
        "docker", "run", "--rm", "--interactive", *CONTAINER_RESTRICTIONS,
        "--network", network, "--user", user, "--label", fixture.cleanup_label,
        *mounts, "--entrypoint", STAGE_BINARY, image, "diagnose-submission",
    )
    try:
        result = subprocess.run(command, input=json.dumps(payload).encode("ascii"),
                                capture_output=True, timeout=PROBE_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired):
        raise RehearsalError(stage) from None
    require(len(result.stdout) + len(result.stderr) < 256, stage)
    return result


def require_diagnosis(result, stage):
    require(result.returncode == 0 and not result.stderr, "complete the packaged submission diagnosis")
    try:
        receipt = json.loads(result.stdout)
    except (ValueError, RecursionError):
        raise RehearsalError("read the single safe submission diagnosis object") from None
    expected = {"status": "submission-verified"} if stage is None else {
        "status": "submission-failed", "stage": stage,
    }
    require(receipt == expected, f"report the expected submission diagnosis ({stage or 'verified'})")


def exercise_direct_diagnosis(login, fixture, image):
    ipv4_destination = submission_peer_address(login, fixture)
    for destination, tls_name, failure in (
        (SUBMISSION_HOST, MAILCOW_TLS_NAME, None),
        (ipv4_destination, MAILCOW_TLS_NAME, None),
        ("missing-submission.invalid", MAILCOW_TLS_NAME, "dns"),
        ("dovecot-mailcow", MAILCOW_TLS_NAME, "tcp"),
        (SUBMISSION_HOST, "wrong-mailcow.example.invalid", "tls"),
    ):
        result = diagnose(login, fixture, image, [destination, tls_name], network=fixture.mail_network,
                          stage="finish the direct packaged submission diagnosis within the command deadline")
        require_diagnosis(result, failure)

    # This peer holds TLS open without sending a greeting beyond the command deadline.
    silence = Path(fixture.observations) / SUBMISSION_HOST / "withhold-greeting"
    silence.touch(exist_ok=False)
    try:
        result = diagnose(login, fixture, image, [SUBMISSION_HOST, MAILCOW_TLS_NAME],
                          network=fixture.mail_network, stage="bound the wait for a missing SMTP greeting")
        require_diagnosis(result, "greeting")
    finally:
        silence.unlink()

    private_marker = "fixture-unexpected-diagnostic-input"
    for payload in (
        {"destination": SUBMISSION_HOST},
        [SUBMISSION_HOST, MAILCOW_TLS_NAME, private_marker],
        ["127.0.0.1", MAILCOW_TLS_NAME],
    ):
        result = diagnose(login, fixture, image, payload, network="none",
                          stage="reject a nonadmitted packaged submission request")
        require(0 < result.returncode < 125 and b"submission-verified" not in result.stdout
                and private_marker.encode("ascii") not in result.stdout + result.stderr,
                "refuse the invalid submission request without echoing its input")


def refuse_unrelated_socket_role(login, fixture, image, volume, directory):
    mount = f"type=volume,src={volume},dst={directory},readonly,volume-nocopy"
    result = diagnose(login, fixture, image, [MAILCOW_TLS_NAME], network="none", user="62071:62070",
                      mounts=("--mount", mount), stage="deny the submission socket to an unrelated role")
    require(result.returncode == 0 and not result.stderr, "complete the unrelated-role socket diagnosis")
    try:
        receipt = json.loads(result.stdout)
    except (ValueError, RecursionError):
        raise RehearsalError("read the safe unrelated-role socket diagnosis") from None
    require(isinstance(receipt, dict) and set(receipt) == {"status", "stage"}
            and receipt["status"] == "submission-failed" and receipt["stage"] in PRIVATE_FAILURES,
            "keep an unrelated UID from completing a diagnosis through the real private socket")


@contextmanager
def missing_submission_alias(login, fixture):
    network = fixture.mail_network
    peer = submission_peer_name(fixture)
    run(login.command("docker", "network", "disconnect", network, peer),
        "remove only the disposable submission peer from the internal network")
    try:
        yield
    finally:
        run(login.command("docker", "network", "connect", "--alias", SUBMISSION_HOST,
                          "--alias", "submission.example.org", network, peer),
            "restore the disposable submission peer and both original aliases")


def operator_submission_report(login, binary, directory, command, *, failure=None, private_host=SUBMISSION_HOST):
    try:
        result = subprocess.run(login.command(binary, command, "--directory", directory),
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=40)
    except (OSError, subprocess.TimeoutExpired):
        raise RehearsalError(f"read the {command} report with approved sending enabled") from None
    private = (MAILCOW_TLS_NAME, SUBMISSION_HOST, "submission.example.org", private_host)
    require(len(result.stdout) < 4096 and not result.stderr
            and not any(value.encode("ascii") in result.stdout for value in private),
            f"keep {command} output bounded and omit private submission values")
    try:
        receipt = json.loads(result.stdout)
    except (ValueError, RecursionError):
        raise RehearsalError(f"read the {command} report as one machine receipt") from None
    require(isinstance(receipt, dict), f"read the {command} report as a machine object")
    if failure is None:
        expected_route = "verified" if command == "doctor" else "unchecked"
        require(result.returncode == 0 and receipt.get("status") == "healthy"
                and receipt.get("route") == expected_route,
                f"keep {command} healthy on its expected verification boundary")
    else:
        require(0 < result.returncode < 125 and receipt.get("status") == "error"
                and receipt.get("check") == "submission" and receipt.get("stage") == failure,
                "report the installed submission failure and its corroborated safe stage")
