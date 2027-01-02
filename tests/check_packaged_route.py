#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only

"""Check upgrade preflight and bundled issuer route failures with the SSH summary."""

from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import runpy
import shlex
import socket
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import Mock, patch


TEST_FILE = Path(__file__).resolve()
APPROVAL = "7" * 64
COMPOSE = b"services: {}\n"
MCP_HOST = "fictional-installed-mcp.example"
ISSUER_HOST = "fictional-installed-issuer.example"
TARGET_MCP_HOST = "fictional-target-mcp.example"
TARGET_ISSUER_HOST = "fictional-target-issuer.example"
PRIVATE_HEADER = "fictional-private-route-header"
PRIVATE_BODY = "fictional-private-route-body"
CORE_REQUESTS = ("POST /mcp", "GET /.well-known/oauth-protected-resource/mcp",
                 "GET /.well-known/oauth-authorization-server")
HOLDER_REQUESTS = (*CORE_REQUESTS, "GET /", "GET /passkeys")
FAILURES = {
    "legacy-mcp": ("mcp-challenge", "http-status", 502, CORE_REQUESTS[:1]),
    "connections": ("connections", "invalid-redirect", 302, (*CORE_REQUESTS, "GET /")),
    "holder-passkeys": ("holder-passkeys", "http-status", 404, HOLDER_REQUESTS),
    "send-review": ("send-review", "http-status", 404, (*HOLDER_REQUESTS, "GET /send-review")),
}


def project(directory, name, *, connections, sending):
    fixture = Mock(spec=[
        "candidate", "_prepare_image", "check_image", "observe", "stop_reviewed",
        "check_stopped", "restart_reviewed", "owner_checks", "activate_mailbox_owners",
        "_installed_compose", "_stop_connections", "_compose_bytes", "host", "mailbox_owners_active",
    ])
    fixture._compose_bytes = COMPOSE
    fixture.host = SimpleNamespace(
        directory=directory,
        mcp=MCP_HOST if name == "installed" else TARGET_MCP_HOST,
        issuer=ISSUER_HOST if name == "installed" else TARGET_ISSUER_HOST,
        chat_passkeys=False,
        connections=connections,
        sending=sending,
        image=f"example.com/ponsonby:{name}",
        project="ponsonby",
    )
    fixture.observe.return_value = {"engine": {}, "networks": {}, "volumes": {}}
    fixture.owner_checks.return_value = {"owners": 1}
    fixture.mailbox_owners_active.return_value = True
    return fixture


def run_host_fixture(workspace, scenario, arguments):
    flags = arguments[:2]
    host_script = Path(arguments[2])
    host_arguments = arguments[3:]
    assert flags == ["-I", "-B"], "installer did not request isolated bundled Python"
    assert host_script.is_absolute() and host_script.name == "host.py"
    assert host_script.parent.name.startswith("ponsonby-setup-")
    assert host_arguments[:1] == ["upgrade-apply"]
    assert scenario in FAILURES

    directory = workspace / "installation"

    def record_effect(effect):
        with (workspace / "effects").open("a", encoding="ascii") as log:
            log.write(effect + "\n")

    def forbidden_effect(*_args, **_kwargs):
        record_effect("forbidden-effect")
        raise AssertionError("upgrade attempted an external or modifying operation")

    def audit(event, _arguments):
        if event in {
            "socket.__new__", "socket.getaddrinfo", "socket.gethostbyaddr",
            "socket.gethostbyname", "socket.getnameinfo", "subprocess.Popen",
            "os.system", "os.exec", "os.posix_spawn", "os.fork", "os.forkpty",
        }:
            forbidden_effect()

    @contextmanager
    def lock_installation(requested_directory):
        assert Path(requested_directory) == directory
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            yield directory, fd
        finally:
            os.close(fd)

    def doctor_request(address, targets, method, path):
        operation = f"{method} {path}"
        record_effect(operation)
        private_body = f"::error::{PRIVATE_BODY}".encode()
        mcp_host, issuer_host = (MCP_HOST, ISSUER_HOST) if scenario == "legacy-mcp" else (
            TARGET_MCP_HOST, TARGET_ISSUER_HOST,
        )
        mcp_url = f"https://{mcp_host}/mcp"
        metadata_url = f"https://{mcp_host}/.well-known/oauth-protected-resource/mcp"
        issuer = f"https://{issuer_host}"
        if operation in CORE_REQUESTS[:2]:
            assert address.hostname == mcp_host
        else:
            assert address.hostname == issuer_host
        assert tuple(targets) == ((socket.AF_INET, ("192.0.2.10", 443)),)
        if scenario == "legacy-mcp":
            assert operation == CORE_REQUESTS[0]
            return 502, [f'Bearer realm="{PRIVATE_HEADER}"'], private_body
        if operation == CORE_REQUESTS[0]:
            return 401, [f'Bearer resource_metadata="{metadata_url}"'], b""
        if operation == CORE_REQUESTS[1]:
            return 200, [], json.dumps({"resource": mcp_url, "authorization_servers": [issuer]}).encode()
        if operation == CORE_REQUESTS[2]:
            return 200, [], json.dumps({
                "issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token",
                "code_challenge_methods_supported": ["S256"],
            }).encode()
        if operation == "GET /":
            locations = ["/authorize?view=connections"]
            if scenario == "connections":
                locations.append(f"https://{PRIVATE_HEADER}.example/")
            return 302, locations, private_body
        if operation == "GET /passkeys":
            assert scenario in {"holder-passkeys", "send-review"}
            if scenario == "holder-passkeys":
                return 404, [], private_body
            return 403, [], b""
        assert scenario == "send-review" and operation == "GET /send-review"
        return 404, [], private_body

    sys.addaudithook(audit)
    sys.argv = [str(host_script), *host_arguments]
    sys.path[:0] = [str(host_script.parent), str(host_script.parent / "deploy")]

    import public_route
    import upgrade
    from first_install.stack import Sending, SetupError
    from upgrade_route import verify_route

    sending = (Sending(host="postfix-mailcow", store_id="a" * 64)
               if scenario in {"holder-passkeys", "send-review"} else Sending())
    installed = project(directory, "installed", connections=scenario != "legacy-mcp", sending=sending)
    target = project(directory, "target", connections=True, sending=sending)
    installed.candidate.return_value = target

    for name in ("stop_reviewed", "restart_reviewed", "activate_mailbox_owners", "_stop_connections"):
        getattr(installed, name).side_effect = forbidden_effect
        getattr(target, name).side_effect = forbidden_effect

    with ExitStack() as patches:
        patches.enter_context(patch.multiple(
            public_route,
            doctor_resolve_public=Mock(return_value=[(socket.AF_INET, ("192.0.2.10", 443))]),
            doctor_public_request=doctor_request,
        ))
        if scenario != "legacy-mcp":
            # Test the verifier shipped inside the installer separately from the upgrade transaction.
            try:
                verify_route(target.host, check_connections=True)
            except SetupError as fault:
                print(json.dumps({"status": "error", "message": str(fault), **fault.outcome}))
                raise SystemExit(1)
            raise AssertionError("bundled verifier accepted a broken replacement route")

        patches.enter_context(patch.multiple(
            upgrade,
            prerequisites=lambda: None,
            lock_installation=lock_installation,
            read_project=Mock(return_value={
                "compose.yaml": (directory / "compose.yaml").read_bytes(),
            }),
            installed_project=Mock(return_value=installed),
            review=Mock(return_value={
                "status": "ready", "approval": APPROVAL,
                "requiresServerWideSignInConfirmation": False, "requiresEncryptedBackup": False,
                "connectionsUrl": f"https://{target.host.issuer}/authorize?view=connections",
                "approvedSending": {
                    "enabled": bool(sending.host), "host": sending.host or "", "providerDoesNotFileSent": False,
                },
            }),
            save_backup=forbidden_effect,
            activate_stopped_project=forbidden_effect,
        ))
        runpy.run_path(str(host_script), run_name="__main__")


def check_packaged_route(installer, scenario):
    check, outcome, status, expected_requests = FAILURES[scenario]
    expected_error = {
        "routeCheck": check, "routeOutcome": outcome, "routeHttpStatus": status,
    }
    if scenario == "legacy-mcp":
        expected_error["preflight"] = "existingRoute"
    with tempfile.TemporaryDirectory(prefix="ponsonby-route-test-") as temporary:
        workspace = Path(temporary).resolve()
        directory = workspace / "installation"
        directory.mkdir(mode=0o700)
        compose = directory / "compose.yaml"
        compose.write_bytes(COMPOSE)
        compose.chmod(0o600)
        shim = workspace / "python3"
        fixture_command = shlex.join([
            str(Path(sys.executable).absolute()), "-I", "-B", str(TEST_FILE),
            "--fixture", str(workspace), scenario,
        ])
        shim.write_text(f'#!/bin/sh\nexec {fixture_command} "$@"\n', encoding="utf-8")
        shim.chmod(0o700)

        result = subprocess.run([
            str(installer), "upgrade", "apply", "--directory", str(directory),
            "--approve", APPROVAL,
        ], cwd=workspace, env={
            "PATH": str(workspace), "HOME": str(workspace), "TMPDIR": str(workspace),
            "LC_ALL": "C",
        }, capture_output=True, timeout=30, check=False)

        assert result.returncode > 0, "installer did not report a normal failure exit"
        effects = workspace / "effects"
        assert effects.is_file(), "bundled host did not reach the route fixture"
        assert tuple(effects.read_text(encoding="ascii").splitlines()) == expected_requests, (
            f"route failure in {scenario} retried the probe or attempted a forbidden effect"
        )
        assert list(directory.iterdir()) == [compose] and compose.read_bytes() == COMPOSE, (
            "failed existing-route preflight changed the installation"
        )

    output = result.stdout + result.stderr
    for private_detail in (MCP_HOST, ISSUER_HOST, TARGET_MCP_HOST, TARGET_ISSUER_HOST, PRIVATE_HEADER, PRIVATE_BODY):
        assert private_detail.encode() not in output, "installer leaked private route detail"
    assert b"::error::" not in output, "installer relayed a workflow command"
    try:
        records = [json.loads(line) for line in result.stdout.decode("utf-8").splitlines()]
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise AssertionError("installer stdout is not valid NDJSON") from None
    assert records and all(isinstance(record, dict) for record in records)
    errors = [record for record in records if record.get("status") == "error"]
    assert len(errors) == 1, "expected one packaged upgrade error receipt"
    for key, expected in expected_error.items():
        assert errors[0].get(key) == expected, f"packaged upgrade lost {key}"
    assert type(errors[0]["routeHttpStatus"]) is int
    assert all("backup" not in record for record in records), "preflight produced a backup receipt"

    ssh_fixture = TEST_FILE.parent / "ssh_install"
    with patch.object(sys, "path", [str(ssh_fixture), *sys.path]):
        machine_summary = runpy.run_path(str(ssh_fixture / "upgrade.py"))["machine_summary"]
    summary = machine_summary(records)
    for key, expected in expected_error.items():
        assert f"{key}={expected}" in summary.split(", "), f"SSH summary lost {key}"
    for private_detail in (MCP_HOST, ISSUER_HOST, TARGET_MCP_HOST, TARGET_ISSUER_HOST,
                           PRIVATE_HEADER, PRIVATE_BODY, "::error::"):
        assert private_detail not in summary, "SSH summary leaked private route detail"
    print(f"Packaged {check} route failure and SSH summary passed.")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--fixture"]:
        run_host_fixture(Path(sys.argv[2]), sys.argv[3], sys.argv[4:])
    elif len(sys.argv) == 2 and Path(sys.argv[1]).is_absolute():
        for scenario in FAILURES:
            check_packaged_route(Path(sys.argv[1]), scenario)
    else:
        raise SystemExit("Usage: check_packaged_route.py /absolute/path/to/ponsonby-setup")
