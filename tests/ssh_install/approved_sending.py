# SPDX-License-Identifier: AGPL-3.0-only
"""Check the operator's approval choices through the installed SSH fixture."""

import json
import os
from pathlib import Path
import sys
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fixtures import require_submission_handshakes
from public_probe import (
    CONNECTIONS_ROOT, CONNECTIONS_SIGN_IN, HOLDER_PASSKEYS, SEND_REVIEW_LANDING,
    ProbeFailure, https_response, probe_context, probe_worker, run_https_probe,
)
from ssh_session import require, run, terminal
from submission_diagnostics import (
    MAILCOW_TLS_NAME, SUBMISSION_HOST, exercise_direct_diagnosis, missing_submission_alias,
    operator_submission_report, refuse_unrelated_socket_role,
)
from upgrade import (
    APPROVAL, SENDING_QUESTION, SIGN_IN_QUESTION, check_submission_discovery, error_outcome,
    project_snapshot, reviewed_plan, upgrade_command,
)


ISSUER = "login.example.org"
CONNECTIONS = "/authorize?view=connections"
RELAY_SOCKET_DIRECTORY = "/run/ponsonby-mail-link"
APPROVAL_STORES = {
    "approval-state": "approvals.sqlite",
    "approval-anchor": "approval.key",
}
SUBMISSION_TLS_PROBE = """
import os
import socket
import ssl
import sys

if (os.getuid(), os.getgid()) != (62070, 62070):
    raise SystemExit(1)
context = ssl.create_default_context(cadata=sys.stdin.read())
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
    connection.settimeout(5)
    connection.connect(sys.argv[1])
    with context.wrap_socket(connection, server_hostname=sys.argv[2]) as tls:
        with tls.makefile("rb") as response:
            greeting = response.readline(128)
            if not greeting.startswith(b"220 ") or not greeting.endswith(b"\\r\\n"):
                raise SystemExit(1)
        with tls.unwrap():
            pass
print("submission TLS verified")
"""


def approval_volumes(project):
    return {role: f"ponsonby-{role}-{project}" for role in APPROVAL_STORES}


def existing_approval_volumes(project, docker_command):
    names = set(approval_volumes(project).values())
    name_filter = "name=^(" + "|".join(sorted(names)) + ")$"
    listed = run(docker_command("volume", "ls", "--format", "{{.Name}}", "--filter", name_filter),
                 "inspect the exact external approval volume names")
    return names.intersection(listed.decode("ascii").splitlines())


def verify_connections(login, *, sending, phase):
    run_https_probe(login.command(sys.executable, "-I", "-B", Path(__file__), "on" if sending else "off"),
                    f"{phase}: verify issuer sign-in, passkey and inert review routes", timeout=40,
                    connections=True)


def public_connections(*, sending):
    require(os.environ.get("SSH_CONNECTION"), "check the issuer from the isolated fixture SSH connection")
    context = probe_context()
    for path in ("/", "/?view=fixture-untrusted-view&return_to=https%3A%2F%2Fexample.invalid"):
        with https_response(CONNECTIONS_ROOT, ISSUER, context, "GET", path, headers={}) as response:
            if response.status != 302:
                raise ProbeFailure(CONNECTIONS_ROOT, "http-status", response.status)
            if response.headers.get_all("Location") != [CONNECTIONS]:
                raise ProbeFailure(CONNECTIONS_ROOT, "invalid-redirect", response.status)
            connections = response.headers["Location"]
    with https_response(CONNECTIONS_SIGN_IN, ISSUER, context, "GET", connections, headers={}) as response:
        if response.status != 302:
            raise ProbeFailure(CONNECTIONS_SIGN_IN, "http-status", response.status)
        locations = response.headers.get_all("Location", [])
        if len(locations) != 1 or len(locations[0]) > 4096:
            raise ProbeFailure(CONNECTIONS_SIGN_IN, "invalid-redirect", response.status)
        try:
            target = urlsplit(locations[0])
            query = parse_qs(target.query, keep_blank_values=True, max_num_fields=16)
        except ValueError:
            raise ProbeFailure(CONNECTIONS_SIGN_IN, "invalid-redirect", response.status) from None
        if ((target.scheme, target.netloc, target.path) != ("https", MAILCOW_TLS_NAME, "/oauth/authorize")
                or target.fragment or query.get("scope") != ["profile"]
                or query.get("redirect_uri") != [f"https://{ISSUER}/callback"]
                or query.get("code_challenge_method") != ["S256"]):
            raise ProbeFailure(CONNECTIONS_SIGN_IN, "invalid-redirect", response.status)
    with https_response(HOLDER_PASSKEYS, ISSUER, context, "GET", "/passkeys",
                        headers={"Accept": "text/html"}) as response:
        if response.status != (403 if sending else 404):
            raise ProbeFailure(HOLDER_PASSKEYS, "http-status", response.status)
    with https_response(SEND_REVIEW_LANDING, ISSUER, context, "GET", "/send-review",
                        headers={"Accept": "text/html"}) as response:
        if response.status != (200 if sending else 404):
            raise ProbeFailure(SEND_REVIEW_LANDING, "http-status", response.status)


def check_plan(plan, *, enabled, provider_does_not_file_sent=False, host=SUBMISSION_HOST):
    expected = {
        "enabled": enabled,
        "host": host if enabled else "",
        "providerDoesNotFileSent": provider_does_not_file_sent,
    }
    sending = plan.get("approvedSending")
    require(plan.get("connectionsUrl") == f"https://{ISSUER}{CONNECTIONS}" and sending == expected
            and type(sending["enabled"]) is bool and type(sending["providerDoesNotFileSent"]) is bool,
            "report the issuer's exact connections URL and effective approved-sending choice")


def check_mounts(snapshot, project, *, enabled):
    names = approval_volumes(project)
    for container in snapshot.containers.values():
        mounts = [json.loads(mount) for mount in container.mounts]
        approval_mounts = [mount for mount in mounts if mount.get("Name") in names.values()]
        expected = set(names.values()) if enabled and container.service == "ponsonby" else set()
        require({mount["Name"] for mount in approval_mounts} == expected
                and len(approval_mounts) == len(expected)
                and all(mount["Type"] == "volume" and mount["RW"] is True for mount in approval_mounts),
                "attach each writable external approval volume once and only to the enabled reader")


def check_enabled_services(login, fixture, snapshot, recipe, project, *, host=SUBMISSION_HOST):
    names = approval_volumes(project)
    declared = {key: volume for key, volume in recipe["volumes"].items() if volume.get("name") in names.values()}
    require({row["name"] for row in declared.values()} == set(names.values()) and len(declared) == len(names)
            and all(row.get("external") is True for row in declared.values()),
            "declare both dedicated approval stores as external Compose volumes")
    for role, service in recipe["services"].items():
        mounted = {mount.get("source") for mount in service.get("volumes", ())}
        require(mounted.intersection(declared) == (set(declared) if role == "ponsonby" else set()),
                "keep approval mounts out of all other Compose roles, including the offline owner")
    check_mounts(snapshot, project, enabled=True)
    reader_id, reader = next((identity, row) for identity, row in snapshot.containers.items()
                             if row.service == "ponsonby")
    relay_id, relay = next((identity, row) for identity, row in snapshot.containers.items()
                           if row.service == "mail-link")
    reader_args, relay_args = [json.loads(line) for line in run(login.command(
        "docker", "inspect", "--format", "{{json .Config.Cmd}}", reader_id, relay_id,
    ), "read the real reader and relay commands").splitlines()]
    mounts = {mount["Name"]: mount["Destination"] for mount in (json.loads(row) for row in reader.mounts)
              if mount.get("Name") in names.values()}
    reader_options = ["--approved-sending", *(mounts[name] for name in names.values())]
    require("--approved-sending" in reader_args and "--provider-does-not-file-sent" in reader_args,
            "enable the reader with the reviewed separate Sent filing choice")
    opt_in = reader_args.index("--approved-sending")
    require(reader_args[opt_in:opt_in + len(reader_options)] == reader_options,
            "run the reader with both exact volume paths and the reviewed separate Sent filing choice")
    require(relay_args == ["mail-link", RELAY_SOCKET_DIRECTORY, "--submission", host, "465"],
            "run the real relay with the reviewed private submission host on implicit TLS port 465")
    relay_networks = json.loads(run(login.command(
        "docker", "inspect", "--format", "{{json .NetworkSettings.Networks}}", relay_id,
    ), "read the running relay network attachments"))
    bridge_id = run(login.command("docker", "network", "inspect", "--format", "{{.Id}}", fixture.mail_network),
                    "identify the fixture mail bridge").decode("ascii").strip()
    require(set(relay_networks) == {fixture.mail_network}
            and relay_networks[fixture.mail_network].get("NetworkID") == bridge_id,
            "keep the installed relay attached only to the exact private mail bridge")
    relay_mounts = [mount for mount in (json.loads(row) for row in relay.mounts)
                    if mount["Destination"] == RELAY_SOCKET_DIRECTORY and mount["Type"] == "volume"]
    require(len(relay_mounts) == 1, "find the installed relay socket inside its private Docker volume")
    relay_volume = relay_mounts[0]["Name"]
    relay_root = Path(relay_mounts[0]["Source"])
    require(relay_root.is_absolute() and relay_root.name == "_data"
            and relay_root.parent.name == relay_volume, "verify the exact private relay volume path")
    require(any(mount.get("Name") == relay_volume and mount["Destination"] == RELAY_SOCKET_DIRECTORY
                and mount["RW"] is False for mount in (json.loads(row) for row in reader.mounts)),
            "use the same relay volume as the reader with read-only access")
    # The relay authenticates the client UID. The Python peer receives only the public fixture CA.
    receipt = run(login.command(
        "docker", "run", "--rm", "--interactive", "--pull=never", "--network=none", "--read-only",
        "--cap-drop=ALL", "--security-opt=no-new-privileges", "--log-driver=none", "--user", "62070:62070",
        "--label", fixture.cleanup_label, "--label", f"com.docker.compose.project={project}",
        "--mount", f"type=volume,src={relay_volume},dst={RELAY_SOCKET_DIRECTORY},readonly,volume-nocopy",
        "--entrypoint", "python3", fixture.peer_image, "-I", "-B", "-c", SUBMISSION_TLS_PROBE,
        f"{RELAY_SOCKET_DIRECTORY}/submission.sock", MAILCOW_TLS_NAME,
    ), "verify implicit TLS through the actual submission socket as the packaged reader UID",
        data=Path(fixture.ca).read_bytes(), timeout=15)
    require(receipt == b"submission TLS verified\n", "read the exact successful submission TLS receipt")
    refuse_unrelated_socket_role(login, fixture, relay.image, relay_volume, RELAY_SOCKET_DIRECTORY)


def approval_store_roots(login, project):
    volumes = approval_volumes(project)
    output = run(login.command("docker", "volume", "inspect", *volumes.values()),
                 "inspect the two dedicated approval stores independently")
    rows = {row["Name"]: row for row in json.loads(output)}
    require(set(rows) == set(volumes.values()), "inspect both and only the named approval stores")
    roots = {}
    for role, name in volumes.items():
        row = rows[name]
        root = Path(row["Mountpoint"])
        require(row["Driver"] == "local" and root.is_absolute() and root.name == "_data"
                and root.parent.name == name, "inspect private local Docker approval volume roots")
        roots[role] = root
    identities = run(login.command("sudo", "-n", "/usr/bin/stat", "--format", "%d:%i %u:%g %a", "--", *roots.values()),
                     "read both private approval volume identities")
    lines = identities.splitlines()
    require(len(lines) == len(set(lines)) == 2 and all(line.endswith(b" 62070:62070 700") for line in lines),
            "keep the approval state and anchor as distinct private reader-owned directories")
    return roots, identities


def approval_store_contents(login, roots):
    files = [root / APPROVAL_STORES[role] for role, root in roots.items()]
    return run(login.command("sudo", "-n", "/usr/bin/sha256sum", "--", *files),
               "read fingerprints of the retained approval ledger and anchor key")


def decline_submission_safety(login, binary, directory, options, recovery, private_values):
    forbidden = recovery.private_output() + (SENDING_QUESTION, SIGN_IN_QUESTION, "Apply this upgrade?")
    forbidden += tuple(value.decode("ascii") for value in private_values)
    with terminal(login, binary, "upgrade", "--directory", directory, *options, forbidden_output=forbidden) as session:
        backup = session.expect(
            r"(?s)Choose a backup.*?([0-9]+)[.)][^\n]*Encrypted age archive.*?Choose a number[^\n]*:\s*$",
            "offer an encrypted archive for explicitly enabled sending",
        )
        session.answer(backup[1])
        session.expect(r"(?s)Encrypted backup file.*?[>:]\s*$", "request the encrypted archive destination")
        session.answer(str(recovery.backup))
        session.expect(r"(?s)Recovery identity file.*?[>:]\s*$", "request the separate recovery identity")
        session.answer(str(recovery.identity))
        session.expect(
            r"(?s)Confirm Mailcow submission safety\?.*?1[.)][^\n]*\bNo\b"
            r".*?2[.)][^\n]*I verified both requirements.*?Choose a number[^\n]*:\s*$",
            "require a separate explicit submission safety confirmation with No first",
        )
        session.answer("")
        session.finish(successful=False)


def exercise_sending_switch(login, fixture, binary, upgrade_binary, directory, project, image, services,
                            enable_backup, repair_backup, disable_backup, private_values, *, compose, check_backup):
    def command(operation, *options, expected, stage, recovery=None):
        return upgrade_command(login, binary, directory, operation, *options,
                               *(recovery.options() if recovery else ()), expected=expected, stage=stage,
                               timeout=150 if operation == "apply" else 30,
                               private_values=private_values,
                               private_identities=(recovery.identity,) if recovery else ())

    def plan_change(options, recovery, *, stage):
        return reviewed_plan(login, binary, directory, project, image, image, services,
                             *options, *(recovery.options() if recovery else ()), stage=stage,
                             private_identities=(recovery.identity,) if recovery else (), private_values=private_values)

    def verify_encrypted_review(plan, recovery):
        require(plan.get("requiresEncryptedBackup") is True
                and plan.get("encryptedBackup") == recovery.plan_fields()
                and plan.get("downtime") is True,
                "bind the same-image change to reviewed encrypted recovery and downtime")

    def apply(plan, options, backup, snapshot, *, stage):
        records = command("apply", "--approve", plan["approval"], *options, expected="verified",
                          stage=stage, recovery=backup)
        require([row.get("backup") for row in records if row["status"] == "backedUp"] == [str(backup.backup)]
                and records[-1].get("image") == image,
                "reach verified on the same image after writing the encrypted backup")
        check_backup(backup, snapshot)

    gateway = fixture.mail_gateway
    unrelated_gateway = "172.21.94.1" if gateway != "172.21.94.1" else "172.21.94.2"
    submission = ("--submission-host", SUBMISSION_HOST)
    enable = (*submission, "--provider-does-not-file-sent")
    disable = ("--submission-host", "off")
    before = project_snapshot(login, directory, project)
    off, = command("plan", expected="current", stage="review the default-off sending choice")
    check_plan(off, enabled=False)
    verify_connections(login, sending=False, phase="before approved sending")
    check_mounts(before, project, enabled=False)
    docker = lambda *args: login.command("docker", *args)
    require(not existing_approval_volumes(project, docker), "leave both approval volumes absent while sending is off")

    preview = plan_change(enable, None, stage="preview enabling with no encrypted backup selected")
    check_plan(preview, enabled=True, provider_does_not_file_sent=True)
    require(preview.get("requiresEncryptedBackup") is True, "require encryption for the reviewed sending change")
    command("apply", "--approve", preview["approval"], *enable, expected="error",
            stage="refuse an otherwise matching apply without encryption")
    for invalid in (("--provider-does-not-file-sent",), (*disable, "--provider-does-not-file-sent"),
                    ("--submission-host", "Postfix-Mailcow"), ("--submission-host", "postfix-mailcow:465"),
                    ("--submission-host", "127.0.0.1"), ("--submission-host", unrelated_gateway)):
        command("plan", *invalid, expected="error", stage="refuse an invalid approved-sending choice")

    missing_route = ("--submission-host", "missing-submission.invalid")
    missing_plan = plan_change(missing_route, enable_backup, stage="review a proposed private route that will not resolve")
    missing_result = command("apply", "--approve", missing_plan["approval"], *missing_route, recovery=enable_backup,
                             expected="error", stage="refuse to enable sending without a reachable submission route")
    outcome = missing_result[-1]
    require(outcome.get("preflight") == "submission",
            f"classify the unavailable submission route as a submission preflight failure ({error_outcome(outcome)})")
    require(not any(record["status"] in ("stopping", "backedUp", "installed") for record in missing_result)
            and project_snapshot(login, directory, project) == before and not enable_backup.backup.exists()
            and not existing_approval_volumes(project, docker),
            "refuse a missing route before stopping services, writing a backup or provisioning approval stores")

    plan = plan_change(enable, enable_backup, stage="review the sending opt-in for the adopted direct project")
    check_plan(plan, enabled=True, provider_does_not_file_sent=True)
    verify_encrypted_review(plan, enable_backup)
    without_filing = plan_change(submission, enable_backup, stage="review sending without the separate Sent copy")
    check_plan(without_filing, enabled=True)
    require(plan["approval"] != without_filing["approval"], "bind the Sent filing choice to the plan approval")
    command("apply", "--approve", plan["approval"], *submission, recovery=enable_backup, expected="error",
            stage="reject an approval replayed with the changed Sent filing choice")
    require(project_snapshot(login, directory, project) == before and not enable_backup.backup.exists()
            and not existing_approval_volumes(project, docker),
            "refuse mismatched and unencrypted changes before downtime, file writes or approval provisioning")

    decline_submission_safety(login, binary, directory, enable, enable_backup, private_values)
    require(project_snapshot(login, directory, project) == before and not enable_backup.backup.exists()
            and not existing_approval_volumes(project, docker),
            "keep the project unchanged when the operator declines the separate submission safety question")
    require_submission_handshakes(Path(fixture.observations), 2)
    apply(plan, enable, enable_backup, before, stage="enable approved sending on the same direct image")
    require_submission_handshakes(Path(fixture.observations), 4)
    active = project_snapshot(login, directory, project)
    check_enabled_services(login, fixture, active, compose(), project)
    verify_connections(login, sending=True, phase="with approved sending enabled")
    roots, root_identities = approval_store_roots(login, project)
    approval_fingerprints = approval_store_contents(login, roots)
    current, = command("plan", expected="current", stage="retain the installed sending choice when options are omitted")
    check_plan(current, enabled=True, provider_does_not_file_sent=True)
    check_submission_discovery(current, choice_required=False, suggested_host=fixture.mail_gateway)

    require_submission_handshakes(Path(fixture.observations), 5)
    operator_submission_report(login, binary, directory, "status")
    require_submission_handshakes(Path(fixture.observations), 5)
    operator_submission_report(login, binary, directory, "doctor")
    require_submission_handshakes(Path(fixture.observations), 6)
    upgrade = reviewed_plan(
        login, upgrade_binary, directory, project, image, fixture.upgrade_image, services, *disable_backup.options(),
        stage="review an image upgrade without changing its saved sending choice",
        private_identities=(disable_backup.identity,), private_values=private_values,
    )
    check_plan(upgrade, enabled=True, provider_does_not_file_sent=True)
    before_repair = compose()
    original_sending = json.loads(b"\n".join(
        line for line in active.files["compose.yaml"][-1].splitlines() if not line.startswith(b"#")
    ))["x-ponsonby-approved-sending"]
    print("Checking the unavailable saved submission alias.", flush=True)
    with missing_submission_alias(login, fixture):
        operator_submission_report(login, binary, directory, "status")
        operator_submission_report(login, binary, directory, "doctor", failure="dns")
        failed = upgrade_command(
            login, upgrade_binary, directory, "apply", "--approve", upgrade["approval"], *disable_backup.options(),
            expected="error", stage="recheck an unchanged saved submission route before upgrade downtime",
            timeout=55, private_identities=(disable_backup.identity,),
            private_values=(*private_values, SUBMISSION_HOST.encode("ascii")),
        )
        require(failed[-1].get("preflight") == "submission" and failed[-1].get("submission") == "dns",
                "report the missing alias as a bounded submission preflight failure")
        require(not any(record["status"] in ("stopping", "backedUp", "installed") for record in failed)
                and project_snapshot(login, directory, project) == active and not disable_backup.backup.exists(),
                "leave active Compose files, running containers and backup untouched when the saved alias breaks")
        require(approval_store_roots(login, project) == (roots, root_identities)
                and approval_store_contents(login, roots) == approval_fingerprints,
                "preserve both approval stores and their contents when an active route becomes unavailable")

        repair = ("--submission-host", gateway, "--provider-does-not-file-sent")
        repaired = plan_change(repair, repair_backup, stage="review repair of the saved alias through the mail gateway")
        check_plan(repaired, enabled=True, provider_does_not_file_sent=True, host=gateway)
        check_submission_discovery(repaired, choice_required=False, suggested_host=gateway)
        verify_encrypted_review(repaired, repair_backup)
        require(repaired["approval"] not in {plan["approval"], upgrade["approval"]},
                "require explicit approval of the repaired route")

        print("Starting the approved private gateway repair.", flush=True)
        apply(repaired, repair, repair_backup, active, stage="repair approved sending while the saved alias is absent")
        require_submission_handshakes(Path(fixture.observations), 2, gateway=True)
        active = project_snapshot(login, directory, project)
        repaired_recipe = compose()
        check_enabled_services(login, fixture, active, repaired_recipe, project, host=gateway)
        require(repaired_recipe["networks"] == before_repair["networks"]
                and repaired_recipe["volumes"] == before_repair["volumes"],
                "preserve exact networks and all volumes while repairing the submission destination")
        require(approval_store_roots(login, project) == (roots, root_identities)
                and approval_store_contents(login, roots) == approval_fingerprints,
                "retain both approval volume identities and contents through the repair")
        saved_recipe = json.loads(b"\n".join(
            line for line in active.files["compose.yaml"][-1].splitlines() if not line.startswith(b"#")
        ))
        require(saved_recipe.get("x-ponsonby-approved-sending") == (original_sending | {"host": gateway}),
                "persist only the updated gateway in the saved approval route")
        current, = command("plan", expected="current", stage="read back the saved gateway after repair")
        check_plan(current, enabled=True, provider_does_not_file_sent=True, host=gateway)
        require_submission_handshakes(Path(fixture.observations), 3, gateway=True)
        operator_submission_report(login, binary, directory, "status", private_host=gateway)
        require_submission_handshakes(Path(fixture.observations), 3, gateway=True)
        operator_submission_report(login, binary, directory, "doctor", private_host=gateway)
        require_submission_handshakes(Path(fixture.observations), 4, gateway=True)
        print("Private gateway repair verified through the installed relay.", flush=True)

    off = plan_change(disable, disable_backup, stage="review disabling approved sending without changing the image")
    check_plan(off, enabled=False)
    verify_encrypted_review(off, disable_backup)
    require(APPROVAL.fullmatch(off["approval"]) and off["approval"] != plan["approval"],
            "require separate approval to disable sending")
    disable_preview = plan_change(disable, None, stage="preview disabling with no encrypted backup selected")
    check_plan(disable_preview, enabled=False)
    require(disable_preview.get("requiresEncryptedBackup") is True, "require encryption to disable approved sending")
    command("apply", "--approve", disable_preview["approval"], *disable, expected="error",
            stage="refuse disabling without encryption")
    require(project_snapshot(login, directory, project) == active and not disable_backup.backup.exists(),
            "refuse disabling without stopping the reader or writing a recovery file")
    apply(off, disable, disable_backup, active, stage="disable approved sending and retain both private stores")
    inactive = project_snapshot(login, directory, project)
    check_mounts(inactive, project, enabled=False)
    verify_connections(login, sending=False, phase="after disabling approved sending")
    disabled, = command("plan", expected="current", stage="retain the saved disabling decision when options are omitted")
    check_plan(disabled, enabled=False)
    check_submission_discovery(disabled, choice_required=False, suggested_host=gateway)
    require(approval_store_roots(login, project) == (roots, root_identities),
            "keep both original store identities when disabling approved sending")
    retained = approval_store_contents(login, roots)

    exercise_direct_diagnosis(login, fixture, image)

    def assert_retained():
        require(approval_store_roots(login, project) == (roots, root_identities)
                and approval_store_contents(login, roots) == retained,
                "restore ordinary mailbox data without replacing or rolling back either approval store")

    return assert_retained


if __name__ == "__main__":
    valid_invocation = len(sys.argv) == 2 and sys.argv[1] in ("on", "off")
    require(valid_invocation, "select the expected approved-sending route state")
    sys.exit(probe_worker(lambda: public_connections(sending=sys.argv[1] == "on"), settle=True))
