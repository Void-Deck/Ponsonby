# SPDX-License-Identifier: AGPL-3.0-only
"""Run a digest-bound private upgrade on an existing direct HTTPS installation."""

import argparse
import fcntl
import hashlib
import json
import os
import re
from pathlib import Path
import stat
import subprocess
import sys

import deployment
import direct_install as records
import direct_layout as layout
import installed_probes as probes


ROLES = ("mcp", "sign-in", "ponsonby", "mail-link")
EXPECTED_ROUTE = {
    "public_challenge": "expected_challenge",
    "resource_metadata": "resource_metadata_matches",
    "issuer_metadata": "issuer_metadata_matches",
}


def require(condition):
    if not condition:
        raise ValueError


def encoded(model):
    return (json.dumps(model, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def route_check(identity, checks):
    observed = {}
    deployment.doctor_check_route(observed.__setitem__, identity)
    checks.update(observed)
    require(observed == EXPECTED_ROUTE)


def inspect(kind, identifier):
    result, = json.loads(probes.docker_output(kind, "inspect", identifier),
                         object_pairs_hook=deployment.unique_metadata_fields)
    return result


def container_state(member):
    container = inspect("container", member["id"])
    require(container["Id"] == member["id"])
    return container["State"]


def resources(model):
    """Keep the original bridge IDs and Docker volume creation identities across retries."""
    identities = {}
    for key, metadata in model["volumes"].items():
        name = metadata["name"]
        volume = inspect("volume", name)
        require(volume["Name"] == name and volume["Driver"] == "local" and volume["Scope"] == "local"
                and not volume["Options"] and volume["CreatedAt"]
                and volume["Labels"]["com.docker.compose.project"] == model["name"]
                and volume["Labels"]["com.docker.compose.volume"] == key)
        identities[key] = [name, volume["CreatedAt"]]
    for key, metadata in model["networks"].items():
        bridge = inspect("network", metadata["name"])
        require(bridge["Name"] == metadata["name"] and bridge["Driver"] == "bridge" and bridge["Id"])
        identities[key] = bridge["Id"]
    return hashlib.sha256(encoded(identities)).hexdigest()


class Project:
    def __init__(self, directory, previous, candidate, override, checks, *, pending, rollback):
        self.directory = directory
        self.previous = previous
        self.candidate = candidate
        self.override = override
        self.checks = checks
        self.resume_upgrade = pending and not rollback
        self.previous_relay = None
        self.started_relay = None
        self.previous_pin = previous["services"]["owner"]["image"]
        self.pin = candidate["services"]["owner"]["image"]
        self.recovering = rollback
        self.started_ingress = False
        self.env = probes.docker_env()
        self.identities = resources(previous)
        self.active = records.read_record(directory / records.ACTIVE)
        self.route_digest = None
        self.command = ["docker", "compose", "--env-file", "/dev/null", "--project-directory",
                        str(directory), "--project-name", previous["name"], "-f", str(directory / records.ACTIVE)]
        if override is not None:
            self.command.extend(("-f", str(directory / "compose.override.yaml")))

    def bind(self, previous, candidate, active):
        self.previous_bytes = previous
        self.candidate_bytes = candidate
        self.active = active

    def recheck(self):
        require(records.read_record(self.directory / records.ACTIVE) == self.active)
        require(deployment.read_mcp_address_override(self.directory) == self.override)
        require(self.identities == resources(self.previous))

    def inventory(self, *, resuming, reference=None):
        project = self.previous["name"]
        members = deployment.installed_project_containers(
            self.env, ["--filter", f"label=com.docker.compose.project={project}"], self.directory,
            project, set(ROLES), has_address_override=self.override is not None, reject_other_directories=True,
        )
        if not resuming:
            require(set(members) == set(ROLES) and reference is not None)
        allowed = {self.previous_pin, self.pin} if resuming else {reference}
        for member in members.values():
            require(member["configured_image"] in allowed)
        deployment.check_mcp_frontend(
            self.candidate, self.env, override_address=self.override, installed_directory=self.directory,
            resuming=resuming,
        )
        return members

    def compose(self, *args):
        self.recheck()
        subprocess.run([*self.command, *args], env=self.env, cwd=self.directory, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=180)

    def previous_identity(self):
        self.recheck()
        self.inventory(resuming=False, reference=self.previous_pin)
        return probes.direct_doctor(self.previous, True)["route"]

    def verify_previous(self):
        identity = self.previous_identity()
        require(hashlib.sha256(encoded(identity)).hexdigest() == self.route_digest)
        route_check(identity, {})
        self.recheck()

    def preflight(self):
        self.verify_previous()
        self.checks["stage"] = "image"
        subprocess.run(["docker", "pull", "--platform", "linux/amd64", self.pin], env=self.env,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       check=True, timeout=600)
        self.checks["stage"] = "enrollment"
        self.previous_relay = probes.verify_direct_candidate(self.candidate, self.previous)
        self.verify_candidate_route()
        self.recheck()

    def verify_candidate_route(self):
        self.verify_saved_route(self.candidate)

    def verify_saved_route(self, model):
        route = probes.direct_candidate_route(model)
        require(hashlib.sha256(encoded(route)).hexdigest() == self.route_digest)

    def verify_remaining_relay(self, members):
        # A retry may find the original services, a partially drained project
        # or only the newly started relay. A prior attempt cannot qualify it.
        require(all(member["status"] in ("running", "created", "exited") for member in members.values()))
        running = {role: member["id"] for role, member in members.items() if member["status"] == "running"}
        if "mail-link" not in running:
            # Compose can stop the relay before it finishes stopping the reader.
            return
        reference = members["mail-link"]["configured_image"]
        live = self.previous if reference == self.previous_pin else self.candidate
        proof = probes.verify_direct_candidate(self.candidate, live, running_ids=running)
        probes.verify_direct_relay(live, proof, running.keys())

    def drain(self):
        members = self.inventory(resuming=True)
        references = {member["configured_image"] for member in members.values()}
        images = {reference: probes.direct_image_id(reference) for reference in references}
        for member in members.values():
            require(member["image_id"] == images[member["configured_image"]])
        if self.resume_upgrade:
            self.checks["stage"] = "enrollment"
            self.verify_remaining_relay(members)
        elif self.previous_relay is not None:
            probes.verify_direct_relay(self.previous, self.previous_relay, ROLES)
        self.checks["stage"] = "drain"
        # Docker retains the exit code on a repeated stop. Explicit recovery
        # can admit only a failed container whose state was already stationary.
        stopped = {}
        if self.recovering:
            for role, member in members.items():
                if member["status"] == "exited":
                    prior = container_state(member)
                    require(prior["Running"] is False and prior["Status"] == "exited")
                    stopped[role] = prior
        groups = (("mcp", "sign-in"), ("ponsonby",), ("mail-link",))
        for group in groups:
            self.compose("stop", "--timeout", "45", *group)
            for role in group:
                if role in members:
                    state = container_state(members[role])
                    require(state["Running"] is False and state["Status"] in ("exited", "created"))
                    bad_exit = state["ExitCode"] != 0
                    if state["OOMKilled"] is not False or bad_exit:
                        require(role in stopped and stopped[role] == state)

    def up(self, *roles):
        self.compose("up", "--detach", "--no-build", "--pull", "never",
                     "--wait", "--wait-timeout", "90", *roles)

    def start_rust(self):
        self.active = self.candidate_bytes
        self.checks["stage"] = "relay"
        self.up("mail-link")
        self.started_relay = probes.verify_direct_candidate(self.candidate, self.candidate)
        self.verify_candidate_route()
        probes.verify_direct_relay(self.candidate, self.started_relay, {"mail-link"})
        self.checks["stage"] = "startup"
        # Keep the relay that just passed both provider checks. Wait for
        # the reader to become healthy before exposing either proxy.
        self.up("--no-deps", "ponsonby")
        probes.verify_direct_relay(self.candidate, self.started_relay, {"mail-link", "ponsonby"})
        self.started_ingress = True
        self.up("--no-deps", "mcp", "sign-in")

    def verify_rollback_target(self):
        self.recheck()
        probes.verify_direct_enrollment(self.previous)
        self.verify_saved_route(self.previous)
        self.recheck()

    def start_previous(self):
        self.active = self.previous_bytes
        self.checks["stage"] = "rollback"
        self.verify_rollback_target()
        self.started_ingress = True
        self.up(*ROLES)

    def close_unverified_ingress(self):
        if self.started_ingress:
            try:
                self.compose("stop", "--timeout", "45", "mcp", "sign-in")
                members = self.inventory(resuming=True)
                require(all(members[role]["status"] in ("exited", "created")
                            for role in ("mcp", "sign-in") if role in members))
            except probes.PROBE_ERRORS:
                self.checks["stage"] = "ingress recovery"

    def verify_rust(self):
        self.checks["stage"] = "route"
        self.diagnose(True)
        if self.started_relay is not None:
            probes.verify_direct_relay(self.candidate, self.started_relay, ROLES)

    def diagnose(self, check_route):
        self.recheck()
        self.inventory(resuming=False, reference=self.pin)
        state = probes.direct_doctor(self.candidate, check_route)
        self.checks.update(services="services_ready", backend="backend_socket_ready")
        key = (state["listEnabled"], state["plainTextBody"])
        self.checks["grant"] = {
            (True, True): "inbox_list_and_body_allowed",
            (True, False): "inbox_list_allowed",
            (False, True): "inbox_body_allowed",
            (False, False): "inbox_access_disabled",
        }[key]
        if check_route:
            if hashlib.sha256(encoded(state["route"])).hexdigest() != self.route_digest:
                self.checks["public_challenge"] = "route_identity_unavailable"
                raise ValueError
            route_check(state["route"], self.checks)
        self.recheck()


def definition_content(record, fingerprint):
    _, _, content = record.split(b"\n", 2)
    require(deployment.mark_release(content, fingerprint) == record)
    return content


def rust_definition(record, rust_layout):
    content = definition_content(record, rust_layout)
    model = json.loads(content, object_pairs_hook=deployment.unique_metadata_fields)
    require(encoded(model) == content)
    receipt = model.pop("x-ponsonby-upgrade")
    require(receipt.keys() == {"resources", "previous", "override", "route"})
    for field in ("resources", "previous", "route"):
        require(re.fullmatch("[0-9a-f]{64}", receipt[field]))
    return model, receipt


def render_previous(previous, digest, rust_layout, templates, override):
    old, receipt = rust_definition(previous, rust_layout)
    connection = old["services"]["mcp"]["networks"]["mcp-clients"]
    if receipt["override"] is None:
        # An unrecorded override can only repeat the address in the base.
        require("ipv4_address" in connection)
    else:
        require(receipt["override"] == override)
    new = layout.render_rust_upgrade(old, override, digest, ["docker", "compose"], templates)
    # Inspect the effective old network at every live check, including rollback.
    # Keep the authenticated bytes untouched for recovery and same-image calls.
    if override is not None:
        connection.setdefault("ipv4_address", override)
    return old, new, receipt


def operate(args, digest, rust_layout, templates, checks):
    require(args.output_dir.is_absolute())
    directory = deployment.trusted_output_path(args.output_dir)
    require(directory == directory.resolve(strict=True) and "," not in str(directory)
            and all(ord(ch) >= 32 and ord(ch) != 127 for ch in str(directory)))
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        require(info.st_uid == os.geteuid() and not info.st_mode & 0o022)
        fcntl.flock(descriptor, (fcntl.LOCK_SH if args.doctor else fcntl.LOCK_EX) | fcntl.LOCK_NB)
        checks.update(project="project_readable", stage="layout")
        active = records.read_record(directory / records.ACTIVE)
        pending = os.path.lexists(directory / records.INTENT)
        require(pending or not os.path.lexists(directory / records.RETAINED_BACKUP))
        if args.revoke_sessions:
            require(not pending)
        if args.doctor and pending:
            checks["upgrade"] = "upgrade_pending"
            raise ValueError

        recovery = pending or args.rollback
        if recovery:
            sealed = records.read_record(directory / records.INTENT) if pending else active
            sealed_model, sealed_receipt = rust_definition(sealed, rust_layout)
            require(sealed_model["services"]["owner"]["image"] == layout.BASE_IMAGE + digest)
            predecessor = sealed_receipt["previous"]
            if (pending and active.startswith(f"# Ponsonby layout {rust_layout}\n".encode())
                    and hashlib.sha256(active).hexdigest() == predecessor):
                previous = active
            else:
                previous = records.read_record(directory / records.BACKUP)
                require(hashlib.sha256(previous).hexdigest() == predecessor)
        else:
            previous = active
        override = deployment.read_mcp_address_override(directory)
        recorded_override = sealed_receipt["override"] if recovery else override
        require(recorded_override is None or recorded_override == override)
        old, new, previous_receipt = render_previous(
            previous, digest, rust_layout, templates, override,
        )
        same_release = old["services"]["owner"]["image"] == new["services"]["owner"]["image"]
        if args.doctor or args.revoke_sessions:
            require(same_release)
        if recovery:
            require(not same_release)
        checks.update(layout="layout_matches", stage="docker")
        project = Project(directory, old, new, override, checks, pending=pending, rollback=args.rollback)
        checks.update(docker="docker_available", volumes="volumes_present", stage="layout")
        require(previous_receipt["resources"] == project.identities)
        project.route_digest = previous_receipt["route"]

        # Bind both recovery files to this installation, even if a name is reused.
        if same_release:
            candidate = previous
        else:
            new["x-ponsonby-upgrade"] = {
                "resources": project.identities,
                "previous": hashlib.sha256(previous).hexdigest(),
                "override": recorded_override,
                "route": project.route_digest,
            }
            candidate = deployment.mark_release(encoded(new), rust_layout)
        require(active in (previous, candidate))
        project.bind(previous, candidate, active)
        if recovery:
            require(sealed == candidate)
        if same_release:
            require(active == candidate)
        if args.revoke_sessions:
            project.recheck()
            probes.revoke_direct_sessions(new)
            project.recheck()
            return
        if args.doctor:
            checks.update(upgrade="no_upgrade_pending", stage="services")
            project.diagnose(args.check_route)
            return
        if same_release:
            project.verify_rust()
            return
        checks["stage"] = "services"
        # Require the exact rollback image before stopping any running application.
        probes.direct_image_id(project.previous_pin)
        if args.rollback:
            checks["stage"] = "rollback"
            project.verify_rollback_target()
        if not args.rollback and pending:
            project.verify_candidate_route()
        retained_backup_digest = previous_receipt["previous"]
        try:
            records.switch(directory, previous, candidate, project, rollback=args.rollback,
                           retained_backup_digest=retained_backup_digest)
        except probes.PROBE_ERRORS:
            project.close_unverified_ingress()
            raise
    finally:
        os.close(descriptor)


FAILURES = {
    "project": ("project", "project_unavailable"),
    "layout": ("layout", "layout_invalid"),
    "docker": ("volumes", "volumes_missing"),
    "services": ("services", "services_not_ready"),
}


def report(checks, as_json):
    rows = []
    for name, label in deployment.DOCTOR_STAGES.items():
        reason = checks.get(name, "prerequisite_unavailable")
        status, action = deployment.DOCTOR_RESULTS[reason]
        rows.append(dict(stage=name, status=status, reason=reason, action=action))
        if not as_json:
            print(f"{label} [{status}] {action}")
    if as_json:
        print(json.dumps(dict(schemaVersion=1, checks=rows)))


def main(digest, rust_layout, templates):
    parser = argparse.ArgumentParser(
        prog="ponsonby-install.sh", allow_abbrev=False,
        description="Check or switch an existing direct HTTPS installation.",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--upgrade", action="store_true", help="Upgrade an enrolled direct HTTPS project.")
    mode.add_argument("--rollback", action="store_true", help="Restore the verified previous release on current data.")
    mode.add_argument("--doctor", action="store_true", help="Check the installed Rust project without switching.")
    mode.add_argument("--revoke-sessions", action="store_true", help="Revoke all linked sessions and pending sign-ins.")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--check-route", action="store_true", help="Also check public HTTPS discovery.")
    args = parser.parse_args()
    if not args.doctor and (args.json or args.check_route):
        parser.error("--json and --check-route require --doctor.")
    checks = dict(stage="project", mail_tls="mail_tls_not_tested", imap_auth="imap_auth_not_tested",
                  hosted_client="hosted_client_not_tested")
    if not args.check_route:
        checks.update(dict.fromkeys(EXPECTED_ROUTE, "route_not_requested"))
    try:
        operate(args, digest, rust_layout, templates, checks)
    except (*probes.PROBE_ERRORS, deployment.UpgradeError):
        if args.doctor:
            if not any(deployment.DOCTOR_RESULTS[code][0] == "failed" for key, code in checks.items() if key != "stage"):
                key, code = FAILURES[checks["stage"]]
                checks[key] = code
            report(checks, args.json)
        elif args.revoke_sessions:
            print("Session revocation could not be confirmed. Treat access as active until verified.", file=sys.stderr)
        elif checks["stage"] == "ingress recovery":
            print("Ponsonby could not confirm that ingress stopped. Withdraw the public routes before retrying. "
                  "Keep the project and recovery files.", file=sys.stderr)
        else:
            print(f"Ponsonby stopped during {checks['stage']}. Keep the project and recovery files. "
                  "Use the matching installer to retry or roll back.", file=sys.stderr)
        return 1
    if args.doctor:
        report(checks, args.json)
    elif args.revoke_sessions:
        print("Revoked all linked sessions and pending sign-ins. Reconnect and approve access again.")
    elif args.rollback:
        print("The previous Rust release was restored on current data.")
    else:
        print("Ponsonby and the public route passed. Check access in the connected client.")
    return 0
