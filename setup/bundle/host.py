# SPDX-License-Identifier: AGPL-3.0-only
"""Shared execution path for the guided terminal and unattended JSON interface."""

import json
from pathlib import Path
import runpy
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
if sys.version_info < (3, 11) or not (ROOT / "image").is_file():
    print(json.dumps({"status": "error", "message": "Use a packaged installer with Python 3.11 or newer."}))
    sys.exit(1)

sys.path[:0] = [str(ROOT), str(ROOT / "deploy")]

from discovery import inspect_host, docker_engine_id
from first_install.handoff import report_status, run_install
from first_install.stack import SetupError, Stack
from plan import build_plan, read_settings, settings


def route_probe():
    # Reuse the existing pinned-target, no-redirect checks. The upgrade
    # launcher's fragments are loaded only from the private bundled tree.
    common = runpy.run_path(str(ROOT / "deploy/install-project.py"), init_globals={"sys": sys})
    return runpy.run_path(str(ROOT / "deploy/doctor-route.py"), init_globals=common)


def check_public_names(host):
    probe = route_probe()
    for role, name in (("assistant", host.mcp), ("sign-in", host.issuer)):
        try:
            address = probe["doctor_https_address"](f"https://{name}", origin_only=True)
            probe["doctor_resolve_public"](address)
        except (ValueError, OSError, subprocess.SubprocessError):
            raise SetupError(
                f"Check DNS for the {role} name. It must resolve only to public addresses from this server."
            ) from None


def route(host):
    probe = route_probe()
    observed = {}
    probe["doctor_check_route"](observed.__setitem__,
                                (f"https://{host.mcp}/mcp", f"https://{host.issuer}", False))
    return observed.get("issuer_metadata") == "issuer_metadata_matches"


def options(args):
    if len(args) % 2:
        raise SetupError("Supply a value for every option. See --help.")
    result = dict(zip(args[::2], args[1::2]))
    if len(result) * 2 != len(args) or not all(result.values()):
        raise SetupError("Use each option once with a non-empty value.")
    return result


def execute(command, args):
    if command in ("status", "doctor"):
        from status import inspect_installation
        if args.keys() != {"--directory"}:
            report_status("error", check="installation")
            return 0
        image = (ROOT / "image").read_text().strip()
        report_status(**inspect_installation(args["--directory"], image, route if command == "doctor" else None))
        return 0
    if command in ("upgrade-plan", "upgrade-interactive", "upgrade-apply", "upgrade-verify-backup"):
        from upgrade import run_upgrade
        return run_upgrade(command, args, (ROOT / "image").read_text().strip(), route)
    if command in ("recover-plan", "recover-apply"):
        from replacement import run_replacement
        return run_replacement(command, args, (ROOT / "image").read_text().strip())
    if command in ("restore-plan", "restore-apply"):
        from restore import run_restore
        return run_restore(command, args)
    if command == "inspect" and not args:
        print(json.dumps(inspect_host()))
        return 0
    expected = {"plan": {"--config"}, "interactive": {"--settings", "--approve"},
                "apply": {"--config", "--approve", "--code-file"}}
    if expected.get(command) != args.keys():
        raise SetupError("Check the setup command and required options with --help.")
    data = args["--settings"] if command == "interactive" else read_settings(args["--config"])
    config = settings(data)
    host, plan, reviewed_engine, reviewed_networks = build_plan(config, (ROOT / "image").read_text().strip())
    try:
        check_public_names(host)
    except SetupError as problem:
        if command != "interactive":
            raise
        # Only this pre-listener failure can return to the guided review.
        print(problem, file=sys.stderr)
        return 3
    if command == "plan":
        print(json.dumps(plan))
        return 0
    if args["--approve"] != plan["approval"]:
        raise SetupError("The settings, server or networks differ from the reviewed plan. Review a fresh plan.")

    class ReviewedStack(Stack):
        def check_networks(self):
            networks = super().check_networks()
            if docker_engine_id() != reviewed_engine or networks != reviewed_networks:
                raise SetupError("The server or networks changed while setup was open. Review a fresh plan.")
            return networks

    run_install(host, config["ssh"], args.get("--code-file"), stack_factory=ReviewedStack)
    if command == "interactive" and config["ssh"]:
        print("You can close the SSH tunnel now.")
    if not route(host):
        raise SetupError("Ponsonby is installed. Public sign-in did not verify. Check DNS, certificates and Traefik before connecting. Keep the installation.")
    if command == "apply":
        report_status("verified", mcp=f"https://{host.mcp}/mcp")
    else:
        print("Both public addresses passed the sign-in checks.")
        print(f"Connect to https://{host.mcp}/mcp with OAuth and approve access in your browser.")
    return 0


if __name__ == "__main__":
    mode = sys.argv[1]
    try:
        sys.exit(execute(mode, options(sys.argv[2:])))
    except (SetupError, KeyboardInterrupt, OSError, ValueError, KeyError, TypeError) as error:
        if mode in ("status", "doctor"):
            report_status("error", check="installation")
            sys.exit(0)
        if isinstance(error, SetupError):
            message = str(error)
        elif isinstance(error, KeyboardInterrupt):
            message = "Setup was interrupted. Keep any installation files."
        else:
            message = "Check the settings file, Docker access, parent folder and availability of local port 8766."
        if mode.startswith("upgrade-") and not isinstance(error, (SetupError, KeyboardInterrupt)):
            message = "Check the private wizard installation folder, Docker access and available disk space."
        if mode in ("interactive", "upgrade-interactive"):
            print(message, file=sys.stderr)
        else:
            report_status("error", message=message, **getattr(error, "outcome", {}))
        sys.exit(1)
