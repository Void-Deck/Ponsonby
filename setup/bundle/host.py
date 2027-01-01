# SPDX-License-Identifier: AGPL-3.0-only
"""Shared execution path for the guided terminal and unattended JSON interface."""

from contextlib import nullcontext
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
from first_install.handoff import installation_signals, report_status, run_install
from first_install.stack import SetupError, Stack
from first_install.terminal import Enrollment, install_terminal, read_private_json, unique_object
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


def route(host, *, check_passkeys=None):
    probe = route_probe()
    observed = {}
    if check_passkeys is None:
        check_passkeys = host.chat_passkeys
    origins = [host.chat_passkey_origin] if host.chat_passkeys else []
    probe["doctor_check_route"](observed.__setitem__,
                                (f"https://{host.mcp}/mcp", f"https://{host.issuer}", False),
                                passkey_origins=origins if check_passkeys else None)
    return (observed.get("issuer_metadata") == "issuer_metadata_matches"
            and (not check_passkeys or observed.get("chat_passkeys") == "chat_passkeys_match"))


def options(args):
    if len(args) % 2:
        raise SetupError("Supply a value for every option. See --help.")
    result = dict(zip(args[::2], args[1::2]))
    if len(result) * 2 != len(args) or not all(result.values()):
        raise SetupError("Use each option once with a non-empty value.")
    return result


def execute(command, args):
    if command == "proxy-plan":
        from proxy_plan import plan_proxy
        report_status(**plan_proxy(args, (ROOT / "image").read_text().strip(), check_public_names))
        return 0
    if command in ("restart-plan", "restart-apply", "backup-plan", "backup-apply"):
        from restart import restart
        report_status(**restart(command, args, route))
        return 0
    if command in ("status", "doctor", "settings"):
        from status import inspect_installation
        if args.keys() != {"--directory"}:
            report_status("error", check="installation")
            return 0
        image = (ROOT / "image").read_text().strip()
        report_status(**inspect_installation(args["--directory"], image,
                                             probe_route=route if command == "doctor" else None,
                                             include_settings=command == "settings"))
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
    guided = command in ("terminal-plan", "terminal-install")
    planning = command in ("plan", "terminal-plan")
    terminal = guided or "--limits-file" in args
    if guided:
        expected = set() if planning else {"--approve", "--credentials-file"}
    elif terminal:
        expected = {"--config", "--limits-file"}
        if not planning:
            expected |= {"--approve", "--registration-file", "--credentials-file"}
    else:
        expected = {"plan": {"--config"}, "apply": {"--config", "--approve", "--code-file"}}.get(command)
    if command not in ("plan", "apply", "terminal-plan", "terminal-install") or expected != args.keys():
        raise SetupError("Check the setup command and required options with --help.")

    if guided:
        packet = json.loads(read_settings("-"), object_pairs_hook=unique_object)
        provided = {"config", "limits"} if planning else {"config", "limits", "registration"}
        if not isinstance(packet, dict) or packet.keys() != provided:
            raise SetupError("Could not read the guided installation settings.")
        config = settings(json.dumps(packet["config"]))
        enrollment = Enrollment.parse(packet["limits"])
    else:
        config = settings(read_settings(args["--config"]))
        enrollment = Enrollment.parse(read_private_json(args["--limits-file"])) if terminal else None
    host, plan, reviewed_engine, reviewed_networks = build_plan(config, (ROOT / "image").read_text().strip(), enrollment)
    check_public_names(host)
    if planning:
        report_status(**plan)
        return 0
    if args["--approve"] != plan["approval"]:
        raise SetupError("The settings, installation limits, server or networks differ from the reviewed plan. Review a fresh plan.")

    class ReviewedStack(Stack):
        def check_networks(self):
            networks = super().check_networks()
            if docker_engine_id() != reviewed_engine or networks != reviewed_networks:
                raise SetupError("The server or networks changed after review. Review a fresh plan.")
            return networks

    mcp = f"https://{host.mcp}/mcp"
    issuer = f"https://{host.issuer}"
    if enrollment is None:
        run_install(host, config["ssh"], args["--code-file"], stack_factory=ReviewedStack)
    else:
        credentials = packet["registration"] if guided else read_private_json(args["--registration-file"])
        install_terminal(host, ReviewedStack, enrollment.registration(credentials), args["--credentials-file"])
        if guided:
            print("Services are running. Keep the installation files and private Docker volumes.", flush=True)
            print(f"Assistant credentials file: {args['--credentials-file']}", flush=True)
        else:
            report_status("installed", mcp=mcp, issuer=issuer)
    if not route(host):
        if enrollment is None:
            raise SetupError("Ponsonby is installed. Public sign-in did not verify. Check DNS, certificates and Traefik before connecting. Keep the installation.")
        raise SetupError("Ponsonby is installed. Could not verify both public endpoints. Check DNS, certificates "
                         "and Traefik before connecting. Keep the installation and private credentials file.")
    if guided:
        print("Both public addresses passed the checks.")
        print(f"Add {mcp} in your assistant, choose OAuth and use the client ID and secret from the private file.")
        print("Each mailbox holder then signs in through Mailcow and chooses the permissions to grant.")
    elif enrollment is None:
        report_status("verified", mcp=mcp)
    else:
        report_status("verified", mcp=mcp, issuer=issuer)
    return 0


if __name__ == "__main__":
    mode = sys.argv[1]
    try:
        args = options(sys.argv[2:])
        terminal_install = mode == "terminal-install" or (mode == "apply" and "--limits-file" in args)
        with installation_signals() if terminal_install or mode == "terminal-plan" else nullcontext():
            status = execute(mode, args)
        sys.exit(status)
    except (SetupError, KeyboardInterrupt, OSError, ValueError, KeyError, TypeError) as error:
        if mode in ("status", "doctor"):
            report_status("error", check="installation")
            sys.exit(0)
        if isinstance(error, SetupError):
            message = str(error)
        elif isinstance(error, KeyboardInterrupt):
            message = "Setup was interrupted. Keep any installation files and private credentials."
        else:
            message = "Check the installation settings, private files, Docker access and parent folder."
        if mode.startswith("upgrade-") and not isinstance(error, (SetupError, KeyboardInterrupt)):
            message = "Check the private wizard installation folder, Docker access and available disk space."
        if mode in ("terminal-install", "upgrade-interactive"):
            print(message, file=sys.stderr)
        else:
            report_status("error", message=message, **getattr(error, "outcome", {}))
        sys.exit(1)
