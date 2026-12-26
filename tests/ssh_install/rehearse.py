"""Rehearse the packaged Linux first installation over SSH with private peers."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
from enrollment import enroll_chrome, enroll_http, wait_for_setup
from ssh_session import (
    OUTPUT_LIMIT, SETUP_URL, SSH_ALIAS, RehearsalError, forward,
    operator, require, run, running, terminal,
)

SERVICES = {"ponsonby", "mail-link", "mcp", "sign-in"}
MCP = "mcp.example.org"
ISSUER = "login.example.org"
IMAGE_ID = re.compile(r"sha256:[a-f0-9]{64}")
PROJECT = re.compile(r"[a-z0-9][a-z0-9_-]*")
CODE = r"[A-Za-z0-9_-]{32}"


def disposable_runner():
    require(os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("RUNNER_OS") == "Linux"
            and os.environ.get("RUNNER_ARCH") == "X64"
            and os.getuid() != 0,
            "use a disposable GitHub-hosted Linux x64 runner")
    require('VERSION_ID="24.04"' in Path("/etc/os-release").read_text(),
            "use the Ubuntu 24.04 rehearsal runner")


def project_objects(project):
    require(PROJECT.fullmatch(project), "select a valid fixture project name")
    scope = f"label=com.docker.compose.project={project}"
    found = {}
    for kind, args in (
        ("container", ["ls", "--all", "--quiet", "--no-trunc"]),
        ("volume", ["ls", "--quiet"]),
        ("network", ["ls", "--quiet", "--no-trunc"]),
    ):
        output = run(["docker", kind, *args, "--filter", scope], "list project-owned Docker objects")
        found[kind] = output.decode().splitlines()
    return found


def require_uninstalled(project, directory):
    require(not directory.exists() and not any(project_objects(project).values()),
            "keep project and directory untouched before enrollment")


@contextmanager
def empty_project(project, directory):
    require_uninstalled(project, directory)
    try:
        yield
    finally:
        objects = project_objects(project)
        for kind, names in objects.items():
            if names:
                flags = ["--force"] if kind == "container" else []
                run(["docker", kind, "rm", *flags, *names], "remove fixture project Docker objects")
        require(not any(project_objects(project).values()), "confirm project cleanup")


def check_installation(login, directory, project, image, with_events):
    objects = project_objects(project)
    ids = objects["container"]
    expected = SERVICES | ({"event-delivery"} if with_events else set())
    require(len(ids) == len(expected), "check installed service count")
    fields = ('{{index .Config.Labels "com.docker.compose.service"}} '
              '{{.Image}} {{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}')
    rows = run(["docker", "inspect", "--format", fields, *ids],
               "read scoped running image and health").decode().splitlines()
    services = set()
    for row in rows:
        parts = row.split()
        require(len(parts) == 4, "read each service health check")
        service, actual_image, state, health = parts
        require(actual_image == image and state == "running" and health == "healthy",
                "check pinned candidate and live health for each service")
        services.add(service)
    require(services == expected, "check installed service names")
    compose = directory / "compose.yaml"
    require(compose.is_file(), "find Compose file in the reviewed install directory")
    run(login.command("docker", "compose", "--project-directory", directory, "-f", compose,
                      "--project-name", project, "run", "--rm", "--no-deps",
                      "owner", "doctor-local"), "run owner doctor-local over SSH", timeout=45)
    run(login.command("python3", "-I", "-B", Path(__file__), "--verify-public"),
        "verify live Traefik HTTPS challenge and OAuth discovery", timeout=30)


def verify_public():
    disposable_runner()
    require(os.environ.get("SSH_CONNECTION"), "run the public check inside the isolated SSH session")
    from http.client import HTTPSConnection
    import ssl

    context = ssl.create_default_context(cafile=os.environ["SSL_CERT_FILE"])

    def https(host, method, path, body=None):
        connection = HTTPSConnection(host, 443, context=context, timeout=7)
        try:
            headers = {"Accept": "application/json, text/event-stream"}
            if body is not None:
                headers["Content-Type"] = "application/json"
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            return response.status, response.getheader("WWW-Authenticate", ""), response.read(65536)
        finally:
            connection.close()

    initialize = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-03-26", "capabilities": {},
        "clientInfo": {"name": "ssh-install-rehearsal", "version": "1"},
    }})
    metadata_path = "/.well-known/oauth-protected-resource/mcp"
    status, challenge, _ = https(MCP, "POST", "/mcp", initialize)
    require(status == 401 and challenge.startswith("Bearer ")
            and f"https://{MCP}{metadata_path}" in challenge, "check unauthenticated MCP challenge")
    status, _, body = https(MCP, "GET", metadata_path)
    require(status == 200, "read public protected-resource metadata")
    metadata = json.loads(body)
    require(metadata["resource"] == f"https://{MCP}/mcp"
            and metadata["authorization_servers"] == [f"https://{ISSUER}"],
            "check installed protected resource and issuer")
    status, _, body = https(ISSUER, "GET", "/.well-known/oauth-authorization-server")
    require(status == 200, "read public authorization-server metadata")
    issuer = json.loads(body)
    require(issuer["issuer"] == f"https://{ISSUER}"
            and issuer["authorization_endpoint"] == f"https://{ISSUER}/authorize"
            and issuer["token_endpoint"] == f"https://{ISSUER}/token"
            and "S256" in issuer["code_challenge_methods_supported"],
            "check installed issuer, OAuth routes and PKCE support")


def assert_private_listener(login, fixture):
    listeners = run(login.command("ss", "-H", "-ltn", "sport = :8766"),
                    "read setup listener addresses over SSH").decode().splitlines()
    require(len(listeners) == 1 and listeners[0].split()[3] == "127.0.0.1:8766",
            "restrict setup listener to the SSH server's IPv4 loopback")
    interfaces = json.loads(run(login.command("ip", "-j", "-4", "addr", "show", "scope", "global"),
                                "read SSH server interface addresses"))
    addresses = [info["local"] for interface in interfaces for info in interface["addr_info"]]
    require(len(addresses) == 1 and addresses[0] != fixture.edge, "identify isolated SSH server interface")
    probe = (
        "import errno, socket, sys\n"
        "with socket.socket() as stream:\n"
        "    stream.settimeout(2)\n"
        "    sys.exit(0 if stream.connect_ex((sys.argv[1], 8766)) == errno.ECONNREFUSED else 1)\n"
    )
    run(login.command("python3", "-I", "-c", probe, addresses[0]),
        "refuse wizard access on the SSH server's non-loopback interface")


def assert_closed_listener(login):
    probe = (
        "import socket, sys\n"
        "with socket.socket() as stream:\n"
        "    stream.settimeout(2)\n"
        "    sys.exit(1 if stream.connect_ex(('127.0.0.1', 8766)) == 0 else 0)\n"
    )
    run(login.command("python3", "-I", "-c", probe), "close wizard after successful enrollment")


def exercise_guided(login, fixture, binary, root):
    project = "ponsonby"
    directory = login.home / project

    def before_install():
        require_uninstalled(project, directory)

    with empty_project(project, directory), terminal(login, binary) as session:
        session.expect(r"(?s)Ponsonby name.*?>\s*$", "prompt for the Ponsonby name")
        session.answer(MCP)
        session.expect(r"(?s)Sign-in name.*?>\s*$", "prompt for the sign-in name")
        session.answer(ISSUER)
        session.expect(r"(?s)Mail safety.*?2[.)]\s*I verified that sending mail requires sign-in.*?Choose a number[^\n]*:\s*$",
                       "show local mail-safety choice")
        session.answer("2")
        session.expect(r"(?s)Notification network.*?1[.)]\s*Leave notifications off.*?Choose a number[^\n]*:\s*$",
                       "show optional notification choice")
        session.answer("1")
        session.expect(r"(?s)SSH destination.*?>\s*$", "prompt for the SSH destination")
        session.answer(SSH_ALIAS)
        review = session.expect(r"(?s)(Review setup.*?Continue to browser setup.*?Choose a number[^\n]*:\s*$)",
                                "review settings before browser setup").group()
        require(all(value in review for value in (MCP, ISSUER, fixture.proxy_network, fixture.mail_network)),
                "review exact local names and networks")
        before_install()
        session.answer("1")
        prompted, code = session.handoff(CODE)
        assert_private_listener(login, fixture)
        with forward(login, prompted) as connection:
            wait_for_setup(connection)
            enroll_chrome(root / "chrome-profile", code, before_install)
            session.expect("All four services are healthy", "guided installation reports healthy services", 150)
            session.expect("Both public addresses passed the sign-in checks",
                           "guided installation reports verified public addresses", 30)
            session.finish()
        assert_closed_listener(login)
        check_installation(login, directory, project, fixture.image, with_events=False)


def read_waiting(process):
    stage = "receive machine waiting receipt"
    output = bytearray()
    deadline = monotonic() + 25
    while monotonic() < deadline and len(output) < OUTPUT_LIMIT:
        if not select.select([process.stdout], [], [], max(0, deadline - monotonic()))[0]:
            break
        part = os.read(process.stdout.fileno(), 8192)
        if not part:
            break
        output.extend(part)
        if b"\n" in output:
            line, rest = bytes(output).split(b"\n", 1)
            return json.loads(line), rest
    raise RehearsalError(stage)


@contextmanager
def machine_apply(login, binary, settings, approved, code_path):
    # A non-PTY SSH disconnect need not kill the remote command. Record its exact PID.
    pid_path = code_path.with_name("apply.pid")
    launch = 'printf "%s\\n" "$$" > "$1"; shift; exec "$@"'
    command = login.command("/bin/sh", "-eu", "-c", launch, "rehearsal-apply", pid_path,
                            binary, "apply", "--config", settings, "--approve", approved,
                            "--code-file", code_path)
    with running(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                 stderr=subprocess.DEVNULL) as process:
        try:
            yield process
        finally:
            if process.poll() is None and pid_path.exists():
                pid = int(pid_path.read_text().strip())
                try:
                    handle = os.pidfd_open(pid)
                except ProcessLookupError:
                    handle = None
                if handle is not None:
                    try:
                        if os.readlink(f"/proc/{pid}/exe") == str(binary):
                            signal.pidfd_send_signal(handle, signal.SIGTERM)
                            if not select.select([handle], [], [], 8)[0]:
                                signal.pidfd_send_signal(handle, signal.SIGKILL)
                                require(select.select([handle], [], [], 5)[0],
                                        "stop the abandoned apply process")
                    except (FileNotFoundError, ProcessLookupError):
                        pass
                    finally:
                        os.close(handle)


def exercise_remote(login, fixture, binary, root):
    project = f"ponsonby-{root.name.rsplit('-', 1)[-1].lower()}"
    directory = login.home / "remote-install"
    private = root / "private-code"
    private.mkdir(mode=0o700)
    code_path = private / "code"

    def before_install():
        require_uninstalled(project, directory)

    with empty_project(project, directory):
        inspected = json.loads(run(login.command(binary, "inspect"), "inspect Docker host over SSH"))
        suggested = inspected["config"]
        require(suggested["location"] == "local" and suggested["proxyNetwork"] == fixture.proxy_network
                and suggested["mailNetwork"] == fixture.mail_network and not suggested.get("relayChecked"),
                "inspect detects only justified local defaults")
        require({fixture.proxy_network, fixture.mail_network, fixture.event_network}
                <= set(inspected["networks"]), "inspect lists the three real fixture bridges")
        config = {
            "location": "remote", "directory": str(directory), "project": project,
            "mcp": MCP, "issuer": ISSUER,
            "imaps": "imap.example.org", "https": "webmail.example.org",
            "proxyNetwork": fixture.proxy_network, "mailNetwork": fixture.mail_network,
            "eventNetwork": fixture.event_network, "relayChecked": True, "eventsChecked": True,
            "ssh": SSH_ALIAS,
        }
        settings = root / "remote-settings"
        settings.write_text(json.dumps(config))
        plan_command = login.command(binary, "plan", "--config", settings)
        plan = json.loads(run(plan_command, "review explicit remote plan over SSH"))
        approved = plan.get("approval", "")
        require(plan.get("status") == "ready" and re.fullmatch(r"[a-f0-9]{64}", approved)
                and all(plan["config"].get(key) == value for key, value in config.items()),
                "bind approval to reviewed remote settings")
        before_install()
        require(not code_path.exists(), "keep code absent during review")
        with machine_apply(login, binary, settings, approved, code_path) as process:
            waiting, pending = read_waiting(process)
            require(waiting["status"] == "waiting" and waiting["url"] == SETUP_URL,
                    "await remote operator on the private setup URL")
            attributes = code_path.lstat()
            require(stat.S_ISREG(attributes.st_mode) and stat.S_IMODE(attributes.st_mode) == 0o600
                    and attributes.st_uid == os.getuid(), "require an operator-only code file")
            code = run(login.command("cat", code_path), "read code in separate operator session").decode().strip()
            require(re.fullmatch(CODE, code) and code not in json.dumps(waiting),
                    "keep one-time code out of the waiting receipt")
            assert_private_listener(login, fixture)
            with forward(login, waiting["forward"]) as connection:
                wait_for_setup(connection)
                enroll_http(code, before_install)
            remaining, _ = process.communicate(timeout=45)
            output = pending + remaining
            require(process.returncode == 0 and len(output) <= OUTPUT_LIMIT and code.encode() not in output,
                    "finish apply successfully without disclosing the code")
            outcomes = [json.loads(line)["status"] for line in output.splitlines()]
            require(outcomes == ["installed", "verified"], "report installation then public verification")
        require(not code_path.exists(), "remove the operator code on exit")
        assert_closed_listener(login)
        check_installation(login, directory, project, fixture.image, with_events=True)


def isolated():
    disposable_runner()
    require({name for _, name in socket.if_nameindex()} == {"lo"},
            "isolate the SSH client and browser from external interfaces")
    inputs = json.load(sys.stdin)
    root = Path(inputs.pop("root"))
    binary = Path(inputs.pop("binary"))
    fixture = SimpleNamespace(**inputs)
    require(root.parent == Path("/tmp") and root.is_dir() and binary.parent == root
            and stat.S_IMODE(root.stat().st_mode) == 0o700
            and IMAGE_ID.fullmatch(fixture.image), "use a private fixture directory and immutable image")
    with operator(root, fixture.pid, fixture.edge, Path(fixture.ca)) as login:
        exercise_guided(login, fixture, binary, root)
        print("Guided local installation passed over SSH with headless Chrome.", flush=True)
        exercise_remote(login, fixture, binary, root)
        print("Planned remote installation passed over SSH with event delivery enabled.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--traefik", required=True)
    parser.add_argument("--peer-image", required=True)
    args = parser.parse_args()
    disposable_runner()
    from fixtures import environment

    require(IMAGE_ID.fullmatch(args.image), "require an immutable local candidate image ID")
    with TemporaryDirectory(prefix="ponsonby-ssh-", dir="/tmp") as folder:
        root = Path(folder)
        with environment(root, args.image, args.traefik, args.peer_image) as fixture:
            binary = root / "ponsonby-setup"
            run([sys.executable, "-I", "-B", "Scripts/build-setup", "--image", fixture.image,
                 "--output", str(binary)], "package installer from candidate image", timeout=300)
            input_values = {name: getattr(fixture, name) for name in
                            ("image", "pid", "edge", "proxy_network", "mail_network", "event_network")}
            input_values.update(root=str(root), binary=str(binary), ca=str(fixture.ca))
            clean_env = [
                f"PATH={os.environ['PATH']}", f"HOME={root}", "TERM=xterm",
                *[f"{key}={os.environ[key]}" for key in
                  ("GITHUB_ACTIONS", "RUNNER_ENVIRONMENT", "RUNNER_OS", "RUNNER_ARCH")],
            ]
            command = [
                "sudo", "-n", "unshare", "--net",
                "/bin/sh", "-eu", "-c", 'ip link set lo up && exec "$@"', "rehearsal-client",
                "setpriv", "--reuid", str(os.getuid()), "--regid", str(os.getgid()), "--init-groups",
                "env", "-i", *clean_env, sys.executable, "-I", "-B", str(Path(__file__)), "--isolated",
            ]
            result = subprocess.run(command, input=json.dumps(input_values).encode(), timeout=600)
            require(result.returncode == 0, "complete both isolated SSH installations")


def interrupted(_signal, _frame):
    raise RehearsalError("rehearsal interrupted")


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    try:
        if sys.argv[1:] == ["--isolated"]:
            isolated()
        elif sys.argv[1:] == ["--verify-public"]:
            verify_public()
        else:
            main()
    except (RehearsalError, RuntimeError) as error:
        print(f"SSH installation rehearsal failed at {error}.", file=sys.stderr)
        sys.exit(1)
    except Exception as error:
        print(f"SSH installation rehearsal stopped ({type(error).__name__}).", file=sys.stderr)
        sys.exit(1)
