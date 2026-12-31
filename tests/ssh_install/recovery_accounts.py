# SPDX-License-Identifier: AGPL-3.0-only
"""Check two original OAuth connections on the recovered wizard volumes."""

from contextlib import contextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory, TemporaryFile
from time import monotonic, sleep
from unittest.mock import patch
from uuid import uuid4

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent), str(SOURCE.parent / "installed_upgrade")]

import mailbox_consent as mail
from mailbox_peers import ALICE, BOB
from owner_inbox_recovery import OwnerInboxDiscoveryPeers, approve_owner_inbox
import protocol
from restore import role_mounts
from ssh_session import OUTPUT_LIMIT, RehearsalError, require, run
from upgrade import compose_command

ACCOUNTS = (ALICE, BOB)
DOCKER = ("docker", "--host", "unix:///var/run/docker.sock")
READER_UID = 62070
DATA = "/var/lib/ponsonby"
STAGE = "/opt/ponsonby/ponsonby-stage"
LIMIT = 16 * 1024
READER_LABEL = "org.void-deck.ponsonby.recovery-account-probe"
PROJECT_LABEL = "com.docker.compose.project"
SERVICE_LABEL = "com.docker.compose.service"
WORKING_DIR_LABEL = "com.docker.compose.project.working_dir"
REQUIRED_ROLES = {"config", "reader", "key", "grants", "anchor", "sessions"}
OPTIONAL_ROLES = {"task-state", "task-anchor"}
ISSUER = "https://login.example.org"
RESOURCE = "https://mcp.example.org/mcp"
MAILCOW = "https://mail.example.org"
MAILCOW_CLIENT_ID = "fictional-mailcow-client"


@dataclass(frozen=True)
class MailboxClient:
    session: protocol.Session
    reference: str


def client_directory(path):
    info = path.parent.lstat()
    require(path.is_absolute() and stat.S_ISDIR(info.st_mode)
            and stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid != 0,
            "use a private operator-owned directory for the fictional client proof")
    return info.st_uid


def read_clients(path):
    owner = client_directory(path)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as source:
        info = os.fstat(source.fileno())
        require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
                and info.st_nlink == 1 and info.st_uid == owner,
                "read the retained client proof only from a private regular file")
        contents = source.read(LIMIT + 1)
    require(0 < len(contents) <= LIMIT, "read a bounded fictional client proof")
    try:
        entries = json.loads(contents)
    except (UnicodeError, ValueError):
        raise RehearsalError("read the fictional client proof schema") from None
    require(isinstance(entries, list) and len(entries) == len(ACCOUNTS),
            "retain exactly two original fictional clients")
    clients = []
    for entry in entries:
        require(isinstance(entry, dict) and set(entry) == {"access", "refresh", "reference"}
                and all(isinstance(value, str) and value.isascii() and 16 <= len(value) <= 2048
                        for value in entry.values()), "retain one scoped session and original reference per client")
        clients.append(MailboxClient(protocol.Session(entry["access"], entry["refresh"]), entry["reference"]))
    require(all(first != second for first, second in zip(
        (*clients[0].session, clients[0].reference), (*clients[1].session, clients[1].reference), strict=True,
    )), "keep the original client credentials and references distinct")
    return clients


def write_clients(path, clients):
    require(client_directory(path) == os.getuid(), "write client proof as its operator")
    records = [{"access": client.session.access, "refresh": client.session.refresh, "reference": client.reference}
               for client in clients]
    contents = json.dumps(records).encode("ascii")
    require(len(contents) <= LIMIT, "keep the fictional client proof bounded")
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as output:
        os.fchmod(output.fileno(), 0o600)
        output.write(contents)
    require(read_clients(path) == clients, "read back the same two retained clients")


def recovery_account_canaries(client_file):
    clients = read_clients(client_file)
    return tuple(value.encode("ascii") for value in (
        *(value for account in ACCOUNTS for value in account),
        *(value for client in clients for value in (*client.session, client.reference)),
    ))


def docker(*arguments, stage, timeout=30):
    with TemporaryFile() as output, TemporaryFile() as diagnostics:
        try:
            result = subprocess.run([*DOCKER, *arguments], stdin=subprocess.DEVNULL, stdout=output,
                                    stderr=diagnostics, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise RehearsalError(f"{stage} (Docker deadline reached)") from None
        except OSError:
            raise RehearsalError(f"{stage} (Docker client could not launch)") from None
        if result.returncode:
            size = diagnostics.seek(0, os.SEEK_END)
            diagnostics.seek(max(0, size - 4096))
            tail = diagnostics.read(4096).lower()
            cases = (
                (b"unknown flag", "unsupported option"),
                (b"no such container", "container unavailable"),
                (b"permission denied", "access denied"),
                (b"oci runtime", "runtime error"),
                (b"conflict", "resource conflict"),
            )
            cause = next((label for marker, label in cases if marker in tail), "cause unavailable")
            outcome = f"exit {result.returncode}" if result.returncode > 0 else f"signal {-result.returncode}"
            raise RehearsalError(f"{stage} (Docker {outcome}, {cause})")
        output.seek(0)
        data = output.read(OUTPUT_LIMIT + 1)
        require(len(data) <= OUTPUT_LIMIT, f"{stage} (Docker output exceeded the fixture bound)")
        return data


@contextmanager
def preserve_failure(cleanup):
    try:
        yield
    except BaseException:
        try:
            cleanup()
        except Exception as secondary:
            detail = str(secondary) if isinstance(secondary, RehearsalError) else type(secondary).__name__
            print(f"SSH recovery fixture cleanup also failed at {detail}.", file=sys.stderr, flush=True)
        raise
    else:
        cleanup()


def root_command(*arguments, stage):
    return run([*(("sudo", "-n") if os.geteuid() else ()), *arguments], stage)


def volume_mounts(volumes):
    require(REQUIRED_ROLES <= volumes.keys() <= REQUIRED_ROLES | OPTIONAL_ROLES
            and len(set(volumes.values())) == len(volumes)
            and all(re.fullmatch(r"[a-z0-9][a-z0-9_-]*", name) for name in volumes.values()),
            "select each separately named wizard volume")
    records = json.loads(docker("volume", "inspect", *volumes.values(), stage="inspect the account proof volumes"))
    by_name = {item["Name"]: item for item in records}
    require(set(by_name) == set(volumes.values()), "read exactly the selected volume identities")
    mounts = {}
    for role, name in volumes.items():
        record = by_name[name]
        mount = Path(record["Mountpoint"])
        require(record["Driver"] == "local" and mount.is_absolute() and mount.name == "_data"
                and mount.parent.name == name, "use only the verified wizard volume paths")
        mounts[role] = mount
    return mounts


def read_private(path):
    contents = root_command("/usr/bin/head", "-c", str(LIMIT + 1), "--", path,
                            stage="read a bounded private registration field")
    require(0 < len(contents) <= LIMIT, "read a bounded private registration field")
    return contents


def reader_registration(mounts):
    registration = json.loads(read_private(mounts["config"] / "config.json"))["oauth"]
    require(registration["mailcowOrigin"] == MAILCOW, "use only the fictional SSH fixture mail provider")
    secret = read_private(mounts["reader"] / "client-secret").decode("ascii").strip()
    return registration, secret


def container_state(identifier):
    rows = json.loads(docker("container", "inspect", identifier, stage="inspect the selected mailbox reader",
                            timeout=5))
    require(len(rows) == 1 and rows[0]["Id"] == identifier, "read one exact reader container identity")
    return rows[0]


def bind(source, target, *, read_only):
    return f"type=bind,source={source},target={target}" + (",readonly" if read_only else "")


def reader_volumes(volumes):
    options = []
    for role, name in volumes.items():
        target = f"{DATA}/{role}"
        read_only = "" if role == "sessions" or role in OPTIONAL_ROLES else ",readonly"
        options.extend(("--mount", f"type=volume,source={name},target={target},volume-nocopy{read_only}"))
    return options


@contextmanager
def probe_container(volumes, project, image, relay, ingress, signin, ca):
    name = f"ponsonby-recovery-reader-{uuid4().hex}"
    label = f"{READER_LABEL}={name}"
    mounts = [
        bind(relay, "/run/ponsonby-mail-link", read_only=True),
        bind(ingress, "/run/ponsonby-ingress", read_only=False),
        bind(signin, "/run/ponsonby-sign-in", read_only=False),
        bind(ca, "/run/ponsonby-recovery-ca.pem", read_only=True),
    ]
    options = [item for mount in mounts for item in ("--mount", mount)]

    def cleanup():
        retained = docker("container", "ls", "--all", "--quiet", "--no-trunc", "--filter", f"label={label}",
                          stage="find only the disposable mailbox reader, if it remains").decode().splitlines()
        require(len(retained) <= 1, "find at most one disposable mailbox reader to clean up")
        if retained:
            owned = container_state(retained[0])
            require(owned["Name"] == "/" + name and owned["Config"]["Labels"][READER_LABEL] == name,
                    "confirm disposable reader ownership before cleanup")
            docker("container", "rm", "--force", retained[0], stage="remove the disposable mailbox reader")
        require(not docker("container", "ls", "--all", "--quiet", "--filter", f"label={label}",
                           stage="verify disposable mailbox reader cleanup").strip(),
                "leave no disposable mailbox reader containers behind")

    with preserve_failure(cleanup):
        identifier = docker("run", "--detach", "--pull=never", "--platform=linux/amd64",
                            "--name", name, "--label", label, "--label", f"{PROJECT_LABEL}={project}",
                            "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                            "--network=none", "--log-driver=none", "--user", f"{READER_UID}:{READER_UID}",
                            "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,mode=1777",
                            *reader_volumes(volumes), *options, "--entrypoint", STAGE, image,
                            "serve-installed", DATA, "/run/ponsonby-recovery-ca.pem",
                            "/run/ponsonby-ingress/mcp.sock", "/run/ponsonby-sign-in/oauth.sock",
                            "/run/ponsonby-mail-link", stage="start the network-free mailbox reader").decode().strip()
        require(re.fullmatch(r"[a-f0-9]{64}", identifier), "read the disposable reader's exact container ID")
        row = container_state(identifier)
        require(row["Image"] == image and row["HostConfig"]["NetworkMode"] == "none"
                and not row["HostConfig"]["PortBindings"] and row["Config"]["Labels"][READER_LABEL] == name
                and row["Config"]["Labels"][PROJECT_LABEL] == project,
                "bind the reader to the exact recovered image with no network or port bindings")
        mounted = {mount["Destination"]: mount for mount in row["Mounts"] if mount["Type"] == "volume"}
        require(set(mounted) == {f"{DATA}/{role}" for role in volumes}
                and all(mounted[f"{DATA}/{role}"]["Name"] == volume
                        and mounted[f"{DATA}/{role}"]["RW"] == (role == "sessions" or role in OPTIONAL_ROLES)
                        for role, volume in volumes.items()),
                "give the reader the expected volumes with only its session and task stores writable")

        listeners = (ingress / "mcp.sock", signin / "oauth.sock")
        deadline = monotonic() + 15
        while monotonic() < deadline:
            state = container_state(identifier)["State"]
            require(state["Running"], f"archived image exited before opening isolated mailbox listeners "
                                      f"({reader_status(state)})")
            if all(listener.is_socket() for listener in listeners):
                for listener in listeners:
                    info = listener.lstat()
                    require((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))
                            == (READER_UID, os.getgid(), 0o660),
                            "check reader listener ownership and the fixture client's group access")
                break
            sleep(0.1)
        else:
            raise RehearsalError("archived image did not open both isolated mailbox listeners")

        yield listeners
        docker("container", "stop", "--timeout", "10", identifier, stage="stop the disposable mailbox reader")
        state = container_state(identifier)["State"]
        require(not state["Running"] and state["ExitCode"] == 0, "confirm the mailbox reader stopped cleanly")


@contextmanager
def offline_reader(volumes, mounts, project, image):
    from check_enrollment import tls_context

    registration, secret = reader_registration(mounts)
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", image), "use the matching immutable archived image ID")
    private = TemporaryDirectory(prefix="ponsonby-recovery-accounts-", dir="/tmp")
    with preserve_failure(private.cleanup):
        work = Path(private.name)
        authority = work / "ca.pem"
        context = tls_context(work / "tls", authority, "mail.example.org", create_authority=True)
        authority.with_suffix(".key").unlink()
        authority.chmod(0o444)
        root_command("/usr/bin/chown", "0:0", "--", authority, stage="protect the synthetic CA file")
        relay, ingress, signin = (work / name for name in ("relay", "mcp", "signin"))
        for path in (relay, ingress, signin):
            path.mkdir(mode=0o700)
        host_identity = f"{os.getuid()}:{os.getgid()}"
        def cleanup():
            root_command("/usr/bin/chown", host_identity, "--", relay, ingress, signin,
                         stage="restore ownership of the disposable socket directories for cleanup")

        with preserve_failure(cleanup):
            root_command("/usr/bin/chown", f"{os.getuid()}:{READER_UID}", "--", relay,
                         stage="give the reader access to the synthetic provider sockets")
            root_command("/usr/bin/chmod", "2750", "--", relay,
                         stage="preserve setgid on the synthetic provider socket directory")
            root_command("/usr/bin/chown", f"{READER_UID}:{os.getgid()}", "--", ingress, signin,
                         stage="give the disposable reader its private listener directories")
            root_command("/usr/bin/chmod", "2750", "--", ingress, signin,
                         stage="allow the fixture client to enter the socket directories")
            with OwnerInboxDiscoveryPeers(context).serve(relay) as peers:
                endpoints = tuple(relay / name for name in ("https.sock", "imaps.sock"))
                for endpoint in endpoints:
                    info = endpoint.lstat()
                    require(stat.S_ISSOCK(info.st_mode) and info.st_gid == READER_UID,
                            "synthetic provider sockets must inherit the reader's group")
                    endpoint.chmod(0o660)
                with probe_container(volumes, project, image, relay, ingress, signin, authority) as (mcp, oauth):
                    require_discovery(mcp, oauth)
                    yield mail.ConsentReader(mcp, oauth, registration["clientId"], secret, peers)


def reader_status(state):
    statuses = ("created", "running", "paused", "restarting", "removing", "exited", "dead")
    status = state.get("Status")
    health = (state.get("Health") or {}).get("Status")
    fields = [status if status in statuses else "state unavailable",
              health if health in {"starting", "healthy", "unhealthy"} else "health unavailable"]
    code = state.get("ExitCode")
    if status in {"exited", "dead", "restarting"} and type(code) is int:
        fields.append(f"exit {code}")
    return ", ".join(fields)


@contextmanager
def stopped_wizard_reader(login, directory, project, image):
    compose_file = directory / "compose.yaml"
    compose_before = compose_file.read_bytes()

    def selected_reader():
        identity = run(compose_command(login, directory, project, "ps", "--all", "--quiet", "--no-trunc", "ponsonby"),
                       "find the wizard-installed reader through its original Compose settings").decode().strip()
        require(re.fullmatch(r"[a-f0-9]{64}", identity), "find one exact wizard-installed reader")
        return identity

    identity = selected_reader()

    def matching_reader():
        row = container_state(identity)
        labels = row["Config"]["Labels"]
        require(row["Image"] == image
                and (labels.get(PROJECT_LABEL), labels.get(SERVICE_LABEL), labels.get(WORKING_DIR_LABEL))
                == (project, "ponsonby", str(directory)),
                "confirm the wizard reader's installed image, project, service and working directory")
        return row

    initial = matching_reader()
    before = initial["State"]
    require(before["Running"] and (before.get("Health") or {}).get("Status") == "healthy",
            "confirm the wizard reader is healthy before seeding the archive")
    mounts = sorted(initial["Mounts"], key=lambda mount: mount["Destination"])
    stopped = False

    def restore():
        remaining = docker("container", "ls", "--all", "--quiet", "--filter", f"label={READER_LABEL}",
                           "--filter", f"label={PROJECT_LABEL}={project}", stage="check probe isolation before restart")
        require(not remaining.strip(), "keep the wizard reader stopped while its probe may still hold sessions")
        require(compose_file.read_bytes() == compose_before and selected_reader() == identity,
                "restart only the unchanged original wizard reader")
        current = matching_reader()
        require(sorted(current["Mounts"], key=lambda mount: mount["Destination"]) == mounts,
                "restart the original wizard reader with its existing mounts")
        if current["State"]["Running"]:
            require(not stopped, "the wizard reader started before the isolated account probe completed")
            return

        docker("container", "start", identity, stage="restart the unchanged wizard reader", timeout=20)
        deadline = monotonic() + 35
        while True:
            current = matching_reader()
            state = current["State"]
            if state["Running"] and (state.get("Health") or {}).get("Status") == "healthy":
                require(state["StartedAt"] != before["StartedAt"]
                        and sorted(current["Mounts"], key=lambda mount: mount["Destination"]) == mounts
                        and compose_file.read_bytes() == compose_before and selected_reader() == identity,
                        "confirm the same wizard reader restarted healthy with the same mounts and settings")
                return
            require(state["Running"] and monotonic() < deadline,
                    f"wait for the original wizard reader to restart healthy ({reader_status(state)})")
            sleep(0.2)

    with preserve_failure(restore):
        docker("container", "stop", "--timeout", "10", identity,
               stage="stop the original wizard reader", timeout=20)
        state = matching_reader()["State"]
        require(not state["Running"] and state["ExitCode"] == 0,
                f"start the account probe only after the original reader exits cleanly ({reader_status(state)})")
        stopped = True
        yield


def require_discovery(mcp, oauth):
    status, _, resource = protocol.request(mcp, "GET", "/.well-known/oauth-protected-resource/mcp")
    require(status == 200, "read protected-resource metadata from the isolated mailbox reader")
    metadata = json.loads(resource)
    require(metadata["resource"] == RESOURCE and metadata["authorization_servers"] == [ISSUER],
            "the isolated mailbox reader kept its original resource and authorization server")
    status, _, issuer = protocol.request(oauth, "GET", "/.well-known/oauth-authorization-server")
    require(status == 200 and json.loads(issuer)["issuer"] == ISSUER,
            "the isolated mailbox reader kept its original issuer")


def assert_mailbox_access(reader, clients):
    reader.rpc(None, "tools/list", status=401)
    for index, (account, client) in enumerate(zip(ACCOUNTS, clients, strict=True)):
        reader.list_message(client.session.access, account)
        reader.message_body(client.session.access, client.reference, account)
        reader.denied_body(client.session.access, clients[1 - index].reference)


@contextmanager
def account_stage(stage):
    try:
        yield
    except RehearsalError:
        raise
    except protocol.PeerRehearsalError as error:
        raise RehearsalError(f"{stage} ({error.peer_failure.safe_diagnostic()})") from None
    except protocol.RehearsalError as error:
        status = re.search(r"\bHTTP ([1-5][0-9]{2})\b", str(error))
        detail = f"HTTP {status[1]}" if status else "OAuth or MCP fixture contract refused"
        raise RehearsalError(f"{stage} ({detail})") from None
    except Exception as error:
        raise RehearsalError(f"{stage} ({type(error).__name__})") from None


def connect_recovery_accounts(volumes, mounts, project, image, *, expect_calendar_discovery, client_card=True):
    upstream_secret = read_private(mounts["reader"] / "mailcow-client-secret").decode("ascii").strip()
    with offline_reader(volumes, mounts, project, image) as reader:
        provider = {"ISSUER": ISSUER, "RESOURCE": RESOURCE, "MAILCOW": MAILCOW, "UPSTREAM_ID": MAILCOW_CLIENT_ID}
        with patch.multiple(mail, **provider), patch.multiple(protocol, **provider, UPSTREAM_SECRET=upstream_secret):
            reader.rpc(None, "tools/list", status=401)
            clients = []
            for index, account in enumerate(ACCOUNTS, start=1):
                with account_stage(f"approve fictional mailbox {index} through the installed OAuth issuer"):
                    session = approve_owner_inbox(reader, account, expect_calendar_discovery=expect_calendar_discovery,
                                                  client_card=client_card)
                with account_stage(f"list fictional mailbox {index} before taking the backup"):
                    reference = reader.list_message(session.access, account)
                clients.append(MailboxClient(session, reference))
            with account_stage("check the original mailbox references and cross-mailbox denials"):
                assert_mailbox_access(reader, clients)
            return clients


def seed_recovery_accounts(login, directory, project, image, client_file=None, *, expect_calendar_discovery,
                           client_card=True):
    with account_stage("connect and verify the two original fictional mailboxes"):
        volumes, _ = role_mounts(login, directory, project)
        mounts = volume_mounts(volumes)
        with stopped_wizard_reader(login, directory, project, image):
            clients = connect_recovery_accounts(volumes, mounts, project, image,
                                                expect_calendar_discovery=expect_calendar_discovery,
                                                client_card=client_card)
        if client_file is not None:
            write_clients(client_file, clients)
    print("Both fictional mailboxes approved their own access and stayed isolated.", flush=True)


def verify_recovered_accounts(directory, project, image, volumes, client_file):
    with account_stage("renew the two original fictional clients and open their retained mailbox references"):
        require(os.geteuid() == 0 and os.getpid() == 1 and directory.is_dir(),
                "run the recovered mailbox proof only inside the replacement engine namespace")
        originals = read_clients(client_file)
        mounts = volume_mounts(volumes)
        with offline_reader(volumes, mounts, project, image) as reader:
            clients = []
            for index, client in enumerate(originals, start=1):
                with account_stage(f"renew original fictional mailbox {index} on the recovered reader"):
                    clients.append(MailboxClient(reader.refresh(client.session), client.reference))
            with account_stage("verify original mailbox references and cross-mailbox denials after recovery"):
                assert_mailbox_access(reader, clients)
            require(not any(verb.startswith("upstream-") for verb, _ in reader.peers.checked_events(0)),
                    "recovered sessions must not require a fresh upstream sign-in")
    print("Both original fictional mailbox clients renewed on the recovered installation and stayed isolated.",
          flush=True)
