# SPDX-License-Identifier: AGPL-3.0-only
"""Check two original OAuth connections on the recovered wizard volumes."""

from contextlib import contextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import stat
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from unittest.mock import patch
from uuid import uuid4

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent), str(SOURCE.parent / "installed_upgrade")]

import mailbox_consent as mail
from mailbox_peers import ALICE, BOB, MailboxPeers
import protocol
from restore import role_mounts
from ssh_session import RehearsalError, require, run
from upgrade import compose_command

ACCOUNTS = (ALICE, BOB)
DOCKER = ("docker", "--host", "unix:///var/run/docker.sock")
READER_UID = 62070
DATA = "/var/lib/ponsonby"
STAGE = "/opt/ponsonby/ponsonby-stage"
LIMIT = 16 * 1024
READER_LABEL = "org.void-deck.ponsonby.recovery-account-probe"
PROJECT_LABEL = "com.docker.compose.project"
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
    return run([*DOCKER, *arguments], stage, timeout=timeout)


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
    rows = json.loads(docker("container", "inspect", identifier, stage="inspect the isolated mailbox reader"))
    require(len(rows) == 1 and rows[0]["Id"] == identifier, "read one exact reader container identity")
    return rows[0]


def bind(source, target, *, read_only):
    return f"type=bind,source={source},target={target}" + (",readonly" if read_only else "")


def reader_volumes(volumes):
    options = []
    for role, name in volumes.items():
        target = f"{DATA}/{role}"
        read_only = "" if role == "sessions" else ",readonly"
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
    try:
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
                        and mounted[f"{DATA}/{role}"]["RW"] == (role == "sessions")
                        for role, volume in volumes.items()),
                "give the reader the expected durable volumes with only sessions writable")

        listeners = (ingress / "mcp.sock", signin / "oauth.sock")
        deadline = monotonic() + 15
        while monotonic() < deadline:
            state = container_state(identifier)["State"]
            require(state["Running"], "archived image exited before opening the isolated mailbox listeners")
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
    finally:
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


@contextmanager
def offline_reader(volumes, mounts, project, image):
    from check_enrollment import tls_context

    registration, secret = reader_registration(mounts)
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", image), "use the matching immutable archived image ID")
    with TemporaryDirectory(prefix="ponsonby-recovery-accounts-", dir="/tmp") as folder:
        work = Path(folder)
        authority = work / "ca.pem"
        context = tls_context(work / "tls", authority, "mail.example.org", create_authority=True)
        authority.with_suffix(".key").unlink()
        authority.chmod(0o444)
        root_command("/usr/bin/chown", "0:0", "--", authority, stage="protect the synthetic CA file")
        relay, ingress, signin = (work / name for name in ("relay", "mcp", "signin"))
        for path in (relay, ingress, signin):
            path.mkdir(mode=0o700)
        host_identity = f"{os.getuid()}:{os.getgid()}"
        try:
            root_command("/usr/bin/chown", f"{os.getuid()}:{READER_UID}", "--", relay,
                         stage="give the reader access to the synthetic provider sockets")
            root_command("/usr/bin/chmod", "2750", "--", relay,
                         stage="preserve setgid on the synthetic provider socket directory")
            root_command("/usr/bin/chown", f"{READER_UID}:{os.getgid()}", "--", ingress, signin,
                         stage="give the disposable reader its private listener directories")
            root_command("/usr/bin/chmod", "2750", "--", ingress, signin,
                         stage="allow the fixture client to enter the socket directories")
            with MailboxPeers(context).serve(relay) as peers:
                endpoints = tuple(relay / name for name in ("https.sock", "imaps.sock"))
                for endpoint in endpoints:
                    info = endpoint.lstat()
                    require(stat.S_ISSOCK(info.st_mode) and info.st_gid == READER_UID,
                            "synthetic provider sockets must inherit the reader's group")
                    endpoint.chmod(0o660)
                with probe_container(volumes, project, image, relay, ingress, signin, authority) as (mcp, oauth):
                    require_discovery(mcp, oauth)
                    yield mail.ConsentReader(mcp, oauth, registration["clientId"], secret, peers)
        finally:
            root_command("/usr/bin/chown", host_identity, "--", relay, ingress, signin,
                         stage="restore ownership of the disposable socket directories for cleanup")


@contextmanager
def stopped_wizard_reader(login, directory, project, image):
    identity = run(compose_command(login, directory, project, "ps", "--quiet", "--no-trunc", "ponsonby"),
                   "find the wizard-installed reader before seeding accounts").decode().strip()
    require(re.fullmatch(r"[a-f0-9]{64}", identity), "find one wizard-installed reader before seeding accounts")
    initial = container_state(identity)
    require(initial["Image"] == image and initial["State"]["Running"],
            "use the exact running wizard image to seed the archive")
    try:
        run(compose_command(login, directory, project, "stop", "--timeout", "10", "ponsonby"),
            "stop the original reader before opening the probe's writable sessions")
        state = container_state(identity)["State"]
        require(not state["Running"] and state["ExitCode"] == 0,
                "start the account probe only after the original reader exits cleanly")
        yield
    finally:
        remaining = docker("container", "ls", "--all", "--quiet", "--filter", f"label={READER_LABEL}",
                           "--filter", f"label={PROJECT_LABEL}={project}", stage="check probe isolation before restart")
        require(not remaining.strip(), "keep the wizard reader stopped while its probe may still hold sessions")
        run(compose_command(login, directory, project, "start", "--wait", "--wait-timeout", "25", "ponsonby"),
            "restart the unchanged wizard reader before taking the encrypted backup", timeout=35)
        require(container_state(identity)["State"]["Running"], "restart the same original wizard reader")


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
    except protocol.RehearsalError:
        raise RehearsalError(stage) from None
    except Exception as error:
        raise RehearsalError(f"{stage} ({type(error).__name__})") from None


def seed_recovery_accounts(login, directory, project, image, client_file):
    with account_stage("connect and verify the two original fictional mailboxes"):
        volumes, _ = role_mounts(login, directory, project)
        mounts = volume_mounts(volumes)
        upstream_secret = read_private(mounts["reader"] / "mailcow-client-secret").decode("ascii").strip()
        with stopped_wizard_reader(login, directory, project, image), offline_reader(
            volumes, mounts, project, image,
        ) as reader:
            provider = {"ISSUER": ISSUER, "RESOURCE": RESOURCE, "MAILCOW": MAILCOW, "UPSTREAM_ID": MAILCOW_CLIENT_ID}
            with patch.multiple(mail, **provider), patch.multiple(protocol, **provider, UPSTREAM_SECRET=upstream_secret):
                clients = []
                for account in ACCOUNTS:
                    session = reader.connect_mailbox(account, {"listing": "on", "body": "on"}, password=account.password)
                    reference = reader.list_message(session.access, account)
                    clients.append(MailboxClient(session, reference))
                assert_mailbox_access(reader, clients)
        write_clients(client_file, clients)
    print("Verified and retained both fictional mailbox clients before the encrypted wizard backup.", flush=True)


def verify_recovered_accounts(directory, project, image, volumes, client_file):
    with account_stage("renew the two original fictional clients and open their retained mailbox references"):
        require(os.geteuid() == 0 and os.getpid() == 1 and directory.is_dir(),
                "run the recovered mailbox proof only inside the replacement engine namespace")
        originals = read_clients(client_file)
        mounts = volume_mounts(volumes)
        with offline_reader(volumes, mounts, project, image) as reader:
            clients = [MailboxClient(reader.refresh(client.session), client.reference) for client in originals]
            assert_mailbox_access(reader, clients)
            require(not any(verb.startswith("upstream-") for verb, _ in reader.peers.checked_events(0)),
                    "recovered sessions must not require a fresh upstream sign-in")
    print("Both original fictional mailbox clients renewed on the recovered installation and stayed isolated.",
          flush=True)
