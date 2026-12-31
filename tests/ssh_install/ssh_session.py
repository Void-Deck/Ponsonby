"""Private OpenSSH server, session and forwarding adapter for the rehearsal."""

from contextlib import contextmanager
from dataclasses import dataclass
import errno
import fcntl
from ipaddress import IPv4Address
import os
from pathlib import Path
import pwd
import re
import select
import shlex
import signal
import socket
import struct
import subprocess
import sys
import termios
from tempfile import NamedTemporaryFile
from time import monotonic, sleep

SSH_ALIAS = "ponsonby-rehearsal"
FORWARD = "127.0.0.1:8766:127.0.0.1:8766"
SETUP_URL = "http://127.0.0.1:8766/"
OUTPUT_LIMIT = 256 * 1024
TERMINAL_CSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
FIXTURE_TLS_NAMES = ("mcp.example.org", "login.example.org")
HOST_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
SUDO_HOST_WARNING = re.compile(
    rb"sudo: unable to resolve host ([A-Za-z0-9.-]{1,253}): "
    rb"(?:Temporary failure in name resolution|Name or service not known)\r?\n"
)


class RehearsalError(Exception):
    """A fixed, public diagnostic without captured output or input values."""


def require(condition, stage):
    if not condition:
        raise RehearsalError(stage)


def is_dns_hostname(hostname: str) -> bool:
    if not 1 <= len(hostname) <= 253 or not all(HOST_LABEL.fullmatch(label) for label in hostname.split(".")):
        return False
    # The system resolver also recognizes legacy numeric IPv4 forms such as 127.1.
    try:
        socket.inet_aton(hostname)
    except OSError:
        return True
    return False


def fixture_hosts(hostname: str, *, edge: str | None = None) -> str:
    require(is_dns_hostname(hostname) and hostname.lower() not in FIXTURE_TLS_NAMES,
            "use an unambiguous local hostname for the SSH fixture")
    loopback = "127.0.0.1 localhost"
    if hostname.lower() != "localhost":
        loopback += f" {hostname}"
    if edge is None:
        return loopback + "\n"
    try:
        address = IPv4Address(edge)
    except ValueError:
        raise RehearsalError("use an IPv4 edge for the SSH fixture") from None
    return f"{loopback}\n{address} {' '.join(FIXTURE_TLS_NAMES)}\n"


@contextmanager
def private_hosts_file(directory: Path, *, edge: str | None = None):
    hosts = fixture_hosts(socket.gethostname(), edge=edge)
    with NamedTemporaryFile(mode="w", encoding="ascii", prefix="hosts-", dir=directory) as file:
        file.write(hosts)
        file.flush()
        yield Path(file.name)


def stderr_summary(stderr: bytes) -> str:
    warning = SUDO_HOST_WARNING.fullmatch(stderr)
    if warning and is_dns_hostname(warning[1].decode("ascii")):
        return "unexpected stderr (sudo host resolution warning)"
    return f"unexpected stderr ({len(stderr)} bytes)"


def run(argv, stage, *, data=None, timeout=30, cwd=None):
    try:
        result = subprocess.run(argv, input=data or b"", stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=timeout, cwd=cwd)
    except (OSError, subprocess.TimeoutExpired):
        raise RehearsalError(stage) from None
    require(result.returncode == 0 and len(result.stdout) <= OUTPUT_LIMIT, stage)
    return result.stdout


@contextmanager
def running(argv, **streams):
    process = subprocess.Popen(argv, **streams)
    try:
        yield process
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


def stop_recorded_command(pid_path, arguments, grace):
    if not pid_path.exists():
        return
    pid = int(pid_path.read_text())
    require(pid > 1, "check recorded command process identity")
    try:
        handle = os.pidfd_open(pid)
    except ProcessLookupError:
        return
    try:
        process = Path("/proc") / str(pid)
        expected = b"".join(os.fsencode(value) + b"\0" for value in arguments)
        if (process.stat().st_uid == os.getuid()
                and os.readlink(process / "exe") == str(arguments[0])
                and (process / "cmdline").read_bytes() == expected):
            signal.pidfd_send_signal(handle, signal.SIGTERM)
            if not select.select([handle], [], [], grace)[0]:
                signal.pidfd_send_signal(handle, signal.SIGKILL)
                require(select.select([handle], [], [], 5)[0], "stop the abandoned SSH command")
    except (FileNotFoundError, ProcessLookupError):
        pass
    finally:
        os.close(handle)


@contextmanager
def idle_installation(directory, *, timeout=45):
    try:
        descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        yield
        return
    try:
        deadline = monotonic() + timeout
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                require(monotonic() < deadline, "wait for the installation transaction before cleanup")
                sleep(0.2)
        yield
    finally:
        os.close(descriptor)


@contextmanager
def recorded_command(login, pid_path, *arguments, stderr=subprocess.DEVNULL, transaction_directory=None):
    # Closing an SSH client can leave its non-PTY installer command running.
    launch = 'printf "%s\\n" "$$" > "$1"; shift; exec "$@"'
    command = login.command("/bin/sh", "-eu", "-c", launch, "rehearsal-command", pid_path, *arguments)
    with running(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=stderr) as process:
        try:
            yield process
        finally:
            stop_recorded_command(pid_path, arguments, grace=45 if transaction_directory is not None else 8)
            if transaction_directory is not None:
                # The remote launcher may have exited before the transaction releases its lock.
                with idle_installation(transaction_directory):
                    pass
            pid_path.unlink(missing_ok=True)


@contextmanager
def guarded_apply(login, control, *arguments, stderr=subprocess.DEVNULL, successful=True):
    control.mkdir(mode=0o700)
    (control / "lease").touch(mode=0o600, exist_ok=False)
    helper = Path(__file__).with_name("apply_session.py").resolve()
    command = ("python3", "-I", "-B", helper)
    try:
        with running(login.command(*command, "run", control, *arguments),
                     stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=stderr) as process:
            yield process
            status = process.returncode
            normal_exit = status is not None and 0 <= status < 126
            require(normal_exit and (status == 0) == successful and (control / "settled").is_file(),
                    "finish the remote installer and its helpers")
    except BaseException:
        # The local SSH command may already be gone. Settle over a fresh pinned connection.
        try:
            run(login.command(*command, "settle", control),
                "settle the exact remote installer and helpers", timeout=55)
        except RehearsalError:
            if not (control / "settled").exists():
                print("SSH installer cleanup remains unconfirmed. Retaining its private fixture state.",
                      file=sys.stderr, flush=True)
        raise


@dataclass(frozen=True)
class Operator:
    client_config: Path
    home: Path
    ca: Path

    def ssh(self, *args):
        return ["ssh", "-F", str(self.client_config), *args]

    def command(self, *args, tty=False):
        # Only the SSH facts and explicitly named fixture settings reach the installer.
        private_env = shlex.join([
            "env", "-i", f"HOME={self.home}", f"USER={pwd.getpwuid(os.getuid()).pw_name}",
            f"SSL_CERT_FILE={self.ca}", "PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
            "TERM=xterm", "LANG=C.UTF-8", "NO_COLOR=1",
            *[f"{key}={os.environ[key]}" for key in
              ("GITHUB_ACTIONS", "RUNNER_ENVIRONMENT", "RUNNER_OS", "RUNNER_ARCH")],
        ])
        command = shlex.join([str(arg) for arg in args])
        remote = (
            f"umask 077 && cd {shlex.quote(str(self.home))} && exec {private_env} "
            f'SSH_CONNECTION="$SSH_CONNECTION" SSH_CLIENT="$SSH_CLIENT" '
            f'SSH_TTY="$SSH_TTY" {command}'
        )
        return self.ssh("-tt" if tty else "-T", SSH_ALIAS, remote)


@contextmanager
def operator(root, network, edge, ca):
    require(os.getuid() != 0, "SSH operator must be nonroot")
    folder = root / "ssh"
    folder.mkdir(mode=0o700)
    home = root / "home"
    home.mkdir(mode=0o700)
    host_key = folder / "host-key"
    client_key = folder / "client-key"
    for key in (host_key, client_key):
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
            "generate temporary SSH keys")
    authorized_keys = client_key.with_suffix(".pub")
    known_hosts = folder / "known-hosts"
    known_hosts.write_text(f"{SSH_ALIAS} {host_key.with_suffix('.pub').read_text()}")
    user = pwd.getpwuid(os.getuid()).pw_name
    port = 2222
    server_config = folder / "sshd_config"
    server_config.write_text(
        f"HostKey {host_key}\nPidFile none\nListenAddress 127.0.0.1:{port}\n"
        f"AuthorizedKeysCommand /usr/bin/cat {authorized_keys}\nAllowUsers {user}\n"
        "AuthorizedKeysFile none\nAuthorizedKeysCommandUser root\n"
        "StrictModes yes\nPermitRootLogin no\nAuthenticationMethods publickey\n"
        "PasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM yes\n"
        "AllowTcpForwarding local\nPermitOpen 127.0.0.1:8766\n"
        "AllowAgentForwarding no\nX11Forwarding no\nPermitUserRC no\n"
    )
    namespace = ["sudo", "-n", "nsenter", f"--net={network}"]
    proxy = shlex.join([*namespace, "nc", "127.0.0.1", str(port)])
    client_config = folder / "ssh_config"
    client_config.write_text(
        f"Host {SSH_ALIAS}\nHostName {SSH_ALIAS}\nUser {user}\n"
        f"ProxyCommand {proxy}\nIdentityFile {client_key}\n"
        f"UserKnownHostsFile {known_hosts}\nGlobalKnownHostsFile /dev/null\n"
        "StrictHostKeyChecking yes\nIdentitiesOnly yes\nIdentityAgent none\n"
        "BatchMode yes\nControlMaster no\nConnectTimeout 3\n"
    )
    login = Operator(client_config, home, ca)
    with private_hosts_file(folder, edge=edge) as hosts:
        # The server alone overlays its edge names atop the client's loopback hosts file.
        service = [
            *namespace, "unshare", "--mount", "--propagation", "private",
            "/bin/sh", "-eu", "-c",
            'mount --bind "$1" /etc/hosts && exec /usr/sbin/sshd -D -e -f "$2"',
            "rehearsal-sshd", str(hosts), str(server_config),
        ]
        with running(service, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL) as server:
            deadline = monotonic() + 12
            while monotonic() < deadline:
                require(server.poll() is None, "start private SSH server")
                try:
                    identity = run(login.command("id", "-u"), "open pinned SSH session", timeout=4)
                except RehearsalError:
                    sleep(0.2)
                    continue
                require(identity.strip() == str(os.getuid()).encode(), "check SSH operator identity")
                break
            else:
                raise RehearsalError("open pinned SSH session")
            yield login


@contextmanager
def terminal(operator, binary, *arguments, plain=True, forbidden_output=()):
    master, slave = os.openpty()
    try:
        size = struct.pack("HHHH", 28, 100, 0, 0)
        fcntl.ioctl(slave, termios.TIOCSWINSZ, size)
        options = ("--plain",) if plain else ()
        with running(operator.command(binary, *arguments, *options, tty=True),
                     stdin=slave, stdout=slave, stderr=slave) as process:
            os.close(slave)
            slave = None
            try:
                yield Terminal(master, process, forbidden_output)
            finally:
                if process.poll() is None:
                    try:
                        os.write(master, b"\x03")
                        process.wait(timeout=5)
                    except (OSError, subprocess.TimeoutExpired):
                        pass
    finally:
        os.close(master)
        if slave is not None:
            os.close(slave)


class Terminal:
    def __init__(self, fd, process, forbidden_output):
        self.fd = fd
        self.process = process
        self.pending = ""
        self.forbidden_output = forbidden_output
        self.output_overlap = ""
        self.overlap_size = max(map(len, forbidden_output), default=1) - 1

    def read(self, deadline, stage):
        if not select.select([self.fd], [], [], max(0, deadline - monotonic()))[0]:
            raise RehearsalError(stage)
        try:
            data = os.read(self.fd, 8192)
        except OSError as error:
            if error.errno != errno.EIO:
                raise
            data = b""
        text = data.decode("utf-8", errors="replace").replace("\r", "")
        if self.forbidden_output:
            observed = self.output_overlap + text
            require(not any(value in observed for value in self.forbidden_output),
                    "keep sensitive inputs and forbidden prompts out of the guided transcript")
            self.output_overlap = observed[-self.overlap_size:] if self.overlap_size else ""
        return text

    def expect(self, pattern, stage, timeout=25):
        deadline = monotonic() + timeout
        while monotonic() < deadline:
            found = re.search(pattern, self.pending, flags=re.I | re.M)
            if found:
                self.pending = self.pending[found.end():]
                return found
            part = self.read(deadline, stage)
            require(part and len(self.pending) < OUTPUT_LIMIT, stage)
            self.pending += part
        raise RehearsalError(stage)

    def screen(self, *labels, stage, timeout=25):
        deadline = monotonic() + timeout
        while monotonic() < deadline:
            visible = TERMINAL_CSI.sub("", self.pending)
            if all(label in visible for label in labels):
                # Let the current redraw settle before sending another keystroke.
                remaining = max(0, deadline - monotonic())
                if not select.select([self.fd], [], [], min(remaining, 0.08))[0]:
                    self.pending = ""
                    return visible
            part = self.read(deadline, stage)
            require(part and len(self.pending) + len(part) <= OUTPUT_LIMIT, stage)
            self.pending += part
        raise RehearsalError(stage)

    def handoff(self, code_shape):
        deadline = monotonic() + 25
        stage = "show the private SSH forward and one-time code"
        while monotonic() < deadline:
            command = re.search(r"^[ \t]*(ssh -N [^\n]+)$", self.pending, re.M)
            code = re.search(r"^[ \t]+(" + code_shape + r")[ \t]*$", self.pending, re.M)
            if command and code:
                self.pending = self.pending[max(command.end(), code.end()):]
                return command.group(1).strip(), code.group(1)
            part = self.read(deadline, stage)
            require(part and len(self.pending) < OUTPUT_LIMIT, stage)
            self.pending += part
        raise RehearsalError(stage)

    def send_keys(self, keys):
        os.write(self.fd, keys)

    def answer(self, text):
        self.send_keys(text.encode() + b"\r")

    def finish(self, *, successful=True, timeout=15, capture=False):
        stage = "guided installer exits with the expected status"
        deadline = monotonic() + timeout
        transcript = self.pending if capture else ""
        while part := self.read(deadline, stage):
            require(monotonic() < deadline, stage)
            if capture:
                require(len(transcript) + len(part) <= OUTPUT_LIMIT, stage)
                transcript += part
        require((self.process.wait(timeout=5) == 0) == successful, stage)
        return transcript


@contextmanager
def forward(operator, prompted):
    # Tokenize the displayed command, then use only the expected options and target.
    tokens = shlex.split(prompted)
    require(tokens in (
        ["ssh", "-N", "-o", "ExitOnForwardFailure=yes", "-L", FORWARD, SSH_ALIAS],
        ["ssh", "-N", "-L", FORWARD, SSH_ALIAS],
    ), "verify prompted SSH forwarding command")
    with running(operator.ssh("-o", "ExitOnForwardFailure=yes", *tokens[1:]),
                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                 stderr=subprocess.DEVNULL) as connection:
        yield connection
