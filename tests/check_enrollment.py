"""Supplementary native test: pass the absolute path to a compiled ponsonby-stage CLI."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import io
import json
import os
from pathlib import Path
import re
import shlex
import socket
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy"))

from first_install.enrollment import Mailbox, Registration
from first_install.stack import Host, SetupError


PRODUCTION_DATA = "/var/lib/ponsonby"
PRODUCTION_CLI = "/opt/ponsonby/ponsonby-stage"
PRODUCTION_RELAY = "/run/ponsonby-mail-link"
PRODUCTION_CA = "/etc/ssl/certs/ca-certificates.crt"
STATE_DIRECTORIES = ("grants", "anchor", "config", "key", "reader", "sessions")


def relocate_paths(text, locations):
    paths = "|".join(re.escape(path) for path in locations)
    return re.sub(paths, lambda match: locations[match.group()], text)


class NativeStack:
    """Adapt the declared container paths and UID to a disposable native directory."""

    def __init__(self, root, binary):
        self.root = root
        self.binary = binary
        self.stage = root / "ponsonby-stage"
        self.stage.symlink_to(binary)
        self.data = root / "data"
        self.data.mkdir(mode=0o700)
        self.relay = root / "relay"
        self.relay.mkdir(mode=0o700)
        self.ca_file = root / "cert.pem"
        for name in STATE_DIRECTORIES:
            (self.data / name).mkdir(mode=0o700)

    def run_private(self, script, payload, *, temporary):
        with tempfile.TemporaryDirectory(prefix="work-", dir=self.root) as work:
            data = self.data
            if temporary:
                data = Path(work) / "data"
                data.mkdir(mode=0o700)
            locations = {
                PRODUCTION_DATA: str(data), PRODUCTION_CLI: str(self.stage), "/work": work,
                PRODUCTION_RELAY: str(self.relay), PRODUCTION_CA: str(self.ca_file),
            }
            native_payload = self.relocate_payload(payload, locations)
            remapped = relocate_paths(script, locations)
            remapped = re.sub(r"\b62070\b", str(os.getuid()), remapped)
            completed = subprocess.run(
                ("/bin/sh", "-ec", remapped), cwd=work, input=native_payload,
                capture_output=True, timeout=45, check=False, umask=0o077,
            )
        if completed.returncode != 0:
            raise SetupError(f"native private operation failed with exit {completed.returncode}")
        return completed.stdout

    @staticmethod
    def relocate_payload(payload, locations):
        native = io.BytesIO()
        names = set()
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as original, \
                tarfile.open(fileobj=native, mode="w", format=tarfile.USTAR_FORMAT) as translated:
            for member in original:
                if not member.isfile() or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", member.name):
                    raise AssertionError("enrollment archive must contain only top-level regular files")
                if member.name in names:
                    raise AssertionError("duplicate enrollment archive member")
                names.add(member.name)
                with original.extractfile(member) as source:
                    contents = source.read()
                if member.name in {"owner.json", "config.json"}:
                    value = json.loads(contents)
                    if member.name == "owner.json":
                        if value["uid"] != 62070:
                            raise AssertionError("owner configuration must select the container UID")
                        for field, directory in (("grantDir", "grants"), ("anchorDir", "anchor"),
                                                 ("sessionDir", "sessions")):
                            if value[field] != f"{PRODUCTION_DATA}/{directory}":
                                raise AssertionError(f"owner configuration misplaced {field}")
                        value["uid"] = os.getuid()
                    contents = relocate_paths(json.dumps(value), locations).encode()
                relocated = tarfile.TarInfo(member.name)
                relocated.size = len(contents)
                relocated.mode = member.mode
                relocated.uid = os.getuid()
                relocated.gid = os.getgid()
                translated.addfile(relocated, io.BytesIO(contents))
        if not {"owner.json", "config.json"} <= names:
            raise AssertionError("enrollment archive is missing owner or configuration data")
        return native.getvalue()

    def snapshot(self):
        return {
            path.relative_to(self.data): (stat.S_IMODE(path.stat().st_mode), path.read_bytes())
            for path in self.data.rglob("*")
            if path.is_file()
        }

    def doctor_local(self):
        completed = subprocess.run(
            (self.binary, "owner-installed", self.data, "doctor-local"), cwd=self.root,
            capture_output=True, timeout=45, check=False,
        )
        if completed.returncode != 0:
            raise RuntimeError(f"native doctor-local failed with exit {completed.returncode}")
        return json.loads(completed.stdout)


def tls_context(root, certificate, hostname):
    configuration = root / "openssl.cnf"
    configuration.write_text(f"""[ req ]
prompt = no
distinguished_name = req_subject
[ req_subject ]
CN = Ponsonby native fixture CA
[ ca_extensions ]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[ server_extensions ]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
authorityKeyIdentifier = keyid, issuer
subjectAltName = DNS:{hostname}
""", encoding="ascii")
    ca_key = root / "ca-key.pem"
    server_key = root / "server-key.pem"
    request = root / "server.csr"
    server_certificate = root / "server-cert.pem"
    for arguments in (
        ("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "1",
         "-config", configuration, "-extensions", "ca_extensions", "-keyout", ca_key, "-out", certificate),
        ("req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256", "-config", configuration,
         "-subj", f"/CN={hostname}", "-keyout", server_key, "-out", request),
        ("x509", "-req", "-in", request, "-CA", certificate, "-CAkey", ca_key, "-set_serial", "1",
         "-sha256", "-days", "1", "-extfile", configuration, "-extensions", "server_extensions",
         "-out", server_certificate),
    ):
        generated = subprocess.run(
            ("openssl", *arguments), cwd=root, capture_output=True, timeout=25, check=False, umask=0o077,
        )
        if generated.returncode:
            raise RuntimeError(f"local TLS fixture {arguments[0]} failed with exit {generated.returncode}")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(server_certificate, server_key)
    return context


@contextmanager
def tls_listener(path):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(path))
        try:
            listener.listen(1)
            listener.settimeout(12)
            yield listener
        finally:
            path.unlink()


def serve_https(listener, context, optional):
    try:
        connection, _address = listener.accept()
    except socket.timeout:
        if optional:
            return False
        raise
    with connection:
        connection.settimeout(12)
        with context.wrap_socket(connection, server_side=True):
            return True


def serve_imap(listener, context, mailbox, accept_login):
    connection, _address = listener.accept()
    with connection:
        connection.settimeout(12)
        with context.wrap_socket(connection, server_side=True) as tls, tls.makefile("rwb", buffering=0) as stream:
            stream.write(b"* OK [CAPABILITY IMAP4rev1] Fixture ready\r\n")
            tag, command, *arguments = shlex.split(stream.readline(4096).decode("ascii"))
            if command.upper() != "LOGIN" or arguments != [mailbox.address, mailbox.password]:
                raise AssertionError("expected LOGIN for the fictional mailbox only")
            reply = "OK LOGIN accepted" if accept_login else "NO LOGIN denied"
            stream.write(f"{tag} {reply}\r\n".encode("ascii"))
            try:
                followup = stream.readline(4096)
            except BrokenPipeError:
                return
            if followup:
                tag, command = shlex.split(followup.decode("ascii"))
                if command.upper() != "LOGOUT":
                    raise AssertionError("provider check sent a command beyond LOGIN and LOGOUT")
                stream.write(f"* BYE Fictional IMAP fixture\r\n{tag} OK LOGOUT\r\n".encode("ascii"))


class EnrollmentTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="ponsonby-native-", dir="/tmp")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.stack = NativeStack(self.root, STAGE_BINARY)
        self.host = Host(
            directory=self.root / "install",
            project="native-first-install",
            mcp="mcp.example.test",
            issuer="sign-in.example.test",
            mailcow="mailcow.example.test",
            proxy_network="fictional-proxy",
            mail_network="fictional-mail",
            imaps="fictional-imaps",
            https="fictional-https",
            resolver="",
            entrypoint="websecure",
        )
        self.mailbox = Mailbox(address="owner@example.test", password="fictional-pass", client_id="upstream",
                               client_secret="fictional-secret", listing=True, body=True)

    def test_installs_read_only_permissions_and_refuses_reinitialization(self):
        registration = Registration.generate(self.host, self.mailbox)
        registration.install(self.stack)

        expected_permissions = {"listEnabled": True, "plainTextBody": True}
        self.assertEqual(self.stack.doctor_local(), expected_permissions)
        original = self.stack.snapshot()
        self.assertTrue(original)
        with self.assertRaises(SetupError):
            Registration.generate(self.host, self.mailbox).install(self.stack)
        self.assertTrue(original == self.stack.snapshot(), "refused enrollment changed the installed files")
        self.assertEqual(self.stack.doctor_local(), expected_permissions)

    def test_checks_tls_and_login_without_installing(self):
        context = tls_context(self.root, self.stack.ca_file, self.host.mailcow)
        registration = Registration.generate(self.host, self.mailbox)
        for accept_login in (True, False):
            with self.subTest(accept_login=accept_login), \
                    tls_listener(self.stack.relay / "https.sock") as https, \
                    tls_listener(self.stack.relay / "imaps.sock") as imap, \
                    ThreadPoolExecutor(max_workers=2) as peers:
                https_peer = peers.submit(serve_https, https, context, not accept_login)
                imap_peer = peers.submit(serve_imap, imap, context, self.mailbox, accept_login)
                if accept_login:
                    registration.check(self.stack)
                    self.assertTrue(https_peer.result())
                else:
                    with self.assertRaises(SetupError):
                        registration.check(self.stack)
                    https_peer.result()
                imap_peer.result()
            self.assertEqual(self.stack.snapshot(), {})


if __name__ == "__main__":
    if len(sys.argv) < 2 or not Path(sys.argv[1]).is_absolute() or os.getuid() == 0:
        raise SystemExit("pass an absolute ponsonby-stage executable path and run as a non-root user")
    STAGE_BINARY = Path(sys.argv.pop(1)).resolve(strict=True)
    if not STAGE_BINARY.is_file() or not os.access(STAGE_BINARY, os.X_OK):
        raise SystemExit("ponsonby-stage must be an executable file")
    unittest.main()
