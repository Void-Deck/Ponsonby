"""Supplementary native test: pass the absolute path to a compiled ponsonby-stage CLI."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import io
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
from threading import Event
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy"))

from first_install.enrollment import MailcowRegistration, Registration, RegistrationRefused
from first_install.stack import Host, SetupError


PRODUCTION_DATA = "/var/lib/ponsonby"
PRODUCTION_CLI = "/opt/ponsonby/ponsonby-stage"
PRODUCTION_RELAY = "/run/ponsonby-mail-link"
PRODUCTION_CA = "/etc/ssl/certs/ca-certificates.crt"
STATE_DIRECTORIES = ("grants", "anchor", "config", "key", "reader", "sessions")
LOCAL_IMAGE = "sha256:" + "a" * 64
VERIFIED = b'{"status":"providers-verified"}\n'
INSTALLATION_KEY_VERIFIED = b'{"status":"installation-key-verified"}\n'
MAILBOX_OWNERS_ACTIVE = {"status": "mailbox-owners-active"}
NO_INSTALLED_GRANTS = {"listEnabled": False, "plainTextBody": False}
INSTALLED_OWNER_REFUSED = b"Installed owner command refused.\n"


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
        self.enrollment_files = {}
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

    def relocate_payload(self, payload, locations):
        native = io.BytesIO()
        names = set()
        enrollment_files = {}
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
                    enrollment_files[member.name] = contents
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
        for forbidden in ("imap-password", "access.json", "account-mail-policy.json"):
            if forbidden in names:
                raise AssertionError(f"server enrollment includes mailbox-specific file {forbidden}")
        if not {"owner.json", "config.json"} <= names:
            raise AssertionError("enrollment archive is missing owner or configuration data")
        self.enrollment_files = {name: json.loads(value) for name, value in enrollment_files.items()}
        return native.getvalue()

    def snapshot(self):
        return {
            path.relative_to(self.data): (stat.S_IMODE(path.stat().st_mode), path.read_bytes())
            for path in self.data.rglob("*")
            if path.is_file()
        }

    def command(self, *arguments):
        return subprocess.run(
            (self.binary, *arguments), cwd=self.root, capture_output=True, timeout=30, check=False,
            umask=0o077,
        )

    def verify(self):
        return self.command("verify-server-install", self.data, self.relay, self.ca_file)

    def activate_mailbox_owners(self):
        before = self.snapshot()
        completed = self.command("owner-installed", self.data, "activate-mailbox-owners")
        if completed.returncode != 0:
            raise SetupError(f"native mailbox-owner activation failed with exit {completed.returncode}")
        if json.loads(completed.stdout) != MAILBOX_OWNERS_ACTIVE:
            raise AssertionError("activation returned an unexpected receipt")
        after = self.snapshot()
        protected_before = {path: value for path, value in before.items() if path.parts[0] != "sessions"}
        protected_after = {path: value for path, value in after.items() if path.parts[0] != "sessions"}
        if protected_before != protected_after:
            raise AssertionError("activation changed state outside the sessions directory")
        if before == after:
            raise AssertionError("fresh activation did not persist mailbox-owner mode")

    def doctor_local(self):
        completed = self.command("owner-installed", self.data, "doctor-local")
        if completed.returncode != 0:
            raise RuntimeError(f"native doctor-local failed with exit {completed.returncode}")
        return json.loads(completed.stdout)


def tls_context(root, certificate, hostname, *, create_authority=False):
    root.mkdir(mode=0o700)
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
    ca_key = certificate.with_suffix(".key")
    server_key = root / "server-key.pem"
    request = root / "server.csr"
    server_certificate = root / "server-cert.pem"
    commands = []
    if create_authority:
        commands.append(
            ("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "1",
             "-config", configuration, "-extensions", "ca_extensions", "-keyout", ca_key, "-out", certificate),
        )
    commands.extend((
        ("req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256", "-config", configuration,
         "-subj", f"/CN={hostname}", "-keyout", server_key, "-out", request),
        ("x509", "-req", "-in", request, "-CA", certificate, "-CAkey", ca_key, "-set_serial", "1" if create_authority else "2",
         "-sha256", "-days", "1", "-extfile", configuration, "-extensions", "server_extensions",
         "-out", server_certificate),
    ))
    for arguments in commands:
        generated = subprocess.run(
            ("openssl", *arguments), cwd=root, capture_output=True, timeout=25, check=False, umask=0o077,
        )
        if generated.returncode:
            raise RuntimeError(f"local TLS fixture {arguments[0]} failed with exit {generated.returncode}")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    # Session tickets can write after the handshake-only client has already closed.
    context.num_tickets = 0
    context.load_cert_chain(server_certificate, server_key)
    return context


@contextmanager
def tls_listener(path):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(path))
        try:
            listener.listen(1)
            listener.settimeout(0.2)
            yield listener
        finally:
            path.unlink()


def observe_tls(listener, context, finished):
    while True:
        try:
            connection, _address = listener.accept()
            break
        except socket.timeout:
            if finished.is_set():
                return "no connection"

    with connection:
        connection.settimeout(5)
        try:
            with context.wrap_socket(connection, server_side=True) as tls:
                payload = tls.recv(1)
        except (ssl.SSLError, ConnectionResetError):
            return "connection rejected"
    if payload:
        raise AssertionError("provider verification sent application data")
    return "handshake only"


@contextmanager
def relay_peers(relay, https, imaps):
    finished = Event()
    with tls_listener(relay / "https.sock") as https_socket, \
            tls_listener(relay / "imaps.sock") as imaps_socket, \
            ThreadPoolExecutor(max_workers=2) as peers:
        https_peer = peers.submit(observe_tls, https_socket, https, finished)
        imaps_peer = peers.submit(observe_tls, imaps_socket, imaps, finished)
        try:
            yield https_peer, imaps_peer
        finally:
            finished.set()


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
            image=LOCAL_IMAGE,
        )
        self.mailcow = MailcowRegistration(client_id="upstream", client_secret="fictional-secret")

    def test_activates_mailbox_owners_without_installation_grants_and_refuses_reinitialization(self):
        registration = Registration.generate(self.host, self.mailcow)
        registration.install(self.stack)

        self.assertEqual(self.stack.doctor_local(), NO_INSTALLED_GRANTS)
        original = self.stack.snapshot()
        self.assertTrue(original)
        with self.assertRaises(SetupError):
            Registration.generate(self.host, self.mailcow).install(self.stack)
        self.assertTrue(original == self.stack.snapshot(), "refused enrollment changed the installed files")
        self.assertEqual(self.stack.doctor_local(), NO_INSTALLED_GRANTS)

    def install_with_mounted_grant_key(self):
        Registration.generate(self.host, self.mailcow).install(self.stack)
        managed = self.stack.data / "key" / "grant.key"
        mount = self.root / "data-key"
        mount.mkdir(mode=0o700)
        candidate = mount / "grant.key"
        candidate.touch(mode=0o600, exist_ok=False)
        candidate.write_bytes(managed.read_bytes())
        return managed, candidate

    def installation_key_verification_snapshot(self):
        entries = {}
        for path in (self.root, *self.root.rglob("*")):
            metadata = path.lstat()
            contents = path.read_bytes() if stat.S_ISREG(metadata.st_mode) else None
            entries[path.relative_to(self.root)] = (
                metadata.st_dev, metadata.st_ino, metadata.st_mode, metadata.st_nlink,
                metadata.st_uid, metadata.st_gid, metadata.st_size, metadata.st_mtime_ns,
                metadata.st_ctime_ns, contents,
            )
        return entries

    def assert_installation_key_command(self, *arguments, accepted):
        before = self.installation_key_verification_snapshot()
        completed = self.stack.command("owner-installed", self.stack.data, "verify-installation-key",
                                       *arguments)
        after = self.installation_key_verification_snapshot()
        self.assertTrue(before == after, "key verification changed the installation or its inputs")
        if accepted:
            self.assertEqual(completed.returncode, 0)
            self.assertTrue(completed.stdout == INSTALLATION_KEY_VERIFIED, "unexpected success receipt")
        else:
            self.assertNotEqual(completed.returncode, 0)
            self.assertTrue(completed.stdout == b"", "refusal produced unexpected stdout")
            self.assertTrue(completed.stderr == INSTALLED_OWNER_REFUSED, "unexpected refusal diagnostic")

    def test_verifies_owner_only_mounted_copy_without_contacting_providers(self):
        _, candidate = self.install_with_mounted_grant_key()
        context = tls_context(self.root / "valid-tls", self.stack.ca_file, self.host.mailcow,
                              create_authority=True)

        for mode in (0o400, 0o600):
            with self.subTest(mode=oct(mode)):
                candidate.chmod(mode)
                with relay_peers(self.stack.relay, https=context, imaps=context) as peers:
                    self.assert_installation_key_command(candidate, accepted=True)
                self.assertEqual([peer.result() for peer in peers], ["no connection", "no connection"])

    def test_verifies_mounted_copy_without_managed_key_file(self):
        managed, candidate = self.install_with_mounted_grant_key()
        managed.unlink()

        self.assert_installation_key_command(candidate, accepted=True)

    def test_rejects_wrong_mounted_key_even_when_managed_key_is_valid(self):
        _, candidate = self.install_with_mounted_grant_key()
        correct = candidate.read_bytes()
        candidate.write_bytes(bytes((correct[0] ^ 1,)) + correct[1:])

        self.assert_installation_key_command(candidate, accepted=False)

    def test_refuses_invalid_key_file_contents_and_permissions(self):
        _, candidate = self.install_with_mounted_grant_key()
        correct = candidate.read_bytes()
        for contents, mode in ((correct[:-1], 0o600), (correct + b"\n", 0o600),
                               (correct, 0o640), (correct, 0o700)):
            with self.subTest(size=len(contents), mode=oct(mode)):
                candidate.write_bytes(contents)
                candidate.chmod(mode)
                self.assert_installation_key_command(candidate, accepted=False)

    def test_refuses_unsafe_key_paths_and_invalid_arity(self):
        _, candidate = self.install_with_mounted_grant_key()
        inside = self.stack.data / "mounted-copy"
        inside.touch(mode=0o600, exist_ok=False)
        inside.write_bytes(candidate.read_bytes())
        file_link = self.root / "key-link"
        file_link.symlink_to(candidate)
        mount_link = self.root / "mount-link"
        mount_link.symlink_to(candidate.parent, target_is_directory=True)
        hard_link_source = self.root / "hard-link-source"
        hard_link_source.touch(mode=0o600, exist_ok=False)
        hard_link_source.write_bytes(candidate.read_bytes())
        hard_link = self.root / "hard-link"
        hard_link.hardlink_to(hard_link_source)

        for case, arguments in (
            ("missing file", (candidate.with_name("absent"),)),
            ("directory", (candidate.parent,)),
            ("file symlink", (file_link,)),
            ("directory symlink", (mount_link / candidate.name,)),
            ("hard link", (hard_link,)),
            ("relative path", (candidate.relative_to(self.root),)),
            ("parent traversal", (f"{candidate.parent}/../{candidate.parent.name}/{candidate.name}",)),
            ("inside installation root", (inside,)),
            ("missing argument", ()),
            ("extra argument", (candidate, "extra")),
        ):
            with self.subTest(case=case):
                self.assert_installation_key_command(*arguments, accepted=False)

    def test_enrollment_stores_server_settings_without_mailbox_policy(self):
        Registration.generate(self.host, self.mailcow).install(self.stack)

        direct = json.loads((self.stack.data / "config" / "config.json").read_bytes())
        self.assertIs(type(direct["schema"]), int)
        self.assertEqual(direct["schema"], 2)
        self.assertNotIn("user", direct["imap"])
        self.assertNotIn("passwordFile", direct["imap"])
        self.assertNotIn("mailcowOwner", direct["oauth"])
        owner = self.stack.enrollment_files["owner.json"]["enrollment"]
        self.assertIs(type(owner["schema"]), int)
        self.assertEqual(owner["schema"], 2)
        self.assertNotIn("mailbox", owner)
        self.assertNotIn("mailcowOwner", owner)
        self.assertFalse((self.stack.data / "reader" / "imap-password").exists())
        for filename in ("access.json", "account-mail-policy.json"):
            self.assertFalse((self.stack.data / "config" / filename).exists())
        self.assertEqual(self.stack.doctor_local(), NO_INSTALLED_GRANTS)

    def test_checks_both_tls_providers_without_application_data_or_installing(self):
        context = tls_context(self.root / "valid-tls", self.stack.ca_file, self.host.mailcow,
                              create_authority=True)
        registration = Registration.generate(self.host, self.mailcow)
        with relay_peers(self.stack.relay, https=context, imaps=context) as peers:
            registration.check(self.stack)
        self.assertEqual([peer.result() for peer in peers], ["handshake only", "handshake only"])
        self.assertEqual(self.stack.snapshot(), {})

    def test_owner_refuses_noncanonical_callback_before_contacting_either_relay(self):
        self.assertTrue(issubclass(RegistrationRefused, SetupError))
        context = tls_context(self.root / "valid-tls", self.stack.ca_file, self.host.mailcow,
                              create_authority=True)
        mailcow = MailcowRegistration(client_id="upstream", client_secret="fictional-secret",
                                      redirect="https://0x7f000001/callback")
        registration = Registration.generate(self.host, mailcow)

        with relay_peers(self.stack.relay, https=context, imaps=context) as peers:
            with self.assertRaises(RegistrationRefused):
                registration.check(self.stack)

        self.assertEqual([peer.result() for peer in peers], ["no connection", "no connection"])
        self.assertEqual(self.stack.snapshot(), {})

    def test_verify_server_install_authenticates_each_relay_and_reports_exact_success(self):
        Registration.generate(self.host, self.mailcow).install(self.stack)
        original = self.stack.snapshot()
        valid = tls_context(self.root / "valid-tls", self.stack.ca_file, self.host.mailcow,
                            create_authority=True)
        wrong_name = tls_context(self.root / "wrong-name", self.stack.ca_file, "other.example.test")
        untrusted = tls_context(self.root / "untrusted", self.root / "untrusted-ca.pem",
                                self.host.mailcow, create_authority=True)
        with relay_peers(self.stack.relay, https=valid, imaps=valid) as peers:
            verified = self.stack.verify()
        self.assertEqual(verified.returncode, 0)
        self.assertEqual(verified.stdout, VERIFIED)
        self.assertEqual([peer.result() for peer in peers], ["handshake only", "handshake only"])

        for bad_context, issue in ((wrong_name, "wrong name"), (untrusted, "untrusted issuer")):
            for bad_role in ("https", "imaps"):
                with self.subTest(issue=issue, relay=bad_role):
                    contexts = {"https": valid, "imaps": valid}
                    contexts[bad_role] = bad_context
                    with relay_peers(self.stack.relay, **contexts) as peers:
                        refused = self.stack.verify()
                    self.assertNotEqual(refused.returncode, 0)
                    self.assertNotIn(VERIFIED, refused.stdout)
                    failed_peer = peers[0] if bad_role == "https" else peers[1]
                    self.assertNotEqual(failed_peer.result(), "no connection")
                    for peer in peers:
                        peer.result()
                    self.assertEqual(self.stack.snapshot(), original)

    def test_rejects_legacy_or_mixed_direct_configuration(self):
        Registration.generate(self.host, self.mailcow).install(self.stack)
        path = self.stack.data / "config" / "config.json"
        valid = path.read_bytes()
        context = tls_context(self.root / "valid-tls", self.stack.ca_file, self.host.mailcow,
                              create_authority=True)
        with relay_peers(self.stack.relay, https=context, imaps=context) as peers:
            verified = self.stack.verify()
        self.assertEqual(verified.returncode, 0)
        self.assertEqual(verified.stdout, VERIFIED)
        self.assertEqual([peer.result() for peer in peers], ["handshake only", "handshake only"])

        for parent, field, value in (
            (None, "schema", 1),
            ("imap", "user", "fictional@example.test"),
            ("imap", "passwordFile", "/fictional/imap-password"),
            ("oauth", "mailcowOwner", "fictional@example.test"),
        ):
            with self.subTest(parent=parent, field=field):
                settings = json.loads(valid)
                target = settings if parent is None else settings[parent]
                target[field] = value
                path.write_text(json.dumps(settings), encoding="ascii")
                with relay_peers(self.stack.relay, https=context, imaps=context) as peers:
                    refused = self.stack.verify()
                self.assertNotEqual(refused.returncode, 0)
                self.assertNotIn(VERIFIED, refused.stdout)
                self.assertEqual([peer.result() for peer in peers], ["no connection", "no connection"])


    def test_owner_initialize_refuses_mixed_server_and_legacy_enrollment(self):
        Registration.generate(self.host, self.mailcow).install(self.stack)
        template = self.stack.enrollment_files["owner.json"]

        for field, value in (
            (None, None),
            ("schema", 1),
            ("mailbox", "fictional@example.test"),
            ("mailcowOwner", "fictional@example.test"),
        ):
            with self.subTest(field=field):
                work = self.root / f"owner-{field}"
                work.mkdir(mode=0o700)
                stack = NativeStack(work, STAGE_BINARY)
                owner = json.loads(relocate_paths(json.dumps(template), {PRODUCTION_DATA: str(stack.data)}))
                owner["uid"] = os.getuid()
                if field is not None:
                    owner["enrollment"][field] = value
                path = work / "owner.json"
                with open(path, "x", opener=lambda name, flags: os.open(name, flags, 0o400)) as stream:
                    json.dump(owner, stream)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o400)

                initialized = stack.command("owner", path, "initialize")
                if field is None:
                    self.assertEqual(initialized.returncode, 0)
                    self.assertTrue(stack.snapshot())
                else:
                    self.assertNotEqual(initialized.returncode, 0)
                    self.assertEqual(stack.snapshot(), {})


if __name__ == "__main__":
    if len(sys.argv) < 2 or not Path(sys.argv[1]).is_absolute() or os.getuid() == 0:
        raise SystemExit("pass an absolute ponsonby-stage executable path and run as a non-root user")
    STAGE_BINARY = Path(sys.argv.pop(1)).resolve(strict=True)
    if not STAGE_BINARY.is_file() or not os.access(STAGE_BINARY, os.X_OK):
        raise SystemExit("ponsonby-stage must be an executable file")
    unittest.main()
