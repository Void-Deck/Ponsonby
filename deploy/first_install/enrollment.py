# SPDX-License-Identifier: AGPL-3.0-only
"""Translate one reviewed browser submission into the installed Rust profiles."""

from dataclasses import dataclass, field
import hashlib
import io
import json
import re
import secrets
import subprocess
import tarfile
from urllib.parse import urlsplit

from .stack import Host, SetupError, Stack

ROOT = "/var/lib/ponsonby"
CALLBACK = "https://chatgpt.com/connector_platform_oauth_redirect"
FIELDS = ["from", "subject", "receivedAt", "read"]


@dataclass(frozen=True, repr=False)
class Mailbox:
    address: str
    password: str
    client_id: str
    client_secret: str
    listing: bool
    body: bool
    redirect: str = CALLBACK

    def validate(self):
        for value in (self.address, self.client_id, self.client_secret, self.password, self.redirect):
            if (not value.strip() or len(value.encode()) > 1024 or
                    any(not c.isprintable() for c in value)):
                raise ValueError("Use single-line values for all registration fields.")
        if (not re.fullmatch(r"[^@*\s]+@[^@*\s]+", self.address)
                or ":" in self.client_id or self.address != self.address.lower()):
            raise ValueError("Check the Mailcow client ID and use the lowercase mailbox login.")
        try:
            url = urlsplit(self.redirect)
            if url.hostname == "chatgpt.com" and self.redirect != CALLBACK:
                raise ValueError
            if (not self.redirect.startswith("https://") or not url.hostname
                    or url.username is not None or "#" in self.redirect or url.query
                    or any(c in self.redirect for c in (" ", "\\", "?"))
                    or not url.path.startswith("/") or url.port == 0):
                raise ValueError
        except ValueError:
            raise ValueError("Use the exact HTTPS client callback, including its path, "
                             "without a query or fragment.") from None


@dataclass(frozen=True)
class Client:
    identifier: str = field(default_factory=lambda: secrets.token_hex(16))
    secret: str = field(default_factory=lambda: secrets.token_urlsafe(32), repr=False)


def _openssl(*args, data=b""):
    try:
        return subprocess.run(["openssl", *args], input=data, capture_output=True,
                              check=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        raise SetupError("OpenSSL could not generate the signing key.") from None


def _archive(files):
    # The host chooses every member name. No credentials on disk, in argv or in Compose.
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in files.items():
            member = tarfile.TarInfo(name)
            member.size, member.mode = len(data), 0o400
            archive.addfile(member, io.BytesIO(data))
    return stream.getvalue()


@dataclass(frozen=True, repr=False)
class Registration:
    client: Client
    payload: bytes
    listing: bool
    body: bool

    @classmethod
    def generate(cls, host: Host, mailbox: Mailbox, client: Client | None = None):
        host.validate()
        mailbox.validate()
        client = client or Client()
        private = _openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072")
        public = _openssl("pkey", "-pubout", data=private)
        der = _openssl("pkey", "-pubout", "-outform", "DER", data=private)
        key = secrets.token_bytes(32)
        ids = {name: secrets.token_hex(16) for name in ("ownerId", "connectionId", "mailboxId")}
        oauth = {
            "issuer": f"https://{host.issuer}", "resource": f"https://{host.mcp}/mcp",
            "clientId": client.identifier, "subject": secrets.token_urlsafe(32),
            "redirectUri": mailbox.redirect, "mailcowOrigin": f"https://{host.mailcow}",
            "mailcowOwner": mailbox.address, "mailcowClientId": mailbox.client_id,
        }
        imap = {"host": "127.0.0.1", "port": 1993, "servername": host.mailcow}
        config = {
            **ids, "stateDir": f"{ROOT}/grants", "anchorDir": f"{ROOT}/anchor",
            "keyFile": f"{ROOT}/key/grant.key",
            "imap": {**imap, "user": mailbox.address, "passwordFile": f"{ROOT}/reader/imap-password"},
            "oauth": {
                **oauth, "mode": "mailcow", "stateDir": f"{ROOT}/sessions",
                "mailcowConnect": {"host": "127.0.0.1", "port": 1443},
                "publicKeyFile": f"{ROOT}/reader/issuer.pem",
                "privateKeyFile": f"{ROOT}/reader/issuer-private.pem",
                "clientSecretFile": f"{ROOT}/reader/client-secret",
                "mailcowClientSecretFile": f"{ROOT}/reader/mailcow-client-secret",
            },
        }
        # Only the disposable owner process gets this write-capable profile.
        owner = {
            "uid": 62070, "grantDir": config["stateDir"], "anchorDir": config["anchorDir"],
            "sessionDir": config["oauth"]["stateDir"], "grantKey": list(key),
            "enrollment": {
                **ids, **oauth, "mailbox": mailbox.address,
                "imapHost": imap["host"], "imapPort": imap["port"], "imapServerName": host.mailcow,
                "signingKeyFingerprint": hashlib.sha256(der).hexdigest(),
            },
        }
        selection = {"listEnabled": mailbox.listing, "plainTextBody": mailbox.body,
                     "listFields": FIELDS if mailbox.listing else []}
        payload = _archive({
            "config.json": json.dumps(config).encode(), "owner.json": json.dumps(owner).encode(),
            "grant.key": key, "issuer.pem": public, "issuer-private.pem": private,
            "client-secret": client.secret.encode(), "mailcow-client-secret": mailbox.client_secret.encode(),
            "imap-password": mailbox.password.encode(), "access.json": json.dumps(selection).encode(),
        })
        return cls(client, payload, mailbox.listing, mailbox.body)

    def check(self, stack: Stack):
        # Prove TLS to the selected Mailcow name, then authenticate IMAP in disposable storage.
        receipt = stack.run_private(_STAGE + _BOOTSTRAP + _PROVIDERS, self.payload, temporary=True)
        if receipt != b'{"status":"providers-verified"}\n':
            raise SetupError("Mailcow verification was incomplete.")

    def install(self, stack: Stack):
        raw = stack.run_private(_BOOTSTRAP + _READBACK, self.payload, temporary=False)
        try:
            result = json.loads(raw)
        except (ValueError, UnicodeError):
            result = None
        if result != {"listEnabled": self.listing, "plainTextBody": self.body}:
            raise SetupError("The saved inbox permissions could not be verified.")


# Static shell input only. The isolated process receives an in-memory archive via stdin.
_STAGE = """umask 077
cd /var/lib/ponsonby
mkdir config key reader grants anchor sessions
"""
_BOOTSTRAP = r"""
set -C
umask 077
cd /var/lib/ponsonby
for dir in config key reader grants anchor sessions; do
    test -d "$dir" && test ! -L "$dir" || exit 1
    for entry in "$dir"/* "$dir"/.[!.]* "$dir"/..?*; do
        if test -e "$entry" || test -L "$entry"; then exit 1; fi
    done
done
tar -xmf - -C /work
cat /work/config.json > config/config.json
cat /work/grant.key > key/grant.key
for file in issuer.pem issuer-private.pem client-secret mailcow-client-secret imap-password; do
    cat "/work/$file" > "reader/$file"
done
stage=/opt/ponsonby/ponsonby-stage
"$stage" owner /work/owner.json initialize > /dev/null
status=$("$stage" owner-installed "$PWD" inbox-access --status)
revision=$(printf '%s\n' "$status" | sed -n 's/^.*"revision":"\([a-f0-9]\{32\}\)".*$/\1/p')
test "${#revision}" = 32
sed "s/^{/{\"expectedRevision\":\"$revision\",/" /work/access.json > /work/change.json
"$stage" owner /work/owner.json inbox-access --stdin-json < /work/change.json > /dev/null
"$stage" verify-upgrade "$PWD" > /dev/null
"""
_READBACK = '"$stage" owner-installed "$PWD" doctor-local'
_PROVIDERS = """
"$stage" verify-upgrade "$PWD" --providers /run/ponsonby-mail-link /etc/ssl/certs/ca-certificates.crt
"""
