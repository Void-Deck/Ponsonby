# SPDX-License-Identifier: AGPL-3.0-only
"""Translate one reviewed browser submission into the installed Rust profiles."""

from dataclasses import dataclass, field
from enum import Enum
import hashlib
import io
import json
import secrets
import subprocess
import tarfile
from urllib.parse import unquote, urlsplit

from .limits import DavSettings
from .stack import EXTERNAL_INSTALLATION_KEY, Host, SetupError, Stack, _json_object

ROOT = "/var/lib/ponsonby"
CALLBACK = "https://chatgpt.com/connector_platform_oauth_redirect"


@dataclass(frozen=True, repr=False)
class MailcowRegistration:
    client_id: str
    client_secret: str
    redirect: str = CALLBACK
    dav: DavSettings = DavSettings()

    def validate(self):
        self.dav.validate()
        for value in (self.client_id, self.client_secret, self.redirect):
            if (not value.strip() or len(value.encode()) > 1024 or
                    any(not c.isprintable() for c in value)):
                raise ValueError("Use single-line values for all registration fields.")
        if ":" in self.client_id:
            raise ValueError("Check the Mailcow OAuth client ID.")
        try:
            _check_callback(self.redirect)
        except ValueError:
            raise ValueError("Use the exact HTTPS client callback with a lowercase host and the registered path. "
                             "Omit the default port, dot segments, query and fragment.") from None


def _check_callback(value: str) -> None:
    """Catch common form mistakes. The Rust owner validates the exact URL."""
    url = urlsplit(value)
    if not value.startswith("https://") or not url.hostname or url.username is not None:
        raise ValueError
    if url.hostname == "chatgpt.com" and value != CALLBACK:
        raise ValueError
    if (url.netloc != url.netloc.lower() or url.port in (0, 443)
            or any(c in value for c in (" ", "\\", "?", "#"))
            or not url.path.startswith("/")
            or any(unquote(segment) in (".", "..") for segment in url.path.split("/"))):
        raise ValueError


class RegistrationRefused(SetupError):
    """The owner rejected the registration before any provider check."""


class CheckStage(Enum):
    FILES = b"files"
    CALENDAR = b"calendar"
    LOCAL = b"local"
    PROVIDERS = b"providers"


class CheckFailed(SetupError):
    """Report a fixed stage only. Never pass process output to the browser."""

    def __init__(self, stage: CheckStage):
        super().__init__("The temporary enrollment failed.")
        self.stage = stage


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

    @classmethod
    def generate(cls, host: Host, mailcow: MailcowRegistration, client: Client | None = None):
        host.validate()
        mailcow.validate()
        client = client or Client()
        private = _openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072")
        public = _openssl("pkey", "-pubout", data=private)
        der = _openssl("pkey", "-pubout", "-outform", "DER", data=private)
        if host.installation_key_file is None:
            key = secrets.token_bytes(32)
            key_path = f"{ROOT}/key/grant.key"
            owner_key = {"grantKey": list(key)}
            key_payload = {"grant.key": key}
        else:
            key_path = EXTERNAL_INSTALLATION_KEY
            owner_key = {"grantKeyFile": key_path}
            key_payload = {}
        ids = {name: secrets.token_hex(16) for name in ("ownerId", "connectionId", "mailboxId")}
        oauth = {
            "issuer": f"https://{host.issuer}", "resource": f"https://{host.mcp}/mcp",
            "clientId": client.identifier, "subject": secrets.token_urlsafe(32),
            "redirectUri": mailcow.redirect, "mailcowOrigin": f"https://{host.mailcow}",
            "mailcowClientId": mailcow.client_id,
        }
        imap = {"host": "127.0.0.1", "port": 1993, "servername": host.mailcow}
        config = {
            "schema": 2, **ids, "stateDir": f"{ROOT}/grants", "anchorDir": f"{ROOT}/anchor",
            "keyFile": key_path,
            "imap": imap,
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
            "sessionDir": config["oauth"]["stateDir"], **owner_key,
            "enrollment": {
                "schema": 2, **ids, **oauth,
                "imapHost": imap["host"], "imapPort": imap["port"], "imapServerName": host.mailcow,
                "signingKeyFingerprint": hashlib.sha256(der).hexdigest(),
            },
        }
        options = {}
        if calendar := mailcow.dav.calendar_profile():
            options["account-calendars.json"] = json.dumps(calendar).encode()
        payload = _archive({
            **options,
            "config.json": json.dumps(config).encode(), "owner.json": json.dumps(owner).encode(),
            **key_payload, "issuer.pem": public, "issuer-private.pem": private,
            "client-secret": client.secret.encode(), "mailcow-client-secret": mailcow.client_secret.encode(),
        })
        return cls(client, payload)

    def check(self, stack: Stack):
        # Prove TLS on both routes in disposable storage before saving the registration.
        receipt = stack.run_private(_STAGE + _BOOTSTRAP + _PROVIDERS, self.payload, temporary=True)
        if receipt == b'{"status":"registration-refused"}\n':
            raise RegistrationRefused("The registration could not be initialized.")
        for stage in CheckStage:
            if receipt == b"check-failed " + stage.value + b"\n":
                raise CheckFailed(stage)
        if receipt != b'{"status":"providers-verified"}\n':
            raise SetupError("Mailcow verification was incomplete.")

    def install(self, stack: Stack):
        raw = stack.run_private(_BOOTSTRAP + _READBACK, self.payload, temporary=False)
        error = "The saved enrollment could not be verified."
        if _json_object(raw, error) != {"status": "verified", "consent": "unchanged"}:
            raise SetupError(error)
        stack.activate_mailbox_owners()


# Static shell input only. The isolated process receives an in-memory archive via stdin.
_STAGE = r"""umask 077
# Only disposable checks return a fixed failure receipt. The caller accepts
# exactly one success receipt, emitted by the provider verifier itself.
check=files
trap 'if test "$?" -ne 0; then printf "check-failed %s\n" "$check"; exit 0; fi' EXIT
cd /var/lib/ponsonby
mkdir config key reader grants anchor sessions
disposable=yes
"""
_BOOTSTRAP = r"""
set -C
umask 077
cd /var/lib/ponsonby
empty_directory() {
    test -d "$1" && test ! -L "$1" || exit 1
    for entry in "$1"/* "$1"/.[!.]* "$1"/..?*; do
        if test -e "$entry" || test -L "$entry"; then exit 1; fi
    done
}
for dir in config reader grants anchor sessions; do
    empty_directory "$dir"
done
tar -xmf - -C /work
if test -f /work/grant.key; then
    empty_directory key
    cat /work/grant.key > key/grant.key
fi
cat /work/config.json > config/config.json
for file in issuer.pem issuer-private.pem client-secret mailcow-client-secret; do
    cat "/work/$file" > "reader/$file"
done
stage=/opt/ponsonby/ponsonby-stage
if ! "$stage" owner /work/owner.json initialize > /dev/null; then
    test "${disposable:-no}" = yes || exit 1
    printf '%s\n' '{"status":"registration-refused"}'
    exit 0
fi
check=calendar
calendar=/work/account-calendars.json
if test -f "$calendar"; then
    if test "${disposable:-no}" = yes; then mkdir task-state task-anchor; fi
    receipt=$("$stage" owner-installed "$PWD" initialize-account-calendar-storage)
    store=$(printf '%s\n' "$receipt" | sed -n 's/^.*"storeId":"\([A-Za-z0-9_-]\{43\}\)".*$/\1/p')
    test "${#store}" = 43
    sed "s/\"storeId\": \"PENDING\"/\"storeId\": \"$store\"/" "$calendar" > config/account-calendars.json
fi
"""
_READBACK = '"$stage" owner-installed "$PWD" verify-upgrade'
_PROVIDERS = """
check=local
"$stage" owner-installed "$PWD" verify-upgrade > /dev/null
check=providers
"$stage" verify-server-install "$PWD" /run/ponsonby-mail-link /etc/ssl/certs/ca-certificates.crt
"""
