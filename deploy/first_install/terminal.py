# SPDX-License-Identifier: AGPL-3.0-only
"""Review installation limits and enroll over the operator's local terminal."""

from contextlib import contextmanager
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import secrets
import stat

from .enrollment import CALLBACK, CheckFailed, CheckStage, MailcowRegistration, Registration, _check_callback
from .handoff import _defer_cancellation
from .limits import FLAGS, NAMES, Limits
from .stack import SetupError, _trusted_parent

_MAX_INPUT = 16384
_PRIVATE_INPUT = "Use an owner-only JSON file in a private directory for the installation limits or registration."
_PRIVATE_OUTPUT = "Choose an unused absolute credentials file in an existing private directory with mode 0700."


@dataclass(frozen=True)
class Enrollment:
    mailcow: str
    redirect: str
    listing: bool
    body: bool
    limits: Limits

    @classmethod
    def parse(cls, data):
        permission_fields = FLAGS | {"listing", "body"}
        text_fields = NAMES | {"mailcow", "redirect"}
        if not isinstance(data, dict) or "mailcow" not in data or data.keys() - (permission_fields | text_fields):
            raise SetupError("Use only the documented installation limits fields and supply the Mailcow name.")
        if any(type(data[key]) is not bool for key in permission_fields & data.keys()):
            raise SetupError("Use true or false for permission limits.")
        if any(type(data[key]) is not str or not data[key].isprintable() or len(data[key].encode()) > 1024
               for key in text_fields & data.keys()):
            raise SetupError("Use short single-line values for names and the assistant callback.")
        limits = Limits(**{key: data[key] for key in (FLAGS | NAMES) & data.keys()})
        enrollment = cls(data["mailcow"], data.get("redirect", CALLBACK),
                         data.get("listing", False), data.get("body", False), limits)
        try:
            limits.validate_first_install(enrollment.listing, enrollment.body)
        except ValueError as problem:
            raise SetupError(str(problem)) from None
        try:
            _check_callback(enrollment.redirect)
        except ValueError:
            raise SetupError("Use the exact HTTPS client callback with a lowercase host and the registered path. "
                             "Omit the default port, dot segments, query and fragment.") from None
        return enrollment

    def review(self, issuer):
        return {"mailcow": self.mailcow, "mailcowCallback": f"https://{issuer}/callback",
                "assistantCallback": self.redirect,
                "limits": {"listing": self.listing, "body": self.body, **asdict(self.limits)}}

    def registration(self, data):
        fields = {"client_id", "client_secret"}
        if (not isinstance(data, dict) or data.keys() != fields
                or any(type(data[field]) is not str for field in fields)):
            raise SetupError("Supply the Mailcow OAuth client ID and secret in the private registration.")
        registration = MailcowRegistration(data["client_id"], data["client_secret"],
                                           self.listing, self.body, self.redirect, self.limits)
        try:
            registration.validate()
        except ValueError as problem:
            raise SetupError(str(problem)) from None
        return registration


def unique_object(pairs):
    if len(pairs) != len(dict(pairs)):
        raise ValueError("Duplicate fields.")
    return dict(pairs)


@contextmanager
def _private_parent(raw_path, error):
    path = Path(raw_path)
    if (path.anchor != "/" or not path.name or ".." in path.parts
            or raw_path.endswith("/") or not raw_path.isprintable()):
        raise SetupError(error)
    with _trusted_parent(path) as parent:
        metadata = os.fstat(parent)
        if metadata.st_uid != os.geteuid() or stat.S_IMODE(metadata.st_mode) != 0o700:
            raise SetupError(error)
        yield parent, path.name


def read_private_json(path):
    try:
        with _private_parent(path, _PRIVATE_INPUT) as (parent, name):
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            with os.fdopen(fd, "rb") as source:
                info = os.fstat(source.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
                        or stat.S_IMODE(info.st_mode) not in (0o400, 0o600)):
                    raise SetupError(_PRIVATE_INPUT)
                data = source.read(_MAX_INPUT + 1)
        if len(data) > _MAX_INPUT:
            raise SetupError(_PRIVATE_INPUT)
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique_object)
    except (OSError, ValueError, RecursionError):
        raise SetupError(_PRIVATE_INPUT) from None


@contextmanager
def _credential_destination(path):
    try:
        with _private_parent(path, _PRIVATE_OUTPUT) as (parent, name):
            try:
                os.stat(name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise SetupError(_PRIVATE_OUTPUT)
            if not os.access(".", os.W_OK | os.X_OK, dir_fd=parent):
                raise SetupError(_PRIVATE_OUTPUT)
            yield parent, name
    except OSError:
        raise SetupError(_PRIVATE_OUTPUT) from None


def _deliver_credentials(parent, name, client):
    # Make the name visible only after the entire file is private and flushed.
    temporary = ".ponsonby-credentials-" + secrets.token_hex(16)
    with _defer_cancellation():
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as destination:
                os.fchmod(destination.fileno(), 0o600)
                json.dump({"client_id": client.identifier, "client_secret": client.secret}, destination)
                destination.write("\n")
                destination.flush()
                os.fsync(destination.fileno())
            os.link(temporary, name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
        finally:
            os.unlink(temporary, dir_fd=parent)
        os.fsync(parent)


def install_terminal(host, stack_factory, mailcow, credentials_file):
    with _credential_destination(credentials_file) as (parent, name):
        registration = Registration.generate(host, mailcow)
        stack = stack_factory(host)
        try:
            stack.prepare()
            registration.check(stack)
            _deliver_credentials(parent, name, registration.client)
            registration.install(stack)
            stack.start()
        except (SetupError, KeyboardInterrupt, OSError) as error:
            # Stop only this attempt's staged network connections. Keep all
            # state that may have been written and any delivered credentials.
            recovery = "Keep any new installation files, Docker volumes and private credentials file. Inspect them before retrying."
            try:
                stack.stop_link()
            except SetupError as cleanup:
                recovery += " " + str(cleanup)
            if isinstance(error, CheckFailed):
                message = {
                    CheckStage.FILES: "Could not prepare disposable enrollment files.",
                    CheckStage.PERMISSIONS: "Could not apply the reviewed installation limits.",
                    CheckStage.LOCAL: "Could not verify the registration with the selected image.",
                    CheckStage.PROVIDERS: "Could not verify Mailcow. Check the certificate name, TLS certificates and private network.",
                }[error.stage]
            elif isinstance(error, SetupError):
                message = str(error)
            elif isinstance(error, KeyboardInterrupt):
                message = "Installation was interrupted."
            else:
                message = "Could not deliver the private credentials file."
            raise SetupError(f"{message} {recovery}") from None
