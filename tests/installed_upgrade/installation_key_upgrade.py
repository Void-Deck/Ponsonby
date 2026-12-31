#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Rehearse a released installation's upgrade, external key adoption and managed rollback."""

from argparse import ArgumentParser
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, replace
from enum import Enum, auto
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import stat
import sys
import tarfile
from tempfile import TemporaryDirectory

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

import event_trial as trial
import live_events as events
import mailbox_consent as mail
from mailbox_folders import DRAFT, MAIL_POLICY, FolderPeers
from mailbox_peers import ALICE, BOB, MailboxPeers
import notification_status as status
from protocol import Account, HOLDER, RehearsalError, Session, require
import reconnect_forms as forms
from rehearse import Execution, VERIFIED, WORK_DATA, docker, inspect_image, result_stdout

PREVIOUS_REF = (
    "ghcr.io/void-deck/ponsonby-server@"
    "sha256:a4c082a6a765b573ef8f862efe04ff29269e6a68f2cd68a98ce441696d611f2f"
)
PREVIOUS_REVISION = "0f99cc1db4e0ef9658ea280f888618ffebbf830f"
EXTERNAL_PREDECESSOR_REF = (
    "ghcr.io/void-deck/ponsonby-server@"
    "sha256:8b41a1d591f0181f2f1dd88d3bab42366431773f9d73302a4162ac29ebf513a8"
)
EXTERNAL_PREDECESSOR_REVISION = "f7df1791842797b1e2deac9549f48da8b88db842"
MANAGED_KEY = f"{WORK_DATA}/key/grant.key"
EXTERNAL_KEY = "/run/secrets/ponsonby-installation-key"
SENDER = "/run/ponsonby-events"
EXTERNAL_BACKUP_ROLES = ("config", "reader", "grants", "anchor", "sessions")


class DraftAndInboxPeers(FolderPeers, events.ArrivalPeers):
    """Serve draft reads and appends alongside read-only INBOX monitoring."""

    def __init__(self, context):
        super().__init__(context)
        self.inboxes[ALICE.address] = self.inboxes[HOLDER.address]
        self.inboxes[BOB.address] = replace(self.inboxes[BOB.address], uids=(events.BASELINE_UID + 100,))

    def selected_command(self, account, selection, tag, verb, argument):
        if verb == "UID" and argument.startswith("SEARCH ") and "UID" in argument.split():
            return events.ArrivalPeers.selected_command(self, account, selection, tag, verb, argument)
        return MailboxPeers.selected_command(self, account, selection, tag, verb, argument)


class KeyMounts(Enum):
    MANAGED = auto()
    VERIFY_COPY = auto()
    EXTERNAL = auto()


class UpgradeExecution(Execution):
    def __init__(self, install, *, native=False):
        super().__init__(install, native)
        work = install.work
        self.sender = work / "notify"
        self.key_copy = work / "separate-key" / "grant.key"
        self.managed_key_path = str(install.data / "key" / "grant.key") if native else MANAGED_KEY
        self.key_mounts = KeyMounts.MANAGED

    @contextmanager
    def listening(self, image):
        environment = {**os.environ, trial.TRIAL_ENV: str(self.sender)} if self.native else None
        with super().listening(image, environment=environment) as reader:
            yield reader

    def data_mounts(self, writable):
        mounts = []
        for role in (*EXTERNAL_BACKUP_ROLES, "key"):
            if role != "key" or self.key_mounts != KeyMounts.EXTERNAL:
                mounts.extend(self.mount(self.install.data / role, f"{WORK_DATA}/{role}",
                                         read_only=role not in writable))
        if self.key_mounts != KeyMounts.MANAGED:
            mounts.extend(self.mount(self.key_copy, EXTERNAL_KEY, read_only=True))
        return mounts

    def docker_reader_options(self):
        return [*self.mount(self.sender, SENDER, read_only=True), "--env", f"{trial.TRIAL_ENV}={SENDER}"]

    def check_reader_key_mount(self, container):
        if self.native:
            require(container is None, "native fixture unexpectedly returned a container")
            return
        mounts = {mount["Destination"]: mount for mount in container["Mounts"]}
        if self.key_mounts == KeyMounts.EXTERNAL:
            mount = mounts.get(EXTERNAL_KEY)
            require(mount and mount["Type"] == "bind" and mount["Source"] == str(self.key_copy)
                    and not mount["RW"], "reader did not mount the separate key file read-only")
            require(f"{WORK_DATA}/key" not in mounts, "reader still mounted the retired key directory")
        else:
            mount = mounts.get(f"{WORK_DATA}/key")
            require(mount and mount["Type"] == "bind"
                    and mount["Source"] == str(self.install.data / "key") and not mount["RW"],
                    "reader did not mount the original managed key directory read-only")
            require(EXTERNAL_KEY not in mounts, "managed reader still mounted the separate key")
        require(WORK_DATA not in mounts and not mounts[f"{WORK_DATA}/config"]["RW"],
                "reader received an unintended data root or writable configuration")


@dataclass(frozen=True)
class MailboxConnection:
    account: Account
    session: Session
    hint: str
    draft_reference: str
    draft_revision: str
    draft: dict


def enroll_previous(runtime, previous):
    from check_enrollment import tls_context
    from check_migration import DIRECTORIES, write_settings

    install = runtime.install
    context = tls_context(runtime.work / "tls", runtime.ca, "mailcow.example.test", create_authority=True)
    runtime.ca.chmod(0o400)
    runtime.ca.with_suffix(".key").unlink()
    access = install.prepare_enrollment(legacy=False)
    write_settings(install.data / "config" / "account-mail-policy.json", MAIL_POLICY, mode=0o400)

    def owner(operation, writable, stdin=None):
        command = runtime.command(previous, "owner", install.stage_owner_file, operation,
                                  *(("--stdin-json",) if stdin is not None else ()), writable=writable, stdin=stdin)
        result_stdout(command, operation)

    owner("initialize", DIRECTORIES)
    before = runtime.installed(previous, "inbox-access", "--status")
    choices = {**access, "expectedRevision": before["revision"], "listEnabled": True,
               "listFields": ["subject"], "plainTextBody": True}
    owner("inbox-access", ("grants", "anchor"), json.dumps(choices).encode("ascii"))
    settings = json.loads(install.config_file.read_bytes())["oauth"]
    client_secret = (install.data / "reader" / "client-secret").read_text(encoding="ascii").strip()
    return mail.ConsentReader(runtime.mcp_socket, runtime.oauth_socket, settings["clientId"],
                              client_secret, DraftAndInboxPeers(context))


def approve_mailbox(reader, account, hint, role):
    review = forms.open_interactive_review(reader, account, first=True)
    review = forms.discover(reader, review, {"password": account.password})
    events.require_checkbox(review, events.ACTION, checked=False)
    forms.expect_renewal_choice(review, selected=False)
    require(review.controls.offers("account-drafts", "0-both"), "draft read and write were not offered")
    session = forms.approve_interactive_renewal(reader, review, {
        "listing": True, "renew": True, events.ACTION: True, "account-drafts": "0-both",
    })
    draft = {**DRAFT, "subject": f"Fictional draft for the {role} mailbox"}
    start = len(reader.peers.events)
    saved = reader.call_json(session, "save_draft", {"requestId": f"fictional-key-upgrade-{role}", "draft": draft})
    reference, revision = saved.get("reference"), saved.get("revision")
    require(saved.get("status") == "saved" and isinstance(reference, str) and reference
            and isinstance(revision, str) and revision, "released reader did not return a draft save receipt")
    appends = [event for event in reader.peers.checked_events(start) if event[0] == "imap-append-draft"]
    require(appends == [("imap-append-draft", account.address)], "draft was not appended once to the right mailbox")
    return MailboxConnection(account, session, hint, reference, revision, draft)


def assert_draft_access(reader, owner, other):
    start = len(reader.peers.events)
    reply = reader.call_json(owner.session, "get_draft", {"reference": owner.draft_reference})
    require(reply.get("status") == "found" and reply.get("revision") == owner.draft_revision
            and reply.get("draft") == owner.draft, "reopened draft changed its saved revision or content")
    reads = {address for verb, address in reader.peers.checked_events(start) if verb == "imap-draft-text"}
    require(reads == {owner.account.address}, "authorized draft read did not reach only its own mailbox")

    start = len(reader.peers.events)
    reply = reader.call_json(other.session, "get_draft", {"reference": owner.draft_reference})
    require(reply == {"status": "unavailable", "message": "Draft unavailable."},
            "the other mailbox could distinguish or read an inaccessible draft")
    require(not any(verb.startswith("imap-draft") for verb, _ in reader.peers.checked_events(start)),
            "unauthorized draft read reached a provider draft folder")


def subscribe_mailboxes(client, worker, listener, connections, *, phase):
    subscriptions = []
    for mailbox, role, ttl in zip(connections, ("first", "second"), (1_200_000, 1_800_000), strict=True):
        events.discover(client, mailbox.session, expected=True)
        events.inbox_status(client, mailbox.session, mailbox.hint, "missing", stage=phase)
        parameters = {**events.subscription(role), "ttlMs": ttl}
        parameters["arguments"]["origin"] = status.pairing(client, mailbox.session, mailbox.hint)
        receipt = events.subscribe(client, worker, listener, mailbox.session, parameters)
        subscriptions.append((parameters, receipt))
    require(subscriptions[0][1]["id"] != subscriptions[1][1]["id"],
            "mailboxes received the same subscription identity")
    require(subscriptions[0][1]["refreshBefore"] != subscriptions[1][1]["refreshBefore"],
            "different subscription lifetimes did not produce distinct deadlines")
    return subscriptions


def assert_retained(client, connections, subscriptions, *, phase, delivery="acknowledged"):
    private = tuple(receipt["id"] for _, receipt in subscriptions)
    for index, (mailbox, (_, receipt)) in enumerate(zip(connections, subscriptions, strict=True)):
        other = connections[1 - index]
        assert_draft_access(client.reader, mailbox, other)
        events.inbox_status(client, mailbox.session, other.hint, "missing", stage=phase, private=private)
        status.await_observation(lambda: events.live_status(
            client, mailbox.session, mailbox.hint, receipt, stage=phase, private=private,
        ), monitoring="ready", delivery=delivery)


def require_previous_authority_refused(client, connection, request):
    reader, session = client.reader, connection.session
    mail.require_old_catalog_refusal(reader, session)
    client.rpc(session, "events/list", authenticated=False)
    client.rpc(session, "events/subscribe", request, authenticated=False)
    client.rpc(session, "events/unsubscribe", trial.cancellation(request), authenticated=False)
    client.rpc(session, "tools/call", status.tool_request(connection.hint), authenticated=False)


def review_existing_mailbox(reader, connection):
    review = forms.open_interactive_review(reader, connection.account)
    review = forms.discover(reader, review)
    events.require_checkbox(review, "listing", checked=True)
    events.require_checkbox(review, events.ACTION, checked=True)
    forms.expect_renewal_choice(review, selected=True)
    require(review.controls.form.control("account-drafts", "select").default() == "0-both",
            "catalog review did not retain the saved draft read and write choice")
    session = forms.approve_interactive_renewal(reader, review)
    require(session.access != connection.session.access and session.refresh != connection.session.refresh,
            "catalog review did not issue distinct successor credentials")
    return replace(connection, session=session)


def reapprove_connections(client, listener, connections, subscriptions):
    for connection, (request, _) in zip(connections, subscriptions, strict=True):
        require_previous_authority_refused(client, connection, request)

    peers = client.reader.peers
    for connection in connections:
        with peers.changed:
            peers.add(connection.account, peers.inboxes[connection.account.address].next_uid)
    events.expect_no_delivery(listener, events.POLL_WINDOW, "arrivals on the outdated catalog")

    reviewed = tuple(review_existing_mailbox(client.reader, connection) for connection in connections)
    require(reviewed[0].session.access != reviewed[1].session.access and
            reviewed[0].session.refresh != reviewed[1].session.refresh,
            "mailbox reviews shared successor credentials")
    reviewed_client = trial.TrialClient(client.reader, *(connection.session for connection in reviewed))
    previous_receipts = tuple(receipt["id"] for _, receipt in subscriptions)
    for index, (connection, (request, _)) in enumerate(zip(reviewed, subscriptions, strict=True)):
        assert_draft_access(client.reader, connection, reviewed[1 - index])
        events.inbox_status(reviewed_client, connection.session, connection.hint, "missing",
                            stage="catalog review before pairing", private=previous_receipts)
        trial.require_error(reviewed_client.rpc(connection.session, "events/subscribe", request),
                            "outdated pairing on the reviewed connection")
    events.expect_no_delivery(listener, 0, "old subscriptions or pairing after approval")
    return reviewed_client, reviewed


def deliver_arrivals(client, listener, connections, subscriptions):
    peers = client.reader.peers
    private = tuple(receipt["id"] for _, receipt in subscriptions)
    notices = []

    def registration(mailbox, receipt):
        return events.live_status(client, mailbox.session, mailbox.hint, receipt,
                                  stage="one mailbox arrival", private=private)

    for index, (mailbox, (parameters, receipt)) in enumerate(zip(connections, subscriptions, strict=True)):
        other = connections[1 - index]
        _, other_receipt = subscriptions[1 - index]
        untouched = registration(other, other_receipt)
        began = events.unix_ms()
        with peers.changed:
            checkpoint = peers.selection_checkpoint()
            uid = peers.inboxes[mailbox.account.address].next_uid
            peers.add(mailbox.account, uid)
        with events.next_notify(listener, parameters) as (channel, frame):
            notice = events.validate_notice(frame, receipt, began)
            require(all(str(uid) not in notice[field] for field in ("event_id", "reference")),
                    "arrival leaked its mailbox's synthetic UID")
            notices.append(notice)
            events.authorize_delivery(channel)
            channel.sendall(b"+")
        peers.require_arrival_search(mailbox.account, uid)
        status.await_observation(lambda: registration(mailbox, receipt), monitoring="ready", delivery="acknowledged")
        peers.wait_for_selection(other.account, offline=False, after=checkpoint)
        trial.no_callback(listener, "unchanged mailbox after a separate arrival")
        require(registration(other, other_receipt) == untouched,
                "one mailbox arrival changed the other mailbox's registration or delivery")
    require(all(notices[0][field] != notices[1][field] for field in ("event_id", "reference")),
            "different mailboxes received the same arrival identity or reference")
    require(not any(peers.seen.values()), "inbox monitoring changed a mailbox read flag")


def save_stopped_backup(root, roles, path, key):
    from check_migration import snapshot

    path.parent.mkdir(mode=0o700)
    expected = {str(Path(role) / name): entry
                for role in roles for name, entry in snapshot(root / role).items()}
    with tarfile.open(path, "x") as archive:
        for role in roles:
            archive.add(root / role, arcname=role)
    require(stat.S_IMODE(path.stat().st_mode) == 0o600, "stopped backup was not private")
    with tarfile.open(path, "r") as archive:
        names = archive.getnames()
        require(len(names) == len(set(names)) and set(names) == set(expected), "stopped backup inventory differs")
        for member in archive:
            mode, uid, gid, body = expected[member.name]
            require((member.mode, member.uid, member.gid) == (mode, uid, gid),
                    "stopped backup did not preserve entry metadata")
            if body is None:
                require(member.isdir(), "stopped backup changed a directory into another entry type")
            else:
                require(member.isfile(), "stopped backup introduced a nonregular file")
                with archive.extractfile(member) as entry:
                    require(entry.read() == body, "stopped backup did not reproduce an entry")
    contents = path.read_bytes()
    if "key" not in roles:
        require(not any(value in contents for value in (key, key.hex().encode("ascii"), b64encode(key))),
                "external-layout backup contains installation key material")
    path.chmod(0o400)
    return sha256(contents).digest()


def require_key_configuration(runtime, path, mode):
    config = runtime.install.config_file
    require(json.loads(config.read_bytes())["keyFile"] == path
            and stat.S_IMODE(config.stat().st_mode) == mode,
            "installation key switch did not preserve the expected path and config mode")


def switch_key(runtime, image, operation, receipt, *, expected_path, mode):
    from check_migration import DIRECTORIES, snapshot

    # Only config may change during the offline storage switch.
    durable = {role: snapshot(runtime.install.data / role) for role in DIRECTORIES if role != "config"}
    require(runtime.installed(image, operation, writable=("config",)) == {"status": receipt},
            f"{operation} did not return its success receipt")
    require_key_configuration(runtime, expected_path, mode)
    require(all(snapshot(runtime.install.data / role) == entries for role, entries in durable.items()),
            f"{operation} modified durable state outside config")


def adopt_external_key(runtime, managed, external_predecessor, key, mode):
    runtime.key_copy.parent.mkdir(mode=0o700)
    with runtime.key_copy.open("xb") as destination:
        destination.write(key)
    runtime.key_copy.chmod(0o400)
    require(not runtime.key_copy.samefile(managed), "separate key is an alias of the managed file")
    runtime.key_mounts = KeyMounts.VERIFY_COPY
    require(runtime.installed(external_predecessor, "verify-installation-key", EXTERNAL_KEY)
            == {"status": "installation-key-verified"}, "the external-key predecessor did not verify the original key copy")
    switch_key(runtime, external_predecessor, "adopt-installation-key", "installation-key-adopted",
               expected_path=EXTERNAL_KEY, mode=mode)
    runtime.key_mounts = KeyMounts.EXTERNAL
    require(runtime.installed(external_predecessor, "verify-upgrade") == VERIFIED,
            "the external-key predecessor rejected its external layout")


def require_unchanged_backup(backup, digest, description):
    require(sha256(backup.read_bytes()).digest() == digest and stat.S_IMODE(backup.stat().st_mode) == 0o400,
            f"the rehearsal changed the verified {description} backup")


def rehearse(runtime, previous, external_predecessor, candidate, *, catalog_review=True):
    reader = enroll_previous(runtime, previous)
    install = runtime.install
    mode = stat.S_IMODE(install.config_file.stat().st_mode)
    require_key_configuration(runtime, runtime.managed_key_path, mode)
    managed = install.data / "key" / "grant.key"
    key = managed.read_bytes()
    require(len(key) == 32, "released installation did not use a 32-byte managed key")

    with reader.peers.serve(runtime.relay), events.notify_peer(runtime.sender) as listener, ThreadPoolExecutor(1) as worker:
        with runtime.listening(previous) as container:
            runtime.check_reader_key_mount(container)
            connections = (
                approve_mailbox(reader, ALICE, events.CHAT, "first"),
                approve_mailbox(reader, BOB, events.OTHER_CHAT, "second"),
            )
            require(connections[0].session != connections[1].session
                    and connections[0].draft_reference != connections[1].draft_reference,
                    "two mailboxes received the same session or draft reference")
            client = trial.TrialClient(reader, *(mailbox.session for mailbox in connections))
            subscriptions = subscribe_mailboxes(client, worker, listener, connections, phase="released reader")
            assert_retained(client, connections, subscriptions, phase="released reader", delivery="unverified")
            deliver_arrivals(client, listener, connections, subscriptions)
            assert_retained(client, connections, subscriptions, phase="released delivery")

        require(runtime.installed(previous, "verify-upgrade") == VERIFIED, "released owner checks failed")
        private_backup = runtime.work / "private-recovery" / "managed.tar"
        managed_backup_digest = save_stopped_backup(install.data, (*EXTERNAL_BACKUP_ROLES, "key"),
                                                   private_backup, key)
        require(runtime.installed(external_predecessor, "verify-upgrade") == VERIFIED,
                "the external-key predecessor rejected the managed installation")
        with runtime.listening(external_predecessor) as container:
            runtime.check_reader_key_mount(container)
            assert_retained(client, connections, subscriptions, phase="first upgraded reader with managed key")
        print("PASS v0.2.1 drafts and subscriptions survived the first reader upgrade", flush=True)

        layout = "managed key"
        if not runtime.native:
            adopt_external_key(runtime, managed, external_predecessor, key, mode)
            with runtime.listening(external_predecessor) as container:
                runtime.check_reader_key_mount(container)
                assert_retained(client, connections, subscriptions, phase="published predecessor with external key")
                deliver_arrivals(client, listener, connections, subscriptions)
                assert_retained(client, connections, subscriptions, phase="delivery on the external-key predecessor")

            layout = "external key"
            external_backup = runtime.work / "project-backup" / "external.tar"
            backup_digest = save_stopped_backup(install.data, EXTERNAL_BACKUP_ROLES, external_backup, key)
        require(runtime.installed(candidate, "verify-upgrade") == VERIFIED,
                f"the candidate rejected the predecessor layout with the {layout}")
        with runtime.listening(candidate) as candidate_reader:
            runtime.check_reader_key_mount(candidate_reader)
            if catalog_review:
                previous_ids = {receipt["id"] for _, receipt in subscriptions}
                client, connections = reapprove_connections(client, listener, connections, subscriptions)
                subscriptions = subscribe_mailboxes(client, worker, listener, connections, phase="reviewed reader")
                require(previous_ids.isdisjoint(receipt["id"] for _, receipt in subscriptions),
                        "new pairing reused a withdrawn subscription identity")
                assert_retained(client, connections, subscriptions, phase="reviewed reader", delivery="unverified")
                deliver_arrivals(client, listener, connections, subscriptions)
                assert_retained(client, connections, subscriptions, phase="delivery after catalog review")
                print("PASS stale authority was refused and both mailboxes reopened their drafts before pairing",
                      flush=True)
            else:
                assert_retained(client, connections, subscriptions, phase=f"same-catalog upgrade with the {layout}")

        with runtime.listening(candidate) as restarted:
            if not runtime.native:
                require(restarted["Id"] != candidate_reader["Id"], "external-key restart reused the previous container")
            runtime.check_reader_key_mount(restarted)
            assert_retained(client, connections, subscriptions, phase=f"restarted reader with the {layout}")
            deliver_arrivals(client, listener, connections, subscriptions)
            assert_retained(client, connections, subscriptions, phase=f"delivery after restart with the {layout}")
        print(f"PASS same-catalog restart with the {layout} retained current sessions, exact drafts and delivery",
              flush=True)

        if not runtime.native:
            runtime.key_mounts = KeyMounts.MANAGED
            switch_key(runtime, candidate, "use-managed-installation-key", "installation-key-managed",
                       expected_path=runtime.managed_key_path, mode=mode)
            require(managed.read_bytes() == key and runtime.key_copy.read_bytes() == key,
                    "adoption or rollback changed an original key copy")
            require(runtime.installed(candidate, "verify-upgrade") == VERIFIED, "managed rollback failed owner checks")
            with runtime.listening(candidate) as container:
                runtime.check_reader_key_mount(container)
                assert_retained(client, connections, subscriptions, phase="managed rollback")

            require_unchanged_backup(external_backup, backup_digest, "external-layout")
        require_unchanged_backup(private_backup, managed_backup_digest, "managed-key")
        require(managed.read_bytes() == key, "the managed installation key changed")
        appends = [address for verb, address in reader.peers.checked_events(0) if verb == "imap-append-draft"]
        require(appends == [ALICE.address, BOB.address], "upgrade or key switch unexpectedly appended another draft")


def local_image(reference):
    row, = json.loads(result_stdout(docker("image", "inspect", reference), "local image inspect"))
    identifier = row.get("Id")
    require(isinstance(identifier, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", identifier),
            "pass a full local image ID")
    require((row["Os"], row["Architecture"]) == ("linux", "amd64"), "need a Linux AMD64 image")
    return identifier


def compare_docker_images(reference, revision):
    require(platform.system() == "Linux" and platform.machine() in {"x86_64", "amd64"},
            "use the local Linux AMD64 Docker host")

    security = json.loads(result_stdout(docker("info", "--format", "{{json .SecurityOptions}}"), "local Docker info"))
    require(not any("rootless" in option or "userns" in option for option in (security or [])),
            "the fixture expects identity-mapped Docker")
    previous = local_image(PREVIOUS_REF)
    inspect_image(previous, PREVIOUS_REF, PREVIOUS_REVISION)
    external_predecessor = local_image(EXTERNAL_PREDECESSOR_REF)
    inspect_image(external_predecessor, EXTERNAL_PREDECESSOR_REF, EXTERNAL_PREDECESSOR_REVISION)
    candidate = local_image(reference)
    require(candidate == reference and len({previous, external_predecessor, candidate}) == 3,
            "need three distinct full local image IDs")
    candidate_revision = result_stdout(docker(
        "image", "inspect", "--format", '{{ index .Config.Labels "org.opencontainers.image.revision" }}', candidate,
    ), "candidate revision inspection").decode("ascii").strip()
    require(re.fullmatch(r"[0-9a-f]{40}", revision)
            and candidate_revision == revision
            and candidate_revision not in {PREVIOUS_REVISION, EXTERNAL_PREDECESSOR_REVISION},
            "candidate OCI revision did not match the distinct checked-out source")
    return previous, external_predecessor, candidate


def compare_native_stages(native_stages, candidate):
    stages = tuple(map(mail.binary_path, (*native_stages, candidate)))
    previous, predecessor, target = stages
    require(not any(os.path.samefile(left, right)
                    for left, right in ((previous, predecessor), (previous, target), (predecessor, target))),
            "pass three distinct native stage executables")
    return stages


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True, help="full local image ID or absolute native executable")
    parser.add_argument("--candidate-revision", help="checked-out source revision on the candidate image")
    parser.add_argument("--native-stages", nargs=2, metavar=("RELEASED_STAGE", "PINNED_STAGE"),
                        help="absolute v0.2.1 and pinned development stage executables for a managed-key rehearsal")
    parser.add_argument("--historical-catalog", action="store_true",
                        help="require original sessions to remain valid on a candidate with the same pre-card catalog")
    options = parser.parse_args()
    native = options.native_stages is not None
    if native == bool(options.candidate_revision):
        parser.error("pass --native-stages for native executables or --candidate-revision for Docker")
    require(os.getuid() != 0, "run as a non-root user")
    from check_migration import Installation

    os.umask(0o077)
    if native:
        stages = compare_native_stages(options.native_stages, options.candidate)
    else:
        stages = compare_docker_images(options.candidate, options.candidate_revision)
    with TemporaryDirectory(prefix="pku-", dir=Path("/tmp").resolve()) as directory:
        install = Installation(Path(directory), not native)
        rehearse(UpgradeExecution(install, native=native), *stages, catalog_review=not options.historical_catalog)
    if native:
        print("PASS native managed-key rehearsal kept the stopped backup, drafts and renewed delivery", flush=True)
    else:
        print("PASS the stopped external-layout backup excluded both key sources and managed rollback retained access",
              flush=True)


if __name__ == "__main__":
    try:
        main()
    except RehearsalError as error:
        raise SystemExit(f"FAIL: {error}") from None
    except Exception as error:
        raise SystemExit(f"FAIL: installation key upgrade could not complete ({type(error).__name__})") from None
