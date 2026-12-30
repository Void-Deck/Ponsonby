# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise explicit draft-folder creation through installed mailbox consent."""

import json
import shlex
from urllib.parse import parse_qs, urlsplit

from mailbox_folders import DRAFT, FOLDER_PATH, MAIL_POLICY, FolderPeers
from mailbox_peers import ALICE, BOB
from protocol import REDIRECT, form_query, redirect, require

CREATE_PATH = "Ponsonby Drafts"
DRAFT_CHOICE = "account-drafts"
CREATE_WRITE = "create-write"
CREATE_BOTH = "create-both"
LISTING = {"listing": "on"}
LIST = {"list_messages"}
DRAFT_TOOLS = {"get_draft", "save_draft"}
SAVE = {"requestId": "fictional-create-drafts", "draft": DRAFT}


class DraftCreationPeers(FolderPeers):
    draft_path = CREATE_PATH

    def __init__(self, context):
        super().__init__(context)
        self.created = set()
        self.shared = set()
        self.lose_create_receipt = set()

    def has_draft_folder(self, account):
        return account.address in self.created or account.address in self.shared

    def select_folder(self, account, verb, mailbox, tag, previous):
        if mailbox == self.draft_path:
            if not self.has_draft_folder(account):
                return f"{tag} NO draft folder absent\r\n"
            self.events.append(("imap-draft-identity", account.address))
        return super().select_folder(account, verb, mailbox, tag, previous)

    def mailbox_command(self, tls, stream, account, selection, tag, verb, argument):
        if verb == "NAMESPACE":
            require(not argument, "NAMESPACE unexpectedly supplied parameters")
            return f'* NAMESPACE (("" "/")) NIL NIL\r\n{tag} OK NAMESPACE\r\n'
        if verb == "CREATE":
            self.events.append(("imap-create", account.address))
            require(shlex.split(argument) == [self.draft_path],
                    "CREATE targeted a path other than the fixed private drafts folder")
            if self.has_draft_folder(account):
                return f"{tag} NO [ALREADYEXISTS] draft folder already exists\r\n"
            self.created.add(account.address)
            if account.address in self.lose_create_receipt:
                return None
            _, mailbox_id = self.folder_identity(account, self.draft_path)
            return f"{tag} OK [MAILBOXID ({mailbox_id})] draft folder created\r\n"
        if verb in {"LIST", "XLIST"}:
            return self.list_folders(account, tag, verb, argument)
        if verb in {"GETACL", "MYRIGHTS", "STATUS"} and argument.startswith(f'"{self.draft_path}"'):
            if not self.has_draft_folder(account):
                return f"{tag} NO draft folder absent\r\n"
            self.events.append(("imap-draft-" + verb.lower(), account.address))
            if verb == "GETACL" and account.address in self.shared:
                self.events.append(("imap-owned-folder", account.address))
                return (f'* ACL "{self.draft_path}" "{account.address}" lriw anyone lr\r\n'
                        f"{tag} OK GETACL\r\n")
        if verb == "APPEND":
            require(account.address in self.created, "draft APPEND occurred without creating the destination")
        return super().mailbox_command(tls, stream, account, selection, tag, verb, argument)

    def list_folders(self, account, tag, verb, argument):
        targets = [target.strip("()") for target in shlex.split(argument)]
        require(targets and targets[0] == "", "LIST must use the namespace root")
        patterns = set(targets[1:]) & {FOLDER_PATH, self.draft_path, "*", "%"}
        require(patterns, "LIST did not target a fictional folder")
        rows = []
        if patterns & {FOLDER_PATH, "*"}:
            rows.append(f'* {verb} (\\Archive \\HasNoChildren) "/" "{FOLDER_PATH}"\r\n')
        if patterns & {self.draft_path, "*", "%"}:
            self.events.append(("imap-draft-list", account.address))
            if self.has_draft_folder(account):
                rows.append(f'* {verb} (\\HasNoChildren) "/" "{self.draft_path}"\r\n')
        return "".join(rows) + f"{tag} OK {verb}\r\n"


def set_mail_policy(runtime, *, read=True, write=True, create=None):
    drafts = {"folders": [], "read": read, "write": write}
    if create is not None:
        drafts["create"] = create
    path = runtime.install.data / "config" / "account-mail-policy.json"
    staged = path.with_suffix(".tmp")
    staged.write_text(json.dumps({**MAIL_POLICY, "drafts": drafts}), encoding="utf-8")
    staged.chmod(0o400)
    staged.replace(path)


def creation_offered(review, *, read):
    controls = review.controls
    require(controls.offers(DRAFT_CHOICE, CREATE_WRITE), "write-only draft creation choice was absent")
    require(controls.offers(DRAFT_CHOICE, CREATE_BOTH) == read,
            "read-and-write draft creation choice differed from operator policy")
    require(controls.defaults_off(DRAFT_CHOICE), "draft creation was selected before explicit consent")
    text = " ".join(" ".join(controls.text).split())
    require(CREATE_PATH in text, "consent omitted the exact new folder path")


def creation_unavailable(review):
    require(not any(review.controls.offers(DRAFT_CHOICE, choice) for choice in (CREATE_WRITE, CREATE_BOTH)),
            "consent offered creation of an ineligible drafts folder")


def picked(choice):
    return {**LISTING, DRAFT_CHOICE: choice}


def require_create_attempts(peers, *accounts):
    observed = [address for verb, address in peers.checked_events(0) if verb == "imap-create"]
    require(observed == [account.address for account in accounts],
            "the provider received an unexpected number of CREATE commands or the wrong mailbox")


def refuse_without_code(reader, review, choice, case):
    status, headers, _ = reader.submit(review, picked(choice))
    location = headers.get("Location")
    require((status in {200, 302} or 400 <= status < 600) and
            (not location or "code" not in parse_qs(urlsplit(location).query)),
            f"{case} unexpectedly issued an authorization code or returned an invalid response")


def exercise_opt_in(runtime, stage, reader):
    peers = reader.peers
    set_mail_policy(runtime)
    with runtime.listening(stage):
        _, unchecked = reader.prepare(BOB, password=BOB.password)
        creation_unavailable(unchecked)
        reader.refuse(unchecked, picked(CREATE_WRITE), "creation without an explicit policy opt-in")
        require_create_attempts(peers)
    set_mail_policy(runtime, create=True, write=False)
    with runtime.listening(stage):
        _, no_write = reader.prepare(BOB, password=BOB.password)
        creation_unavailable(no_write)
        reader.refuse(no_write, picked(CREATE_WRITE), "creation without a write ceiling")
        require_create_attempts(peers)
    set_mail_policy(runtime, create=True)


def exercise_initial_approval(runtime, reader):
    peers = reader.peers
    stale, review = reader.prepare(ALICE, password=ALICE.password)
    creation_offered(review, read=True)
    require_create_attempts(peers)
    reader.refuse(stale, picked(CREATE_BOTH), "stale creation consent", stale=True)
    deny_start = len(peers.events)
    status, headers, _ = reader.submit(review, picked(CREATE_BOTH), decision="deny")
    query = redirect(status, headers, REDIRECT)
    require(form_query(query, "state") == review.client_state and
            form_query(query, "error") == "access_denied" and "code" not in parse_qs(query),
            "Deny with a creation option did not return an OAuth denial")
    require(peers.checked_events(deny_start) == [], "Deny contacted the IMAP provider")
    require_create_attempts(peers)

    _, review = reader.prepare(ALICE, password=ALICE.password)
    creation_offered(review, read=True)
    inbox = reader.finish_prepared(ALICE, review, picked("off"))
    reader.check_tools(inbox.access, LIST)
    reader.list_message(inbox.access, ALICE)
    reader.denied_call(inbox, "save_draft", SAVE, unavailable_status=True)
    require_create_attempts(peers)

    _, review = reader.prepare(ALICE)
    creation_offered(review, read=True)
    set_mail_policy(runtime)
    refuse_without_code(reader, review, CREATE_BOTH, "creation after policy withdrawal")
    require_create_attempts(peers)
    set_mail_policy(runtime, create=True)

    _, review = reader.prepare(ALICE)
    creation_offered(review, read=True)
    require_create_attempts(peers)
    start = len(peers.events)
    approved = reader.finish_prepared(ALICE, review, picked(CREATE_BOTH))
    require_create_attempts(peers, ALICE)
    events = peers.checked_events(start)
    created = events.index(("imap-create", ALICE.address))
    verified = {verb for verb, _ in events[created + 1:]}
    require({"imap-draft-getacl", "imap-draft-myrights"} <= verified and
            {"imap-draft-identity", "imap-draft-status"} & verified,
            "Allow granted drafts without verifying the new private folder and its write rights")
    reader.check_tools(approved.access, LIST | DRAFT_TOOLS)
    reader.check_tools(inbox.access, LIST)
    reader.denied_call(approved, "list_messages", {"folder": MAIL_POLICY["folders"][0]["key"], "limit": 1})
    return approved


def exercise_collision(reader):
    peers = reader.peers
    peers.shared.add(BOB.address)
    _, collision = reader.prepare(BOB, password=BOB.password)
    creation_unavailable(collision)
    require(not collision.controls.offers(DRAFT_CHOICE, "0-both"),
            "shared folder with the fixed name was offered as a private drafts destination")
    reader.refuse(collision, picked(CREATE_BOTH), "forged creation choice for a shared collision")
    _, collision = reader.prepare(BOB, password=BOB.password)
    bob = reader.finish_prepared(BOB, collision, LISTING)
    reader.check_tools(bob.access, LIST)
    reader.list_message(bob.access, BOB)
    require_create_attempts(peers, ALICE)
    peers.shared.remove(BOB.address)
    return bob


def exercise_lost_receipt(runtime, reader):
    peers = reader.peers
    set_mail_policy(runtime, create=True, read=False)
    _, review = reader.prepare(BOB)
    creation_offered(review, read=False)
    reader.refuse(review, picked(CREATE_BOTH), "forged draft read permission")
    _, review = reader.prepare(BOB)
    peers.lose_create_receipt.add(BOB.address)
    refuse_without_code(reader, review, CREATE_WRITE, "CREATE with a lost tagged receipt")
    require(BOB.address in peers.created, "lost receipt fixture did not actually create the folder")
    require_create_attempts(peers, ALICE, BOB)
    refuse_without_code(reader, review, CREATE_WRITE, "replayed CREATE with a lost tagged receipt")
    require_create_attempts(peers, ALICE, BOB)
    _, fresh = reader.prepare(BOB)
    creation_unavailable(fresh)
    reader.decline(fresh)
    require_create_attempts(peers, ALICE, BOB)


def exercise_draft_creation(stage, work, install_runtime):
    runtime, reader = install_runtime(work, stage, peer_type=DraftCreationPeers)
    peers = reader.peers
    with peers.serve(runtime.relay):
        exercise_opt_in(runtime, stage, reader)
        with runtime.listening(stage):
            alice = exercise_initial_approval(runtime, reader)
            bob = exercise_collision(reader)
            start = len(peers.events)
            saved = reader.call_json(alice, "save_draft", SAVE)
            require(saved.get("status") == "saved" and saved.get("reference") and saved.get("revision"),
                    "the created folder did not return an opaque draft save receipt")
            events = peers.checked_events(start)
            require(events.count(("imap-append-draft", ALICE.address)) == 1 and
                    all(address == ALICE.address for _, address in events) and set(peers.drafts) == {ALICE.address},
                    "saving did not append exactly one draft to the approved mailbox")
            reader.unavailable_draft(bob, saved["reference"])

        with runtime.listening(stage):
            _, review = reader.prepare(ALICE)
            creation_unavailable(review)
            require(review.controls.offers(DRAFT_CHOICE, "0-both"),
                    "reconnect did not offer the verified existing drafts folder")
            reconnected = reader.finish_prepared(ALICE, review, picked("0-both"))
            reader.check_tools(reconnected.access, LIST | DRAFT_TOOLS)
            start = len(peers.events)
            reopened = reader.call_json(reconnected, "get_draft", {"reference": saved["reference"]})
            require(reopened.get("status") == "found" and reopened.get("draft") == DRAFT and
                    reopened.get("revision") == saved["revision"],
                    "reconnect did not reopen the saved draft and its revision")
            events = peers.checked_events(start)
            require(("imap-draft-text", ALICE.address) in events and
                    all(address == ALICE.address and verb != "imap-append-draft" for verb, address in events),
                    "reopening a draft read another mailbox or appended a message")
            require_create_attempts(peers, ALICE)
            exercise_lost_receipt(runtime, reader)
    print("PASS explicit private draft creation, reconnect, policy limits and uncertain CREATE", flush=True)
