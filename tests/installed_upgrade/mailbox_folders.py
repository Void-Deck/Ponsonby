# SPDX-License-Identifier: AGPL-3.0-only
"""Private folder and draft provider fixture for the installed consent rehearsal."""

import re
import shlex
from threading import Event

from mailbox_peers import ALICE, BOB, MailboxPeers
from protocol import MESSAGE_SEQUENCE, MESSAGE_UID, require

FOLDER_KEY = "Projects"
FOLDER_PATH = "Private/Projects"
DRAFT_PATH = "Private/Drafts"
PROJECTS_EPOCH = 403
DRAFTS_EPOCH = 503
ALICE_PROJECT = ALICE._replace(subject="Fictional Alice project archive", body="Alice archived the violet compass.")
BOB_PROJECT = BOB._replace(subject="Fictional Bob project archive", body="Bob archived the amber microscope.")
MAIL_POLICY = {
    "version": 1,
    "folders": [{"key": FOLDER_KEY, "path": FOLDER_PATH, "listFields": ["subject"],
                 "plainTextBody": True, "searchFields": ["subject"], "fullTextSearch": False}],
    "drafts": {"folders": [DRAFT_PATH], "read": True, "write": True},
}
DRAFT = {"to": ["recipient@example.test"], "cc": [], "bcc": [],
         "subject": "Fictional timetable draft", "body": "A fictional train departs before noon."}


class FolderPeers(MailboxPeers):
    capabilities = "IMAP4rev1 ACL NAMESPACE UIDPLUS SPECIAL-USE LIST-EXTENDED OBJECTID"

    draft_path = DRAFT_PATH

    def __init__(self, context):
        super().__init__(context)
        self.projects = {account.address: account for account in (ALICE_PROJECT, BOB_PROJECT)}
        self.drafts = {}
        self.alias_projects_to_drafts = False

    def select_folder(self, account, verb, mailbox, tag, previous):
        if mailbox not in {FOLDER_PATH, self.draft_path}:
            return super().select_folder(account, verb, mailbox, tag, previous)
        if mailbox == FOLDER_PATH:
            require(verb == "EXAMINE", "private folder was opened with write access")
            self.events.append(("imap-projects-examine", account.address))
            exists = 1
        else:
            self.events.append(("imap-drafts-select", account.address))
            exists = int(account.address in self.drafts)
        uid_validity, mailbox_id = self.folder_identity(account, mailbox)
        return self.selection_reply(verb, tag, exists=exists, previous=previous,
                                    uid_validity=uid_validity, mailbox_id=mailbox_id)

    def folder_identity(self, account, mailbox):
        if mailbox == self.draft_path or self.alias_projects_to_drafts:
            suffix, epoch = "drafts", DRAFTS_EPOCH
        else:
            suffix, epoch = "projects", PROJECTS_EPOCH
        return epoch, f"m-{account.address.split('@')[0]}-{suffix}"

    def mailbox_command(self, tls, stream, account, selection, tag, verb, argument):
        if verb == "NAMESPACE":
            require(not argument, "NAMESPACE unexpectedly supplied parameters")
            return f'* NAMESPACE (("Private/" "/")) NIL NIL\r\n{tag} OK NAMESPACE\r\n'
        if verb in {"LIST", "XLIST"}:
            targets = shlex.split(argument)
            require(targets and targets[0] == "", "LIST must use the namespace root")
            rows = []
            for path, flag in ((FOLDER_PATH, "\\Archive \\HasNoChildren"), (self.draft_path, "\\Drafts \\HasNoChildren")):
                if any(target.strip("()") == path for target in targets[1:]):
                    rows.append(f'* {verb} ({flag}) "/" "{path}"\r\n')
            require(rows, "LIST did not target the configured fictional folders")
            return "".join(rows) + f"{tag} OK {verb}\r\n"
        if verb in {"MYRIGHTS", "GETACL"}:
            path, = shlex.split(argument)
            require(path in {FOLDER_PATH, self.draft_path}, "ACL check targeted an unexpected folder")
            rights = "lr" if path == FOLDER_PATH else "lriw"
            principal = f'"{account.address}" ' if verb == "GETACL" else ""
            self.events.append(("imap-owned-folder", account.address))
            kind = "ACL" if verb == "GETACL" else verb
            return f'* {kind} "{path}" {principal}{rights}\r\n{tag} OK {verb}\r\n'
        if verb == "STATUS":
            path, _, items = argument.rpartition(" (")
            require(path.strip('"') in {FOLDER_PATH, self.draft_path} and items.endswith(")"),
                    "STATUS did not check a configured folder")
            path = path.strip('"')
            exists = int(account.address in self.drafts) if path == self.draft_path else 1
            uid_validity, mailbox_id = self.folder_identity(account, path)
            values = {"MESSAGES": exists, "UIDVALIDITY": uid_validity,
                      "UIDNEXT": MESSAGE_UID + 1, "MAILBOXID": f"({mailbox_id})"}
            wanted = items[:-1].upper().split()
            require(wanted and all(item in values for item in wanted), "STATUS requested an unsupported data item")
            data = " ".join(f"{item} {values[item]}" for item in wanted)
            return f'* STATUS "{path}" ({data})\r\n{tag} OK STATUS\r\n'
        if verb == "APPEND":
            return self.append_draft(tls, stream, account, tag, argument)
        require(selection is not None, "folder command preceded mailbox selection")
        mode, mailbox = selection
        if mailbox == FOLDER_PATH:
            require(account.address in self.projects and verb != "STORE",
                    "unexpected account or operation in private folder")
            return self.selected_command(self.projects[account.address], mode, tag, verb, argument.upper())
        if mailbox == self.draft_path and verb == "UID" and argument.upper().startswith("FETCH "):
            return self.fetch_draft(account, tag, argument.upper().removeprefix("FETCH "))
        return super().mailbox_command(tls, stream, account, selection, tag, verb, argument)

    def append_draft(self, tls, stream, account, tag, argument):
        require(account.address not in self.drafts, "APPEND duplicated the fixture's one stored draft")
        self.drafts[account.address] = self.read_draft_literal(tls, stream, argument)
        self.events.append(("imap-append-draft", account.address))
        return f"{tag} OK [APPENDUID {DRAFTS_EPOCH} {MESSAGE_UID}] draft stored\r\n"

    def read_draft_literal(self, tls, stream, argument):
        sized = re.fullmatch(r'(?:"([^"]+)"|([^ ]+)) \(\\Draft\) \{(\d+)\}', argument, re.IGNORECASE)
        require(sized is not None and (sized[1] or sized[2]) == self.draft_path and
                0 < int(sized[3]) <= 4096,
                "APPEND did not aim a bounded draft at the configured folder")
        tls.sendall(b"+ send fictional draft\r\n")
        data = stream.read(int(sized[3]))
        require(len(data) == int(sized[3]) and stream.read(2) == b"\r\n",
                "draft source did not match its IMAP literal framing")
        require(b"\r\n\r\n" in data, "fixture APPEND did not retain a complete message")
        return data

    def fetch_draft(self, account, tag, argument):
        selector, items = argument.split(" ", 1)
        source = self.drafts.get(account.address)
        if selector != str(MESSAGE_UID) or source is None:
            return f"{tag} OK FETCH\r\n"
        return self.draft_fetch_reply(account, tag, items, MESSAGE_SEQUENCE, MESSAGE_UID, source)

    def draft_fetch_reply(self, account, tag, items, sequence, uid, source):
        header, body = source.split(b"\r\n\r\n", 1)
        items = items.removeprefix("(").removesuffix(")")
        data = [f"UID {uid}"]
        while items:
            section = re.match(r"BODY\.PEEK\[(HEADER(?:\.FIELDS \(([^()]*)\))?|TEXT)\](?:<0\.(\d+)>)?", items)
            if section:
                if section[1] == "TEXT":
                    value, event = body, "imap-draft-text"
                else:
                    value, event = self.draft_headers(header, section[2]), "imap-draft-header"
                origin = ""
                if section[3] is not None:
                    value = value[:int(section[3])]
                    origin = "<0>"
                data.append(f"BODY[{section[1]}]{origin} {{{len(value)}}}\r\n" + value.decode("ascii"))
                self.events.append((event, account.address))
                items = items[section.end():].lstrip()
                continue
            item, _, items = items.partition(" ")
            if item == "FLAGS":
                data.append("FLAGS (\\Draft)")
            elif item == "RFC822.SIZE":
                data.append(f"RFC822.SIZE {len(source)}")
            else:
                require(item == "UID", "unexpected draft FETCH projection")
        return f"* {sequence} FETCH ({' '.join(data)})\r\n{tag} OK FETCH\r\n"

    @staticmethod
    def draft_headers(header, fields):
        if fields is None:
            return header + b"\r\n\r\n"
        wanted = set(fields.encode("ascii").split())
        lines = []
        keep = False
        for line in header.split(b"\r\n"):
            if not line.startswith((b" ", b"\t")):
                name, colon, _ = line.partition(b":")
                require(colon, "stored draft had a malformed header")
                keep = name.upper() in wanted
            if keep:
                lines.append(line + b"\r\n")
        return b"".join(lines) + b"\r\n"


class DraftDenialPeers(FolderPeers):
    """Hold one read-only private-folder identity reply during final consent."""

    def __init__(self, context):
        super().__init__(context)
        self.pause_confirmation = False
        self.confirmation_pending = Event()
        self.resume_confirmation = Event()

    def select_folder(self, account, verb, mailbox, tag, previous):
        reply = super().select_folder(account, verb, mailbox, tag, previous)
        if self.pause_confirmation and account.address == BOB.address and verb == "EXAMINE" and mailbox == FOLDER_PATH:
            self.pause_confirmation = False
            self.confirmation_pending.set()
            require(self.resume_confirmation.wait(6), "Deny did not finish while metadata confirmation was paused")
        return reply


class DraftHistoryUpgradePeers(FolderPeers):
    """Hold a draft selection reply while another client sends the same read."""

    def __init__(self, context):
        super().__init__(context)
        self.hold_next_draft_read = False
        self.draft_read_pending = Event()
        self.resume_draft_read = Event()

    def select_folder(self, account, verb, mailbox, tag, previous):
        reply = super().select_folder(account, verb, mailbox, tag, previous)
        if self.hold_next_draft_read and account.address == ALICE.address and mailbox == DRAFT_PATH:
            self.hold_next_draft_read = False
            self.draft_read_pending.set()
            require(self.resume_draft_read.wait(6), "first draft lookup was not released after the overlapping read")
        return reply
