# SPDX-License-Identifier: AGPL-3.0-only
"""Fictional IMAP source headers and retained draft literals for reply rehearsals."""

import re
import shlex
from threading import Thread

from mailbox_folders import DRAFTS_EPOCH
from mailbox_owner_peers import NOTES, PrivateOwnerFolderPeers
from protocol import HOLDER, MESSAGE_SEQUENCE, MESSAGE_UID, PeerOutcome, require

INBOX = "INBOX"
SENDER = "original-sender@example.test"
REPLY_TO = "reply-desk@example.test"
VISIBLE_TO = "copied-team@example.test"
VISIBLE_CC = "reviewer@example.test"
HIDDEN = "hidden-reader@example.test"
ANCESTOR = "<older-thread@example.test>"
PARENT = "<parent-thread@example.test>"
THREAD_FIELDS = {"FROM", "REPLY-TO", "TO", "CC", "SUBJECT", "MESSAGE-ID", "IN-REPLY-TO", "REFERENCES"}
LARGE_TO = tuple(f"visible-{number:02}@example.test" for number in range(1, 27))
LONG_SUBJECT = "\r\n ".join((HOLDER.subject, *("Fictional rail timetables by weekday." for _ in range(45))))


def source_id(account, path):
    name = account.address.split("@", 1)[0]
    return f"<{name}-{'inbox' if path == INBOX else 'notes'}@example.test>"


class ReplyDraftPeers(PrivateOwnerFolderPeers):
    def __init__(self, context):
        super().__init__(context)
        self.source_fetches = []
        self.absent_sources = set()
        self.lose_append_receipt = set()
        self.absent_message_ids = set()
        self.source_subjects = {}
        self.changed_source_epochs = set()
        self.source_to_remove_during_draft_check = None
        self.draft_check_fetch_count = None

    def accept(self, listener, name, protocol, stop):
        accept_connections = super().accept
        if name != "imaps":
            accept_connections(listener, name, protocol, stop)
            return

        # The reply save can keep the destination selected during its final source read.
        second = Thread(target=accept_connections, args=(listener, name, protocol, stop),
                        name="reply-imaps-second", daemon=True)
        second.start()
        try:
            accept_connections(listener, name, protocol, stop)
        finally:
            second.join(timeout=6)
            if second.is_alive():
                self.exchange_phase("drain")
                self.errors.append(self.peer_failure(name, self.reader_lifetime, PeerOutcome.WORKER_DID_NOT_STOP, ""))

    def remove_source_during_draft_check(self, account):
        source = self.source_to_remove_during_draft_check
        if source is not None and source[0] == account.address:
            self.absent_sources.add(source)
            self.source_to_remove_during_draft_check = None
            self.draft_check_fetch_count = len(self.source_fetches)

    def folder_identity(self, account, mailbox):
        epoch, identifier = super().folder_identity(account, mailbox)
        if (account.address, mailbox) in self.changed_source_epochs:
            epoch += 1000
        return epoch, identifier

    def select_folder(self, account, verb, mailbox, tag, previous):
        if mailbox == INBOX:
            require(verb == "EXAMINE", "reply source INBOX was opened for writing")
        if mailbox != self.draft_path or not self.has_draft_folder(account):
            return super().select_folder(account, verb, mailbox, tag, previous)
        self.remove_source_during_draft_check(account)
        self.events.extend((event, account.address) for event in ("imap-draft-identity", "imap-drafts-select"))
        epoch, mailbox_id = self.folder_identity(account, mailbox)
        count = len(self.drafts.get(account.address, {}))
        reply = self.selection_reply(verb, tag, exists=count, previous=previous, uid_validity=epoch,
                                     mailbox_id=mailbox_id)
        return reply.replace(f"UIDNEXT {MESSAGE_UID + 1}]", f"UIDNEXT {MESSAGE_UID + count}]")

    def mailbox_command(self, tls, stream, account, selection, tag, verb, argument):
        if (self.source_to_remove_during_draft_check is not None
                and verb in {"GETACL", "MYRIGHTS", "STATUS", "LIST", "XLIST"}
                and self.draft_path in shlex.split(argument)):
            self.remove_source_during_draft_check(account)
        if verb == "STATUS" and argument.startswith(f'"{self.draft_path}"') and self.has_draft_folder(account):
            _, *items = shlex.split(argument)
            wanted = " ".join(items).strip("()").upper().split()
            epoch, mailbox_id = self.folder_identity(account, self.draft_path)
            count = len(self.drafts.get(account.address, {}))
            values = {"MESSAGES": count, "UIDNEXT": MESSAGE_UID + count,
                      "UIDVALIDITY": epoch, "MAILBOXID": f"({mailbox_id})"}
            require(wanted and all(item in values for item in wanted), "unexpected draft status request")
            self.events.extend((event, account.address) for event in ("imap-draft-status", "imap-owned-folder"))
            fields = " ".join(f"{item} {values[item]}" for item in wanted)
            return f'* STATUS "{self.draft_path}" ({fields})\r\n{tag} OK STATUS\r\n'
        source_paths = {INBOX, *self.folder_flags}
        operation = argument.upper() if verb == "UID" else f"{verb} {argument.upper()}"
        if selection is not None and selection[1] in source_paths and operation.startswith("FETCH "):
            path = selection[1]
            _, selector, items = operation.split(" ", 2)
            self.source_fetches.append((account.address, path, verb, selector, items))
            if (account.address, path) in self.absent_sources:
                return f"{tag} OK FETCH\r\n"
        return super().mailbox_command(tls, stream, account, selection, tag, verb, argument)

    def fetch_section(self, account, section, maximum):
        fields = re.fullmatch(r"HEADER\.FIELDS \(([^()]*)\)", section)
        if fields is None or not set(fields[1].split()) <= THREAD_FIELDS | {"BCC"}:
            return super().fetch_section(account, section, maximum)
        inbox = account.subject == self.accounts[account.address].subject
        path = INBOX if inbox else NOTES
        headers = {
            "FROM": f"Original sender <{SENDER}>",
            "TO": f"Owner <{account.address}>, Visible team <{VISIBLE_TO}>",
            "CC": f"{VISIBLE_TO}, {account.address}, Reviewer <{VISIBLE_CC}>",
            "BCC": HIDDEN,
            "SUBJECT": account.subject,
            "MESSAGE-ID": source_id(account, path),
            "IN-REPLY-TO": PARENT,
        }
        if inbox:
            headers["REPLY-TO"] = f"Reply desk <{REPLY_TO}>"
            headers["REFERENCES"] = f"{ANCESTOR} {PARENT}"
        if inbox and account.address == HOLDER.address:
            headers["TO"] = ",\r\n ".join(LARGE_TO)
            headers["SUBJECT"] = LONG_SUBJECT
        if (account.address, path) in self.source_subjects:
            subject = self.source_subjects[account.address, path]
            if subject is None:
                del headers["SUBJECT"]
            else:
                headers["SUBJECT"] = subject
        if (account.address, path) in self.absent_message_ids:
            del headers["MESSAGE-ID"]
        names = fields[1].split()
        if "SUBJECT" in names:
            self.events.append(("imap-subject", account.address))
        literal = "".join(f"{name}: {headers[name]}\r\n" for name in names if name in headers) + "\r\n"
        origin = ""
        if maximum is not None:
            literal = literal[:int(maximum)]
            origin = "<0>"
        return f"BODY[{section}]{origin} {{{len(literal)}}}\r\n{literal}"

    def append_draft(self, tls, stream, account, tag, argument):
        saved = self.drafts.setdefault(account.address, {})
        require(len(saved) < 16, "compose exercise exceeded its draft literal budget")
        uid = MESSAGE_UID + len(saved)
        saved[uid] = self.read_draft_literal(tls, stream, argument)
        self.events.append(("imap-append-draft", account.address))
        if account.address in self.lose_append_receipt:
            self.lose_append_receipt.remove(account.address)
            return None
        return f"{tag} OK [APPENDUID {DRAFTS_EPOCH} {uid}] draft stored\r\n"

    def fetch_draft(self, account, tag, argument):
        selector, items = argument.split(" ", 1)
        saved = self.drafts.get(account.address, {})
        for sequence, (uid, source) in enumerate(saved.items(), start=MESSAGE_SEQUENCE):
            if selector == str(uid):
                return self.draft_fetch_reply(account, tag, items, sequence, uid, source)
        return f"{tag} OK FETCH\r\n"
