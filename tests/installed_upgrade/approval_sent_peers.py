# SPDX-License-Identifier: AGPL-3.0-only
"""A fictional private Sent folder and its bounded IMAP APPEND responses."""

from enum import Enum
import re
import shlex
from threading import Event

from mailbox_owner_peers import ExistingOwnerDraftPeers
from protocol import require

SENT = "Fictional Private Sent"
SENT_EPOCH = 704
SENT_UID = 33


class SentReply(Enum):
    CONFIRM = "confirmed"
    REFUSE_LITERAL = "refused"
    DROP_AFTER_LITERAL = "uncertain"


class ApprovalSentPeers(ExistingOwnerDraftPeers):
    capabilities = "IMAP4rev1 ACL UIDPLUS OBJECTID NAMESPACE SPECIAL-USE"

    def __init__(self, context):
        super().__init__(context)
        self.shared_sent = set()
        self.sent_replies = {}
        self.sent_attempts = []
        self.sent_messages = []
        self.smtp_final_reply = Event()

    def list_folders(self, account, tag, verb, argument):
        reply = super().list_folders(account, tag, verb, argument)
        patterns = {target.strip("()") for target in shlex.split(argument)[1:]}
        if patterns & {SENT, "*", "%"}:
            return f'* {verb} (\\Sent \\HasNoChildren) "/" "{SENT}"\r\n' + reply
        return reply

    def folder_identity(self, account, mailbox):
        if mailbox == SENT:
            return SENT_EPOCH, f"m-{account.address.split('@')[0]}-sent"
        return super().folder_identity(account, mailbox)

    def select_folder(self, account, verb, mailbox, tag, previous):
        if mailbox != SENT:
            return super().select_folder(account, verb, mailbox, tag, previous)
        require(verb == "EXAMINE", "Sent was opened for writing during identity verification")
        epoch, mailbox_id = self.folder_identity(account, mailbox)
        return self.selection_reply(verb, tag, exists=0, previous=previous, uid_validity=epoch, mailbox_id=mailbox_id)

    def mailbox_command(self, tls, stream, account, selection, tag, verb, argument):
        if verb in {"GETACL", "MYRIGHTS", "STATUS", "APPEND"}:
            path, *parameters = shlex.split(argument)
            if path == SENT:
                if verb == "GETACL":
                    shared = " anyone lr" if account.address in self.shared_sent else ""
                    return f'* ACL "{SENT}" "{account.address}" lris{shared}\r\n{tag} OK GETACL\r\n'
                if verb == "MYRIGHTS":
                    return f'* MYRIGHTS "{SENT}" lris\r\n{tag} OK MYRIGHTS\r\n'
                if verb == "STATUS":
                    epoch, mailbox_id = self.folder_identity(account, path)
                    values = {"MESSAGES": 0, "UIDNEXT": SENT_UID, "UIDVALIDITY": epoch, "MAILBOXID": f"({mailbox_id})"}
                    fields = " ".join(parameters).strip("()").upper().split()
                    require(fields and all(field in values for field in fields), "unsupported Sent identity fields")
                    result = " ".join(f"{field} {values[field]}" for field in fields)
                    return f'* STATUS "{SENT}" ({result})\r\n{tag} OK STATUS\r\n'
                return self.append_sent(tls, stream, account, tag, argument)
        return super().mailbox_command(tls, stream, account, selection, tag, verb, argument)

    def append_sent(self, tls, stream, account, tag, argument):
        require(self.smtp_final_reply.is_set(), "an IMAP Sent APPEND preceded the final SMTP success reply")
        address = account.address
        require(address in self.sent_replies, "an IMAP Sent APPEND used an unapproved account or filing mode")
        require(address not in self.sent_attempts, "the reader repeated an IMAP Sent APPEND")
        self.sent_attempts.append(address)
        literal = re.fullmatch(rf'"{re.escape(SENT)}" \(\\Seen\)(?: "[^"]+")? \{{([1-9][0-9]{{0,3}})\}}',
                               argument, re.IGNORECASE)
        require(literal is not None and int(literal[1]) <= 8192,
                "Sent APPEND did not use only the seen flag and a bounded literal")
        reply = self.sent_replies[address]
        if reply == SentReply.REFUSE_LITERAL:
            return f"{tag} NO fictional append refused\r\n"
        tls.sendall(b"+ send fictional copy\r\n")
        length = int(literal[1])
        content = stream.read(length)
        require(len(content) == length and stream.read(2) == b"\r\n", "Sent APPEND literal framing differed")
        self.sent_messages.append((address, content))
        if reply == SentReply.DROP_AFTER_LITERAL:
            return None
        return f"{tag} OK [APPENDUID {SENT_EPOCH} {SENT_UID}] fictional copy saved\r\n"
