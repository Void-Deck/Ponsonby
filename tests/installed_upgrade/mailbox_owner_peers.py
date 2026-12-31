# SPDX-License-Identifier: AGPL-3.0-only
"""Synthetic private folders and draft destinations for activated owner consent."""

import shlex

from draft_creation import DraftCreationPeers
from mailbox_folders import DRAFT_PATH
from mailbox_peers import BOB
from protocol import HOLDER, MESSAGE_UID, require

SHARED_DRAFTS = "Shared/Team Drafts"
ARCHIVE = "Private Archive"
NOTES = "Private Notes"
PRIVATE_FOLDERS = (ARCHIVE, NOTES)


class MailboxOwnerPeers(DraftCreationPeers):
    def mailbox_command(self, tls, stream, account, selection, tag, verb, argument):
        if verb == "NAMESPACE":
            require(not argument, "NAMESPACE unexpectedly supplied parameters")
            self.events.append(("imap-namespace", account.address))
            return f'* NAMESPACE (("" "/")) NIL (("Shared/" "/"))\r\n{tag} OK NAMESPACE\r\n'
        if verb in {"GETACL", "MYRIGHTS", "STATUS"} and argument.startswith(f'"{SHARED_DRAFTS}"'):
            return f"{tag} NO shared folder is ineligible\r\n"
        return super().mailbox_command(tls, stream, account, selection, tag, verb, argument)

    def select_folder(self, account, verb, mailbox, tag, previous):
        if mailbox == SHARED_DRAFTS:
            return f"{tag} NO shared folder is ineligible\r\n"
        return super().select_folder(account, verb, mailbox, tag, previous)

    def list_folders(self, account, tag, verb, argument):
        targets = [target.strip("()") for target in shlex.split(argument)]
        require(targets and targets[0] == "", "LIST must use the namespace root")
        patterns = set(targets[1:])
        if "*" in patterns:
            self.events.append(("imap-personal-list", account.address))
        rows = []
        if patterns & {SHARED_DRAFTS, "*"}:
            rows.append(f'* {verb} (\\Drafts \\HasNoChildren) "/" "{SHARED_DRAFTS}"\r\n')
        if patterns & {self.draft_path, "*"}:
            self.events.append(("imap-draft-list", account.address))
            if self.has_draft_folder(account):
                special_use = "\\Drafts " if self.draft_path == DRAFT_PATH else ""
                rows.append(f'* {verb} ({special_use}\\HasNoChildren) "/" "{self.draft_path}"\r\n')
        return "".join(rows) + f"{tag} OK {verb}\r\n"


class ExistingOwnerDraftPeers(MailboxOwnerPeers):
    draft_path = DRAFT_PATH

    def __init__(self, context):
        super().__init__(context)
        self.created.update((HOLDER.address, BOB.address))


class PrivateOwnerFolderPeers(MailboxOwnerPeers):
    folder_flags = {ARCHIVE: r"\Archive ", NOTES: ""}

    def list_folders(self, account, tag, verb, argument):
        reply = super().list_folders(account, tag, verb, argument)
        patterns = {target.strip("()") for target in shlex.split(argument)[1:]}
        rows = [f'* {verb} ({flags}\\HasNoChildren) "/" "{path}"\r\n'
                for path, flags in self.folder_flags.items()
                if patterns & {path, "*", "%"}]
        return "".join(rows) + reply

    def folder_identity(self, account, mailbox):
        if mailbox not in self.folder_flags:
            return super().folder_identity(account, mailbox)
        ordinal = list(self.folder_flags).index(mailbox)
        return 603 + ordinal, f"m-{account.address.split('@')[0]}-private-{ordinal}"

    def select_folder(self, account, verb, mailbox, tag, previous):
        if mailbox not in self.folder_flags:
            return super().select_folder(account, verb, mailbox, tag, previous)
        require(verb == "EXAMINE", "a private fixture folder was opened for writing")
        self.events.append((f"imap-examine:{mailbox}", account.address))
        uid_validity, mailbox_id = self.folder_identity(account, mailbox)
        return self.selection_reply(verb, tag, exists=1, previous=previous,
                                    uid_validity=uid_validity, mailbox_id=mailbox_id)

    @staticmethod
    def private_message(account, path):
        return account._replace(
            subject=f"Fictional {path} for {account.subject}",
            body=f"An illustration with a violet compass is filed in {path}.",
        )

    def mailbox_command(self, tls, stream, account, selection, tag, verb, argument):
        if verb in {"GETACL", "MYRIGHTS", "STATUS"}:
            path, *items = shlex.split(argument)
            if path in self.folder_flags:
                if verb == "STATUS":
                    uid_validity, mailbox_id = self.folder_identity(account, path)
                    values = {"MESSAGES": 1, "UIDNEXT": MESSAGE_UID + 1,
                              "UIDVALIDITY": uid_validity, "MAILBOXID": f"({mailbox_id})"}
                    wanted = " ".join(items).strip("()").upper().split()
                    require(wanted and all(item in values for item in wanted),
                            "STATUS requested unsupported fixture data")
                    data = " ".join(f"{item} {values[item]}" for item in wanted)
                    return f'* STATUS "{path}" ({data})\r\n{tag} OK STATUS\r\n'
                if verb == "GETACL":
                    return f'* ACL "{path}" "{account.address}" lr\r\n{tag} OK GETACL\r\n'
                return f'* MYRIGHTS "{path}" lr\r\n{tag} OK MYRIGHTS\r\n'
        if selection is not None and selection[1] in self.folder_flags and verb in {"UID", "FETCH", "SEARCH", "STORE"}:
            mode, path = selection
            return self.selected_command(self.private_message(account, path), mode, tag, verb, argument.upper())
        return super().mailbox_command(tls, stream, account, selection, tag, verb, argument)


class ManyPrivateOwnerFolderPeers(PrivateOwnerFolderPeers):
    last_folder = "Private Reference 08"
    folder_flags = {
        **PrivateOwnerFolderPeers.folder_flags,
        **{f"Private Reference {ordinal:02}": "" for ordinal in range(1, 9)},
    }
