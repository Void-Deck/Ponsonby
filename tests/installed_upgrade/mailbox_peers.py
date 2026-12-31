# SPDX-License-Identifier: AGPL-3.0-only
"""Synthetic TLS peers for the installed per-mailbox consent test."""

from hmac import compare_digest
import re
import shlex

from protocol import Account, HOLDER, MESSAGE_SEQUENCE, MESSAGE_UID, OTHER, SyntheticPeers, require


ALICE = Account(
    "alice-fixture@example.test",
    "app-credential-alice-fictional",
    "Fictional copper lighthouse",
    "Fictional sapphire beacon inventory is complete.",
)
BOB = OTHER
REPLACEMENT = "replacement-app-credential-alice-fictional"
HOLDER_REPLACEMENT = "fixture-replacement-original-app-password"
MIME_HEADERS = {
    "CONTENT-TYPE": "text/plain; charset=UTF-8",
    "CONTENT-TRANSFER-ENCODING": "8bit",
}


class MailboxPeers(SyntheticPeers):
    def __init__(self, context):
        super().__init__(context)
        self.accounts = {account.address: account for account in (HOLDER, ALICE, BOB)}
        self.seen = {address: False for address in self.accounts}

    def use_alice_replacement(self):
        self.accounts[ALICE.address] = ALICE._replace(password=REPLACEMENT)

    capabilities = "IMAP4rev1"

    def imaps(self, tls):
        self.exchange_phase("imap-greeting")
        tls.sendall(f"* OK [CAPABILITY {self.capabilities}] synthetic mailbox ready\r\n".encode("ascii"))
        account = None
        selection = None
        with tls.makefile("rb") as stream:
            for _ in range(64):
                self.exchange_phase("imap-command")
                line = stream.readline(4097)
                if not line:
                    return
                require(line.endswith(b"\r\n"), "unframed consent fixture IMAP command")
                tag, command = line.decode("ascii").rstrip("\r\n").split(" ", 1)
                verb, _, argument = command.partition(" ")
                verb = verb.upper()
                if verb == "CAPABILITY":
                    reply = f"* CAPABILITY {self.capabilities}\r\n{tag} OK CAPABILITY\r\n"
                elif verb == "LOGIN":
                    require(account is None, "IMAP logged in twice on the same connection")
                    login, secret = shlex.split(argument)
                    account, reply = self.login(login, secret, tag)
                elif verb in {"EXAMINE", "SELECT"}:
                    require(account is not None, "IMAP selected a folder before authenticating")
                    mailbox, = shlex.split(argument)
                    reply = self.select_folder(account, verb, mailbox, tag, selection)
                    selection = (verb, mailbox)
                elif verb == "LOGOUT":
                    self.exchange_phase("imap-logout")
                    tls.sendall(f"* BYE done\r\n{tag} OK LOGOUT\r\n".encode("ascii"))
                    return
                elif verb == "NOOP" and account is not None:
                    reply = f"{tag} OK NOOP\r\n"
                else:
                    require(account is not None, "IMAP sent a mailbox command before authenticating")
                    reply = self.mailbox_command(tls, stream, account, selection, tag, verb, argument)
                    if reply is None:
                        return
                self.exchange_phase("imap-reply")
                tls.sendall(reply.encode("ascii"))
        require(False, "too many commands in a consent fixture IMAP exchange")

    def login(self, address, password, tag):
        account = self.accounts.get(address)
        require(account is not None and compare_digest(password, account.password),
                "IMAP selected the wrong fictional account or credential")
        self.events.append(("imap-login", address))
        return account, f"{tag} OK LOGIN\r\n"

    def select_folder(self, account, verb, mailbox, tag, previous):
        require(mailbox.upper() == "INBOX", "IMAP selected an unexpected mailbox")
        self.events.append(("imap-" + verb.lower(), account.address))
        return self.selection_reply(verb, tag, exists=1, previous=previous)

    @staticmethod
    def selection_reply(verb, tag, *, exists, previous, uid_validity=303, mailbox_id=None):
        mode = "READ-WRITE" if verb == "SELECT" else "READ-ONLY"
        closed = "* OK [CLOSED] previous mailbox closed\r\n" if previous else ""
        identity = f"* OK [MAILBOXID ({mailbox_id})] mailbox identity\r\n" if mailbox_id else ""
        return (f"{closed}* FLAGS (\\Seen \\Flagged \\Draft)\r\n* {exists} EXISTS\r\n* 0 RECENT\r\n"
                f"* OK [UIDVALIDITY {uid_validity}] identity\r\n{identity}* OK [UIDNEXT {MESSAGE_UID + 1}] next message\r\n"
                "* OK [PERMANENTFLAGS (\\Seen \\Flagged \\Draft)] writable flags\r\n"
                f"{tag} OK [{mode}] {verb}\r\n")

    def mailbox_command(self, tls, stream, account, selection, tag, verb, argument):
        require(selection is not None, "IMAP contacted a folder before selecting it")
        mode, _ = selection
        return self.selected_command(account, mode, tag, verb, argument.upper())

    def selected_command(self, account, selection, tag, verb, argument):
        operation = argument if verb == "UID" else f"{verb} {argument}"
        command, _, parameters = operation.partition(" ")
        if command == "SEARCH":
            number = MESSAGE_UID if verb == "UID" else MESSAGE_SEQUENCE
            return f"* SEARCH {number}\r\n{tag} OK SEARCH\r\n"
        if command == "FETCH":
            number = MESSAGE_UID if verb == "UID" else MESSAGE_SEQUENCE
            return self.fetch_message(account, number, tag, parameters)
        require(command == "STORE" and selection == "SELECT" and
                parameters == f"{MESSAGE_UID} +FLAGS.SILENT (\\SEEN)",
                "unexpected IMAP command or unauthorized mutation")
        require(not self.seen[account.address], "message was already marked read")
        self.seen[account.address] = True
        self.events.append(("imap-mark-read", account.address))
        return f"{tag} OK STORE\r\n"

    def fetch_message(self, account, number, tag, parameters):
        selector, items = parameters.split(" ", 1)
        if selector not in {str(number), f"{number}:{number}", f"{number}:*", "1:*"}:
            return f"{tag} OK FETCH\r\n"
        items = items.removeprefix("(").removesuffix(")")
        data = []
        while items:
            section = re.match(r"BODY\.PEEK\[([^\]]*)\](?:<0\.(\d+)>)?", items)
            if section:
                data.append(self.fetch_section(account, section[1], section[2]))
                items = items[section.end():].lstrip()
                continue
            item, _, items = items.partition(" ")
            if item == "UID":
                data.append(f"UID {MESSAGE_UID}")
            elif item == "FLAGS":
                flags = "\\Flagged \\Seen" if self.seen[account.address] else "\\Flagged"
                data.append(f"FLAGS ({flags})")
            elif item == "INTERNALDATE":
                data.append('INTERNALDATE "23-Dec-2025 10:15:30 +0000"')
            elif item == "BODYSTRUCTURE":
                data.append('BODYSTRUCTURE ("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL '
                            f'"8BIT" {len(account.body)} 1 NIL NIL NIL NIL)')
            else:
                require(False, "unexpected IMAP message projection")
        require(data, "IMAP requested an empty message projection")
        if not any(value.startswith("UID ") for value in data):
            data.insert(0, f"UID {MESSAGE_UID}")
        return f"* {MESSAGE_SEQUENCE} FETCH ({' '.join(data)})\r\n{tag} OK FETCH\r\n"

    def fetch_section(self, account, section, maximum):
        if section == "TEXT":
            self.events.append(("imap-body", account.address))
            literal = account.body
        else:
            fields = re.fullmatch(r"HEADER\.FIELDS \(([^()]*)\)", section)
            require(fields is not None, "IMAP asked for a non-PEEK message section")
            names = fields[1].split()
            headers = {**MIME_HEADERS, "SUBJECT": account.subject, "FROM": "Fixture <sender@example.test>"}
            allowed = {*headers, "CONTENT-DISPOSITION"}
            require(names and all(name in allowed for name in names), "unexpected IMAP header projection")
            if "SUBJECT" in names:
                self.events.append(("imap-subject", account.address))
            literal = "".join(f"{name}: {headers[name]}\r\n" for name in names if name in headers) + "\r\n"
        origin = ""
        if maximum is not None:
            literal = literal[:int(maximum)]
            origin = "<0>"
        return f"BODY[{section}]{origin} {{{len(literal)}}}\r\n{literal}"


class CredentialPeers(MailboxPeers):
    def __init__(self, context):
        super().__init__(context)
        self.login_failures = {}

    def login(self, address, password, tag):
        failure = self.login_failures.get((address, password))
        if failure is None:
            return super().login(address, password, tag)
        self.events.append((failure, address))
        responses = {
            "imap-authentication-failed": "AUTHENTICATIONFAILED",
            "imap-unavailable": "UNAVAILABLE",
        }
        return None, f"{tag} NO [{responses[failure]}] Synthetic provider response\r\n"
