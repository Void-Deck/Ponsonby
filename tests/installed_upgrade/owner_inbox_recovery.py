# SPDX-License-Identifier: AGPL-3.0-only
"""Check inbox-only mailbox approvals with and without calendar discovery."""

from account_calendar_peers import FOREIGN_TITLE, OWN_CALENDAR, CalendarPeers
from draft_creation import DRAFT_CHOICE, LISTING
from mailbox_owners import BODY, MailboxOwnerPeers, activate, prepare_owner
from mailbox_peers import ALICE, BOB
from protocol import require


class OwnerInboxDiscoveryPeers(CalendarPeers, MailboxOwnerPeers):
    def respond(self, tls, method, path, headers, query, address):
        require(method == "PROPFIND", "mailbox recovery requested CalDAV content or attempted a write")
        super().respond(tls, method, path, headers, query, address)


def approve_owner_inbox(reader, account, *, expect_calendar_discovery):
    start = len(reader.peers.events)
    review = prepare_owner(reader, account, password=account.password)
    calendar_events = [(verb, address) for verb, address in reader.peers.checked_events(start)
                       if verb.startswith("dav-")]
    if expect_calendar_discovery:
        require(("dav-home", account.address) in calendar_events and
                all(address == account.address for _, address in calendar_events),
                "Check access did not discover metadata within the signed-in owner's calendar home")
        options = " ".join(review.controls.text)
        require(OWN_CALENDAR[account.address][1] in options and FOREIGN_TITLE not in options,
                "Check access did not offer only the signed-in owner's calendar")
        require(review.controls.defaults_off("calendarChoice"), "Check access selected a calendar without consent")
    else:
        require(not calendar_events, "Check access contacted CalDAV with calendar history disabled")

    choices = {**LISTING, **BODY}
    for field in (DRAFT_CHOICE, "calendarChoice"):
        if review.controls.offers(field, "off"):
            choices[field] = "off"
    start = len(reader.peers.events)
    session = reader.finish_prepared(account, review, choices)
    reader.check_tools(session.access, {"list_messages", "get_message"})
    require(not any(verb.startswith("dav-") for verb, _ in reader.peers.checked_events(start)),
            "An inbox-only approval contacted CalDAV")
    return session


def exercise_owner_inbox_recovery(stage, work, *, install_runtime):
    from account_calendar import PROFILE, configure

    for name, expect_calendar_discovery in (("limited", False), ("unlimited", True)):
        directory = work / name
        directory.mkdir(mode=0o700)
        runtime, reader = install_runtime(directory, stage, peer_type=OwnerInboxDiscoveryPeers, configure_inbox=False)
        if expect_calendar_discovery:
            configure(runtime, {**PROFILE, "zone": "Pacific/Auckland"})
        with reader.peers.serve(runtime.relay):
            activate(runtime, stage, reader.peers)
            with runtime.listening(stage):
                sessions = [approve_owner_inbox(reader, account, expect_calendar_discovery=expect_calendar_discovery)
                            for account in (ALICE, BOB)]
                references = [reader.list_message(session.access, account)
                              for session, account in zip(sessions, (ALICE, BOB), strict=True)]
                for index, account in enumerate((ALICE, BOB)):
                    reader.message_body(sessions[index].access, references[index], account)
                    reader.denied_body(sessions[index].access, references[1 - index])
    print("PASS inbox-only recovery approvals with limited and unlimited calendar history", flush=True)
