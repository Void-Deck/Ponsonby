#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise consent defaults through the installed reader with fictional providers."""

import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

import account_calendar as calendar
import mailbox_consent as mail
import protocol
from protocol import require
from renewable_access import INTERACTIVE, refuse_refresh


INBOX_REVIEW_BOXES = ("listing", "body", "inboxReadState")
INBOX_SELECT = "mail-INBOX"
BROAD_INBOX = {**mail.LISTING, **mail.BODY, **mail.FULL_SEARCH, **mail.READ_STATE}
BROAD_TOOLS = mail.FULL | {"set_read_state"}
SEARCH_CALL = {"field": "subject", "query": "fictional", "limit": 1}


def checkbox(review, name):
    return [
        field for field in review.controls.fields
        if field.get("name") == name and field.get("type") == "checkbox"
    ]


def checked(review, name):
    return any("checked" in field for field in checkbox(review, name))


def check_renewal(review, *, expected, case):
    controls = checkbox(review, "renew")
    require(len(controls) == 1 and "disabled" not in controls[0],
            f"{case}: interactive review did not offer renewal")
    require(checked(review, "renew") == expected, f"{case}: wrong renewal default")


@contextmanager
def submit_rendered_renewal(reader):
    submit = reader.submit

    def submit_access_check(review, choices, *, decision="allow"):
        require(decision == "checkAccess", "Fixture expected the Check folders and calendars submitter")
        controls = checkbox(review, "renew")
        require(len(controls) == 1 and "disabled" not in controls[0],
                "Access check lacks one enabled renewal checkbox")
        if "checked" in controls[0]:
            choices = {**choices, "renew": controls[0].get("value", "on")}
        return submit(review, choices, decision=decision)

    with patch.object(reader, "submit", new=submit_access_check):
        yield


def selected(review, name):
    options = [
        option for option in review.controls.options
        if option.get("name") == name and "disabled" not in option
    ]
    explicit = [option for option in options if "selected" in option]
    require(len(explicit) <= 1, "Consent selected several values for a single choice")
    if explicit:
        return explicit[0].get("value")
    if options:
        return options[0].get("value")
    return None


def check_password_blank(review):
    require(
        not any(
            field.get("value")
            for field in review.controls.fields
            if field.get("type") == "password"
        ),
        "Consent prefilled an app password",
    )


def check_inbox(review, boxes, search, case):
    for name in INBOX_REVIEW_BOXES:
        require(checkbox(review, name), f"{case}: expected inbox checkbox missing: {name}")
        require(checked(review, name) == (name in boxes), f"{case}: wrong default for {name}")
    require(selected(review, INBOX_SELECT) == search, f"{case}: wrong INBOX search default")
    check_password_blank(review)


def check_broad_inbox(review, case):
    check_inbox(review, set(INBOX_REVIEW_BOXES), mail.FULL_SEARCH[INBOX_SELECT], case)


def inbox_defaults(review):
    return (
        tuple(checked(review, name) for name in INBOX_REVIEW_BOXES),
        selected(review, INBOX_SELECT),
    )


def exercise_fresh(stage, work):
    runtime, reader = mail.install_runtime(work, stage, search=True, read_state=True)
    alice = mail.ALICE
    bob = mail.BOB
    with reader.peers.serve(runtime.relay):
        with runtime.listening(stage):
            bob_first = reader.review(bob, first=True)
            bob_defaults = inbox_defaults(bob_first)
            check_password_blank(bob_first)
            reader.decline(bob_first)

            alice_first = reader.review(alice, first=True)
            alice_defaults = inbox_defaults(alice_first)
            listing_only = reader.connect_mailbox(
                alice, mail.LISTING, review=alice_first, password=alice.password
            )
            broad = reader.connect_mailbox(alice, BROAD_INBOX)
            reader.check_tools(listing_only.access, mail.LIST)
            reader.check_tools(broad.access, BROAD_TOOLS)

        with runtime.listening(stage):
            abandoned = reader.review(alice, first=False)
            check_broad_inbox(abandoned, "Restart")
            reader.check_tools(listing_only.access, mail.LIST)
            reader.denied_call(listing_only, "search_messages", SEARCH_CALL)

            declined = reader.review(alice, first=False)
            check_broad_inbox(declined, "Abandoned review")
            reader.decline(declined)

            unexchanged = reader.review(alice, first=False)
            check_broad_inbox(unexchanged, "Declined review")
            status, headers, _ = reader.submit(unexchanged, mail.LISTING)
            query = mail.redirect(status, headers, mail.REDIRECT)
            require(mail.form_query(query, "code"), "Allow did not return an authorization code")
            check_broad_inbox(reader.review(alice, first=False), "Unexchanged Allow")

            bob_review = reader.review(bob, first=True)
            require(inbox_defaults(bob_review) == bob_defaults, "Alice's choices changed Bob's defaults")
            check_password_blank(bob_review)
            bob_session = reader.connect_mailbox(
                bob, {**mail.LISTING, **mail.BODY}, review=bob_review, password=bob.password
            )
            reader.check_tools(bob_session.access, mail.LIST_AND_BODY)
            reader.denied_call(bob_session, "search_messages", SEARCH_CALL)
            check_broad_inbox(reader.review(alice, first=False), "Other mailbox granted access")

            earlier_broader = reader.connect_mailbox(alice, {**mail.LISTING, **mail.BODY, **mail.FULL_SEARCH})
            narrower = reader.connect_mailbox(alice, {**mail.LISTING, **mail.FIELD_SEARCH})
            reader.check_tools(narrower.access, mail.FIELDS)
            reader.check_tools(broad.access, BROAD_TOOLS)
            reader.check_tools(listing_only.access, mail.LIST)
            renewed = reader.refresh(broad)
            reader.check_tools(renewed.access, BROAD_TOOLS)

            review = reader.review(alice, first=False)
            check_inbox(review, {"listing"}, mail.FIELD_SEARCH[INBOX_SELECT], "Older grant refreshed")
            reader.revoke(renewed)
            reader.expect_revoked(renewed)
            reader.check_tools(narrower.access, mail.FIELDS)

        with runtime.listening(stage):
            review = reader.review(alice, first=False)
            check_inbox(review, {"listing"}, mail.FIELD_SEARCH[INBOX_SELECT], "Narrowed grant persisted")
            reader.expect_revoked(renewed)

            reader.revoke(narrower)
            reader.expect_revoked(narrower)
            review = reader.review(alice, first=False)
            require(
                inbox_defaults(review) == alice_defaults,
                "Revoking the current grant did not restore the mailbox's initial defaults",
            )
            check_password_blank(review)
            reader.check_tools(earlier_broader.access, mail.FULL)
            reader.check_tools(bob_session.access, mail.LIST_AND_BODY)
            check_inbox(
                reader.review(bob, first=False),
                {"listing", "body"},
                bob_defaults[1],
                "Another mailbox retained its approval",
            )


def migrated_holder_review(reader, search, case):
    review = reader.review(mail.HOLDER, first=False)
    require(selected(review, INBOX_SELECT) == search, f"{case}: wrong migrated holder search default")
    check_password_blank(review)
    return review


def exercise_migrated(stage, work):
    runtime, reader = mail.install_runtime(work, stage, legacy=True, search=True, read_state=True)
    field_search = mail.FIELD_SEARCH[INBOX_SELECT]
    full_search = mail.FULL_SEARCH[INBOX_SELECT]
    with reader.peers.serve(runtime.relay):
        with runtime.listening(stage):
            holder_review = reader.review(mail.HOLDER, first=False)
            initial_search = selected(holder_review, INBOX_SELECT)
            require(initial_search not in (field_search, full_search), "Initial holder review selected search")
            holder = reader.finish(holder_review, mail.FIELD_SEARCH)

        require(
            runtime.installed(stage, "enable-multi-mailbox") == {"status": "multi-mailbox-enabled"},
            "The stopped legacy fixture did not enable additional mailboxes",
        )

        with runtime.listening(stage):
            additional = reader.connect_mailbox(mail.ALICE, BROAD_INBOX, password=mail.ALICE.password)
        with runtime.listening(stage):
            migrated_holder_review(reader, field_search, "After migration")
            check_broad_inbox(reader.review(mail.ALICE, first=False), "Migrated additional mailbox")

            reader.revoke(holder)
            reader.expect_revoked(holder)
            refuse_refresh(reader, holder.refresh, "Revoked migrated holder grant")
            reopened = migrated_holder_review(reader, initial_search, "After explicit family revocation")

            access_only = reader.finish(reopened, mail.FIELD_SEARCH)
            migrated_holder_review(reader, field_search, "Before access-token revocation")
            status, _, _ = mail.request(
                reader.issuer,
                "POST",
                "/revoke",
                headers={"Authorization": mail.basic(reader.client_id, reader.client_secret)},
                form={"token": access_only.access, "token_type_hint": "access_token"},
            )
            require(status == 200, "Migrated holder access-token revocation failed")
            reader.rpc(access_only.access, "tools/list", status=401)
            migrated_holder_review(reader, initial_search, "After access-token revocation")

            live_family = reader.refresh(access_only)
            reader.list_message(live_family.access, mail.HOLDER)
            reader.search(live_family, mail.HOLDER, "subject", mail.HOLDER.subject)
            reopened = migrated_holder_review(reader, initial_search, "After refreshing the surviving family")

            original = reader.finish(reopened, mail.FIELD_SEARCH)
            rotated = reader.refresh(original)
            migrated_holder_review(reader, field_search, "After normal refresh")
            refuse_refresh(reader, original.refresh, "Migrated holder replayed refresh token")
            reader.expect_revoked(rotated)
            refuse_refresh(reader, rotated.refresh, "Migrated holder refresh family after replay")
            migrated_holder_review(reader, initial_search, "After refresh replay")

            reader.check_tools(additional.access, BROAD_TOOLS)
            check_broad_inbox(reader.review(mail.ALICE, first=False), "After holder withdrawal")


def check_private_mail_unavailable(controls):
    private_options = [
        field for field in controls.fields + controls.options
        if (field.get("name") or "").startswith(("account-folder-", "account-drafts"))
        and field.get("type") != "hidden"
    ]
    require(not private_options, "The stopped operator policy change did not remove private-mail choices")


def exercise_folders(stage, work):
    runtime, reader = mail.install_runtime(
        work, stage, private_mail=True, peer_type=mail.FolderPeers
    )
    preferences = {**mail.LISTING, "account-folder-0": "read", "account-drafts": "0-both"}
    with (reader.peers.serve(runtime.relay), patch.object(mail, "SCOPE", INTERACTIVE),
          patch.object(protocol, "SCOPE", INTERACTIVE)):
        with runtime.listening(stage):
            unopened, review = reader.prepare(mail.ALICE, password=mail.ALICE.password)
            check_renewal(unopened, expected=False, case="First folder review")
            check_renewal(review, expected=False, case="First folder check")
            reader.finish_prepared(mail.ALICE, review, {**preferences, "renew": "on"})
        with runtime.listening(stage):
            with submit_rendered_renewal(reader):
                unopened, review = reader.prepare(mail.ALICE)
            check_renewal(unopened, expected=True, case="Reconnected folder review")
            check_renewal(review, expected=True, case="Reconnected folder check")
            require(
                selected(unopened, "account-folder-0") != "read"
                and selected(unopened, "account-drafts") != "0-both",
                "Private resources were selected before discovery",
            )
            require(
                selected(review, "account-folder-0") == "read",
                "Checked folder was not restored",
            )
            require(
                selected(review, "account-drafts") == "0-both",
                "Checked draft access was not restored",
            )
            check_password_blank(review)
            _, bob_review = reader.prepare(mail.BOB, password=mail.BOB.password)
            check_renewal(bob_review, expected=False, case="Another mailbox's folder check")
            require(
                selected(bob_review, "account-folder-0") != "read",
                "Another account's folder default leaked",
            )
            require(
                selected(bob_review, "account-drafts") != "0-both",
                "Another account's draft default leaked",
            )

        policy = runtime.install.data / "config" / "account-mail-policy.json"
        policy.unlink()
        with runtime.listening(stage):
            imap_connections = reader.peers.imap_connections
            review = reader.review(mail.ALICE, first=False)
            check_private_mail_unavailable(review.controls)
            check_renewal(review, expected=False, case="Changed operator policy")
            check_password_blank(review)
            require(
                reader.peers.imap_connections == imap_connections,
                "A review without private-mail policy opened an IMAP connection",
            )


def exercise_calendar(stage, work):
    runtime, reader = calendar.install_tasks(
        stage, work, calendar.CalendarWriterPeers, task_writes=True
    )
    non_destructive = (
        "calendarDetails", "calendarWrite", "calendarTaskRead", "calendarTaskWrite"
    )
    destructive = ("calendarDelete", "calendarTaskDelete")
    with (reader.peers.serve(runtime.relay), patch.object(mail, "SCOPE", INTERACTIVE),
          patch.object(protocol, "SCOPE", INTERACTIVE)):
        with runtime.listening(stage):
            unopened, review, _ = calendar.prepare(
                reader, mail.BOB, first=True, password=mail.BOB.password
            )
            check_renewal(unopened, expected=False, case="First calendar review")
            check_renewal(review, expected=False, case="First calendar check")
            review = calendar.create_task_calendar(reader, review, account=mail.BOB, task_writes=True)
            choice = review.controls.choice_for("Ponsonby")
            calendar.grant(
                reader, mail.BOB, review, choice,
                dict.fromkeys(non_destructive + destructive + ("renew",), "on"),
            )
        with runtime.listening(stage):
            with submit_rendered_renewal(reader):
                unopened, review, _ = calendar.prepare(reader, mail.BOB)
            check_renewal(unopened, expected=True, case="Reconnected calendar review")
            check_renewal(review, expected=True, case="Reconnected calendar check")
            choice = review.controls.choice_for("Ponsonby")
            require(choice, "The previously approved calendar was not offered")
            require(selected(review, "calendarChoice") == choice, "Checked calendar was not restored")
            for name in non_destructive + destructive:
                require(checkbox(review, name), f"Checked calendar did not offer {name}")
                require(checked(review, name) == (name in non_destructive), f"Wrong calendar default for {name}")
            check_password_blank(review)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True, type=mail.binary_path)
    parser.add_argument("--scratch-root", required=True, type=Path)
    options = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Run the installed consent test as a non-root user")
    os.umask(0o077)
    cases = {
        "fresh": exercise_fresh,
        "migrated": exercise_migrated,
        "folders": exercise_folders,
        "calendar": exercise_calendar,
    }
    with tempfile.TemporaryDirectory(prefix="pc-", dir=options.scratch_root) as temporary:
        for name, exercise in cases.items():
            work = Path(temporary) / name
            work.mkdir()
            exercise(options.candidate, work)
            print(f"Passed remembered consent case: {name}")


if __name__ == "__main__":
    main()
