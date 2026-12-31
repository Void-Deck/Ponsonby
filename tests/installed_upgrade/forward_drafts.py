# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise unsent authenticated MCP forwards against synthetic IMAP."""

from email import policy
from email.parser import BytesParser
import json
import re

from mailbox_owner_peers import NOTES
from mailbox_owners import check_inbox_projection, check_private_projection
from mailbox_peers import ALICE
from protocol import MESSAGE_UID, require
from reply_draft_peers import ANCESTOR, HIDDEN, INBOX, PARENT, REPLY_TO, SENDER, VISIBLE_CC, VISIBLE_TO, source_id


TEXT = "Please review the fictional schedule.\nThe meeting point is west."
TO = "First@forward-fixture.example"
CC = "second@forward-fixture.example"
BCC = "blind@forward-fixture.example"
SECOND_TO = "also-to@forward-fixture.example"
SECOND_CC = "also-cc@forward-fixture.example"
SECOND_BCC = "also-blind@forward-fixture.example"
ENVELOPE = {"to": [TO, SECOND_TO], "cc": [CC, SECOND_CC], "bcc": [BCC, SECOND_BCC]}
SUPPLIED = {
    "to": [TO, TO.lower(), SECOND_TO],
    "cc": [TO.upper(), CC, SECOND_CC],
    "bcc": [CC.upper(), BCC, BCC.upper(), SECOND_BCC, SECOND_TO.upper()],
}
EMPTY = {"to": [], "cc": [], "bcc": []}
EDIT = {**EMPTY, "subject": "Revised forwarding subject", "body": "New plain text only."}
SUBJECT_SECTION = re.compile(r"BODY\.PEEK\[HEADER\.FIELDS \(SUBJECT\)\]<0\.(\d+)>")


def require_forward_discovery(reader, session):
    tools = reader.rpc(session.access, "tools/list")["tools"]
    save = next(tool for tool in tools if tool["name"] == "save_draft")
    schema = save["inputSchema"]
    fields = schema["properties"]
    draft_fields = fields["draft"]["properties"]
    modes = fields["mode"].get("enum")
    require(isinstance(modes, list) and "forward" in modes,
            "MCP discovery did not include forward in the save_draft mode enum")
    descriptions = " ".join(field.get("description", "") for field in (
        save, schema, fields["mode"], fields["originalReference"], fields["draft"], draft_fields["subject"],
        draft_fields["to"], draft_fields["cc"], draft_fields["bcc"],
    )).casefold()
    require("forward" in descriptions and {"to", "cc", "bcc"} <= draft_fields.keys(),
            "MCP discovery did not advertise forward mode and its recipient inputs")


def forward_arguments(request_id, source, draft=None):
    return {"requestId": request_id, "mode": "forward", "originalReference": source,
            "draft": {**EMPTY, "body": TEXT} if draft is None else draft}


def check_subject_fetches(fetches, path):
    require(fetches, "forward did not verify the source subject")
    for address, folder, verb, selector, items in fetches:
        require(address == ALICE.address and folder == path and verb == "UID" and
                selector in {str(MESSAGE_UID), f"{MESSAGE_UID}:{MESSAGE_UID}"},
                "forward queried an unrelated original source")
        section = SUBJECT_SECTION.search(items)
        remaining = SUBJECT_SECTION.sub("", items).strip("() ").split()
        require(section and 0 < int(section[1]) <= 16 * 1024 + 1 and remaining in ([], ["UID"]),
                "forward read outside bounded source Subject PEEK")


def require_unsent(events, case):
    require(all(address == ALICE.address and event.startswith("imap-") and event != "imap-mark-read"
                for event, address in events),
            f"{case} left the approved IMAP mailbox or changed the original read state")


def require_forward_mime(raw, expected):
    message = BytesParser(policy=policy.default).parsebytes(raw)
    require(message.get_content_type() == "text/plain" and not message.is_multipart() and
            message.get_filename() is None and len(list(message.iter_attachments())) == 0,
            "forward did not store a single plain-text MIME part")
    body = message.get_content().replace("\r\n", "\n")
    require(body in {expected["body"], expected["body"] + "\n"},
            "forward MIME changed the supplied body")
    require(str(message["Subject"]) == expected["subject"] and
            "In-Reply-To" not in message and "References" not in message,
            "forward MIME used the wrong subject or added reply headers")
    for header in ("To", "Cc"):
        addresses = [] if message[header] is None else [
            address.addr_spec for address in message[header].addresses
        ]
        require(addresses == expected[header.lower()], f"forward MIME changed the supplied {header} order")
    for source_value in (SENDER, REPLY_TO, VISIBLE_TO, VISIBLE_CC, HIDDEN, ANCESTOR, PARENT, ALICE.body,
                         source_id(ALICE, INBOX), source_id(ALICE, NOTES)):
        require(source_value.encode() not in raw, "forward MIME copied unrequested source data")


def require_forward_reopened(reader, session, saved, expected, original_binding=None):
    event_at = len(reader.peers.events)
    reopened = reader.call_json(session, "get_draft", {"reference": saved["reference"]})
    binding = reopened.get("originalBinding")
    require(reopened.get("status") == "found" and reopened.get("revision") == saved["revision"] and
            reopened.get("mode") == "forward" and reopened.get("draft") == expected and
            isinstance(binding, str) and binding and "inReplyTo" not in reopened and "references" not in reopened,
            "forward reopen missed the saved content, revision or opaque source lineage")
    if original_binding is not None:
        require(binding == original_binding, "editing the same source changed its forward binding")
    events = reader.peers.checked_events(event_at)
    require(all(event != "imap-append-draft" for event, _ in events), "reopening a forward appended mail")
    require_unsent(events, "forward reopen")
    return binding


def require_forward_saved(reader, session, arguments, path, expected, original_binding=None):
    peers = reader.peers
    event_at = len(peers.events)
    fetch_at = len(peers.source_fetches)
    saved = reader.call_json(session, "save_draft", arguments)
    require(saved.get("status") == "saved" and all(isinstance(saved.get(key), str) and saved[key]
                                                 for key in ("reference", "revision")),
            "forward save did not return the standard saved receipt")
    events = peers.checked_events(event_at)
    require(events.count(("imap-append-draft", ALICE.address)) == 1,
            "forward did not make exactly one native draft append")
    require_unsent(events, "forward save")
    check_subject_fetches(peers.source_fetches[fetch_at:], path)
    require_forward_mime(next(reversed(peers.drafts[ALICE.address].values())), expected)
    binding = require_forward_reopened(reader, session, saved, expected, original_binding)
    require(binding != arguments["originalReference"] and binding != saved["reference"],
            "forward returned an opening reference as its lineage")
    return saved, binding


def require_forward_refused(reader, session, arguments, case, *, malformed=False, no_provider=False):
    peers = reader.peers
    event_at = len(peers.events)
    fetch_at = len(peers.source_fetches)
    connections = peers.imap_connections
    reply = reader.call_envelope(session, "save_draft", arguments)
    if malformed:
        require(reply.get("error", {}).get("code") == -32602 and "result" not in reply,
                f"{case} did not return invalid params")
    elif reply.get("error", {}).get("code") != -32602:
        result = reply.get("result")
        require(isinstance(result, dict) and "error" not in reply and
                reader.tool_json(result).get("status") in {"conflict", "unavailable"},
                f"{case} did not refuse the forward")
    events = peers.checked_events(event_at)
    require(not any(event in {"imap-append-draft", "imap-mark-read"} for event, _ in events),
            f"{case} mutated source or destination")
    if no_provider or malformed:
        require(not events and len(peers.source_fetches) == fetch_at and peers.imap_connections == connections,
                f"{case} reached the provider")
    response = json.dumps(reply)
    for private in (ALICE.body, SENDER, REPLY_TO, source_id(ALICE, INBOX), source_id(ALICE, NOTES)):
        require(private not in response, f"{case} disclosed private source content")


def exercise_forward_edit(reader, alice, inbox, notes):
    draft = {**SUPPLIED, "body": TEXT}
    request = forward_arguments("forward-inbox", inbox, draft)
    expected = {**ENVELOPE, "subject": f"Fwd: {ALICE.subject}", "body": TEXT}
    created, binding = require_forward_saved(reader, alice, request, INBOX, expected)
    event_at = len(reader.peers.events)
    retry = reader.call_json(alice, "save_draft", request)
    require(retry == created and all(event != "imap-append-draft" for event, _ in
                                     reader.peers.checked_events(event_at)),
            "an exact forward retry changed the receipt or appended another draft")
    opening = reader.call_envelope(alice, "get_message", {"reference": binding})
    require("error" in opening or opening.get("result", {}).get("isError") is True,
            "forward lineage opened the original message as a source reference")

    peers = reader.peers
    original_drafts = peers.drafts[ALICE.address].copy()
    source = (ALICE.address, INBOX)
    changed_message = ALICE._replace(subject="Fictional replacement subject on the same UID")
    peers.source_subjects[source] = changed_message.subject
    try:
        changed_reference = check_inbox_projection(reader, alice, changed_message)
        changed_edit = {**forward_arguments("forward-edit-changed-subject", changed_reference, EDIT),
                        "reference": created["reference"], "expectedRevision": created["revision"]}
        fetch_at = len(peers.source_fetches)
        require_forward_refused(reader, alice, changed_edit, "same original UID with a changed Subject")
        check_subject_fetches(peers.source_fetches[fetch_at:], INBOX)
    finally:
        del peers.source_subjects[source]

    fresh_inbox = check_inbox_projection(reader, alice, ALICE)
    require(peers.drafts[ALICE.address] == original_drafts and not peers.seen[ALICE.address],
            "the refused edit changed the stored forward or marked its source as read")
    require_forward_reopened(reader, alice, created, expected, binding)

    edit = {**forward_arguments("forward-edit", fresh_inbox, EDIT),
            "reference": created["reference"], "expectedRevision": created["revision"]}
    edited, _ = require_forward_saved(reader, alice, edit, INBOX, EDIT, binding)
    require(edited["revision"] != created["revision"], "a changed forward reused the old draft revision")

    current = {**edit, "reference": edited["reference"], "expectedRevision": edited["revision"]}
    stripped = {key: value for key, value in current.items() if key not in {"mode", "originalReference"}}
    without_subject = {key: value for key, value in EDIT.items() if key != "subject"}
    for variant, case in (
        ({**current, "expectedRevision": created["revision"]}, "stale-edit"),
        ({**current, "originalReference": notes}, "different-source"),
        ({**current, "mode": "reply"}, "different-mode"),
        (stripped, "stripped-lineage"),
    ):
        require_forward_refused(reader, alice, {**variant, "requestId": f"forward-{case}"}, case)
    require_forward_refused(reader, alice, {**current, "draft": without_subject, "requestId": "forward-incomplete-edit"},
                            "edit without an explicit subject", malformed=True)
    require_forward_reopened(reader, alice, edited, EDIT, binding)
    return created


def exercise_forward_subject_defaults(reader, alice, notes_folder, original_notes):
    key = (ALICE.address, NOTES)
    for number, (source_subject, expected_subject) in enumerate((
        ("fWd: Already forwarded", "fWd: Already forwarded"), ("", "Fwd:"), (None, "Fwd:"),
    )):
        reader.peers.source_subjects[key] = source_subject
        try:
            listing = reader.call_json(alice, "list_messages", {"folder": notes_folder, "limit": 1})
            messages = listing.get("messages")
            require(isinstance(messages, list) and len(messages) == 1 and messages[0].get("reference"),
                    "forward subject fixture could not list the source")
            request = forward_arguments(f"forward-notes-{number}", messages[0]["reference"])
            expected = {**EMPTY, "subject": expected_subject, "body": TEXT}
            require_forward_saved(reader, alice, request, NOTES, expected)
        finally:
            reader.peers.source_subjects.pop(key)
    search_subject = reader.peers.private_message(ALICE, NOTES).subject
    from_search = forward_arguments("forward-search-result", original_notes)
    require_forward_saved(reader, alice, from_search, NOTES,
                          {**EMPTY, "subject": f"Fwd: {search_subject}", "body": TEXT})


def exercise_forward_refusals(reader, alice, bob, inbox, archive, notes, notes_folder, bob_inbox, saved):
    peers = reader.peers
    require_forward_refused(reader, alice, forward_arguments("forward-foreign", bob_inbox),
                            "foreign mailbox reference", no_provider=True)
    require_forward_refused(reader, alice, forward_arguments("forward-list-only", archive),
                            "list-only private source", no_provider=True)
    require_forward_refused(reader, bob, forward_arguments("forward-bob-list-only", bob_inbox),
                            "list-only inbox source", no_provider=True)
    require_forward_refused(reader, alice, forward_arguments("forward-managed-draft", saved["reference"]),
                            "draft as forward source", no_provider=True)
    base = forward_arguments("forward-malformed", inbox)
    for malformed in (
        {key: value for key, value in base.items() if key != "originalReference"},
        {**base, "originalReference": MESSAGE_UID},
        {**base, "draft": {"to": [], "cc": [], "body": TEXT}},
    ):
        require_forward_refused(reader, alice, malformed, "malformed forward inputs", malformed=True)
    require_forward_refused(reader, alice, forward_arguments("forward-raw-id", source_id(ALICE, INBOX)),
                            "Message-ID as forward source", no_provider=True)

    key = (ALICE.address, NOTES)
    peers.changed_source_epochs.add(key)
    try:
        require_forward_refused(reader, alice, forward_arguments("forward-stale-source", notes),
                                "stale private-folder UID validity")
        listing = reader.call_envelope(alice, "list_messages", {"folder": notes_folder, "limit": 1})
        result = listing.get("result", {})
        if not isinstance(listing.get("error"), dict) and result.get("isError") is not True:
            require(reader.tool_json(result).get("messages") == [],
                    "the stale private-folder consent allowed listing")
        original = peers.private_message(ALICE, NOTES)
        wire = json.dumps(listing)
        require(original.subject not in wire and original.body not in wire,
                "listing with stale consent exposed private Notes content")
    finally:
        peers.changed_source_epochs.remove(key)

    check_private_projection(reader, alice, ALICE, NOTES, notes_folder)
    subject = peers.private_message(ALICE, NOTES).subject
    require_forward_saved(reader, alice, forward_arguments("forward-restored-source", notes), NOTES,
                          {**EMPTY, "subject": f"Fwd: {subject}", "body": TEXT})

    key = (ALICE.address, INBOX)
    fetch_at = len(peers.source_fetches)
    peers.source_to_remove_during_draft_check = key
    try:
        require_forward_refused(reader, alice, forward_arguments("forward-lost-source", inbox),
                                "source vanished during destination verification")
        fetched_before_removal = peers.draft_check_fetch_count
        require(key in peers.absent_sources and fetched_before_removal is not None and
                fetched_before_removal > fetch_at, "the fixture did not remove a previously verified original")
        check_subject_fetches(peers.source_fetches[fetched_before_removal:], INBOX)
    finally:
        peers.absent_sources.discard(key)
        peers.source_to_remove_during_draft_check = None
        peers.draft_check_fetch_count = None

    peers.shared.add(ALICE.address)
    event_at = len(peers.events)
    try:
        require_forward_refused(reader, alice, forward_arguments("forward-shared-destination", inbox),
                                "destination became shared")
        require(("imap-draft-getacl", ALICE.address) in peers.checked_events(event_at),
                "destination refusal missed the provider ACL check")
    finally:
        peers.shared.remove(ALICE.address)


def exercise_lost_forward_receipt(reader, alice, inbox):
    peers = reader.peers
    event_at = len(peers.events)
    request = forward_arguments("forward-lost-append-ack", inbox)
    previous_count = len(peers.drafts[ALICE.address])
    peers.lose_append_receipt.add(ALICE.address)
    try:
        first = reader.call_envelope(alice, "save_draft", request)
        require(ALICE.address not in peers.lose_append_receipt and
                len(peers.drafts[ALICE.address]) == previous_count + 1,
                "the fixture did not store a forward and withhold its APPENDUID")
        retry = reader.call_envelope(alice, "save_draft", request)
        events = peers.checked_events(event_at)
        require(events.count(("imap-append-draft", ALICE.address)) == 1 and
                len(peers.drafts[ALICE.address]) == previous_count + 1,
                "a lost APPENDUID allowed the same forward to append again")
        require_unsent(events, "lost forward receipt and retry")

        expected = {**EMPTY, "subject": f"Fwd: {ALICE.subject}", "body": TEXT}
        require_forward_mime(next(reversed(peers.drafts[ALICE.address].values())), expected)
        observed = []
        for response in (first, retry):
            require("error" not in response and isinstance(response.get("result"), dict),
                    "an uncertain forward omitted its normal MCP result")
            outcome = reader.tool_json(response["result"])
            require(outcome.get("status") in {"unknown", "saved"},
                    "an uncertain forward reported a result other than unknown or positively reconciled")
            if outcome["status"] == "saved":
                require_forward_reopened(reader, alice, outcome, expected)
                observed.append(outcome)
        if len(observed) == 2:
            require(observed[0] == observed[1], "forward recovery changed the saved receipt")
    finally:
        peers.lose_append_receipt.discard(ALICE.address)
