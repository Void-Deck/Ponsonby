# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise authenticated MCP reply drafts against the installed service."""

from contextlib import contextmanager
from email import policy
from email.parser import BytesParser
import json
import re

from draft_creation import DRAFT_TOOLS, LIST, LISTING
from forward_drafts import (
    exercise_forward_edit, exercise_forward_refusals, exercise_forward_subject_defaults,
    exercise_lost_forward_receipt, forward_arguments, require_forward_discovery, require_forward_refused,
)
from mailbox_owner_peers import ARCHIVE, NOTES
from mailbox_owners import (
    BODY, DRAFT_DESTINATION, DRAFT_SAVE, FIELD_SEARCH_TOOLS, activate, check_inbox_projection,
    check_private_projection, discover_private_folder_ids, draft_grant, draft_radios, owner_folder_review,
    prepare_owner, private_choices, save_draft,
)
from mailbox_peers import ALICE, BOB
from protocol import HOLDER, MESSAGE_UID, TOOLS, require
from reply_draft_peers import (
    ANCESTOR, HIDDEN, INBOX, PARENT, REPLY_TO, SENDER, THREAD_FIELDS, VISIBLE_CC, VISIBLE_TO,
    ReplyDraftPeers, source_id,
)

REPLY_BODY = "I can check the fictional lighthouse timetable tomorrow."
EDIT_BODY = "The fictional timetable has a new meeting point."
EDIT = {
    "to": ["edited-recipient@example.test"],
    "cc": [],
    "bcc": ["fictional-draft-copy@example.test"],
    "subject": "Fictional revised subject",
    "body": EDIT_BODY,
}
THREAD_SECTION = re.compile(r"BODY\.PEEK\[HEADER\.FIELDS \(([^()]+)\)\]<0\.(\d+)>")


def simple_schema(schema):
    unsupported = {"allOf", "anyOf", "oneOf", "not", "if", "then", "else", "dependentRequired", "dependentSchemas"}
    return (
        isinstance(schema, dict)
        and not unsupported.intersection(schema)
        and all(simple_schema(field) for field in schema.get("properties", {}).values())
        and ("items" not in schema or simple_schema(schema["items"]))
    )


def require_reply_discovery(reader, session):
    reader.check_tools(session.access, TOOLS | DRAFT_TOOLS | FIELD_SEARCH_TOOLS)
    tools = reader.rpc(session.access, "tools/list")["tools"]
    save = next(tool for tool in tools if tool["name"] == "save_draft")
    schema = save.get("inputSchema", {})
    properties = schema.get("properties", {})
    require(schema.get("type") == "object" and simple_schema(schema),
            "save_draft discovery used a schema the MCP client cannot describe")
    require({"mode", "originalReference", "draft"} <= properties.keys(),
            "save_draft discovery omitted the reply arguments")
    draft = properties["draft"]
    recipients = draft.get("properties", {})
    require({"to", "cc", "bcc"} <= recipients.keys(), "save_draft discovery omitted recipient inputs")
    described = (save, schema, properties["mode"], properties["originalReference"], draft,
                 recipients["to"], recipients["cc"], recipients["bcc"])
    description = " ".join(field.get("description", "") for field in described).casefold()
    words = set(re.findall(r"[a-z]+", description))
    require({"mode", "originalreference", "reply", "replyall"} <= words and
            words.intersection({"with", "pair", "both", "together", "requires", "require"}),
            "save_draft discovery did not explain the paired reply arguments")
    require({"to", "cc", "bcc"} <= words and words.intersection({"all", "three", "together"}) and
            words.intersection({"default", "defaults", "override", "omit", "inherit", "replace"}),
            "save_draft discovery did not explain how the three recipient overrides replace defaults")


def reply_arguments(request_id, original, *, mode="reply", draft=None):
    return {"requestId": request_id, "mode": mode, "originalReference": original,
            "draft": {"body": REPLY_BODY} if draft is None else draft}


def check_source_fetches(fetches, account, path):
    fields = set()
    for address, folder, verb, selector, items in fetches:
        require(address == account.address and folder == path and verb == "UID" and
                selector in {str(MESSAGE_UID), f"{MESSAGE_UID}:{MESSAGE_UID}"},
                "reply queried outside the referenced account, folder or UID")
        sections = list(THREAD_SECTION.finditer(items))
        remaining = THREAD_SECTION.sub("", items).strip("() ").split()
        require(sections and remaining in ([], ["UID"]),
                "reply fetched original data outside bounded PEEK header fields")
        for section in sections:
            names = set(section[1].split())
            # A single extra byte lets the reader detect a header block over 16 KiB.
            require(names <= THREAD_FIELDS and 0 < int(section[2]) <= 16 * 1024 + 1,
                    "reply fetched an unauthorized or unbounded original header section")
            fields.update(names)
    require("MESSAGE-ID" in fields, "reply did not seek the referenced message's threading evidence")


def require_saved_reply(reader, session, arguments, account, path, expected_draft, expected_references):
    peers = reader.peers
    start = len(peers.events)
    fetch_start = len(peers.source_fetches)
    saved = reader.call_json(session, "save_draft", arguments)
    require(saved.get("status") == "saved" and all(isinstance(saved.get(key), str) and saved[key]
                                                 for key in ("reference", "revision")),
            "reply save omitted its draft reference or revision")
    events = peers.checked_events(start)
    appends = [address for event, address in events if event == "imap-append-draft"]
    require(appends == [account.address] and all(address == account.address for _, address in events),
            "reply save did not append exactly once in the approved mailbox")
    check_source_fetches(peers.source_fetches[fetch_start:], account, path)

    appended = next(reversed(peers.drafts[account.address].values()))
    message = BytesParser(policy=policy.default).parsebytes(appended)
    require(message.get_all("In-Reply-To") == [source_id(account, path)] and
            message.get_all("References") is not None and len(message.get_all("References")) == 1 and
            str(message["References"]).split() == expected_references,
            "stored draft did not contain the original threading headers")
    require(message.get_content_type() == "text/plain" and
            message.get_content().rstrip("\r\n") == expected_draft["body"],
            "stored draft changed the composed body or included original text")

    start = len(peers.events)
    retry = reader.call_json(session, "save_draft", arguments)
    require(retry == saved, "exact reply retry did not return the same receipt")
    require(all(event != "imap-append-draft" for event, _ in peers.checked_events(start)),
            "exact reply retry appended a second copy")

    require_reopened_reply(reader, session, saved, arguments["mode"], source_id(account, path),
                           expected_references, expected_draft)
    return saved


def require_reopened_reply(reader, session, saved, mode, message_id, references, draft):
    start = len(reader.peers.events)
    reopened = reader.call_json(session, "get_draft", {"reference": saved["reference"]})
    require(reopened.get("status") == "found" and reopened.get("revision") == saved["revision"] and
            reopened.get("mode") == mode and reopened.get("inReplyTo") == message_id and
            reopened.get("references") == references and reopened.get("draft") == draft,
            "reopened draft omitted its exact content, matching revision or threading metadata")
    require(all(event != "imap-append-draft" for event, _ in reader.peers.checked_events(start)),
            "reopening a reply appended a draft")


def unavailable_write(reader, response, case):
    result = response.get("result")
    require("error" not in response and isinstance(result, dict) and result.get("isError") is True,
            f"{case} did not return an MCP write error result")
    unavailable = reader.tool_json(result)
    require(unavailable.get("status") == "unavailable", f"{case} did not return unavailable")
    return unavailable


def require_unverified_original(reader, response, case):
    unavailable = unavailable_write(reader, response, case)
    message = unavailable.get("message")
    require(unavailable.keys() == {"status", "message"} and isinstance(message, str),
            f"{case} did not return only an unavailable status and a message")
    detail = message.casefold()
    identifies_source = re.search(r"\b(?:original|reply)\b", detail)
    identifies_verification = re.search(r"\b(?:check\w*|confirm\w*|validat\w*|(?:un)?verif\w*)\b", detail)
    require(identifies_source and identifies_verification,
            f"{case} did not explain that the original message or reply could not be verified")


def require_reply_refused(reader, session, arguments, case, *, malformed=False, missing_path=None):
    peers = reader.peers
    start = len(peers.events)
    fetch_start = len(peers.source_fetches)
    response = reader.call_envelope(session, "save_draft", arguments)
    error = response.get("error", {})
    result = response.get("result", {})
    if malformed:
        require(error.get("code") == -32602 and "result" not in response,
                f"{case} did not return invalid params")
    elif missing_path is not None:
        require_unverified_original(reader, response, case)
    elif "error" not in response and result.get("isError") is not True:
        require(reader.tool_json(result).get("status") in {"conflict", "unavailable"},
                f"{case} did not refuse the reply")
    require(all(event != "imap-append-draft" for event, _ in peers.checked_events(start)),
            f"{case} appended a draft")
    wire = json.dumps(response)
    private_values = [
        ALICE.subject, ALICE.body, BOB.subject, BOB.body, peers.private_message(ALICE, NOTES).subject,
        peers.private_message(ALICE, NOTES).body, HIDDEN, SENDER, REPLY_TO,
        source_id(ALICE, INBOX), source_id(ALICE, NOTES), source_id(BOB, INBOX),
    ]
    require(not any(value in wire for value in private_values),
            f"{case} exposed original private data")
    fetches = peers.source_fetches[fetch_start:]
    if missing_path is not None:
        check_source_fetches(fetches, ALICE, missing_path)
    elif malformed:
        require(not fetches, f"{case} fetched original headers")
    return response


def require_acl_denial(reader, session, arguments, case):
    peers = reader.peers
    start = len(peers.events)
    fetch_start = len(peers.source_fetches)
    connections = peers.imap_connections
    response = require_reply_refused(reader, session, arguments, case)
    unavailable_write(reader, response, case)
    require(peers.checked_events(start) == [] and len(peers.source_fetches) == fetch_start and
            peers.imap_connections == connections, f"{case} reached the provider")


def exercise_reply_access(reader, alice, bob, inbox, private_archive, bob_inbox):
    request = reply_arguments("reply-foreign", bob_inbox)
    require_acl_denial(reader, alice, request, "foreign mailbox reference")
    require_acl_denial(reader, bob, {**request, "requestId": "reply-list-only"}, "list-only INBOX")
    require_acl_denial(reader, alice, reply_arguments("reply-list-only-private", private_archive),
                       "list-only private folder")

    request = reply_arguments("reply-invalid", inbox)
    no_mode = {key: value for key, value in request.items() if key != "mode"}
    no_original = {key: value for key, value in request.items() if key != "originalReference"}
    for malformed, case in (
        (no_mode, "original reference without reply mode"),
        (no_original, "reply mode without original reference"),
        ({**request, "mode": "new"}, "standalone draft with original reference"),
        ({**request, "originalReference": MESSAGE_UID}, "raw UID in place of opaque reference"),
        ({**request, "draft": {"body": REPLY_BODY, "to": []}}, "incomplete recipient override"),
    ):
        require_reply_refused(reader, alice, malformed, case, malformed=True)

    for missing, case in (
        (reader.peers.absent_sources, "missing original UID"),
        (reader.peers.absent_message_ids, "original missing a Message-ID"),
    ):
        key = (ALICE.address, INBOX)
        missing.add(key)
        try:
            require_reply_refused(reader, alice, reply_arguments("reply-" + case.replace(" ", "-"), inbox),
                                  case, missing_path=INBOX)
        finally:
            missing.remove(key)


@contextmanager
def remove_original_during_draft_verification(peers):
    source = (ALICE.address, INBOX)
    require(source not in peers.absent_sources and not peers.seen[ALICE.address],
            "destination-race fixture did not begin with an available unread original")
    peers.source_to_remove_during_draft_check = source
    try:
        yield
    finally:
        peers.absent_sources.discard(source)
        peers.source_to_remove_during_draft_check = None
        peers.draft_check_fetch_count = None


def require_refusal_after_original_disappears(reader, alice, arguments):
    peers = reader.peers
    start = len(peers.events)
    response = require_reply_refused(reader, alice, arguments, "original lost during draft verification",
                                     missing_path=INBOX)
    wire = json.dumps(response)
    require(not any(content in wire for content in (REPLY_BODY, EDIT_BODY, EDIT["subject"])),
            "failed reply exposed draft content")
    fetch_count = peers.draft_check_fetch_count
    require(fetch_count is not None and (ALICE.address, INBOX) in peers.absent_sources,
            "fixture did not remove the original during draft verification")
    check_source_fetches(peers.source_fetches[fetch_count:], ALICE, INBOX)
    require(not peers.seen[ALICE.address]
            and ("imap-mark-read", ALICE.address) not in peers.checked_events(start),
            "failed reply changed the unread original")


def exercise_create_after_disappearing_original(reader, alice, inbox):
    arguments = reply_arguments("reply-original-disappears-during-draft-check", inbox, draft=EDIT)
    with remove_original_during_draft_verification(reader.peers):
        require_refusal_after_original_disappears(reader, alice, arguments)
    require_saved_reply(reader, alice, arguments, ALICE, INBOX, EDIT, [ANCESTOR, PARENT, source_id(ALICE, INBOX)])


def exercise_reply_edits(reader, alice, inbox, notes):
    before = reply_arguments("reply-inbox", inbox)
    inbox_references = [ANCESTOR, PARENT, source_id(ALICE, INBOX)]
    expected_inbox = {
        "to": [REPLY_TO], "cc": [], "bcc": [], "subject": f"Re: {ALICE.subject}", "body": REPLY_BODY,
    }
    saved = require_saved_reply(reader, alice, before, ALICE, INBOX, expected_inbox, inbox_references)

    private_references = [PARENT, source_id(ALICE, NOTES)]
    notes_subject = reader.peers.private_message(ALICE, NOTES).subject
    expected_notes = {
        "to": [SENDER, VISIBLE_TO], "cc": [VISIBLE_CC], "bcc": [],
        "subject": f"Re: {notes_subject}", "body": REPLY_BODY,
    }
    saved_notes = require_saved_reply(reader, alice, reply_arguments("reply-all-notes", notes, mode="replyAll"),
                                      ALICE, NOTES, expected_notes, private_references)

    explicit = {"to": [], "cc": [], "bcc": [], "subject": "Fictional unaddressed reply", "body": REPLY_BODY}
    require_saved_reply(reader, alice, reply_arguments("reply-explicit", inbox, draft=explicit),
                        ALICE, INBOX, explicit, inbox_references)

    refreshed_inbox = check_inbox_projection(reader, alice, ALICE)
    edit = {
        **reply_arguments("reply-inbox-edit", refreshed_inbox, draft=EDIT),
        "reference": saved["reference"], "expectedRevision": saved["revision"],
    }
    with remove_original_during_draft_verification(reader.peers):
        require_refusal_after_original_disappears(reader, alice, edit)
        require_reopened_reply(reader, alice, saved, "reply", source_id(ALICE, INBOX), inbox_references, expected_inbox)
    edited = require_saved_reply(reader, alice, edit, ALICE, INBOX, EDIT, inbox_references)
    require(edited["revision"] != saved["revision"], "a changed reply kept its previous revision")

    current_edit = {**edit, "reference": edited["reference"], "expectedRevision": edited["revision"]}
    stripped = {key: value for key, value in current_edit.items() if key not in {"mode", "originalReference"}}
    for refused, case in (
        ({**current_edit, "expectedRevision": saved["revision"]}, "stale revision"),
        ({**current_edit, "originalReference": notes}, "changed original"),
        ({**current_edit, "mode": "replyAll"}, "changed reply mode"),
        (stripped, "stripped threading association"),
    ):
        require_reply_refused(reader, alice, {**refused, "requestId": "reply-" + case.replace(" ", "-")}, case)

    for missing in ("reference", "expectedRevision"):
        half_edit = {key: value for key, value in current_edit.items() if key != missing}
        case = f"edit without {missing}"
        response = require_reply_refused(reader, alice, {**half_edit, "requestId": f"reply-edit-without-{missing}"},
                                        case)
        unavailable_write(reader, response, case)

    require_reopened_reply(reader, alice, edited, "reply", source_id(ALICE, INBOX), inbox_references, EDIT)
    require_reopened_reply(reader, alice, saved_notes, "replyAll", source_id(ALICE, NOTES),
                           private_references, expected_notes)


def exercise_large_source_overrides(reader):
    review = prepare_owner(reader, HOLDER, password=HOLDER.password)
    session = reader.finish_prepared(HOLDER, review, {**draft_grant("create"), **BODY})
    page = reader.call_json(session, "list_messages", {"limit": 1})
    rows = page.get("messages")
    require(isinstance(rows, list) and len(rows) == 1 and
            rows[0].get("subject", "").startswith(HOLDER.subject),
            "large-source listing did not identify the fixture original")
    original = rows[0].get("reference")
    require(isinstance(original, str) and original, "large-source listing omitted its reference")
    replacement = {"to": [], "cc": [], "bcc": [], "subject": "Fictional short replacement", "body": REPLY_BODY}
    arguments = reply_arguments("reply-all-large-defaults", original, mode="replyAll", draft=replacement)
    require_saved_reply(reader, session, arguments, HOLDER, INBOX, replacement,
                        [ANCESTOR, PARENT, source_id(HOLDER, INBOX)])


def exercise_reply_drafts(stage, work, install_runtime):
    runtime, reader = install_runtime(work, stage, peer_type=ReplyDraftPeers, configure_inbox=False)
    peers = reader.peers
    with peers.serve(runtime.relay):
        activate(runtime, stage, peers)
        with runtime.listening(stage):
            review, folders = owner_folder_review(reader, ALICE, password=ALICE.password)
            alice = reader.finish_prepared(ALICE, review, {**draft_grant("create"), **BODY, **private_choices(folders)})
            require_reply_discovery(reader, alice)
            require_forward_discovery(reader, alice)

            review = prepare_owner(reader, BOB, password=BOB.password)
            bob = reader.finish_prepared(BOB, review, draft_grant("create", DRAFT_SAVE))
            reader.check_tools(bob.access, LIST | {"save_draft"})
            bob_draft = save_draft(reader, bob, BOB)
            reader.unavailable_draft(bob, bob_draft["reference"])

            inbox = check_inbox_projection(reader, alice, ALICE)
            bob_inbox = check_inbox_projection(reader, bob, BOB)
            ids = discover_private_folder_ids(reader, alice, ALICE, (ARCHIVE, NOTES))
            archive = check_private_projection(reader, alice, ALICE, ARCHIVE, ids[ARCHIVE])
            notes = check_private_projection(reader, alice, ALICE, NOTES, ids[NOTES], search_field="subject")

            exercise_reply_edits(reader, alice, inbox, notes)
            exercise_create_after_disappearing_original(reader, alice, inbox)
            exercise_reply_access(reader, alice, bob, inbox, archive, bob_inbox)
            exercise_large_source_overrides(reader)

            forwarded = exercise_forward_edit(reader, alice, inbox, notes)
            exercise_forward_subject_defaults(reader, alice, ids[NOTES], notes)
            exercise_forward_refusals(reader, alice, bob, inbox, archive, notes, ids[NOTES], bob_inbox, forwarded)
            exercise_lost_forward_receipt(reader, alice, inbox)

            review = prepare_owner(reader, BOB)
            selected = [field["value"] for field in draft_radios(review) if "checked" in field]
            require(len(selected) == 1 and selected[0] != "create",
                    "reconnect omitted Bob's already approved draft destination")
            body_only = reader.finish_prepared(BOB, review, {**BODY, **DRAFT_SAVE, DRAFT_DESTINATION: selected[0]})
            reader.check_tools(body_only.access, {"get_message", "save_draft"})
            reader.message_body(body_only.access, bob_inbox, BOB)
            arguments = reply_arguments("reply-no-list-fields", bob_inbox)
            require_acl_denial(reader, body_only, arguments, "body access without listed From and Subject")
            require_forward_refused(reader, body_only, forward_arguments("forward-no-list-fields", bob_inbox),
                                    "body access without listed Subject", no_provider=True)

            review = prepare_owner(reader, BOB)
            no_save = reader.finish_prepared(BOB, review, {**LISTING, **BODY})
            reader.check_tools(no_save.access, TOOLS)
            no_save_inbox = check_inbox_projection(reader, no_save, BOB)
            arguments = reply_arguments("reply-no-save", no_save_inbox)
            require_acl_denial(reader, no_save, arguments, "missing draft-save permission")
            require_forward_refused(reader, no_save, forward_arguments("forward-no-save", no_save_inbox),
                                    "missing forward draft-save permission", no_provider=True)

            reader.revoke(alice)
            start = len(peers.events)
            reader.rpc(alice.access, "tools/call", {"name": "save_draft",
                       "arguments": reply_arguments("reply-revoked", inbox)}, status=401)
            require(peers.checked_events(start) == [], "revoked reply reached a provider")
            require(not any(peers.seen.values()) and
                    all(event != "imap-mark-read" for event, _ in peers.checked_events(0)),
                    "reply exercise changed the original message's read state")
    print("PASS installed threaded reply drafts, recipient defaults, editing, retry and source access", flush=True)
    print("PASS installed unsent forward drafts, explicit recipients, source lineage and access", flush=True)
