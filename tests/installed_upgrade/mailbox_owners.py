# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise offline mailbox owner activation through installed OAuth and MCP."""

import json
import os
import re
import stat
from dataclasses import replace
from hashlib import sha256
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlsplit

from client_capabilities import require_hidden_send_tools
from draft_creation import (
    CREATE_PATH, DRAFT_CHOICE, DRAFT_TOOLS, LIST, LISTING, SAVE, picked, require_create_attempts,
)
from mailbox_folders import DRAFT, DRAFT_PATH
from mailbox_owner_peers import (
    ARCHIVE, NOTES, PRIVATE_FOLDERS, SHARED_DRAFTS, ExistingOwnerDraftPeers, MailboxOwnerPeers,
    ManyPrivateOwnerFolderPeers, PrivateOwnerFolderPeers,
)
from mailbox_peers import ALICE, BOB
from protocol import (
    ConsentFlow, HOLDER, ISSUER, REDIRECT, RESOURCE, TOOLS, basic, cookie, form_query, redirect, request, require,
)
from rehearsal_diagnostics import Operation, rehearsal_operation

BODY = {"body": "on"}
PREVIEW = {"inboxPreview": "on"}
FIELD_SEARCH = {"mail-INBOX": "search"}
FIELD_SEARCH_TOOLS = {"search_messages", "search"}
LEGACY_DRAFT_BOTH = "0-both"
DRAFT_DESTINATION = "draft-destination"
DRAFT_SAVE = {"draft-save": "on"}
DRAFT_OPEN = {"draft-open": "on"}
DRAFT_REQUEST_SEND = "draft-request-send"
DRAFT_BOTH = {**DRAFT_SAVE, **DRAFT_OPEN}
CREATE_DRAFTS = {**DRAFT_BOTH, DRAFT_DESTINATION: "create"}
ACTIVATED = {"status": "mailbox-owners-active"}
CONNECTIONS = "/authorize?view=connections"
CONTROLS_COOKIE = "__Host-ponsonby-controls="
CHAT_PASSKEY_ORIGIN_ENV = "PONSONBY_CHAT_PASSKEY_ORIGIN"
WEBAUTHN = "/.well-known/webauthn"


def activate(runtime, stage, peers):
    start = len(peers.events)
    connections = peers.imap_connections
    require(runtime.installed(stage, "activate-mailbox-owners") == ACTIVATED,
            "mailbox-owner activation receipt differs")
    require(peers.checked_events(start) == [] and peers.imap_connections == connections,
            "offline activation contacted a mailbox provider")


def chat_passkey_origin(resource):
    resource_hash = sha256(resource.encode("utf-8")).hexdigest()[:32]
    return f"https://mcp-endpoint-{resource_hash}.web-sandbox.oaiusercontent.com"


def exercise_chat_passkey_origins(runtime, stage):
    from check_migration import snapshot

    installation = runtime.install

    def installed_state():
        entries = snapshot(installation.data)
        identities = {}
        for relative in (".", *entries):
            path = installation.data / relative
            metadata = path.lstat()
            identities[path] = (metadata.st_dev, metadata.st_ino)
        return entries, identities

    def preview(*arguments):
        with rehearsal_operation(Operation.OWNER_COMMAND):
            before = installed_state()
            result = runtime.command(stage, "owner-installed", installation.stage_root,
                                     "chat-passkey-origins", *arguments)
            require(installed_state() == before, "ChatGPT passkey origins preview changed installed state")
            return result

    def require_refusal(result, case):
        require(result.returncode > 0 and result.stdout == b""
                and result.stderr == b"Installed owner command refused.\n",
                f"ChatGPT passkey origins preview did not safely refuse {case}")

    result = preview()
    require(result.returncode == 0 and result.stderr == b"",
            "ChatGPT passkey origins preview failed on a valid installation")
    require(result.stdout == result.stdout.rstrip() + b"\n",
            "ChatGPT passkey origins preview did not use installed-owner JSON framing")
    expected_origin = chat_passkey_origin(RESOURCE)
    require(json.loads(result.stdout, object_pairs_hook=list) == [("origins", [expected_origin])],
            "ChatGPT passkey origins preview did not return only the origin for the full MCP resource URL")

    unexpected_origin = "https://override.example.test"
    require_refusal(preview(unexpected_origin), "an extra origin argument")
    require_refusal(preview("--origin", unexpected_origin), "an origin override flag")

    config = installation.config_file
    config_mode = stat.S_IMODE(config.stat().st_mode)
    backup = installation.work / "valid-passkey-preview-config"
    config.rename(backup)
    try:
        config.write_text('{"clientSecret":"fictional-unreadable-configuration",\n', encoding="ascii")
        config.chmod(config_mode)
        require_refusal(preview(), "malformed installation configuration")
    finally:
        backup.replace(config)
    print("PASS installed ChatGPT passkey origins preview is read-only and rejects invalid input", flush=True)


def exercise_installed_webauthn(runtime, stage, reader):
    expected_origin = chat_passkey_origin(RESOURCE)
    wrong_origin = chat_passkey_origin("https://other-mcp.example.test/mcp")
    headers = {"Host": urlsplit(ISSUER).netloc}
    start = len(reader.peers.events)
    connections = reader.peers.imap_connections
    for case, configured_origin, should_serve in (
        ("a different resource origin", wrong_origin, False),
        ("the exact installation origin", expected_origin, True),
        ("the origin unset after restart", None, False),
    ):
        environment = dict(os.environ)
        environment.pop(CHAT_PASSKEY_ORIGIN_ENV, None)
        if configured_origin is not None:
            environment[CHAT_PASSKEY_ORIGIN_ENV] = configured_origin
        with runtime.listening(stage, environment=environment):
            status, response_headers, body = request(reader.issuer, "GET", WEBAUTHN, headers=headers)
            if should_serve:
                require(status == 200 and response_headers.get_content_type() == "application/json",
                        "the installed issuer did not serve the enabled WebAuthn JSON file")
                cache_controls = response_headers.get("Cache-Control", "").split(",")
                require("no-store" in {value.strip().lower() for value in cache_controls},
                        "the installed issuer omitted WebAuthn no-store caching")
                require(json.loads(body, object_pairs_hook=list) == [("origins", [expected_origin])],
                        "the installed WebAuthn file did not contain only the exact origin")
            else:
                require(status != 200 and expected_origin.encode("ascii") not in body
                        and wrong_origin.encode("ascii") not in body,
                        f"the installed issuer exposed the WebAuthn file with {case}")
        require(reader.peers.checked_events(start) == [] and reader.peers.imap_connections == connections,
                "the installed WebAuthn route contacted a mailbox provider")
    print("PASS the installed issuer serves WebAuthn only with the exact startup opt-in", flush=True)


def prepare_owner(reader, account, *, password=None):
    start = len(reader.peers.events)
    _, review = reader.prepare(account, password=password, metadata="imap-personal-list")
    events = reader.peers.checked_events(start)
    namespace = ("imap-namespace", account.address)
    inventory = ("imap-personal-list", account.address)
    require(namespace in events and events.index(namespace) < events.index(inventory),
            "owner review did not obtain the personal namespace before listing folders")
    for name in ("listing", "body", "inboxPreview", "inboxReadState"):
        checkbox_selected(review, name)
    search_mode(review, "mail-INBOX")
    legacy = [field for field in review.controls.fields + review.controls.options
              if field.get("name") == DRAFT_CHOICE or (field.get("name") or "").startswith("account-folder-")]
    require(not legacy, "activated owner consent still used a combined private-folder or draft field")
    return review


def checkbox_selected(review, name):
    boxes = [field for field in review.controls.fields if field.get("name") == name
             and field.get("type") == "checkbox"]
    require(len(boxes) == 1 and boxes[0].get("value") == "on" and "disabled" not in boxes[0],
            f"owner review did not offer one independent {name} checkbox")
    return "checked" in boxes[0]


def search_mode(review, name):
    options = [option for option in review.controls.options if option.get("name") == name
               and "disabled" not in option]
    require(len(options) == 3 and {option.get("value") for option in options} == {"off", "search", "full"},
            f"{name} did not offer off, field search and full-text search")
    selected = [option for option in options if "selected" in option]
    require(len(selected) <= 1, f"{name} selected more than one search mode")
    return (selected or options)[0]["value"]


def draft_radios(review):
    fields = [field for field in review.controls.fields if field.get("name") == DRAFT_DESTINATION
              and field.get("type") != "hidden" and "disabled" not in field]
    require(all(field.get("type") == "radio" for field in fields), "draft destinations did not use one radio group")
    values = [field.get("value", "") for field in fields]
    require(len(values) == len(set(values)), "a draft destination appeared more than once")
    require(all(value == "create" or re.fullmatch(r"0|[1-9][0-9]*", value) for value in values),
            "a draft destination combined its identity with a permission")
    require(sum("checked" in field for field in fields) <= 1, "more than one draft destination was selected")
    return fields


def draft_choices(review):
    return {field["value"] for field in draft_radios(review)}


def draft_grant(destination, permissions=DRAFT_BOTH):
    return {**LISTING, DRAFT_DESTINATION: destination, **permissions}


def draft_checks_off(review):
    require(not checkbox_selected(review, "draft-save") and not checkbox_selected(review, "draft-open"),
            "an unapproved draft permission was selected")


def creation_choice(review):
    require(draft_choices(review) == {"create"}, "the first review did not offer only dedicated folder creation")
    require(CREATE_PATH in " ".join(review.controls.text), "consent omitted the dedicated folder's exact path")
    draft_checks_off(review)


def existing_draft_choice(review, path, *, offers_creation=False):
    values = draft_choices(review)
    existing = values - {"create"}
    require(len(existing) == 1, "the verified existing draft destination did not appear exactly once")
    require(("create" in values) == offers_creation,
            "dedicated creation availability differed from the fixture's mailbox inventory")
    require(path in " ".join(review.controls.text), "consent omitted the exact discovered draft destination")
    return next(iter(existing))


def require_no_code(response, case, *, interrupted=False):
    status, headers, _ = response
    location = headers.get("Location", "")
    accepted_refusal = status in {200, 302} or 400 <= status < (600 if interrupted else 500)
    require(accepted_refusal and "code" not in parse_qs(urlsplit(location).query, keep_blank_values=True),
            f"{case} issued an authorization code or returned an unexpected response")


def refuse_owner(reader, review, choices, case):
    start = len(reader.peers.events)
    require_no_code(reader.submit(review, choices), case)
    require(all(verb != "imap-create" for verb, _ in reader.peers.checked_events(start)),
            f"{case} attempted to create a folder")


def refuse_duplicate_destination(reader, review):
    pairs = list(review.form(CREATE_DRAFTS, "allow").items())
    pairs.append((DRAFT_DESTINATION, "create"))
    start = len(reader.peers.events)
    response = request(reader.issuer, "POST", "/authorize",
                       headers={"Origin": ISSUER, "Cookie": review.cookie,
                                "Content-Type": "application/x-www-form-urlencoded"},
                       body=urlencode(pairs).encode("ascii"))
    require_no_code(response, "duplicate draft destination")
    require(all(verb != "imap-create" for verb, _ in reader.peers.checked_events(start)),
            "duplicate draft destination attempted to create a folder")


def deny_creation(reader, review):
    start = len(reader.peers.events)
    connections = reader.peers.imap_connections
    status, headers, _ = reader.submit(review, CREATE_DRAFTS, decision="deny")
    query = redirect(status, headers, REDIRECT)
    require(form_query(query, "state") == review.client_state and
            form_query(query, "error") == "access_denied" and "code" not in parse_qs(query),
            "Deny issued a code or did not return the client's OAuth denial")
    require(reader.peers.checked_events(start) == [] and reader.peers.imap_connections == connections,
            "Deny contacted the provider with a creation choice")


def draft_for(account):
    return {**DRAFT, "subject": f"Fictional unsent draft for {account.subject}"}


def save_draft(reader, session, account):
    start = len(reader.peers.events)
    saved = reader.call_json(session, "save_draft", {
        "requestId": "owner-rehearsal-" + account.address.split("@")[0],
        "draft": draft_for(account),
    })
    reference, revision = saved.get("reference"), saved.get("revision")
    require(saved.get("status") == "saved" and isinstance(reference, str) and reference and
            isinstance(revision, str) and revision, "owner draft save omitted its reference or revision")
    events = reader.peers.checked_events(start)
    require(events.count(("imap-append-draft", account.address)) == 1 and
            all(address == account.address for _, address in events),
            "draft save did not make exactly one unsent append to the approved mailbox")
    return saved


def reopen_draft(reader, session, account, saved):
    start = len(reader.peers.events)
    reopened = reader.call_json(session, "get_draft", {"reference": saved["reference"]})
    require(reopened.get("status") == "found" and reopened.get("revision") == saved["revision"] and
            reopened.get("draft") == draft_for(account), "owner could not reopen the saved draft and revision")
    events = reader.peers.checked_events(start)
    require(("imap-draft-text", account.address) in events and
            all(address == account.address and verb != "imap-append-draft" for verb, address in events),
            "draft reopen did not stay within the approved mailbox's reads")


def check_inbox_projection(reader, session, account, *, include_preview=False, search=False):
    start = len(reader.peers.events)
    if search:
        page = reader.call_json(session, "search_messages", {
            "field": "subject", "query": account.subject, "limit": 1,
        })
    else:
        page = reader.call_json(session, "list_messages", {"limit": 1})
    rows = page.get("messages")
    require(isinstance(rows, list) and len(rows) == 1 and rows[0].get("subject") == account.subject,
            "the INBOX projection did not return the selected owner's subject")
    row = rows[0]
    reference = row.get("reference")
    require(isinstance(reference, str) and reference, "the INBOX projection omitted a message reference")
    events = reader.peers.checked_events(start)
    require(("imap-examine", account.address) in events and
            all(address == account.address and verb not in {"imap-select", "imap-mark-read"}
                for verb, address in events),
            "the INBOX projection crossed the verified mailbox or the read-only policy")
    if include_preview:
        preview = row.get("preview")
        require(isinstance(preview, str) and "sapphire beacon" in preview,
                "preview consent did not return the fictional INBOX snippet")
        require(("imap-body", account.address) in events, "the preview did not read the selected message")
    else:
        require("preview" not in row and account.body not in json.dumps(page),
                "the INBOX projection exposed a snippet without approval")
        require(all(verb != "imap-body" for verb, _ in events),
                "the INBOX projection fetched message text without preview consent")
    return reference


def exercise_preview(reader, listing):
    review = prepare_owner(reader, ALICE)
    checkboxes = [field for field in review.controls.fields
                  if field.get("name") == "inboxPreview" and field.get("type") == "checkbox"]
    require(len(checkboxes) == 1 and checkboxes[0].get("value") == "on",
            "owner review did not offer a separate INBOX preview checkbox")
    require("checked" not in checkboxes[0] and review.controls.defaults_off("inboxPreview"),
            "INBOX preview was selected without approval")
    reader.refuse(review, PREVIEW, "INBOX preview without listing")

    review = prepare_owner(reader, ALICE)
    preview = reader.finish_prepared(ALICE, review, {**LISTING, **PREVIEW})
    reader.check_tools(preview.access, LIST)
    reference = check_inbox_projection(reader, preview, ALICE, include_preview=True)
    reader.denied_body(preview.access, reference)
    check_inbox_projection(reader, listing, ALICE)


def exercise_existing_draft(reader):
    peers = reader.peers
    start = len(peers.events)
    review = prepare_owner(reader, BOB, password=BOB.password)
    existing_draft_choice(review, CREATE_PATH)
    draft_checks_off(review)
    verified = {verb for verb, address in peers.checked_events(start) if address == BOB.address}
    require({"imap-draft-getacl", "imap-draft-myrights"} <= verified and
            {"imap-draft-identity", "imap-draft-status"} & verified,
            "first consent offered the existing destination before checking privacy and identity")

    inbox = reader.finish_prepared(BOB, review, {**LISTING, **FIELD_SEARCH})
    reader.check_tools(inbox.access, LIST | FIELD_SEARCH_TOOLS)
    check_inbox_projection(reader, inbox, BOB, search=True)
    reader.denied_call(inbox, "save_draft", SAVE, unavailable_status=True)

    review = prepare_owner(reader, BOB)
    destination = existing_draft_choice(review, CREATE_PATH)
    save_only = reader.finish_prepared(BOB, review, draft_grant(destination, DRAFT_SAVE))
    reader.check_tools(save_only.access, LIST | {"save_draft"})
    saved = save_draft(reader, save_only, BOB)
    start = len(peers.events)
    opened = reader.call_envelope(save_only, "get_draft", {"reference": saved["reference"]})
    result = opened.get("result", {})
    denied = "error" in opened or result.get("isError") is True
    if not denied:
        projection = reader.tool_json(result)
        denied = projection.get("status") == "unavailable" and "draft" not in projection
    require(denied and peers.checked_events(start) == [], "save-only consent reopened a draft")

    review = prepare_owner(reader, BOB)
    destination = existing_draft_choice(review, CREATE_PATH)
    require(checkbox_selected(review, "draft-save") and not checkbox_selected(review, "draft-open"),
            "reconnect did not restore saving independently of reopening")
    open_only = reader.finish_prepared(BOB, review, draft_grant(destination, DRAFT_OPEN))
    reader.check_tools(open_only.access, LIST | {"get_draft"})
    reopen_draft(reader, open_only, BOB, saved)
    reader.denied_call(open_only, "save_draft", SAVE, unavailable_status=True)
    reader.denied_call(inbox, "save_draft", SAVE, unavailable_status=True)
    require_create_attempts(peers, ALICE)


def exercise_uncertain_draft_creation(reader):
    peers = reader.peers
    review = prepare_owner(reader, HOLDER, password=HOLDER.password)
    reader.finish_prepared(HOLDER, review, LISTING)
    review = prepare_owner(reader, HOLDER)
    creation_choice(review)
    peers.lose_create_receipt.add(HOLDER.address)
    require_no_code(reader.submit(review, {**LISTING, **CREATE_DRAFTS}), "owner CREATE with a lost receipt",
                    interrupted=True)
    require(HOLDER.address in peers.created, "the fixture did not create the folder before dropping the receipt")
    require_create_attempts(peers, ALICE, HOLDER)

    refuse_owner(reader, review, {**LISTING, **CREATE_DRAFTS}, "replayed CREATE with a lost receipt")
    review = prepare_owner(reader, HOLDER)
    require(not draft_choices(review), "an uncertain CREATE exposed an unverified draft destination")
    reader.decline(review)
    require_create_attempts(peers, ALICE, HOLDER)


def exercise_invalid_drafts(reader):
    for case, choices in (
        ("saving without a destination", DRAFT_SAVE),
        ("opening alone with a creation destination", {**DRAFT_OPEN, DRAFT_DESTINATION: "create"}),
        ("saving to an unavailable destination", {**DRAFT_SAVE, DRAFT_DESTINATION: "99"}),
        ("invalid save selection", {"draft-save": "sometimes", DRAFT_DESTINATION: "create"}),
    ):
        review = prepare_owner(reader, ALICE)
        refuse_owner(reader, review, {**LISTING, **choices}, case)
    refuse_duplicate_destination(reader, prepare_owner(reader, ALICE))
    require_create_attempts(reader.peers)


def exercise_fresh(stage, work, install_runtime):
    runtime, reader = install_runtime(work, stage, peer_type=MailboxOwnerPeers, configure_inbox=False)
    exercise_chat_passkey_origins(runtime, stage)
    peers = reader.peers
    # The provider already contains this folder before installation activation.
    peers.created.add(BOB.address)
    with peers.serve(runtime.relay):
        exercise_installed_webauthn(runtime, stage, reader)
        activate(runtime, stage, peers)
        with runtime.listening(stage):
            declined = prepare_owner(reader, ALICE, password=ALICE.password)
            creation_choice(declined)
            require_create_attempts(peers)
            deny_creation(reader, declined)
            reader.refuse(declined, CREATE_DRAFTS, "reused denied owner review", stale=True)
            require_create_attempts(peers)

            review = prepare_owner(reader, ALICE, password=ALICE.password)
            listing = reader.finish_prepared(ALICE, review, {**LISTING, DRAFT_DESTINATION: "create"})
            reader.check_tools(listing.access, LIST)
            reference = reader.list_message(listing.access, ALICE)
            reader.denied_body(listing.access, reference)
            reader.denied_call(listing, "save_draft", SAVE, unavailable_status=True)
            require_create_attempts(peers)
            exercise_invalid_drafts(reader)
            exercise_preview(reader, listing)

            review = prepare_owner(reader, ALICE)
            creation_choice(review)
            require(not checkbox_selected(review, DRAFT_REQUEST_SEND),
                    "creating a draft destination selected send requests by default")
            start = len(peers.events)
            alice = reader.finish_prepared(ALICE, review, {**draft_grant("create"), DRAFT_REQUEST_SEND: "on"})
            require_create_attempts(peers, ALICE)
            events = peers.checked_events(start)
            created_at = events.index(("imap-create", ALICE.address))
            reverified = {verb for verb, _ in events[created_at + 1:]}
            require({"imap-draft-getacl", "imap-draft-myrights"} <= reverified and
                    {"imap-draft-identity", "imap-draft-status"} & reverified,
                    "owner received draft tools before verifying the created folder's privacy and identity")
            reader.check_tools(alice.access, LIST | DRAFT_TOOLS)
            require_hidden_send_tools(reader, alice)
            reader.check_tools(listing.access, LIST)
            saved = save_draft(reader, alice, ALICE)

        with runtime.listening(stage):
            review = prepare_owner(reader, ALICE)
            destination = existing_draft_choice(review, CREATE_PATH)
            require(checkbox_selected(review, "draft-save") and checkbox_selected(review, "draft-open") and
                    [field["value"] for field in draft_radios(review) if "checked" in field] == [destination],
                    "reconnect did not restore the approved draft permissions and verified destination")
            require(not checkbox_selected(review, DRAFT_REQUEST_SEND),
                    "a new approval inherited the original send-request consent")
            reconnected = reader.finish_prepared(ALICE, review, draft_grant(destination))
            reopen_draft(reader, reconnected, ALICE, saved)
            require_create_attempts(peers, ALICE)
            exercise_existing_draft(reader)
            exercise_uncertain_draft_creation(reader)
    print("PASS owner preview, separate draft permissions, explicit creation and interrupted CREATE", flush=True)


def owner_consent_html(reader, account, *, password=None):
    submit = reader.submit
    page = b""

    def capture(review, choices, *, decision="allow"):
        nonlocal page
        response = submit(review, choices, decision=decision)
        if decision == "checkAccess":
            page = response[2]
        return response

    with patch.object(reader, "submit", capture):
        review = prepare_owner(reader, account, password=password)
    require(bool(page), "checking folders did not return a rendered page")
    return review, page


def owner_folder_review(reader, account, *, password=None):
    review, raw_page = owner_consent_html(reader, account, password=password)
    return review, rendered_folder_slots(raw_page)


def rendered_folder_slots(raw_page):
    from unified_consent import ConsentPage, normalized

    page = ConsentPage(raw_page)
    page.assert_allow_screen()
    names = {normalized(element.text()) for element in page.elements
             if element.tag in {"h2", "h3", "legend", "summary"}}
    require({"Mail access", "Drafts", "Learn more"} <= names,
            "the prepared screen did not group mail and drafts or offer Learn more")
    require(any(element.tag == "summary" and normalized(element.text()) == "Learn more"
                and any(parent.tag == "details" for parent in element.ancestors()) for element in page.elements),
            "Learn more was not a native disclosure")
    require(not any(element.tag == "script" or any(name.startswith("on") for name in element.attrs)
                    for element in page.elements), "owner consent required a script")
    require(re.search(r"\b(never sends?|does not send)\b", page.text().casefold()) is not None,
            "the prepared screen did not explain that saving drafts never sends mail")
    require(any(element.tag == "a" and element.attrs.get("href", "").endswith("/authorize?view=connections")
                for element in page.elements), "owner consent dropped its connections link")
    require(SHARED_DRAFTS not in page.text(), "the shared folder was presented as an eligible resource")

    radios = [i for i, element in enumerate(page.elements)
              if element.tag == "input" and element.attrs.get("name") == DRAFT_DESTINATION]
    draft_permissions = [i for i, element in enumerate(page.elements)
                         if element.tag == "input" and element.attrs.get("name") in DRAFT_BOTH]
    require(radios and draft_permissions and max(radios) < min(draft_permissions),
            "draft permissions preceded their destination choices")

    folders = {}
    for position, box in enumerate(page.elements):
        named = re.fullmatch(r"folder-([0-9]+)-list", box.attrs.get("name", ""))
        if box.tag != "input" or not named:
            continue
        for group in box.ancestors():
            labels = [path for path in PRIVATE_FOLDERS if path in normalized(group.text())]
            if not labels:
                continue
            require(len(labels) == 1 and labels[0] not in folders,
                    "a private folder's permissions were not tied to one displayed folder")
            folder = f"folder-{named[1]}"
            permissions = [i for i, element in enumerate(page.elements)
                           if element.attrs.get("name") in {f"{folder}-read", f"{folder}-search"}]
            require(len(permissions) == 2 and position < min(permissions),
                    "private permissions preceded the control that chooses their folder")
            folders[labels[0]] = folder
            break
    require(set(folders) == set(PRIVATE_FOLDERS), "the rendered permissions did not identify both private folders")
    return folders


def private_modes(review, folders):
    return {path: (checkbox_selected(review, f"{name}-list"), checkbox_selected(review, f"{name}-read"),
                   search_mode(review, f"{name}-search")) for path, name in folders.items()}


def private_choices(folders):
    archive = folders[ARCHIVE]
    notes = folders[NOTES]
    return {f"{archive}-list": "on", f"{archive}-search": "search",
            f"{notes}-list": "on", f"{notes}-read": "on", f"{notes}-search": "full"}


def discover_private_folder_ids(reader, session, account, paths):
    subjects = {reader.peers.private_message(account, path).subject: path for path in paths}
    request = {"folder": "all", "field": "subject", "query": "Fictional", "limit": 1}
    ids = {}
    seen_cursors = set()
    cursor = None
    for _ in subjects:
        response = reader.call_json(session, "search_messages", request)
        rows = response.get("messages")
        folder_id = response.get("folder")
        require(isinstance(rows, list) and len(rows) == 1 and isinstance(folder_id, str) and folder_id,
                "all-folders search did not return the folder ID for its matched message")
        path = subjects.get(rows[0].get("subject"))
        require(path is not None and path not in ids and folder_id not in ids.values(),
                "all-folders search returned an unexpected subject or reused a folder ID")
        ids[path] = folder_id
        cursor = response.get("nextCursor")
        if cursor is None:
            break
        require(isinstance(cursor, str) and cursor and cursor not in seen_cursors,
                "all-folders search repeated or returned an invalid cursor")
        seen_cursors.add(cursor)
        request = {**request, "cursor": cursor}
    require(cursor is None and set(ids) == set(subjects.values()),
            "all-folders search did not return exactly the approved private folders")
    return ids


def check_private_projection(reader, session, account, path, folder_id, *, search_field=None):
    peer_message = reader.peers.private_message(account, path)
    start = len(reader.peers.events)
    arguments = {"folder": folder_id, "limit": 1}
    if search_field:
        search_value = peer_message.body if search_field == "body" else peer_message.subject
        response = reader.call_json(session, "search_messages",
                                    {**arguments, "field": search_field, "query": search_value})
    else:
        response = reader.call_json(session, "list_messages", arguments)
    rows = response.get("messages")
    require(isinstance(rows, list) and len(rows) == 1 and rows[0].get("subject") == peer_message.subject,
            f"{path} did not return its own fictional message")
    reference = rows[0].get("reference")
    require(isinstance(reference, str) and reference and peer_message.body not in json.dumps(rows),
            f"{path} did not return its reference and approved listing projection")
    events = reader.peers.checked_events(start)
    require((f"imap-examine:{path}", account.address) in events and
            all(address == account.address for _, address in events),
            f"{path} reached the wrong mailbox or private folder")
    require((("imap-body", account.address) in events) == (search_field == "body"),
            f"{path} fetched message text outside the requested search mode")
    return reference


def check_independent_folders(reader, session):
    reader.check_tools(session.access, LIST | FIELD_SEARCH_TOOLS | {"get_message"})
    ids = discover_private_folder_ids(reader, session, ALICE, PRIVATE_FOLDERS)
    archive = check_private_projection(reader, session, ALICE, ARCHIVE, ids[ARCHIVE])
    notes = check_private_projection(reader, session, ALICE, NOTES, ids[NOTES])
    require(archive != notes, "two private folders shared a message reference")
    check_private_projection(reader, session, ALICE, ARCHIVE, ids[ARCHIVE], search_field="subject")
    check_private_projection(reader, session, ALICE, NOTES, ids[NOTES], search_field="body")
    reader.denied_body(session.access, archive)
    reader.denied_call(session, "search_messages",
                       {"folder": ids[ARCHIVE], "field": "body", "query": "violet compass", "limit": 1})
    start = len(reader.peers.events)
    body = reader.rpc(session.access, "tools/call", {"name": "get_message", "arguments": {"reference": notes}})
    expected = reader.peers.private_message(ALICE, NOTES).body
    require(body == {"content": [{"type": "text", "text": expected}]}, "opening Notes returned the wrong body")
    events = reader.peers.checked_events(start)
    require((f"imap-examine:{NOTES}", ALICE.address) in events and ("imap-body", ALICE.address) in events and
            all(address == ALICE.address for _, address in events),
            "opening Notes fetched text outside the approved mailbox and folder")
    return ids


def recheck_owner_folders(reader, review, unsaved):
    start = len(reader.peers.events)
    response = reader.submit(review, unsaved, decision="checkAccess")
    require_no_code(response, "checking resources with unsaved choices")
    status, headers, page = response
    require(status == 200 and ALICE.address.encode("ascii") in page,
            "checking resources did not redisplay the verified owner")
    controls = type(review.controls)(page)
    refreshed = replace(review, cookie=cookie(headers), state=controls.hidden("state"), csrf=controls.hidden("csrf"),
                        controls=controls)
    require(refreshed.state == review.state and refreshed.csrf != review.csrf and refreshed.cookie != review.cookie,
            "recheck did not rotate the browser proofs for the same transaction")
    events = reader.peers.checked_events(start)
    require(("imap-personal-list", ALICE.address) in events and
            all(address == ALICE.address and verb not in {"imap-create", "imap-append-draft", "imap-body",
                                                         "imap-subject", "imap-draft-text", "imap-mark-read"}
                for verb, address in events),
            "recheck did not rediscover the owner's metadata or attempted an approved operation")
    return refreshed, rendered_folder_slots(page)


def exercise_rechecking_unsaved_choices(reader, granted):
    for case in ("read without listing", "reopen without save for dedicated creation"):
        review, folders = owner_folder_review(reader, ALICE)
        notes = folders[NOTES]
        archive = folders[ARCHIVE]
        destination = existing_draft_choice(review, NOTES, offers_creation=True)
        rendered_destination = [field["value"] for field in draft_radios(review) if "checked" in field]
        if case == "read without listing":
            unsaved = {**LISTING, f"{archive}-list": "on", f"{archive}-search": "off",
                       f"{notes}-read": "on", f"{notes}-search": "off", DRAFT_DESTINATION: destination}
        else:
            unsaved = {**LISTING, **private_choices(folders), **DRAFT_OPEN, DRAFT_DESTINATION: "create"}
        refreshed, refreshed_folders = recheck_owner_folders(reader, review, unsaved)
        require(private_modes(refreshed, refreshed_folders) == granted,
                f"recheck did not reload the saved private-folder choices after {case}")
        draft_checks_off(refreshed)
        require([field["value"] for field in draft_radios(refreshed) if "checked" in field] == rendered_destination,
                f"recheck kept an unsaved draft destination for {case}")

        if case == "read without listing":
            destination = existing_draft_choice(refreshed, NOTES, offers_creation=True)
            notes = refreshed_folders[NOTES]
            archive = refreshed_folders[ARCHIVE]
            unsaved = {**LISTING, f"{archive}-list": "on", f"{archive}-search": "off",
                       f"{notes}-read": "on", f"{notes}-search": "off", DRAFT_DESTINATION: destination}
        else:
            unsaved = {**LISTING, **private_choices(refreshed_folders), **DRAFT_OPEN, DRAFT_DESTINATION: "create"}
        refuse_owner(reader, refreshed, unsaved, f"Allow after recheck with {case}")


def exercise_private_folders(stage, work, install_runtime):
    runtime, reader = install_runtime(work, stage, peer_type=PrivateOwnerFolderPeers, configure_inbox=False)
    peers = reader.peers
    off = {ARCHIVE: (False, False, "off"), NOTES: (False, False, "off")}
    granted = {ARCHIVE: (True, False, "search"), NOTES: (True, True, "full")}
    with peers.serve(runtime.relay):
        activate(runtime, stage, peers)
        with runtime.listening(stage):
            review, folders = owner_folder_review(reader, ALICE, password=ALICE.password)
            require(private_modes(review, folders) == off, "a new private-folder permission was selected")
            alice = reader.finish_prepared(ALICE, review, {**LISTING, **private_choices(folders)})
            alice_folders = check_independent_folders(reader, alice)

            review, folders = owner_folder_review(reader, BOB, password=BOB.password)
            require(private_modes(review, folders) == off, "Alice's private-folder choices appeared for Bob")
            draft_checks_off(review)
            bob = reader.finish_prepared(BOB, review, LISTING)
            reader.denied_call(bob, "list_messages", {"folder": alice_folders[NOTES], "limit": 1})

        with runtime.listening(stage):
            review, folders = owner_folder_review(reader, ALICE)
            require(private_modes(review, folders) == granted, "the exact private-folder settings did not survive restart")
            alice_again = reader.finish_prepared(ALICE, review, {**LISTING, **private_choices(folders)})
            check_independent_folders(reader, alice_again)
            exercise_rechecking_unsaved_choices(reader, granted)

            for suffix, value, case in (
                ("read", "on", "private read without listing"),
                ("search", "search", "private field search without listing"),
                ("search", "unsupported", "invalid private search mode"),
            ):
                review, folders = owner_folder_review(reader, ALICE)
                refuse_owner(reader, review, {**LISTING, f"{folders[ARCHIVE]}-list": "on",
                                              f"{folders[NOTES]}-{suffix}": value}, case)
            review, folders = owner_folder_review(reader, ALICE)
            refuse_owner(reader, review, {**LISTING, f"{folders[NOTES]}-list": "on",
                                          f"{folders[NOTES]}-search": "full"}, "private full-text search without read")
            refuse_owner(reader, prepare_owner(reader, ALICE), {**LISTING, "folder-99-list": "on"},
                         "unavailable private folder")

            review, folders = owner_folder_review(reader, ALICE)
            destination = existing_draft_choice(review, NOTES, offers_creation=True)
            refuse_owner(reader, review, draft_grant(destination, DRAFT_SAVE),
                         "saving to a read-only private folder")

            review, folders = owner_folder_review(reader, ALICE)
            destination = existing_draft_choice(review, NOTES, offers_creation=True)
            notes = folders[NOTES]
            refuse_owner(reader, review, {**draft_grant(destination, DRAFT_OPEN),
                                          f"{notes}-list": "on", f"{notes}-read": "on"},
                         "one folder granted for both private reading and drafts")
            require_create_attempts(peers)
    print("PASS independent private-folder permissions, saved choices, rechecking, and mailbox isolation",
          flush=True)


def connection_cookies(headers):
    return [header for header in headers.get_all("Set-Cookie", []) if header.startswith(CONTROLS_COOKIE)]


def cleared_connection_controls(headers):
    cookies = connection_cookies(headers)
    return len(cookies) == 1 and "max-age=0" in {part.strip().lower() for part in cookies[0].split(";")[1:]}


def rendered_connection_action(page, action):
    from reconnect_forms import RenderedForms

    matches = [form for form in RenderedForms(page).forms if any(
        control.name == "action" and control.kind == "submit"
        and control.default() == action and not control.disabled for control in form.controls
    )]
    require(len(matches) == 1, f"expected one rendered {action} form")
    form, = matches
    require(form.attrs.get("action") == CONNECTIONS and form.attrs.get("method", "").lower() == "post",
            "connection action did not target the local issuer")
    names = ("view", "check", "choice") if action == "review" else ("view", "check")
    fields = {name: form.control(name, "hidden").default() for name in names}
    require(all(fields.values()), "connection action omitted a browser proof value")
    return {**fields, "action": action}


def withdraw_owner_connection(reader, account, session, other, other_session):
    from live_events import ConnectionOverviewDetails, request_connection_overview

    private = (account.address, account.subject, account.body, session.access, session.refresh,
               other.address, other.subject, other.body, other_session.access, other_session.refresh)

    def overview(owner, expected_sessions):
        html, headers = request_connection_overview(reader, owner, private=private)
        details = ConnectionOverviewDetails(html)
        require(len(details.articles) == expected_sessions and
                details.counters.get("Unexpired sessions") == str(expected_sessions) and
                details.counters.get("With renewal") == str(expected_sessions),
                "connection overview counted sessions outside the signed-in mailbox")
        controls = [cookie.partition(";")[0] for cookie in connection_cookies(headers)]
        require(len(controls) == expected_sessions and all(cookie != CONTROLS_COOKIE for cookie in controls),
                "connection overview issued controls without an active session or omitted live controls")
        return html.encode("utf-8"), controls

    def post(fields, cookie):
        return request(reader.issuer, "POST", CONNECTIONS, headers={"Origin": ISSUER, "Cookie": cookie}, form=fields)

    def private_page(reply):
        status, headers, page = reply
        require(status == 200 and headers.get("Location") is None and headers.get("Cache-Control") == "no-store",
                "connection action did not return a private local page")
        require(not any(marker.encode("utf-8") in page for marker in private if marker != account.address),
                "connection action exposed credentials or mailbox data")
        return headers, page

    def review(page, cookie):
        headers, confirmation = private_page(post(rendered_connection_action(page, "review"), cookie))
        require(account.address.encode("utf-8") in confirmation and b"Disconnect this connection?" in confirmation,
                "connection review did not identify the signed-in owner's session")
        controls = [cookie.partition(";")[0] for cookie in connection_cookies(headers)]
        require(len(controls) == 1 and controls[0] not in {cookie, CONTROLS_COOKIE},
                "connection review did not rotate the browser controls")
        return confirmation, controls[0]

    page, (cookie,) = overview(account, 1)
    other_page, (other_cookie,) = overview(other, 1)
    foreign_choice = rendered_connection_action(other_page, "review")["choice"]
    foreign_review = {**rendered_connection_action(page, "review"), "choice": foreign_choice}
    require(400 <= post(foreign_review, cookie)[0] < 500, "another owner's connection could be reviewed")
    confirmation, confirmed_cookie = review(page, cookie)
    disconnect = rendered_connection_action(confirmation, "disconnect")
    require(400 <= post(disconnect, other_cookie)[0] < 500, "another owner's browser controls could disconnect")
    reader.check_tools(session.access, LIST)

    headers, _ = private_page(post(rendered_connection_action(confirmation, "close"), confirmed_cookie))
    require(cleared_connection_controls(headers), "cancel did not clear browser controls")
    require(400 <= post(disconnect, confirmed_cookie)[0] < 500, "cancelled confirmation remained usable")
    reader.list_message(session.access, account)
    session = reader.refresh(session)
    private += (session.access, session.refresh)

    page, (cookie,) = overview(account, 1)
    confirmation, confirmed_cookie = review(page, cookie)
    disconnect = rendered_connection_action(confirmation, "disconnect")
    headers, receipt = private_page(post(disconnect, confirmed_cookie))
    require(b"Connection disconnected" in receipt and cleared_connection_controls(headers),
            "disconnect omitted its local receipt or retained browser controls")
    require(400 <= post(disconnect, confirmed_cookie)[0] < 500, "used confirmation remained usable")
    reader.expect_revoked(session)
    overview(account, 0)
    reader.list_message(other_session.access, other)
    renewed = reader.refresh(other_session)
    reader.list_message(renewed.access, other)
    return renewed


def exercise_many_private_folders(stage, work, install_runtime):
    runtime, reader = install_runtime(work, stage, peer_type=ManyPrivateOwnerFolderPeers, configure_inbox=False)
    peers = reader.peers
    with peers.serve(runtime.relay):
        activate(runtime, stage, peers)
        with runtime.listening(stage):
            review = prepare_owner(reader, ALICE, password=ALICE.password)
            names = [field["name"].removesuffix("-list") for field in review.controls.fields
                     if re.fullmatch(r"folder-[0-9]+-list", field.get("name", ""))]
            require(len(names) == len(peers.folder_flags) and len(names) == len(set(names)),
                    "the review omitted a verified private folder from a larger inventory")
            choices = dict(LISTING)
            for name in names:
                require(not checkbox_selected(review, f"{name}-list") and
                        not checkbox_selected(review, f"{name}-read") and
                        search_mode(review, f"{name}-search") == "off",
                        "a larger inventory selected permissions before approval")
                choices.update({f"{name}-list": "on", f"{name}-read": "on", f"{name}-search": "full"})
            require(len(review.form(choices, "allow")) > 32, "the large browser submission was too small")
            session = reader.finish_prepared(ALICE, review, choices)
            ids = discover_private_folder_ids(reader, session, ALICE, peers.folder_flags)
            check_private_projection(reader, session, ALICE, peers.last_folder, ids[peers.last_folder],
                                     search_field="body")
            require_create_attempts(peers)
    print("PASS browser approval with more than 32 consent fields", flush=True)


def exercise_single(stage, work, install_runtime):
    runtime, reader = install_runtime(work, stage, legacy=True, peer_type=ExistingOwnerDraftPeers)
    peers = reader.peers
    with peers.serve(runtime.relay):
        with runtime.listening(stage):
            old_holder = reader.connect(HOLDER)
            reader.check_tools(old_holder.access, TOOLS)
            reader.connect(BOB, flow=ConsentFlow.REFUSED_MAILBOX)

        activate(runtime, stage, peers)
        with runtime.listening(stage):
            reader.expect_revoked(old_holder)
            review = prepare_owner(reader, HOLDER, password=HOLDER.password)
            existing_draft_choice(review, DRAFT_PATH, offers_creation=True)
            draft_checks_off(review)
            holder = reader.finish_prepared(HOLDER, review, LISTING)
            reader.check_tools(holder.access, LIST)
            reader.denied_body(holder.access, reader.list_message(holder.access, HOLDER))
            reader.denied_call(holder, "save_draft", SAVE, unavailable_status=True)

            review = prepare_owner(reader, BOB, password=BOB.password)
            bob = reader.finish_prepared(BOB, review, LISTING)
            reader.list_message(bob.access, BOB)
            require_create_attempts(peers)
            bob = withdraw_owner_connection(reader, HOLDER, holder, BOB, bob)
            # Keep both owners active when testing the reverse direction.
            review = prepare_owner(reader, HOLDER)
            draft_checks_off(review)
            holder = reader.finish_prepared(HOLDER, review, LISTING)
            reader.check_tools(holder.access, LIST)
            withdraw_owner_connection(reader, BOB, bob, HOLDER, holder)
    print("PASS single-mailbox activation revoked holder credentials and enabled equal owner consent", flush=True)
    print("PASS both mailbox owners independently managed and withdrew their own connections", flush=True)


def unexchanged_code(reader, review):
    status, headers, _ = reader.submit(review, LISTING)
    query = redirect(status, headers, REDIRECT)
    require(form_query(query, "state") == review.client_state, "preactivation OAuth state differed")
    return {"grant_type": "authorization_code", "code": form_query(query, "code"),
            "code_verifier": review.verifier, "redirect_uri": REDIRECT}


def require_revoked_code(reader, grant):
    start = len(reader.peers.events)
    connections = reader.peers.imap_connections
    status, _, data = request(reader.issuer, "POST", "/token", form=grant,
                              headers={"Authorization": basic(reader.client_id, reader.client_secret)})
    response = json.loads(data)
    require(status == 400 and response.get("error") == "invalid_grant" and
            "access_token" not in response and "refresh_token" not in response,
            "preactivation code remained exchangeable")
    require(reader.peers.checked_events(start) == [] and reader.peers.imap_connections == connections,
            "preactivation code exchange contacted IMAP")


def exercise_mixed(stage, work, install_runtime):
    runtime, reader = install_runtime(work, stage, legacy=True, private_mail=True, peer_type=ExistingOwnerDraftPeers)
    peers = reader.peers
    policy = runtime.install.data / "config" / "account-mail-policy.json"
    with peers.serve(runtime.relay):
        with runtime.listening(stage):
            old_holder = reader.connect(HOLDER)
            reader.list_message(old_holder.access, HOLDER)

        require(runtime.installed(stage, "enable-multi-mailbox") == {"status": "multi-mailbox-enabled"},
                "fixture could not establish a preactivation mixed profile")
        with runtime.listening(stage):
            reader.list_message(old_holder.access, HOLDER)
            _, review = reader.prepare(BOB, password=BOB.password)
            require(review.controls.offers(DRAFT_CHOICE, LEGACY_DRAFT_BOTH) and not draft_choices(review),
                    "preactivation consent did not retain its original combined draft field")
            old_bob = reader.finish_prepared(BOB, review, picked(LEGACY_DRAFT_BOTH))
            old_draft = save_draft(reader, old_bob, BOB)
            reopen_draft(reader, old_bob, BOB, old_draft)
            pending_code = unexchanged_code(reader, reader.review(BOB, first=False))
            pending_holder = reader.review(HOLDER, first=False)
            pending_bob = reader.review(BOB, first=False)

        activate(runtime, stage, peers)
        policy.unlink(missing_ok=True)
        with runtime.listening(stage):
            reader.expect_revoked(old_holder)
            reader.expect_revoked(old_bob)
            require_revoked_code(reader, pending_code)
            reader.refuse(pending_holder, {}, "preactivation holder review", stale=True)
            reader.refuse(pending_bob, LISTING, "preactivation account review", stale=True)

            review = prepare_owner(reader, BOB)
            destination = existing_draft_choice(review, DRAFT_PATH, offers_creation=True)
            bob = reader.finish_prepared(BOB, review, {**draft_grant(destination), **BODY})
            reopen_draft(reader, bob, BOB, old_draft)

            review = prepare_owner(reader, HOLDER, password=HOLDER.password)
            destination = existing_draft_choice(review, DRAFT_PATH, offers_creation=True)
            holder = reader.finish_prepared(HOLDER, review, {**draft_grant(destination), **BODY})
            new_draft = save_draft(reader, holder, HOLDER)
            require(new_draft["reference"] != old_draft["reference"], "owners shared an opaque draft reference")

        # A leftover legacy policy must not affect startup, consent or existing owner grants.
        policy.write_text("invalid legacy mail policy\n", encoding="ascii")
        policy.chmod(0o400)
        activate(runtime, stage, peers)
        with runtime.listening(stage):
            bob_reference = reader.list_message(bob.access, BOB)
            holder_reference = reader.list_message(holder.access, HOLDER)
            reader.message_body(bob.access, bob_reference, BOB)
            reader.message_body(holder.access, holder_reference, HOLDER)
            reader.denied_body(bob.access, holder_reference)
            reader.denied_body(holder.access, bob_reference)
            for session, account, saved, foreign in ((bob, BOB, old_draft, new_draft),
                                                      (holder, HOLDER, new_draft, old_draft)):
                reader.check_tools(session.access, TOOLS | DRAFT_TOOLS)
                reopen_draft(reader, session, account, saved)
                reader.unavailable_draft(session, foreign["reference"])
            bob_renewed = reader.refresh(bob)
            reopen_draft(reader, bob_renewed, BOB, old_draft)
            review = prepare_owner(reader, HOLDER)
            existing_draft_choice(review, DRAFT_PATH, offers_creation=True)
            reader.decline(review)
            require_create_attempts(peers)
            appends = [address for verb, address in peers.checked_events(0) if verb == "imap-append-draft"]
            require(appends == [BOB.address, HOLDER.address], "activation or reconnect appended an extra message")
    print("PASS mixed activation revoked old OAuth grants, preserved history and left new owner grants usable",
          flush=True)


def exercise_mailbox_owners(stage, work, *, install_runtime):
    from reply_drafts import exercise_reply_drafts

    for name, exercise in (("fresh", exercise_fresh), ("single", exercise_single), ("mixed", exercise_mixed),
                           ("folders", exercise_private_folders), ("many", exercise_many_private_folders),
                           ("replies", exercise_reply_drafts)):
        profile = work / name
        profile.mkdir(mode=0o700)
        exercise(stage, profile, install_runtime)
