# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise offline mailbox owner activation through installed OAuth and MCP."""

import json
import shlex
from urllib.parse import parse_qs

from draft_creation import (
    CREATE_BOTH, CREATE_PATH, DRAFT_CHOICE, DRAFT_TOOLS, LIST, LISTING, SAVE, DraftCreationPeers,
    creation_offered, creation_unavailable, picked, refuse_without_code, require_create_attempts,
)
from mailbox_folders import DRAFT, DRAFT_PATH
from mailbox_peers import ALICE, BOB
from protocol import ConsentFlow, HOLDER, ISSUER, REDIRECT, TOOLS, basic, form_query, redirect, request, require

BODY = {"body": "on"}
PREVIEW = {"inboxPreview": "on"}
FIELD_SEARCH = {"mail-INBOX": "search"}
FIELD_SEARCH_TOOLS = {"search_messages", "search"}
EXISTING_BOTH = "0-both"
SHARED_DRAFTS = "Shared/Team Drafts"
ACTIVATED = {"status": "mailbox-owners-active"}
CONNECTIONS = "/authorize?view=connections"
CONTROLS_COOKIE = "__Host-ponsonby-controls="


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


def activate(runtime, stage, peers):
    start = len(peers.events)
    connections = peers.imap_connections
    require(runtime.installed(stage, "activate-mailbox-owners") == ACTIVATED,
            "mailbox-owner activation receipt differs")
    require(peers.checked_events(start) == [] and peers.imap_connections == connections,
            "offline activation contacted a mailbox provider")


def prepare_owner(reader, account, *, password=None):
    start = len(reader.peers.events)
    _, review = reader.prepare(account, password=password, metadata="imap-personal-list")
    events = reader.peers.checked_events(start)
    namespace = ("imap-namespace", account.address)
    inventory = ("imap-personal-list", account.address)
    require(namespace in events and events.index(namespace) < events.index(inventory),
            "owner review did not obtain the personal namespace before listing folders")
    require(review.controls.offers("listing", "on") and review.controls.offers("body", "on"),
            "verified owner did not receive independent INBOX choices")
    return review


def draft_choices(review):
    fields = review.controls.fields + review.controls.options
    return {field.get("value", "") for field in fields if field.get("name") == DRAFT_CHOICE
            and field.get("type") != "hidden" and "disabled" not in field}


def existing_draft_choice(review, path):
    values = draft_choices(review)
    require({value for value in values if value.endswith("-both") and value != CREATE_BOTH} == {EXISTING_BOTH},
            "draft choices did not distinguish the private destination from the shared folder")
    require(path in " ".join(review.controls.text), "consent omitted the exact discovered draft destination")


def deny_creation(reader, review):
    start = len(reader.peers.events)
    connections = reader.peers.imap_connections
    status, headers, _ = reader.submit(review, picked(CREATE_BOTH), decision="deny")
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
    creation_unavailable(review)
    require(review.controls.defaults_off(DRAFT_CHOICE), "an existing Ponsonby Drafts was selected by name")
    verified = {verb for verb, address in peers.checked_events(start) if address == BOB.address}
    require({"imap-draft-getacl", "imap-draft-myrights"} <= verified and
            {"imap-draft-identity", "imap-draft-status"} & verified,
            "first consent offered the existing destination before checking privacy and identity")

    inbox = reader.finish_prepared(BOB, review, {**LISTING, **FIELD_SEARCH})
    reader.check_tools(inbox.access, LIST | FIELD_SEARCH_TOOLS)
    check_inbox_projection(reader, inbox, BOB, search=True)
    reader.denied_call(inbox, "save_draft", SAVE, unavailable_status=True)

    review = prepare_owner(reader, BOB)
    existing_draft_choice(review, CREATE_PATH)
    creation_unavailable(review)
    drafts = reader.finish_prepared(BOB, review, picked(EXISTING_BOTH))
    reader.check_tools(drafts.access, LIST | DRAFT_TOOLS)
    saved = save_draft(reader, drafts, BOB)
    reopen_draft(reader, drafts, BOB, saved)
    reader.denied_call(inbox, "save_draft", SAVE, unavailable_status=True)
    require_create_attempts(peers, ALICE)


def exercise_uncertain_draft_creation(reader):
    peers = reader.peers
    review = prepare_owner(reader, HOLDER, password=HOLDER.password)
    reader.finish_prepared(HOLDER, review, LISTING)
    review = prepare_owner(reader, HOLDER)
    creation_offered(review, read=True)
    peers.lose_create_receipt.add(HOLDER.address)
    refuse_without_code(reader, review, CREATE_BOTH, "owner CREATE with a lost receipt")
    require(HOLDER.address in peers.created, "the fixture did not create the folder before dropping the receipt")
    require_create_attempts(peers, ALICE, HOLDER)

    review = prepare_owner(reader, HOLDER)
    require(draft_choices(review) <= {"off"},
            "an uncertain CREATE exposed the resulting folder as an eligible destination")
    reader.decline(review)
    require_create_attempts(peers, ALICE, HOLDER)


def exercise_fresh(stage, work, install_runtime):
    runtime, reader = install_runtime(work, stage, peer_type=MailboxOwnerPeers, configure_inbox=False)
    peers = reader.peers
    # The provider already contains this folder before installation activation.
    peers.created.add(BOB.address)
    with peers.serve(runtime.relay):
        activate(runtime, stage, peers)
        with runtime.listening(stage):
            declined = prepare_owner(reader, ALICE, password=ALICE.password)
            creation_offered(declined, read=True)
            require(not declined.controls.offers(DRAFT_CHOICE, EXISTING_BOTH),
                    "a shared draft folder was offered in place of a private destination")
            require_create_attempts(peers)
            deny_creation(reader, declined)
            reader.refuse(declined, picked(CREATE_BOTH), "reused denied owner review", stale=True)
            require_create_attempts(peers)

            review = prepare_owner(reader, ALICE, password=ALICE.password)
            listing = reader.finish_prepared(ALICE, review, picked("off"))
            reader.check_tools(listing.access, LIST)
            reference = reader.list_message(listing.access, ALICE)
            reader.denied_body(listing.access, reference)
            reader.denied_call(listing, "save_draft", SAVE, unavailable_status=True)
            require_create_attempts(peers)
            exercise_preview(reader, listing)

            review = prepare_owner(reader, ALICE)
            creation_offered(review, read=True)
            start = len(peers.events)
            alice = reader.finish_prepared(ALICE, review, picked(CREATE_BOTH))
            require_create_attempts(peers, ALICE)
            events = peers.checked_events(start)
            created_at = events.index(("imap-create", ALICE.address))
            reverified = {verb for verb, _ in events[created_at + 1:]}
            require({"imap-draft-getacl", "imap-draft-myrights"} <= reverified and
                    {"imap-draft-identity", "imap-draft-status"} & reverified,
                    "owner received draft tools before verifying the created folder's privacy and identity")
            reader.check_tools(alice.access, LIST | DRAFT_TOOLS)
            reader.check_tools(listing.access, LIST)
            saved = save_draft(reader, alice, ALICE)

        with runtime.listening(stage):
            review = prepare_owner(reader, ALICE)
            existing_draft_choice(review, CREATE_PATH)
            require(not review.controls.offers(DRAFT_CHOICE, CREATE_BOTH),
                    "reconnect offered to create the existing draft folder again")
            reconnected = reader.finish_prepared(ALICE, review, picked(EXISTING_BOTH))
            reopen_draft(reader, reconnected, ALICE, saved)
            require_create_attempts(peers, ALICE)
            exercise_existing_draft(reader)
            exercise_uncertain_draft_creation(reader)
    print("PASS owner preview consent, explicit private draft creation and reuse, and uncertain CREATE fencing",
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
            existing_draft_choice(review, DRAFT_PATH)
            require(review.controls.defaults_off(DRAFT_CHOICE), "holder drafts were selected without consent")
            holder = reader.finish_prepared(HOLDER, review, picked("off"))
            reader.check_tools(holder.access, LIST)
            reader.denied_body(holder.access, reader.list_message(holder.access, HOLDER))
            reader.denied_call(holder, "save_draft", SAVE, unavailable_status=True)

            review = prepare_owner(reader, BOB, password=BOB.password)
            bob = reader.finish_prepared(BOB, review, picked("off"))
            reader.list_message(bob.access, BOB)
            require_create_attempts(peers)
            bob = withdraw_owner_connection(reader, HOLDER, holder, BOB, bob)
            # Keep both owners active when testing the reverse direction.
            holder = reader.finish_prepared(HOLDER, prepare_owner(reader, HOLDER), picked("off"))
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
            old_bob = reader.finish_prepared(BOB, review, picked(EXISTING_BOTH))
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
            existing_draft_choice(review, DRAFT_PATH)
            bob = reader.finish_prepared(BOB, review, {**picked(EXISTING_BOTH), **BODY})
            reopen_draft(reader, bob, BOB, old_draft)

            review = prepare_owner(reader, HOLDER, password=HOLDER.password)
            existing_draft_choice(review, DRAFT_PATH)
            holder = reader.finish_prepared(HOLDER, review, {**picked(EXISTING_BOTH), **BODY})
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
            existing_draft_choice(review, DRAFT_PATH)
            reader.decline(review)
            require_create_attempts(peers)
            appends = [address for verb, address in peers.checked_events(0) if verb == "imap-append-draft"]
            require(appends == [BOB.address, HOLDER.address], "activation or reconnect appended an extra message")
    print("PASS mixed activation revoked old OAuth grants, preserved history and left new owner grants usable",
          flush=True)


def exercise_mailbox_owners(stage, work, *, install_runtime):
    for name, exercise in (("fresh", exercise_fresh), ("single", exercise_single), ("mixed", exercise_mixed)):
        profile = work / name
        profile.mkdir(mode=0o700)
        exercise(stage, profile, install_runtime)
