# SPDX-License-Identifier: AGPL-3.0-only

"""Submit the installed consent page's rendered choices through OAuth and MCP."""

from argparse import ArgumentParser
from contextlib import contextmanager
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
import os
from pathlib import Path
import shlex
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import urljoin

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

from local_privacy import LocalPrivacy
import mailbox_consent as mail
from mailbox_peers import MailboxPeers
import protocol
import renewable_access as renewal
from test_local_privacy import require_scanner_controls


INBOX_SEARCH = 'mail-INBOX'
PRIVATE_FOLDER = 'account-folder-0'
DRAFT_DESTINATION = 'account-drafts'
AUTHORIZE = '/authorize'
SEARCH_CALL = {'field': 'subject', 'query': 'fictional', 'limit': 1}
SUBJECT_SEARCH = 'search_messages'
ABSENT_SUBJECT = {**SEARCH_CALL, 'query': 'fictional-unmatched-subject-46'}


class JourneyFailure(Exception):
    pass


def require(condition, message):
    if not condition:
        raise JourneyFailure(message)


@contextmanager
def phase(name):
    try:
        yield
    except JourneyFailure as error:
        raise JourneyFailure(f'{name}: {error}') from None
    except Exception as error:
        # Fixture exceptions can include protocol data. Emit only the boundary and type.
        raise JourneyFailure(f'{name} ({type(error).__name__})') from None


class ReconnectSearchPeers(MailboxPeers):
    def __init__(self, context):
        super().__init__(context)
        self.unavailable_inbox = None

    def select_folder(self, account, verb, mailbox, tag, previous):
        if account == self.unavailable_inbox and verb == 'EXAMINE' and mailbox.upper() == 'INBOX':
            self.events.append(('imap-inbox-unavailable', account.address))
            return f'{tag} NO [UNAVAILABLE] synthetic inbox unavailable\r\n'
        return super().select_folder(account, verb, mailbox, tag, previous)

    def selected_command(self, account, selection, tag, verb, argument):
        operation = argument if verb == 'UID' else f'{verb} {argument}'
        command, _, parameters = operation.partition(' ')
        if command == 'SEARCH':
            criteria = shlex.split(parameters)
            if 'SUBJECT' in criteria:
                index = criteria.index('SUBJECT') + 1
                protocol.require(index < len(criteria), 'subject search omitted its IMAP operand')
                if criteria[index].casefold() not in account.subject.casefold():
                    return f'* SEARCH\r\n{tag} OK SEARCH\r\n'
        return super().selected_command(account, selection, tag, verb, argument)


@dataclass
class Option:
    attrs: dict[str, str]
    disabled: bool
    text: str = ''

    @property
    def value(self):
        return self.attrs.get('value', ' '.join(self.text.split()))


@dataclass
class Control:
    kind: str
    attrs: dict[str, str]
    disabled: bool
    options: list[Option] = field(default_factory=list)

    @property
    def name(self):
        return self.attrs.get('name', '')

    def default(self):
        if self.kind in {'checkbox', 'radio'}:
            return self.attrs.get('value', 'on') if 'checked' in self.attrs else None
        if self.kind == 'select':
            require('multiple' not in self.attrs, 'unexpected multiple-choice select')
            marked = [option for option in self.options if 'selected' in option.attrs]
            selected = marked[-1] if marked else next(
                (option for option in self.options if not option.disabled), None
            )
            return selected.value if selected and not selected.disabled else None
        return self.attrs.get('value', '')

    def edited(self, choice):
        if self.kind == 'checkbox':
            require(isinstance(choice, bool), 'checkbox edit must be checked or unchecked')
            return self.attrs.get('value', 'on') if choice else None
        if self.kind == 'select':
            require(
                any(not option.disabled and option.value == choice for option in self.options),
                'requested option is unavailable in the rendered select',
            )
            return choice
        require(self.kind == 'password', 'requested control is outside the consent edits')
        return choice


@dataclass
class Form:
    attrs: dict[str, str]
    controls: list[Control] = field(default_factory=list)

    def control(self, name, kind):
        matches = [item for item in self.controls if item.name == name]
        require(len(matches) == 1, 'expected one rendered consent control')
        control = matches[0]
        require(control.kind == kind and not control.disabled, 'consent control is unavailable')
        return control

    def payload(self, decision, edits):
        edits = dict(edits)
        submitters = [
            item for item in self.controls
            if item.kind == 'submit' and not item.disabled
            and item.name == 'decision' and item.default() == decision
        ]
        require(len(submitters) == 1, 'expected one enabled consent submitter')
        submitter = submitters[0]
        action = submitter.attrs.get('formaction', self.attrs.get('action', AUTHORIZE))
        method = submitter.attrs.get('formmethod', self.attrs.get('method', 'get'))
        default_encoding = self.attrs.get('enctype', 'application/x-www-form-urlencoded')
        require(
            urljoin(protocol.ISSUER + AUTHORIZE, action) == protocol.ISSUER + AUTHORIZE
            and method.lower() == 'post'
            and submitter.attrs.get('formenctype', default_encoding).lower()
            == 'application/x-www-form-urlencoded',
            'consent submitter does not target the expected local form endpoint',
        )
        entries = []
        for control in self.controls:
            if control.disabled or not control.name:
                continue
            if control.kind == 'submit' and control is not submitter:
                continue
            require(
                control.kind in {'hidden', 'checkbox', 'radio', 'select', 'submit', 'text', 'password'},
                'unsupported enabled control in consent form',
            )
            value = control.edited(edits.pop(control.name)) if control.name in edits else control.default()
            if value is not None:
                entries.append((control.name, value))
        require(not edits, 'requested edit is absent or disabled in the rendered form')
        return entries


class RenderedForms(HTMLParser):
    """Read this page's local form controls, including successful-control defaults."""

    def __init__(self, page):
        super().__init__()
        self.forms = []
        self.form = None
        self.select = None
        self.option = None
        self.optgroup_disabled = False
        self.fieldsets = []
        self.in_legend = False
        self.feed(page.decode('utf-8'))
        self.close()

    def handle_starttag(self, tag, attributes):
        attrs = {name: value or '' for name, value in attributes}
        if tag == 'form':
            require(self.form is None, 'nested consent form')
            self.form = Form(attrs)
            self.forms.append(self.form)
        if self.form is None:
            return
        if tag == 'fieldset':
            self.fieldsets.append('disabled' in attrs)
        if tag == 'legend':
            self.in_legend = True
        if tag in {'input', 'select', 'button', 'textarea'}:
            self.add_control(tag, attrs)
        if self.select is not None and tag == 'optgroup':
            self.optgroup_disabled = 'disabled' in attrs
            self.option = None
        if self.select is not None and tag == 'option':
            self.option = Option(attrs, 'disabled' in attrs or self.optgroup_disabled)
            self.select.options.append(self.option)

    def add_control(self, tag, attrs):
        require('form' not in attrs, 'external form association is outside the consent subset')
        require(not (self.in_legend and any(self.fieldsets)),
                'control in a disabled fieldset legend is outside the consent subset')
        if tag == 'button':
            kind = attrs.get('type', 'submit').lower()
        elif tag == 'input':
            kind = attrs.get('type', 'text').lower()
        else:
            kind = tag
        if kind in {'button', 'reset'} or not attrs.get('name'):
            return
        disabled = 'disabled' in attrs or any(self.fieldsets)
        control = Control(kind, attrs, disabled)
        self.form.controls.append(control)
        if kind == 'select':
            self.select = control

    def handle_endtag(self, tag):
        if tag in {'option', 'optgroup', 'select', 'form'}:
            self.option = None
        if tag in {'optgroup', 'select', 'form'}:
            self.optgroup_disabled = False
        if tag in {'select', 'form'}:
            self.select = None
        if tag == 'fieldset' and self.fieldsets:
            self.fieldsets.pop()
        if tag in {'legend', 'form'}:
            self.in_legend = False
        if tag == 'form':
            self.form = None
            self.fieldsets.clear()

    def handle_data(self, data):
        if self.option is not None:
            self.option.text += data

    def consent(self):
        matches = [
            form for form in self.forms
            if any(control.name == 'csrf' and control.kind == 'hidden' for control in form.controls)
            and any(
                control.name == 'decision' and control.kind == 'submit'
                and control.default() == 'allow' for control in form.controls
            )
        ]
        require(len(matches) == 1, 'expected one rendered Allow access form')
        return matches[0]


class RenderedConsent(mail.MailConsent):
    def __init__(self, page):
        super().__init__(page)
        self.form = RenderedForms(page).consent()


def open_review(reader, account, *, first=False):
    with patch.object(mail, 'MailConsent', RenderedConsent):
        return reader.review(account, first=first)


def open_interactive_review(reader, account, *, first=False):
    with patch.object(mail, 'SCOPE', renewal.INTERACTIVE):
        return open_review(reader, account, first=first)


def expect_renewal_choice(review, *, selected):
    control = review.controls.form.control('renew', 'checkbox')
    require(control.attrs.get('value') == 'on', 'renewal checkbox did not offer renewal')
    require((control.default() is not None) == selected, 'wrong optional renewal default')


def post_review(reader, review, decision, edits=()):
    form = review.controls.form
    entries = form.payload(decision, edits)
    for name, expected in [('state', review.state), ('csrf', review.csrf), ('decision', decision)]:
        require([value for key, value in entries if key == name] == [expected],
                'form did not submit exactly one rendered review field or submitter')
    return protocol.request(
        reader.issuer, 'POST', AUTHORIZE,
        headers={'Origin': protocol.ISSUER, 'Cookie': review.cookie}, form=entries,
    )


def discover(reader, review, edits=()):
    status, headers, page = post_review(reader, review, 'checkAccess', edits)
    require(status == 200, 'resource discovery did not return an updated review')
    controls = RenderedConsent(page)
    state, csrf = controls.hidden('state'), controls.hidden('csrf')
    require(state == review.state and csrf != review.csrf, 'resource discovery lost review continuity')
    require(all(control.name != 'password' for control in controls.form.controls),
            'prepared review still displays a password control')
    return mail.Review(review.client_state, review.verifier, protocol.cookie(headers), state, csrf, controls)


def review_result(reader, review, decision, edits=()):
    status, headers, _ = post_review(reader, review, decision, edits)
    query = protocol.redirect(status, headers, protocol.REDIRECT)
    require(protocol.form_query(query, 'state') == review.client_state,
            'OAuth redirect did not retain client state')
    return query


def approve(reader, review, edits=()):
    query = review_result(reader, review, 'allow', edits)
    return reader.request_tokens({
        'grant_type': 'authorization_code',
        'code': protocol.form_query(query, 'code'),
        'code_verifier': review.verifier,
        'redirect_uri': protocol.REDIRECT,
    }, 'reconnect form code exchange')


def exchange_interactive(reader, review, edits=()):
    query = review_result(reader, review, 'allow', edits)
    status, tokens = renewal.token_request(reader, {
        'grant_type': 'authorization_code',
        'code': protocol.form_query(query, 'code'),
        'code_verifier': review.verifier,
        'redirect_uri': protocol.REDIRECT,
    })
    require(status == 200, 'interactive authorization code exchange failed')
    require(tokens.get('scope') == renewal.INTERACTIVE, 'approval changed the interactive scope')
    return tokens


def approve_interactive_renewal(reader, review, edits=()):
    return renewal.require_renewable(
        exchange_interactive(reader, review, edits), 'Interactive renewal approval'
    )


def refresh_interactive(reader, session):
    status, tokens = renewal.request_refresh(reader, session.refresh)
    require(status == 200, 'interactive refresh failed')
    require(tokens.get('scope') == renewal.INTERACTIVE, 'refresh changed the interactive scope')
    renewed = renewal.require_renewable(tokens, 'Interactive refresh')
    require(renewed.refresh != session.refresh, 'interactive refresh did not rotate the credential')
    return renewed


def expect_inbox(review, *, search, bodies):
    form = review.controls.form
    require(form.control('listing', 'checkbox').default() is not None,
            'remembered inbox listing is unchecked')
    require((form.control('body', 'checkbox').default() is not None) == bodies,
            'remembered inbox body choice differs')
    require(form.control('inboxReadState', 'checkbox').default() is None,
            'unapproved read-status changes are checked')
    require(form.control(INBOX_SEARCH, 'select').default() == search,
            'remembered inbox search option differs')


def expect_subject_search(reader, session, account, *, allowed):
    discovered = reader.rpc(session.access, 'tools/list').get('tools')
    require(isinstance(discovered, list), 'MCP omitted its tool list')
    names = {tool.get('name') for tool in discovered}
    require('list_messages' in names, 'INBOX listing was not discovered')
    search_tools = mail.FIELDS - mail.LIST
    expected_tools = search_tools if allowed else set()
    require(names & search_tools == expected_tools, 'discovered search tools did not reflect the approval')
    reader.list_message(session.access, account)

    peers = reader.peers
    start = len(peers.events)
    connections = peers.imap_connections
    reply = reader.call_envelope(session, SUBJECT_SEARCH, ABSENT_SUBJECT)
    events = peers.checked_events(start)
    result = reply.get('result', {})
    failed = result.get('isError') is True or isinstance(reply.get('error'), dict)
    if not allowed:
        require(failed, 'subject search succeeded after explicitly choosing No search')
        require(not events and peers.imap_connections == connections, 'denied subject search contacted IMAP')
        return reply

    require(not failed, 'approved subject search failed for a query with no matches')
    require(reader.tool_json(result).get('messages') == [], 'subject search was not an empty page')
    actions = [verb for verb, _ in events]
    require(all(address == account.address for _, address in events)
            and actions[:2] == ['imap-login', 'imap-examine']
            and not {'imap-body', 'imap-select', 'imap-mark-read'}.intersection(actions),
            'subject search did not use only the expected read-only inbox')
    return reply


def unavailable_subject_search(reader, session, account):
    peers = reader.peers
    start = len(peers.events)
    peers.unavailable_inbox = account
    try:
        reply = reader.call_envelope(session, SUBJECT_SEARCH, ABSENT_SUBJECT)
    finally:
        peers.unavailable_inbox = None
    require(reply.get('result', {}).get('isError') is True or isinstance(reply.get('error'), dict),
            'provider failure was reported as a successful subject search')
    events = peers.checked_events(start)
    require(('imap-inbox-unavailable', account.address) in events
            and all(address == account.address for _, address in events),
            'the failed subject search did not reach the intended unavailable provider')
    return reply


def expect_private_choices(review):
    form = review.controls.form
    require(form.control(PRIVATE_FOLDER, 'select').default() == 'read',
            'private folder choice was not restored after discovery')
    require(form.control(DRAFT_DESTINATION, 'select').default() == '0-both',
            'draft destination and access were not restored after discovery')


def change_search_only(review, choice):
    edits = {INBOX_SEARCH: choice}
    form = review.controls.form
    before = form.payload('allow', ())
    after = form.payload('allow', edits)
    require(len(before) == len(after), 'the search edit changed how many controls are submitted')
    require([(old, new) for old, new in zip(before, after, strict=True) if old != new]
            == [((INBOX_SEARCH, 'search'), (INBOX_SEARCH, choice))],
            'the search edit changed more than the requested control')
    return edits


def save_draft(reader, session):
    arguments = {'requestId': 'fictional-reconnect-draft', 'draft': mail.DRAFT}
    cursor = len(reader.peers.events)
    result = reader.call_json(session, 'save_draft', arguments)
    require(result.get('status') == 'saved' and result.get('reference') and result.get('revision'),
            'the approved draft did not return a saved reference and revision')
    events = reader.peers.checked_events(cursor)
    require([event for event in events if event[0] == 'imap-append-draft']
            == [('imap-append-draft', mail.ALICE.address)],
            'the draft was not appended exactly once for the approving mailbox')
    message = BytesParser(policy=policy.default).parsebytes(reader.peers.drafts[mail.ALICE.address])
    require(message['Subject'] == mail.DRAFT['subject']
            and message.get_content().rstrip('\r\n') == mail.DRAFT['body'],
            'the provider did not receive both fictional draft fields')


def expect_bob_access(reader, session):
    reference = reader.list_message(session.access, mail.BOB)
    reader.message_body(session.access, reference, mail.BOB)
    reader.denied_call(session, 'search_messages', SEARCH_CALL)


def seed_connections(reader):
    alice = open_interactive_review(reader, mail.ALICE, first=True)
    expect_renewal_choice(alice, selected=False)
    alice = discover(reader, alice, {'password': mail.ALICE.password})
    expect_renewal_choice(alice, selected=False)
    alice_session = approve_interactive_renewal(reader, alice, {
        'listing': True, 'body': False, INBOX_SEARCH: 'search', 'renew': True,
        PRIVATE_FOLDER: 'read', DRAFT_DESTINATION: '0-both',
    })
    expect_renewal_choice(open_interactive_review(reader, mail.BOB, first=True), selected=False)
    bob = open_review(reader, mail.BOB, first=True)
    bob_session = approve(reader, bob, {
        'password': mail.BOB.password, 'listing': True, 'body': True, INBOX_SEARCH: 'off',
    })
    reader.search(alice_session, mail.ALICE, 'subject', mail.ALICE.subject)
    expect_bob_access(reader, bob_session)
    return bob_session


def after_restart(reader, bob_original, privacy):
    with phase('accept rendered Alice choices unchanged'):
        review = open_interactive_review(reader, mail.ALICE)
        expect_inbox(review, search='search', bodies=False)
        expect_renewal_choice(review, selected=True)
        prepared = discover(reader, review)
        expect_inbox(prepared, search='search', bodies=False)
        expect_private_choices(prepared)
        expect_renewal_choice(prepared, selected=True)
        alice_unchanged = approve_interactive_renewal(reader, prepared)
        reader.search(alice_unchanged, mail.ALICE, 'subject', mail.ALICE.subject)
        alice_reference = reader.list_message(alice_unchanged.access, mail.ALICE)
        reader.denied_body(alice_unchanged.access, alice_reference)
        reader.private_reference(alice_unchanged, mail.ALICE_PROJECT)
        save_draft(reader, alice_unchanged)
        markers = (mail.DRAFT['subject'], mail.DRAFT['body'], mail.BOB.subject, mail.BOB.body,
                   mail.ALICE.password, mail.BOB.password, *alice_unchanged, *bob_original)
        privacy.require_absent(markers, 'the active draft and message journey', running=True)

    with phase('change only the Alice search choice and renew both grants'):
        prepared = discover(reader, open_interactive_review(reader, mail.ALICE))
        expect_inbox(prepared, search='search', bodies=False)
        expect_private_choices(prepared)
        alice_changed = approve_interactive_renewal(reader, prepared, change_search_only(prepared, 'off'))
        reader.list_message(alice_changed.access, mail.ALICE)
        reader.private_reference(alice_changed, mail.ALICE_PROJECT)
        reader.denied_call(alice_changed, 'search_messages', SEARCH_CALL)
        changed_renewed = refresh_interactive(reader, alice_changed)
        reader.denied_call(changed_renewed, 'search_messages', SEARCH_CALL)
        unchanged_renewed = refresh_interactive(reader, alice_unchanged)
        reader.search(unchanged_renewed, mail.ALICE, 'subject', mail.ALICE.subject)

    with phase('verify Bob settings, provider access and renewal independently'):
        expect_bob_access(reader, bob_original)
        expect_bob_access(reader, reader.refresh(bob_original))
        bob_review = open_review(reader, mail.BOB)
        expect_inbox(bob_review, search='off', bodies=True)
        bob_session = approve(reader, bob_review)
        expect_bob_access(reader, bob_session)
        reader.denied_body(bob_session.access, alice_reference)
        expect_renewal_choice(open_interactive_review(reader, mail.BOB), selected=False)

    with phase('decline and abandon changed choices without saving them'):
        decline = open_interactive_review(reader, mail.ALICE)
        expect_inbox(decline, search='off', bodies=False)
        expect_renewal_choice(decline, selected=True)
        denied = review_result(reader, decline, 'deny', {INBOX_SEARCH: 'search', 'renew': False})
        require(protocol.form_query(denied, 'error') == 'access_denied' and 'code' not in denied,
                'declining consent did not refuse OAuth authorization')

        abandoned = open_interactive_review(reader, mail.ALICE)
        expect_inbox(abandoned, search='off', bodies=False)
        expect_renewal_choice(abandoned, selected=True)
        unexchanged = review_result(reader, abandoned, 'allow', {INBOX_SEARCH: 'search', 'renew': False})
        require(bool(protocol.form_query(unexchanged, 'code')),
                'the abandoned review did not reach code issuance')

        final_review = discover(reader, open_interactive_review(reader, mail.ALICE))
        expect_inbox(final_review, search='off', bodies=False)
        expect_private_choices(final_review)
        expect_renewal_choice(final_review, selected=True)
        final_session = approve_interactive_renewal(reader, final_review)
        reader.list_message(final_session.access, mail.ALICE)
        reader.denied_call(final_session, 'search_messages', SEARCH_CALL)

    with phase('revoke the latest approval while an older renewable connection survives'):
        reader.revoke(final_session)
        reader.expect_revoked(final_session)
        renewal.refuse_refresh(reader, final_session.refresh, 'Revoked interactive connection')
        still_active = refresh_interactive(reader, unchanged_renewed)
        reader.search(still_active, mail.ALICE, 'subject', mail.ALICE.subject)
        reopened = open_interactive_review(reader, mail.ALICE)
        expect_renewal_choice(reopened, selected=False)
        reapproved = approve_interactive_renewal(reader, reopened, {'listing': True, 'renew': True})

    with phase('clear the suggested renewal and exchange a ten-minute credential'):
        review = open_interactive_review(reader, mail.ALICE)
        expect_renewal_choice(review, selected=True)
        tokens = exchange_interactive(reader, review, {'renew': False})
        access = renewal.require_access(tokens, 'Approval with renewal cleared')
        require('refresh_token' not in tokens, 'clearing renewal issued a refresh credential')
        reader.list_message(access, mail.ALICE)
        expect_renewal_choice(open_interactive_review(reader, mail.ALICE), selected=False)
        refresh_interactive(reader, reapproved)
        expect_renewal_choice(open_interactive_review(reader, mail.ALICE), selected=False)
    return markers


def reconnect_across_multi_mailbox_activation(stage, work):
    from event_trial import TRIAL_ENV
    from live_events import ACTION as inbox_alert, notify_peer

    runtime, reader = mail.install_runtime(
        work, stage, legacy=True, search=True, read_state=True, peer_type=ReconnectSearchPeers,
    )
    holder = mail.HOLDER
    directory = work / 'notify'
    with (reader.peers.serve(runtime.relay), notify_peer(directory),
          patch.dict(os.environ, {TRIAL_ENV: str(directory)})):
        with runtime.listening(stage):
            review = open_interactive_review(reader, holder)
            expect_renewal_choice(review, selected=False)
            form = review.controls.form
            offered = {
                control.name for control in form.controls
                if control.kind == 'checkbox' and not control.disabled
            }
            require(form.control(inbox_alert, 'checkbox').default() is None,
                    'first single-mailbox approval suggested inbox alerts')
            edits = {'renew': True, inbox_alert: True}
            if 'listing' in offered:
                edits['listing'] = True
            if 'body' in offered:
                edits['body'] = False
            session = approve_interactive_renewal(reader, review, edits)
            reader.list_message(session.access, holder)

        with runtime.listening(stage):
            review = open_interactive_review(reader, holder)
            expect_renewal_choice(review, selected=True)
            require(review.controls.form.control(inbox_alert, 'checkbox').default() == 'on',
                    'single-mailbox reconnect did not suggest approved inbox alerts')

            reader.revoke(session)
            review = open_interactive_review(reader, holder)
            expect_renewal_choice(review, selected=False)
            require(review.controls.form.control(inbox_alert, 'checkbox').default() is None,
                    'single-mailbox reconnect suggested inbox alerts after revocation')

            with phase('Seed holder search before enabling additional mailboxes'):
                original = approve_interactive_renewal(reader, review, {**edits, INBOX_SEARCH: 'search'})

        require(runtime.installed(stage, 'enable-multi-mailbox') == {'status': 'multi-mailbox-enabled'},
                'unable to activate existing installation for additional mailboxes')
        with runtime.listening(stage):
            migrated_mailbox_search(reader, original, inbox_alert)


def migrated_mailbox_search(reader, original, inbox_alert):
    holder, additional = mail.HOLDER, mail.BOB
    with phase('Establish subject search on both mailboxes after activation'):
        second = open_interactive_review(reader, additional, first=True)
        second_session = approve_interactive_renewal(reader, second, {
            'password': additional.password, 'listing': True, 'body': False,
            INBOX_SEARCH: 'search', 'renew': True, inbox_alert: True,
        })
        for account, session in ((holder, original), (additional, second_session)):
            reader.search(session, account, 'subject', account.subject)
            expect_subject_search(reader, session, account, allowed=True)
            mail.assert_search_denied(reader, session, field='body')

    with phase('Observe failed search when the original mailbox provider refuses INBOX access'):
        provider_failure = unavailable_subject_search(reader, original, holder)
        expect_subject_search(reader, second_session, additional, allowed=True)

    for role, account in (('original', holder), ('additional', additional)):
        with phase(f'Approve unchanged search on the {role} mailbox'):
            review = open_interactive_review(reader, account)
            expect_inbox(review, search='search', bodies=False)
            expect_renewal_choice(review, selected=True)
            require(review.controls.form.control(inbox_alert, 'checkbox').default() == 'on',
                    'reconnect did not restore the approved new mail alert')
            unchanged = approve_interactive_renewal(reader, review)
            expect_subject_search(reader, unchanged, account, allowed=True)
            expect_subject_search(reader, refresh_interactive(reader, unchanged), account, allowed=True)

        with phase(f'Approve No search on the {role} mailbox'):
            review = open_interactive_review(reader, account)
            expect_inbox(review, search='search', bodies=False)
            expect_renewal_choice(review, selected=True)
            require(review.controls.form.control(inbox_alert, 'checkbox').default() == 'on',
                    'search change did not start with the approved new mail alert')
            listing_only = approve_interactive_renewal(reader, review, change_search_only(review, 'off'))
            refusal = expect_subject_search(reader, listing_only, account, allowed=False)
            require(refusal == provider_failure, 'public search refusal differed from a provider failure')
            renewed = refresh_interactive(reader, listing_only)
            expect_subject_search(reader, renewed, account, allowed=False)
            reopened = open_interactive_review(reader, account)
            expect_inbox(reopened, search='off', bodies=False)
            expect_renewal_choice(reopened, selected=True)
            require(reopened.controls.form.control(inbox_alert, 'checkbox').default() == 'on',
                    'choosing No search cleared the independent new mail alert')

        if account == holder:
            with phase('Keep the additional mailbox search unchanged when the original narrows access'):
                expect_subject_search(reader, second_session, additional, allowed=True)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('--candidate', required=True, type=Path)
    parser.add_argument('--scratch-root', default=Path('/tmp'), type=Path)
    options = parser.parse_args()
    try:
        with phase('verify the local privacy scanner'):
            require_scanner_controls()
        with phase('start disposable installed-service fixture'):
            stage = mail.binary_path(options.candidate)
            scratch = options.scratch_root
            require(os.geteuid() != 0, 'run as a non-root user')
            require(scratch.is_absolute() and scratch.resolve() == scratch and scratch.is_dir(),
                    'scratch root must be an existing absolute directory without symlinks')
            with TemporaryDirectory(prefix='pcf-', dir=scratch) as directory:
                runtime, reader = mail.install_runtime(
                    Path(directory), stage, search=True, read_state=True,
                    private_mail=True, peer_type=mail.FolderPeers,
                )
                privacy = LocalPrivacy(runtime)
                with reader.peers.serve(runtime.relay):
                    with privacy.listening(stage), phase('establish two distinct mailbox grants'):
                        bob_session = seed_connections(reader)
                    with privacy.listening(stage):
                        markers = after_restart(reader, bob_session, privacy)
                    privacy.require_absent(markers, 'shutdown after mailbox reconnect')
        with phase('reconnect before and after multi-mailbox activation'):
            with TemporaryDirectory(prefix='pcs-', dir=scratch) as directory:
                reconnect_across_multi_mailbox_activation(stage, Path(directory))
    except JourneyFailure as error:
        print(f'Reconnect consent journey failed: {error}', file=sys.stderr)
        return 1
    print('Reconnect consent journeys passed for single- and multi-mailbox installations')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
