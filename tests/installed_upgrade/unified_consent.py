#!/usr/bin/env python3.12
# SPDX-License-Identifier: AGPL-3.0-only

"""Exercise the installed consent form and the grants it actually creates."""

from argparse import ArgumentParser
from contextlib import contextmanager
from dataclasses import dataclass, field
from html.parser import HTMLParser
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

import account_calendar as calendar
from account_calendar_peers import CalendarPeers, FOREIGN_TITLE, OWN_CALENDAR, calendar_row, home, home_row
from live_holder_changes import HOLDER_CALENDAR, configure_original_calendar
import mailbox_consent as mail
from mailbox_peers import CredentialPeers, HOLDER_REPLACEMENT
import protocol
import reconnect_forms as forms
from protocol import form_query
from renewable_access import header

INBOX_SEARCH = 'mail-INBOX'
INBOX_BOXES = ('listing', 'body', 'inboxReadState')
LIST_ONLY = {'listing': True, 'body': False, INBOX_SEARCH: 'off', 'inboxReadState': False}
LIST_AND_TEXT = {**LIST_ONLY, 'body': True}
FULL_INBOX = {'listing': True, 'body': True, INBOX_SEARCH: 'full', 'inboxReadState': True}
FULL_TOOLS = mail.FULL | {'set_read_state'}
CALENDAR_DELETES = {'calendarDelete': 'delete_calendar_event', 'calendarTaskDelete': 'delete_task'}
CALENDAR_BASE = ('calendarDetails', 'calendarWrite', 'calendarTaskRead', 'calendarTaskWrite')
VOID_ELEMENTS = frozenset('area base br col embed hr img input link meta param source track wbr'.split())
ALICE_REPLACEMENT = 'fixture-replacement-fresh-app-password'
MAILCOW_PASSWORD_LIMIT = 1024
MAX_HOLDER_PASSWORD = ('fictional-rediscovery-"\\' * 64)[:MAILCOW_PASSWORD_LIMIT]
HOLDER_DISCOVERY_CALENDARS = tuple(
    (f'fixture-{index:02}', ''.join(chr(0x4E00 + index * 128 + offset) for offset in range(118)))
    for index in range(12)
)
PASSWORDS = (mail.HOLDER.password, mail.ALICE.password, mail.BOB.password,
             HOLDER_REPLACEMENT, ALICE_REPLACEMENT, MAX_HOLDER_PASSWORD)


class ConsentCheckFailed(Exception):
    pass


def require(condition, message):
    if not condition:
        raise ConsentCheckFailed(message)


@contextmanager
def phase(name):
    try:
        yield
    except ConsentCheckFailed as failure:
        raise ConsentCheckFailed(f'{name} — {failure}') from None
    except Exception as failure:
        raise ConsentCheckFailed(f'{name} — {type(failure).__name__}') from None


def normalized(text):
    return ' '.join(text.split())


def require_no_passwords(*values):
    require(all(secret.encode('ascii') not in value for secret in PASSWORDS for value in values),
            'a browser or client response disclosed an app password')


@contextmanager
def check_protocol_responses():
    request = protocol.request

    def checked_request(*args, **kwargs):
        status, headers, body = request(*args, **kwargs)
        require_no_passwords(body, *(value.encode('utf-8') for _, value in headers.items()))
        return status, headers, body

    with patch.object(protocol, 'request', checked_request):
        yield


@dataclass(eq=False)
class Element:
    tag: str
    attrs: dict[str, str]
    parent: 'Element | None'
    children: 'list[Element | str]' = field(default_factory=list)

    def ancestors(self):
        ancestor = self.parent
        while ancestor is not None:
            yield ancestor
            ancestor = ancestor.parent

    def text(self):
        if self.tag in {'script', 'style', 'template'} or self.attrs.get('aria-hidden') == 'true':
            return ''
        return ''.join(child.text() if isinstance(child, Element) else child for child in self.children)


class ConsentPage(HTMLParser):
    def __init__(self, page):
        super().__init__(convert_charrefs=True)
        self.elements = []
        self.open_elements = []
        self.top_level_text = []
        self.feed(page.decode('utf-8') if isinstance(page, bytes) else page)
        self.close()

    def handle_starttag(self, tag, attributes):
        parent = self.open_elements[-1] if self.open_elements else None
        element = Element(tag, dict(attributes), parent)
        self.elements.append(element)
        if parent is not None:
            parent.children.append(element)
        if tag not in VOID_ELEMENTS:
            self.open_elements.append(element)

    def handle_startendtag(self, tag, attributes):
        self.handle_starttag(tag, attributes)
        self.handle_endtag(tag)

    def handle_endtag(self, tag):
        for index in range(len(self.open_elements) - 1, -1, -1):
            if self.open_elements[index].tag == tag:
                del self.open_elements[index:]
                break

    def handle_data(self, text):
        if self.open_elements:
            self.open_elements[-1].children.append(text)
        else:
            self.top_level_text.append(text)

    def text(self):
        roots = (element.text() for element in self.elements if element.parent is None)
        return normalized(' '.join((*self.top_level_text, *roots)))

    def checkbox(self, name):
        boxes = [element for element in self.elements if element.tag == 'input'
                 and element.attrs.get('type') == 'checkbox' and element.attrs.get('name') == name]
        require(len(boxes) == 1, f'expected one {name} checkbox')
        require('disabled' not in boxes[0].attrs, f'{name} must be available')
        return boxes[0]

    def assert_allow_screen(self):
        headings = [normalized(element.text()) for element in self.elements if element.tag == 'h1']
        require(headings == ['Allow access'], 'expected the Allow access heading')
        listing = self.checkbox('listing')
        form = next((element for element in listing.ancestors() if element.tag == 'form'), None)
        require(form is not None, 'listing must be in the consent form')
        for name in INBOX_BOXES[1:]:
            require(form in self.checkbox(name).ancestors(), f'{name} must share the consent form')
        searches = [element for element in self.elements if element.tag == 'select'
                    and element.attrs.get('name') == INBOX_SEARCH and form in element.ancestors()]
        require(len(searches) == 1 and 'disabled' not in searches[0].attrs,
                'INBOX search must be available in the consent form')
        decisions = [element for element in self.elements if element.tag == 'button'
                     and element.attrs.get('type', 'submit') == 'submit'
                     and form in element.ancestors()]
        for label, value in (('Allow access', 'allow'), ('Deny', 'deny')):
            labeled = [button for button in decisions if normalized(button.text()) == label]
            submitted = [button for button in decisions if button.attrs.get('name') == 'decision'
                         and button.attrs.get('value') == value]
            require(len(labeled) == 1 and labeled == submitted and 'disabled' not in labeled[0].attrs,
                    f'expected one enabled {label} submitter')

    def password_fields(self):
        return [element for element in self.elements if element.tag == 'input'
                and element.attrs.get('type') == 'password' and element.attrs.get('name') == 'password']

    @staticmethod
    def concealed(control, *, opened_details=None):
        return any('hidden' in element.attrs or 'inert' in element.attrs
                   or element.attrs.get('aria-hidden') == 'true'
                   or (element.tag == 'details' and 'open' not in element.attrs and element is not opened_details)
                   for element in (control, *control.ancestors()))

    def empty_password_input(self):
        fields = self.password_fields()
        require(len(fields) == 1, 'expected one app password input')
        password = fields[0]
        require(not password.attrs.get('value') and 'disabled' not in password.attrs,
                'app password input must be empty and usable')
        return password

    def assert_password_creation_link(self, password, *, saved):
        destination = protocol.MAILCOW + '/user#AppPasswds'
        links = [element for element in self.elements if element.tag == 'a'
                 and element.attrs.get('href') == destination]
        require(len(links) == 1, 'expected one link to the configured Mailcow app password page')
        link = links[0]
        require(link.attrs.get('target') == '_blank', 'the Mailcow link must open separately')
        require(set((link.attrs.get('rel') or '').split()) == {'noopener', 'noreferrer'},
                'the Mailcow link must block opener and referrer access')
        require('ping' not in link.attrs and 'attributionsrc' not in link.attrs,
                'the Mailcow link must not send tracking data')
        require('app password' in normalized(link.text()).casefold(),
                'the Mailcow link must describe its app password destination')
        form = next((element for element in password.ancestors() if element.tag == 'form'), None)
        require(form is not None and form in link.ancestors(), 'the Mailcow link must accompany the password input')
        disclosure = None
        if saved:
            disclosure = next((element for element in password.ancestors() if element.tag == 'details'), None)
            require(disclosure is not None and disclosure in link.ancestors(),
                    'the Mailcow link for a saved credential must stay inside its change disclosure')
            require(not any(element.tag == 'summary' for element in link.ancestors()),
                    'the Mailcow link must be reached after opening the change disclosure')
        require(not self.concealed(link, opened_details=disclosure), 'the Mailcow link must be visible with the input')

    def assert_password_flow(self, *, first):
        password = self.empty_password_input()
        self.assert_password_creation_link(password, saved=not first)
        form = next(element for element in self.checkbox('listing').ancestors() if element.tag == 'form')
        require(form in password.ancestors(), 'app password must be submitted with Allow access')
        summaries = [element for element in self.elements if element.tag == 'summary'
                     and normalized(element.text()) == 'Change app password']
        if first:
            require(not self.concealed(password) and 'required' in password.attrs,
                    'the first connection must show a required app password input')
            require('App password saved' not in self.text() and not summaries
                    and not any(element.attrs.get('name') == 'replacePassword' for element in self.elements),
                    'the first connection claimed to have saved an app password')
            return

        require('App password saved' in self.text(), 'the ordinary reconnect must show that a password is saved')
        require(len(summaries) == 1, 'expected one Change app password disclosure')
        details = summaries[0].parent
        require(details is not None and details.tag == 'details' and 'open' not in details.attrs,
                'the Change app password disclosure must start closed')
        require(details in password.ancestors() and self.concealed(password)
                and not self.concealed(password, opened_details=details) and 'required' not in password.attrs,
                'the ordinary reconnect must hide the optional password until the holder opens Change app password')
        confirmation = self.checkbox('replacePassword')
        require(details in confirmation.ancestors() and 'checked' not in confirmation.attrs
                and confirmation.attrs.get('value', 'on') == 'on'
                and not self.concealed(confirmation, opened_details=details),
                'the change disclosure must require a separate unchecked confirmation')
        require('disconnects other sessions for this mailbox' in normalized(details.text()).casefold(),
                'the change disclosure must warn that replacing a password disconnects this mailbox’s other sessions')

    def checkbox_description(self, box):
        box_id = box.attrs.get('id')
        reference_ids = set((box.attrs.get('aria-describedby', '') + ' '
                             + box.attrs.get('aria-labelledby', '')).split())
        related = [element for element in self.elements if element.attrs.get('id') in reference_ids]
        related.extend(label for label in box.ancestors() if label.tag == 'label')
        if box_id:
            related.extend(element for element in self.elements
                           if element.tag == 'label' and element.attrs.get('for') == box_id)

        # Adjacent help in a row containing a single input identifies that input.
        for group in box.ancestors():
            if group.tag in {'form', 'fieldset', 'body', 'html'}:
                break
            inputs = [element for element in self.elements if element.tag == 'input'
                      and group in element.ancestors()]
            if inputs != [box]:
                break
            related.append(group)

        text = [box.attrs.get('aria-label', '')]
        text.extend(element.text() for element in related)
        return normalized(' '.join(text)).casefold()

    def assert_delete_choices(self, previously_granted):
        for name in CALENDAR_DELETES:
            box = self.checkbox(name)
            require('checked' not in box.attrs, f'{name} must start unchecked')
            description = self.checkbox_description(box)
            has_history = 'previously granted' in description
            require(has_history == (name in previously_granted), f'{name} history must match its last grant')
            if has_history:
                require('confirm again' in description, f'{name} must ask the holder to confirm again')
        if not previously_granted:
            require('previously granted' not in self.text().casefold(),
                    'omitted deletion grants must not leave history')


def open_inbox_review(reader, account, *, first=False, rediscovery=False):
    pages = []

    class CapturedConsent(forms.RenderedConsent):
        def __init__(self, page):
            super().__init__(page)
            pages.append(page)

    with patch.object(forms, 'RenderedConsent', CapturedConsent):
        with patch.object(mail, 'MailConsent', CapturedConsent):
            review = forms.open_review(reader, account, first=first)
    require(len(pages) == 1, 'expected one consent page from authorization')
    require_no_passwords(pages[0])
    page = ConsentPage(pages[0])
    page.assert_allow_screen()
    page.assert_password_flow(first=first)
    if rediscovery:
        disclosure = next(element for element in page.empty_password_input().ancestors()
                          if element.tag == 'details')
        buttons = [element for element in page.elements if element.tag == 'button'
                   and element.attrs.get('name') == 'decision' and element.attrs.get('value') == 'checkAccess'
                   and 'disabled' not in element.attrs and disclosure in element.ancestors()]
        require(len(buttons) == 1, 'the original mailbox change disclosure must offer Check folders and calendars')
    return review


def require_saved_inbox(review, expected):
    form = review.controls.form
    for name in INBOX_BOXES:
        require((form.control(name, 'checkbox').default() is not None) == expected[name],
                f'{name} must restore this account’s own choice')
    require(form.control(INBOX_SEARCH, 'select').default() == expected[INBOX_SEARCH],
            'INBOX search must restore this account’s own choice')


def reject_inbox_selection(reader, review, edits, correction):
    status, headers, body = forms.post_review(reader, review, 'allow', edits)
    require(status == 400, 'incompatible inbox choices must return HTTP 400')
    require(not header(headers, 'location'), 'incompatible choices must not redirect the client')
    require(correction in ConsentPage(body).text().casefold(),
            f'the response must tell the holder to correct {correction}')


def check_list_only(reader, session, account=mail.HOLDER):
    reader.check_tools(session.access, mail.LIST)
    reference = reader.list_message(session.access, account)
    reader.denied_body(session.access, reference)


def check_full_inbox(reader, session, account):
    reader.check_tools(session.access, FULL_TOOLS)
    reference = reader.list_message(session.access, account)
    reader.message_body(session.access, reference, account)


def check_list_and_text(reader, session, account):
    reader.check_tools(session.access, mail.LIST_AND_BODY)
    reference = reader.list_message(session.access, account)
    reader.message_body(session.access, reference, account)


def refuse_password(reader, account, *, supplied, failure):
    review = open_inbox_review(reader, account)
    credential = account.password if supplied is None else supplied
    peer = reader.peers
    fixture = (account.address, credential)
    cursor = len(peer.events)
    peer.login_failures[fixture] = failure
    try:
        edits = {'password': ''} if supplied is None else {'password': supplied, 'replacePassword': True}
        _, headers, page = forms.post_review(reader, review, 'allow', edits)
    finally:
        del peer.login_failures[fixture]
    location = header(headers, 'location') or ''
    require('code' not in parse_qs(urlsplit(location).query, keep_blank_values=True),
            'a failed password check issued an OAuth authorization code')
    require(peer.checked_events(cursor) == [(failure, account.address)],
            'the password check must address only the signed-in mailbox and observe the provider failure')
    return review, headers, page


def refuse_during_outage(reader, account):
    _, _, page = refuse_password(reader, account, supplied=None, failure='imap-unavailable')
    outage = ConsentPage(page)
    require(all(outage.concealed(field) for field in outage.password_fields()),
            'a temporary provider problem must not show a replacement password prompt')
    if outage.password_fields():
        outage.assert_password_creation_link(outage.empty_password_input(), saved=True)


def recover_after_password_failure(reader, account):
    original, headers, page = refuse_password(reader, account, supplied=None, failure='imap-authentication-failed')
    recovery = ConsentPage(page)
    recovery.assert_allow_screen()
    password = recovery.empty_password_input()
    require(not recovery.concealed(password),
            'a confirmed saved-credential failure must show the replacement password field')
    recovery.assert_password_creation_link(password, saved=True)
    confirmation = recovery.checkbox('replacePassword')
    require(not recovery.concealed(confirmation) and 'checked' not in confirmation.attrs,
            'the recovery form must visibly request explicit replacement confirmation')
    require('disconnects other sessions for this mailbox' in recovery.text().casefold(),
            'the recovery form must warn which sessions the replacement will disconnect')

    controls = forms.RenderedConsent(page)
    cookie = protocol.cookie(headers) if headers.get_all('Set-Cookie') else original.cookie
    retry = mail.Review(original.client_state, original.verifier, cookie,
                        controls.hidden('state'), controls.hidden('csrf'), controls)
    require_saved_inbox(retry, FULL_INBOX)
    return retry


def require_no_stored_replacement(runtime, password):
    from check_migration import snapshot

    replacement = password.encode('ascii')
    stored = snapshot(runtime.install.data)
    require(all(contents is None or replacement not in contents for _, _, _, contents in stored.values()),
            'the stopped installation stored a recovery password in plaintext')


def refuse_unconfirmed_replacement(reader, account, replacement):
    for edits in ({'password': replacement}, {'replacePassword': True}):
        review = open_inbox_review(reader, account)
        cursor = len(reader.peers.events)
        connections = reader.peers.imap_connections
        status, headers, _ = forms.post_review(reader, review, 'allow', edits)
        require(400 <= status < 500 and not header(headers, 'location'),
                'an app password and its explicit replacement confirmation must be submitted together')
        require(not reader.peers.checked_events(cursor) and reader.peers.imap_connections == connections,
                'a mismatched replacement form reached the provider')


def replace_password(reader, account, previous, replacement, review):
    reference = reader.list_message(previous.access, account)
    reader.peers.accounts[account.address] = account._replace(password=replacement)
    cursor = len(reader.peers.events)
    changed = forms.approve(reader, review, {**LIST_AND_TEXT, 'password': replacement, 'replacePassword': True})
    require(reader.peers.checked_events(cursor) == [('imap-login', account.address)],
            'the replacement must be verified only for the signed-in mailbox before issuance')
    reader.expect_revoked(previous)
    check_list_and_text(reader, changed, account)
    reader.denied_body(changed.access, reference)
    return changed


def exercise_inbox(stage, work):
    with phase('Prepare migrated mailbox fixture'):
        runtime, reader = mail.install_runtime(
            work, stage, legacy=True, search=True, read_state=True, peer_type=CredentialPeers,
        )
        status = runtime.installed(stage, 'enable-multi-mailbox')
        require(status.get('status') == 'multi-mailbox-enabled', 'migrated mailbox access must be enabled')

    with reader.peers.serve(runtime.relay):
        with runtime.listening(stage):
            with phase('Approve a full original-holder session from the returned form'):
                review = open_inbox_review(reader, mail.HOLDER)
                original = forms.approve(reader, review, FULL_INBOX)
                check_full_inbox(reader, original, mail.HOLDER)

            with phase('Withdraw body, search and read-state access for the holder'):
                review = open_inbox_review(reader, mail.HOLDER)
                require_saved_inbox(review, FULL_INBOX)
                reject_inbox_selection(
                    reader, review, {**LIST_ONLY, 'listing': False, INBOX_SEARCH: 'search'}, 'listing',
                )
                check_full_inbox(reader, original, mail.HOLDER)
                reject_inbox_selection(
                    reader, review, {**LIST_ONLY, 'listing': False, 'inboxReadState': True}, 'listing',
                )
                check_full_inbox(reader, original, mail.HOLDER)
                narrow = forms.approve(reader, review, LIST_ONLY)
                check_list_only(reader, original)
                check_list_only(reader, narrow)

            with phase('Approve different rights for an additional mailbox'):
                review = open_inbox_review(reader, mail.BOB, first=True)
                approval = {**FULL_INBOX, 'password': mail.BOB.password}
                reject_inbox_selection(reader, review, {**approval, 'body': False}, 'message text')
                additional = forms.approve(reader, review, approval)
                check_full_inbox(reader, additional, mail.BOB)
                check_list_only(reader, narrow)

        with runtime.listening(stage):
            with phase('Restore independent choices and check denial after restart and refresh'):
                narrow = reader.refresh(narrow)
                check_list_only(reader, narrow)
                original = reader.refresh(original)
                check_list_only(reader, original)
                additional = reader.refresh(additional)
                check_full_inbox(reader, additional, mail.BOB)
                holder_review = open_inbox_review(reader, mail.HOLDER)
                require_saved_inbox(holder_review, LIST_ONLY)
                additional_review = open_inbox_review(reader, mail.BOB)
                require_saved_inbox(additional_review, FULL_INBOX)
                denied = forms.review_result(reader, additional_review, 'deny')
                require(form_query(denied, 'error') == 'access_denied' and 'code' not in denied,
                        'Deny must return an OAuth refusal without an authorization code')

            with phase('Re-expand the holder without restoring privileges to old sessions'):
                expanded = forms.approve(reader, holder_review, FULL_INBOX)
                check_full_inbox(reader, expanded, mail.HOLDER)
                check_list_only(reader, original)
                check_list_only(reader, narrow)

        with runtime.listening(stage):
            with phase('Verify that re-expansion remains limited to the new grant'):
                original = reader.refresh(original)
                narrow = reader.refresh(narrow)
                expanded = reader.refresh(expanded)
                additional = reader.refresh(additional)
                check_list_only(reader, original)
                check_list_only(reader, narrow)
                check_full_inbox(reader, expanded, mail.HOLDER)
                check_full_inbox(reader, additional, mail.BOB)

            with phase('Refuse or cancel an original mailbox password change without disconnecting anyone'):
                with check_protocol_responses():
                    review = open_inbox_review(reader, mail.HOLDER)
                    cursor = len(reader.peers.events)
                    denied = forms.review_result(
                        reader, review, 'deny', {'password': HOLDER_REPLACEMENT, 'replacePassword': True},
                    )
                    require(form_query(denied, 'error') == 'access_denied' and 'code' not in parse_qs(denied),
                            'canceling a password change must deny OAuth authorization')
                    require(not reader.peers.checked_events(cursor), 'canceling must not check the password')
                    refuse_unconfirmed_replacement(reader, mail.HOLDER, HOLDER_REPLACEMENT)
                    refuse_password(reader, mail.HOLDER, supplied=mail.BOB.password,
                                    failure='imap-authentication-failed')
                    refuse_during_outage(reader, mail.HOLDER)
                    expanded = reader.refresh(expanded)
                    check_full_inbox(reader, expanded, mail.HOLDER)
                    check_list_only(reader, original)
                    check_list_only(reader, narrow)
                    check_full_inbox(reader, additional, mail.BOB)

            with phase('Recover the migrated original mailbox and keep the additional mailbox connected'):
                with check_protocol_responses():
                    retry = recover_after_password_failure(reader, mail.HOLDER)
                    check_full_inbox(reader, expanded, mail.HOLDER)
                    changed = replace_password(reader, mail.HOLDER, expanded, HOLDER_REPLACEMENT, retry)
                    reader.expect_revoked(original)
                    reader.expect_revoked(narrow)
                    check_full_inbox(reader, additional, mail.BOB)

        require_no_stored_replacement(runtime, HOLDER_REPLACEMENT)
        with runtime.listening(stage), check_protocol_responses():
            with phase('Reconnect the migrated original without typing its replacement after restart'):
                check_list_and_text(reader, reader.refresh(changed), mail.HOLDER)
                review = open_inbox_review(reader, mail.HOLDER)
                require_saved_inbox(review, LIST_AND_TEXT)
                check_list_and_text(reader, forms.approve(reader, review, {'password': ''}), mail.HOLDER)
                check_full_inbox(reader, reader.refresh(additional), mail.BOB)


def exercise_fresh_password(stage, work):
    runtime, reader = mail.install_runtime(work, stage, search=True, read_state=True, peer_type=CredentialPeers)
    account = mail.ALICE
    with reader.peers.serve(runtime.relay), check_protocol_responses():
        with runtime.listening(stage):
            with phase('Use the required field once and reconnect with a blank password on a fresh install'):
                initial = open_inbox_review(reader, account, first=True)
                original = forms.approve(reader, initial, {**FULL_INBOX, 'password': account.password})
                other = open_inbox_review(reader, mail.BOB, first=True)
                additional = forms.approve(reader, other, {**LIST_ONLY, 'password': mail.BOB.password})
                review = open_inbox_review(reader, account)
                require_saved_inbox(review, FULL_INBOX)
                returning = forms.approve(reader, review, {'password': ''})
                check_full_inbox(reader, original, account)
                check_full_inbox(reader, returning, account)

            with phase('Distinguish a confirmed credential rejection from a temporary outage'):
                refuse_unconfirmed_replacement(reader, account, ALICE_REPLACEMENT)
                refuse_during_outage(reader, account)
                retry = recover_after_password_failure(reader, account)
                returning = reader.refresh(returning)
                check_full_inbox(reader, returning, account)
                check_full_inbox(reader, original, account)
                check_list_only(reader, additional, mail.BOB)

            with phase('Recover the returning mailbox on a fresh install and disconnect only that mailbox'):
                changed = replace_password(reader, account, returning, ALICE_REPLACEMENT, retry)
                reader.expect_revoked(original)
                check_list_only(reader, additional, mail.BOB)

        require_no_stored_replacement(runtime, ALICE_REPLACEMENT)
        with runtime.listening(stage):
            with phase('Reconnect on the fresh installation after the password change and restart'):
                check_list_and_text(reader, reader.refresh(changed), account)
                review = open_inbox_review(reader, account)
                require_saved_inbox(review, LIST_AND_TEXT)
                check_list_and_text(reader, forms.approve(reader, review, {'password': ''}), account)
                check_list_only(reader, reader.refresh(additional), mail.BOB)


class RediscoveryPeers(CalendarPeers, CredentialPeers):
    def retire_holder_password(self):
        holder = mail.HOLDER
        self.accounts[holder.address] = holder._replace(password=MAX_HOLDER_PASSWORD)
        self.login_failures[(holder.address, holder.password)] = 'imap-authentication-failed'

    def restore_holder_password(self):
        holder = mail.HOLDER
        self.accounts[holder.address] = holder
        del self.login_failures[(holder.address, holder.password)]

    def dav_account(self, authorization):
        holder = mail.HOLDER
        if (holder.address, holder.password) in self.login_failures:
            if authorization == protocol.basic(holder.address, holder.password):
                self.events.append(('dav-authentication-failed', holder.address))
                return None
        return super().dav_account(authorization)

    @staticmethod
    def multistatus(tls, rows):
        ascii_rows = (row.encode('ascii', 'xmlcharrefreplace').decode('ascii') for row in rows)
        CalendarPeers.multistatus(tls, ascii_rows)

    def respond(self, tls, method, path, headers, query, address):
        if address == mail.HOLDER.address and method == 'PROPFIND':
            base = home(address)
            depth = headers.get('depth')
            calendars = {base + name + '/': title for name, title in HOLDER_DISCOVERY_CALENDARS}
            if depth == '1' and path == base:
                self.require_metadata(query)
                name, title = OWN_CALENDAR[address]
                calendars[base + name + '/'] = title
                rows = (calendar_row(target, address, label, privileges=self.appointment_privileges)
                        for target, label in calendars.items())
                self.events.append(('dav-home', address))
                self.multistatus(tls, (home_row(address), *rows,
                                       calendar_row(base + 'foreign/', mail.ALICE.address, FOREIGN_TITLE)))
                return
            if depth == '0' and path in calendars:
                self.require_metadata(query)
                self.events.append(('dav-choice', address))
                self.multistatus(tls, (calendar_row(path, address, calendars[path],
                                                   privileges=self.appointment_privileges),))
                return
        super().respond(tls, method, path, headers, query, address)


def open_rediscovery_review(reader):
    holder = mail.HOLDER
    cursor = len(reader.peers.events)
    checked_events = reader.peers.checked_events

    def oauth_events(start):
        return [entry for entry in checked_events(start) if not entry[0].startswith('dav-')]

    with patch.object(reader.peers, 'checked_events', oauth_events):
        review = open_inbox_review(reader, holder, rediscovery=True)
    require(all(address == holder.address for _, address in checked_events(cursor)),
            'the original mailbox form contacted a different mailbox')
    return review


def prepare_holder_rediscovery(reader):
    holder = mail.HOLDER
    review = open_rediscovery_review(reader)
    cursor = len(reader.peers.events)
    prepared = forms.discover(reader, review, {'password': MAX_HOLDER_PASSWORD, 'replacePassword': True})
    events = reader.peers.checked_events(cursor)
    require({('imap-login', holder.address), ('dav-home', holder.address)} <= set(events)
            and all(address == holder.address and verb in {'imap-login', 'dav-home', 'dav-choice'}
                    for verb, address in events),
            'replacement discovery must verify only the original mailbox and its calendar metadata')
    require(all(control.name != 'replacePassword' for control in prepared.controls.form.controls),
            'the prepared review must not display another replacement confirmation')
    options = prepared.controls.form.control('calendarChoice', 'select').options
    offered = {normalized(option.text) for option in options if not option.disabled and option.value}
    require({title for _, title in HOLDER_DISCOVERY_CALENDARS} <= offered,
            'the prepared review must carry all twelve additional calendar offers with their complete names')
    return prepared


def rediscovered_calendar_choice(review):
    option = review.controls.form.control('calendarChoice', 'select')
    choices = [item.value for item in option.options
               if not item.disabled and normalized(item.text) == HOLDER_CALENDAR[1]]
    require(len(choices) == 1 and choices[0], 'the prepared form must offer the original calendar')
    return choices[0]


def refuse_oversized_holder_password(reader):
    oversized = MAX_HOLDER_PASSWORD + 'x'
    for decision in ('checkAccess', 'allow'):
        review = open_rediscovery_review(reader)
        cursor = len(reader.peers.events)
        connections = reader.peers.imap_connections
        status, headers, _ = forms.post_review(
            reader, review, decision, {'password': oversized, 'replacePassword': True},
        )
        require(400 <= status < 500 and not header(headers, 'location'),
                'the original mailbox accepted a password above the Mailcow byte limit')
        require(not reader.peers.checked_events(cursor) and reader.peers.imap_connections == connections,
                'an oversized password reached a provider')


def refuse_second_prepared_replacement(reader, review):
    choice = rediscovered_calendar_choice(review)
    fields = review.controls.form.payload('allow', {'calendarChoice': choice, 'calendarAvailability': True})
    fields.extend([('password', MAX_HOLDER_PASSWORD), ('replacePassword', 'on')])
    cursor = len(reader.peers.events)
    connections = reader.peers.imap_connections
    status, headers, _ = protocol.request(
        reader.issuer, 'POST', forms.AUTHORIZE,
        headers={'Origin': protocol.ISSUER, 'Cookie': review.cookie}, form=fields,
    )
    require(400 <= status < 500 and not header(headers, 'location'),
            'a prepared review must reject a second password replacement')
    require(not reader.peers.checked_events(cursor) and reader.peers.imap_connections == connections,
            'the second replacement on a prepared review reached a provider')


def exercise_holder_rediscovery(stage, work):
    holder = mail.HOLDER
    runtime, reader = mail.install_runtime(
        work, stage, legacy=True, search=True, read_state=True, peer_type=RediscoveryPeers,
    )
    require(runtime.installed(stage, 'enable-multi-mailbox').get('status') == 'multi-mailbox-enabled',
            'could not activate the migrated calendar fixture')
    configure_original_calendar(runtime, stage)
    peers = reader.peers
    with patch.dict(OWN_CALENDAR, {holder.address: HOLDER_CALENDAR}), peers.serve(runtime.relay), \
            runtime.listening(stage), check_protocol_responses():
        require(len(MAX_HOLDER_PASSWORD.encode('ascii')) == MAILCOW_PASSWORD_LIMIT,
                'the rediscovery password fixture must exercise the exact maximum byte length')
        with phase('Approve both mailboxes before the original password expires'):
            original = forms.approve(reader, open_rediscovery_review(reader), LIST_ONLY)
            additional = forms.approve(reader, open_inbox_review(reader, mail.BOB, first=True),
                                       {**LIST_ONLY, 'password': mail.BOB.password})
            check_list_only(reader, original)
            check_list_only(reader, additional, mail.BOB)

        with phase('Refuse oversized replacement passwords before provider access'):
            refuse_oversized_holder_password(reader)

        with phase('Discover the original calendar with the maximum-size replacement and cancel'):
            peers.retire_holder_password()
            prepared = prepare_holder_rediscovery(reader)
            reader.check_tools(original.access, mail.LIST)
            refuse_second_prepared_replacement(reader, prepared)

            prepared = prepare_holder_rediscovery(reader)
            denied = forms.review_result(reader, prepared, 'deny')
            require(form_query(denied, 'error') == 'access_denied' and 'code' not in parse_qs(denied),
                    'canceling rediscovery must deny OAuth authorization')
            peers.restore_holder_password()
            original = reader.refresh(original)
            check_list_only(reader, original)
            check_list_only(reader, additional, mail.BOB)

        with phase('Approve the rediscovered calendar with the replacement'):
            peers.retire_holder_password()
            prepared = prepare_holder_rediscovery(reader)
            original = reader.refresh(original)
            reader.check_tools(original.access, mail.LIST)
            choice = rediscovered_calendar_choice(prepared)
            changed = forms.approve(reader, prepared, {'calendarChoice': choice, 'calendarAvailability': True})
            reader.expect_revoked(original)
            reader.list_message(changed.access, holder)
            calendar.read_empty_calendar(reader, changed, holder, calendar.AVAILABILITY, {'status': 'known', 'busy': []})
            check_list_only(reader, reader.refresh(additional), mail.BOB)


def grant_calendar(reader, review, selected_delete):
    flags = dict.fromkeys((*CALENDAR_BASE, *selected_delete), 'on')
    choice = review.controls.choice_for('Ponsonby')
    session = calendar.grant(reader, mail.BOB, review, choice, flags)
    tools = reader.rpc(session.access, 'tools/list').get('tools')
    require(isinstance(tools, list), 'calendar connection must return tools')
    names = {tool['name'] for tool in tools}
    require({'list_calendar_events', 'list_tasks'} <= names, 'appointment and task reading must work')
    expected = {CALENDAR_DELETES[flag] for flag in selected_delete}
    require(names.intersection(CALENDAR_DELETES.values()) == expected,
            'only separately checked deletion permissions may create deletion tools')


def exercise_calendar(stage, work):
    with phase('Prepare the calendar and task fixture'):
        runtime, reader = calendar.install_tasks(stage, work, calendar.CalendarWriterPeers, task_writes=True)

    with reader.peers.serve(runtime.relay), runtime.listening(stage):
        with phase('Opt into appointment deletion independently'):
            _, review, _ = calendar.prepare(reader, mail.BOB, first=True, password=mail.BOB.password)
            review = calendar.create_task_calendar(reader, review, account=mail.BOB, task_writes=True)
            grant_calendar(reader, review, ('calendarDelete',))

        with phase('Show appointment history only and opt into task deletion independently'):
            _, review, page = calendar.prepare(reader, mail.BOB)
            ConsentPage(page).assert_delete_choices({'calendarDelete'})
            grant_calendar(reader, review, ('calendarTaskDelete',))

        with phase('Show task history only and leave both deletion choices unchecked'):
            _, review, page = calendar.prepare(reader, mail.BOB)
            ConsentPage(page).assert_delete_choices({'calendarTaskDelete'})
            grant_calendar(reader, review, ())

        with phase('Omitted deletion rights do not carry forward as prior grants'):
            _, _, page = calendar.prepare(reader, mail.BOB)
            ConsentPage(page).assert_delete_choices(set())


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('--candidate', type=mail.binary_path, required=True)
    parser.add_argument('--scratch-root', type=Path, required=True)
    options = parser.parse_args()
    os.umask(0o077)
    try:
        for case, exercise in (('mailbox', exercise_inbox), ('fresh mailbox', exercise_fresh_password),
                               ('original calendar rediscovery', exercise_holder_rediscovery),
                               ('calendar', exercise_calendar)):
            with phase(case), TemporaryDirectory(prefix='ponconsent-', dir=options.scratch_root) as directory:
                exercise(options.candidate, Path(directory))
    except ConsentCheckFailed as failure:
        print(f'Installed consent failed — {failure}', file=sys.stderr)
        return 1
    print('Installed consent passed for mailbox credentials, inbox access and calendar deletion choices.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
