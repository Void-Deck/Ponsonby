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

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

import account_calendar as calendar
import mailbox_consent as mail
import reconnect_forms as forms
from protocol import form_query
from renewable_access import header

INBOX_SEARCH = 'mail-INBOX'
INBOX_BOXES = ('listing', 'body', 'inboxReadState')
LIST_ONLY = {'listing': True, 'body': False, INBOX_SEARCH: 'off', 'inboxReadState': False}
FULL_INBOX = {'listing': True, 'body': True, INBOX_SEARCH: 'full', 'inboxReadState': True}
FULL_TOOLS = mail.FULL | {'set_read_state'}
CALENDAR_DELETES = {'calendarDelete': 'delete_calendar_event', 'calendarTaskDelete': 'delete_task'}
CALENDAR_BASE = ('calendarDetails', 'calendarWrite', 'calendarTaskRead', 'calendarTaskWrite')
VOID_ELEMENTS = frozenset('area base br col embed hr img input link meta param source track wbr'.split())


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


def open_inbox_review(reader, account, *, first=False):
    pages = []

    class CapturedConsent(forms.RenderedConsent):
        def __init__(self, page):
            super().__init__(page)
            pages.append(page)

    with patch.object(forms, 'RenderedConsent', CapturedConsent):
        with patch.object(mail, 'MailConsent', CapturedConsent):
            review = forms.open_review(reader, account, first=first)
    require(len(pages) == 1, 'expected one consent page from authorization')
    ConsentPage(pages[0]).assert_allow_screen()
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


def check_list_only(reader, session):
    reader.check_tools(session.access, mail.LIST)
    reference = reader.list_message(session.access, mail.HOLDER)
    reader.denied_body(session.access, reference)


def check_full_inbox(reader, session, account):
    reader.check_tools(session.access, FULL_TOOLS)
    reference = reader.list_message(session.access, account)
    reader.message_body(session.access, reference, account)


def exercise_inbox(stage, work):
    with phase('Prepare migrated mailbox fixture'):
        runtime, reader = mail.install_runtime(work, stage, legacy=True, search=True, read_state=True)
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
                check_list_only(reader, reader.refresh(original))
                check_list_only(reader, reader.refresh(narrow))
                check_full_inbox(reader, reader.refresh(expanded), mail.HOLDER)
                check_full_inbox(reader, reader.refresh(additional), mail.BOB)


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
        for case, exercise in (('mailbox', exercise_inbox), ('calendar', exercise_calendar)):
            with phase(case), TemporaryDirectory(prefix='ponconsent-', dir=options.scratch_root) as directory:
                exercise(options.candidate, Path(directory))
    except ConsentCheckFailed as failure:
        print(f'Installed consent failed — {failure}', file=sys.stderr)
        return 1
    print('Installed consent passed for migrated mailboxes and calendar deletion choices.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
