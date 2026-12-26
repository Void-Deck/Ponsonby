#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Replay an original-calendar appointment request across an app password replacement."""

from argparse import ArgumentParser
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

import account_calendar as calendar
from account_calendar_peers import CalendarWriterPeers, OWN_CALENDAR, calendar_row
from live_change_peers import collection_for
from live_holder_changes import HOLDER_CALENDAR, configure_original_calendar, write_policy
import mailbox_consent as mail
from mailbox_peers import HOLDER, HOLDER_REPLACEMENT
from oauth_diagnostics import exchange_rendered_approval
from protocol import RehearsalError, require
import reconnect_forms as forms
from renewable_access import INTERACTIVE, require_renewable

TITLE = 'Fictional appointment with a stable save request'
WINDOW = {'start': '2030-07-02T14:00:00Z', 'end': '2030-07-02T15:00:00Z'}
SAVE = {**WINDOW, 'title': TITLE, 'requestId': '4c2b54e8-c06c-4c62-8f3c-59ecef563ed7'}


class OriginalAppointmentPeers(CalendarWriterPeers):
    managed_address = HOLDER.address

    def __init__(self, context):
        super().__init__(context)
        self.created = collection_for(HOLDER.address)
        self.private = True

    def managed_row(self, address):
        return calendar_row(self.created, address, HOLDER_CALENDAR[1], privileges=self.managed_privileges)


def configure_original_writes(runtime, stage):
    configure_original_calendar(runtime, stage)
    configuration = runtime.install.data / 'config'
    legacy = configuration / 'calendar.json'
    policy = json.loads(legacy.read_bytes())
    policy['policy']['write'] = True
    legacy.unlink()
    write_policy(configuration, legacy.name, policy)
    store = json.loads((configuration / 'stock-tasks.json').read_bytes())['claimStorage']['storeId']
    calendar.configure(runtime, {**calendar.PROFILE, 'write': True, 'storeId': store})


def open_appointment_review(reader):
    peers = reader.peers
    start = len(peers.events)
    checked_events = peers.checked_events
    calendar_metadata = {'dav-home', 'dav-choice'}

    def oauth_events(since):
        return [event for event in checked_events(since) if event[0] not in calendar_metadata]

    with patch.object(peers, 'checked_events', oauth_events):
        review = forms.open_interactive_review(reader, HOLDER)
    events = checked_events(start)
    require(any(verb in calendar_metadata for verb, _ in events)
            and all(address == HOLDER.address for _, address in events),
            'the initial review did not verify the original mailbox’s own calendar metadata')
    return review


def approve_calendar_write(reader, *, replace_password=False):
    review = open_appointment_review(reader)
    if replace_password:
        reader.peers.accounts[HOLDER.address] = HOLDER._replace(password=HOLDER_REPLACEMENT)
        review = forms.discover(reader, review, {'password': HOLDER_REPLACEMENT, 'replacePassword': True})
    picker = review.controls.form.control('calendarChoice', 'select')
    choices = [option.value for option in picker.options
               if not option.disabled and ' '.join(option.text.split()) == HOLDER_CALENDAR[1]]
    require(len(choices) == 1 and choices[0], 'approval did not offer the same original calendar')
    require(calendar.checkbox_offered(review.controls, 'calendarWrite'),
            'the selected original calendar did not offer appointment writing')
    tokens = exchange_rendered_approval(reader, review, {
        'listing': True, 'renew': True, 'calendarChoice': choices[0], 'calendarDetails': True, 'calendarWrite': True,
    })
    require(tokens.get('scope') == INTERACTIVE, 'calendar consent changed interactive authorization scope')
    session = require_renewable(tokens, 'original appointment write approval')
    tools = reader.rpc(session.access, 'tools/list').get('tools', [])
    require(any(tool.get('name') == 'save_calendar_event' for tool in tools),
            'the issued session cannot save appointments on the selected calendar')
    return session


def exercise(stage, work):
    runtime, reader = mail.install_runtime(work, stage, legacy=True, peer_type=OriginalAppointmentPeers)
    require(runtime.installed(stage, 'enable-multi-mailbox').get('status') == 'multi-mailbox-enabled',
            'could not activate the original mailbox fixture')
    configure_original_writes(runtime, stage)
    peers = reader.peers
    with peers.serve(runtime.relay), runtime.listening(stage):
        old = approve_calendar_write(reader)
        result = reader.call_json(old, 'save_calendar_event', SAVE)
        require(result.get('status') == 'saved', 'initial appointment save failed')
        calendar.item_revision(result.get('event'), TITLE)
        require(len(peers.members) == 1, 'initial save did not create exactly one appointment')
        saved = peers.members.copy()

        updated = approve_calendar_write(reader, replace_password=True)
        reader.expect_revoked(old)
        replay = reader.call_json(updated, 'save_calendar_event', SAVE)
        require(replay.get('status') == 'saved', 'the authorized appointment request could not be replayed')
        calendar.item_revision(replay.get('event'), TITLE)
        writes = [event for event in peers.checked_events(0) if event[0].startswith('dav-save-')]
        require(writes == [('dav-save-VEVENT', HOLDER.address)] and peers.members == saved,
                'replaying the request ID created or changed a provider appointment')
        listed = reader.call_json(updated, calendar.LIST_EVENTS, WINDOW)
        require(listed.get('status') == 'listed' and len(listed.get('events', [])) == 1,
                'the new session did not see exactly one saved appointment on the original calendar')
        calendar.item_revision(listed['events'][0], TITLE)
    print('PASS replay across password replacement preserved one original-calendar appointment', flush=True)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('--candidate', type=mail.binary_path, required=True)
    parser.add_argument('--scratch-root', default=Path('/tmp').resolve(), type=Path)
    options = parser.parse_args()
    if os.geteuid() == 0:
        parser.error('Run the installed calendar journey as an unprivileged account')
    scratch = options.scratch_root
    if not scratch.is_absolute() or scratch.resolve() != scratch or not scratch.is_dir():
        parser.error('--scratch-root must be an existing canonical absolute directory')
    os.umask(0o077)
    try:
        with patch.dict(OWN_CALENDAR, {HOLDER.address: HOLDER_CALENDAR}), \
                TemporaryDirectory(prefix='pnreplay-', dir=scratch) as work:
            exercise(options.candidate, Path(work))
    except (RehearsalError, forms.JourneyFailure) as failure:
        parser.exit(1, f'Installed appointment replay failed — {failure}\n')
    except Exception as failure:
        parser.exit(1, f'Installed appointment replay fixture failed ({type(failure).__name__})\n')


if __name__ == '__main__':
    main()
