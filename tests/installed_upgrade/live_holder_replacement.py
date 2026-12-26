#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Check an original calendar subscription through a provider outage after password replacement."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parent
sys.path[:0] = [str(SOURCE), str(SOURCE.parent)]

import event_trial as trial
from live_change_peers import ChangePeers, OWN_CALENDAR, PRIVATE_LOCATION, PRIVATE_NOTE, appointment, collection_for
import live_changes as changes
import live_events as live
from live_holder_changes import HOLDER_CALENDAR, configure_original_calendar, grant_original, open_original_review
import mailbox_consent as mail
from mailbox_peers import HOLDER, HOLDER_REPLACEMENT
from oauth_diagnostics import exchange_rendered_approval
from protocol import RehearsalError, require
import reconnect_forms as forms
from renewable_access import INTERACTIVE, require_renewable


class OutagePeers(ChangePeers):
    def __init__(self, context):
        super().__init__(context)
        self.inventory_unavailable = Event()

    def respond(self, tls, method, path, headers, query, address):
        if (self.inventory_unavailable.is_set() and address == HOLDER.address and method == 'PROPFIND'
                and path == collection_for(address) and headers.get('depth') == '1'):
            self.require_metadata(query)
            self.empty(tls, '503 Service Unavailable')
            self.events.append(('calendar-inventory-unavailable', address))
            return
        super().respond(tls, method, path, headers, query, address)


def replace_and_approve(reader):
    review, _ = open_original_review(reader)
    reader.peers.accounts[HOLDER.address] = HOLDER._replace(password=HOLDER_REPLACEMENT)
    prepared = forms.discover(reader, review, {'password': HOLDER_REPLACEMENT, 'replacePassword': True})
    picker = prepared.controls.form.control('calendarChoice', 'select')
    offered = [option.value for option in picker.options
               if not option.disabled and ' '.join(option.text.split()) == HOLDER_CALENDAR[1]]
    require(len(offered) == 1 and offered[0], 'the replacement must rediscover the original calendar')
    tokens = exchange_rendered_approval(reader, prepared, {
        'listing': True, 'renew': True, 'calendarChoice': offered[0], 'calendarDetails': True,
        changes.APPOINTMENT_OPT_IN: True,
    })
    require(tokens.get('scope') == INTERACTIVE, 'replacement changed the approved interactive scope')
    return require_renewable(tokens, 'original calendar approval after password replacement')


def exercise(stage, work):
    runtime, reader = mail.install_runtime(work, stage, legacy=True, peer_type=OutagePeers)
    require(runtime.installed(stage, 'enable-multi-mailbox').get('status') == 'multi-mailbox-enabled',
            'could not activate the migrated calendar fixture')
    configure_original_calendar(runtime, stage)
    peers = reader.peers
    path = collection_for(HOLDER.address)
    baseline = appointment('fixture-replacement-baseline@example.invalid', 'replacement-baseline',
                           'Fictional appointment before outage')
    peers.members[path + 'baseline.ics'] = baseline
    notify = work / 'notify'
    with peers.serve(runtime.relay), live.notify_peer(notify) as listener, ThreadPoolExecutor(1) as worker:
        listener.settimeout(changes.POLL_DEADLINE)
        with patch.dict(os.environ, {trial.TRIAL_ENV: str(notify)}), runtime.listening(stage):
            previous = grant_original(reader, notify=False)
            session = replace_and_approve(reader)
            client = trial.TrialClient(reader, previous, session)
            changes.require_discovery(client, session, {changes.APPOINTMENT})
            request = changes.parameters(changes.APPOINTMENT, 'migrated-holder-after-replacement')
            since = len(peers.events)
            receipt = live.subscribe(client, worker, listener, session, request)
            changes.wait_for_reads(peers, listener, since, {
                ('changes-inventory', HOLDER.address), ('changes-report-VEVENT', HOLDER.address),
            }, 'new subscription baseline after password replacement')

            since = len(peers.events)
            peers.inventory_unavailable.set()
            try:
                changes.wait_for_reads(peers, listener, since, {
                    ('calendar-inventory-unavailable', HOLDER.address),
                }, 'unavailable original calendar poll')
                title = 'Fictional appointment added during the outage'
                added = appointment('fixture-replacement-added@example.invalid', 'replacement-added', title)
                added_path = path + 'added.ics'
                peers.members[added_path] = added
            finally:
                peers.inventory_unavailable.clear()

            private = (HOLDER.address, HOLDER.password, HOLDER_REPLACEMENT, trial.SECRET, title,
                       added.uid, added_path, PRIVATE_LOCATION, PRIVATE_NOTE, baseline.uid)
            notice = changes.receive_change(listener, request, receipt, 'added', private)
            changes.open_change(reader, session, notice, title)
            live.unsubscribe(client, session, request)
    print('PASS migrated calendar subscription delivered the next appointment after a transient outage', flush=True)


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
                TemporaryDirectory(prefix='pnchange-', dir=scratch) as work:
            exercise(options.candidate, Path(work))
    except (RehearsalError, forms.JourneyFailure) as failure:
        parser.exit(1, f'Installed migrated calendar outage failed — {failure}\n')
    except Exception as failure:
        parser.exit(1, f'Installed migrated calendar outage fixture failed ({type(failure).__name__})\n')


if __name__ == '__main__':
    main()
