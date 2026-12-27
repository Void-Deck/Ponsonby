# SPDX-License-Identifier: AGPL-3.0-only
"""Serve fictional CalDAV member versions to the installed change-feed journeys."""

from contextlib import contextmanager
from dataclasses import replace
from errno import EPIPE
from select import select
from threading import Event

from account_calendar_peers import (
    CALDAV, DAV, OWN_CALENDAR, CalendarMember, CalendarWriterPeers, home, home_row, row,
)
from mailbox_peers import BOB
from protocol import require

PRIVATE_LOCATION = "Fictional sealed atrium"
PRIVATE_NOTE = "Fictional instructions to store the spare telescope"
PRIVATE_UID = "unmanaged-vtodo@example.invalid"


def collection_for(address):
    return home(address) + OWN_CALENDAR[address][0] + "/"


def appointment(uid, etag, title):
    body = "\r\n".join((
        "BEGIN:VCALENDAR", "VERSION:2.0", "BEGIN:VEVENT", f"UID:{uid}",
        "DTSTART:20910702T140000Z", "DTEND:20910702T143000Z", f"SUMMARY:{title}",
        f"LOCATION:{PRIVATE_LOCATION}", f"DESCRIPTION:{PRIVATE_NOTE}",
        "END:VEVENT", "END:VCALENDAR", "",
    ))
    return CalendarMember("VEVENT", uid, body.encode("ascii"), f'"{etag}"')


def unmanaged_task():
    body = "\r\n".join((
        "BEGIN:VCALENDAR", "VERSION:2.0", "BEGIN:VTODO", f"UID:{PRIVATE_UID}",
        "SUMMARY:Fictional task outside Ponsonby management",
        f"DESCRIPTION:{PRIVATE_NOTE}", "END:VTODO", "END:VCALENDAR", "",
    ))
    return CalendarMember("VTODO", PRIVATE_UID, body.encode("ascii"), '"unmanaged-fixture"')


def revise(member, etag, *, before="", after=""):
    body = member.body
    if before:
        require(before.encode("ascii") in body, "fixture did not contain the field being revised")
        body = body.replace(before.encode("ascii"), after.encode("ascii"))
    return replace(member, body=body, etag=f'"{etag}"')


class HeldAppointmentReport:
    """Keep one validated response unsent and observe its cancellation at shutdown."""

    def __init__(self, address):
        self.address = address
        self.reached = Event()
        self.shutdown_finished = Event()
        self.cancelled = Event()
        self.connection = None
        self.was_open = False
        self.abandoned = False

    def hold(self, peers, connection):
        lifetime = peers.reader_lifetime
        require(lifetime.phase == "running", "held report did not start while the reader was running")
        self.connection = connection
        self.reached.set()
        require(self.shutdown_finished.wait(12), "held appointment report did not reach the reader's stop result")
        if self.abandoned:
            return
        current = peers.reader_lifetime
        require(self.was_open and current.number == lifetime.number and current.phase == "stopped",
                "held appointment report did not span a verified shutdown of the same reader")
        peers.exchange_phase("dav-appointment-held-close")
        try:
            remaining = connection.recv(1)
        except BrokenPipeError as error:
            # TLS can report EPIPE while reading the close of the deliberately held request.
            if error.errno != EPIPE:
                raise
        else:
            require(remaining == b"", "held appointment report received more data after its reader stopped")
        self.cancelled.set()

    def abandon(self):
        # A failed rehearsal cannot use this connection as evidence of a clean stop.
        self.abandoned = True
        self.shutdown_finished.set()

    def require_open(self, timeout):
        require(self.reached.wait(timeout), "reader did not start the held appointment report")
        require(not select([self.connection], [], [], 0)[0],
                "held appointment report was already readable before reader shutdown")
        self.was_open = True


class ChangePeers(CalendarWriterPeers):
    def __init__(self, context):
        super().__init__(context)
        self.incomplete_reports = set()
        self.withheld_calendars = set()
        self.restart_report = None
        self.observed_reads = None

    @contextmanager
    def observe_calendar_reads(self):
        require(self.observed_reads is None, "a calendar observation was already active")
        reads = []
        self.observed_reads = reads

        def completed_reads():
            self.require_healthy()
            return reads.copy()

        try:
            yield completed_reads
        finally:
            self.observed_reads = None

    def respond(self, tls, method, path, headers, query, address):
        # Bind a request to the observation at dispatch, before reading its provider view.
        observed = self.observed_reads
        if (address in self.withheld_calendars and method == "PROPFIND"
                and path == home(address) and headers.get("depth") == "1"):
            self.require_metadata(query)
            self.events.append(("dav-calendar-omitted", address))
            self.multistatus(tls, (home_row(address),))
            return

        ordinary = address in OWN_CALENDAR and address != BOB.address and path == collection_for(address)
        managed = address == BOB.address and self.private and path == self.created
        depth = headers.get("depth")
        inventory = method == "PROPFIND" and depth == "1"
        if not (ordinary or managed) or not (inventory or method == "REPORT"):
            super().respond(tls, method, path, headers, query, address)
            if observed is not None and method == "PROPFIND":
                if depth == "1" and path == home(address):
                    observed.append(("dav-home", address))
            return

        # Take one provider view per DAV request. Separate requests can see different revisions.
        members = {target: member for target, member in self.members.copy().items() if target.startswith(path)}
        if inventory:
            self.require_metadata(query)
            properties = query.find(DAV + "prop")
            require(len(properties) == 1 and properties[0].tag == DAV + "getetag",
                    "calendar inventory requested member content")
            parent = row(path, "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype>")
            self.multistatus(tls, [parent, *(member.row(target, with_content=False)
                                             for target, member in members.items())])
            self.events.append(("changes-inventory", address))
            if observed is not None:
                observed.append(("changes-inventory", address))
            return

        component = query.find(f"{CALDAV}filter/{CALDAV}comp-filter/{CALDAV}comp-filter")
        kind = None if component is None else component.get("name")
        require(kind in {"VEVENT", "VTODO"} and depth == "1", "unexpected calendar change REPORT")
        require(not ordinary or kind == "VEVENT", "event-only calendar was queried for tasks")
        content = query.find(f"{DAV}prop/{CALDAV}calendar-data") is not None
        properties = {DAV + "getetag", CALDAV + "calendar-data"} if content else {DAV + "getetag"}
        self.require_calendar_query(query, kind, properties)
        match = component.find(f"{CALDAV}prop-filter/{CALDAV}text-match")
        report = self.restart_report
        if report is not None and address == report.address and kind == "VEVENT" and match is None:
            self.restart_report = None
            self.exchange_phase("dav-appointment-held-response")
            report.hold(self, tls)
            return
        if (address, kind) in self.incomplete_reports:
            body = b"<d:multistatus xmlns:d='DAV:'><d:response>"
            tls.sendall(b"HTTP/1.1 207 Multi-Status\r\nContent-Type: application/xml\r\nConnection: close\r\n"
                        + f"Content-Length: {len(body) + 100}\r\n\r\n".encode("ascii") + body)
            self.events.append((f"changes-incomplete-{kind}", address))
            if observed is not None and match is None:
                observed.append((f"changes-incomplete-{kind}", address))
            return
        self.multistatus(tls, [member.row(target, with_content=content) for target, member in members.items()
                               if member.kind == kind and (match is None or match.text == member.uid)])
        self.events.append((f"changes-report-{kind}", address))
        if observed is not None and match is None:
            observed.append((f"changes-report-{kind}", address))

    def respond_member(self, tls, method, path, headers, body, address):
        if method not in {"GET", "HEAD"}:
            super().respond_member(tls, method, path, headers, body, address)
            return
        collection = self.created if address == BOB.address else collection_for(address)
        filename = path.removeprefix(collection) if collection is not None and path.startswith(collection) else ""
        require(filename.endswith(".ics") and "/" not in filename and not body,
                "calendar member lookup escaped the signed-in account or collection")
        member = self.members.get(path)
        if member is None:
            self.empty(tls, "404 Not Found")
            return
        data = member.body if method == "GET" else b""
        self.member_response(tls, "200 OK", member.etag, data)
        self.events.append((f"changes-member-{member.kind}", address))
