# SPDX-License-Identifier: AGPL-3.0-only
"""Fictional SOGo calendar homes for the installed account-consent test."""

from contextlib import contextmanager
from dataclasses import dataclass
from hmac import compare_digest
import re
from urllib.parse import quote
from xml.etree import ElementTree
from xml.sax.saxutils import escape

from mailbox_peers import ALICE, BOB, MailboxPeers
from protocol import RequestLineClosed, basic, require

OWN_CALENDAR = {
    ALICE.address: ("alice-calendar", "Fictional Alice compass calendar"),
    BOB.address: ("bob-calendar", "Fictional Bob telescope calendar"),
}
FOREIGN_TITLE = "Fictional foreign calendar must be withheld"
DAV = "{DAV:}"
CALDAV = "{urn:ietf:params:xml:ns:caldav}"
INVERSE = "{urn:inverse:params:xml:ns:inverse-dav}"
READ = "<d:privilege><d:read/></d:privilege>"
BIND = "<d:privilege><d:bind/></d:privilege>"
SOURCE_ABSENT = ("<d:propstat><d:prop><cs:source/></d:prop>"
                 "<d:status>HTTP/1.1 404 Not Found</d:status></d:propstat>")


def principal(address):
    return f"/SOGo/dav/{quote(address, safe='')}/"


def home(address):
    return principal(address) + "Calendar/"


def identities(address):
    owner = f"<d:href>{principal(address)}</d:href>"
    return (f"<d:owner>{owner}</d:owner><d:current-user-principal>{owner}</d:current-user-principal>"
            f"<d:principal-URL>{owner}</d:principal-URL>"
            f"<c:calendar-home-set><d:href>{home(address)}</d:href></c:calendar-home-set>")


def row(path, properties, extra=""):
    return (f"<d:response><d:href>{escape(path)}</d:href><d:propstat><d:prop>{properties}</d:prop>"
            f"<d:status>HTTP/1.1 200 OK</d:status></d:propstat>{extra}</d:response>")


def home_row(address, privileges=READ):
    return row(home(address), identities(address) + "<d:resourcetype><d:collection/></d:resourcetype>"
               f"<d:current-user-privilege-set>{privileges}</d:current-user-privilege-set>")


def calendar_row(path, address, title, *, mixed=False, privileges=READ):
    protocol = "<d:privilege><d:read-current-user-privilege-set/></d:privilege>"
    owner = f"<d:href>{principal(address)}</d:href>"
    acl = (f"<d:ace><d:principal>{owner}</d:principal><d:grant>{privileges}</d:grant></d:ace>"
           f"<d:ace><d:principal><d:authenticated/></d:principal><d:grant>{READ}{protocol}</d:grant></d:ace>")
    components = "<c:comp name='VEVENT'/>" + ("<c:comp name='VTODO'/>" if mixed else "")
    properties = (
        identities(address) + "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype>"
        f"<d:current-user-privilege-set>{privileges}</d:current-user-privilege-set>"
        f"<d:acl>{acl}</d:acl><d:displayname>{escape(title)}</d:displayname>"
        f"<d:resource-id>urn:fixture:{escape(path)}</d:resource-id>"
        f"<c:supported-calendar-component-set>{components}</c:supported-calendar-component-set>"
        "<c:schedule-calendar-transp><c:transparent/></c:schedule-calendar-transp>"
        "<i:calendar-show-alarms>true</i:calendar-show-alarms>"
        "<i:notify-on-personal-modifications>false</i:notify-on-personal-modifications>"
        "<i:notify-on-external-modifications>false</i:notify-on-external-modifications>"
        "<i:notify-user-on-personal-modifications>false</i:notify-user-on-personal-modifications>"
    )
    return row(path, properties, SOURCE_ABSENT)


class FirstLine:
    def __init__(self, first, stream):
        self.first = first
        self.stream = stream

    def __enter__(self):
        return self

    def __exit__(self, *exception):
        pass

    def readline(self, maximum):
        if self.first is None:
            return self.stream.readline(maximum)
        result, self.first = self.first, None
        return result

    def read(self, length):
        return self.stream.read(length)


class OAuthConnection:
    def __init__(self, tls, first, stream):
        self.tls = tls
        self.stream = FirstLine(first, stream)

    def makefile(self, mode):
        require(mode == "rb", "unexpected synthetic OAuth fixture stream mode")
        return self.stream

    def sendall(self, response):
        self.tls.sendall(response)


class CalendarPeers(MailboxPeers):
    appointment_privileges = READ

    def __init__(self, context):
        super().__init__(context)
        self.event_reader = None

    @contextmanager
    def event_read(self, account):
        require(self.event_reader is None, "overlapping synthetic appointment reads")
        self.event_reader = account.address
        try:
            yield
        finally:
            self.event_reader = None

    def https(self, tls):
        with tls.makefile("rb") as stream:
            self.exchange_phase("https-request-line")
            line = stream.readline(2049)
            if not line:
                raise RequestLineClosed("synthetic HTTPS connection closed before its request line")
            if line.startswith((b"GET /oauth/", b"POST /oauth/")):
                self.exchange_phase("oauth")
                super().https(OAuthConnection(tls, line, stream))
            else:
                self.dav(tls, line, stream)

    def dav(self, tls, line, stream):
        self.exchange_phase("dav-request-line")
        require(line.isascii() and line.endswith(b"\r\n"), "malformed synthetic DAV request line")
        words = line.decode("ascii").split()
        require(len(words) == 3 and words[2] == "HTTP/1.1", "malformed synthetic DAV request line")
        method, path, _ = words
        operation = {
            "REPORT": "dav-report",
            "PROPFIND": "dav-properties",
            "GET": "dav-member-read",
            "HEAD": "dav-member-read",
            "PUT": "dav-member-write",
            "DELETE": "dav-member-write",
        }.get(method, "dav")
        self.exchange_phase(f"{operation}-request")
        headers = {}
        for _ in range(30):
            line = stream.readline(4097)
            if line == b"\r\n":
                break
            require(line.endswith(b"\r\n") and b":" in line, "unframed synthetic CalDAV headers")
            key, value = line.decode("ascii").split(":", 1)
            require(key.lower() not in headers, "duplicate synthetic CalDAV header")
            headers[key.lower()] = value.strip()
        else:
            require(False, "too many synthetic CalDAV headers")
        length = int(headers.get("content-length", "0"))
        require(0 <= length <= 8192, "oversized CalDAV request body")
        body = stream.read(length)
        account = self.dav_account(headers.get("authorization", ""))
        self.exchange_phase(f"{operation}-response")
        if account is None:
            tls.sendall(b'HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm="fixture"\r\n'
                        b'Content-Length: 0\r\nConnection: close\r\n\r\n')
            return
        if method in {"GET", "HEAD", "PUT", "DELETE"}:
            self.respond_member(tls, method, path, headers, body, account.address)
            return
        require(length > 0, "missing CalDAV property or report request")
        try:
            query = ElementTree.fromstring(body)
        except ElementTree.ParseError:
            require(False, "CalDAV consent did not send a valid property request")
        self.respond(tls, method, path, headers, query, account.address)

    def dav_account(self, authorization):
        account = next((account for account in self.accounts.values()
                        if compare_digest(authorization, basic(account.address, account.password))), None)
        require(account is not None and account.address in OWN_CALENDAR,
                "CalDAV did not authenticate with the signed-in mailbox's fixture app password")
        return account

    def respond_member(self, tls, method, path, headers, body, address):
        require(False, "unexpected member operation at a synthetic calendar without writes")

    @staticmethod
    def require_metadata(query):
        require(query.tag == DAV + "propfind" and query.find(DAV + "prop") is not None and
                not any(element.tag in {DAV + "allprop", DAV + "propname", CALDAV + "calendar-data"}
                        for element in query.iter()), "CalDAV consent did not limit discovery to metadata")

    @staticmethod
    def require_calendar_query(query, component, requested):
        properties = query.find(DAV + "prop")
        calendar = query.find(f"{CALDAV}filter/{CALDAV}comp-filter")
        require(query.tag == CALDAV + "calendar-query" and properties is not None and
                [node.tag for node in properties].count(DAV + "getetag") == 1 and
                {node.tag for node in properties} == requested and len(properties) == len(requested) and
                calendar is not None and calendar.get("name") == "VCALENDAR" and len(calendar) == 1 and
                calendar[0].tag == CALDAV + "comp-filter" and calendar[0].get("name") == component and
                not any(element.tag in {DAV + "allprop", DAV + "propname"} for element in query.iter()),
                f"synthetic {component} report requested unexpected data")

    def respond(self, tls, method, path, headers, query, address):
        folder, title = OWN_CALENDAR[address]
        collection = home(address) + folder + "/"
        depth = headers.get("depth")
        if method == "REPORT":
            require(address == self.event_reader and path == collection and depth == "1",
                    "appointment read contacted the wrong collection or ran outside the approved read")
            self.require_calendar_query(query, "VEVENT", {DAV + "getetag", CALDAV + "calendar-data"})
            self.events.append(("dav-appointments", address))
            self.multistatus(tls, ())
            return
        require(method == "PROPFIND", "calendar consent requested content or attempted a provider write")
        self.require_metadata(query)
        if depth == "1":
            if path == collection:
                require(address == self.event_reader and len(query.find(DAV + "prop")) == 1 and
                        query.find(f"{DAV}prop/{DAV}getetag") is not None,
                        "appointment inventory asked for data outside the approved read")
                self.events.append(("dav-appointment-inventory", address))
                self.multistatus(tls, (row(collection, "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype>"),))
                return
            require(path == home(address), "CalDAV discovery crossed mailbox scope")
            foreign = BOB.address if address == ALICE.address else ALICE.address
            rows = (home_row(address), calendar_row(collection, address, title, privileges=self.appointment_privileges),
                    calendar_row(path + "foreign/", foreign, FOREIGN_TITLE))
            self.events.append(("dav-home", address))
        else:
            require(depth == "0" and path == collection, "CalDAV checked a collection outside the approved mailbox")
            rows = (calendar_row(collection, address, title, privileges=self.appointment_privileges),)
            self.events.append(("dav-choice", address))
        self.multistatus(tls, rows)

    @staticmethod
    def multistatus(tls, rows):
        data = ("<d:multistatus xmlns:d='DAV:' xmlns:c='urn:ietf:params:xml:ns:caldav' "
                "xmlns:cs='http://calendarserver.org/ns/' xmlns:i='urn:inverse:params:xml:ns:inverse-dav'>"
                + "".join(rows) + "</d:multistatus>").encode("ascii")
        tls.sendall(b"HTTP/1.1 207 Multi-Status\r\nContent-Type: application/xml\r\nConnection: close\r\n"
                    + f"Content-Length: {len(data)}\r\n\r\n".encode("ascii") + data)


class TaskCalendarPeers(CalendarPeers):
    existing_appointments = False
    managed_address = ALICE.address
    managed_privileges = READ + BIND

    def __init__(self, context):
        super().__init__(context)
        self.proposed = None
        self.created = None
        self.checked_new_child = False
        self.default_acl_set = False
        self.private = False

    def respond(self, tls, method, path, headers, query, address):
        if address != self.managed_address:
            super().respond(tls, method, path, headers, query, address)
            return
        if self.existing_appointments and path == home(address) + OWN_CALENDAR[address][0] + "/":
            super().respond(tls, method, path, headers, query, address)
            return
        if method == "PROPFIND":
            if self.private and path == self.created and headers.get("depth") == "1":
                self.require_metadata(query)
                properties = query.find(DAV + "prop")
                require(len(properties) == 1 and properties[0].tag == DAV + "getetag",
                        "task collection inventory requested unexpected data")
                self.events.append(("dav-task-inventory", address))
                self.multistatus(tls, (self.managed_row(address),))
                return
            self.probe(tls, path, headers.get("depth"), query, address)
            return
        if method == "MKCALENDAR":
            name = query.find(".//" + DAV + "displayname")
            require(self.created is None and self.proposed == path and
                    headers.get("if-none-match") == "*" and query.tag == CALDAV + "mkcalendar" and
                    name is not None and name.text == "Ponsonby", "calendar creation was not restricted to a fresh child")
            self.created = path
            self.events.append(("dav-create", address))
            self.empty(tls, "201 Created")
            return
        require(self.created == path and "/Calendar/" in path,
                "calendar provisioning attempted a different account or collection")
        if method == "REPORT" and query.tag == CALDAV + "calendar-query":
            require(self.private and headers.get("depth") == "1",
                    "task membership was checked against a nonprivate collection")
            component = query.find(f"{CALDAV}filter/{CALDAV}comp-filter/{CALDAV}comp-filter")
            kind = None if component is None else component.get("name")
            require(kind in {"VEVENT", "VTODO"}, "task inventory requested unexpected component data")
            self.require_calendar_query(query, kind, {DAV + "getetag"})
            self.events.append(("dav-task-membership" if kind == "VTODO" else "dav-event-membership", address))
            self.multistatus(tls, ())
            return
        if method == "REPORT":
            roles = query.find(INVERSE + "set-roles")
            require(self.checked_new_child and not self.default_acl_set and
                    query.tag == INVERSE + "acl-query" and roles is not None and roles.get("user") == "<default>" and
                    any(element.tag == INVERSE + "None" or element.text == "None" for element in roles),
                    "calendar provisioning did not remove the default ACL role")
            self.default_acl_set = True
            self.events.append(("dav-acl", address))
            self.empty(tls, "204 No Content")
            return
        require(method == "PROPPATCH" and self.default_acl_set and not self.private,
                "calendar provisioning attempted an unexpected write")
        settings = query.find(f"{DAV}set/{DAV}prop")
        require(query.tag == DAV + "propertyupdate" and settings is not None,
                "calendar provisioning did not use a property update")
        alarms = "calendar-show-alarms"
        notifications = ("notify-on-personal-modifications", "notify-on-external-modifications",
                         "notify-user-on-personal-modifications")
        transparency = settings.find(f"{CALDAV}schedule-calendar-transp/{CALDAV}transparent")
        require(transparency is not None and settings.findtext(INVERSE + alarms) == "true" and
                all(settings.findtext(INVERSE + key) == "false" for key in notifications),
                "calendar provisioning did not request the private calendar settings")
        self.private = True
        self.events.append(("dav-settings", address))
        properties = "<c:schedule-calendar-transp/>" + "".join(f"<i:{key}/>" for key in (alarms, *notifications))
        self.multistatus(tls, (row(path, properties),))

    @staticmethod
    def is_proposed_child(path, address):
        if not path.startswith(home(address)):
            return False
        child = path.removeprefix(home(address))
        return re.fullmatch(r"[A-Za-z0-9_-]+/?", child) is not None

    def probe(self, tls, path, depth, query, address):
        self.require_metadata(query)
        if depth == "1":
            require(path == home(address), "task calendar discovery crossed mailbox scope")
            unconfirmed = calendar_row(path + "old-mixed/", address, "Unconfirmed mixed calendar", mixed=True)
            rows = [home_row(address, READ + BIND), unconfirmed]
            if self.existing_appointments:
                name, title = OWN_CALENDAR[address]
                rows.append(calendar_row(path + name + "/", address, title, privileges=self.appointment_privileges))
            if self.private:
                rows.append(self.managed_row(address))
            self.events.append(("dav-home", address))
            self.multistatus(tls, rows)
        elif depth == "0" and self.created == path:
            self.checked_new_child = True
            self.events.append(("dav-choice", address))
            self.multistatus(tls, (self.managed_row(address),))
        else:
            require(depth == "0" and self.created is None and self.is_proposed_child(path, address),
                    "calendar provisioning probed a different account or collection")
            self.proposed = path
            self.events.append(("dav-fresh-child", address))
            self.empty(tls, "404 Not Found")

    def managed_row(self, address):
        return calendar_row(self.created, address, "Ponsonby", mixed=True, privileges=self.managed_privileges)

    @staticmethod
    def empty(tls, status):
        tls.sendall(f"HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".encode("ascii"))


class AppointmentsAndTasksPeers(TaskCalendarPeers):
    existing_appointments = True
    appointment_privileges = READ + BIND


@dataclass(frozen=True)
class CalendarMember:
    kind: str
    uid: str
    body: bytes
    etag: str

    def row(self, path, *, with_content):
        content = f"<c:calendar-data>{escape(self.body.decode('ascii'))}</c:calendar-data>" if with_content else ""
        return row(path, f"<d:getetag>{escape(self.etag)}</d:getetag>{content}")


class CalendarWriterPeers(TaskCalendarPeers):
    managed_address = BOB.address
    appointment_privileges = READ + BIND
    managed_privileges = READ + BIND + "".join(
        f"<d:privilege><d:{name}/></d:privilege>" for name in ("write", "write-content", "write-properties", "unbind")
    )

    def __init__(self, context):
        super().__init__(context)
        self.members = {}
        self.deleted = {}
        self.version = 0

    def respond(self, tls, method, path, headers, query, address):
        deleted_record = path in self.deleted and path not in self.members
        if address == self.managed_address and method == "PROPFIND" and headers.get("depth") == "0" and deleted_record:
            self.require_metadata(query)
            self.events.append(("dav-absent-" + self.deleted[path], address))
            self.empty(tls, "404 Not Found")
            return
        if not self.private or address != self.managed_address or path != self.created:
            super().respond(tls, method, path, headers, query, address)
            return
        if method == "REPORT" and query.tag == CALDAV + "calendar-query":
            component = query.find(f"{CALDAV}filter/{CALDAV}comp-filter/{CALDAV}comp-filter")
            kind = None if component is None else component.get("name")
            require(kind in {"VEVENT", "VTODO"} and headers.get("depth") == "1", "unexpected mutable calendar query")
            content = query.find(f"{DAV}prop/{CALDAV}calendar-data") is not None
            properties = {DAV + "getetag", CALDAV + "calendar-data"} if content else {DAV + "getetag"}
            self.require_calendar_query(query, kind, properties)
            match = component.find(f"{CALDAV}prop-filter/{CALDAV}text-match")
            self.multistatus(tls, [member.row(target, with_content=content) for target, member in self.members.items()
                                   if member.kind == kind and (match is None or match.text == member.uid)])
            self.events.append(("dav-report-" + kind, address))
            return
        if method == "PROPFIND" and headers.get("depth") == "1":
            self.require_metadata(query)
            require(len(query.find(DAV + "prop")) == 1 and query.find(f"{DAV}prop/{DAV}getetag") is not None,
                    "mutable calendar inventory requested member data")
            self.multistatus(tls, [self.managed_row(address),
                                   *(member.row(target, with_content=False) for target, member in self.members.items())])
            return
        super().respond(tls, method, path, headers, query, address)

    def respond_member(self, tls, method, path, headers, body, address):
        require(address == self.managed_address and self.private and path.startswith(self.created) and
                re.fullmatch(r"[a-zA-Z0-9_-]+\.ics", path.removeprefix(self.created)) is not None,
                "mutation reached a different account or collection")
        previous = self.members.get(path)
        if method in {"GET", "HEAD"}:
            require(not body, "calendar read had an unexpected body")
            if previous is None:
                if path in self.deleted:
                    self.events.append(("dav-absent-" + self.deleted[path], address))
                self.empty(tls, "404 Not Found")
            else:
                self.member_response(tls, "200 OK", previous.etag, previous.body if method == "GET" else b"")
            return
        if method == "DELETE":
            require(not body and previous is not None and headers.get("if-match") == previous.etag,
                    "calendar deletion did not use the current exact ETag")
            del self.members[path]
            self.deleted[path] = previous.kind
            self.events.append(("dav-delete-" + previous.kind, address))
            self.empty(tls, "204 No Content")
            return
        require((previous is None and headers.get("if-none-match") == "*") or
                (previous is not None and headers.get("if-match") == previous.etag),
                "calendar save was not conditional on the exact resource revision")
        lines = body.decode("ascii").splitlines()
        components = [name for name in ("VEVENT", "VTODO") if "BEGIN:" + name in lines]
        uids = [line.removeprefix("UID:") for line in lines if line.startswith("UID:")]
        require(len(components) == 1 and len(uids) == 1 and uids[0], "calendar save had no single native member")
        kind, = components
        uid, = uids
        self.version += 1
        etag = f'"fictional-member-{self.version}"'
        member = CalendarMember(kind, uid, body, etag)
        self.members[path] = member
        self.events.append(("dav-save-" + kind, address))
        self.member_response(tls, "201 Created" if previous is None else "204 No Content", etag, b"")

    @staticmethod
    def member_response(tls, status, etag, body):
        tls.sendall((f"HTTP/1.1 {status}\r\nETag: {etag}\r\nConnection: close\r\n"
                     f"Content-Type: text/calendar\r\nContent-Length: {len(body)}\r\n\r\n").encode("ascii") + body)
