# SPDX-License-Identifier: AGPL-3.0-only
"""Limits the operator can offer on each signed-in mailbox's consent page."""

from dataclasses import dataclass
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

FIELDS = ["from", "subject", "receivedAt", "read"]
SEARCH = ["from", "subject", "receivedAt"]
FLAGS = {"preview", "search", "full_text", "read_state", "archive", "draft_read", "draft_write",
         "availability", "details", "location", "calendar_write", "create_calendar",
         "task_read", "task_write", "task_delete", "history_unlimited"}
NAMES = {"archive_path", "draft_path", "zone"}


def _folder(path):
    if (not path.isascii() or not path.isprintable() or not 0 < len(path) <= 255
            or path != path.strip() or path.startswith("\\") or any(c in path for c in "*%&")
            or path.lower() == "inbox"):
        raise ValueError("Use an exact IMAP folder path without wildcard characters.")


@dataclass(frozen=True)
class Limits:
    preview: bool = False
    search: bool = False
    full_text: bool = False
    read_state: bool = False
    archive: bool = False
    archive_path: str = "Archive"
    draft_read: bool = False
    draft_write: bool = False
    draft_path: str = "Drafts"
    availability: bool = False
    details: bool = False
    location: bool = False
    calendar_write: bool = False
    create_calendar: bool = False
    task_read: bool = False
    task_write: bool = False
    task_delete: bool = False
    history_unlimited: bool = False
    zone: str = "UTC"

    @classmethod
    def from_form(cls, form):
        return cls(**{key: True for key in FLAGS & form.keys()},
                   **{key: form[key] for key in NAMES & form.keys()})

    @property
    def needs_storage(self):
        return self.calendar_write or self.task_read

    def validate(self, listing, body):
        if (self.preview or self.search or self.full_text or self.read_state) and not listing:
            raise ValueError("Allow listing before offering previews, inbox search or read status changes.")
        if self.full_text and not body:
            raise ValueError("Allow reading message text before offering body search.")
        if self.archive:
            _folder(self.archive_path)
            if self.archive_path.lower() in {
                "outbox", "drafts", "sent", "sent items", "sent mail", "all", "all mail",
                "junk", "spam", "trash", "deleted items", "flagged", "important",
            }:
                raise ValueError("Use a dedicated archive folder.")
        if self.draft_read or self.draft_write:
            _folder(self.draft_path)
            if self.archive and self.draft_path.lower() == self.archive_path.lower():
                raise ValueError("Choose separate folders for drafts and archived messages.")
        if (self.location or self.calendar_write) and not self.details:
            raise ValueError("Allow reading appointments before offering locations or edits.")
        if self.create_calendar and not (self.calendar_write or self.task_read):
            raise ValueError("Offer appointment editing or task access before enabling calendar creation.")
        if (self.task_write and not self.task_read) or (self.task_delete and not self.task_write):
            raise ValueError("Tasks require read access before editing and edit access before deletion.")
        if self.availability or self.details or self.task_read:
            if not self.history_unlimited:
                raise ValueError("Confirm unrestricted DAV history before offering calendar or task access.")
            try:
                if not self.zone.isascii() or len(self.zone) > 255:
                    raise ValueError
                ZoneInfo(self.zone)
            except (ValueError, ZoneInfoNotFoundError):
                raise ValueError("Use an IANA time zone such as America/Los_Angeles.") from None

    def validate_first_install(self, listing, body):
        self.validate(listing, body)
        if self.task_read and not self.create_calendar:
            raise ValueError("Offer calendar creation for tasks on a fresh server.")

    def mail_policy(self):
        folders = []
        if self.archive:
            folders.append({"key": "archive", "path": self.archive_path, "listFields": FIELDS,
                            "plainTextBody": True, "searchFields": SEARCH, "fullTextSearch": True})
        drafts = [self.draft_path] if self.draft_read or self.draft_write else []
        if folders or drafts:
            return {"version": 1, "folders": folders,
                    "drafts": {"folders": drafts, "read": self.draft_read, "write": self.draft_write}}
        return None

    def calendar_policy(self):
        if not (self.availability or self.details or self.task_read):
            return None
        return {"version": 1, "zone": self.zone, "davHistoryDays": 0,
                "availability": self.availability, "details": self.details, "location": self.location,
                "write": self.calendar_write, "allowCreation": self.create_calendar,
                "taskRead": self.task_read, "taskWrite": self.task_write, "taskDelete": self.task_delete}
