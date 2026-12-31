# SPDX-License-Identifier: AGPL-3.0-only
"""Server-wide qualification for mailbox owners to use CalDAV."""

from dataclasses import dataclass
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


@dataclass(frozen=True)
class DavSettings:
    history_unlimited: bool = False
    zone: str = "UTC"

    def validate(self):
        try:
            if not self.zone.isascii() or len(self.zone) > 255:
                raise ValueError
            ZoneInfo(self.zone)
        except (ValueError, ZoneInfoNotFoundError):
            raise ValueError("Use an IANA time zone such as America/Los_Angeles.") from None

    def calendar_profile(self):
        if not self.history_unlimited:
            return None
        return {"version": 1, "zone": self.zone, "davHistoryDays": 0, "storeId": "PENDING",
                "availability": True, "details": True, "location": True, "write": True,
                "allowCreation": True, "taskRead": True, "taskWrite": True, "taskDelete": True}
