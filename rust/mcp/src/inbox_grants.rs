// SPDX-License-Identifier: AGPL-3.0-only

//! INBOX permission fields of an authenticated grant snapshot.
//! Decoding does not verify storage integrity, ownership or current consent.

use std::fmt;

/// Independent choices for reading the inbox, bounded by the operator's grant.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct InboxReads {
    pub list: bool,
    pub body: bool,
}

impl InboxReads {
    pub(crate) fn offered(grants: &InboxGrants) -> Self {
        Self {
            list: grants.can_list(),
            body: grants.can_open_body(),
        }
    }

    pub(crate) fn intersect(self, other: Self) -> Self {
        Self {
            list: self.list && other.list,
            body: self.body && other.body,
        }
    }
}

// These are persisted bit values. Search and listing use different layouts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u64)]
pub enum ListField {
    From = 2,
    Subject = 4,
    ReceivedAt = 8,
    Read = 16,
    Preview = 32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u64)]
pub enum SearchField {
    From = 1,
    Subject = 2,
    Preview = 4,
    Body = 8,
    ReceivedAt = 16,
}

const ENUMERATE: u64 = 1;
const LIST_BITS: u64 = 0b11_1111;
const SEARCH_BITS: u64 = 0b1_1111;

#[derive(Clone, PartialEq, Eq)]
pub struct InboxGrants {
    body: bool,
    listing: u64,
    search: u64,
    read_state: bool,
}

impl InboxGrants {
    /// These capabilities only bound what an owner may approve. Each
    /// session derives its actual rights from the exchanged choices.
    pub(crate) fn mailbox_capabilities() -> Self {
        Self {
            body: true,
            listing: LIST_BITS,
            search: SEARCH_BITS,
            read_state: true,
        }
    }

    /// Only pass None for a field absent from an older snapshot. The storage
    /// adapter must reject malformed fields before calling this method.
    pub fn decode(
        body: bool,
        listing: Option<u64>,
        search: Option<u64>,
        read_state: Option<bool>,
    ) -> Result<Self, InvalidGrants> {
        let grants = Self {
            body,
            listing: listing.unwrap_or_default(),
            search: search.unwrap_or_default(),
            read_state: read_state.unwrap_or_default(),
        };
        if grants.listing & !LIST_BITS != 0 || grants.search & !SEARCH_BITS != 0 {
            return Err(InvalidGrants);
        }
        if !grants.can_list() && (grants.listing != 0 || grants.search != 0) {
            return Err(InvalidGrants);
        }
        if grants.searches(SearchField::Body) && !body {
            return Err(InvalidGrants);
        }
        for (search, visible) in [
            (SearchField::From, ListField::From),
            (SearchField::Subject, ListField::Subject),
            (SearchField::Preview, ListField::Preview),
            (SearchField::ReceivedAt, ListField::ReceivedAt),
        ] {
            if grants.searches(search) && !grants.lists(visible) {
                return Err(InvalidGrants);
            }
        }
        Ok(grants)
    }

    pub(crate) fn without_search(mut self) -> Self {
        self.search = 0;
        self
    }

    pub(crate) fn without_preview(mut self) -> Self {
        self.listing &= !(ListField::Preview as u64);
        self.search &= !(SearchField::Preview as u64);
        self
    }

    pub(crate) fn can_search(&self) -> bool {
        self.search != 0
    }

    pub fn can_list(&self) -> bool {
        self.listing & ENUMERATE != 0
    }

    pub fn can_open_body(&self) -> bool {
        self.body
    }

    pub fn can_change_read_state(&self) -> bool {
        self.read_state
    }

    pub fn lists(&self, field: ListField) -> bool {
        self.listing & field as u64 != 0
    }

    pub fn searches(&self, field: SearchField) -> bool {
        self.search & field as u64 != 0
    }

    pub fn masks(&self) -> (u64, u64) {
        (self.listing, self.search)
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct InvalidGrants;

impl fmt::Display for InvalidGrants {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Invalid inbox permissions.")
    }
}

impl std::error::Error for InvalidGrants {}
