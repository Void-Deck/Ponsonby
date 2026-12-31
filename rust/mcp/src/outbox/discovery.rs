// SPDX-License-Identifier: AGPL-3.0-only

//! Read-only discovery of current managed drafts in one qualified Outbox.

mod cursor;

use std::num::NonZeroU32;

use icu_casemap::CaseMapper;
use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};

use super::{Access, Grant, Mailbox, Outbox, Reference, is_unsent, message_id, valid_request_id};
use cursor::{Cursor, CursorBinding};

const SCAN_LIMIT: usize = 32;
pub(crate) const MAX_METADATA_BYTES: usize = 8192;

pub struct DraftPageRequest<'a> {
    pub subject: Option<&'a str>,
    pub limit: Option<usize>,
    pub cursor: Option<&'a str>,
}

pub struct DraftSummary {
    pub reference: String,
    pub subject: Option<String>,
}

pub struct DraftPage {
    pub drafts: Vec<DraftSummary>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DiscoveryError {
    InvalidArguments,
    Unavailable,
    Restart,
}

/// A settled head and the root that the caller can use to open the draft.
pub struct DraftHead {
    pub root_reference: String,
    pub head: Reference,
}

/// One settled ledger UID, with identity only when it is the current head.
pub struct DraftCandidate {
    pub uid: NonZeroU32,
    pub current: Option<DraftHead>,
}

/// A tagged successful read can return no record when a UID has disappeared.
pub enum DraftMetadata {
    Missing,
    Found {
        uid: NonZeroU32,
        flags: Vec<String>,
        headers: Vec<u8>,
    },
}

impl Outbox<'_> {
    /// List managed drafts without reading their bodies or changing their flags.
    pub fn discover(
        &self,
        mailbox: &mut dyn Mailbox,
        request: DraftPageRequest<'_>,
        now: i64,
    ) -> Result<DraftPage, DiscoveryError> {
        let (page, _, _) = self.discover_verified(mailbox, request, now, "")?;
        Ok(page)
    }

    pub(crate) fn discover_verified(
        &self,
        mailbox: &mut dyn Mailbox,
        request: DraftPageRequest<'_>,
        now: i64,
        approval: &str,
    ) -> Result<(DraftPage, Grant, Vec<DraftHead>), DiscoveryError> {
        use DiscoveryError::{InvalidArguments, Restart, Unavailable};

        let query = request.subject.map(normalize_query).transpose()?;
        let limit = request.limit.unwrap_or(10);
        if !(1..=25).contains(&limit) || request.cursor.is_some_and(|text| !Cursor::has_shape(text))
        {
            return Err(InvalidArguments);
        }

        let grant = self.grant(Access::Read).ok_or(Unavailable)?;
        let binding = CursorBinding {
            key: &self.key,
            grant: &grant,
            approval,
            query: query.as_deref(),
            limit,
        };
        let (before, expires) = match request.cursor {
            Some(text) => {
                let cursor = binding.open(text, now).ok_or(Restart)?;
                (Some(cursor.before), cursor.expires)
            }
            None => (None, now.checked_add(15 * 60).ok_or(Unavailable)?),
        };

        let candidates = self
            .authority
            .discovery_heads(&grant, before, SCAN_LIMIT + 1)
            .ok_or(Unavailable)?;
        if candidates.len() > SCAN_LIMIT + 1
            || !valid_candidates(&candidates, before)
            || !self.still_authorized(&grant, Access::Read)
        {
            return Err(Unavailable);
        }

        self.select(mailbox, Access::Read).ok_or(Unavailable)?;
        let mut drafts = Vec::new();
        let mut returned = Vec::new();
        let mut next_cursor = None;
        let candidate_count = candidates.len();
        for (offset, candidate) in candidates.into_iter().take(SCAN_LIMIT).enumerate() {
            if !self.still_authorized(&grant, Access::Read) {
                return Err(Unavailable);
            }
            let uid = candidate.uid;
            if let Some(current) = candidate.current
                && let Some(subject) = self.discovery_subject(
                    &current.head,
                    mailbox.discovery_metadata(uid).ok_or(Unavailable)?,
                )?
                && query.as_deref().is_none_or(|query| {
                    subject
                        .as_deref()
                        .is_some_and(|text| subject_search_key(text).contains(query))
                })
            {
                drafts.push(DraftSummary {
                    reference: current.root_reference.clone(),
                    subject,
                });
                returned.push(current);
            }
            let examined = offset + 1;
            if drafts.len() == limit || examined == SCAN_LIMIT {
                if examined < candidate_count {
                    next_cursor = Some(
                        binding
                            .seal(Cursor {
                                before: uid,
                                expires,
                            })
                            .ok_or(Unavailable)?,
                    );
                }
                break;
            }
        }

        if !self.still_authorized(&grant, Access::Read) {
            return Err(Unavailable);
        }
        self.select(mailbox, Access::Read).ok_or(Unavailable)?;
        let heads_current = returned.iter().all(|draft| {
            self.authority.head(&grant, &draft.root_reference).as_ref() == Some(&draft.head)
        });
        if !heads_current || !self.still_authorized(&grant, Access::Read) {
            return Err(Unavailable);
        }
        Ok((
            DraftPage {
                drafts,
                next_cursor,
            },
            grant,
            returned,
        ))
    }

    fn discovery_subject(
        &self,
        head: &Reference,
        metadata: DraftMetadata,
    ) -> Result<Option<Option<String>>, DiscoveryError> {
        let DraftMetadata::Found {
            uid,
            flags,
            headers,
        } = metadata
        else {
            return Ok(None);
        };
        if uid != head.uid || headers.len() > MAX_METADATA_BYTES {
            return Err(DiscoveryError::Unavailable);
        }
        let marker = message_id(&self.marker_key, &self.scope, &head.request_id)
            .ok_or(DiscoveryError::Unavailable)?;
        let matched_subject = subject_for_marker(&headers, &marker)?;
        Ok(if is_unsent(&flags) {
            matched_subject
        } else {
            None
        })
    }
}

fn valid_candidates(candidates: &[DraftCandidate], mut before: Option<NonZeroU32>) -> bool {
    candidates.iter().enumerate().all(|(offset, candidate)| {
        let ordered = before.is_none_or(|uid| candidate.uid < uid);
        before = Some(candidate.uid);
        if !ordered || offset == SCAN_LIMIT {
            return ordered;
        }
        candidate.current.as_ref().is_none_or(|draft| {
            draft.head.uid == candidate.uid
                && draft.head.is_valid()
                && valid_request_id(&draft.root_reference)
        })
    })
}

fn disallowed(character: char) -> bool {
    character.is_control() || character.general_category() == GeneralCategory::Format
}

fn normalize_query(subject: &str) -> Result<String, DiscoveryError> {
    let query = subject.trim();
    if !(1..=128).contains(&query.chars().count()) || subject.chars().any(disallowed) {
        return Err(DiscoveryError::InvalidArguments);
    }
    Ok(subject_search_key(query))
}

fn subject_search_key(text: &str) -> String {
    let mapper = CaseMapper::new();
    text.chars().map(|ch| mapper.simple_fold(ch)).collect()
}

fn subject_for_marker(
    bytes: &[u8],
    marker: &str,
) -> Result<Option<Option<String>>, DiscoveryError> {
    use DiscoveryError::Unavailable;

    let terminated = bytes == b"\r\n" || bytes.ends_with(b"\r\n\r\n");
    if !terminated
        || bytes.split_inclusive(|byte| *byte == b'\n').any(|line| {
            !line.ends_with(b"\r\n")
                || line[..line.len() - 2]
                    .iter()
                    .any(|byte| matches!(byte, 0..=8 | 10..=31 | 127))
        })
    {
        return Err(Unavailable);
    }

    let (fields, consumed) = mailparse::parse_headers(bytes).map_err(|_| Unavailable)?;
    if consumed != bytes.len() {
        return Err(Unavailable);
    }
    let mut identity = None;
    let mut duplicate_identity = false;
    let mut subject = None;
    let mut duplicate_subject = false;
    for field in fields {
        let name = field.get_key_raw();
        if name.eq_ignore_ascii_case(b"Message-ID") {
            let value = str::from_utf8(field.get_value_raw()).map_err(|_| Unavailable)?;
            duplicate_identity |= identity
                .replace(value.trim_matches([' ', '\t']) == marker)
                .is_some();
        } else if name.eq_ignore_ascii_case(b"Subject") {
            duplicate_subject |= subject.replace(field.get_value_utf8().ok()).is_some();
        } else {
            return Err(Unavailable);
        }
    }
    if duplicate_identity || identity != Some(true) {
        return Ok(None);
    }
    let display = subject
        .flatten()
        .filter(|_| !duplicate_subject)
        .and_then(|subject| {
            let text: String = subject
                .chars()
                .filter(|&ch| !disallowed(ch))
                .take(512)
                .collect();
            (!text.trim().is_empty()).then_some(text)
        });
    Ok(Some(display))
}
