// SPDX-License-Identifier: AGPL-3.0-only

//! Walk a fixed mailbox sequence window, then retrieve only granted attributes.

mod headers;
pub(super) mod search;
mod text;

use std::{collections::BTreeMap, num::NonZeroU32};

use imap_next::imap_types::{
    command::CommandBody,
    fetch::{MessageDataItem, MessageDataItemName, Section},
    flag::{Flag, FlagFetch},
    response::{Code, Data},
    sequence::SequenceSet,
};

use crate::{
    inbox_grants::ListField,
    inbox_listing::{InboxPage, InboxRow, PageRequest},
    mail_read::{MessageKey, MessageUnavailable},
    message_body::MessageBody,
    mime::Root,
};

use super::{
    Examination, ROOT_FIELDS, Reply, Session, examine_folder, header_fields,
    private_folder::{Namespace, PrivateFolder},
    same_section, stays_read_only,
};

const MAX_PAGE_SIZE: usize = 25;
const PREVIEW_BYTES: NonZeroU32 = NonZeroU32::new(4096).unwrap();
const PREVIEW_CODE_POINTS: usize = 160;
pub(super) type Identities = BTreeMap<NonZeroU32, NonZeroU32>;

// UID-bearing FLAGS updates can describe any selected message, even
// when a FETCH command requested an entirely different section or UID.
// Record each observation as it arrives, including rows preceding
// tagged completion. This does not add any rows to the requested set.
pub(super) fn observe_identity(
    inventory: &mut Identities,
    sequence: NonZeroU32,
    uid: NonZeroU32,
) -> Result<(), MessageUnavailable> {
    if let Some(prior) = inventory.get(&sequence) {
        return if *prior == uid {
            Ok(())
        } else {
            Err(MessageUnavailable)
        };
    }
    let follows_lower = inventory
        .range(..sequence)
        .next_back()
        .is_none_or(|(_, &lower)| lower < uid);
    let precedes_higher = inventory
        .range(sequence..)
        .next()
        .is_none_or(|(_, &higher)| uid < higher);
    if !follows_lower || !precedes_higher {
        return Err(MessageUnavailable);
    }
    inventory.insert(sequence, uid);
    Ok(())
}

pub(super) fn valid_limit(limit: usize) -> bool {
    (1..=MAX_PAGE_SIZE).contains(&limit)
}

pub(super) fn read_page(
    session: Session,
    request: PageRequest<'_>,
) -> Result<InboxPage, MessageUnavailable> {
    read_folder_page(
        session,
        request,
        crate::universal_search::Folder::Inbox,
        None,
        &|| true,
    )
}

pub(super) fn read_folder_page<'a>(
    session: Session,
    request: PageRequest<'_>,
    folder: crate::universal_search::Folder<'a>,
    private: Option<PrivateFolder<'a>>,
    current: &'a dyn Fn() -> bool,
) -> Result<InboxPage, MessageUnavailable> {
    let limit = u32::try_from(request.limit).map_err(|_| MessageUnavailable)?;
    let (mut inbox, mut identities) =
        SelectedMailbox::open_folder(session, folder, private, request.before, limit + 1, current)?;
    let has_more = identities.len() > request.limit;
    if has_more {
        identities.pop_first();
    }
    let messages = inbox.read_fields(&identities, request.fields)?;
    Ok(InboxPage {
        uid_validity: inbox.confirm()?,
        messages,
        has_more,
    })
}

struct SelectedMailbox<'a> {
    folder: crate::universal_search::Folder<'a>,
    private: Option<(PrivateFolder<'a>, Namespace)>,
    session: Session,
    // Search checks authority before every EXAMINE and FETCH. One logical
    // read can need several commands, including both halves of a preview.
    still_current: &'a dyn Fn() -> bool,
    epoch: NonZeroU32,
    count: u32,
    inventory: Identities,
}

impl<'a> SelectedMailbox<'a> {
    fn open_folder(
        mut session: Session,
        folder: crate::universal_search::Folder<'a>,
        private: Option<PrivateFolder<'a>>,
        before: Option<MessageKey>,
        window: u32,
        still_current: &'a dyn Fn() -> bool,
    ) -> Result<(Self, Identities), MessageUnavailable> {
        let expected_epoch = folder
            .epoch()
            .or_else(|| before.map(|position| position.uid_validity));
        let private = private
            .map(|private| {
                session.guard_private_selection();
                let namespace = private.verify(&mut session, folder, still_current)?;
                Ok((private, namespace))
            })
            .transpose()?;
        still_current().then_some(()).ok_or(MessageUnavailable)?;
        let selected = examine_folder(
            &mut session,
            folder.path(),
            expected_epoch,
            private
                .as_ref()
                .and_then(|(private, _)| private.provider_id),
            Examination::Initial,
        )?;
        let initial_count = selected.count.ok_or(MessageUnavailable)?;
        let mut mailbox = SelectedMailbox {
            folder,
            private,
            session,
            still_current,
            epoch: selected.uid_validity,
            count: initial_count,
            inventory: BTreeMap::new(),
        };

        let before = before.map(|position| position.uid);
        let last = match before {
            Some(uid) => mailbox.last_sequence_before(initial_count, uid)?,
            None => initial_count,
        };
        let identities = mailbox.inventory(last.saturating_sub(window - 1).max(1), last)?;
        if let Some(uid) = before
            && identities
                .last_key_value()
                .is_some_and(|(_, last_uid)| *last_uid >= uid)
        {
            return Err(MessageUnavailable);
        }
        Ok((mailbox, identities))
    }

    fn confirm(mut self) -> Result<u32, MessageUnavailable> {
        // An arrival may extend this snapshot. A deletion or a different epoch
        // invalidates every row and its lookahead.
        if let Some((private, namespace)) = &self.private
            && private.verify(&mut self.session, self.folder, self.still_current)? != *namespace
        {
            return Err(MessageUnavailable);
        }
        (self.still_current)()
            .then_some(())
            .ok_or(MessageUnavailable)?;
        let confirmed = examine_folder(
            &mut self.session,
            self.folder.path(),
            Some(self.epoch),
            self.private
                .as_ref()
                .and_then(|(private, _)| private.provider_id),
            Examination::AfterRead {
                minimum_count: Some(self.count),
            },
        )?;
        if confirmed.count.is_none() {
            return Err(MessageUnavailable);
        }
        if self.private.is_some() {
            self.session.require_no_pending_response()?;
        }
        Ok(self.epoch.get())
    }

    fn last_sequence_before(
        &mut self,
        count: u32,
        before: NonZeroU32,
    ) -> Result<u32, MessageUnavailable> {
        if before.get() == 1 {
            return Ok(0);
        }
        // Work in u64 so probing the largest legal sequence cannot wrap.
        let mut first = 1_u64;
        let mut last = u64::from(count);
        while first <= last {
            let middle =
                u32::try_from(first + (last - first) / 2).map_err(|_| MessageUnavailable)?;
            let uid = self
                .inventory(middle, middle)?
                .into_values()
                .next()
                .ok_or(MessageUnavailable)?;
            if uid < before {
                first = u64::from(middle) + 1;
            } else {
                last = u64::from(middle) - 1;
            }
        }
        u32::try_from(last).map_err(|_| MessageUnavailable)
    }

    fn inventory(&mut self, first: u32, last: u32) -> Result<Identities, MessageUnavailable> {
        if first > last {
            return Ok(BTreeMap::new());
        }
        let first = NonZeroU32::new(first).ok_or(MessageUnavailable)?;
        let last = NonZeroU32::new(last).ok_or(MessageUnavailable)?;
        let range = if first == last {
            SequenceSet::from(first)
        } else {
            SequenceSet::from(first..=last)
        };
        let expected = (first.get()..=last.get())
            .map(|seq| Ok((NonZeroU32::new(seq).ok_or(MessageUnavailable)?, None)))
            .collect::<Result<BTreeMap<_, _>, MessageUnavailable>>()?;
        let rows = self.fetch(range, &expected, false, &Fields::default())?;
        Ok(rows
            .into_iter()
            .map(|(sequence, row)| (sequence, row.uid))
            .collect())
    }

    fn read_fields(
        &mut self,
        identities: &Identities,
        fields: &[ListField],
    ) -> Result<Vec<InboxRow>, MessageUnavailable> {
        if identities.is_empty() {
            return Ok(Vec::new());
        }
        let mut headers = Vec::new();
        if fields.contains(&ListField::From) {
            headers.push("FROM");
        }
        if fields.contains(&ListField::Subject) {
            headers.push("SUBJECT");
        }
        let sections = if headers.is_empty() {
            None
        } else {
            Some(Section::HeaderFields(None, header_fields(&headers)?))
        };
        let details = Fields {
            section: sections.map(|section| SectionRequest {
                section,
                count: None,
            }),
            flags: fields.contains(&ListField::Read),
            date: fields.contains(&ListField::ReceivedAt),
        };
        let mut rows = if details.section.is_some() || details.flags || details.date {
            self.fetch_uids(identities, &details)?
        } else {
            BTreeMap::new()
        };
        let mut previews = if fields.contains(&ListField::Preview) {
            self.read_previews(identities)?
        } else {
            BTreeMap::new()
        };
        Ok(identities
            .iter()
            .rev()
            .map(|(sequence, uid)| {
                let mut row = InboxRow {
                    uid: uid.get(),
                    preview: previews.remove(sequence),
                    ..InboxRow::default()
                };
                if let Some(details) = rows.remove(sequence) {
                    if let Some(bytes) = details.bytes {
                        headers::populate(&bytes, &headers, &mut row);
                    }
                    row.read = details.read;
                    row.received_at = details.received_at;
                }
                row
            })
            .collect())
    }

    fn read_previews(
        &mut self,
        identities: &Identities,
    ) -> Result<BTreeMap<NonZeroU32, String>, MessageUnavailable> {
        let mime = Fields::for_section(
            Section::HeaderFields(None, header_fields(&ROOT_FIELDS)?),
            None,
        );
        let headers = self.fetch_uids(identities, &mime)?;
        let mut formats = BTreeMap::new();
        let mut eligible = Identities::new();
        for (sequence, row) in headers {
            let Some(bytes) = row.bytes else { continue };
            let Ok(Root::Single {
                format: format @ (MessageBody::Plain(_) | MessageBody::Flowed { .. }),
                has_delimiter: true,
            }) = Root::for_preview(&bytes)
            else {
                continue;
            };
            formats.insert(sequence, format);
            eligible.insert(sequence, row.uid);
        }
        if eligible.is_empty() {
            return Ok(BTreeMap::new());
        }
        let section = Fields::for_section(Section::Text(None), Some(PREVIEW_BYTES));
        let bodies = self.fetch_uids(&eligible, &section)?;
        Ok(bodies
            .into_iter()
            .filter_map(|(sequence, row)| {
                let bytes = row.bytes?;
                let truncated = bytes.len() == PREVIEW_BYTES.get() as usize;
                let text = formats
                    .get(&sequence)?
                    .decode_plain_prefix(bytes, truncated)
                    .ok()?;
                Some((sequence, text.chars().take(PREVIEW_CODE_POINTS).collect()))
            })
            .collect())
    }

    fn fetch_uids(
        &mut self,
        identities: &Identities,
        fields: &Fields,
    ) -> Result<BTreeMap<NonZeroU32, FetchRow>, MessageUnavailable> {
        let uids = identities.values().copied().collect::<Vec<_>>();
        let range = SequenceSet::try_from(uids).map_err(|_| MessageUnavailable)?;
        let expected = identities
            .iter()
            .map(|(&sequence, &uid)| (sequence, Some(uid)))
            .collect();
        self.fetch(range, &expected, true, fields)
    }

    fn fetch(
        &mut self,
        range: SequenceSet,
        expected: &BTreeMap<NonZeroU32, Option<NonZeroU32>>,
        by_uid: bool,
        fields: &Fields,
    ) -> Result<BTreeMap<NonZeroU32, FetchRow>, MessageUnavailable> {
        let command = CommandBody::fetch(range, fields.attributes(), by_uid)
            .map_err(|_| MessageUnavailable)?;
        let epoch = self.epoch;
        let mut rows = BTreeMap::new();
        (self.still_current)()
            .then_some(())
            .ok_or(MessageUnavailable)?;
        self.session.listing_fetch(command, |reply| match reply {
            Reply::Data(Data::Fetch { seq, items }) => {
                if let Some(row) =
                    fields.read_row(items, seq, &mut self.inventory, expected.get(&seq))?
                    && rows.insert(seq, row).is_some()
                {
                    return Err(MessageUnavailable);
                }
                Ok(())
            }
            Reply::Data(Data::Exists(count)) if count >= self.count => {
                self.count = count;
                Ok(())
            }
            Reply::Data(Data::Flags(_) | Data::Recent(_)) => Ok(()),
            Reply::Untagged(Some(Code::UidValidity(validity))) if validity == epoch => Ok(()),
            Reply::Untagged(code) | Reply::Complete(code) if stays_read_only(code.as_ref()) => {
                Ok(())
            }
            _ => Err(MessageUnavailable),
        })?;
        if rows.len() != expected.len() {
            return Err(MessageUnavailable);
        }
        Ok(rows)
    }
}

struct SectionRequest {
    section: Section<'static>,
    count: Option<NonZeroU32>,
}

#[derive(Default)]
struct Fields {
    section: Option<SectionRequest>,
    flags: bool,
    date: bool,
}

struct FetchRow {
    uid: NonZeroU32,
    read: Option<bool>,
    received_at: Option<String>,
    bytes: Option<Vec<u8>>,
}

impl Fields {
    fn for_section(section: Section<'static>, count: Option<NonZeroU32>) -> Self {
        Self {
            section: Some(SectionRequest { section, count }),
            ..Self::default()
        }
    }

    fn attributes(&self) -> Vec<MessageDataItemName<'static>> {
        let mut items = vec![MessageDataItemName::Uid];
        if self.flags {
            items.push(MessageDataItemName::Flags);
        }
        if self.date {
            items.push(MessageDataItemName::InternalDate);
        }
        if let Some(request) = &self.section {
            items.push(MessageDataItemName::BodyExt {
                section: Some(request.section.clone()),
                partial: request.count.map(|count| (0, count)),
                peek: true,
            });
        }
        items
    }

    fn read_row(
        &self,
        items: impl IntoIterator<Item = MessageDataItem<'static>>,
        sequence: NonZeroU32,
        inventory: &mut Identities,
        expected: Option<&Option<NonZeroU32>>,
    ) -> Result<Option<FetchRow>, MessageUnavailable> {
        let mut uid = None;
        let mut seen = None;
        let mut received_at = None;
        let mut section = None;
        for item in items {
            match item {
                MessageDataItem::Uid(value) if uid.is_none() => uid = Some(value),
                MessageDataItem::Flags(flags) if seen.is_none() => {
                    seen = Some(flags.contains(&FlagFetch::Flag(Flag::Seen)));
                }
                MessageDataItem::InternalDate(date) if self.date && received_at.is_none() => {
                    let utc = date.as_ref().naive_utc();
                    let year = utc.format("%Y").to_string();
                    // A legal local IMAP date can cross either end of the
                    // four-digit year range when converted to UTC.
                    let year = if year.starts_with(['+', '-']) {
                        format!(
                            "{:+07}",
                            year.parse::<i32>().map_err(|_| MessageUnavailable)?
                        )
                    } else {
                        year
                    };
                    received_at = Some(format!("{year}{}", utc.format("-%m-%dT%H:%M:%S.000Z")));
                }
                MessageDataItem::BodyExt {
                    section: Some(actual),
                    origin,
                    data,
                } if section.is_none() => {
                    let request = self.section.as_ref().ok_or(MessageUnavailable)?;
                    if origin != request.count.map(|_| 0)
                        || !same_section(&request.section, &actual)
                    {
                        return Err(MessageUnavailable);
                    }
                    let bytes = data.into_option();
                    if let Some(count) = request.count
                        && bytes
                            .as_ref()
                            .is_some_and(|bytes| bytes.len() > count.get() as usize)
                    {
                        return Err(MessageUnavailable);
                    }
                    section = Some(bytes.map(std::borrow::Cow::into_owned));
                }
                _ => return Err(MessageUnavailable),
            }
        }

        if let Some(uid) = uid {
            observe_identity(inventory, sequence, uid)?;
        }
        // An unsolicited FLAGS update may arrive before or after the
        // requested row, even for a sequence in the current window. Its
        // UID still binds that sequence. Only count it as the requested
        // response when FLAGS are the only requested data besides UID.
        let flag_update = seen.is_some() && received_at.is_none() && section.is_none();
        let flags_only = self.flags && !self.date && self.section.is_none();
        if flag_update && (!flags_only || uid.is_none() || expected.is_none()) {
            return Ok(None);
        }
        let Some((expected, uid)) = expected.zip(uid) else {
            return Err(MessageUnavailable);
        };
        if expected.is_some_and(|expected| uid != expected) {
            return Err(MessageUnavailable);
        }
        Ok(Some(FetchRow {
            uid,
            read: seen.filter(|_| self.flags),
            received_at,
            bytes: section.flatten(),
        }))
    }
}
