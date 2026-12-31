// SPDX-License-Identifier: AGPL-3.0-only

//! One section selection and PEEK path for opening mail and looking for a match.

use std::num::NonZeroU32;

use imap_next::imap_types::{
    command::CommandBody,
    fetch::{MessageDataItem, MessageDataItemName, Part, Section},
    response::Data,
};

use super::{
    MAX_ENCODED_BYTES, MAX_HEADER_BYTES, MessageUnavailable, ROOT_FIELDS, Reply, Session,
    header_fields,
    listing::{Identities, observe_identity},
    same_section, stays_read_only,
};
use crate::{
    message_body::MessageBody,
    mime::{Root, select_body},
};

pub(super) enum Target {
    Text { has_delimiter: bool },
    Part { part: Part, size: usize },
}

pub(super) enum BodyFailure {
    /// Only the content of this identified message was unusable.
    Unreadable,
    /// Leave the current message for the next search page.
    Paused,
    /// The connection, selected mailbox, grant or response identity is uncertain.
    Unavailable,
}

impl From<MessageUnavailable> for BodyFailure {
    fn from(_: MessageUnavailable) -> Self {
        Self::Unavailable
    }
}

struct Position<'a> {
    sequence: NonZeroU32,
    count: &'a mut u32,
    inventory: &'a mut Identities,
}

pub(super) struct BodyReader<'a> {
    session: &'a mut Session,
    uid: NonZeroU32,
    position: Option<Position<'a>>,
    before_fetch: &'a dyn Fn() -> Result<(), BodyFailure>,
}

impl<'a> BodyReader<'a> {
    pub(super) fn open(session: &'a mut Session, uid: NonZeroU32) -> Self {
        Self {
            session,
            uid,
            position: None,
            before_fetch: &|| Ok(()),
        }
    }

    pub(super) fn authorized(
        session: &'a mut Session,
        uid: NonZeroU32,
        before_fetch: &'a dyn Fn() -> Result<(), BodyFailure>,
    ) -> Self {
        Self {
            before_fetch,
            ..Self::open(session, uid)
        }
    }

    pub(super) fn for_search(
        session: &'a mut Session,
        uid: NonZeroU32,
        sequence: NonZeroU32,
        count: &'a mut u32,
        inventory: &'a mut Identities,
        before_fetch: &'a dyn Fn() -> Result<(), BodyFailure>,
    ) -> Self {
        Self {
            session,
            uid,
            position: Some(Position {
                sequence,
                count,
                inventory,
            }),
            before_fetch,
        }
    }

    pub(super) fn select(&mut self) -> Result<(Target, MessageBody), BodyFailure> {
        let root = self.bytes(
            Section::HeaderFields(None, header_fields(&ROOT_FIELDS)?),
            MAX_HEADER_BYTES,
        )?;
        let selected = match Root::parse(&root).map_err(|_| BodyFailure::Unreadable)? {
            Root::Single {
                format,
                has_delimiter,
            } => (Target::Text { has_delimiter }, format),
            Root::Multipart(parent) => {
                let MessageDataItem::BodyStructure(structure) =
                    self.fetch(MessageDataItemName::BodyStructure)?
                else {
                    return Err(BodyFailure::Unavailable);
                };
                let selected =
                    select_body(&structure, &parent).map_err(|_| BodyFailure::Unreadable)?;
                for depth in 1..=selected.section.len() {
                    let part = part_from_path(selected.section[..depth].to_vec())?;
                    let headers = self.bytes(Section::Mime(part), MAX_HEADER_BYTES)?;
                    selected
                        .confirm_header(depth, &headers)
                        .map_err(|_| BodyFailure::Unreadable)?;
                }
                let part = part_from_path(selected.section)?;
                (
                    Target::Part {
                        part,
                        size: selected.encoded_size,
                    },
                    selected.format,
                )
            }
        };
        Ok(selected)
    }

    pub(super) fn read(&mut self, target: &Target) -> Result<Vec<u8>, BodyFailure> {
        let (section, size) = match target {
            Target::Text { has_delimiter } => (Section::Text(None), (!has_delimiter).then_some(0)),
            Target::Part { part, size } => (Section::Part(part.clone()), Some(*size)),
        };
        let bytes = self.bytes(section, MAX_ENCODED_BYTES)?;
        if size.is_some_and(|expected| bytes.len() != expected) {
            return Err(BodyFailure::Unreadable);
        }
        Ok(bytes)
    }

    pub(super) fn original_headers(
        &mut self,
        fields: super::OriginalHeaders,
    ) -> Result<Vec<u8>, BodyFailure> {
        let fields = header_fields(match fields {
            super::OriginalHeaders::Reply => &[
                "FROM",
                "REPLY-TO",
                "TO",
                "CC",
                "SUBJECT",
                "MESSAGE-ID",
                "IN-REPLY-TO",
                "REFERENCES",
            ],
            super::OriginalHeaders::Forward => &["SUBJECT"],
        })?;
        self.bytes(
            Section::HeaderFields(None, fields),
            crate::outbox::MAX_ORIGINAL_HEADERS,
        )
    }

    fn bytes(&mut self, section: Section<'static>, limit: usize) -> Result<Vec<u8>, BodyFailure> {
        let count = u32::try_from(limit + 1)
            .ok()
            .and_then(NonZeroU32::new)
            .ok_or(MessageUnavailable)?;
        let request = MessageDataItemName::BodyExt {
            section: Some(section.clone()),
            partial: Some((0, count)),
            peek: true,
        };
        let MessageDataItem::BodyExt {
            section: Some(actual),
            origin: Some(0),
            data,
        } = self.fetch(request)?
        else {
            return Err(BodyFailure::Unavailable);
        };
        if !same_section(&section, &actual) {
            return Err(BodyFailure::Unavailable);
        }
        let bytes = data.into_option().ok_or(MessageUnavailable)?;
        if bytes.len() > limit {
            return Err(BodyFailure::Unreadable);
        }
        Ok(bytes.into_owned())
    }

    fn fetch(
        &mut self,
        request: MessageDataItemName<'static>,
    ) -> Result<MessageDataItem<'static>, BodyFailure> {
        (self.before_fetch)()?;
        let mut result = None;
        let command = CommandBody::fetch(self.uid, vec![MessageDataItemName::Uid, request], true)
            .map_err(|_| MessageUnavailable)?;
        self.session.command(command, |reply| match reply {
            Reply::Data(Data::Fetch { items, seq }) => {
                let mut observed_uid = None;
                let mut flags_seen = false;
                let mut payload = None;
                for item in items {
                    match item {
                        MessageDataItem::Uid(value) if observed_uid.is_none() => {
                            observed_uid = Some(value)
                        }
                        MessageDataItem::Flags(_) if !flags_seen => flags_seen = true,
                        MessageDataItem::Uid(_) | MessageDataItem::Flags(_) => {
                            return Err(MessageUnavailable);
                        }
                        item if payload.is_none() => payload = Some(item),
                        _ => return Err(MessageUnavailable),
                    }
                }
                match payload {
                    Some(item)
                        if observed_uid == Some(self.uid)
                            && result.is_none()
                            && self.position.as_ref().is_none_or(|pos| pos.sequence == seq) =>
                    {
                        result = Some(item)
                    }
                    None if flags_seen => {
                        if let (Some(pos), Some(uid)) = (&mut self.position, observed_uid) {
                            observe_identity(pos.inventory, seq, uid)?;
                        }
                    }
                    _ => return Err(MessageUnavailable),
                }
                Ok(())
            }
            Reply::Data(Data::Exists(count)) => {
                if let Some(pos) = &mut self.position {
                    if count < *pos.count {
                        return Err(MessageUnavailable);
                    }
                    *pos.count = count;
                }
                Ok(())
            }
            Reply::Data(Data::Recent(_) | Data::Flags(_)) => Ok(()),
            Reply::Untagged(code) | Reply::Complete(code) if stays_read_only(code.as_ref()) => {
                Ok(())
            }
            _ => Err(MessageUnavailable),
        })?;
        result.ok_or(BodyFailure::Unavailable)
    }
}

fn part_from_path(path: Vec<NonZeroU32>) -> Result<Part, MessageUnavailable> {
    Ok(Part(path.try_into().map_err(|_| MessageUnavailable)?))
}
