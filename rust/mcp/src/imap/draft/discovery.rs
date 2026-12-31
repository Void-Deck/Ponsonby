// SPDX-License-Identifier: AGPL-3.0-only

//! Fetch the two identifying fields of a known current managed draft.

use std::num::NonZeroU32;

use super::{DraftMailbox, Fetched};
use crate::{
    imap::{MessageUnavailable, Reply, header_fields, stays_read_only},
    outbox::{
        Access,
        discovery::{DraftMetadata, MAX_METADATA_BYTES},
    },
};
use imap_next::imap_types::{
    command::CommandBody,
    fetch::{MessageDataItemName, Section},
    response::Data,
};

impl DraftMailbox<'_> {
    pub(super) fn read_discovery_metadata(
        &mut self,
        uid: NonZeroU32,
    ) -> Result<DraftMetadata, MessageUnavailable> {
        let selected = self.selection.as_ref().ok_or(MessageUnavailable)?;
        if selected.access != Access::Read || !(self.current)() {
            return Err(MessageUnavailable);
        }
        let count = NonZeroU32::new(MAX_METADATA_BYTES as u32 + 1).ok_or(MessageUnavailable)?;
        let section = Section::HeaderFields(None, header_fields(&["Subject", "Message-ID"])?);
        let attributes = vec![
            MessageDataItemName::Uid,
            MessageDataItemName::Flags,
            MessageDataItemName::BodyExt {
                section: Some(section.clone()),
                partial: Some((0, count)),
                peek: true,
            },
        ];
        let fetch = CommandBody::fetch(uid, attributes, true).map_err(|_| MessageUnavailable)?;
        let session = self.session.as_mut().ok_or(MessageUnavailable)?;
        let mut matched = None;
        session.command(fetch, |reply| match reply {
            Reply::Data(Data::Fetch { items, .. }) if matched.is_none() => {
                matched = Some(Fetched::parse(
                    items.into_iter(),
                    uid,
                    &section,
                    Some(count),
                )?);
                Ok(())
            }
            Reply::Untagged(code) | Reply::Complete(code) if stays_read_only(code.as_ref()) => {
                Ok(())
            }
            _ => Err(MessageUnavailable),
        })?;
        session.require_no_pending_response()?;
        match matched {
            None => Ok(DraftMetadata::Missing),
            Some(fields) if fields.bytes.len() <= MAX_METADATA_BYTES => Ok(DraftMetadata::Found {
                uid,
                flags: fields.flags,
                headers: fields.bytes,
            }),
            Some(_) => Err(MessageUnavailable),
        }
    }
}
