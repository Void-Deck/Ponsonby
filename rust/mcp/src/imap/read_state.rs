// SPDX-License-Identifier: AGPL-3.0-only

//! Change only \Seen on one verified INBOX UID.

use std::{fmt, num::NonZeroU32};

use imap_next::imap_types::{
    command::CommandBody,
    fetch::{MessageDataItem, MessageDataItemName},
    flag::{Flag, FlagFetch, FlagPerm, StoreResponse, StoreType},
    mailbox::Mailbox,
    response::{Code, Data},
};

use super::{
    ImapAccount, is_mod_sequence_code, mailbox_id,
    session::{Reply, Session},
    valid_object_id,
};
use crate::mail_read::{MessageKey, MessageUnavailable};

#[derive(Debug, Eq, PartialEq)]
pub enum ReadStateError {
    /// No attempt to change the flag was made.
    Unavailable,
    /// STORE may have taken effect. Check the message before another request.
    Unknown,
}

impl fmt::Display for ReadStateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => MessageUnavailable.fmt(f),
            Self::Unknown => f.write_str("Read-state update could not be confirmed."),
        }
    }
}

impl std::error::Error for ReadStateError {}

impl ImapAccount<'_> {
    /// Supply a scoped INBOX key and recheck the same live, interactive
    /// read-state grant at admission and at the write claim. The caller
    /// separately checks authority before disclosing the outcome.
    pub fn set_read_state(
        &self,
        key: MessageKey,
        read: bool,
        mut still_permitted: impl FnMut() -> bool,
    ) -> Result<(), ReadStateError> {
        use ReadStateError::{Unavailable, Unknown};

        if !still_permitted() {
            return Err(Unavailable);
        }
        let mut session = self.login().map_err(|_| Unavailable)?;
        select_writable_inbox(&mut session, key.uid_validity).map_err(|_| Unavailable)?;
        fetch_seen(&mut session, key.uid).map_err(|_| Unavailable)?;

        let change = if read {
            StoreType::Add
        } else {
            StoreType::Remove
        };
        let store = CommandBody::store(
            key.uid,
            change,
            StoreResponse::Silent,
            vec![Flag::Seen],
            true,
        )
        .map_err(|_| Unavailable)?;
        if !still_permitted() {
            return Err(Unavailable);
        }
        session.settle_store().map_err(|_| Unavailable)?;
        session
            .command(store, |reply| match reply {
                Reply::Complete(None) => Ok(()),
                _ => Err(MessageUnavailable),
            })
            .map_err(|_| Unknown)?;

        // A tagged OK is also legal when the requested UID vanished.
        let observed = fetch_seen(&mut session, key.uid).map_err(|_| Unknown)?;
        if observed != read {
            return Err(Unknown);
        }
        Ok(())
    }
}

fn select_writable_inbox(
    session: &mut Session,
    expected: NonZeroU32,
) -> Result<(), MessageUnavailable> {
    let mut verified_epoch = false;
    let mut has_permanent_flags = false;
    let mut has_mailbox_id = false;
    let select = CommandBody::select("INBOX").map_err(|_| MessageUnavailable)?;
    session.command(select, |reply| match reply {
        Reply::Untagged(Some(Code::UidValidity(value))) if !verified_epoch && value == expected => {
            verified_epoch = true;
            Ok(())
        }
        Reply::Untagged(Some(Code::PermanentFlags(flags))) if !has_permanent_flags => {
            // A wildcard permits creating keywords, not changing system flags.
            if !flags.contains(&FlagPerm::Flag(Flag::Seen)) {
                return Err(MessageUnavailable);
            }
            has_permanent_flags = true;
            Ok(())
        }
        Reply::Complete(Some(Code::ReadWrite)) if verified_epoch => Ok(()),
        Reply::Data(Data::Exists(_) | Data::Flags(_) | Data::Recent(_))
        | Reply::Data(Data::List {
            mailbox: Mailbox::Inbox,
            ..
        })
        | Reply::Untagged(None | Some(Code::Unseen(_) | Code::UidNext(_))) => Ok(()),
        // RFC 8474 permits the same additional identity on SELECT as
        // EXAMINE. It never substitutes for the expected UIDVALIDITY.
        Reply::Untagged(Some(Code::Other(code)))
            if !has_mailbox_id && mailbox_id(code.inner()).is_some_and(valid_object_id) =>
        {
            has_mailbox_id = true;
            Ok(())
        }
        Reply::Untagged(Some(Code::Other(code))) if is_mod_sequence_code(code.inner()) => Ok(()),
        _ => Err(MessageUnavailable),
    })
}

fn fetch_seen(session: &mut Session, uid: NonZeroU32) -> Result<bool, MessageUnavailable> {
    let fields = vec![MessageDataItemName::Uid, MessageDataItemName::Flags];
    let command = CommandBody::fetch(uid, fields, true).map_err(|_| MessageUnavailable)?;
    let mut seen = None;
    session.command(command, |reply| match reply {
        Reply::Data(Data::Fetch { items, .. }) if seen.is_none() => {
            let flags = match items.as_ref() {
                [MessageDataItem::Uid(id), MessageDataItem::Flags(flags)]
                | [MessageDataItem::Flags(flags), MessageDataItem::Uid(id)]
                    if *id == uid =>
                {
                    flags
                }
                _ => return Err(MessageUnavailable),
            };
            seen = Some(flags.contains(&FlagFetch::Flag(Flag::Seen)));
            Ok(())
        }
        Reply::Complete(None) => Ok(()),
        _ => Err(MessageUnavailable),
    })?;
    session.require_no_pending_response()?;
    seen.ok_or(MessageUnavailable)
}
