// SPDX-License-Identifier: AGPL-3.0-only

//! Watch INBOX using UIDs without fetching message fields.

use std::{fmt, num::NonZeroU32};

use imap_next::imap_types::{
    command::CommandBody,
    core::Vec1,
    fetch::MessageDataItem,
    response::{Capability, Code, Data},
    search::SearchKey,
};

use super::{Examination, ImapAccount, Reply, Session, examine_inbox, stays_read_only};
use crate::mail_read::MessageUnavailable;

const UID_WINDOW: u32 = 256;

/// Private INBOX progress for one subscription and account.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InboxCursor {
    pub uid_validity: NonZeroU32,
    /// The first UID that has not been covered by the subscription.
    pub next_uid: NonZeroU32,
    /// The last confirmed UIDNEXT. It can be ahead during catch-up.
    pub observed_uid_next: NonZeroU32,
}

impl InboxCursor {
    fn continues_epoch(self, previous: Self) -> Result<bool, MessageUnavailable> {
        if self.uid_validity != previous.uid_validity {
            return Ok(false);
        }
        if self.observed_uid_next < previous.observed_uid_next {
            return Err(MessageUnavailable);
        }
        Ok(true)
    }
}

impl fmt::Debug for InboxCursor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InboxCursor")
            .finish_non_exhaustive()
    }
}

/// One bounded observation. Store its cursor together with acceptance of its UIDs.
#[derive(PartialEq, Eq)]
pub enum InboxObservation {
    Unchanged,
    /// A confirmed UID window. Deleted messages and unallocated UIDs leave gaps.
    Advanced {
        cursor: InboxCursor,
        uids: Vec<NonZeroU32>,
    },
    /// The mailbox epoch changed. Start from its new baseline without replaying mail.
    Reset {
        cursor: InboxCursor,
    },
}

impl fmt::Debug for InboxObservation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unchanged => formatter.write_str("Unchanged"),
            Self::Advanced { .. } => formatter.debug_struct("Advanced").finish_non_exhaustive(),
            Self::Reset { .. } => formatter.debug_struct("Reset").finish_non_exhaustive(),
        }
    }
}

impl ImapAccount<'_> {
    /// Obtain a read-only baseline when the holder subscribes.
    pub fn baseline_inbox(&self) -> Result<InboxCursor, MessageUnavailable> {
        inspect(&mut self.login()?, false)
    }

    /// Check one UID window on a new, deadline-limited IMAPS connection.
    /// The caller owns authorization, retry cadence and atomic cursor advancement.
    pub fn watch_inbox(&self, cursor: InboxCursor) -> Result<InboxObservation, MessageUnavailable> {
        if cursor.next_uid > cursor.observed_uid_next {
            return Err(MessageUnavailable);
        }
        let mut session = self.login()?;
        let mut selected = inspect(&mut session, false)?;
        if !selected.continues_epoch(cursor)? {
            return Ok(InboxObservation::Reset { cursor: selected });
        }
        if selected.next_uid == cursor.next_uid {
            let mut notices = MailboxNotices::new(selected);
            let idle = supports_idle(&mut session, &mut notices)?;
            // A notice during CAPABILITY already warrants a fresh EXAMINE.
            if !notices.needs_recheck {
                if !idle {
                    return Ok(InboxObservation::Unchanged);
                }
                session.idle(|reply| notices.observe(reply))?;
            }
            selected = inspect(&mut session, true)?;
            notices.confirm(selected)?;
            if !selected.continues_epoch(cursor)? {
                return Ok(InboxObservation::Reset { cursor: selected });
            }
            if selected.next_uid == cursor.next_uid {
                return Ok(InboxObservation::Unchanged);
            }
        }

        let first = cursor.next_uid;
        let next = selected.next_uid.min(first.saturating_add(UID_WINDOW));
        // An explicit upper bound prevents an IMAP asterisk or reversed range
        // from matching the last pre-subscription message.
        let last = NonZeroU32::new(next.get() - 1).ok_or(MessageUnavailable)?;
        let mut notices = MailboxNotices::new(selected);
        let uids = search_window(&mut session, first, last, &mut notices)?;
        let confirmed = inspect(&mut session, true)?;
        notices.confirm(confirmed)?;
        if !confirmed.continues_epoch(selected)? {
            return Ok(InboxObservation::Reset { cursor: confirmed });
        }
        Ok(InboxObservation::Advanced {
            cursor: InboxCursor {
                next_uid: next,
                ..confirmed
            },
            uids,
        })
    }
}

fn inspect(
    session: &mut Session,
    previously_selected: bool,
) -> Result<InboxCursor, MessageUnavailable> {
    let selection = examine_inbox(
        session,
        None,
        Examination::Monitor {
            previously_selected,
        },
    )?;
    let next_uid = selection.uid_next.ok_or(MessageUnavailable)?;
    Ok(InboxCursor {
        uid_validity: selection.uid_validity,
        next_uid,
        observed_uid_next: next_uid,
    })
}

fn supports_idle(
    session: &mut Session,
    notices: &mut MailboxNotices,
) -> Result<bool, MessageUnavailable> {
    let mut supported = None;
    session.notification_command(CommandBody::Capability, |reply| match reply {
        Reply::Data(Data::Capability(list)) if supported.is_none() => {
            supported = Some(list.as_ref().contains(&Capability::Idle));
            Ok(())
        }
        other => notices.observe(other).map(drop),
    })?;
    supported.ok_or(MessageUnavailable)
}

fn search_window(
    session: &mut Session,
    first: NonZeroU32,
    last: NonZeroU32,
    notices: &mut MailboxNotices,
) -> Result<Vec<NonZeroU32>, MessageUnavailable> {
    let command = CommandBody::search(None, Vec1::from(SearchKey::uid(first..=last)), true);
    let mut found = None;
    session.notification_command(command, |reply| match reply {
        Reply::Data(Data::Search(mut uids)) if found.is_none() => {
            if uids.len() > UID_WINDOW as usize
                || uids.iter().any(|uid| !(first..=last).contains(uid))
            {
                return Err(MessageUnavailable);
            }
            uids.sort_unstable();
            uids.dedup();
            found = Some(uids);
            Ok(())
        }
        other => notices.observe(other).map(drop),
    })?;
    found.ok_or(MessageUnavailable)
}

// An unsolicited update can prompt an EXAMINE but cannot establish a new
// cursor. A later selection must agree with the evidence already received.
struct MailboxNotices {
    original: NonZeroU32,
    replacement: Option<NonZeroU32>,
    minimum_next: NonZeroU32,
    needs_recheck: bool,
}

impl MailboxNotices {
    fn new(selected: InboxCursor) -> Self {
        Self {
            original: selected.uid_validity,
            replacement: None,
            minimum_next: selected.observed_uid_next,
            needs_recheck: false,
        }
    }

    fn observe(&mut self, reply: Reply) -> Result<bool, MessageUnavailable> {
        let hint = match reply {
            Reply::Untagged(Some(code)) | Reply::Complete(Some(code)) => match code {
                Code::UidValidity(epoch) => {
                    if self.replacement.is_some_and(|prior| prior != epoch) {
                        return Err(MessageUnavailable);
                    }
                    if self.replacement.is_none() && epoch != self.original {
                        self.replacement = Some(epoch);
                        self.minimum_next = NonZeroU32::MIN;
                    }
                    true
                }
                Code::UidNext(next) if next >= self.minimum_next => {
                    self.minimum_next = next;
                    true
                }
                Code::UidNext(_) => return Err(MessageUnavailable),
                other if stays_read_only(Some(&other)) => false,
                _ => return Err(MessageUnavailable),
            },
            Reply::Untagged(None) | Reply::Complete(None) => false,
            Reply::Data(data) => mailbox_notice(data)?,
        };
        self.needs_recheck |= hint;
        Ok(hint)
    }

    fn confirm(&self, selection: InboxCursor) -> Result<(), MessageUnavailable> {
        if self
            .replacement
            .is_some_and(|epoch| epoch != selection.uid_validity)
            || (selection.uid_validity == self.original || self.replacement.is_some())
                && selection.observed_uid_next < self.minimum_next
        {
            return Err(MessageUnavailable);
        }
        Ok(())
    }
}

pub(super) fn mailbox_notice(data: Data<'_>) -> Result<bool, MessageUnavailable> {
    match data {
        Data::Exists(_) => Ok(true),
        Data::Recent(count) => Ok(count != 0),
        Data::Expunge(_) | Data::Flags(_) => Ok(false),
        Data::Fetch { items, .. }
            if items.as_ref().iter().all(|item| {
                matches!(item, MessageDataItem::Flags(_) | MessageDataItem::Uid(_))
            }) =>
        {
            // Other clients can update flags while INBOX is selected.
            Ok(false)
        }
        _ => Err(MessageUnavailable),
    }
}
