// SPDX-License-Identifier: AGPL-3.0-only

//! Qualified private draft selection, bounded PEEK, and one UIDPLUS append.

mod discovery;

use std::{num::NonZeroU32, time::Instant};

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use imap_next::imap_types::{
    command::CommandBody,
    core::{IString, NString},
    fetch::{MessageDataItem, MessageDataItemName, Section},
    flag::{Flag, FlagFetch},
    response::{Code, Data},
};

use super::{
    Examination, ImapAccount, MessageUnavailable, Reply, Session, examine_folder,
    examine_folder_with_identity, header_fields, mailbox_id,
    private_folder::{PrivateFolder, require_absent_draft_folder},
    same_section, stays_read_only, valid_object_id,
};
use crate::{
    account_folders::SEPARATE_DRAFTS,
    outbox::{
        Access, AppendUid, DraftHeaders, DraftText, MAX_MESSAGE_BYTES, Mailbox, Scope, Selection,
    },
};

const HEADERS: [&str; 14] = [
    "From",
    "To",
    "Cc",
    "Bcc",
    "Subject",
    "Message-ID",
    "In-Reply-To",
    "References",
    "X-Ponsonby-Reply",
    "X-Ponsonby-Forward",
    "MIME-Version",
    "Content-Type",
    "Content-Transfer-Encoding",
    "Content-Disposition",
];

impl ImapAccount<'_> {
    /// Offer the fixed destination only after a positive absence check.
    pub(crate) fn draft_folder_absent(
        &self,
        folder: &str,
        deadline: Instant,
        is_current: impl Fn() -> bool,
    ) -> bool {
        self.draft_creation_session(folder, deadline, &is_current)
            .is_ok()
            && is_current()
    }

    /// Issue one CREATE under the caller's claim, then qualify the result for draft writes.
    pub(crate) fn create_draft_folder(
        &self,
        folder: &str,
        deadline: Instant,
        is_current: impl Fn() -> bool,
        reserve: impl FnOnce() -> bool,
    ) -> Result<(NonZeroU32, Option<String>, bool), MessageUnavailable> {
        let (mut session, object_id) =
            self.draft_creation_session(folder, deadline, &is_current)?;
        let create = CommandBody::create(SEPARATE_DRAFTS).map_err(|_| MessageUnavailable)?;
        let mut created_id = None;
        if !is_current() || !reserve() || !is_current() {
            return Err(MessageUnavailable);
        }
        session.command(create, |reply| match reply {
            Reply::Complete(None) if !object_id => Ok(()),
            Reply::Complete(Some(Code::Other(code))) if object_id => {
                let id = mailbox_id(code.inner())
                    .filter(|id| valid_object_id(id))
                    .ok_or(MessageUnavailable)?;
                created_id = Some(
                    str::from_utf8(id)
                        .map_err(|_| MessageUnavailable)?
                        .to_owned(),
                );
                Ok(())
            }
            _ => Err(MessageUnavailable),
        })?;
        session.require_no_pending_response()?;
        drop(session);

        let inspected = self.inspect_draft_folder(folder, Access::Write, deadline, is_current)?;
        (inspected.1 == created_id)
            .then_some(inspected)
            .ok_or(MessageUnavailable)
    }

    fn draft_creation_session(
        &self,
        folder: &str,
        deadline: Instant,
        is_current: &dyn Fn() -> bool,
    ) -> Result<(Session, bool), MessageUnavailable> {
        if folder != SEPARATE_DRAFTS || !is_current() {
            return Err(MessageUnavailable);
        }
        let mut session = Session::login_before(
            self.address,
            self.server_name,
            self.roots,
            self.username,
            self.password,
            deadline,
        )?;
        session.guard_private_selection();
        let object_id = require_absent_draft_folder(&mut session, is_current)?;
        Ok((session, object_id))
    }

    /// Qualify one possible draft destination without reading any message.
    pub(crate) fn inspect_draft_folder(
        &self,
        folder: &str,
        access: Access,
        deadline: std::time::Instant,
        is_current: impl Fn() -> bool,
    ) -> Result<(NonZeroU32, Option<String>, bool), MessageUnavailable> {
        if !is_current() {
            return Err(MessageUnavailable);
        }
        let mut session = Session::login_before(
            self.address,
            self.server_name,
            self.roots,
            self.username,
            self.password,
            deadline,
        )?;
        session.guard_private_selection();
        let path = wire_path(folder);
        let metadata = PrivateFolder {
            owner: self.username,
            provider_id: None,
        }
        .inspect_draft(&mut session, &path, access, &is_current)?;
        if !is_current() || !metadata.uidplus {
            return Err(MessageUnavailable);
        }
        let selected = examine_folder_with_identity(
            &mut session,
            &path,
            None,
            None,
            metadata.object_id,
            Examination::Initial,
        )?;
        session.require_no_pending_response()?;
        is_current()
            .then_some((
                selected.uid_validity,
                selected.provider_id,
                metadata.has_drafts_role,
            ))
            .ok_or(MessageUnavailable)
    }

    /// Read only the metadata needed to qualify the scoped draft destination.
    pub(crate) fn verify_draft_folder(
        &self,
        scope: &Scope,
        provider_id: Option<&str>,
        access: Access,
        deadline: std::time::Instant,
        is_current: impl Fn() -> bool,
    ) -> Result<bool, MessageUnavailable> {
        if !scope.is_valid() || !is_current() {
            return Err(MessageUnavailable);
        }
        let mut session = Session::login_before(
            self.address,
            self.server_name,
            self.roots,
            self.username,
            self.password,
            deadline,
        )?;
        session.guard_private_selection();
        let path = wire_path(&scope.folder);
        let metadata = PrivateFolder {
            owner: self.username,
            provider_id,
        }
        .verify_draft(&mut session, &path, access, &is_current)?;
        if !is_current() || (access == Access::Write && !metadata.uidplus) {
            return Err(MessageUnavailable);
        }
        examine_folder(
            &mut session,
            &path,
            Some(scope.uid_validity),
            provider_id,
            Examination::Initial,
        )?;
        session.require_no_pending_response()?;
        is_current()
            .then_some(metadata.has_drafts_role)
            .ok_or(MessageUnavailable)
    }

    /// Use only the provider identity from the active trusted enrollment.
    /// The callback checks live authority and is also sampled before a write.
    pub(crate) fn draft_mailbox<'s>(
        &'s self,
        provider_id: Option<&'s str>,
        current: &'s dyn Fn() -> bool,
        authority: &'s dyn super::AppendAuthority,
    ) -> impl Mailbox + 's {
        DraftMailbox {
            account: self,
            provider_id,
            current,
            authority,
            session: None,
            selection: None,
            poisoned: false,
            appended: false,
        }
    }
}

struct DraftMailbox<'a> {
    account: &'a ImapAccount<'a>,
    provider_id: Option<&'a str>,
    current: &'a dyn Fn() -> bool,
    authority: &'a dyn super::AppendAuthority,
    session: Option<Session>,
    selection: Option<Selected>,
    poisoned: bool,
    appended: bool,
}

struct Selected {
    scope: Scope,
    wire: String,
    access: Access,
    uidplus: bool,
}

impl Selected {
    fn evidence(&self) -> Selection {
        Selection {
            scope: self.scope.clone(),
            uidplus: self.uidplus,
        }
    }
}

impl DraftMailbox<'_> {
    fn poison(&mut self) {
        self.poisoned = true;
        self.selection = None;
        self.session = None;
    }

    fn fetch_checked(
        &mut self,
        uid: NonZeroU32,
        section: Section<'static>,
        partial: Option<NonZeroU32>,
    ) -> Option<Fetched> {
        match self.fetch(uid, section, partial) {
            Ok(fetched) => Some(fetched),
            Err(_) => {
                self.poison();
                None
            }
        }
    }

    fn checked_selection(
        &mut self,
        scope: &Scope,
        access: Access,
    ) -> Result<Selected, MessageUnavailable> {
        if self.poisoned || !(self.current)() || !scope.is_valid() {
            return Err(MessageUnavailable);
        }
        if self
            .selection
            .as_ref()
            .is_some_and(|old| old.scope != *scope)
        {
            return Err(MessageUnavailable);
        }
        let wire = wire_path(&scope.folder);
        let phase = if self.session.is_some() {
            Examination::AfterRead {
                minimum_count: None,
            }
        } else {
            self.session = Some(self.account.login()?);
            Examination::Initial
        };
        let session = self.session.as_mut().ok_or(MessageUnavailable)?;
        session.guard_private_selection();
        let folder = PrivateFolder {
            owner: self.account.username,
            provider_id: self.provider_id,
        };
        let uidplus = folder
            .verify_draft(session, &wire, access, self.current)?
            .uidplus;
        if !(self.current)() {
            return Err(MessageUnavailable);
        }
        examine_folder(
            session,
            &wire,
            Some(scope.uid_validity),
            self.provider_id,
            phase,
        )?;
        session.require_no_pending_response()?;
        if !(self.current)() {
            return Err(MessageUnavailable);
        }
        Ok(Selected {
            scope: scope.clone(),
            wire,
            access,
            uidplus,
        })
    }

    fn fetch(
        &mut self,
        uid: NonZeroU32,
        section: Section<'static>,
        partial: Option<NonZeroU32>,
    ) -> Result<Fetched, MessageUnavailable> {
        if !(self.current)() || self.selection.is_none() {
            return Err(MessageUnavailable);
        }
        let mut attributes = vec![MessageDataItemName::Uid, MessageDataItemName::Flags];
        if partial.is_none() {
            attributes.push(MessageDataItemName::Rfc822Size);
        }
        attributes.push(MessageDataItemName::BodyExt {
            section: Some(section.clone()),
            partial: partial.map(|count| (0, count)),
            peek: true,
        });
        let request = CommandBody::fetch(uid, attributes, true).map_err(|_| MessageUnavailable)?;
        let session = self.session.as_mut().ok_or(MessageUnavailable)?;
        let mut matched = None;
        session.command(request, |reply| match reply {
            Reply::Data(Data::Fetch { items, .. }) if matched.is_none() => {
                matched = Some(Fetched::parse(items.into_iter(), uid, &section, partial)?);
                Ok(())
            }
            Reply::Untagged(code) | Reply::Complete(code) if stays_read_only(code.as_ref()) => {
                Ok(())
            }
            _ => Err(MessageUnavailable),
        })?;
        session.require_no_pending_response()?;
        matched.ok_or(MessageUnavailable)
    }
}

impl Mailbox for DraftMailbox<'_> {
    fn select(&mut self, scope: &Scope, access: Access) -> Option<Selection> {
        let selected = self.checked_selection(scope, access).ok();
        if selected.is_none() {
            self.poison();
        }
        self.selection = selected;
        self.selection.as_ref().map(Selected::evidence)
    }

    fn headers(&mut self, uid: NonZeroU32) -> Option<DraftHeaders> {
        let section = Section::HeaderFields(None, header_fields(&HEADERS).ok()?);
        let result = self.fetch_checked(uid, section, None)?;
        Some(DraftHeaders {
            uid,
            flags: result.flags,
            size: result.size?,
            bytes: result.bytes,
        })
    }

    fn discovery_metadata(
        &mut self,
        uid: NonZeroU32,
    ) -> Option<crate::outbox::discovery::DraftMetadata> {
        match self.read_discovery_metadata(uid) {
            Ok(metadata) => Some(metadata),
            Err(_) => {
                self.poison();
                None
            }
        }
    }

    fn text(&mut self, uid: NonZeroU32, limit: usize) -> Option<DraftText> {
        if limit > MAX_MESSAGE_BYTES {
            return None;
        }
        let count = NonZeroU32::new(u32::try_from(limit).ok()?)?;
        let scope = self.selection.as_ref()?.scope.clone();
        let access = self.selection.as_ref()?.access;
        if access == Access::Write {
            // Refresh rights and folder identity before the final PEEK.
            // The transport verifies continuity through its tagged completion.
            self.select(&scope, Access::Write)?;
        }
        let result = self.fetch_checked(uid, Section::Text(None), Some(count))?;
        let selection = match access {
            Access::Read => self.select(&scope, Access::Read)?,
            Access::Write if (self.current)() => self.selection.as_ref()?.evidence(),
            Access::Write => {
                self.poison();
                return None;
            }
        };
        Some(DraftText {
            selection,
            uid,
            flags: result.flags,
            origin: 0,
            bytes: result.bytes,
        })
    }

    fn append_draft(&mut self, source: &[u8]) -> Option<AppendUid> {
        // Consume the selection for this effect even if its result will be unknown.
        if self.appended {
            return None;
        }
        let selected = self.selection.as_ref()?;
        if selected.access != Access::Write
            || !selected.uidplus
            || source.len() > MAX_MESSAGE_BYTES
            || !(self.current)()
        {
            return None;
        }
        let session = self.session.as_mut()?;
        let command = CommandBody::append(
            selected.wire.clone(),
            vec![Flag::Draft],
            None,
            source.to_vec(),
        )
        .ok()?;
        self.appended = true;
        let mut receipt = None;
        let result = session.authorized_append(command, self.authority, |reply| match reply {
            Reply::Complete(Some(Code::AppendUid { uid_validity, uid }))
                if uid_validity == selected.scope.uid_validity =>
            {
                receipt = Some(AppendUid {
                    folder: selected.scope.folder.clone(),
                    uid_validity,
                    uid,
                });
                Ok(())
            }
            Reply::Data(Data::Exists(_) | Data::Recent(_)) | Reply::Untagged(None) => Ok(()),
            _ => Err(MessageUnavailable),
        });
        if result.is_err() {
            self.poison();
            return None;
        }
        // A properly tagged receipt is durable evidence even if a later
        // unsolicited update prevents readback on this connection.
        if session.require_no_pending_response().is_err() {
            self.poison();
        }
        receipt
    }
}

struct Fetched {
    flags: Vec<String>,
    size: Option<usize>,
    bytes: Vec<u8>,
}

impl Fetched {
    fn parse(
        items: impl Iterator<Item = MessageDataItem<'static>>,
        uid: NonZeroU32,
        requested: &Section<'_>,
        partial: Option<NonZeroU32>,
    ) -> Result<Self, MessageUnavailable> {
        let mut identity = None;
        let mut flags = None;
        let mut bytes = None;
        let mut size = None;
        for item in items {
            match item {
                MessageDataItem::Uid(value) if identity.is_none() => identity = Some(value),
                MessageDataItem::Flags(value) if flags.is_none() => flags = Some(value),
                MessageDataItem::Rfc822Size(value) if size.is_none() && partial.is_none() => {
                    size = Some(value as usize)
                }
                MessageDataItem::BodyExt {
                    section: Some(actual),
                    origin,
                    data: NString(Some(IString::Literal(data))),
                } if bytes.is_none()
                    && same_section(requested, &actual)
                    && origin == partial.map(|_| 0) =>
                {
                    bytes = Some(data.into_inner().into_owned());
                }
                _ => return Err(MessageUnavailable),
            }
        }
        let bytes = bytes.ok_or(MessageUnavailable)?;
        if identity != Some(uid)
            || (partial.is_none() && size.is_none())
            || bytes.len() > partial.map_or(MAX_MESSAGE_BYTES, |count| count.get() as usize)
        {
            return Err(MessageUnavailable);
        }
        let flags = flags
            .ok_or(MessageUnavailable)?
            .into_iter()
            .map(|flag| match flag {
                FlagFetch::Flag(flag) => flag.to_string(),
                FlagFetch::Recent => "\\Recent".to_owned(),
            })
            .collect();
        Ok(Self { flags, size, bytes })
    }
}

pub(super) fn wire_path(path: &str) -> String {
    fn flush(unicode: &mut Vec<u8>, wire: &mut String) {
        if !unicode.is_empty() {
            wire.push('&');
            wire.push_str(&STANDARD_NO_PAD.encode(&*unicode).replace('/', ","));
            wire.push('-');
            unicode.clear();
        }
    }
    let mut wire = String::with_capacity(path.len());
    let mut unicode = Vec::new();
    for character in path.chars() {
        if character.is_ascii() {
            flush(&mut unicode, &mut wire);
            if character == '&' {
                wire.push_str("&-");
            } else {
                wire.push(character);
            }
        } else {
            for code in character.encode_utf16(&mut [0; 2]) {
                unicode.extend_from_slice(&code.to_be_bytes());
            }
        }
    }
    flush(&mut unicode, &mut wire);
    wire
}
