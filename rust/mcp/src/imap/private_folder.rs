// SPDX-License-Identifier: AGPL-3.0-only

//! Discover personal IMAP paths and verify individual private folder bindings.

use std::{collections::BTreeMap, time::Instant};

use imap_codec::{ResponseCodec, decode::Decoder};
use imap_next::imap_types::{
    command::CommandBody,
    core::{AtomExt, Quoted, Vec1},
    flag::FlagNameAttribute,
    mailbox::Mailbox,
    response::{Capability, Data, Response},
};

use super::{Examination, ImapAccount, Reply, Session, examine_folder_with_identity};
use crate::{
    account_folders::{AccountFolder, SEPARATE_DRAFTS},
    mail_read::{MessageUnavailable, valid_private_folder_path},
    outbox::Access,
    universal_search::Folder,
};

#[derive(Clone, Copy)]
enum Use {
    Archive,
    Draft(Access),
    Sent,
}

#[derive(Clone, Copy)]
pub(super) struct DraftMetadata {
    pub(super) uidplus: bool,
    pub(super) has_drafts_role: bool,
    pub(super) object_id: bool,
}

pub(super) struct PrivateFolder<'a> {
    pub(super) owner: &'a str,
    pub(super) provider_id: Option<&'a str>,
}

#[derive(PartialEq, Eq)]
pub(super) struct Namespace {
    prefix: Vec<u8>,
    delimiter: Option<u8>,
}

impl ImapAccount<'_> {
    /// Return candidate paths and their explicit Drafts role without selecting a folder.
    /// The caller must inspect each candidate before it can be offered or granted.
    pub(crate) fn personal_folder_paths(
        &self,
        deadline: Instant,
        is_current: impl Fn() -> bool,
    ) -> Result<Vec<(String, bool)>, MessageUnavailable> {
        let mut paths = BTreeMap::new();
        self.list_personal_folders(
            deadline,
            &is_current,
            |entry, personal, excluded, prefix| {
                let Some(path) = entry.personal_path(personal, excluded, prefix) else {
                    return Ok(());
                };
                let candidate = (path.to_owned(), entry.has_role("\\Drafts"));
                if paths.insert(path.to_ascii_lowercase(), candidate).is_some() {
                    return Err(MessageUnavailable);
                }
                Ok(())
            },
        )?;
        Ok(paths.into_values().collect())
    }

    /// Discover one explicit, private Sent role and bind its live mailbox identity.
    /// LIST, ACL checks and EXAMINE do not read messages or write a copy.
    pub(crate) fn discover_sent_folder(
        &self,
        deadline: Instant,
        is_current: impl Fn() -> bool,
    ) -> Result<AccountFolder, MessageUnavailable> {
        let mut sent = None;
        let mut session =
            self.list_personal_folders(deadline, &is_current, |entry, personal, excluded, _| {
                if !entry.has_role("\\Sent") {
                    return Ok(());
                }
                let Some(bytes) = entry.personal_bytes(personal, excluded) else {
                    return Ok(());
                };
                let path = str::from_utf8(bytes).map_err(|_| MessageUnavailable)?;
                // Discovery shows the wire path. Do not offer a name whose
                // decoded spelling the owner cannot inspect during consent.
                if sent.is_some()
                    || !path.is_ascii()
                    || path.contains('&')
                    || !crate::outbox::valid_folder(path)
                    || !entry.flags_allow_role("\\Sent")
                {
                    return Err(MessageUnavailable);
                }
                sent = Some(path.to_owned());
                Ok(())
            })?;
        let path = sent.ok_or(MessageUnavailable)?;
        let (_, metadata) = PrivateFolder {
            owner: self.username,
            provider_id: None,
        }
        .verify_path(&mut session, &path, Use::Sent, true, &is_current)?;
        if !metadata.uidplus || !is_current() {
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
        let folder = AccountFolder {
            path,
            uid_validity: selected.uid_validity,
            provider_id: selected.provider_id,
        };
        (is_current() && folder.valid_sent())
            .then_some(folder)
            .ok_or(MessageUnavailable)
    }

    fn list_personal_folders(
        &self,
        deadline: Instant,
        is_current: &dyn Fn() -> bool,
        mut read: impl FnMut(
            ListedFolder<'_>,
            &Namespace,
            &[Namespace],
            &str,
        ) -> Result<(), MessageUnavailable>,
    ) -> Result<Session, MessageUnavailable> {
        is_current().then_some(()).ok_or(MessageUnavailable)?;
        let mut session = Session::login_before(
            self.address,
            self.server_name,
            self.roots,
            self.username,
            self.password,
            deadline,
        )?;
        session.guard_private_selection();
        is_current().then_some(()).ok_or(MessageUnavailable)?;
        let capabilities = session.capabilities()?;
        if !has_capability(&capabilities, "NAMESPACE") || !has_capability(&capabilities, "ACL") {
            return Err(MessageUnavailable);
        }

        is_current().then_some(()).ok_or(MessageUnavailable)?;
        let (personal, excluded) = session.folder_metadata("NAMESPACE", namespaces)?;
        if std::iter::once(&personal)
            .chain(&excluded)
            .any(|namespace| namespace.prefix.iter().any(|byte| b"*%".contains(byte)))
        {
            return Err(MessageUnavailable);
        }
        let prefix = str::from_utf8(&personal.prefix).map_err(|_| MessageUnavailable)?;
        let pattern = quote_path(&format!("{prefix}*"));
        let (command, use_xlist) = list_command(&capabilities, &pattern);
        is_current().then_some(()).ok_or(MessageUnavailable)?;
        session.folder_listing(&command, |frame| {
            is_current().then_some(()).ok_or(MessageUnavailable)?;
            read_listing(frame, use_xlist, |entry| {
                read(entry, &personal, &excluded, prefix)
            })
        })?;
        is_current().then_some(session).ok_or(MessageUnavailable)
    }
}

impl PrivateFolder<'_> {
    pub(super) fn verify(
        &self,
        session: &mut Session,
        folder: Folder<'_>,
        current: &dyn Fn() -> bool,
    ) -> Result<Namespace, MessageUnavailable> {
        if !matches!(folder, Folder::Private { .. }) || !folder.valid() {
            return Err(MessageUnavailable);
        }
        self.verify_path(session, folder.path(), Use::Archive, false, current)
            .map(|(namespace, _)| namespace)
    }

    pub(super) fn inspect(
        &self,
        session: &mut Session,
        path: &str,
        current: &dyn Fn() -> bool,
    ) -> Result<bool, MessageUnavailable> {
        self.verify_path(session, path, Use::Archive, true, current)
            .map(|(_, metadata)| metadata.object_id)
    }

    pub(super) fn verify_draft(
        &self,
        session: &mut Session,
        path: &str,
        access: Access,
        current: &dyn Fn() -> bool,
    ) -> Result<DraftMetadata, MessageUnavailable> {
        self.verify_path(session, path, Use::Draft(access), false, current)
            .map(|(_, metadata)| metadata)
    }

    pub(super) fn verify_sent(
        &self,
        session: &mut Session,
        path: &str,
        current: &dyn Fn() -> bool,
    ) -> Result<(), MessageUnavailable> {
        let (_, metadata) = self.verify_path(session, path, Use::Sent, false, current)?;
        metadata.uidplus.then_some(()).ok_or(MessageUnavailable)
    }

    pub(super) fn inspect_draft(
        &self,
        session: &mut Session,
        path: &str,
        access: Access,
        current: &dyn Fn() -> bool,
    ) -> Result<DraftMetadata, MessageUnavailable> {
        self.verify_path(session, path, Use::Draft(access), true, current)
            .map(|(_, metadata)| metadata)
    }

    fn verify_path(
        &self,
        session: &mut Session,
        path: &str,
        purpose: Use,
        discover_identity: bool,
        current: &dyn Fn() -> bool,
    ) -> Result<(Namespace, DraftMetadata), MessageUnavailable> {
        if self
            .provider_id
            .is_some_and(|id| !super::valid_object_id(id.as_bytes()))
        {
            return Err(MessageUnavailable);
        }
        current().then_some(()).ok_or(MessageUnavailable)?;
        let capabilities = session.capabilities()?;
        let supports = |name| has_capability(&capabilities, name);
        if !supports("NAMESPACE")
            || !supports("ACL")
            || (supports("OBJECTID") && self.provider_id.is_none() && !discover_identity)
        {
            return Err(MessageUnavailable);
        }

        current().then_some(()).ok_or(MessageUnavailable)?;
        let (personal, excluded) = session.folder_metadata("NAMESPACE", namespaces)?;
        let bytes = path.as_bytes();
        let unsupported_write_encoding = matches!(purpose, Use::Draft(_) | Use::Sent)
            && path.contains('&')
            && (!supports("IMAP4REV1") || supports("UTF8=ONLY"));
        if unsupported_write_encoding
            || !personal.contains(bytes)
            || excluded.iter().any(|other| other.overlaps(bytes))
        {
            return Err(MessageUnavailable);
        }

        let quoted = quote_path(path);
        let (command, use_xlist) = list_command(&capabilities, &quoted);
        current().then_some(()).ok_or(MessageUnavailable)?;
        let has_drafts_role = session.folder_metadata(&command, |frame| {
            read_listing(frame, use_xlist, |entry| {
                let Mailbox::Other(mailbox) = &entry.mailbox else {
                    return Err(MessageUnavailable);
                };
                let role = match purpose {
                    Use::Archive => "\\Archive",
                    Use::Draft(_) => "\\Drafts",
                    Use::Sent => "\\Sent",
                };
                if mailbox.as_ref() != bytes
                    || !entry.matches_delimiter(&personal)
                    || !entry.flags_allow_role(role)
                    || (matches!(purpose, Use::Sent) && !entry.has_role(role))
                {
                    return Err(MessageUnavailable);
                }
                Ok(entry.has_role("\\Drafts"))
            })
        })?;

        current().then_some(()).ok_or(MessageUnavailable)?;
        session.folder_metadata(&format!("MYRIGHTS {quoted}"), |frame| {
            let mut response = MetadataFields::from_response(frame, b"MYRIGHTS")?;
            response.exact(bytes)?;
            response.take(b" ")?;
            let rights = response.rights()?;
            let required: &[u8] = match purpose {
                Use::Draft(Access::Write) => b"lriw",
                Use::Sent => b"lris",
                Use::Archive | Use::Draft(Access::Read) => b"lr",
            };
            if !required.iter().all(|right| rights.contains(right)) {
                return Err(MessageUnavailable);
            }
            response.finish()
        })?;

        current().then_some(()).ok_or(MessageUnavailable)?;
        session.folder_metadata(&format!("GETACL {quoted}"), |frame| {
            let mut response = MetadataFields::from_response(frame, b"ACL")?;
            response.exact(bytes)?;
            response.take(b" ")?;
            response.exact(self.owner.as_bytes())?;
            response.take(b" ")?;
            response.rights()?;
            response.finish()
        })?;
        Ok((
            personal,
            DraftMetadata {
                uidplus: supports("UIDPLUS"),
                has_drafts_role,
                object_id: supports("OBJECTID"),
            },
        ))
    }
}

/// Require an absent, top-level name in the personal namespace.
pub(super) fn require_absent_draft_folder(
    session: &mut Session,
    current: &dyn Fn() -> bool,
) -> Result<bool, MessageUnavailable> {
    current().then_some(()).ok_or(MessageUnavailable)?;
    let capabilities = session.capabilities()?;
    let supports = |name| has_capability(&capabilities, name);
    if !(supports("IMAP4REV1") || supports("IMAP4REV2"))
        || !["NAMESPACE", "ACL", "UIDPLUS"].into_iter().all(supports)
    {
        return Err(MessageUnavailable);
    }

    current().then_some(()).ok_or(MessageUnavailable)?;
    let (personal, excluded) = session.folder_metadata("NAMESPACE", namespaces)?;
    let path = SEPARATE_DRAFTS.as_bytes();
    if !personal.prefix.is_empty()
        || personal.delimiter.is_some_and(|byte| path.contains(&byte))
        || excluded.iter().any(|namespace| namespace.overlaps(path))
    {
        return Err(MessageUnavailable);
    }

    let exact_list = CommandBody::list("", SEPARATE_DRAFTS).map_err(|_| MessageUnavailable)?;
    current().then_some(()).ok_or(MessageUnavailable)?;
    // Any data, including an ineligible or unexpected LIST entry, leaves
    // absence unproved. Only the tagged completion can confirm zero matches.
    session.command(exact_list, |reply| match reply {
        Reply::Complete(None) => Ok(()),
        _ => Err(MessageUnavailable),
    })?;
    session.require_no_pending_response()?;
    Ok(supports("OBJECTID"))
}

fn has_capability(capabilities: &Vec1<Capability<'_>>, name: &str) -> bool {
    capabilities
        .as_ref()
        .iter()
        .any(|actual| actual.to_string().eq_ignore_ascii_case(name))
}

impl Namespace {
    fn contains(&self, path: &[u8]) -> bool {
        let Some(relative) = path.strip_prefix(self.prefix.as_slice()) else {
            return false;
        };
        !relative.is_empty()
            && self
                .delimiter
                .is_none_or(|d| relative.split(|&b| b == d).all(|part| !part.is_empty()))
    }

    fn overlaps(&self, path: &[u8]) -> bool {
        path.get(..self.prefix.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(&self.prefix))
            || self.delimiter.is_some_and(|delimiter| {
                self.prefix
                    .strip_suffix(&[delimiter])
                    .is_some_and(|root| path.eq_ignore_ascii_case(root))
            })
    }
}

fn namespaces(frame: &[u8]) -> Result<(Namespace, Vec<Namespace>), MessageUnavailable> {
    let mut fields = MetadataFields::from_response(frame, b"NAMESPACE")?;
    let [personal] = fields
        .namespace_group()?
        .try_into()
        .map_err(|_| MessageUnavailable)?;
    fields.take(b" ")?;
    let mut excluded = fields.namespace_group()?;
    fields.take(b" ")?;
    excluded.extend(fields.namespace_group()?);
    fields.finish()?;
    Ok((personal, excluded))
}

fn quote_path(path: &str) -> String {
    format!("\"{}\"", path.replace('\\', "\\\\").replace('"', "\\\""))
}

fn list_command(capabilities: &Vec1<Capability<'_>>, quoted_pattern: &str) -> (String, bool) {
    if has_capability(capabilities, "SPECIAL-USE") {
        (
            format!("LIST \"\" {quoted_pattern} RETURN (SPECIAL-USE)"),
            false,
        )
    } else if has_capability(capabilities, "XLIST") {
        (format!("XLIST \"\" {quoted_pattern}"), true)
    } else {
        (format!("LIST \"\" {quoted_pattern}"), false)
    }
}

fn read_listing<T>(
    frame: &[u8],
    xlist: bool,
    check: impl FnOnce(ListedFolder<'_>) -> Result<T, MessageUnavailable>,
) -> Result<T, MessageUnavailable> {
    // XLIST sends the same fields under a different response name.
    let compatible_frame;
    let frame = if xlist {
        let suffix = strip_prefix_ignore_case(frame, b"* XLIST ").ok_or(MessageUnavailable)?;
        compatible_frame = [b"* LIST ".as_slice(), suffix].concat();
        compatible_frame.as_slice()
    } else {
        strip_prefix_ignore_case(frame, b"* LIST ").ok_or(MessageUnavailable)?;
        frame
    };
    let Ok((
        [],
        Response::Data(Data::List {
            items,
            delimiter,
            mailbox,
        }),
    )) = ResponseCodec::new().decode(frame)
    else {
        return Err(MessageUnavailable);
    };
    check(ListedFolder {
        mailbox,
        delimiter: delimiter.map(|value| value.inner()),
        flags: items,
    })
}

struct ListedFolder<'a> {
    mailbox: Mailbox<'a>,
    delimiter: Option<char>,
    flags: Vec<FlagNameAttribute<'a>>,
}

impl ListedFolder<'_> {
    fn personal_path(
        &self,
        personal: &Namespace,
        excluded: &[Namespace],
        prefix: &str,
    ) -> Option<&str> {
        let path = str::from_utf8(self.personal_bytes(personal, excluded)?).ok()?;
        let relative = path.strip_prefix(prefix)?;
        // Discovery presents the wire path directly. Previously stored draft
        // destinations can still use the existing modified UTF-7 conversion.
        let safe_name =
            |name: &str| valid_private_folder_path(name) || name.eq_ignore_ascii_case("Drafts");
        (path.is_ascii()
            && !path.contains('&')
            && safe_name(path)
            && safe_name(relative)
            && (self.flags_allow_role("\\Archive") || self.flags_allow_role("\\Drafts")))
        .then_some(path)
    }

    fn personal_bytes(&self, personal: &Namespace, excluded: &[Namespace]) -> Option<&[u8]> {
        let Mailbox::Other(mailbox) = &self.mailbox else {
            return None;
        };
        let bytes = mailbox.as_ref();
        (self.matches_delimiter(personal)
            && personal.contains(bytes)
            && !excluded.iter().any(|namespace| namespace.overlaps(bytes)))
        .then_some(bytes)
    }

    fn matches_delimiter(&self, namespace: &Namespace) -> bool {
        self.delimiter == namespace.delimiter.map(char::from)
    }

    fn flags_allow_role(&self, role: &str) -> bool {
        self.flags.len() <= 64
            && self.flags.iter().all(|flag| match flag {
                FlagNameAttribute::Noinferiors
                | FlagNameAttribute::Marked
                | FlagNameAttribute::Unmarked => true,
                FlagNameAttribute::Noselect => false,
                FlagNameAttribute::Extension(_) => {
                    let name = flag.to_string();
                    [role, "\\HasChildren", "\\HasNoChildren", "\\Subscribed"]
                        .iter()
                        .any(|allowed| name.eq_ignore_ascii_case(allowed))
                }
            })
    }

    fn has_role(&self, role: &str) -> bool {
        self.flags
            .iter()
            .any(|flag| flag.to_string().eq_ignore_ascii_case(role))
    }
}

fn strip_prefix_ignore_case<'a>(bytes: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let (start, remainder) = bytes.split_at_checked(prefix.len())?;
    start.eq_ignore_ascii_case(prefix).then_some(remainder)
}

/// The pinned codec cannot decode NAMESPACE or ACL data with its current
/// features. Parse only these bounded metadata fields from the shared framer.
struct MetadataFields<'a>(&'a [u8]);

impl<'a> MetadataFields<'a> {
    fn from_response(frame: &'a [u8], name: &[u8]) -> Result<Self, MessageUnavailable> {
        let mut fields = Self(frame.strip_suffix(b"\r\n").ok_or(MessageUnavailable)?);
        fields.take(b"* ")?;
        fields.take(name)?;
        fields.take(b" ")?;
        Ok(fields)
    }

    fn take(&mut self, part: &[u8]) -> Result<(), MessageUnavailable> {
        self.0 = strip_prefix_ignore_case(self.0, part).ok_or(MessageUnavailable)?;
        Ok(())
    }

    fn finish(self) -> Result<(), MessageUnavailable> {
        self.0.is_empty().then_some(()).ok_or(MessageUnavailable)
    }

    fn exact(&mut self, value: &[u8]) -> Result<(), MessageUnavailable> {
        (self.astring()? == value)
            .then_some(())
            .ok_or(MessageUnavailable)
    }

    fn rights(&mut self) -> Result<Vec<u8>, MessageUnavailable> {
        let value = self.astring()?;
        (!value.is_empty() && value.iter().all(u8::is_ascii_alphanumeric))
            .then_some(value)
            .ok_or(MessageUnavailable)
    }

    fn namespace_group(&mut self) -> Result<Vec<Namespace>, MessageUnavailable> {
        if self.take(b"NIL").is_ok() {
            return Ok(Vec::new());
        }
        self.take(b"(")?;
        let mut entries = Vec::new();
        loop {
            self.take(b"(")?;
            let mut prefix = self.string()?;
            if prefix.iter().any(|b| !(b' '..=b'~').contains(b)) {
                return Err(MessageUnavailable);
            }
            self.take(b" ")?;
            let delimiter = if self.take(b"NIL").is_ok() {
                None
            } else {
                let [byte] = self.quoted()?.try_into().map_err(|_| MessageUnavailable)?;
                if !byte.is_ascii_graphic() {
                    return Err(MessageUnavailable);
                }
                if !prefix.is_empty() && !prefix.ends_with(&[byte]) {
                    prefix.push(byte);
                }
                Some(byte)
            };
            while self.take(b" ").is_ok() {
                // Namespace response extensions cannot replace prefix or delimiter.
                self.string()?;
                self.take(b" (")?;
                self.string()?;
                while self.take(b" ").is_ok() {
                    self.string()?;
                }
                self.take(b")")?;
            }
            self.take(b")")?;
            entries.push(Namespace { prefix, delimiter });
            if self.take(b")").is_ok() {
                return Ok(entries);
            }
        }
    }

    fn astring(&mut self) -> Result<Vec<u8>, MessageUnavailable> {
        if self.0.starts_with(b"\"") || self.0.starts_with(b"{") {
            return self.string();
        }
        let len = self
            .0
            .iter()
            .position(|&b| b == b' ')
            .unwrap_or(self.0.len());
        let (atom, rest) = self.0.split_at(len);
        AtomExt::try_from(atom).map_err(|_| MessageUnavailable)?;
        self.0 = rest;
        Ok(atom.to_vec())
    }

    fn string(&mut self) -> Result<Vec<u8>, MessageUnavailable> {
        if !self.0.starts_with(b"{") {
            return self.quoted();
        }
        let end = self
            .0
            .iter()
            .position(|&b| b == b'}')
            .ok_or(MessageUnavailable)?;
        let digits = &self.0[1..end];
        if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
            return Err(MessageUnavailable);
        }
        let length = str::from_utf8(digits)
            .map_err(|_| MessageUnavailable)?
            .parse::<usize>()
            .map_err(|_| MessageUnavailable)?;
        self.0 = &self.0[end + 1..];
        self.take(b"\r\n")?;
        let (bytes, rest) = self.0.split_at_checked(length).ok_or(MessageUnavailable)?;
        self.0 = rest;
        Ok(bytes.to_vec())
    }

    fn quoted(&mut self) -> Result<Vec<u8>, MessageUnavailable> {
        self.take(b"\"")?;
        let mut decoded = Vec::new();
        while let Some((&byte, rest)) = self.0.split_first() {
            self.0 = rest;
            match byte {
                b'"' => {
                    Quoted::validate(&decoded).map_err(|_| MessageUnavailable)?;
                    return Ok(decoded);
                }
                b'\\' => {
                    let Some((&escaped @ (b'"' | b'\\'), rest)) = self.0.split_first() else {
                        return Err(MessageUnavailable);
                    };
                    decoded.push(escaped);
                    self.0 = rest;
                }
                _ => decoded.push(byte),
            }
        }
        Err(MessageUnavailable)
    }
}
