// SPDX-License-Identifier: AGPL-3.0-only

//! Verify one trusted private IMAP binding. No mailbox enumeration is needed.

use imap_codec::{ResponseCodec, decode::Decoder};
use imap_next::imap_types::{
    core::{AtomExt, Quoted},
    flag::FlagNameAttribute,
    mailbox::Mailbox,
    response::{Data, Response},
};

use super::Session;
use crate::{mail_read::MessageUnavailable, outbox::Access, universal_search::Folder};

#[derive(Clone, Copy)]
enum Use {
    Archive,
    Draft(Access),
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
        let supports = |name: &str| {
            capabilities
                .as_ref()
                .iter()
                .any(|actual| actual.to_string().eq_ignore_ascii_case(name))
        };
        if !supports("NAMESPACE")
            || !supports("ACL")
            || (supports("OBJECTID") && self.provider_id.is_none() && !discover_identity)
        {
            return Err(MessageUnavailable);
        }

        current().then_some(()).ok_or(MessageUnavailable)?;
        let (personal, excluded) = session.folder_metadata("NAMESPACE", namespaces)?;
        let bytes = path.as_bytes();
        let unsupported_draft_encoding = matches!(purpose, Use::Draft(_))
            && path.contains('&')
            && (!supports("IMAP4REV1") || supports("UTF8=ONLY"));
        if unsupported_draft_encoding
            || !personal.contains(bytes)
            || excluded.iter().any(|other| other.overlaps(bytes))
        {
            return Err(MessageUnavailable);
        }

        let quoted = format!("\"{}\"", path.replace('\\', "\\\\").replace('"', "\\\""));
        let special_use = supports("SPECIAL-USE");
        let use_xlist = !special_use && supports("XLIST");
        let verb = if use_xlist { "XLIST" } else { "LIST" };
        let options = if special_use {
            " RETURN (SPECIAL-USE)"
        } else {
            ""
        };
        current().then_some(()).ok_or(MessageUnavailable)?;
        let has_drafts_role = session
            .folder_metadata(&format!("{verb} \"\" {quoted}{options}"), |frame| {
                check_listing(frame, use_xlist, bytes, &personal, purpose)
            })?;

        current().then_some(()).ok_or(MessageUnavailable)?;
        session.folder_metadata(&format!("MYRIGHTS {quoted}"), |frame| {
            let mut response = MetadataFields::from_response(frame, b"MYRIGHTS")?;
            response.exact(bytes)?;
            response.take(b" ")?;
            let rights = response.rights()?;
            let required: &[u8] = match purpose {
                Use::Draft(Access::Write) => b"lriw",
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

fn check_listing(
    frame: &[u8],
    xlist: bool,
    path: &[u8],
    namespace: &Namespace,
    purpose: Use,
) -> Result<bool, MessageUnavailable> {
    // XLIST sends the same fields under a different response name.
    let compatible_frame;
    let frame = if xlist {
        let suffix = strip_prefix_ignore_case(frame, b"* XLIST ").ok_or(MessageUnavailable)?;
        compatible_frame = [b"* LIST ".as_slice(), suffix].concat();
        compatible_frame.as_slice()
    } else {
        frame
    };
    let Ok((
        [],
        Response::Data(Data::List {
            items,
            delimiter,
            mailbox: Mailbox::Other(mailbox),
        }),
    )) = ResponseCodec::new().decode(frame)
    else {
        return Err(MessageUnavailable);
    };
    let valid_flags = items.len() <= 64
        && items.iter().all(|flag| match flag {
            FlagNameAttribute::Noinferiors
            | FlagNameAttribute::Marked
            | FlagNameAttribute::Unmarked => true,
            FlagNameAttribute::Noselect => false,
            FlagNameAttribute::Extension(_) => {
                let name = flag.to_string();
                let role = match purpose {
                    Use::Archive => "\\Archive",
                    Use::Draft(_) => "\\Drafts",
                };
                [role, "\\HasChildren", "\\HasNoChildren", "\\Subscribed"]
                    .iter()
                    .any(|allowed| name.eq_ignore_ascii_case(allowed))
            }
        });
    let matches_namespace =
        delimiter.map(|value| value.inner()) == namespace.delimiter.map(char::from);
    if mailbox.as_ref() != path || !matches_namespace || !valid_flags {
        return Err(MessageUnavailable);
    }
    Ok(items
        .iter()
        .any(|flag| flag.to_string().eq_ignore_ascii_case("\\Drafts")))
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
