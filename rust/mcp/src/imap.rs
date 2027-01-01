// SPDX-License-Identifier: AGPL-3.0-only

//! Read approved mail and change individual INBOX read flags over verified IMAPS.

mod arrivals;
mod body;
mod draft;
mod listing;
mod private_folder;
mod read_state;
pub(crate) mod sent;
mod session;

/// Only buffer APPEND plaintext under the operator and holder locks.
/// Socket progress is outside the authorization transaction.
pub(crate) trait AppendAuthority {
    fn enqueue(&self, write: Box<dyn FnOnce() -> Option<()> + '_>) -> Option<()>;

    /// Called under the grant lock immediately before buffering each output.
    /// Drafts settle from the first write. A Sent copy can still be canceled
    /// while waiting for permission to release its synchronizing literal.
    fn begin_output(&self) -> AppendOutput {
        AppendOutput::Mutation
    }
}

pub(crate) enum AppendOutput {
    Preamble,
    Mutation,
}

pub use arrivals::{InboxCursor, InboxObservation};
pub use listing::search::{SearchPage, SearchRequest};
pub use read_state::ReadStateError;

use std::{mem, net::SocketAddr, num::NonZeroU32};

use imap_next::imap_types::{
    command::CommandBody,
    core::{AString, Vec1},
    fetch::Section,
    mailbox::Mailbox,
    response::{Code, Data},
};
use rustls::RootCertStore;

use crate::{
    inbox_listing::{InboxPage, InboxUnavailable, ListingGrant, ListingSource, PageRequest},
    mail_read::{
        InboxSection, MAX_ENCODED_BYTES, MessageKey, MessageUnavailable, SectionResponse, Selection,
    },
    message_body::MessageBody,
    universal_search::Folder,
};
use body::{BodyReader, Target};
use private_folder::{Namespace, PrivateFolder};
use session::{Reply, Session};

/// Mailcow mailbox logins must not use Dovecot's master-user syntax.
pub(crate) fn mailbox_login(name: &str) -> bool {
    !name.contains('*') && crate::outbox::valid_address(name)
}

pub(crate) fn verify_login(
    socket: std::os::unix::net::UnixStream,
    server_name: &str,
    roots: &RootCertStore,
    username: &str,
    password: &str,
    deadline: std::time::Instant,
) -> Result<(), MessageUnavailable> {
    Session::verify_login(socket, server_name, roots, username, password, deadline)
}

const MAX_HEADER_BYTES: usize = 8192;
const ROOT_FIELDS: [&str; 3] = [
    "CONTENT-TYPE",
    "CONTENT-DISPOSITION",
    "CONTENT-TRANSFER-ENCODING",
];

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum LoginFailure {
    Rejected,
    Unavailable,
}

/// Account details must come from the verified grant's trusted configuration.
/// The address is a configured endpoint, and the name is checked against its TLS certificate.
pub struct ImapAccount<'a> {
    pub address: SocketAddr,
    pub server_name: &'a str,
    pub roots: &'a RootCertStore,
    pub username: &'a str,
    pub password: &'a str,
}

#[derive(Clone, Copy)]
pub(crate) enum OriginalHeaders {
    Reply,
    Forward,
}

impl ImapAccount<'_> {
    /// Check only the supplied mailbox login, without selecting a folder.
    pub(crate) fn check_login(&self) -> Result<(), LoginFailure> {
        Session::login(
            self.address,
            self.server_name,
            self.roots,
            self.username,
            self.password,
        )
        .map(drop)
    }

    /// Use only fields already authorized for this account and session.
    pub fn read_page(&self, request: PageRequest<'_>) -> Result<InboxPage, InboxUnavailable> {
        if !listing::valid_limit(request.limit) {
            return Err(InboxUnavailable);
        }
        let session = self.login().map_err(|_| InboxUnavailable)?;
        listing::read_page(session, request).map_err(|_| InboxUnavailable)
    }

    pub(crate) fn read_private_page(
        &self,
        request: PageRequest<'_>,
        folder: Folder<'_>,
        provider_id: Option<&str>,
        current: impl Fn() -> bool,
    ) -> Result<InboxPage, InboxUnavailable> {
        if !listing::valid_limit(request.limit) || !current() {
            return Err(InboxUnavailable);
        }
        let session = self.login().map_err(|_| InboxUnavailable)?;
        let private = PrivateFolder {
            owner: self.username,
            provider_id,
        };
        listing::read_folder_page(session, request, folder, Some(private), &current)
            .map_err(|_| InboxUnavailable)
    }

    /// Establish eligibility without fetching messages or using a writable selection.
    pub(crate) fn verify_private_folder(
        &self,
        folder: Folder<'_>,
        provider_id: Option<&str>,
        deadline: std::time::Instant,
        is_current: impl Fn() -> bool,
    ) -> Result<(), MessageUnavailable> {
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
        PrivateFolder {
            owner: self.username,
            provider_id,
        }
        .verify(&mut session, folder, &is_current)?;
        is_current().then_some(()).ok_or(MessageUnavailable)?;
        examine_folder(
            &mut session,
            folder.path(),
            folder.epoch(),
            provider_id,
            Examination::Initial,
        )?;
        session.require_no_pending_response()?;
        is_current().then_some(()).ok_or(MessageUnavailable)
    }

    /// Qualify an exact operator path and discover its account-specific identity.
    pub(crate) fn inspect_private_folder(
        &self,
        path: &str,
        deadline: std::time::Instant,
        is_current: impl Fn() -> bool,
    ) -> Result<(NonZeroU32, Option<String>), MessageUnavailable> {
        is_current().then_some(()).ok_or(MessageUnavailable)?;
        if !path.is_ascii()
            || path.contains('&')
            || !crate::mail_read::valid_private_folder_path(path)
        {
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
        let discover = PrivateFolder {
            owner: self.username,
            provider_id: None,
        }
        .inspect(&mut session, path, &is_current)?;
        is_current().then_some(()).ok_or(MessageUnavailable)?;
        let selected = examine_folder_with_identity(
            &mut session,
            path,
            None,
            None,
            discover,
            Examination::Initial,
        )?;
        session.require_no_pending_response()?;
        is_current()
            .then_some((selected.uid_validity, selected.provider_id))
            .ok_or(MessageUnavailable)
    }

    /// Bind the trusted account to live grant lookups for the same session.
    /// The transport still owns the final authorization check at disclosure.
    pub fn listing_source<'source, F>(
        &'source self,
        current_grant: F,
    ) -> impl ListingSource + 'source
    where
        F: Fn() -> Option<ListingGrant<'source>> + 'source,
    {
        AccountListing {
            account: self,
            current_grant,
        }
    }

    fn login(&self) -> Result<Session, MessageUnavailable> {
        Session::login(
            self.address,
            self.server_name,
            self.roots,
            self.username,
            self.password,
        )
        .map_err(|_| MessageUnavailable)
    }

    pub fn open_body(
        &self,
        key: MessageKey,
    ) -> Result<(NativeSection, MessageBody), MessageUnavailable> {
        let mut session = self.login()?;
        examine_inbox(&mut session, Some(key.uid_validity), Examination::Initial)?;
        SelectedSection::select(session, key, None, &|| true)
    }

    pub(crate) fn open_private_body<'a>(
        &'a self,
        key: MessageKey,
        folder: Folder<'a>,
        provider_id: Option<&'a str>,
        current: impl Fn() -> bool,
    ) -> Result<(SelectedSection<'a>, MessageBody), MessageUnavailable> {
        let (session, proof) = self.select_private(key, folder, provider_id, &current)?;
        SelectedSection::select(session, key, Some(proof), &current)
    }

    fn select_private<'a>(
        &'a self,
        key: MessageKey,
        folder: Folder<'a>,
        provider_id: Option<&'a str>,
        current: &dyn Fn() -> bool,
    ) -> Result<(Session, PrivateSelection<'a>), MessageUnavailable> {
        if folder.epoch() != Some(key.uid_validity) || !current() {
            return Err(MessageUnavailable);
        }
        let mut session = self.login()?;
        session.guard_private_selection();
        let private = PrivateFolder {
            owner: self.username,
            provider_id,
        };
        let namespace = private.verify(&mut session, folder, current)?;
        current().then_some(()).ok_or(MessageUnavailable)?;
        examine_folder(
            &mut session,
            folder.path(),
            Some(key.uid_validity),
            provider_id,
            Examination::Initial,
        )?;
        let proof = PrivateSelection {
            folder,
            private,
            namespace,
        };
        Ok((session, proof))
    }

    pub(crate) fn original_headers(
        &self,
        key: MessageKey,
        folder: Folder<'_>,
        provider_id: Option<&str>,
        fields: OriginalHeaders,
        current: impl Fn() -> bool,
    ) -> Option<Vec<u8>> {
        current().then_some(())?;
        let (mut session, private) = match folder {
            Folder::Inbox => {
                let mut session = self.login().ok()?;
                examine_inbox(&mut session, Some(key.uid_validity), Examination::Initial).ok()?;
                (session, None)
            }
            Folder::Private { .. } => {
                let (session, proof) = self
                    .select_private(key, folder, provider_id, &current)
                    .ok()?;
                (session, Some(proof))
            }
        };
        let before_fetch = || {
            current()
                .then_some(())
                .ok_or(body::BodyFailure::Unavailable)
        };
        let bytes = BodyReader::authorized(&mut session, key.uid, &before_fetch)
            .original_headers(fields)
            .ok()?;
        confirm_read(&mut session, private.as_ref(), key, &current)?;
        current().then_some(bytes)
    }
}

struct AccountListing<'source, F> {
    account: &'source ImapAccount<'source>,
    current_grant: F,
}

impl<'source, F> ListingSource for AccountListing<'source, F>
where
    F: Fn() -> Option<ListingGrant<'source>>,
{
    fn current_grant(&self) -> Option<ListingGrant<'_>> {
        (self.current_grant)()
    }

    fn read_page(&self, request: PageRequest<'_>) -> Option<InboxPage> {
        self.account.read_page(request).ok()
    }
}

/// The original INBOX path needs no borrowed private folder proof.
pub type NativeSection = SelectedSection<'static>;

struct PrivateSelection<'a> {
    folder: Folder<'a>,
    private: PrivateFolder<'a>,
    namespace: Namespace,
}

/// One selected, confirmed section. The same connection supplies at most one body result.
pub struct SelectedSection<'a> {
    state: SectionState,
    key: MessageKey,
    target: Target,
    private: Option<PrivateSelection<'a>>,
}

impl<'a> SelectedSection<'a> {
    fn select(
        mut session: Session,
        key: MessageKey,
        private: Option<PrivateSelection<'a>>,
        current: &dyn Fn() -> bool,
    ) -> Result<(Self, MessageBody), MessageUnavailable> {
        let before_fetch = || {
            current()
                .then_some(())
                .ok_or(body::BodyFailure::Unavailable)
        };
        let (target, format) = BodyReader::authorized(&mut session, key.uid, &before_fetch)
            .select()
            .map_err(|_| MessageUnavailable)?;
        Ok((
            Self {
                state: SectionState::Ready(Box::new(session)),
                key,
                target,
                private,
            },
            format,
        ))
    }
}

enum SectionState {
    Ready(Box<Session>),
    Confirmed,
    Invalid,
}

impl InboxSection for SelectedSection<'_> {
    fn selection(&self) -> Option<Selection> {
        match self.state {
            SectionState::Ready(_) | SectionState::Confirmed => Some(Selection {
                uid_validity: self.key.uid_validity,
                read_only: true,
            }),
            SectionState::Invalid => None,
        }
    }

    fn peek(&mut self, uid: NonZeroU32, max_bytes: usize) -> Option<SectionResponse> {
        let SectionState::Ready(mut session) = mem::replace(&mut self.state, SectionState::Invalid)
        else {
            return None;
        };
        if uid != self.key.uid || max_bytes != MAX_ENCODED_BYTES + 1 {
            return None;
        }
        let bytes = BodyReader::open(&mut session, uid)
            .read(&self.target)
            .ok()?;
        confirm_read(&mut session, self.private.as_ref(), self.key, &|| true)?;
        self.state = SectionState::Confirmed;
        Some(SectionResponse {
            key: self.key,
            bytes,
        })
    }
}

fn confirm_read(
    session: &mut Session,
    private: Option<&PrivateSelection<'_>>,
    key: MessageKey,
    current: &dyn Fn() -> bool,
) -> Option<()> {
    // Confirm the epoch with the same server before accepting the literal.
    let (path, provider_id) = match private {
        Some(proof) => {
            let namespace = proof.private.verify(session, proof.folder, current).ok()?;
            if namespace != proof.namespace {
                return None;
            }
            (proof.folder.path(), proof.private.provider_id)
        }
        None => ("INBOX", None),
    };
    examine_folder(
        session,
        path,
        Some(key.uid_validity),
        provider_id,
        Examination::AfterRead {
            minimum_count: None,
        },
    )
    .ok()?;
    if private.is_some() {
        session.require_no_pending_response().ok()?;
    }
    Some(())
}

enum Examination {
    Initial,
    AfterRead { minimum_count: Option<u32> },
    Monitor { previously_selected: bool },
}

struct MailboxSelection {
    uid_validity: NonZeroU32,
    uid_next: Option<NonZeroU32>,
    count: Option<u32>,
    provider_id: Option<String>,
}

fn examine_inbox(
    session: &mut Session,
    expected: Option<NonZeroU32>,
    phase: Examination,
) -> Result<MailboxSelection, MessageUnavailable> {
    examine_folder(session, "INBOX", expected, None, phase)
}

fn examine_folder(
    session: &mut Session,
    path: &str,
    expected: Option<NonZeroU32>,
    provider_id: Option<&str>,
    phase: Examination,
) -> Result<MailboxSelection, MessageUnavailable> {
    examine_folder_with_identity(session, path, expected, provider_id, false, phase)
}

fn examine_folder_with_identity(
    session: &mut Session,
    path: &str,
    expected: Option<NonZeroU32>,
    provider_id: Option<&str>,
    discover_identity: bool,
    phase: Examination,
) -> Result<MailboxSelection, MessageUnavailable> {
    let monitor = matches!(phase, Examination::Monitor { .. });
    let mut may_close_previous = matches!(
        phase,
        Examination::AfterRead { .. }
            | Examination::Monitor {
                previously_selected: true
            }
    );
    let minimum_count = match phase {
        Examination::Initial | Examination::Monitor { .. } => None,
        Examination::AfterRead { minimum_count } => minimum_count,
    };
    let mut observed = None;
    let mut uid_next = None;
    let mut observed_id = None;
    let mut count = None;
    let command = CommandBody::examine(path.to_owned()).map_err(|_| MessageUnavailable)?;
    let on_reply = |reply| {
        // Dovecot announces the close of the previous selection first.
        // This never replaces proof of the new read-only selection.
        let allow_closed = mem::take(&mut may_close_previous);
        match reply {
            Reply::Untagged(Some(Code::Other(code)))
                if allow_closed && code.inner().eq_ignore_ascii_case(b"CLOSED") =>
            {
                Ok(())
            }
            Reply::Untagged(Some(Code::UidValidity(validity))) if observed.is_none() => {
                if expected.is_some_and(|epoch| epoch != validity) {
                    return Err(MessageUnavailable);
                }
                observed = Some(validity);
                Ok(())
            }
            Reply::Untagged(Some(Code::UidNext(next))) if monitor => {
                if uid_next.replace(next).is_some() {
                    return Err(MessageUnavailable);
                }
                Ok(())
            }
            Reply::Complete(Some(Code::ReadOnly)) if observed.is_some() => Ok(()),
            Reply::Untagged(Some(Code::Other(code))) if mailbox_id(code.inner()).is_some() => {
                let actual = mailbox_id(code.inner()).ok_or(MessageUnavailable)?;
                let matches = match provider_id {
                    Some(id) => actual == id.as_bytes(),
                    None => (path == "INBOX" || discover_identity) && valid_object_id(actual),
                };
                if !matches || observed_id.is_some() {
                    return Err(MessageUnavailable);
                }
                observed_id = Some(
                    str::from_utf8(actual)
                        .map_err(|_| MessageUnavailable)?
                        .to_owned(),
                );
                Ok(())
            }
            Reply::Untagged(code) if stays_read_only(code.as_ref()) => Ok(()),
            Reply::Data(Data::Exists(value)) => {
                if let Some(minimum) = minimum_count
                    && value < count.unwrap_or(minimum)
                {
                    return Err(MessageUnavailable);
                }
                count = Some(value);
                Ok(())
            }
            Reply::Data(Data::Flags(_) | Data::Recent(_)) => Ok(()),
            // We verified private LIST metadata on this connection. Refuse
            // unsolicited updates rather than ignoring flags or delimiters.
            Reply::Data(Data::List { mailbox, .. })
                if path == "INBOX"
                    && match &mailbox {
                        Mailbox::Inbox => path == "INBOX",
                        Mailbox::Other(name) => name.inner().as_ref() == path.as_bytes(),
                    } =>
            {
                Ok(())
            }
            Reply::Data(data) if monitor => arrivals::mailbox_notice(data).map(drop),
            _ => Err(MessageUnavailable),
        }
    };
    if monitor {
        session.notification_command(command, on_reply)?;
    } else {
        session.command(command, on_reply)?;
    }
    if (provider_id.is_some() || discover_identity) && observed_id.is_none() {
        return Err(MessageUnavailable);
    }
    Ok(MailboxSelection {
        uid_validity: observed.ok_or(MessageUnavailable)?,
        uid_next,
        count,
        provider_id: observed_id,
    })
}

fn valid_object_id(value: &[u8]) -> bool {
    (1..=255).contains(&value.len())
        && value
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(b))
}

fn mailbox_id(code: &[u8]) -> Option<&[u8]> {
    let (keyword, rest) = code.split_at_checked(b"MAILBOXID ".len())?;
    if !keyword.eq_ignore_ascii_case(b"MAILBOXID ") {
        return None;
    }
    rest.strip_prefix(b"(")?.strip_suffix(b")")
}

fn stays_read_only(code: Option<&Code<'_>>) -> bool {
    match code {
        None
        | Some(Code::ReadOnly | Code::UidNext(_) | Code::Unseen(_) | Code::PermanentFlags(_)) => {
            true
        }
        Some(Code::Other(other)) => is_mod_sequence_code(other.inner()),
        _ => false,
    }
}

// Dovecot reports these even when the client does not enable CONDSTORE.
fn is_mod_sequence_code(code: &[u8]) -> bool {
    let keyword = code.split(|&byte| byte == b' ').next().unwrap_or_default();
    keyword.eq_ignore_ascii_case(b"HIGHESTMODSEQ") || keyword.eq_ignore_ascii_case(b"NOMODSEQ")
}

fn same_section(request: &Section<'_>, response: &Section<'_>) -> bool {
    match (request, response) {
        (Section::HeaderFields(None, expected), Section::HeaderFields(None, actual)) => {
            let headers = actual.as_ref();
            headers.len() == expected.as_ref().len()
                && expected.as_ref().iter().all(|expected| {
                    headers
                        .iter()
                        .any(|name| expected.as_ref().eq_ignore_ascii_case(name.as_ref()))
                })
        }
        _ => request == response,
    }
}

fn header_fields(names: &[&str]) -> Result<Vec1<AString<'static>>, MessageUnavailable> {
    names
        .iter()
        .map(|name| AString::try_from((*name).to_owned()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| MessageUnavailable)?
        .try_into()
        .map_err(|_| MessageUnavailable)
}
